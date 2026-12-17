// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Metalink parser.
//!
//! Element names are matched as literal qualified names (`mm0:` prefix
//! included); the first `<file name=...>` matching the requested filename
//! wins; unknown tags inside the matched subtree produce warnings and are
//! skipped; everything else is tolerant.

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::checksum::{LrError, LrResult};
use crate::rcodes::LrRc;
use crate::xmlparser::{strtoll_base0, warn, WarningCb, WarningType};

/// `LrMetalinkHash`
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MetalinkHash {
    pub type_: String,
    pub value: String,
}

/// `LrMetalinkUrl`
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MetalinkUrl {
    pub protocol: String,
    pub type_: String,
    pub location: String,
    pub preference: i32,
    pub url: String,
}

/// `LrMetalinkAlternate`
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MetalinkAlternate {
    pub timestamp: i64,
    pub size: i64,
    pub hashes: Vec<MetalinkHash>,
}

/// `LrMetalink`
#[derive(Debug, Default, Clone)]
pub struct Metalink {
    pub filename: String,
    pub timestamp: i64,
    pub size: i64,
    pub hashes: Vec<MetalinkHash>,
    pub urls: Vec<MetalinkUrl>,
    pub alternates: Vec<MetalinkAlternate>,
}

/// Where accumulated character data goes for the current element.
#[derive(Debug, Clone, Copy, PartialEq)]
enum ContentTarget {
    None,
    Timestamp,
    Size,
    Hash,
    Url,
}

struct ParserState {
    /// Depth of the stack of currently open elements (root = 1).
    depth: usize,
    /// Names of open elements (index 0 = root).
    stack: Vec<String>,
    /// Set once a file element matching `filename` has been entered.
    found: bool,
    /// Depth at which an unknown-tag subtree is being skipped
    /// (0 = not skipping).  Warnings are suppressed inside.
    ignore_depth: usize,
    /// Inside the matched file element?
    in_file: bool,
    /// Inside mm0:alternate?
    in_alternate: bool,
    /// Current alternate being built.
    alternate: MetalinkAlternate,
    content: ContentTarget,
    content_buf: String,
}

impl ParserState {
    fn cur(&self) -> &str {
        self.stack.last().map(|s| s.as_str()).unwrap_or("")
    }

    fn parent(&self) -> &str {
        self.stack
            .get(self.stack.len().saturating_sub(2))
            .map(|s| s.as_str())
            .unwrap_or("")
    }
}

fn line_of(input: &str, pos: usize) -> usize {
    input.as_bytes()[..pos.min(input.len())]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn parse_error(input: &str, pos: usize, detail: &str) -> LrError {
    LrError::new(
        LrRc::XmlParser,
        format!("Parse error at line: {} ({})", line_of(input, pos), detail),
    )
}

/// Implements `lr_metalink_parse_file`.
///
/// `filename` is the exact `<file name="...">` value to look for (e.g.
/// "repomd.xml" or "repodata/repomd.xml").
pub fn parse_file(
    fd: std::fs::File,
    filename: &str,
    mut warningcb: Option<&mut WarningCb>,
) -> LrResult<Metalink> {
    use std::io::Read;

    let mut input = String::new();
    {
        let mut reader = std::io::BufReader::new(fd);
        reader
            .read_to_string(&mut input)
            .map_err(|e| LrError::new(LrRc::Io, format!("Error while reading xml: {}", e)))?;
    }

    let mut metalink = Metalink {
        filename: filename.to_string(),
        ..Default::default()
    };

    let mut reader = Reader::from_str(&input);
    reader.config_mut().check_end_names = true;

    let mut st = ParserState {
        depth: 0,
        stack: Vec::new(),
        found: false,
        ignore_depth: 0,
        in_file: false,
        in_alternate: false,
        alternate: MetalinkAlternate::default(),
        content: ContentTarget::None,
        content_buf: String::new(),
    };

    loop {
        let event = reader
            .read_event()
            .map_err(|e| parse_error(&input, reader.buffer_position() as usize, &e.to_string()))?;
        match event {
            Event::Start(ref e) => {
                let name = std::str::from_utf8(e.name().as_ref()).unwrap_or("").to_string();
                handle_start(&mut st, &mut metalink, &mut reader, &input, e, &name, filename, &mut warningcb)?;
                st.depth += 1;
                st.stack.push(name);
            }
            Event::Empty(ref e) => {
                let name = std::str::from_utf8(e.name().as_ref()).unwrap_or("").to_string();
                // Empty element == start + end with no content.
                handle_start(&mut st, &mut metalink, &mut reader, &input, e, &name, filename, &mut warningcb)?;
                st.stack.push(name.clone());
                handle_end(&mut st, &mut metalink, &name, &mut warningcb)?;
                st.stack.pop();
            }
            Event::End(ref e) => {
                let name = std::str::from_utf8(e.name().as_ref()).unwrap_or("").to_string();
                handle_end(&mut st, &mut metalink, &name, &mut warningcb)?;
                st.stack.pop();
                if st.depth > 0 {
                    st.depth -= 1;
                }
            }
            Event::Text(ref t) => {
                if st.content != ContentTarget::None && st.ignore_depth == 0 {
                    let text = t
                        .xml_content()
                        .map_err(|e| parse_error(&input, reader.buffer_position() as usize, &e.to_string()))?;
                    st.content_buf.push_str(&text);
                }
            }
            Event::CData(ref t) => {
                if st.content != ContentTarget::None && st.ignore_depth == 0 {
                    st.content_buf
                        .push_str(&String::from_utf8_lossy(t.as_ref()));
                }
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_) | Event::GeneralRef(_) => {}
        }
    }

    if st.depth != 0 || !st.stack.is_empty() {
        return Err(parse_error(&input, input.len(), "Unexpected end of XML document"));
    }

    if !st.found {
        return Err(LrError::new(
            LrRc::MlBad,
            format!("file \"{}\" was not found in metalink", filename),
        ));
    }

    Ok(metalink)
}

fn attr(e: &BytesStart, name: &str) -> Option<String> {
    e.attributes()
        .find_map(|a| match a {
            Ok(a) if a.key.as_ref() == name.as_bytes() => {
                Some(String::from_utf8_lossy(&a.value).into_owned())
            }
            _ => None,
        })
}

fn handle_start(
    st: &mut ParserState,
    metalink: &mut Metalink,
    reader: &mut Reader<&[u8]>,
    input: &str,
    e: &BytesStart,
    name: &str,
    filename: &str,
    warningcb: &mut Option<&mut WarningCb>,
) -> LrResult<()> {
    // Inside an ignored (unknown) subtree: only track depth.
    if st.ignore_depth > 0 {
        st.ignore_depth += 1;
        return Ok(());
    }

    match (st.cur(), name) {
        // Root
        ("", "metalink") => {}
        // metalink / files / file
        ("metalink", "files") => {}
        ("files", "file") => {
            if st.found {
                // First matching file won; ignore the rest silently.
                st.ignore_depth = 1;
                return Ok(());
            }
            let name_attr = match attr(e, "name") {
                Some(n) => n,
                None => {
                    return Err(LrError::new(
                        LrRc::MlXml,
                        "Missing attribute \"name\" of file element",
                    ));
                }
            };
            if name_attr == filename {
                st.found = true;
                st.in_file = true;
            } else {
                // Not the file we want: silently ignore the whole subtree.
                st.ignore_depth = 1;
            }
        }
        // Inside the matched file element
        ("file", x) if st.in_file => match x {
            "mm0:timestamp" => st.content = ContentTarget::Timestamp,
            "size" => st.content = ContentTarget::Size,
            "verification" => {}
            "mm0:alternates" => {}
            "resources" => {}
            other => {
                unknown_tag(st, reader, input, other, warningcb)?;
            }
        },
        // verification / hash  (works for both the primary verification
        // and the one inside mm0:alternate)
        ("verification", "hash") => {
            match attr(e, "type") {
                Some(t) => {
                    st.content = ContentTarget::Hash;
                    st.content_buf.clear();
                    if st.in_alternate {
                        st.alternate.hashes.push(MetalinkHash {
                            type_: t,
                            value: String::new(),
                        });
                    } else {
                        metalink.hashes.push(MetalinkHash {
                            type_: t,
                            value: String::new(),
                        });
                    }
                }
                None => {
                    warn(
                        warningcb,
                        WarningType::MissingAttr,
                        "Missing attribute \"type\" of hash element".to_string(),
                    )?;
                    // Skip the hash (and its subtree) but keep parsing.
                    st.ignore_depth = 1;
                }
            }
        }
        // mm0:alternates / mm0:alternate
        ("mm0:alternates", "mm0:alternate") => {
            st.in_alternate = true;
            st.alternate = MetalinkAlternate::default();
        }
        // mm0:alternate children
        ("mm0:alternate", x) => match x {
            "mm0:timestamp" => st.content = ContentTarget::Timestamp,
            "size" => st.content = ContentTarget::Size,
            "verification" => {}
            other => {
                unknown_tag(st, reader, input, other, warningcb)?;
            }
        },
        // resources / url
        ("resources", "url") => {
            st.content = ContentTarget::Url;
            st.content_buf.clear();
            let mut murl = MetalinkUrl {
                protocol: attr(e, "protocol").unwrap_or_default(),
                type_: attr(e, "type").unwrap_or_default(),
                location: attr(e, "location").unwrap_or_default(),
                preference: 0,
                url: String::new(),
            };
            if let Some(pref) = attr(e, "preference") {
                let (val, ok) = strtoll_base0(&pref);
                if ok && (0..=100).contains(&val) {
                    murl.preference = val as i32;
                } else {
                    warn(
                        warningcb,
                        WarningType::BadAttrVal,
                        format!("Bad preference attribute value \"{}\"", pref),
                    )?;
                }
            }
            metalink.urls.push(murl);
        }
        // Unknown element anywhere else
        _ => {
            unknown_tag(st, reader, input, name, warningcb)?;
        }
    }
    Ok(())
}

fn unknown_tag(
    st: &mut ParserState,
    _reader: &mut Reader<&[u8]>,
    _input: &str,
    name: &str,
    warningcb: &mut Option<&mut WarningCb>,
) -> LrResult<()> {
    warn(
        warningcb,
        WarningType::UnknownTag,
        format!("Unknown tag \"{}\"", name),
    )?;
    st.ignore_depth = 1;
    Ok(())
}

fn handle_end(
    st: &mut ParserState,
    metalink: &mut Metalink,
    name: &str,
    warningcb: &mut Option<&mut WarningCb>,
) -> LrResult<()> {
    // Closing an ignored subtree?
    if st.ignore_depth > 0 {
        st.ignore_depth -= 1;
        return Ok(());
    }

    match st.content {
        ContentTarget::Timestamp => {
            let (val, ok) = strtoll_base0(&st.content_buf);
            if !ok {
                warn(
                    warningcb,
                    WarningType::BadAttrVal,
                    format!("Bad timestamp value \"{}\"", st.content_buf),
                )?;
            }
            if st.in_alternate {
                st.alternate.timestamp = val;
            } else {
                metalink.timestamp = val;
            }
        }
        ContentTarget::Size => {
            let (val, ok) = strtoll_base0(&st.content_buf);
            if !ok {
                warn(
                    warningcb,
                    WarningType::BadAttrVal,
                    format!("Bad size value \"{}\"", st.content_buf),
                )?;
            }
            if st.in_alternate {
                st.alternate.size = val;
            } else {
                metalink.size = val;
            }
        }
        ContentTarget::Hash => {
            let value = std::mem::take(&mut st.content_buf);
            if st.in_alternate {
                if let Some(h) = st.alternate.hashes.last_mut() {
                    h.value = value;
                }
            } else if let Some(h) = metalink.hashes.last_mut() {
                h.value = value;
            }
        }
        ContentTarget::Url => {
            let value = std::mem::take(&mut st.content_buf);
            if let Some(u) = metalink.urls.last_mut() {
                u.url = value;
            }
        }
        ContentTarget::None => {}
    }
    st.content = ContentTarget::None;
    st.content_buf.clear();

    if st.in_alternate && name == "mm0:alternate" && st.cur() == "mm0:alternate" {
        metalink.alternates.push(std::mem::take(&mut st.alternate));
        st.in_alternate = false;
    }
    if st.in_file && name == "file" && st.cur() == "file" {
        st.in_file = false;
    }
    Ok(())
}

/// Remove urls for which `excluded` returns true.  (The ABI layer passes a
/// pair of GRegex matches against the URL host and the `location`
/// attribute.)
pub fn filter(metalink: &mut Metalink, excluded: impl Fn(&MetalinkUrl) -> bool) {
    metalink.urls.retain(|u| !excluded(u));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    const GOOD: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0" xmlns="http://www.metalinker.org/" xmlns:mm0="http://fedorahosted.org/mirrormanager">
  <files>
    <file name="repomd.xml">
      <mm0:timestamp>1381706941</mm0:timestamp>
      <size>4761</size>
      <verification>
        <hash type="md5">20b6d77930574ae541108e8e7987ad3f</hash>
        <hash type="sha256">0076c44aabd352da878d5c4d794901ac87f66afac869488f6a4ef166de018cdf</hash>
      </verification>
      <mm0:alternates>
        <mm0:alternate>
          <mm0:timestamp>1381706940</mm0:timestamp>
          <size>4000</size>
          <verification>
            <hash type="md5">0c5b64d395d5364633df7c8e97a07fd6</hash>
          </verification>
        </mm0:alternate>
      </mm0:alternates>
      <resources maxconnections="1">
        <url protocol="http" type="http" location="US" preference="97">http://foo/repodata/repomd.xml</url>
        <url protocol="ftp" type="ftp" location="CZ" preference="98">ftp://bar/repodata/repomd.xml</url>
      </resources>
    </file>
    <file name="other.xml">
      <resources><url protocol="http">http://ignored/</url></resources>
    </file>
  </files>
</metalink>
"#;

    fn parse_str(content: &str, filename: &str) -> LrResult<Metalink> {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        parse_file(f, filename, None)
    }

    #[test]
    fn parses_good_metalink() {
        let ml = parse_str(GOOD, "repomd.xml").unwrap();
        assert_eq!(ml.filename, "repomd.xml");
        assert_eq!(ml.timestamp, 1381706941);
        assert_eq!(ml.size, 4761);
        assert_eq!(ml.hashes.len(), 2);
        assert_eq!(ml.hashes[0].type_, "md5");
        assert_eq!(ml.hashes[1].value, "0076c44aabd352da878d5c4d794901ac87f66afac869488f6a4ef166de018cdf");
        assert_eq!(ml.urls.len(), 2);
        assert_eq!(ml.urls[1].preference, 98);
        assert_eq!(ml.urls[0].url, "http://foo/repodata/repomd.xml");
        assert_eq!(ml.alternates.len(), 1);
        assert_eq!(ml.alternates[0].timestamp, 1381706940);
        assert_eq!(ml.alternates[0].hashes[0].value, "0c5b64d395d5364633df7c8e97a07fd6");
    }

    #[test]
    fn file_not_found() {
        let err = parse_str(GOOD, "missing.xml").unwrap_err();
        assert_eq!(err.code, LrRc::MlBad);
        assert!(err.msg.contains("was not found in metalink"));
    }

    #[test]
    fn malformed_xml() {
        let err = parse_str("<metalink><files><file name=\"x\">", "x").unwrap_err();
        assert_eq!(err.code, LrRc::XmlParser);
    }

    #[test]
    fn missing_name_attr_is_fatal() {
        let err = parse_str("<metalink><files><file></file></files></metalink>", "x")
            .unwrap_err();
        assert_eq!(err.code, LrRc::MlXml);
        assert!(err.msg.contains("Missing attribute"));
    }

    #[test]
    fn bad_values_produce_warnings_not_errors() {
        let bad = r#"<metalink><files><file name="repomd.xml">
            <mm0:timestamp>foo</mm0:timestamp>
            <size>bar</size>
            <verification><hash type="foo"></hash></verification>
            <resources>
              <url protocol="http" preference="foobar">http://x/</url>
              <url preference="-5">ftp://y/</url>
              <url>rsync://z/</url>
              <url />
            </resources>
        </file></files></metalink>"#;
        let mut warnings = Vec::new();
        let mut cb = |t: WarningType, msg: String| -> LrResult<()> {
            warnings.push((t, msg));
            Ok(())
        };
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(bad.as_bytes()).unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        let ml = parse_file(f, "repomd.xml", Some(&mut cb)).unwrap();
        assert_eq!(ml.timestamp, 0);
        assert_eq!(ml.size, 0);
        assert_eq!(ml.hashes.len(), 1);
        assert_eq!(ml.hashes[0].value, "");
        assert_eq!(ml.urls.len(), 4);
        assert!(ml.urls.iter().all(|u| u.preference == 0));
        assert!(warnings.len() >= 2);
    }

    #[test]
    fn warning_callback_abort() {
        let mut cb = |_t: WarningType, _msg: String| -> LrResult<()> {
            Err(LrError::new(LrRc::CbInterrupted, "Parsing interrupted"))
        };
        let doc = r#"<metalink><files><file name="x"><weird/><resources/></file></files></metalink>"#;
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(doc.as_bytes()).unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        let err = parse_file(f, "x", Some(&mut cb)).unwrap_err();
        assert_eq!(err.code, LrRc::CbInterrupted);
    }
}
