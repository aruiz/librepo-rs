// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// Alternatively, this file may be used under the terms of the GNU Lesser
// General Public License, version 2.1 or (at your option) any later
// version, see LICENSE.lgpl2.1.

//! Shared XML machinery used by the metalink and repomd parsers.
//!
//! Parsing is warning-driven and non-fatal by default: unknown tags and bad
//! values emit warnings (optionally delivered to a user callback which may
//! abort the parse) instead of failing; only structural errors (malformed
//! XML, missing mandatory elements) are fatal.
//!
//! [`parse_xml`] is the shared quick-xml event driver: it maintains the
//! open-element stack and depth counters and dispatches to the parser's
//! `on_start`/`on_end` handlers.

use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::rcodes::{LrError, LrResult, LrRc};

/// `LrXmlParserWarningType`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningType {
    UnknownTag,
    MissingAttr,
    UnknownVal,
    BadAttrVal,
    MissingVal,
}

/// A warning callback.  Returning `Err` aborts parsing with that error
/// (matching a user callback returning `LR_CB_RET_ERR`).
pub type WarningCb<'a> = dyn FnMut(WarningType, String) -> LrResult<()> + 'a;

/// Parse an integer with base auto-detection (base 0: `0x` hex, leading `0`
/// octal, else decimal), clamping on overflow.
///
/// Returns (value, fully_parsed).  Mirrors g_ascii_strtoll semantics
/// closely enough for repo metadata: a string with no digits at all
/// yields 0/unparsed.
pub fn strtoll_base0(s: &str) -> (i64, bool) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let mut radix = 10;
    if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] | 0x20) == b'x' {
        radix = 16;
        i += 2;
    } else if i < bytes.len() && bytes[i] == b'0' {
        radix = 8;
    }
    let start = i;
    let mut val: i64 = 0;
    let mut overflow = false;
    while i < bytes.len() {
        let d = match bytes[i] {
            b'0'..=b'9' => (bytes[i] - b'0') as i64,
            b'a'..=b'f' if radix == 16 => (bytes[i] - b'a' + 10) as i64,
            b'A'..=b'F' if radix == 16 => (bytes[i] - b'A' + 10) as i64,
            _ => break,
        };
        if d as u64 >= radix as u64 {
            break;
        }
        val = match val
            .checked_mul(radix)
            .and_then(|v| v.checked_add(d))
        {
            Some(v) => v,
            None => {
                overflow = true;
                i += 1;
                continue;
            }
        };
        i += 1;
    }
    let consumed_any = i > start;
    if overflow {
        val = if neg { i64::MIN } else { i64::MAX };
    } else if neg {
        val = -val;
    }
    // Fully parsed = at least one digit and only trailing whitespace after.
    let rest = &s[i..];
    let fully = consumed_any && rest.trim().is_empty();
    (val, fully)
}

/// Emit a warning through the optional callback; propagate abort errors.
pub fn warn(
    cb: &mut Option<&mut WarningCb>,
    type_: WarningType,
    msg: String,
) -> LrResult<()> {
    if let Some(cb) = cb {
        cb(type_, msg)?;
    }
    Ok(())
}

/// Parse an integer-typed element value (`strtoll_base0` plus the "bad
/// value" warning); used by the metalink/repomd end handlers.
pub(crate) fn parse_int_content(
    warningcb: &mut Option<&mut WarningCb>,
    label: &str,
    content: &str,
) -> LrResult<i64> {
    let (val, ok) = strtoll_base0(content);
    if !ok {
        warn(
            warningcb,
            WarningType::BadAttrVal,
            format!("Bad {} value \"{}\"", label, content),
        )?;
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Shared quick-xml driver
// ---------------------------------------------------------------------------

/// Slurp a whole XML file into a string (metalink/repomd files are small).
pub(crate) fn read_input(fd: std::fs::File) -> LrResult<String> {
    use std::io::Read;
    let mut input = String::new();
    std::io::BufReader::new(fd)
        .read_to_string(&mut input)
        .map_err(|e| LrError::new(LrRc::Io, format!("Error while reading xml: {}", e)))?;
    Ok(input)
}

/// 1-based line number of byte offset `pos` in `input`.
pub(crate) fn line_of(input: &str, pos: usize) -> usize {
    input.as_bytes()[..pos.min(input.len())]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

pub(crate) fn parse_error(input: &str, pos: usize, detail: &str) -> LrError {
    LrError::new(
        LrRc::XmlParser,
        format!("Parse error at line: {} ({})", line_of(input, pos), detail),
    )
}

/// Value of attribute `name` of element `e`, if present.
pub(crate) fn attr(e: &BytesStart, name: &str) -> Option<String> {
    e.attributes().find_map(|a| match a {
        Ok(a) if a.key.as_ref() == name.as_bytes() => {
            let raw = || String::from_utf8_lossy(&a.value).into_owned();
            Some(a.unescape_value().map_or_else(|_| raw(), |v| v.into_owned()))
        }
        _ => None,
    })
}

/// Bookkeeping contract between [`parse_xml`] and a parser's state.
pub(crate) trait XmlDocState {
    /// Enter a container element (Start): push its name, increase depth.
    fn enter(&mut self, name: String);
    /// Enter an empty element (Empty): push its name only.
    fn enter_empty(&mut self, name: String);
    /// Leave an element: pop its name; `end` also decreases depth.
    fn leave(&mut self, end: bool);
    /// Whether text/CData events should be captured right now.
    fn wants_content(&self) -> bool;
    /// Accumulate captured text/CData content.
    fn add_text(&mut self, text: &str);
    /// True when the document ended with elements still open.
    fn unclosed(&self) -> bool;
}

/// The shared event loop: dispatches quick-xml events to `on_start` /
/// `on_end` while maintaining the element stack in `st`.
///
/// `on_start` runs before the element is pushed onto the stack; `on_end`
/// runs while the element is still on the stack (so `cur()` inside the
/// handler is the element being closed).
pub(crate) fn parse_xml<S: XmlDocState>(
    input: &str,
    st: &mut S,
    warningcb: &mut Option<&mut WarningCb>,
    on_start: fn(&mut S, &BytesStart, &str, &mut Option<&mut WarningCb>) -> LrResult<()>,
    on_end: fn(&mut S, &str, &mut Option<&mut WarningCb>) -> LrResult<()>,
) -> LrResult<()> {
    let mut reader = Reader::from_str(input);
    reader.config_mut().check_end_names = true;

    loop {
        let event = reader
            .read_event()
            .map_err(|e| parse_error(input, reader.buffer_position() as usize, &e.to_string()))?;
        match event {
            Event::Start(ref e) => {
                let name = el_name(e.name());
                on_start(st, e, &name, warningcb)?;
                st.enter(name);
            }
            Event::Empty(ref e) => {
                let name = el_name(e.name());
                on_start(st, e, &name, warningcb)?;
                st.enter_empty(name.clone());
                on_end(st, &name, warningcb)?;
                st.leave(false);
            }
            Event::End(ref e) => {
                let name = el_name(e.name());
                on_end(st, &name, warningcb)?;
                st.leave(true);
            }
            Event::Text(ref t) => {
                if st.wants_content() {
                    let text = t.xml_content().map_err(|e| {
                        parse_error(input, reader.buffer_position() as usize, &e.to_string())
                    })?;
                    st.add_text(&text);
                }
            }
            Event::CData(ref t) => {
                if st.wants_content() {
                    st.add_text(&String::from_utf8_lossy(t.as_ref()));
                }
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_) => {}
            // `&amp;` and the like in text
            Event::GeneralRef(ref r) => {
                if st.wants_content() {
                    let unknown = || {
                        let name = String::from_utf8_lossy(r);
                        parse_error(input, reader.buffer_position() as usize, &format!("Unknown entity \"{name}\""))
                    };
                    match r.resolve_char_ref() {
                        Ok(Some(c)) => st.add_text(c.encode_utf8(&mut [0; 4])),
                        Ok(None) => {
                            let name = std::str::from_utf8(r).map_err(|_| unknown())?;
                            st.add_text(resolve_predefined_entity(name).ok_or_else(unknown)?);
                        }
                        Err(_) => return Err(unknown()),
                    }
                }
            }
        }
    }

    if st.unclosed() {
        return Err(parse_error(input, input.len(), "Unexpected end of XML document"));
    }
    Ok(())
}

fn el_name(name: quick_xml::name::QName<'_>) -> String {
    std::str::from_utf8(name.as_ref()).unwrap_or("").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtoll_base0_semantics() {
        assert_eq!(strtoll_base0("123"), (123, true));
        assert_eq!(strtoll_base0(" 42 "), (42, true));
        assert_eq!(strtoll_base0("-5"), (-5, true));
        assert_eq!(strtoll_base0("0x10"), (16, true));
        assert_eq!(strtoll_base0("010"), (8, true));
        assert_eq!(strtoll_base0("foo"), (0, false));
        assert_eq!(strtoll_base0("10foo"), (10, false));
        assert_eq!(strtoll_base0(""), (0, false));
        assert_eq!(
            strtoll_base0("99999999999999999999999"),
            (i64::MAX, true)
        );
    }
}
