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

//! repomd.xml parser.

use quick_xml::events::BytesStart;

use crate::rcodes::{LrError, LrResult, LrRc};
use crate::xmlparser::{
    attr, parse_int_content, parse_xml, read_input, warn, WarningCb, WarningType, XmlDocState,
};

/// `LrYumDistroTag`
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DistroTag {
    pub cpeid: Option<String>,
    pub tag: String,
}

/// `LrYumRepoMdRecord`
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RepoMdRecord {
    pub type_: String,
    pub location_href: Option<String>,
    pub location_base: Option<String>,
    pub checksum: Option<String>,
    pub checksum_type: Option<String>,
    pub checksum_open: Option<String>,
    pub checksum_open_type: Option<String>,
    pub header_checksum: Option<String>,
    pub header_checksum_type: Option<String>,
    pub timestamp: i64,
    pub size: i64,
    pub size_open: i64,
    pub size_header: i64,
    pub db_version: i32,
}

/// `LrYumRepoMd`
#[derive(Debug, Default, Clone)]
pub struct RepoMd {
    pub revision: Option<String>,
    pub repoid: Option<String>,
    pub repoid_type: Option<String>,
    pub repo_tags: Vec<String>,
    pub content_tags: Vec<String>,
    pub distro_tags: Vec<DistroTag>,
    pub records: Vec<RepoMdRecord>,
}

impl RepoMd {
    /// `lr_yum_repomd_get_record`: first record whose type matches.
    pub fn get_record(&self, type_: &str) -> Option<&RepoMdRecord> {
        self.records.iter().find(|r| r.type_ == type_)
    }

    /// `lr_yum_repomd_get_highest_timestamp`: max record timestamp;
    /// error when there are no records.
    pub fn highest_timestamp(&self) -> LrResult<i64> {
        if self.records.is_empty() {
            return Err(LrError::new(
                LrRc::Repomd,
                "repomd.xml has no records",
            ));
        }
        Ok(self.records.iter().map(|r| r.timestamp).max().unwrap())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum ContentTarget {
    None,
    Revision,
    RepoId,
    RepoTag,
    ContentTag,
    DistroTag,
    Checksum,
    OpenChecksum,
    HeaderChecksum,
    Timestamp,
    Size,
    OpenSize,
    HeaderSize,
    DbVersion,
}

struct State {
    /// The repomd being built (taken by `parse_file` on success).
    repomd: RepoMd,
    stack: Vec<String>,
    depth: usize,
    saw_repomd: bool,
    ignore_depth: usize,
    in_data: bool,
    record: RepoMdRecord,
    content: ContentTarget,
    content_buf: String,
}

impl State {
    fn cur(&self) -> &str {
        self.stack.last().map(|s| s.as_str()).unwrap_or("")
    }
}

impl XmlDocState for State {
    fn enter(&mut self, name: String) {
        self.depth += 1;
        self.stack.push(name);
    }
    fn enter_empty(&mut self, name: String) {
        self.stack.push(name);
    }
    fn leave(&mut self, end: bool) {
        self.stack.pop();
        if end {
            self.depth = self.depth.saturating_sub(1);
        }
    }
    fn wants_content(&self) -> bool {
        self.content != ContentTarget::None && self.ignore_depth == 0
    }
    fn add_text(&mut self, text: &str) {
        self.content_buf.push_str(text);
    }
    fn unclosed(&self) -> bool {
        self.depth != 0 || !self.stack.is_empty()
    }
}

/// Implements `lr_yum_repomd_parse_file`.
pub fn parse_file(
    fd: std::fs::File,
    mut warningcb: Option<&mut WarningCb>,
) -> LrResult<RepoMd> {
    let input = read_input(fd)?;

    let mut st = State {
        repomd: RepoMd::default(),
        stack: Vec::new(),
        depth: 0,
        saw_repomd: false,
        ignore_depth: 0,
        in_data: false,
        record: RepoMdRecord::default(),
        content: ContentTarget::None,
        content_buf: String::new(),
    };

    parse_xml(&input, &mut st, &mut warningcb, handle_start, handle_end)?;

    if !st.saw_repomd {
        return Err(LrError::new(
            LrRc::RepomdXml,
            "Element <repomd> was not found - Bad repomd file",
        ));
    }

    Ok(st.repomd)
}

fn handle_start(
    st: &mut State,
    e: &BytesStart,
    name: &str,
    warningcb: &mut Option<&mut WarningCb>,
) -> LrResult<()> {
    if st.ignore_depth > 0 {
        st.ignore_depth += 1;
        return Ok(());
    }

    match (st.depth, st.cur(), name) {
        (0, _, "repomd") => st.saw_repomd = true,
        (1, "repomd", "revision") => st.content = ContentTarget::Revision,
        (1, "repomd", "repoid") => {
            if let Some(t) = attr(e, "type") {
                st.repomd.repoid_type = Some(t);
            }
            st.content = ContentTarget::RepoId;
        }
        (1, "repomd", "tags") => {}
        (1, "repomd", "data") => {
            st.in_data = true;
            st.record = RepoMdRecord::default();
            match attr(e, "type") {
                Some(t) => st.record.type_ = t,
                None => {
                    warn(
                        warningcb,
                        WarningType::MissingAttr,
                        "Missing attribute \"type\" of data element".to_string(),
                    )?;
                    st.record.type_ = "unknown".to_string();
                }
            }
        }
        (2, "tags", "repo") => st.content = ContentTarget::RepoTag,
        (2, "tags", "content") => st.content = ContentTarget::ContentTag,
        (2, "tags", "distro") => {
            let cpeid = attr(e, "cpeid").filter(|c| !c.is_empty());
            st.repomd.distro_tags.push(DistroTag {
                cpeid,
                tag: String::new(),
            });
            st.content = ContentTarget::DistroTag;
        }
        (2, "data", "location") => {
            match attr(e, "href") {
                Some(href) => st.record.location_href = Some(href),
                None => {
                    warn(
                        warningcb,
                        WarningType::MissingAttr,
                        "Missing attribute \"href\" of location element".to_string(),
                    )?;
                }
            }
            if let Some(base) = attr(e, "xml:base") {
                st.record.location_base = Some(base);
            }
        }
        (2, "data", "checksum" | "open-checksum" | "header-checksum") => {
            let (target, type_slot) = match name {
                "checksum" => (ContentTarget::Checksum, 0),
                "open-checksum" => (ContentTarget::OpenChecksum, 1),
                _ => (ContentTarget::HeaderChecksum, 2),
            };
            match attr(e, "type") {
                Some(t) => match type_slot {
                    0 => st.record.checksum_type = Some(t),
                    1 => st.record.checksum_open_type = Some(t),
                    _ => st.record.header_checksum_type = Some(t),
                },
                None => {
                    warn(
                        warningcb,
                        WarningType::MissingAttr,
                        format!("Missing attribute \"type\" of {} element", name),
                    )?;
                }
            }
            st.content = target;
        }
        (2, "data", "timestamp") => st.content = ContentTarget::Timestamp,
        (2, "data", "size") => st.content = ContentTarget::Size,
        (2, "data", "open-size") => st.content = ContentTarget::OpenSize,
        (2, "data", "header-size") => st.content = ContentTarget::HeaderSize,
        (2, "data", "database_version") => st.content = ContentTarget::DbVersion,
        _ => {
            warn(
                warningcb,
                WarningType::UnknownTag,
                format!("Unknown tag \"{}\"", name),
            )?;
            st.ignore_depth = 1;
        }
    }
    Ok(())
}

fn handle_end(
    st: &mut State,
    name: &str,
    warningcb: &mut Option<&mut WarningCb>,
) -> LrResult<()> {
    if st.ignore_depth > 0 {
        st.ignore_depth -= 1;
        return Ok(());
    }

    let content = std::mem::take(&mut st.content_buf);
    match st.content {
        ContentTarget::Revision => {
            if content.is_empty() {
                warn(
                    warningcb,
                    WarningType::MissingVal,
                    "Missing revision value".to_string(),
                )?;
            } else {
                st.repomd.revision = Some(content);
            }
        }
        ContentTarget::RepoId => st.repomd.repoid = Some(content),
        ContentTarget::RepoTag => st.repomd.repo_tags.push(content),
        ContentTarget::ContentTag => st.repomd.content_tags.push(content),
        ContentTarget::DistroTag => {
            if let Some(d) = st.repomd.distro_tags.last_mut() {
                d.tag = content;
            }
        }
        ContentTarget::Checksum => {
            // Value stored even when the type attribute was missing.
            st.record.checksum = Some(content);
        }
        ContentTarget::OpenChecksum => {
            st.record.checksum_open = Some(content);
        }
        ContentTarget::HeaderChecksum => {
            st.record.header_checksum = Some(content);
        }
        ContentTarget::Timestamp => {
            st.record.timestamp = parse_int_content(warningcb, "timestamp", &content)?;
        }
        ContentTarget::Size => {
            st.record.size = parse_int_content(warningcb, "size", &content)?;
        }
        ContentTarget::OpenSize => {
            st.record.size_open = parse_int_content(warningcb, "open-size", &content)?;
        }
        ContentTarget::HeaderSize => {
            st.record.size_header = parse_int_content(warningcb, "header-size", &content)?;
        }
        ContentTarget::DbVersion => {
            st.record.db_version =
                parse_int_content(warningcb, "database_version", &content)? as i32;
        }
        ContentTarget::None => {}
    }
    st.content = ContentTarget::None;
    st.content_buf.clear();

    if st.in_data && name == "data" && st.depth == 2 {
        st.repomd.records.push(std::mem::take(&mut st.record));
        st.in_data = false;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, Write};

    fn parse_str(content: &str) -> LrResult<RepoMd> {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        parse_file(f, None)
    }

    #[test]
    fn describes_the_files_of_a_repository() {
        let repo = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data/basic");
        let f = std::fs::File::open(format!("{repo}/repodata/repomd.xml")).unwrap();
        let repomd = parse_file(f, None).unwrap();
        assert_eq!(repomd.revision.as_deref(), Some("1721310600"));
        let types: Vec<_> = repomd.records.iter().map(|r| r.type_.as_str()).collect();
        assert_eq!(types, ["primary", "filelists", "other", "primary_db", "filelists_db", "other_db"]);

        let rec = repomd.get_record("primary").unwrap();
        let href = rec.location_href.as_deref().unwrap();
        let primary = std::fs::read(format!("{repo}/{href}")).unwrap();
        let checksum = librepo_zchunk::to_hex(&librepo_zchunk::HashType::Sha256.digest(&primary));
        assert_eq!(href, format!("repodata/{checksum}-primary.xml.gz"));
        assert_eq!(rec.checksum_type.as_deref(), Some("sha256"));
        assert_eq!(rec.checksum.as_deref(), Some(checksum.as_str()));
        assert_eq!(rec.size, primary.len() as i64);
        // gzip files end with their uncompressed size
        let open_size = u32::from_le_bytes(*primary.last_chunk().unwrap());
        assert_eq!(rec.size_open, i64::from(open_size));
        assert_eq!(rec.db_version, 0);

        assert_eq!(repomd.get_record("primary_db").unwrap().db_version, 10);
        assert!(repomd.get_record("foo").is_none());
        // filelists_db is the newest record, neither the first nor the last.
        assert_eq!(repomd.highest_timestamp().unwrap(), 1721310607);
    }

    #[test]
    fn missing_repomd_root() {
        let err = parse_str("<foo></foo>").unwrap_err();
        assert_eq!(err.code, LrRc::RepomdXml);
        assert!(err.msg.contains("<repomd>"));
    }

    #[test]
    fn malformed() {
        let err = parse_str("<repomd><data type=\"x\">").unwrap_err();
        assert_eq!(err.code, LrRc::XmlParser);
    }

    #[test]
    fn data_without_type_warns_and_uses_unknown() {
        let mut warnings = Vec::new();
        let mut cb = |t: WarningType, m: String| -> LrResult<()> {
            warnings.push((t, m));
            Ok(())
        };
        let doc = "<repomd><data><checksum type=\"sha256\">abc</checksum></data></repomd>";
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(doc.as_bytes()).unwrap();
        f.seek(std::io::SeekFrom::Start(0)).unwrap();
        let repomd = parse_file(f, Some(&mut cb)).unwrap();
        assert_eq!(repomd.records.len(), 1);
        assert_eq!(repomd.records[0].type_, "unknown");
        assert_eq!(repomd.records[0].checksum.as_deref(), Some("abc"));
        assert!(!warnings.is_empty());
    }

    #[test]
    fn highest_timestamp_no_records() {
        let repomd = parse_str("<repomd></repomd>").unwrap();
        assert_eq!(
            repomd.highest_timestamp().unwrap_err().code,
            LrRc::Repomd
        );
    }

    #[test]
    fn distro_and_tags() {
        let doc = r#"<repomd>
            <tags>
              <repo>fedora</repo>
              <content>rhel</content>
              <distro cpeid="cpe:/o:fedoraproject:fedora:17">Fedora</distro>
            </tags>
        </repomd>"#;
        let repomd = parse_str(doc).unwrap();
        assert_eq!(repomd.repo_tags, vec!["fedora"]);
        assert_eq!(repomd.content_tags, vec!["rhel"]);
        assert_eq!(repomd.distro_tags.len(), 1);
        assert_eq!(repomd.distro_tags[0].cpeid.as_deref(), Some("cpe:/o:fedoraproject:fedora:17"));
        assert_eq!(repomd.distro_tags[0].tag, "Fedora");
    }
}
