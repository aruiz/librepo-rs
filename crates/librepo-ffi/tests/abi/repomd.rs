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

//! The repomd.xml parser.

use std::os::fd::AsRawFd;
use std::ptr::null_mut;

use crate::support::*;
use crate::sys::*;
use crate::types::*;

fn parse(xml: &str) -> Result<RepoMd, Error> {
    let file = file_with(xml);
    let repomd = RepoMd(unsafe { lr_yum_repomd_init() });
    attempt(|err| unsafe {
        lr_yum_repomd_parse_file(repomd.0, file.as_raw_fd(), None, null_mut(), err)
    })?;
    Ok(repomd)
}

fn document(content: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <repomd xmlns=\"http://linux.duke.edu/metadata/repo\" \
         xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\">\n{content}</repomd>\n"
    )
}

/// What a record should have, or has.
#[derive(Debug, Default, PartialEq)]
struct Record {
    kind: Option<String>,
    location_href: Option<String>,
    location_base: Option<String>,
    checksum: Option<String>,
    checksum_type: Option<String>,
    checksum_open: Option<String>,
    checksum_open_type: Option<String>,
    header_checksum: Option<String>,
    header_checksum_type: Option<String>,
    timestamp: i64,
    size: i64,
    size_open: i64,
    size_header: i64,
    db_version: i32,
}

impl Record {
    unsafe fn copy(r: &LrYumRepoMdRecord) -> Record {
        Record {
            kind: text(r.r#type),
            location_href: text(r.location_href),
            location_base: text(r.location_base),
            checksum: text(r.checksum),
            checksum_type: text(r.checksum_type),
            checksum_open: text(r.checksum_open),
            checksum_open_type: text(r.checksum_open_type),
            header_checksum: text(r.header_checksum),
            header_checksum_type: text(r.header_checksum_type),
            timestamp: r.timestamp,
            size: r.size,
            size_open: r.size_open,
            size_header: r.size_header,
            db_version: r.db_version,
        }
    }

    fn xml(&self) -> String {
        let get = |value: &Option<String>| value.clone().unwrap();
        let mut xml = format!("<data type=\"{}\">\n", get(&self.kind));
        for (name, kind, value) in [
            ("checksum", &self.checksum_type, &self.checksum),
            ("open-checksum", &self.checksum_open_type, &self.checksum_open),
            ("header-checksum", &self.header_checksum_type, &self.header_checksum),
        ] {
            if let (Some(kind), Some(value)) = (kind, value) {
                xml += &format!("  <{name} type=\"{kind}\">{value}</{name}>\n");
            }
        }
        let base = self.location_base.as_ref().map(|base| format!(" xml:base=\"{base}\""));
        let href = get(&self.location_href);
        xml += &format!("  <location{} href=\"{href}\"/>\n", base.unwrap_or_default());
        for (name, value) in [
            ("timestamp", self.timestamp),
            ("size", self.size),
            ("open-size", self.size_open),
            ("header-size", self.size_header),
            ("database_version", self.db_version.into()),
        ] {
            if value != 0 {
                xml += &format!("  <{name}>{value}</{name}>\n");
            }
        }
        xml + "</data>\n"
    }
}

const KINDS: [&str; 12] = [
    "primary", "filelists", "other", "primary_db", "filelists_db", "other_db", "group",
    "group_gz", "updateinfo", "prestodelta", "modules", "productid",
];

/// The record of a kind, different from all others in every field.
fn record(i: usize) -> Record {
    let kind = KINDS[i];
    let checksum = |what: &str| Some(glib_checksum(SHA256, format!("{kind} {what}").as_bytes()));
    let n = i as i64;
    Record {
        kind: Some(kind.to_string()),
        location_href: Some(format!("repodata/{n:02}-{kind}.gz")),
        location_base: (i == 3).then(|| "http://elsewhere.test/base/".to_string()),
        checksum: checksum("packed"),
        checksum_type: Some(if i % 2 == 0 { "sha256" } else { "sha" }.to_string()),
        checksum_open: checksum("open"),
        checksum_open_type: Some("sha512".to_string()),
        timestamp: 1_690_000_000 + n,
        size: 5_000_000_000 + n,
        size_open: 70_000_000_000 + n,
        db_version: if kind.ends_with("_db") { 10 } else { 0 },
        ..Record::default()
    }
}

#[test]
fn records_and_tags() {
    let records: Vec<Record> = (0..KINDS.len()).map(record).collect();
    let xml = document(&format!(
        "<revision>r-2024.1</revision>\n<repoid type=\"sha256\">1d5</repoid>\n\
         <tags>\n<content>binary</content>\n<content>debug</content>\n\
         <repo>weekly</repo>\n<repo>signed</repo>\n<repo>slow</repo>\n\
         <distro cpeid=\"cpe:/o:example:os:7\">Example 7</distro>\n<distro>Sample</distro>\n\
         </tags>\n{}",
        records.iter().map(Record::xml).collect::<String>()
    ));
    let repomd = parse(&xml).unwrap();
    unsafe {
        let r = &*repomd.0;
        assert_eq!(text(r.revision).as_deref(), Some("r-2024.1"));
        assert_eq!(text(r.repoid).as_deref(), Some("1d5"));
        assert_eq!(text(r.repoid_type).as_deref(), Some("sha256"));
        assert_eq!(string_items(r.content_tags), ["binary", "debug"]);
        assert_eq!(string_items(r.repo_tags), ["weekly", "signed", "slow"]);
        let distros: Vec<_> = items::<LrYumDistroTag>(r.distro_tags)
            .into_iter()
            .map(|d| (text(d.cpeid), text(d.tag).unwrap()))
            .collect();
        let cpe = Some("cpe:/o:example:os:7".to_string());
        assert_eq!(distros, [(cpe, "Example 7".to_string()), (None, "Sample".to_string())]);

        let list = items::<LrYumRepoMdRecord>(r.records);
        assert_eq!(list.into_iter().map(|r| Record::copy(r)).collect::<Vec<_>>(), records);

        let get = |kind: &str| lr_yum_repomd_get_record(repomd.0, c(kind).as_ptr()).as_ref();
        for expected in &records {
            let kind = expected.kind.as_deref().unwrap();
            let found = get(kind).unwrap_or_else(|| panic!("no record {kind}"));
            assert_eq!(Record::copy(found), *expected);
        }
        for unknown in ["", "prim", "primary_zck", "Primary"] {
            assert!(get(unknown).is_none(), "{unknown:?}");
        }
    }
}

#[test]
fn zchunk_fields() {
    let zchunk = Record {
        kind: Some("primary_zck".to_string()),
        location_href: Some("repodata/primary.xml.zck".to_string()),
        header_checksum: Some(glib_checksum(SHA256, b"header")),
        header_checksum_type: Some("sha256".to_string()),
        size_header: 4321,
        ..record(0)
    };
    let repomd = parse(&document(&(record(0).xml() + &zchunk.xml()))).unwrap();
    unsafe {
        let find = |kind| Record::copy(&*lr_yum_repomd_get_record(repomd.0, c(kind).as_ptr()));
        assert_eq!(find("primary_zck"), zchunk);
        assert_eq!(find("primary"), record(0), "without zchunk fields");
    }
}

#[test]
fn unusable_files() {
    for (case, xml) in [
        ("another document", "<metalink></metalink>"),
        ("cut short", "<repomd><revision>1</revision>"),
        ("empty", ""),
    ] {
        let error = parse(xml).err().unwrap_or_else(|| panic!("{case}: no error"));
        assert_eq!(error.domain, "lr_repomd_error", "{case}");
    }
}
