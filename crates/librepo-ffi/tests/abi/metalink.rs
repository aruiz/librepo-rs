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

//! The metalink parser, and the metalink of a handle.

use std::ffi::{c_char, c_int, c_long, c_void};
use std::os::fd::AsRawFd;
use std::ptr::null_mut;

use crate::support::*;
use crate::sys::*;
use crate::types::*;

const DOMAIN: &str = "lr_metalink_error";

/// Keeps the kinds of the warnings, in a `Vec<c_int>`.
unsafe extern "C" fn keep_warning(
    kind: c_int,
    msg: *mut c_char,
    data: *mut c_void,
    _err: *mut *mut GError,
) -> c_int {
    assert!(!text(msg).unwrap().is_empty());
    (*data.cast::<Vec<c_int>>()).push(kind);
    LR_CB_RET_OK
}

const LR_CB_RET_OK: c_int = 0;

fn parse_with_warnings(xml: &str) -> Result<(Metalink, Vec<c_int>), Error> {
    let file = file_with(xml);
    let metalink = Metalink(unsafe { lr_metalink_init() });
    let mut warnings: Vec<c_int> = Vec::new();
    let data = (&raw mut warnings).cast();
    let name = c("repomd.xml");
    attempt(|err| unsafe {
        let fd = file.as_raw_fd();
        lr_metalink_parse_file(metalink.0, fd, name.as_ptr(), Some(keep_warning), data, err)
    })?;
    Ok((metalink, warnings))
}

fn parse(xml: &str) -> Result<Metalink, Error> {
    parse_with_warnings(xml).map(|(metalink, _)| metalink)
}

/// A document with these `file` elements.
fn document(files: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <metalink version=\"3.0\" xmlns=\"http://www.metalinker.org/\" type=\"dynamic\"\n\
         \x20 xmlns:mm0=\"http://fedorahosted.org/mirrormanager\">\n\
         <files>\n{files}</files>\n</metalink>\n"
    )
}

type Hash = (Option<String>, Option<String>);

unsafe fn hashes(list: *mut GSList) -> Vec<Hash> {
    let hash = |h: &LrMetalinkHash| (text(h.r#type), text(h.value));
    items::<LrMetalinkHash>(list).into_iter().map(hash).collect()
}

fn hash(kind: &str, value: &str) -> Hash {
    (Some(kind.to_string()), Some(value.to_string()))
}

#[derive(Debug, PartialEq)]
struct Url {
    protocol: Option<String>,
    kind: Option<String>,
    location: Option<String>,
    preference: i32,
    url: Option<String>,
}

fn urls(metalink: &Metalink) -> Vec<Url> {
    unsafe {
        let copy = |u: &LrMetalinkUrl| Url {
            protocol: text(u.protocol),
            kind: text(u.r#type),
            location: text(u.location),
            preference: u.preference,
            url: text(u.url),
        };
        items::<LrMetalinkUrl>((*metalink.0).urls).into_iter().map(copy).collect()
    }
}

fn url(protocol: &str, location: &str, preference: i32, url: &str) -> Url {
    Url {
        protocol: Some(protocol.to_string()),
        kind: Some(protocol.to_string()),
        location: Some(location.to_string()),
        preference,
        url: Some(url.to_string()),
    }
}

#[test]
fn init_and_free() {
    unsafe {
        let metalink = Metalink(lr_metalink_init());
        let m = &*metalink.0;
        assert!(m.filename.is_null() && m.hashes.is_null() && m.urls.is_null());
        assert!(m.alternates.is_null());
        assert_eq!((m.timestamp, m.size), (0, 0));
        lr_metalink_free(null_mut());
    }
}

#[test]
fn complete_file() {
    let locations = ["CZ", "BR", "JP", "ZA", "NZ"];
    let expected: Vec<Url> = (0..130)
        .map(|i| {
            let protocol = ["http", "https", "ftp", "rsync"][i % 4];
            let address = format!("{protocol}://m{i}.test/pub/repodata/repomd.xml");
            url(protocol, locations[i % 5], (100 - i % 101) as i32, &address)
        })
        .collect();
    let elements: String = expected
        .iter()
        .map(|u| {
            let (protocol, location) = (u.protocol.as_ref().unwrap(), u.location.as_ref().unwrap());
            let (preference, url) = (u.preference, u.url.as_ref().unwrap());
            format!(
                "<url protocol=\"{protocol}\" type=\"{protocol}\" location=\"{location}\" \
                 preference=\"{preference}\">{url}</url>\n"
            )
        })
        .collect();
    let kinds = ["md5", "sha1", "sha256", "sha512"];
    let checksums = [MD5, SHA1, SHA256, SHA512].map(|kind| glib_checksum(kind, b"index"));
    let verification: String = std::iter::zip(kinds, &checksums)
        .map(|(kind, value)| format!("<hash type=\"{kind}\">{value}</hash>"))
        .collect();
    let xml = document(&format!(
        "<file name=\"other.xml\"><size>1</size></file>\n\
         <file name=\"repomd.xml\">\n\
         <mm0:timestamp>1700000123</mm0:timestamp>\n<size>5121</size>\n\
         <verification>{verification}</verification>\n\
         <resources maxconnections=\"1\">\n{elements}</resources>\n</file>\n"
    ));

    let (metalink, warnings) = parse_with_warnings(&xml).unwrap();
    assert_eq!(warnings, []);
    unsafe {
        let m = &*metalink.0;
        assert_eq!(text(m.filename).as_deref(), Some("repomd.xml"));
        assert_eq!((m.timestamp, m.size), (1700000123, 5121));
        let expected: Vec<_> =
            std::iter::zip(kinds, &checksums).map(|(kind, value)| hash(kind, value)).collect();
        assert_eq!(hashes(m.hashes), expected);
        assert!(m.alternates.is_null());
    }
    assert_eq!(urls(&metalink), expected);
}

#[test]
fn optional_elements() {
    let one_url = "<resources><url>http://m.test/repomd.xml</url></resources>";
    let cases = [
        ("no details", format!("<file name=\"repomd.xml\">{one_url}</file>"), 1),
        ("nothing", "<file name=\"repomd.xml\"></file>".to_string(), 0),
        ("an empty element", "<file name=\"repomd.xml\"/>".to_string(), 0),
        (
            "empty lists",
            "<file name=\"repomd.xml\"><verification/><resources/></file>".to_string(),
            0,
        ),
    ];
    for (case, file, url_count) in cases {
        let (metalink, warnings) = parse_with_warnings(&document(&file)).unwrap();
        assert_eq!(warnings, [], "{case}");
        let m = unsafe { &*metalink.0 };
        assert_eq!(unsafe { text(m.filename) }.as_deref(), Some("repomd.xml"), "{case}");
        assert_eq!((m.timestamp, m.size), (0, 0), "{case}");
        assert!(m.hashes.is_null() && m.alternates.is_null(), "{case}");
        assert_eq!(urls(&metalink).len(), url_count, "{case}");
    }
}

#[test]
fn bad_values() {
    let xml = document(
        "<file name=\"repomd.xml\">\n\
         <mm0:timestamp>yesterday</mm0:timestamp>\n<size>large</size>\n\
         <verification><hash type=\"crc99\">c0ffee</hash><hash type=\"sha256\"></hash></verification>\n\
         <url protocol=\"http\">http://outside.test/repomd.xml</url>\n\
         <resources>\n\
         <url protocol=\"http\" type=\"http\" location=\"SK\" preference=\"high\">http://a.test/</url>\n\
         <url protocol=\"http\" type=\"http\" location=\"SK\" preference=\"-20\">http://b.test/</url>\n\
         <url protocol=\"http\" type=\"http\" location=\"SK\" preference=\"101\">http://d.test/</url>\n\
         <url>http://e.test/</url>\n\
         <url protocol=\"ftp\" type=\"ftp\" location=\"PL\" preference=\"55\"></url>\n\
         </resources>\n</file>\n",
    );
    let (metalink, warnings) = parse_with_warnings(&xml).unwrap();
    let m = unsafe { &*metalink.0 };
    assert_eq!((m.timestamp, m.size), (0, 0));
    assert_eq!(unsafe { hashes(m.hashes) }, [hash("crc99", "c0ffee"), hash("sha256", "")]);

    let urls = urls(&metalink);
    let addresses: Vec<_> = urls.iter().map(|u| u.url.as_deref().unwrap()).collect();
    let expected = ["http://a.test/", "http://b.test/", "http://d.test/", "http://e.test/", ""];
    assert_eq!(addresses, expected);
    for u in &urls {
        assert!((0..=100).contains(&u.preference), "{u:?}");
    }
    let without_attributes = &urls[3];
    assert_eq!(without_attributes.protocol, None);
    assert_eq!(without_attributes.kind, None);
    assert_eq!(without_attributes.location, None);
    assert_eq!(urls[4], url("ftp", "PL", 55, ""));

    let count = |kind| warnings.iter().filter(|&&warning| warning == kind).count();
    assert_eq!(count(LR_XML_WARNING_BADATTRVAL), 5, "timestamp, size, preferences: {warnings:?}");
    assert_eq!(count(LR_XML_WARNING_UNKNOWNTAG), 1, "url outside of resources: {warnings:?}");
}

#[test]
fn unusable_files() {
    let wrong_file = document("<file name=\"primary.xml\"><size>3</size></file>");
    for (case, xml) in [
        ("another file", wrong_file.as_str()),
        ("no file", &document("")),
        ("no files element", "<metalink version=\"3.0\"></metalink>"),
    ] {
        assert_error(parse(xml), DOMAIN, LRE_MLBAD, case);
    }
    let good = document("<file name=\"repomd.xml\"><size>3</size></file>");
    for (case, xml) in [
        ("cut short", &good[..good.len() - 20]),
        ("wrong end tag", &good.replace("</size>", "</siez>")),
        ("no XML", "metalink < files < file"),
    ] {
        let error = parse(xml).err().unwrap_or_else(|| panic!("{case}: no error"));
        assert_eq!(error.domain, DOMAIN, "{case}: {error:?}");
        assert!([LRE_MLXML, LRE_XMLPARSER].contains(&error.code), "{case}: {error:?}");
    }
}

#[test]
fn alternates() {
    let xml = document(
        "<file name=\"repomd.xml\">\n\
         <mm0:timestamp>3000</mm0:timestamp>\n<size>300</size>\n\
         <verification><hash type=\"sha256\">aa33</hash></verification>\n\
         <mm0:alternates>\n\
         <mm0:alternate>\n<mm0:timestamp>2000</mm0:timestamp>\n<size>200</size>\n\
         <verification><hash type=\"md5\">bb22</hash><hash type=\"sha256\">cc22</hash></verification>\n\
         </mm0:alternate>\n\
         <mm0:alternate>\n<mm0:timestamp>1000</mm0:timestamp>\n<size>100</size>\n\
         <verification><hash type=\"sha512\">dd11</hash></verification>\n</mm0:alternate>\n\
         </mm0:alternates>\n\
         <resources><url preference=\"9\">http://m.test/repomd.xml</url></resources>\n</file>\n",
    );
    let (metalink, warnings) = parse_with_warnings(&xml).unwrap();
    assert_eq!(warnings, []);
    unsafe {
        let m = &*metalink.0;
        assert_eq!((m.timestamp, m.size), (3000, 300));
        assert_eq!(hashes(m.hashes), [hash("sha256", "aa33")]);
        let alternates: Vec<_> = items::<LrMetalinkAlternate>(m.alternates)
            .into_iter()
            .map(|a| (a.timestamp, a.size, hashes(a.hashes)))
            .collect();
        assert_eq!(
            alternates,
            [
                (2000, 200, vec![hash("md5", "bb22"), hash("sha256", "cc22")]),
                (1000, 100, vec![hash("sha512", "dd11")]),
            ]
        );
    }
    assert_eq!(urls(&metalink).len(), 1);
}

#[test]
fn entities() {
    let metalink = parse(&document(
        "<file name=\"repomd.xml\"><resources>\
         <url location=\"A&amp;B\">http://m.test/?a=1&amp;b=2</url></resources></file>",
    ))
    .unwrap();
    let urls = urls(&metalink);
    assert_eq!(urls[0].url.as_deref(), Some("http://m.test/?a=1&b=2"));
    assert_eq!(urls[0].location.as_deref(), Some("A&B"));
}

/// The URLs of the handle's metalink after fetching it, without the common
/// ending.
fn fetch(handle: &Handle) -> Vec<String> {
    handle.perform(&LibraryResult::new()).unwrap();
    unsafe {
        let metalink = &*handle.get_pointer::<LrMetalink>(LRI_METALINK);
        assert_eq!(hashes(metalink.hashes), [hash("sha1", "abcd"), hash("sha256", "ef01")]);
        assert_eq!((metalink.timestamp, metalink.size), (77, 88));
        items::<LrMetalinkUrl>(metalink.urls)
            .into_iter()
            .map(|u| text(u.url).unwrap().strip_suffix("/repodata/repomd.xml").unwrap().to_string())
            .collect()
    }
}

#[test]
fn exclusion_options() {
    // Hosts with several URLs, and the words of a host in another's path.
    let all = [
        ("http://fast.alpha.test/pub", "DE"),
        ("https://fast.alpha.test/pub", "DE"),
        ("http://beta.test:8080/fast.alpha.test", "FR"),
        ("rsync://beta.test/mod", "FR"),
        ("http://gamma.example/de/fr", "US"),
    ];
    let elements: String = all
        .iter()
        .map(|(url, location)| {
            format!("<url location=\"{location}\">{url}/repodata/repomd.xml</url>\n")
        })
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mirrors.xml");
    let file = format!(
        "<file name=\"repomd.xml\"><mm0:timestamp>77</mm0:timestamp><size>88</size>\
         <verification><hash type=\"sha1\">abcd</hash><hash type=\"sha256\">ef01</hash>\
         </verification><resources>{elements}</resources></file>"
    );
    std::fs::write(&path, document(&file)).unwrap();

    let handle = Handle::new();
    handle.set_long(LRO_REPOTYPE, LR_YUMREPO as c_long).unwrap();
    handle.set_str(LRO_DESTDIR, Some(dir.path().to_str().unwrap())).unwrap();
    handle.set_str(LRO_METALINKURL, Some(&file_url(&path))).unwrap();
    handle.set_long(LRO_FETCHMIRRORS, 1).unwrap();

    // Domain, location, and which are left.
    let cases: [(Option<&str>, Option<&str>, &[usize]); 11] = [
        (None, None, &[0, 1, 2, 3, 4]),
        (Some(r"alpha\.test$"), None, &[2, 3, 4]),
        (Some("^BETA"), None, &[0, 1, 4]),
        (Some("8080|pub|http"), None, &[0, 1, 2, 3, 4]),
        (Some(r"\.test$"), None, &[4]),
        (Some(""), None, &[0, 1, 2, 3, 4]),
        (None, Some("^(de|us)$"), &[2, 3]),
        (None, Some("F"), &[0, 1, 4]),
        (None, Some("gamma"), &[0, 1, 2, 3, 4]),
        (Some("alpha"), Some("US"), &[2, 3]),
        (None, None, &[0, 1, 2, 3, 4]),
    ];
    for (domain, location, left) in cases {
        let case = format!("domain {domain:?}, location {location:?}");
        handle.set_str(LRO_METALINK_EXCLUDE_DOMAIN, domain).unwrap();
        handle.set_str(LRO_METALINK_EXCLUDE_LOCATION, location).unwrap();
        let expected: Vec<_> = left.iter().map(|&i| all[i].0).collect();
        assert_eq!(fetch(&handle), expected, "{case}");
        let mirrors = handle.get_list(LRI_MIRRORS).unwrap();
        assert_eq!(mirrors.len(), expected.len(), "{case}: {mirrors:?}");
    }

    // An expression that is refused changes nothing.
    handle.set_str(LRO_METALINK_EXCLUDE_DOMAIN, Some("alpha")).unwrap();
    handle.set_str(LRO_METALINK_EXCLUDE_LOCATION, Some("us")).unwrap();
    for option in [LRO_METALINK_EXCLUDE_DOMAIN, LRO_METALINK_EXCLUDE_LOCATION] {
        let result = handle.set_str(option, Some("(unclosed"));
        assert_error(result, "lr_handle_error", LRE_BADOPTARG, &format!("option {option}"));
        let without_error =
            unsafe { lr_handle_setopt()(handle.0, null_mut(), option, c("[z-a]").as_ptr()) };
        assert_eq!(without_error, FALSE, "option {option}");
    }
    assert_eq!(fetch(&handle), [all[2].0, all[3].0]);
}
