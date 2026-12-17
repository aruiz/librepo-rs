// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Internal mirrorlist.

use crate::metalink::Metalink;
use crate::mirrorlist::Mirrorlist;
use crate::url_substitution::{url_substitute, LrVar};

/// `LrProtocol`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Protocol {
    Other = 0,
    File = 1,
    Http = 2,
    Ftp = 3,
    Rsync = 4,
}

/// The protocol of a URL.
pub fn detect_protocol(url: &str) -> Protocol {
    if url.starts_with("http://") || url.starts_with("https://") {
        return Protocol::Http;
    }
    if url.starts_with("ftp://") {
        return Protocol::Ftp;
    }
    if url.starts_with("file:/") {
        return Protocol::File;
    }
    if url.starts_with("rsync://") {
        return Protocol::Rsync;
    }
    Protocol::Other
}

/// `LrInternalMirror`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalMirror {
    pub url: String,
    pub preference: i32,
    pub protocol: Protocol,
}

fn new_mirror(url: &str, preference: i32, urlvars: &[LrVar]) -> InternalMirror {
    let url = url_substitute(url, urlvars);
    let protocol = detect_protocol(&url);
    InternalMirror {
        url,
        preference,
        protocol,
    }
}

/// Append one URL.
pub fn append_url(list: Vec<InternalMirror>, url: &str, urlvars: &[LrVar]) -> Vec<InternalMirror> {
    if url.is_empty() {
        return list;
    }
    let mut list = list;
    list.push(new_mirror(url, 100, urlvars));
    list
}

/// Append the URLs of a mirrorlist.
pub fn append_mirrorlist(
    mut list: Vec<InternalMirror>,
    mirrorlist: &Mirrorlist,
    urlvars: &[LrVar],
) -> Vec<InternalMirror> {
    for url in &mirrorlist.urls {
        if url.is_empty() {
            continue;
        }
        list.push(new_mirror(url, 100, urlvars));
    }
    list
}

/// Append the URLs of a metalink.
pub fn append_metalink(
    mut list: Vec<InternalMirror>,
    metalink: &Metalink,
    suffix: Option<&str>,
    urlvars: &[LrVar],
) -> Vec<InternalMirror> {
    let suffix_len = suffix.map(|s| s.len()).unwrap_or(0);
    for murl in &metalink.urls {
        if murl.url.is_empty() {
            continue;
        }
        let mut url: &str = &murl.url;
        if suffix_len > 0 && murl.url.len() >= suffix_len {
            if let Some(stripped) = murl.url.strip_suffix(suffix.unwrap()) {
                url = stripped;
            }
        }
        list.push(new_mirror(url, murl.preference, urlvars));
    }
    list
}

/// Append another internal mirrorlist.
pub fn append_lrmirrorlist(
    mut list: Vec<InternalMirror>,
    other: &[InternalMirror],
) -> Vec<InternalMirror> {
    for oth in other {
        if oth.url.is_empty() {
            continue;
        }
        list.push(new_mirror(&oth.url, oth.preference, &[]));
    }
    list
}

/// The nth mirror; panics when out of range.
pub fn nth<'a>(list: &'a [InternalMirror], nth: usize) -> Option<&'a InternalMirror> {
    list.get(nth)
}

/// The URL of the nth mirror.
pub fn nth_url(list: &[InternalMirror], idx: usize) -> Option<String> {
    nth(list, idx).map(|m| m.url.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect() {
        assert_eq!(detect_protocol("http://x"), Protocol::Http);
        assert_eq!(detect_protocol("https://x"), Protocol::Http);
        assert_eq!(detect_protocol("ftp://x"), Protocol::Ftp);
        assert_eq!(detect_protocol("file:///x"), Protocol::File);
        assert_eq!(detect_protocol("file://x"), Protocol::File);
        assert_eq!(detect_protocol("rsync://x"), Protocol::Rsync);
        assert_eq!(detect_protocol("gopher://x"), Protocol::Other);
        assert_eq!(detect_protocol("/local"), Protocol::Other);
    }

    #[test]
    fn append_and_nth() {
        let list = append_url(Vec::new(), "http://$foo/bar", &[LrVar {
            var: "foo".into(),
            val: "a".into(),
        }]);
        let list = append_url(list, "", &[]);
        assert_eq!(list.len(), 1);
        assert_eq!(nth_url(&list, 0).unwrap(), "http://a/bar");
        assert_eq!(nth(&list, 0).unwrap().preference, 100);
        assert_eq!(nth(&list, 0).unwrap().protocol, Protocol::Http);
        assert!(nth(&list, 1).is_none());
    }

    #[test]
    fn append_metalink_strips_suffix() {
        let ml = Metalink {
            urls: vec![
                crate::metalink::MetalinkUrl {
                    url: "http://m1/repodata/repomd.xml".into(),
                    preference: 90,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let list = append_metalink(Vec::new(), &ml, Some("/repodata/repomd.xml"), &[]);
        assert_eq!(list[0].url, "http://m1");
        assert_eq!(list[0].preference, 90);
    }
}
