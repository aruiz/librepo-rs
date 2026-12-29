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

//! The internal list of mirrors that a handle downloads from.

use std::ptr::{null, null_mut};

use crate::support::*;
use crate::sys::*;
use crate::types::*;

type Mirror = (String, i32, i32);

fn mirror(url: &str, preference: i32, protocol: i32) -> Mirror {
    (url.to_string(), preference, protocol)
}

fn mirrors(list: &InternalMirrors) -> Vec<Mirror> {
    let mirrors = unsafe { items::<LrInternalMirror>(list.0) };
    let copy = |m: &LrInternalMirror| (unsafe { text(m.url) }.unwrap(), m.preference, m.protocol);
    mirrors.into_iter().map(copy).collect()
}

impl InternalMirrors {
    fn new(urls: &[&str]) -> InternalMirrors {
        let mut list = InternalMirrors(null_mut());
        for url in urls {
            list.0 = unsafe { lr_lrmirrorlist_append_url(list.0, c(url).as_ptr(), null_mut()) };
        }
        list
    }
}

#[test]
fn append_url() {
    let vars = UrlVars::new(&[("scheme", "https"), ("dir", "stable")]);
    let mut list = InternalMirrors(null_mut());
    for url in [
        Some("http://one.test/$dir/"),
        None,
        Some(""),
        Some("$scheme://two.test/${dir}/$other"),
        Some("file:///srv/repo"),
    ] {
        list.0 =
            unsafe { lr_lrmirrorlist_append_url(list.0, OptStr::new(url).as_ptr(), vars.0) };
    }
    assert_eq!(
        mirrors(&list),
        [
            mirror("http://one.test/stable/", 100, PROTOCOL_HTTP),
            mirror("https://two.test/stable/$other", 100, PROTOCOL_HTTP),
            mirror("file:///srv/repo", 100, PROTOCOL_FILE),
        ]
    );
}

#[test]
fn append_mirrorlist() {
    let urls = [c("ftp://a.test/$v"), c("rsync://b.test/"), c("https://d.test/"), c("gopher://e.test/")];
    let elements = List::new(&urls.each_ref().map(|url| url.as_ptr().cast_mut()));
    let mut source = LrMirrorlist { urls: elements.0 };
    let vars = UrlVars::new(&[("v", "1")]);

    let mut list = InternalMirrors::new(&["http://first.test/"]);
    let before = list.0;
    list.0 = unsafe { lr_lrmirrorlist_append_mirrorlist(list.0, null_mut(), vars.0) };
    assert_eq!(list.0, before);
    assert_eq!(mirrors(&list).len(), 1);

    list.0 = unsafe { lr_lrmirrorlist_append_mirrorlist(list.0, &mut source, vars.0) };
    assert_eq!(
        mirrors(&list),
        [
            mirror("http://first.test/", 100, PROTOCOL_HTTP),
            mirror("ftp://a.test/1", 100, PROTOCOL_FTP),
            mirror("rsync://b.test/", 100, PROTOCOL_RSYNC),
            mirror("https://d.test/", 100, PROTOCOL_HTTP),
            mirror("gopher://e.test/", 100, PROTOCOL_OTHER),
        ]
    );
}

#[test]
fn append_metalink() {
    let locations = [
        (Some("http://a.test/tree/repodata/repomd.xml"), 90),
        (None, 80),
        (Some(""), 70),
        (Some("ftp://b.test/$v/repodata/repomd.xml"), 100),
        (Some("http://d.test/repodata/repomd.xml.old"), 1),
        (Some("x.xml"), 0),
    ]
    .map(|(url, preference)| (OptStr::new(url), preference));
    let mut urls = locations.each_ref().map(|(url, preference)| LrMetalinkUrl {
        protocol: null_mut(),
        r#type: null_mut(),
        location: null_mut(),
        preference: *preference,
        url: url.as_ptr().cast_mut(),
    });
    let elements = List::new(&urls.each_mut().map(|url| url as *mut LrMetalinkUrl));
    let mut metalink = LrMetalink {
        filename: null_mut(),
        timestamp: 0,
        size: 0,
        hashes: null_mut(),
        urls: elements.0,
        alternates: null_mut(),
    };
    let vars = UrlVars::new(&[("v", "2")]);

    let mut list = InternalMirrors::new(&["file:///srv/first"]);
    list.0 = unsafe {
        let suffix = c("repodata/repomd.xml");
        lr_lrmirrorlist_append_metalink(list.0, &mut metalink, suffix.as_ptr(), vars.0)
    };
    let expected = [
        mirror("file:///srv/first", 100, PROTOCOL_FILE),
        mirror("http://a.test/tree/", 90, PROTOCOL_HTTP),
        mirror("ftp://b.test/2/", 100, PROTOCOL_FTP),
        mirror("http://d.test/repodata/repomd.xml.old", 1, PROTOCOL_HTTP),
        mirror("x.xml", 0, PROTOCOL_OTHER),
    ];
    assert_eq!(mirrors(&list), expected);

    let without_suffix = unsafe {
        InternalMirrors(lr_lrmirrorlist_append_metalink(null_mut(), &mut metalink, null(), vars.0))
    };
    assert_eq!(mirrors(&without_suffix)[0].0, "http://a.test/tree/repodata/repomd.xml");

    list.0 = unsafe { lr_lrmirrorlist_append_metalink(list.0, null_mut(), null(), vars.0) };
    assert_eq!(mirrors(&list), expected, "after a NULL metalink");
}

#[test]
fn append_lrmirrorlist() {
    let source = InternalMirrors::new(&["http://b.test/", "file:///srv/c"]);
    unsafe { (*lr_lrmirrorlist_nth(source.0, 0)).preference = 37 };
    let mut list = InternalMirrors::new(&["ftp://a.test/"]);

    list.0 = unsafe { lr_lrmirrorlist_append_lrmirrorlist(list.0, null_mut()) };
    assert_eq!(mirrors(&list).len(), 1);

    list.0 = unsafe { lr_lrmirrorlist_append_lrmirrorlist(list.0, source.0) };
    let copied = [mirror("http://b.test/", 37, PROTOCOL_HTTP), mirror("file:///srv/c", 100, PROTOCOL_FILE)];
    assert_eq!(mirrors(&source), copied, "the source changed");
    unsafe {
        let (copy, original) = (lr_lrmirrorlist_nth(list.0, 1), lr_lrmirrorlist_nth(source.0, 0));
        assert_ne!(copy, original);
        assert_ne!((*copy).url, (*original).url);
    }
    drop(source);
    assert_eq!(mirrors(&list)[0], mirror("ftp://a.test/", 100, PROTOCOL_FTP));
    assert_eq!(mirrors(&list)[1..], copied);
}

#[test]
fn nth() {
    let urls = ["http://a.test/", "http://b.test/", "http://d.test/"];
    let list = InternalMirrors::new(&urls);
    unsafe {
        for (i, expected) in urls.iter().enumerate() {
            let element = lr_lrmirrorlist_nth(list.0, i as u32);
            assert_eq!(text((*element).url).as_deref(), Some(*expected));
            let url = take_text(lr_lrmirrorlist_nth_url(list.0, i as u32));
            assert_eq!(url.as_deref(), Some(*expected));
        }
        for (list, i) in [(list.0, 3), (list.0, 1000), (null_mut(), 0)] {
            assert!(lr_lrmirrorlist_nth(list, i).is_null(), "element {i}");
            assert!(lr_lrmirrorlist_nth_url(list, i).is_null(), "URL {i}");
        }
    }
}
