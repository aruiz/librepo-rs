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

//! Lists of mirrors.

use std::os::fd::AsRawFd;
use std::ptr::null_mut;

use crate::support::*;
use crate::sys::*;

fn parse(content: &str) -> Vec<String> {
    let file = file_with(content);
    unsafe {
        let list = Mirrorlist(lr_mirrorlist_init());
        attempt(|err| lr_mirrorlist_parse_file(list.0, file.as_raw_fd(), err))
            .unwrap_or_else(|e| panic!("{content:?}: {e:?}"));
        string_items((*list.0).urls)
    }
}

#[test]
fn init_and_free() {
    unsafe {
        let list = Mirrorlist(lr_mirrorlist_init());
        assert!((*list.0).urls.is_null());
        lr_mirrorlist_free(null_mut());
    }
}

#[test]
fn urls_in_order() {
    let content = "# Generated for the tests\n\
                   http://one.test/repo/\n\
                   \n\
                   \t https://two.test/repo?arch=x \t\r\n\
                   \x20\x20\n\
                   \x20\x20# http://not.test/this/\n\
                   #http://nor.test/this/\n\
                   ftp://three.test/pub/#fragment\n\
                   file:///srv/four\n\
                   rsync://five.test/last";
    let expected = [
        "http://one.test/repo/",
        "https://two.test/repo?arch=x",
        "ftp://three.test/pub/#fragment",
        "file:///srv/four",
        "rsync://five.test/last",
    ];
    assert_eq!(parse(content), expected);
}

#[test]
fn no_urls() {
    for content in ["", "\n", "\n\n \n\t", "# nothing\n  # here\n", "# no newline"] {
        assert_eq!(parse(content), [""; 0], "{content:?}");
    }
}
