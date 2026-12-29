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

//! Memory, temporary files, paths and URLs.

use std::ffi::c_char;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use crate::support::*;
use crate::sys::*;

#[test]
fn malloc0_zeroes() {
    for length in [1, 24, 100_000] {
        unsafe {
            let memory = lr_malloc0(length).cast::<u8>();
            let bytes = std::slice::from_raw_parts_mut(memory, length);
            assert!(bytes.iter().all(|&byte| byte == 0), "{length} bytes");
            bytes.fill(0xff);
            lr_free(memory.cast());
        }
    }
    unsafe { lr_free(null_mut()) };
}

#[test]
fn temporary_file() {
    let fd = unsafe { lr_gettmpfile() };
    assert!(fd >= 0);
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(b"scratch").unwrap();
    file.rewind().unwrap();
    let mut content = String::new();
    file.read_to_string(&mut content).unwrap();
    assert_eq!(content, "scratch");
}

#[test]
fn temporary_directory() {
    unsafe {
        let first = PathBuf::from(take_text(lr_gettmpdir()).unwrap());
        let second = PathBuf::from(take_text(lr_gettmpdir()).unwrap());
        assert!(first.is_dir() && second.is_dir());
        assert_ne!(first, second);
        for dir in [first, second] {
            std::fs::remove_dir(dir).unwrap();
        }
    }
}

#[test]
fn remove_dir_takes_everything_with_it() {
    let outside = tempfile::tempdir().unwrap();
    let kept = outside.path().join("kept");
    std::fs::write(&kept, "x").unwrap();

    let parent = tempfile::tempdir().unwrap();
    let dir = parent.path().join("tree");
    std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
    std::fs::create_dir(dir.join("empty")).unwrap();
    std::fs::write(dir.join("a/b/c/file"), "x").unwrap();
    std::fs::write(dir.join(".hidden"), "x").unwrap();
    std::os::unix::fs::symlink(outside.path(), dir.join("link")).unwrap();

    let path = c_path(&dir);
    assert_eq!(unsafe { lr_remove_dir(path.as_ptr()) }, 0);
    assert!(!dir.exists());
    assert!(kept.exists(), "followed a symbolic link");
    assert_ne!(unsafe { lr_remove_dir(path.as_ptr()) }, 0, "there is nothing to remove");
}

#[test]
fn pathconcat() {
    let cases: &[(&[&str], &str)] = &[
        (&[""], ""),
        (&["one"], "one"),
        (&["one", "two", "three"], "one/two/three"),
        (&["one/", "/two/", "/three/"], "one/two/three"),
        (&["one//", "//two///", "three"], "one/two/three"),
        (&["/srv", "repo"], "/srv/repo"),
        (&["/", "repo"], "/repo"),
        (&["/srv/a/b/", "c/d"], "/srv/a/b/c/d"),
        (&["/srv", "repo", ""], "/srv/repo/"),
        (&["srv/", ""], "srv/"),
        (&["http://host.test/base/", "/x.xml"], "http://host.test/base/x.xml"),
        (&["http://host.test/base?key=1", "x.xml"], "http://host.test/base/x.xml?key=1"),
        (&["http://host.test/?a=1&b=/2", "d", "x"], "http://host.test/d/x?a=1&b=/2"),
    ];
    let end = null::<c_char>();
    for (parts, expected) in cases {
        let p: Vec<_> = parts.iter().map(|part| c(part)).collect();
        let joined = unsafe {
            take_text(match &p[..] {
                [a] => lr_pathconcat()(a.as_ptr(), end),
                [a, b] => lr_pathconcat()(a.as_ptr(), b.as_ptr(), end),
                [a, b, d] => lr_pathconcat()(a.as_ptr(), b.as_ptr(), d.as_ptr(), end),
                _ => unreachable!(),
            })
        };
        assert_eq!(joined.as_deref(), Some(*expected), "{parts:?}");
    }
    assert!(unsafe { lr_pathconcat()(end, end) }.is_null());
}

#[test]
fn url_without_path() {
    let cases = [
        (None, None),
        (Some(""), Some("")),
        (Some("http://host.test"), Some("http://host.test")),
        (Some("http://host.test/"), Some("http://host.test")),
        (Some("https://host.test:8443/a/b?c=d"), Some("https://host.test:8443")),
        (Some("ftp://user@host.test/pub/"), Some("ftp://user@host.test")),
        (Some("host.test/a/b"), Some("host.test")),
        (Some("host.test:81/a/b"), Some("host.test:81")),
        (Some("file:///srv/repo"), Some("file://")),
        (Some("file:/srv/repo"), Some("file://")),
    ];
    for (url, expected) in cases {
        let host = unsafe { take_text(lr_url_without_path(OptStr::new(url).as_ptr())) };
        assert_eq!(host.as_deref(), expected, "{url:?}");
    }
}

#[test]
fn strv_dup() {
    assert!(unsafe { lr_strv_dup(null_mut()) }.is_null());
    for strings in [&[][..], &["single"], &["", "two words", "žluťoučký"]] {
        let original = Strv::new(strings);
        let array = original.as_ptr() as *mut *mut c_char;
        unsafe {
            let copy = lr_strv_dup(array);
            assert!(!copy.is_null() && copy != array, "{strings:?}");
            for i in 0..strings.len() {
                assert_ne!(*copy.add(i), *array.add(i), "string {i} of {strings:?} is shared");
            }
            drop(original);
            assert_eq!(take_strings(copy).unwrap(), strings);
        }
    }
}

#[test]
fn is_local_path() {
    let cases = [
        (None, false),
        (Some(""), false),
        (Some("/srv/repo"), true),
        (Some("srv/repo"), true),
        (Some("./repo"), true),
        (Some("file:///srv/repo"), true),
        (Some("file:/srv/repo"), true),
        (Some("http://host.test/repo"), false),
        (Some("https://host.test/repo"), false),
        (Some("ftp://host.test/repo"), false),
        (Some("rsync://host.test/repo"), false),
    ];
    for (path, expected) in cases {
        let local = unsafe { lr_is_local_path(OptStr::new(path).as_ptr()) } != 0;
        assert_eq!(local, expected, "{path:?}");
    }
}

#[test]
fn prepend_url_protocol() {
    let cases = [
        ("/srv/repo", "file:///srv/repo"),
        ("file:///srv/repo", "file:///srv/repo"),
        ("file:/srv/repo", "file:/srv/repo"),
        ("http://host.test/repo", "http://host.test/repo"),
        ("ftp://host.test/repo", "ftp://host.test/repo"),
    ];
    for (path, expected) in cases {
        let url = unsafe { take_text(lr_prepend_url_protocol(c(path).as_ptr())) };
        assert_eq!(url.as_deref(), Some(expected), "{path}");
    }
}
