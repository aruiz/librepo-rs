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

//! Package targets.

use std::ffi::{c_char, c_int, c_void};
use std::path::Path;
use std::ptr::{null, null_mut};

use crate::server::{Reply, Server};
use crate::support::*;
use crate::sys::*;
use crate::types::*;

unsafe extern "C" fn progress(_: *mut c_void, _: f64, _: f64) -> c_int {
    LR_CB_OK
}

unsafe extern "C" fn end(_: *mut c_void, _: c_int, _: *const c_char) -> c_int {
    LR_CB_OK
}

unsafe extern "C" fn mirror_failure(_: *mut c_void, _: *const c_char, _: *const c_char) -> c_int {
    LR_CB_OK
}

#[test]
fn only_the_needed_arguments() {
    let target = attempt_ptr(|err| unsafe {
        let url = c("Packages/tool-1.rpm");
        lr_packagetarget_new(
            null_mut(), url.as_ptr(), null(), LR_CHECKSUM_UNKNOWN, null(), 0, null(), FALSE, None,
            null_mut(), err,
        )
    });
    let target = PackageTarget(target.unwrap());
    unsafe {
        let t = &*target.0;
        assert_eq!(text(t.relative_url).as_deref(), Some("Packages/tool-1.rpm"));
        assert!(t.handle.is_null() && t.dest.is_null() && t.base_url.is_null());
        assert!(t.checksum.is_null() && t.cbdata.is_null());
        assert_eq!((t.checksum_type, t.expectedsize, t.resume), (LR_CHECKSUM_UNKNOWN, 0, FALSE));
        assert!(t.progresscb.is_none() && t.endcb.is_none() && t.mirrorfailurecb.is_none());
        assert_eq!((t.byterangestart, t.byterangeend), (0, 0));
        assert!(t.local_path.is_null() && t.err.is_null());
        assert!(!t.chunk.is_null());
    }
}

#[test]
fn all_arguments() {
    let handle = Handle::new();
    let mut data = 0;
    let cbdata = (&raw mut data).cast::<c_void>();
    let strings = ["p/tool-2.rpm", "/srv/dest", "beef", "ftp://host.test/base"].map(c);
    let [url, dest, checksum, base] = &strings;
    let target = attempt_ptr(|err| unsafe {
        lr_packagetarget_new_v3(
            handle.0, url.as_ptr(), dest.as_ptr(), LR_CHECKSUM_SHA384, checksum.as_ptr(),
            6_000_000_000, base.as_ptr(), FALSE, Some(progress), cbdata, Some(end),
            Some(mirror_failure), 7_000_000_000, 8_000_000_000, err,
        )
    });
    let target = PackageTarget(target.unwrap());
    unsafe {
        let t = &*target.0;
        assert_eq!(t.handle, handle.0);
        for (given, field) in strings.iter().zip([t.relative_url, t.dest, t.checksum, t.base_url]) {
            assert_eq!(text(field).as_deref(), given.to_str().ok());
            assert_ne!(field.cast_const(), given.as_ptr(), "{given:?} is not copied");
        }
        assert_eq!((t.checksum_type, t.expectedsize), (LR_CHECKSUM_SHA384, 6_000_000_000));
        assert_eq!(t.resume, FALSE);
        assert_eq!(t.cbdata, cbdata);
        let address = |f: *const c_void| f as usize;
        assert_eq!(address(t.progresscb.unwrap() as _), address(progress as _));
        assert_eq!(address(t.endcb.unwrap() as _), address(end as _));
        assert_eq!(address(t.mirrorfailurecb.unwrap() as _), address(mirror_failure as _));
        assert_eq!((t.byterangestart, t.byterangeend), (7_000_000_000, 8_000_000_000));
        assert!(t.local_path.is_null() && t.err.is_null());
    }

    let resumed = attempt_ptr(|err| unsafe {
        lr_packagetarget_new(
            handle.0, url.as_ptr(), dest.as_ptr(), LR_CHECKSUM_SHA1, checksum.as_ptr(), 1,
            base.as_ptr(), TRUE, None, null_mut(), err,
        )
    });
    let resumed = PackageTarget(resumed.unwrap());
    assert_eq!(unsafe { (*resumed.0).resume }, TRUE);
}

fn target(handle: &Handle, url: &str, dest: &Path, content: &[u8]) -> PackageTarget {
    let checksum = c(&glib_checksum(SHA256, content));
    let (url, dest) = (c(url), c_path(dest));
    let target = attempt_ptr(|err| unsafe {
        lr_packagetarget_new(
            handle.0, url.as_ptr(), dest.as_ptr(), LR_CHECKSUM_SHA256, checksum.as_ptr(),
            content.len() as i64, null(), FALSE, None, null_mut(), err,
        )
    });
    PackageTarget(target.unwrap())
}

#[test]
fn download_packages() {
    let (first, second) = (noise(40_000, 3), noise(70_000, 4));
    let server = Server::start(&[
        ("/repo/p/first.rpm", Reply::ok(first.clone())),
        ("/repo/second.rpm", Reply::ok(second.clone())),
    ]);
    let handle = Handle::new();
    handle.set_list(LRO_URLS, Some(&[&server.url("/repo")])).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let renamed = dir.path().join("renamed");
    let targets = [
        target(&handle, "p/first.rpm", dir.path(), &first),
        target(&handle, "p/missing.rpm", dir.path(), b"missing"),
        target(&handle, "second.rpm", &renamed, &second),
    ];
    let list = List::new(&targets.each_ref().map(|target| target.0));
    attempt(|err| unsafe { lr_download_packages(list.0, 0, err) }).unwrap();

    for (target, path, content) in
        [(&targets[0], dir.path().join("first.rpm"), first), (&targets[2], renamed, second)]
    {
        let t = unsafe { &*target.0 };
        assert_eq!(unsafe { text(t.err) }, None, "{path:?}");
        assert_eq!(unsafe { text(t.local_path) }.as_deref(), path.to_str());
        assert!(std::fs::read(&path).unwrap() == content, "{path:?} has another content");
    }
    let error = unsafe { text((*targets[1].0).err) };
    assert!(error.is_some_and(|error| !error.is_empty()), "the missing one has no error");
}

#[test]
fn fail_fast() {
    let dir = tempfile::tempdir().unwrap();
    let handle = Handle::new();
    handle.set_list(LRO_URLS, Some(&[&file_url(dir.path())])).unwrap();
    let missing = target(&handle, "missing.rpm", &dir.path().join("dest"), b"missing");
    let list = List::new(&[missing.0]);
    let result = attempt(|err| unsafe {
        lr_download_packages(list.0, LR_PACKAGEDOWNLOAD_FAILFAST, err)
    });
    assert_eq!(result.unwrap_err().domain, "lr_package_downloader_error");
    assert!(unsafe { text((*missing.0).err) }.is_some());
}
