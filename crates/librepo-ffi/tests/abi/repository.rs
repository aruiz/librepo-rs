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

//! Whole repositories through `lr_handle_perform()`.

use std::collections::BTreeMap;
use std::ffi::c_long;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use crate::support::*;
use crate::sys::*;
use crate::types::*;

const RECORDS: [&str; 3] = ["primary", "filelists", "updateinfo"];

/// A repository on disk.
struct Repository {
    dir: tempfile::TempDir,
}

impl Repository {
    fn new() -> Repository {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("repodata")).unwrap();
        let mut repomd = String::from("<repomd>\n<revision>42</revision>\n");
        for (i, kind) in RECORDS.into_iter().enumerate() {
            let content = noise(1000 * (i + 1), i as u64);
            let href = format!("repodata/{kind}.bin");
            std::fs::write(dir.path().join(&href), &content).unwrap();
            repomd += &format!(
                "<data type=\"{kind}\"><checksum type=\"sha256\">{}</checksum>\
                 <location href=\"{href}\"/><timestamp>{}</timestamp><size>{}</size></data>\n",
                glib_checksum(SHA256, &content),
                1_650_000_000 + i,
                content.len()
            );
        }
        std::fs::write(dir.path().join("repodata/repomd.xml"), repomd + "</repomd>\n").unwrap();
        Repository { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn file(&self, kind: &str) -> PathBuf {
        self.path().join(format!("repodata/{kind}.bin"))
    }

    /// Changes one byte of the file of a record.
    fn damage(&self, kind: &str) {
        let mut content = std::fs::read(self.file(kind)).unwrap();
        content[500] ^= 1;
        std::fs::write(self.file(kind), content).unwrap();
    }
}

fn handle_for(url: &str) -> Handle {
    let handle = Handle::new();
    handle.set_long(LRO_REPOTYPE, LR_YUMREPO as c_long).unwrap();
    handle.set_list(LRO_URLS, Some(&[url])).unwrap();
    handle.set_long(LRO_CHECKSUM, 1).unwrap();
    handle
}

fn local_handle(repository: &Repository) -> Handle {
    let handle = handle_for(repository.path().to_str().unwrap());
    handle.set_long(LRO_LOCAL, 1).unwrap();
    handle
}

fn result_info<T>(result: &LibraryResult, option: i32) -> *mut T {
    let mut value: *mut T = null_mut();
    let place: *mut *mut T = &mut value;
    attempt(|err| unsafe { lr_result_getinfo()(result.0, err, option, place) }).unwrap();
    assert!(!value.is_null(), "result option {option}");
    value
}

/// Checks a result against the repository, whose files are in `dir`.
fn check_result(result: &LibraryResult, dir: &Path, kinds: &[&str]) {
    unsafe {
        let repo = &*result_info::<LrYumRepo>(result, LRR_YUM_REPO);
        assert_eq!(text(repo.destdir).map(PathBuf::from).as_deref(), Some(dir));
        let repomd_xml = dir.join("repodata/repomd.xml");
        assert_eq!(text(repo.repomd).map(PathBuf::from), Some(repomd_xml));
        assert_eq!((text(repo.metalink), text(repo.mirrorlist)), (None, None));
        assert_eq!(text(repo.signature), None);
        let paths: BTreeMap<_, _> = items::<LrYumRepoPath>(repo.paths)
            .into_iter()
            .map(|p| (text(p.r#type).unwrap(), PathBuf::from(text(p.path).unwrap())))
            .collect();
        let expected: BTreeMap<_, _> = kinds
            .iter()
            .map(|kind| (kind.to_string(), dir.join(format!("repodata/{kind}.bin"))))
            .collect();
        assert_eq!(paths, expected);

        let repomd = &*result_info::<LrYumRepoMd>(result, LRR_YUM_REPOMD);
        assert_eq!(text(repomd.revision).as_deref(), Some("42"));
        let records = items::<LrYumRepoMdRecord>(repomd.records);
        let kinds: Vec<_> = records.iter().map(|r| text(r.r#type).unwrap()).collect();
        assert_eq!(kinds, RECORDS);
    }
}

#[test]
fn local_repository() {
    let repository = Repository::new();
    let handle = local_handle(&repository);
    let result = LibraryResult::new();
    handle.perform(&result).unwrap();
    check_result(&result, repository.path(), &RECORDS);

    let mut timestamp = 0i64;
    let place: *mut i64 = &mut timestamp;
    attempt(|err| unsafe { lr_result_getinfo()(result.0, err, LRR_YUM_TIMESTAMP, place) }).unwrap();
    assert_eq!(timestamp, 1_650_000_002);

    // A result holds one repository.
    assert_error(handle.perform(&result), "lr_yum_error", LRE_ALREADYUSEDRESULT, "second time");
}

#[test]
fn downloaded_repository() {
    let repository = Repository::new();
    let url = file_url(repository.path());
    for (list, kinds) in [
        (None, &RECORDS[..]),
        (Some(&["primary", "updateinfo", "group"][..]), &["primary", "updateinfo"]),
        (Some(&[]), &[]),
    ] {
        let dest = tempfile::tempdir().unwrap();
        let handle = handle_for(&url);
        handle.set_str(LRO_DESTDIR, Some(dest.path().to_str().unwrap())).unwrap();
        handle.set_list(LRO_YUMDLIST, list).unwrap();
        let result = LibraryResult::new();
        handle.perform(&result).unwrap_or_else(|e| panic!("{list:?}: {e:?}"));
        check_result(&result, dest.path(), kinds);
        let repo = result_info::<LrYumRepo>(&result, LRR_YUM_REPO);
        let from = unsafe { text((*repo).url) }.unwrap();
        assert_eq!(from.trim_end_matches('/'), url);

        for kind in RECORDS {
            let copy = std::fs::read(dest.path().join(format!("repodata/{kind}.bin"))).ok();
            let expected = kinds.contains(&kind).then(|| std::fs::read(repository.file(kind)).unwrap());
            assert!(copy == expected, "{kind} with the list {list:?}");
        }
    }
}

#[test]
fn damaged_record() {
    let repository = Repository::new();
    repository.damage("filelists");

    let local = local_handle(&repository);
    let result = local.perform(&LibraryResult::new());
    assert_error(result, "lr_yum_error", LRE_BADCHECKSUM, "local");

    let dest = tempfile::tempdir().unwrap();
    let remote = handle_for(&file_url(repository.path()));
    remote.set_str(LRO_DESTDIR, Some(dest.path().to_str().unwrap())).unwrap();
    let error = remote.perform(&LibraryResult::new()).unwrap_err();
    assert_eq!(error.domain, "lr_yum_error");
    assert!(error.message.contains("filelists"), "{error:?}");

    // Without checking checksums it doesn't matter.
    for handle in [local, remote] {
        handle.set_long(LRO_CHECKSUM, 0).unwrap();
        handle.perform(&LibraryResult::new()).unwrap();
    }
}

#[test]
fn missing_record() {
    let repository = Repository::new();
    std::fs::remove_file(repository.file("filelists")).unwrap();

    let local = local_handle(&repository);
    let result = local.perform(&LibraryResult::new());
    assert_error(result, "lr_yum_error", LRE_INCOMPLETEREPO, "local");
    local.set_long(LRO_IGNOREMISSING, 1).unwrap();
    let result = LibraryResult::new();
    local.perform(&result).unwrap();
    check_result(&result, repository.path(), &["primary", "updateinfo"]);

    let dest = tempfile::tempdir().unwrap();
    let remote = handle_for(&file_url(repository.path()));
    remote.set_str(LRO_DESTDIR, Some(dest.path().to_str().unwrap())).unwrap();
    let error = remote.perform(&LibraryResult::new()).unwrap_err();
    assert!(error.message.contains("filelists"), "{error:?}");
}
