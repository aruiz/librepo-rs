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

//! Checksums and their cache in extended attributes.

use std::fs::{File, FileTimes};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::process::{Command, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, SystemTime};

use crate::support::*;
use crate::sys::*;
use crate::types::*;

const CACHED_MTIME: &str = "user.librepo.checksum.mtime";
const CACHED_SHA256: &str = "user.librepo.checksum.sha256";
const CACHED_SHA1: &str = "user.librepo.checksum.sha1";

/// The algorithms, with the coreutils program that calculates each.
const ALGORITHMS: [(i32, &str); 6] = [
    (LR_CHECKSUM_MD5, "md5sum"),
    (LR_CHECKSUM_SHA1, "sha1sum"),
    (LR_CHECKSUM_SHA224, "sha224sum"),
    (LR_CHECKSUM_SHA256, "sha256sum"),
    (LR_CHECKSUM_SHA384, "sha384sum"),
    (LR_CHECKSUM_SHA512, "sha512sum"),
];

fn system_checksum(program: &str, content: &[u8]) -> String {
    let output = Command::new(program)
        .stdin(Stdio::from(file_with(content)))
        .output()
        .unwrap_or_else(|e| panic!("cannot run {program}: {e}"));
    let line = String::from_utf8(output.stdout).unwrap();
    line.split(' ').next().unwrap().to_string()
}

fn checksum_fd(kind: i32, file: &File) -> Result<String, Error> {
    let digest = attempt_ptr(|err| unsafe { lr_checksum_fd(kind, file.as_raw_fd(), err) })?;
    Ok(unsafe { take_text(digest) }.unwrap())
}

#[test]
fn checksum_of_a_file() {
    for content in [Vec::new(), b"The five boxing wizards".to_vec(), noise(300_000, 1)] {
        let file = file_with(&content);
        for (kind, program) in ALGORITHMS {
            let digest = checksum_fd(kind, &file).unwrap();
            let length = content.len();
            assert_eq!(digest, system_checksum(program, &content), "{program}, {length} bytes");
        }
    }
    let file = file_with("");
    assert!(checksum_fd(LR_CHECKSUM_UNKNOWN, &file).is_err());
}

/// A piece of the data for the incremental functions.
enum Piece<'a> {
    Memory(&'a [u8]),
    File(&'a [u8]),
    /// A file that is longer than what is asked for.
    PartOfFile(&'a [u8], usize),
}

#[test]
fn incremental_checksum_does_not_depend_on_the_split() {
    let data = noise(200_000, 2);
    let (head, tail) = data.split_at(70_001);
    let splits: [&[Piece]; 7] = [
        &[Piece::Memory(&data)],
        &[Piece::File(&data)],
        &[Piece::File(head), Piece::Memory(tail)],
        &[Piece::Memory(head), Piece::File(tail)],
        &[Piece::PartOfFile(&data, head.len()), Piece::Memory(tail)],
        &[Piece::Memory(b""), Piece::File(b""), Piece::File(&data), Piece::Memory(b"")],
        &[Piece::Memory(&head[..1]), Piece::Memory(&head[1..]), Piece::Memory(tail)],
    ];
    for (kind, program) in ALGORITHMS {
        let expected = system_checksum(program, &data);
        for (i, pieces) in splits.iter().enumerate() {
            let ctx = attempt_ptr(|err| unsafe { lr_checksum_ctx_new(kind, err) }).unwrap();
            for piece in pieces.iter() {
                let (content, length) = match piece {
                    Piece::Memory(bytes) => {
                        let start = bytes.as_ptr().cast();
                        assert_eq!(unsafe { lr_checksum_ctx_update(ctx, start, bytes.len()) }, TRUE);
                        continue;
                    }
                    Piece::File(bytes) => (bytes, bytes.len()),
                    Piece::PartOfFile(bytes, length) => (bytes, *length),
                };
                let file = file_with(content);
                let (fd, length) = (file.as_raw_fd(), length as i64);
                attempt(|err| unsafe { lr_checksum_ctx_update_fd(ctx, fd, length, err) }).unwrap();
            }
            let digest = attempt_ptr(|err| unsafe { lr_checksum_ctx_final(ctx, err) }).unwrap();
            let digest = unsafe { take_text(digest) }.unwrap();
            assert_eq!(digest, expected, "{program}, split {i}");
        }
    }
}

#[test]
fn incremental_checksum_of_more_than_the_file_has() {
    let file = file_with("short");
    let ctx = attempt_ptr(|err| unsafe { lr_checksum_ctx_new(LR_CHECKSUM_MD5, err) }).unwrap();
    let result =
        attempt(|err| unsafe { lr_checksum_ctx_update_fd(ctx, file.as_raw_fd(), 6, err) });
    assert_error(result, "lr_checksum_error", LRE_IO, "6 bytes of 5");
    unsafe {
        lr_checksum_ctx_free(ctx);
        lr_checksum_ctx_free(null_mut());
    }
}

/// Whether the file matches.
fn compare(kind: i32, file: &File, expected: &str, caching: bool) -> bool {
    let (expected, mut matches) = (c(expected), -1);
    let (fd, caching) = (file.as_raw_fd(), caching.into());
    attempt(|err| unsafe {
        lr_checksum_fd_cmp(kind, fd, expected.as_ptr(), caching, &mut matches, err)
    })
    .unwrap();
    matches == TRUE
}

fn mtime_in_nanoseconds(file: &File) -> String {
    let meta = file.metadata().unwrap();
    (meta.mtime() * 1_000_000_000 + meta.mtime_nsec()).to_string()
}

fn set_mtime(file: &File, nanoseconds: u64) {
    let time = SystemTime::UNIX_EPOCH + Duration::from_nanos(nanoseconds);
    file.set_times(FileTimes::new().set_modified(time)).unwrap();
}

#[test]
fn a_match_is_cached() {
    let content = b"to be cached";
    let file = file_with(content);
    if !has_attributes(&file) {
        return;
    }
    set_mtime(&file, 1_234_567_890_012_345_678);
    let (sha1, sha256) = (glib_checksum(SHA1, content), glib_checksum(SHA256, content));

    assert!(compare(LR_CHECKSUM_SHA256, &file, &sha256, false));
    assert_eq!(get_attribute(&file, CACHED_SHA256), None, "stored without caching");
    assert_eq!(get_attribute(&file, CACHED_MTIME), None, "stored without caching");

    assert!(compare(LR_CHECKSUM_SHA256, &file, &sha256, true));
    assert_eq!(get_attribute(&file, CACHED_SHA256), Some(sha256.clone()));
    assert_eq!(get_attribute(&file, CACHED_MTIME).unwrap(), "1234567890012345678");
    assert_eq!(get_attribute(&file, CACHED_SHA1), None);
    assert!(compare(LR_CHECKSUM_SHA256, &file, &sha256, true), "from the cache");

    assert!(compare(LR_CHECKSUM_SHA1, &file, &sha1, true));
    assert_eq!(get_attribute(&file, CACHED_SHA1), Some(sha1));
    assert_eq!(get_attribute(&file, CACHED_SHA256), Some(sha256), "the other one is gone");
}

#[test]
fn when_the_cache_is_used() {
    let content = b"with a wrong cache";
    let file = file_with(content);
    if !has_attributes(&file) {
        return;
    }
    let right = glib_checksum(SHA256, content);
    // A cache that lies shows whether it was asked.
    let planted = "5".repeat(64);
    let plant = || {
        assert!(set_attribute(&file, CACHED_SHA256, &planted));
        assert!(set_attribute(&file, CACHED_MTIME, &mtime_in_nanoseconds(&file)));
    };

    plant();
    assert!(compare(LR_CHECKSUM_SHA256, &file, &planted, true), "the cache was not used");
    assert!(!compare(LR_CHECKSUM_SHA256, &file, &right, true), "the cache was not used");
    assert!(!compare(LR_CHECKSUM_SHA256, &file, &planted, false), "used without caching");
    assert!(compare(LR_CHECKSUM_SHA256, &file, &right, false), "used without caching");
    assert!(compare(LR_CHECKSUM_SHA1, &file, &glib_checksum(SHA1, content), true));

    // One nanosecond makes the difference.
    plant();
    set_mtime(&file, mtime_in_nanoseconds(&file).parse::<u64>().unwrap() + 1);
    assert!(!compare(LR_CHECKSUM_SHA256, &file, &planted, true), "used with another mtime");
    assert!(compare(LR_CHECKSUM_SHA256, &file, &right, true), "used with another mtime");
    assert_eq!(get_attribute(&file, CACHED_SHA256), Some(right));
    assert_eq!(get_attribute(&file, CACHED_MTIME), Some(mtime_in_nanoseconds(&file)));
}

#[test]
fn compare_reports_the_calculated_checksum() {
    let content = b"other content";
    let file = file_with(content);
    let right = glib_checksum(SHA256, content);
    let wrong = "0".repeat(64);
    for caching in [FALSE, TRUE] {
        let (mut matches, mut calculated) = (-1, null_mut());
        let (fd, expected) = (file.as_raw_fd(), c(&wrong));
        attempt(|err| unsafe {
            let (matches, calculated) = (&mut matches, &mut calculated);
            let expected = expected.as_ptr();
            lr_checksum_fd_compare(LR_CHECKSUM_SHA256, fd, expected, caching, matches, calculated, err)
        })
        .unwrap();
        assert_eq!(matches, FALSE, "caching: {caching}");
        assert_eq!(unsafe { take_text(calculated) }.as_ref(), Some(&right), "caching: {caching}");
        assert_eq!(get_attribute(&file, CACHED_SHA256), None, "caching: {caching}");
        assert_eq!(get_attribute(&file, CACHED_MTIME), None, "caching: {caching}");
    }
}

#[test]
fn clear_cache_leaves_other_attributes() {
    let content = b"cached twice";
    let file = file_with(content);
    if !has_attributes(&file) {
        return;
    }
    assert!(compare(LR_CHECKSUM_SHA1, &file, &glib_checksum(SHA1, content), true));
    assert!(compare(LR_CHECKSUM_SHA256, &file, &glib_checksum(SHA256, content), true));
    let others = ["user.comment", "user.librepo.other", DOWNLOAD_IN_PROGRESS];
    for name in others {
        assert!(set_attribute(&file, name, "stays"));
    }

    unsafe { lr_checksum_clear_cache(file.as_raw_fd()) };
    for name in [CACHED_MTIME, CACHED_SHA1, CACHED_SHA256] {
        assert_eq!(get_attribute(&file, name), None, "{name}");
    }
    for name in others {
        assert_eq!(get_attribute(&file, name).as_deref(), Some("stays"), "{name}");
    }
}
