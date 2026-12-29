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

//! `lr_download()`.

use std::ffi::{c_char, c_int, c_void};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr::null_mut;

use crate::server::{Reply, Server};
use crate::support::*;
use crate::sys::*;
use crate::types::*;

/// What a target's callbacks were called with.
#[derive(Default)]
struct Calls {
    progress: Vec<(f64, f64)>,
    end: Vec<(c_int, Option<String>)>,
    mirror_failure: Vec<(String, String)>,
}

unsafe extern "C" fn progress(data: *mut c_void, total: f64, now: f64) -> c_int {
    (*data.cast::<Calls>()).progress.push((total, now));
    LR_CB_OK
}

unsafe extern "C" fn end(data: *mut c_void, status: c_int, msg: *const c_char) -> c_int {
    (*data.cast::<Calls>()).end.push((status, text(msg)));
    LR_CB_OK
}

unsafe extern "C" fn mirror_failure(
    data: *mut c_void,
    msg: *const c_char,
    url: *const c_char,
) -> c_int {
    let call = (text(msg).unwrap(), text(url).unwrap());
    (*data.cast::<Calls>()).mirror_failure.push(call);
    LR_CB_OK
}

/// The arguments of `lr_downloadtarget_new()`.
struct Arguments<'a> {
    handle: Option<&'a Handle>,
    path: &'a str,
    baseurl: Option<&'a str>,
    /// Where to: a descriptor, or else `filename`.
    file: Option<&'a File>,
    filename: Option<&'a Path>,
    checksums: &'a [(c_int, &'a str)],
    expectedsize: i64,
    resume: bool,
    calls: Option<&'a mut Calls>,
}

impl Default for Arguments<'_> {
    fn default() -> Self {
        Arguments {
            handle: None,
            path: "",
            baseurl: None,
            file: None,
            filename: None,
            checksums: &[],
            expectedsize: 0,
            resume: false,
            calls: None,
        }
    }
}

impl Arguments<'_> {
    fn target(self) -> Target {
        let calls = self.calls.map_or(null_mut(), |calls| &raw mut *calls);
        let call = !calls.is_null();
        let filename = self.filename.map(|path| path.to_str().unwrap());
        unsafe {
            let mut checksums = null_mut();
            for (kind, value) in self.checksums {
                let checksum = lr_downloadtargetchecksum_new(*kind, c(value).as_ptr());
                checksums = g_slist_append(checksums, checksum.cast());
            }
            Target(lr_downloadtarget_new(
                self.handle.map_or(null_mut(), |handle| handle.0),
                c(self.path).as_ptr(),
                OptStr::new(self.baseurl).as_ptr(),
                self.file.map_or(-1, |file| file.as_raw_fd()),
                OptStr::new(filename).as_ptr(),
                checksums,
                self.expectedsize,
                self.resume.into(),
                call.then_some(progress as _),
                calls.cast(),
                call.then_some(end as _),
                call.then_some(mirror_failure as _),
                null_mut(),
                0,
                0,
                null_mut(),
                FALSE,
                FALSE,
            ))
        }
    }
}

fn download(targets: &[&Target]) -> Result<(), Error> {
    let list = List::new(&Vec::from_iter(targets.iter().map(|target| target.0)));
    attempt(|err| unsafe { lr_download(list.0, FALSE, err) })
}

impl Target {
    /// The error code and message of the last download.
    fn outcome(&self) -> (c_int, Option<String>) {
        unsafe { ((*self.0).rcode, text((*self.0).err)) }
    }

    /// Downloads this target alone.
    #[track_caller]
    fn download(&self) -> (c_int, Option<String>) {
        download(&[self]).unwrap();
        self.outcome()
    }
}

const SUCCESS: (c_int, Option<String>) = (LRE_OK, None);

#[track_caller]
fn assert_content(mut file: &File, expected: &[u8]) {
    let mut content = Vec::new();
    file.rewind().unwrap();
    file.read_to_end(&mut content).unwrap();
    // Not assert_eq!, which would print both.
    assert!(content == expected, "{} bytes instead of {}, or others", content.len(), expected.len());
}

/// A handle whose mirrors are these URLs.
fn handle_with_mirrors(urls: &[&str]) -> Handle {
    let handle = Handle::new();
    handle.set_list(LRO_URLS, Some(urls)).unwrap();
    attempt(|err| unsafe { lr_handle_prepare_internal_mirrorlist(handle.0, FALSE, err) }).unwrap();
    handle
}

#[test]
fn nothing() {
    attempt(|err| unsafe { lr_download(null_mut(), FALSE, err) }).unwrap();
    assert_eq!(unsafe { lr_download(null_mut(), TRUE, null_mut()) }, TRUE);
}

#[test]
fn one_target() {
    let content = noise(150_000, 5);
    let server = Server::start(&[("/base/data/file", Reply::ok(content.clone()))]);
    let base = server.url("/base");
    let url = server.url("/base/data/file");

    let handle = handle_with_mirrors(&[&base]);
    let file = file_with("");
    let from_mirror =
        Arguments { handle: Some(&handle), path: "data/file", file: Some(&file), ..Default::default() };
    let target = from_mirror.target();
    assert_eq!(target.download(), SUCCESS);
    assert_content(&file, &content);
    unsafe {
        assert_eq!(text((*target.0).usedmirror).unwrap(), base);
        assert_eq!(text((*target.0).effectiveurl).unwrap(), url);
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("result");
    let full_url = Arguments { path: &url, filename: Some(&path), ..Default::default() };
    let target = full_url.target();
    assert_eq!(target.download(), SUCCESS);
    assert_content(&File::open(&path).unwrap(), &content);
    assert_eq!(unsafe { text((*target.0).effectiveurl) }.unwrap(), url);
}

#[test]
fn targets_with_their_own_base_urls() {
    let one = Server::start(&[("/x/file", Reply::ok("from one"))]);
    let two = Server::start(&[("/y/file", Reply::ok("from two"))]);
    let handle = Handle::new();
    let files = [file_with(""), file_with("")];
    let bases = [one.url("/x"), two.url("/y")];
    let targets = [0, 1].map(|i| {
        let (file, baseurl) = (Some(&files[i]), Some(bases[i].as_str()));
        Arguments { handle: Some(&handle), path: "file", baseurl, file, ..Default::default() }.target()
    });
    download(&[&targets[0], &targets[1]]).unwrap();
    for (target, (file, content)) in targets.iter().zip(files.iter().zip(["from one", "from two"])) {
        assert_eq!(target.outcome(), SUCCESS);
        assert_content(file, content.as_bytes());
    }
}

#[test]
fn one_of_three_is_missing() {
    let (first, third) = (noise(20_000, 6), noise(30_000, 7));
    let server = Server::start(&[
        ("/first", Reply::ok(first.clone())),
        ("/third", Reply::ok(third.clone())),
    ]);
    let handle = handle_with_mirrors(&[&server.url("/")]);
    let files = [file_with(""), file_with(""), file_with("")];
    let targets = [0, 1, 2].map(|i| {
        let path = ["first", "second", "third"][i];
        Arguments { handle: Some(&handle), path, file: Some(&files[i]), ..Default::default() }.target()
    });
    download(&[&targets[0], &targets[1], &targets[2]]).unwrap();

    assert_eq!(targets[0].outcome(), SUCCESS);
    assert_content(&files[0], &first);
    assert_eq!(targets[2].outcome(), SUCCESS);
    assert_content(&files[2], &third);
    let (code, message) = targets[1].outcome();
    assert!(code != LRE_OK && message.is_some(), "{code}, {message:?}");
}

#[test]
fn fail_fast() {
    let server = Server::start(&[]);
    let url = server.url("/missing");
    let file = file_with("");
    let target = Arguments { path: &url, file: Some(&file), ..Default::default() }.target();
    let list = List::new(&[target.0]);
    let result = attempt(|err| unsafe { lr_download(list.0, TRUE, err) });
    assert_error(result, "lr_downloader_error", LRE_BADSTATUS, "a missing file");
}

#[test]
fn checksums() {
    let content = noise(100_000, 8);
    let server = Server::start(&[("/file", Reply::ok(content.clone()))]);
    let url = server.url("/file");
    let (sha1, sha256) = (glib_checksum(SHA1, &content), glib_checksum(SHA256, &content));
    let wrong = "7".repeat(64);
    let (sha1, sha256, wrong) = (sha1.as_str(), sha256.as_str(), wrong.as_str());
    for (case, checksums, good) in [
        ("right", &[(LR_CHECKSUM_SHA256, sha256)][..], true),
        ("wrong", &[(LR_CHECKSUM_SHA256, wrong)], false),
        ("right, wrong", &[(LR_CHECKSUM_SHA1, sha1), (LR_CHECKSUM_SHA256, wrong)], true),
        ("wrong, right", &[(LR_CHECKSUM_SHA256, wrong), (LR_CHECKSUM_SHA1, sha1)], true),
        ("wrong, right, same type", &[(LR_CHECKSUM_SHA256, wrong), (LR_CHECKSUM_SHA256, sha256)], true),
        ("another type's", &[(LR_CHECKSUM_SHA512, sha256), (LR_CHECKSUM_MD5, sha1)], false),
    ] {
        let file = file_with("");
        let target =
            Arguments { path: &url, file: Some(&file), checksums, ..Default::default() }.target();
        let outcome = target.download();
        if good {
            assert_eq!(outcome, SUCCESS, "{case}");
            assert_content(&file, &content);
        } else {
            assert_eq!(outcome.0, LRE_BADCHECKSUM, "{case}");
            assert!(outcome.1.unwrap().contains("checksum"), "{case}");
        }
    }
}

#[test]
fn message_for_wrong_checksums() {
    let content = b"what the server has";
    let server = Server::start(&[("/file", Reply::ok(*content))]);
    let handle = handle_with_mirrors(&[&server.url("/")]);
    let file = file_with("");
    let expected = [(LR_CHECKSUM_MD5, "1".repeat(32)), (LR_CHECKSUM_SHA512, "2".repeat(128))];
    let mut calls = Calls::default();
    let target = Arguments {
        handle: Some(&handle),
        path: "file",
        file: Some(&file),
        checksums: &expected.each_ref().map(|(kind, value)| (*kind, value.as_str())),
        calls: Some(&mut calls),
        ..Default::default()
    }
    .target();
    assert_ne!(target.download().0, LRE_OK);

    let (message, url) = &calls.mirror_failure[0];
    assert_eq!(*url, server.url("/file"));
    let calculated = [glib_checksum(MD5, content), glib_checksum(SHA512, content)];
    for part in calculated.iter().chain(expected.iter().map(|(_, value)| value)) {
        assert!(message.contains(part), "no {part} in {message}");
    }
    for name in ["md5", "sha512"] {
        assert_eq!(message.matches(name).count(), 2, "{name} in {message}");
    }
}

#[test]
fn matching_checksum_is_cached() {
    let content = b"downloaded once";
    let server = Server::start(&[("/file", Reply::ok(*content))]);
    let url = server.url("/file");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("file");
    if !has_attributes(&File::create(&path).unwrap()) {
        return;
    }
    let sha1 = glib_checksum(SHA1, content);
    let wrong = "3".repeat(64);
    let target = Arguments {
        path: &url,
        filename: Some(&path),
        checksums: &[(LR_CHECKSUM_SHA256, &wrong), (LR_CHECKSUM_SHA1, &sha1)],
        ..Default::default()
    }
    .target();
    assert_eq!(target.download(), SUCCESS);

    let file = File::open(&path).unwrap();
    let attribute = |name: &str| get_attribute(&file, &format!("user.librepo.checksum.{name}"));
    assert_eq!(attribute("sha1"), Some(sha1));
    assert_eq!(attribute("sha256"), None, "the one that didn't match");
    let mtime = file.metadata().unwrap().modified().unwrap();
    let mtime = mtime.duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    assert_eq!(attribute("mtime"), Some(mtime.to_string()));
    assert_eq!(get_attribute(&file, DOWNLOAD_IN_PROGRESS), None);
}

#[test]
fn content_length_differs_from_the_expected_size() {
    let content = noise(1234, 9);
    for line in ["Content-Length: 1234", "content-length:1234", "CONTENT-LENGTH:  1234"] {
        let reply = Reply::ok(content.clone()).length_header(line.to_string());
        let server = Server::start(&[("/file", reply)]);
        let url = server.url("/file");
        for (expectedsize, good) in [(1234, true), (1233, false), (99_999, false), (0, true)] {
            let case = format!("{line:?}, expecting {expectedsize}");
            let file = file_with("");
            let target =
                Arguments { path: &url, file: Some(&file), expectedsize, ..Default::default() }.target();
            let outcome = target.download();
            if good {
                assert_eq!(outcome, SUCCESS, "{case}");
                assert_content(&file, &content);
            } else {
                assert_ne!(outcome.0, LRE_OK, "{case}");
                let message = outcome.1.unwrap();
                assert!(message.contains("Inconsistent server data"), "{case}: {message}");
            }
        }
    }
}

#[test]
fn connection_is_reused() {
    let server = Server::start(&[("/a", Reply::ok("a")), ("/b", Reply::ok("b"))]);
    let handle = handle_with_mirrors(&[&server.url("/")]);
    let rounds = 4;
    for round in 0..rounds {
        for path in ["a", "b"] {
            let file = file_with("");
            let target =
                Arguments { handle: Some(&handle), path, file: Some(&file), ..Default::default() }.target();
            assert_eq!(target.download(), SUCCESS, "round {round}");
            assert_content(&file, path.as_bytes());
        }
    }
    assert_eq!(server.requests().len(), 2 * rounds);
    assert_eq!(server.connections(), 1);
}

#[test]
fn resume() {
    let content = noise(90_000, 10);
    let sha256 = glib_checksum(SHA256, &content);
    let server = Server::start(&[("/file", Reply::ok(content.clone()))]);
    let url = server.url("/file");
    // A partial file is continued only if a download left it.
    for (in_progress, range) in [(true, Some("bytes=30000-")), (false, None)] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial");
        std::fs::write(&path, &content[..30_000]).unwrap();
        let file = File::options().read(true).write(true).open(&path).unwrap();
        if !has_attributes(&file) {
            return;
        }
        if in_progress {
            assert!(set_attribute(&file, DOWNLOAD_IN_PROGRESS, "1"));
        }
        let target = Arguments {
            path: &url,
            filename: Some(&path),
            checksums: &[(LR_CHECKSUM_SHA256, &sha256)],
            expectedsize: content.len() as i64,
            resume: true,
            ..Default::default()
        }
        .target();
        assert_eq!(target.download(), SUCCESS, "in progress: {in_progress}");
        assert_content(&file, &content);
        assert_eq!(get_attribute(&file, DOWNLOAD_IN_PROGRESS), None);
        let request = server.requests().pop().unwrap();
        assert_eq!(request.header("range"), range, "in progress: {in_progress}");
    }
}

#[test]
fn descriptor_with_data_past_the_end() {
    let content = b"short content";
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    std::fs::write(&source, content).unwrap();
    let url = file_url(&source);
    let sha256 = glib_checksum(SHA256, content);

    let mut file = file_with([b'x'; 200]);
    let target = Arguments {
        path: &url,
        file: Some(&file),
        checksums: &[(LR_CHECKSUM_SHA256, &sha256)],
        ..Default::default()
    }
    .target();
    let (code, message) = target.download();
    assert_eq!(code, LRE_BADCHECKSUM, "{message:?}");

    // The message has the checksum of the file as it was then.
    let mut whole = content.to_vec();
    whole.resize(200, b'x');
    let calculated = glib_checksum(SHA256, &whole);
    assert!(message.as_ref().unwrap().contains(&calculated), "{message:?}");

    file.set_len(0).unwrap();
    file.seek(SeekFrom::Start(0)).unwrap();
    file.flush().unwrap();
    assert_eq!(target.download(), SUCCESS, "with an empty file");
}

#[test]
fn callbacks() {
    let content = noise(400_000, 11);
    let server = Server::start(&[("/file", Reply::ok(content.clone()))]);
    let (good, bad) = (server.url("/file"), server.url("/missing"));
    let files = [file_with(""), file_with("")];
    let (mut good_calls, mut bad_calls) = (Calls::default(), Calls::default());
    let good =
        Arguments { path: &good, file: Some(&files[0]), calls: Some(&mut good_calls), ..Default::default() };
    let bad_target =
        Arguments { path: &bad, file: Some(&files[1]), calls: Some(&mut bad_calls), ..Default::default() };
    let targets = [good.target(), bad_target.target()];
    download(&[&targets[0], &targets[1]]).unwrap();

    assert_eq!(good_calls.end, [(LR_TRANSFER_SUCCESSFUL, None)]);
    assert!(good_calls.mirror_failure.is_empty());
    let size = content.len() as f64;
    assert_eq!(good_calls.progress.last(), Some(&(size, size)));
    let mut previous = 0.0;
    for &(total, now) in &good_calls.progress {
        assert!((total == size || total == 0.0) && now >= previous && now <= size, "{total}, {now}");
        previous = now;
    }

    let [(status, Some(message))] = &bad_calls.end[..] else {
        panic!("end callback of the missing file: {:?}", bad_calls.end);
    };
    // Which one: see `end_status_of_a_failure`.
    assert_ne!(*status, LR_TRANSFER_SUCCESSFUL);
    assert!(message.contains("404"), "{message}");
    assert!(!bad_calls.mirror_failure.is_empty());
    for (message, url) in &bad_calls.mirror_failure {
        assert!(message.contains("404"), "{message}");
        assert_eq!(*url, bad);
    }
}

#[test]
fn end_status_of_a_failure() {
    let server = Server::start(&[]);
    let url = server.url("/missing");
    let file = file_with("");
    let mut calls = Calls::default();
    let target =
        Arguments { path: &url, file: Some(&file), calls: Some(&mut calls), ..Default::default() }.target();
    target.download();
    assert_eq!(calls.end[0].0, LR_TRANSFER_ERROR);
}
