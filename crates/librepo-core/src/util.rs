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

//! Utility functions.

use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::RawFd;

use crate::checksum::ChecksumType;
use crate::metalink::MetalinkHash;

/// Implements `lr_pathconcat`.
///
/// Joins with `/`, strips duplicate leading/trailing separators between
/// components, and moves the query string (`?...`) of the *first* component
/// to the very end of the result.  If the last chunk is `""`, a trailing
/// separator is appended.
pub fn pathconcat(parts: &[&str]) -> String {
    if parts.is_empty() {
        return String::new();
    }
    let first = parts[0];
    let total: usize = parts
        .iter()
        .skip(1)
        .map(|p| p.len() + 1)
        .sum::<usize>()
        + first.len();
    if total == 0 {
        return String::new();
    }

    let qmark = first.find('?').map(|i| &first[i..]);

    let mut res = String::with_capacity(total + 2);
    let mut is_first = true;
    let mut previous_was_empty = false;

    for part in parts {
        if part.is_empty() {
            previous_was_empty = true;
            continue;
        }
        previous_was_empty = false;

        let mut piece = *part;
        if is_first {
            if let Some(qi) = part.find('?') {
                piece = &part[..qi];
            }
        }
        let mut start = 0usize;
        let mut end = piece.len();
        if !is_first {
            while start < end && piece.as_bytes()[start] == b'/' {
                start += 1;
            }
        }
        // Skip all trailing separators
        while end > start && piece.as_bytes()[end - 1] == b'/' {
            end -= 1;
        }
        if start >= end {
            if is_first {
                is_first = false;
            }
            continue;
        }
        if !is_first {
            res.push('/');
        } else {
            is_first = false;
        }
        res.push_str(&piece[start..end]);
    }

    if let Some(q) = qmark {
        res.push_str(q);
    }

    if res.is_empty() {
        return first.to_string();
    }

    if previous_was_empty && !is_first {
        res.push('/');
    }

    res
}

/// A path is local when it has no `://` (or starts with `file://`).
pub fn is_local_path(path: &str) -> bool {
    if path.is_empty() {
        return false;
    }
    if path.contains("://") && !path.starts_with("file://") {
        return false;
    }
    true
}

/// Turn an absolute path into a `file://` URL.
pub fn prepend_url_protocol(path: &str) -> Option<String> {
    if path.contains("://") {
        return Some(path.to_string());
    }
    if path.starts_with("file:/") {
        return Some(path.to_string());
    }
    if path.starts_with('/') {
        return Some(format!("file://{}", path));
    }
    match std::fs::canonicalize(path) {
        Ok(resolved) => Some(format!("file://{}", resolved.display())),
        Err(_) => None,
    }
}

/// Protocol prefix + host.
pub fn url_without_path(url: &str) -> Option<String> {
    if url.starts_with("file:///") || url.starts_with("file:/") {
        return Some("file://".to_string());
    }
    let after_scheme = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let host_len = after_scheme.find('/').map(|i| url.len() - after_scheme.len() + i).unwrap_or(url.len());
    Some(url[..host_len].to_string())
}

/// Unlinked temp file in $TMPDIR.
pub fn gettmpfile() -> RawFd {
    use std::ffi::CString;
    let dir = std::env::temp_dir().join("librepo-tmp-XXXXXX");
    let tmpl = CString::new(dir.to_str().unwrap()).unwrap();
    let mut buf = tmpl.into_bytes_with_nul();
    unsafe {
        let fd = libc::mkstemp(buf.as_mut_ptr() as *mut libc::c_char);
        if fd < 0 {
            eprintln!(
                "Cannot create temporary file - mkstemp: {}",
                std::io::Error::last_os_error()
            );
            std::process::exit(1);
        }
        libc::unlink(buf.as_ptr() as *const libc::c_char);
        fd
    }
}

/// Temp dir in $TMPDIR.
pub fn gettmpdir() -> Option<std::path::PathBuf> {
    let dir = std::env::temp_dir().join("librepo-tmpdir-XXXXXX");
    let c = std::ffi::CString::new(dir.to_str().unwrap()).ok()?;
    let mut buf: Vec<u8> = c.into_bytes_with_nul();
    unsafe {
        if libc::mkdtemp(buf.as_mut_ptr() as *mut libc::c_char).is_null() {
            return None;
        }
    }
    let s = String::from_utf8_lossy(&buf[..buf.len() - 1]).into_owned();
    Some(std::path::PathBuf::from(s))
}

/// Recursive removal.
pub fn remove_dir(path: &str) -> i32 {
    fn remove_recursive(p: &std::path::Path) -> i32 {
        let meta = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(_) => return -1,
        };
        if meta.is_dir() {
            let mut rc = 0;
            if let Ok(entries) = std::fs::read_dir(p) {
                for e in entries.flatten() {
                    rc |= remove_recursive(&e.path());
                }
            }
            if std::fs::remove_dir(p).is_err() {
                return -1;
            }
            rc
        } else if std::fs::remove_file(p).is_err() {
            -1
        } else {
            0
        }
    }
    remove_recursive(std::path::Path::new(path))
}

/// Copy a file's content (offsets reset to 0 on both fds).
pub fn copy_content(source: RawFd, dest: RawFd) -> i32 {
    use std::os::unix::io::FromRawFd;
    unsafe {
        libc::lseek(source, 0, libc::SEEK_SET);
        libc::lseek(dest, 0, libc::SEEK_SET);
    }
    let mut src = unsafe { std::fs::File::from_raw_fd(source) };
    let mut dst = unsafe { std::fs::File::from_raw_fd(dest) };
    let mut buf = vec![0u8; 2048];
    let mut rc = 0;
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if dst.write_all(&buf[..n]).is_err() {
                    rc = -1;
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                rc = -1;
                break;
            }
        }
    }
    let _ = src.seek(SeekFrom::Start(0));
    let _ = dst.seek(SeekFrom::Start(0));
    // Do not close the caller's fds:
    std::mem::forget(src);
    std::mem::forget(dst);
    rc
}

/// All files under `path` ending with `extension`.
pub fn get_recursive_files(path: &str, extension: &str) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(p: &std::path::Path, ext: &str, out: &mut Vec<String>) {
        if let Ok(entries) = std::fs::read_dir(p) {
            for e in entries.flatten() {
                let path = e.path();
                if path.is_dir() {
                    walk(&path, ext, out);
                } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if name.ends_with(ext) {
                        out.push(path.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    walk(std::path::Path::new(path), extension, &mut out);
    out
}

/// All (checksum type, value) pairs from `hashes` whose type librepo can
/// compute; unknown types are skipped.
pub fn known_checksums<'a>(
    hashes: &'a [MetalinkHash],
) -> impl IntoIterator<Item = (ChecksumType, &'a str)> + 'a {
    hashes.iter().filter_map(|h| {
        let t = ChecksumType::from_name(&h.type_);
        (t != ChecksumType::Unknown).then_some((t, h.value.as_str()))
    })
}

/// From a list of metalink hashes select the strongest checksum type
/// librepo can compute; return (type, value).  Ties keep the first
/// occurrence.
pub fn best_checksum<'a>(list: impl IntoIterator<Item = &'a MetalinkHash>) -> Option<(ChecksumType, &'a str)> {
    let mut best: Option<(ChecksumType, &str)> = None;
    for (t, v) in list
        .into_iter()
        .flat_map(|h| known_checksums(std::slice::from_ref(h)))
    {
        if best.map_or(true, |(bt, _)| t.code() > bt.code()) {
            best = Some((t, v));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pathconcat_basics() {
        assert_eq!(pathconcat(&["http://foo", "bar/x"]), "http://foo/bar/x");
        assert_eq!(pathconcat(&["http://foo/", "/bar"]), "http://foo/bar");
        assert_eq!(pathconcat(&["http://foo", ""]), "http://foo/");
        assert_eq!(pathconcat(&["http://foo?a=b", "x"]), "http://foo/x?a=b");
        assert_eq!(pathconcat(&["http://foo", "x", "y/z"]), "http://foo/x/y/z");
        // All-separator element
        assert_eq!(pathconcat(&["/", ""]), "/");
        // First element all separators
        assert_eq!(pathconcat(&["/", "foo"]), "/foo");
    }

    #[test]
    fn local_path() {
        assert!(is_local_path("/foo"));
        assert!(is_local_path("foo/bar"));
        assert!(is_local_path("file:///foo"));
        assert!(!is_local_path("http://foo"));
        assert!(!is_local_path(""));
    }

    #[test]
    fn url_host_extraction() {
        assert_eq!(url_without_path("http://foo.bar/x").unwrap(), "http://foo.bar");
        assert_eq!(url_without_path("ftp://foo").unwrap(), "ftp://foo");
        assert_eq!(url_without_path("file:///x/y").unwrap(), "file://");
        assert_eq!(url_without_path("foo.bar/x").unwrap(), "foo.bar");
    }

    #[test]
    fn prepend_protocol() {
        assert_eq!(prepend_url_protocol("http://x").unwrap(), "http://x");
        assert_eq!(prepend_url_protocol("file:/x").unwrap(), "file:/x");
        assert_eq!(prepend_url_protocol("/x/y").unwrap(), "file:///x/y");
    }

    #[test]
    fn best_checksum_picks_strongest() {
        use crate::metalink::MetalinkHash;
        let hashes = vec![
            MetalinkHash { type_: "md5".into(), value: "aaa".into() },
            MetalinkHash { type_: "sha512".into(), value: "bbb".into() },
            MetalinkHash { type_: "sha256".into(), value: "ccc".into() },
            MetalinkHash { type_: "rot13".into(), value: "ddd".into() },
        ];
        let (t, v) = best_checksum(&hashes).unwrap();
        assert_eq!(t, ChecksumType::Sha512);
        assert_eq!(v, "bbb");
    }
}
