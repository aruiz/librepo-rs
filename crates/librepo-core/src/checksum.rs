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

//! Checksum calculation and checking.
//!
//! Digests are provided by pure-Rust implementations (RustCrypto).  The
//! extended-attribute cache is shared with every other librepo user of the
//! files: `user.librepo.checksum.<type>`, and `user.librepo.checksum.mtime`
//! holding `sec*1e9 + nsec`.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::io::AsRawFd;

use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

use crate::rcodes::LrRc;

/// `LrChecksumType` (C enum order must not change).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ChecksumType {
    Unknown = 0,
    Md5 = 1,
    Sha1 = 2,
    Sha224 = 3,
    Sha256 = 4,
    Sha384 = 5,
    Sha512 = 6,
}

impl ChecksumType {
    pub fn code(self) -> i32 {
        self as i32
    }

    /// Parse from the raw C enum value.
    pub fn from_code(code: u32) -> Option<ChecksumType> {
        Some(match code {
            0 => ChecksumType::Unknown,
            1 => ChecksumType::Md5,
            2 => ChecksumType::Sha1,
            3 => ChecksumType::Sha224,
            4 => ChecksumType::Sha256,
            5 => ChecksumType::Sha384,
            6 => ChecksumType::Sha512,
            _ => return None,
        })
    }

    /// Implements `lr_checksum_type` (case-insensitive names).
    pub fn from_name(type_: &str) -> ChecksumType {
        if type_.len() > 7 {
            return ChecksumType::Unknown;
        }
        let lower = type_.to_ascii_lowercase();
        if let Some(md) = lower.strip_prefix("md") {
            if md == "5" {
                return ChecksumType::Md5;
            }
        } else if let Some(sha) = lower.strip_prefix("sha") {
            return match sha {
                "" | "1" => ChecksumType::Sha1,
                "224" => ChecksumType::Sha224,
                "256" => ChecksumType::Sha256,
                "384" => ChecksumType::Sha384,
                "512" => ChecksumType::Sha512,
                _ => ChecksumType::Unknown,
            };
        }
        ChecksumType::Unknown
    }

    /// Implements `lr_checksum_type_to_str`.
    pub fn name(self) -> &'static str {
        match self {
            ChecksumType::Unknown => "Unknown checksum",
            ChecksumType::Md5 => "md5",
            ChecksumType::Sha1 => "sha1",
            ChecksumType::Sha224 => "sha224",
            ChecksumType::Sha256 => "sha256",
            ChecksumType::Sha384 => "sha384",
            ChecksumType::Sha512 => "sha512",
        }
    }
}

use crate::rcodes::{LrError, LrResult};

/// Streaming checksum context.
#[derive(Clone)]
pub enum ChecksumCtx {
    Md5(Md5),
    Sha1(Sha1),
    Sha224(Sha224),
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

impl ChecksumCtx {
    pub fn new(type_: ChecksumType) -> LrResult<ChecksumCtx> {
        Ok(match type_ {
            ChecksumType::Md5 => ChecksumCtx::Md5(Md5::default()),
            ChecksumType::Sha1 => ChecksumCtx::Sha1(Sha1::default()),
            ChecksumType::Sha224 => ChecksumCtx::Sha224(Sha224::default()),
            ChecksumType::Sha256 => ChecksumCtx::Sha256(Sha256::default()),
            ChecksumType::Sha384 => ChecksumCtx::Sha384(Sha384::default()),
            ChecksumType::Sha512 => ChecksumCtx::Sha512(Sha512::default()),
            ChecksumType::Unknown => {
                return Err(LrError::new(
                    LrRc::BadFuncArg,
                    "Unknown checksum type",
                ))
            }
        })
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            ChecksumCtx::Md5(d) => md5::Digest::update(d, data),
            ChecksumCtx::Sha1(d) => sha1::Digest::update(d, data),
            ChecksumCtx::Sha224(d) => sha2::Digest::update(d, data),
            ChecksumCtx::Sha256(d) => sha2::Digest::update(d, data),
            ChecksumCtx::Sha384(d) => sha2::Digest::update(d, data),
            ChecksumCtx::Sha512(d) => sha2::Digest::update(d, data),
        }
    }

    /// Read exactly `len` bytes (len < 0 means "until EOF").
    pub fn update_fd(&mut self, fd: File, len: i64) -> LrResult<()> {
        self.update_file(&fd, len)
    }

    pub(crate) fn update_file(&mut self, mut fd: &File, len: i64) -> LrResult<()> {
        // Always hash from the beginning
        fd.seek(SeekFrom::Start(0)).map_err(|e| {
            LrError::new(
                LrRc::Io,
                format!("Cannot seek to the begin of the file: {}", e),
            )
        })?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut remaining = len;
        loop {
            let want = if remaining < 0 {
                buf.len()
            } else if remaining == 0 {
                break;
            } else {
                std::cmp::min(remaining as usize, buf.len())
            };
            match fd.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => {
                    self.update(&buf[..n]);
                    if remaining > 0 {
                        remaining -= n as i64;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(LrError::new(
                        LrRc::Io,
                        format!("read({}) failed: {}", fd.as_raw_fd(), e),
                    ))
                }
            }
        }
        if remaining > 0 {
            return Err(LrError::new(
                LrRc::Io,
                format!("read({}) failed: Unexpected end of file", fd.as_raw_fd()),
            ));
        }
        Ok(())
    }

    /// Finalize to lowercase hex string. Consumes the context
    /// (like the C API).
    pub fn final_hex(self) -> String {
        use md5::Digest as _;
        let bytes: Vec<u8> = match self {
            ChecksumCtx::Md5(d) => d.finalize().to_vec(),
            ChecksumCtx::Sha1(d) => d.finalize().to_vec(),
            ChecksumCtx::Sha224(d) => d.finalize().to_vec(),
            ChecksumCtx::Sha256(d) => d.finalize().to_vec(),
            ChecksumCtx::Sha384(d) => d.finalize().to_vec(),
            ChecksumCtx::Sha512(d) => d.finalize().to_vec(),
        };
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Hash the whole file, from the start.
pub fn checksum_fd(type_: ChecksumType, fd: File) -> LrResult<String> {
    checksum_file(type_, &fd)
}

pub(crate) fn checksum_file(type_: ChecksumType, mut file: &File) -> LrResult<String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| LrError::new(LrRc::Io, format!("lseek() failed: {}", e)))?;
    let mut ctx = ChecksumCtx::new(type_)?;
    ctx.update_file(file, -1)?;
    Ok(ctx.final_hex())
}

pub const XATTR_CHKSUM_PREFIX: &str = "user.librepo.checksum.";
pub const XATTR_CHKSUM_MTIME: &str = "user.librepo.checksum.mtime";

/// Implements `lr_checksum_clear_cache`.
pub fn clear_cache(fd: File) {
    clear_file_cache(&fd);
}

pub(crate) fn clear_file_cache(fd: &File) {
    let raw = fd.as_raw_fd();
    unsafe {
        // Remove mtime attribute first; that is sufficient for invalidation.
        libc::fremovexattr(raw, c_str(XATTR_CHKSUM_MTIME).as_ptr());
        let mut len = libc::flistxattr(raw, std::ptr::null_mut(), 0);
        if len <= 0 {
            return;
        }
        let mut buf = vec![0u8; len as usize];
        len = libc::flistxattr(raw, buf.as_mut_ptr() as *mut libc::c_char, buf.len() as _);
        if len <= 0 {
            return;
        }
        let mut off = 0usize;
        while off < len as usize {
            let end = buf[off..].iter().position(|&b| b == 0).map(|p| off + p).unwrap();
            let attr = &buf[off..end];
            if attr.starts_with(XATTR_CHKSUM_PREFIX.as_bytes()) {
                let name = std::ffi::CString::new(attr).unwrap();
                libc::fremovexattr(raw, name.as_ptr());
            }
            off = end + 1;
        }
    }
}

pub(crate) fn c_str(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s).unwrap()
}

fn fgetxattr_str(fd: i32, name: &CStr) -> Result<String, i32> {
    let mut buf = [0u8; 256];
    let n = unsafe {
        libc::fgetxattr(
            fd,
            name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap());
    }
    Ok(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

fn fsetxattr_str(fd: i32, name: &CStr, value: &str) -> bool {
    unsafe {
        libc::fsetxattr(
            fd,
            name.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
        ) == 0
    }
}

struct CacheEntry {
    timestamp: String,
    checksum_key: CString,
}

enum CacheLookup {
    Hit(String),
    Miss(Option<CacheEntry>),
}

impl CacheEntry {
    fn for_file(file: &File, kind: ChecksumType) -> Option<Self> {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata().ok()?;
        let timestamp = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
        (timestamp != -1).then(|| Self {
            timestamp: timestamp.to_string(),
            checksum_key: c_str(&format!("{XATTR_CHKSUM_PREFIX}{}", kind.name())),
        })
    }

    fn lookup(
        self,
        file: &File,
        mut read: impl FnMut(&CStr) -> Result<String, i32>,
    ) -> CacheLookup {
        match read(&c_str(XATTR_CHKSUM_MTIME)) {
            Ok(mtime) if mtime == self.timestamp => {
                if let Ok(checksum) = read(&self.checksum_key) {
                    return CacheLookup::Hit(checksum);
                }
            }
            Ok(_) => clear_file_cache(file),
            Err(libc::ENOTSUP) => return CacheLookup::Miss(None),
            Err(_) => {}
        }
        CacheLookup::Miss(Some(self))
    }

    fn persist(self, file: &File, checksum: &str) -> LrResult<()> {
        let raw = file.as_raw_fd();
        self.persist_with(
            checksum,
            || {
                if unsafe { libc::fsync(raw) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            },
            |key, value| fsetxattr_str(raw, key, value),
        )
    }

    fn persist_with(
        self,
        checksum: &str,
        sync: impl FnOnce() -> io::Result<()>,
        mut write: impl FnMut(&CStr, &str) -> bool,
    ) -> LrResult<()> {
        // Finish syncing data before attempting either cache write.
        if let Err(err) = sync() {
            if !matches!(err.raw_os_error(), Some(libc::EROFS | libc::EINVAL)) {
                return Err(LrError::new(LrRc::File, format!("fsync failed: {err}")));
            }
        }
        write(&c_str(XATTR_CHKSUM_MTIME), &self.timestamp);
        write(&self.checksum_key, checksum);
        Ok(())
    }
}

/// Compare and report the digest.
///
/// When `digest` is supplied, use it instead of hashing the file on a cache miss.
pub fn checksum_fd_compare_digest(
    type_: ChecksumType,
    fd: File,
    expected: &str,
    digest: Option<&str>,
    caching: bool,
) -> LrResult<(bool, Option<String>)> {
    compare_file_digest(type_, &fd, expected, digest, caching)
}

pub(crate) fn compare_file_digest(
    type_: ChecksumType,
    file: &File,
    expected: &str,
    digest: Option<&str>,
    caching: bool,
) -> LrResult<(bool, Option<String>)> {
    let cache = if caching {
        CacheEntry::for_file(file, type_)
            .map(|entry| entry.lookup(file, |key| fgetxattr_str(file.as_raw_fd(), key)))
    } else {
        None
    };
    let pending = match cache {
        Some(CacheLookup::Hit(checksum)) => return Ok((checksum == expected, Some(checksum))),
        Some(CacheLookup::Miss(pending)) => pending,
        None => None,
    };

    let checksum = match digest {
        Some(d) => d.to_string(),
        None => checksum_file(type_, file)?,
    };
    let matches = checksum == expected;
    if matches {
        if let Some(entry) = pending {
            entry.persist(file, &checksum)?;
        }
    }
    Ok((matches, Some(checksum)))
}

// Below 1 MiB, looking up rejected xattrs can cost enough to regress
// preflight. Use the already resolved package size rather than another stat.
const TRANSIENT_LOOKUP_MIN_SIZE: i64 = 1024 * 1024;

/// Compare an existing package before scheduling a transfer. For transient
/// requests, only a current, matching cached digest can skip hashing. A miss
/// must not change the cache. `size` is used only to qualify this optimization.
pub fn checksum_package_preflight(
    type_: ChecksumType,
    fd: File,
    expected: &str,
    transient: bool,
    size: i64,
) -> LrResult<bool> {
    if transient && size >= TRANSIENT_LOOKUP_MIN_SIZE && transient_cache_hit(type_, &fd, expected) {
        return Ok(true);
    }
    checksum_fd_compare(type_, fd, expected, !transient).map(|(matches, _)| matches)
}

/// Whether the checksum cache of `file` is current and records `expected`;
/// never hashes and never writes.
pub(crate) fn cached_digest_matches(type_: ChecksumType, file: &File, expected: &str) -> bool {
    transient_cache_hit(type_, file, expected)
}

fn transient_cache_hit(type_: ChecksumType, file: &File, expected: &str) -> bool {
    let raw = file.as_raw_fd();
    // Check for a marker before doing any metadata work on a cold file.
    let Ok(mtime) = fgetxattr_str(raw, &c_str(XATTR_CHKSUM_MTIME)) else {
        return false;
    };
    let Some(entry) = CacheEntry::for_file(file, type_) else {
        return false;
    };
    mtime == entry.timestamp
        && fgetxattr_str(raw, &entry.checksum_key).is_ok_and(|digest| digest == expected)
        && is_canonical_digest(type_, expected)
}

fn is_canonical_digest(type_: ChecksumType, digest: &str) -> bool {
    let len = match type_ {
        ChecksumType::Unknown => return false,
        ChecksumType::Md5 => 32,
        ChecksumType::Sha1 => 40,
        ChecksumType::Sha224 => 56,
        ChecksumType::Sha256 => 64,
        ChecksumType::Sha384 => 96,
        ChecksumType::Sha512 => 128,
    };
    digest.len() == len
        && digest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Implements `lr_checksum_fd_compare`.
pub fn checksum_fd_compare(
    type_: ChecksumType,
    fd: std::fs::File,
    expected: &str,
    caching: bool,
) -> LrResult<(bool, Option<String>)> {
    checksum_fd_compare_digest(type_, fd, expected, None, caching)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmpfile_with(data: &[u8]) -> std::fs::File {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(data).unwrap();
        f
    }

    #[test]
    fn checksum_names() {
        assert_eq!(ChecksumType::from_name("md5"), ChecksumType::Md5);
        assert_eq!(ChecksumType::from_name("SHA256"), ChecksumType::Sha256);
        assert_eq!(ChecksumType::from_name("sha"), ChecksumType::Sha1);
        assert_eq!(ChecksumType::from_name("sha1"), ChecksumType::Sha1);
        assert_eq!(ChecksumType::from_name("sha512"), ChecksumType::Sha512);
        assert_eq!(ChecksumType::from_name("rot13"), ChecksumType::Unknown);
        assert_eq!(ChecksumType::from_name("012345678"), ChecksumType::Unknown);
        assert_eq!(ChecksumType::Md5.name(), "md5");
    }

    #[test]
    fn known_digests() {
        let f = tmpfile_with(b"abcd");
        assert_eq!(
            checksum_fd(ChecksumType::Md5, f).unwrap(),
            "e2fc714c4727ee9395f324cd2e7f331f"
        );
        let f = tmpfile_with(b"abcd");
        assert_eq!(
            checksum_fd(ChecksumType::Sha256, f).unwrap(),
            "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589"
        );
    }

    #[test]
    fn streaming_matches_whole_file() {
        let data = vec![0x42u8; 100_000];
        let f = tmpfile_with(&data);
        let whole = checksum_fd(ChecksumType::Sha384, f).unwrap();

        let f2 = tmpfile_with(&data);
        let mut f2 = f2;
        use std::io::Seek;
        f2.seek(std::io::SeekFrom::Start(0)).unwrap();
        let mut ctx = ChecksumCtx::new(ChecksumType::Sha384).unwrap();
        ctx.update_fd(f2, -1).unwrap();
        assert_eq!(ctx.final_hex(), whole);
    }

    #[test]
    fn update_fd_short_read_errors() {
        let f = tmpfile_with(b"abc");
        let mut ctx = ChecksumCtx::new(ChecksumType::Sha256).unwrap();
        let err = ctx.update_fd(f, 100).unwrap_err();
        assert_eq!(err.code, LrRc::Io);
    }

    #[test]
    fn compare_with_cache_roundtrip() {
        let f = tmpfile_with(b"abcd");
        let expected = "e2fc714c4727ee9395f324cd2e7f331f";
        let (matches, calculated) =
            checksum_fd_compare(ChecksumType::Md5, f.try_clone().unwrap(), expected, true).unwrap();
        assert!(matches);
        assert_eq!(calculated.as_deref(), Some(expected));

        // Second run should hit the xattr cache and still match.
        let (matches, calculated) =
            checksum_fd_compare(ChecksumType::Md5, f, expected, true).unwrap();
        assert!(matches);
        assert_eq!(calculated.as_deref(), Some(expected));
    }

    #[test]
    fn compare_mismatch() {
        let f = tmpfile_with(b"abcd");
        let (matches, _) =
            checksum_fd_compare(ChecksumType::Sha256, f, "deadbeef", false).unwrap();
        assert!(!matches);
    }

    const MD5_ABCD: &str = "e2fc714c4727ee9395f324cd2e7f331f";
    const SHA256_ABCD: &str = "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589";
    const MD5_KEY: &str = "user.librepo.checksum.md5";
    const SHA256_KEY: &str = "user.librepo.checksum.sha256";

    fn attr(file: &File, key: &str) -> Result<String, i32> {
        fgetxattr_str(file.as_raw_fd(), &c_str(key))
    }

    #[test]
    fn transient_package_preflight_uses_a_current_matching_digest_without_reading() {
        let mut file = tmpfile_with(b"abcd");
        let kind = ChecksumType::Sha256;
        assert!(
            checksum_package_preflight(kind, file.try_clone().unwrap(), SHA256_ABCD, false, 4)
                .unwrap()
        );
        let marker = attr(&file, XATTR_CHKSUM_MTIME).unwrap();
        file.seek(SeekFrom::Start(1)).unwrap();
        assert!(
            checksum_package_preflight(
                kind, file.try_clone().unwrap(), SHA256_ABCD, true, TRANSIENT_LOOKUP_MIN_SIZE,
            ).unwrap()
        );
        assert_eq!(file.stream_position().unwrap(), 1);
        assert_eq!(attr(&file, XATTR_CHKSUM_MTIME), Ok(marker));
        assert_eq!(attr(&file, SHA256_KEY).as_deref(), Ok(SHA256_ABCD));

        assert!(
            checksum_package_preflight(kind, file.try_clone().unwrap(), SHA256_ABCD, true, 4)
                .unwrap()
        );
        assert_eq!(file.stream_position().unwrap(), 4);
        file.seek(SeekFrom::Start(1)).unwrap();

        // The standalone no-cache API still reads the file even on this hit.
        assert!(
            checksum_fd_compare(kind, file.try_clone().unwrap(), SHA256_ABCD, false)
                .unwrap()
                .0
        );
        assert_eq!(file.stream_position().unwrap(), 4);
    }

    #[test]
    fn transient_package_preflight_rehashes_missing_or_unusable_entries_without_publishing() {
        let mut file = tmpfile_with(b"abcd");
        let kind = ChecksumType::Sha256;
        let check = |file: &File, expected| {
            checksum_package_preflight(
                kind, file.try_clone().unwrap(), expected, true, TRANSIENT_LOOKUP_MIN_SIZE,
            )
            .unwrap()
        };
        for _ in 0..2 {
            file.rewind().unwrap();
            assert!(check(&file, SHA256_ABCD));
            assert_eq!(file.stream_position().unwrap(), 4);
            assert_eq!(attr(&file, XATTR_CHKSUM_MTIME), Err(libc::ENODATA));
            assert_eq!(attr(&file, SHA256_KEY), Err(libc::ENODATA));
        }

        // A different algorithm may already have published a current marker.
        assert!(checksum_package_preflight(
            ChecksumType::Md5,
            file.try_clone().unwrap(),
            MD5_ABCD,
            false,
            4,
        )
        .unwrap());
        let marker = attr(&file, XATTR_CHKSUM_MTIME).unwrap();
        file.rewind().unwrap();
        assert!(check(&file, SHA256_ABCD));
        assert_eq!(file.stream_position().unwrap(), 4);
        assert_eq!(attr(&file, SHA256_KEY), Err(libc::ENODATA));

        // Never allow an attribute to turn an impossible, noncanonical
        // expected digest into a successful verification.
        let wrong = "0".repeat(SHA256_ABCD.len());
        let uppercase = SHA256_ABCD.to_ascii_uppercase();
        for malformed in ["not-a-digest", &uppercase] {
            assert!(fsetxattr_str(
                file.as_raw_fd(),
                &c_str(SHA256_KEY),
                malformed
            ));
            file.rewind().unwrap();
            assert!(!check(&file, malformed));
            assert_eq!(file.stream_position().unwrap(), 4);
        }
        for cached in ["not-a-digest", &wrong] {
            assert!(fsetxattr_str(file.as_raw_fd(), &c_str(SHA256_KEY), cached));
            file.rewind().unwrap();
            assert!(check(&file, SHA256_ABCD));
            assert_eq!(file.stream_position().unwrap(), 4);
            assert_eq!(attr(&file, SHA256_KEY).as_deref(), Ok(cached));
            assert_eq!(
                attr(&file, XATTR_CHKSUM_MTIME).as_deref(),
                Ok(marker.as_str())
            );
            assert_eq!(attr(&file, MD5_KEY).as_deref(), Ok(MD5_ABCD));
        }
    }

    #[test]
    fn transient_package_preflight_rejects_stale_digests_without_clearing_attrs() {
        let mut file = tmpfile_with(b"abcd");
        let kind = ChecksumType::Sha256;
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567_890);
        file.set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        assert!(
            checksum_package_preflight(kind, file.try_clone().unwrap(), SHA256_ABCD, false, 4)
                .unwrap()
        );
        let marker = attr(&file, XATTR_CHKSUM_MTIME).unwrap();
        file.rewind().unwrap();
        file.write_all(b"dcba").unwrap();
        file.set_times(
            std::fs::FileTimes::new().set_modified(mtime + std::time::Duration::from_secs(1)),
        )
        .unwrap();
        assert!(
            !checksum_package_preflight(
                kind, file.try_clone().unwrap(), SHA256_ABCD, true, TRANSIENT_LOOKUP_MIN_SIZE,
            )
                .unwrap()
        );
        assert_eq!(attr(&file, XATTR_CHKSUM_MTIME), Ok(marker));
        assert_eq!(attr(&file, SHA256_KEY).as_deref(), Ok(SHA256_ABCD));
    }

    #[test]
    fn stale_mtime_invalidates_all_algorithms_even_on_mismatch() {
        let mut file = tmpfile_with(b"abcd");
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::new(1_234_567_890, 123_456_789);
        file.set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        for (kind, expected) in [
            (ChecksumType::Md5, MD5_ABCD),
            (ChecksumType::Sha256, SHA256_ABCD),
        ] {
            assert!(
                compare_file_digest(kind, &file, expected, None, true)
                    .unwrap()
                    .0
            );
        }
        assert_eq!(
            attr(&file, XATTR_CHKSUM_MTIME).as_deref(),
            Ok("1234567890123456789")
        );
        assert_eq!(attr(&file, MD5_KEY).as_deref(), Ok(MD5_ABCD));
        assert_eq!(attr(&file, SHA256_KEY).as_deref(), Ok(SHA256_ABCD));

        file.rewind().unwrap();
        file.write_all(b"dcba").unwrap();
        file.set_times(
            std::fs::FileTimes::new().set_modified(mtime + std::time::Duration::from_secs(1)),
        )
        .unwrap();
        assert!(
            !compare_file_digest(ChecksumType::Md5, &file, MD5_ABCD, None, true)
                .unwrap()
                .0
        );
        for key in [XATTR_CHKSUM_MTIME, MD5_KEY, SHA256_KEY] {
            assert_eq!(attr(&file, key), Err(libc::ENODATA));
        }
    }

    #[test]
    fn cache_hit_disabled_cache_and_digest_miss_preserve_seek_semantics() {
        let file = tmpfile_with(b"abcd");
        let mut shared = file.try_clone().unwrap();
        shared.seek(SeekFrom::Start(1)).unwrap();
        let compare = |kind, expected, digest, caching| {
            checksum_fd_compare_digest(kind, file.try_clone().unwrap(), expected, digest, caching)
                .unwrap()
        };
        assert!(compare(ChecksumType::Md5, MD5_ABCD, Some(MD5_ABCD), true).0);
        assert!(compare(ChecksumType::Md5, MD5_ABCD, Some("unused"), true).0);
        assert_eq!(shared.stream_position().unwrap(), 1);
        assert!(!compare(ChecksumType::Md5, MD5_ABCD, Some("different"), false).0);
        assert_eq!(attr(&file, MD5_KEY).as_deref(), Ok(MD5_ABCD));
        assert_eq!(shared.stream_position().unwrap(), 1);
        assert!(compare(ChecksumType::Sha256, SHA256_ABCD, None, false).0);
        assert_eq!(attr(&file, SHA256_KEY), Err(libc::ENODATA));
        assert_eq!(shared.stream_position().unwrap(), 4);
    }

    #[test]
    fn unsupported_mtime_xattr_disables_persistence_but_missing_does_not() {
        let file = tmpfile_with(b"abcd");
        let lookup = |errno| {
            CacheEntry::for_file(&file, ChecksumType::Md5)
                .unwrap()
                .lookup(&file, |key| {
                    assert_eq!(key.to_bytes(), XATTR_CHKSUM_MTIME.as_bytes());
                    Err(errno)
                })
        };
        assert!(matches!(lookup(libc::ENOTSUP), CacheLookup::Miss(None)));
        assert!(matches!(lookup(libc::ENODATA), CacheLookup::Miss(Some(_))));
    }

    #[test]
    fn hard_sync_errors_stop_publication_and_tolerated_errors_keep_write_order() {
        for (errno, tolerated) in [
            (libc::EIO, false),
            (libc::EINTR, false),
            (libc::EROFS, true),
            (libc::EINVAL, true),
        ] {
            let file = tmpfile_with(b"abcd");
            let entry = CacheEntry::for_file(&file, ChecksumType::Md5).unwrap();
            let events = std::cell::RefCell::new(Vec::new());
            let result = entry.persist_with(
                MD5_ABCD,
                || {
                    events.borrow_mut().push("sync".to_owned());
                    Err(io::Error::from_raw_os_error(errno))
                },
                |key, _| {
                    events.borrow_mut().push(key.to_str().unwrap().to_owned());
                    false // Both xattr writes are best effort, independently.
                },
            );
            if tolerated {
                result.unwrap();
                assert_eq!(*events.borrow(), ["sync", XATTR_CHKSUM_MTIME, MD5_KEY]);
            } else {
                let err = result.unwrap_err();
                assert_eq!(err.code, LrRc::File);
                assert_eq!(
                    err.msg,
                    format!("fsync failed: {}", io::Error::from_raw_os_error(errno))
                );
                assert_eq!(*events.borrow(), ["sync"]);
            }
        }
    }

    #[test]
    fn incomplete_publication_after_invalidation_cannot_reuse_old_digest() {
        for failed_key in [XATTR_CHKSUM_MTIME, MD5_KEY] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("output");
            std::fs::write(&path, b"abcd").unwrap();
            let file = File::options().read(true).write(true).open(&path).unwrap();
            assert!(
                compare_file_digest(ChecksumType::Md5, &file, MD5_ABCD, None, true)
                    .unwrap()
                    .0
            );
            clear_file_cache(&file);
            std::fs::write(&path, b"dcba").unwrap();
            let digest = checksum_file(ChecksumType::Md5, &file).unwrap();
            let entry = CacheEntry::for_file(&file, ChecksumType::Md5).unwrap();
            entry
                .persist_with(
                    &digest,
                    || file.sync_all(),
                    |key, value| {
                        key.to_bytes() != failed_key.as_bytes()
                            && fsetxattr_str(file.as_raw_fd(), key, value)
                    },
                )
                .unwrap();
            drop(file);

            let reopened = File::open(&path).unwrap();
            assert_eq!(attr(&reopened, failed_key), Err(libc::ENODATA));
            let (matches, actual) =
                compare_file_digest(ChecksumType::Md5, &reopened, MD5_ABCD, None, true).unwrap();
            assert!(!matches);
            assert_eq!(actual.as_deref(), Some(digest.as_str()));
        }
    }

    #[test]
    fn persistence_uses_the_open_inode_not_a_reused_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("output");
        std::fs::write(&path, b"abcd").unwrap();
        let original = File::open(&path).unwrap();
        std::fs::rename(&path, dir.path().join("renamed")).unwrap();
        std::fs::write(&path, b"dcba").unwrap();

        assert!(
            compare_file_digest(ChecksumType::Md5, &original, MD5_ABCD, None, true)
                .unwrap()
                .0
        );
        assert_eq!(attr(&original, MD5_KEY).as_deref(), Ok(MD5_ABCD));
        let replacement = File::open(&path).unwrap();
        assert_eq!(attr(&replacement, MD5_KEY), Err(libc::ENODATA));
        assert!(
            !compare_file_digest(ChecksumType::Md5, &replacement, MD5_ABCD, None, true)
                .unwrap()
                .0
        );
    }

    #[test]
    fn clear_cache_removes_attrs() {
        let f = tmpfile_with(b"abcd");
        let expected = "e2fc714c4727ee9395f324cd2e7f331f";
        let _ = checksum_fd_compare(ChecksumType::Md5, f.try_clone().unwrap(), expected, true);
        clear_cache(f.try_clone().unwrap());
        use std::os::unix::io::AsRawFd as _;
        unsafe {
            let n = libc::fgetxattr(
                f.as_raw_fd(),
                c_str(XATTR_CHKSUM_MTIME).as_ptr(),
                std::ptr::null_mut(),
                0,
            );
            assert!(n < 0, "mtime attr should be gone");
        }
    }
}
