// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Checksum calculation and checking.
//!
//! Digests are provided by pure-Rust implementations (RustCrypto).  The
//! extended-attribute cache is shared with every other librepo user of the
//! files: `user.librepo.checksum.<type>`, and `user.librepo.checksum.mtime`
//! holding `sec*1e9 + nsec`.

use std::io::{Read, Seek, SeekFrom};

use md5::{Digest as _, Md5};
use sha1::{Digest as _, Sha1};
use sha2::{Digest as _, Sha224, Sha256, Sha384, Sha512};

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

/// librepo error: code + message (the Rust-side stand-in for GError).
#[derive(Debug, Clone)]
pub struct LrError {
    pub code: LrRc,
    pub msg: String,
}

impl LrError {
    pub fn new(code: LrRc, msg: impl Into<String>) -> Self {
        LrError {
            code,
            msg: msg.into(),
        }
    }
}

impl std::fmt::Display for LrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", crate::rcodes::strerror(self.code.code()), self.msg)
    }
}

impl std::error::Error for LrError {}

pub type LrResult<T> = Result<T, LrError>;

/// Streaming checksum context.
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
            ChecksumType::Md5 => ChecksumCtx::Md5(Md5::new()),
            ChecksumType::Sha1 => ChecksumCtx::Sha1(Sha1::new()),
            ChecksumType::Sha224 => ChecksumCtx::Sha224(Sha224::new()),
            ChecksumType::Sha256 => ChecksumCtx::Sha256(Sha256::new()),
            ChecksumType::Sha384 => ChecksumCtx::Sha384(Sha384::new()),
            ChecksumType::Sha512 => ChecksumCtx::Sha512(Sha512::new()),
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
    pub fn update_fd(&mut self, mut fd: std::fs::File, len: i64) -> LrResult<()> {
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
                        format!("read({}) failed: {}", fd_raw(&fd), e),
                    ))
                }
            }
        }
        if remaining > 0 {
            return Err(LrError::new(
                LrRc::Io,
                format!("read({}) failed: Unexpected end of file", fd_raw(&fd)),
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

fn fd_raw(f: &std::fs::File) -> i32 {
    f.as_raw_fd()
}

use std::os::unix::io::AsRawFd;

/// Hash the whole file, from the start.
pub fn checksum_fd(type_: ChecksumType, fd: std::fs::File) -> LrResult<String> {
    let mut file = fd;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| LrError::new(LrRc::Io, format!("lseek() failed: {}", e)))?;
    let mut ctx = ChecksumCtx::new(type_)?;
    ctx.update_fd(file, -1)?;
    Ok(ctx.final_hex())
}

pub const XATTR_CHKSUM_PREFIX: &str = "user.librepo.checksum.";
pub const XATTR_CHKSUM_MTIME: &str = "user.librepo.checksum.mtime";

/// Implements `lr_checksum_clear_cache`.
pub fn clear_cache(fd: std::fs::File) {
    use std::os::unix::io::AsRawFd as _;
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

/// One xattr fetch; `Ok(None)` = attribute not present.
unsafe fn fgetxattr_str(fd: i32, name: &std::ffi::CString) -> Result<Option<String>, i32> {
    let mut buf = [0u8; 256];
    let n = unsafe {
        libc::fgetxattr(fd, name.as_ptr(), buf.as_mut_ptr() as *mut libc::c_void, buf.len())
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap());
    }
    Ok(Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
}

fn fsetxattr_str(fd: i32, name: &std::ffi::CString, value: &str) -> bool {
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

/// Compare a file's checksum with the expected one.
///
/// * `digest`: when `Some`, use this pre-computed hex digest instead of
///   hashing the file.
/// * Returns `(matches, calculated, caching_updated)`.
#[allow(clippy::too_many_arguments)]
pub fn checksum_fd_compare_digest(
    type_: ChecksumType,
    mut fd: std::fs::File,
    expected: &str,
    digest: Option<&str>,
    mut caching: bool,
) -> LrResult<(bool, Option<String>)> {
    use std::os::unix::io::AsRawFd as _;

    // Nanosecond-precision mtime.
    let mut timestamp: i64 = -1;
    if caching {
        if let Ok(meta) = fd.metadata() {
            use std::os::unix::fs::MetadataExt as _;
            let mtime = meta.mtime() as i64;
            let mtime_nsec = meta.mtime_nsec() as i64;
            timestamp = mtime * 1_000_000_000 + mtime_nsec;
        }
    }
    let timestamp_str = timestamp.to_string();
    let checksum_key = c_str(&format!("{}{}", XATTR_CHKSUM_PREFIX, type_.name()));

    if caching && timestamp != -1 {
        let raw = fd.as_raw_fd();
        unsafe {
            match fgetxattr_str(raw, &c_str(XATTR_CHKSUM_MTIME)) {
                Ok(Some(cached_mtime)) => {
                    if cached_mtime == timestamp_str {
                        if let Ok(Some(cached)) = fgetxattr_str(raw, &checksum_key) {
                            let matches = cached == expected;
                            return Ok((matches, Some(cached)));
                        }
                    } else {
                        clear_cache(fd.try_clone().expect("dup fd"));
                    }
                }
                Ok(None) => {}
                Err(libc::ENOTSUP) => caching = false,
                Err(_) => {}
            }
        }
    }

    let checksum = match digest {
        Some(d) => d.to_string(),
        None => checksum_fd(type_, fd.try_clone().expect("dup fd"))?,
    };

    let matches = checksum == expected;

    if caching && matches && timestamp != -1 {
        // Crash safety: fsync data, then store xattrs.  (fsync failures on
        // EROFS/EINVAL are ignored.)
        let raw = fd.as_raw_fd();
        let rc = unsafe { libc::fsync(raw) };
        if rc != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap();
            if errno != libc::EROFS && errno != libc::EINVAL {
                return Err(LrError::new(
                    LrRc::File,
                    format!(
                        "fsync failed: {}",
                        std::io::Error::from_raw_os_error(errno)
                    ),
                ));
            }
        }
        let raw = fd.as_raw_fd();
        fsetxattr_str(raw, &c_str(XATTR_CHKSUM_MTIME), &timestamp_str);
        fsetxattr_str(raw, &checksum_key, &checksum);
    }

    Ok((matches, Some(checksum)))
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
