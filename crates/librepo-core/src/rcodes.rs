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

//! librepo return codes (`LrRc`) and error domains.
//!
//! Numeric values must match the C enum in rcodes.h exactly.

/// Librepo return/error codes (`LrRc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum LrRc {
    Ok = 0,
    BadFuncArg = 1,
    BadOptArg = 2,
    UnknownOpt = 3,
    CurlSetopt = 4,
    AlreadyUsedResult = 5,
    IncompleteResult = 6,
    CurlDup = 7,
    Curl = 8,
    CurlM = 9,
    BadStatus = 10,
    TemporaryErr = 11,
    NotLocal = 12,
    CannotCreateDir = 13,
    Io = 14,
    MlBad = 15,
    MlXml = 16,
    BadChecksum = 17,
    RepomdXml = 18,
    NoUrl = 19,
    CannotCreateTmp = 20,
    UnknownChecksum = 21,
    BadUrl = 22,
    GpgNotSupported = 23,
    GpgError = 24,
    BadGpg = 25,
    IncompleteRepo = 26,
    Interrupted = 27,
    Sigaction = 28,
    AlreadyDownloaded = 29,
    Unfinished = 30,
    Select = 31,
    OpenSsl = 32,
    Memory = 33,
    XmlParser = 34,
    CbInterrupted = 35,
    Repomd = 36,
    Value = 37,
    NotSet = 38,
    File = 39,
    KeyFile = 40,
    /// Zchunk error.
    Zck = 41,
    /// Sentinel; the enum is open-ended, values >= this are unknown.
    UnknownError = 42,
}

impl LrRc {
    /// The raw integer value used in the C ABI and in GError codes.
    pub fn code(self) -> i32 {
        self as i32
    }

    /// Parse from raw code.
    pub fn from_code(code: i32) -> Option<LrRc> {
        RC_TABLE
            .iter()
            .find(|(c, _, _)| *c == code)
            .map(|&(_, rc, _)| rc)
    }
}

/// Single source for the code <-> variant <-> message triplets, keeping
/// `from_code` and `strerror` in sync.  Numeric values are the frozen C ABI.
const RC_TABLE: &[(i32, LrRc, &str)] = &[
    (0, LrRc::Ok, "No error"),
    (1, LrRc::BadFuncArg, "Bad function argument(s)"),
    (2, LrRc::BadOptArg, "Bad argument of a handle option"),
    (3, LrRc::UnknownOpt, "Unknown option"),
    (4, LrRc::CurlSetopt, "curl_*_setopt() failed (too old curl version?)"),
    (5, LrRc::AlreadyUsedResult, "LrResult object is not clean"),
    (6, LrRc::IncompleteResult, "LrResult object doesn't contain all needed info"),
    (7, LrRc::CurlDup, "Cannot duplicate curl handle"),
    (8, LrRc::Curl, "An Curl handle error"),
    (9, LrRc::CurlM, "An Curl multi handle error"),
    (10, LrRc::BadStatus, "Error HTTP/FTP status code"),
    (11, LrRc::TemporaryErr, "Temporary error (operation timeout, ...), next try could work"),
    (12, LrRc::NotLocal, "Repository URL is not a local path"),
    (13, LrRc::CannotCreateDir, "Cannot create output directory"),
    (14, LrRc::Io, "Input/Output error"),
    (15, LrRc::MlBad, "Bad mirrorlist or metalink file"),
    (16, LrRc::MlXml, "Metalink XML parse error"),
    (17, LrRc::BadChecksum, "Bad checksum"),
    (18, LrRc::RepomdXml, "repomd.xml XML parse error"),
    (19, LrRc::NoUrl, "Usable URL not found"),
    (20, LrRc::CannotCreateTmp, "Cannot create temp directory"),
    (21, LrRc::UnknownChecksum, "Unknown type of checksum is needed to verify one or more file(s)"),
    (22, LrRc::BadUrl, "Bad URL specified"),
    (23, LrRc::GpgNotSupported, "GPGME protocol is not supported"),
    (24, LrRc::GpgError, "Error while GPG check"),
    (25, LrRc::BadGpg, "Bad GPG signature"),
    (26, LrRc::IncompleteRepo, "Repository metadata are not complete"),
    (27, LrRc::Interrupted, "Interrupted by SIGINT"),
    (28, LrRc::Sigaction, "Cannot set own signal handler - sigaction system call failed"),
    (29, LrRc::AlreadyDownloaded, "File already exists and checksum is ok"),
    (30, LrRc::Unfinished, "Download wasn't or cannot be finished"),
    (31, LrRc::Select, "select() call failed"),
    (32, LrRc::OpenSsl, "OpenSSL library related error"),
    (33, LrRc::Memory, "Cannot allocate more memory"),
    (34, LrRc::XmlParser, "XML parser error"),
    (35, LrRc::CbInterrupted, "Interrupted by user cb"),
    (36, LrRc::Repomd, "Error in repomd.xml"),
    (37, LrRc::Value, "Bad value (no value, unknown unit, etc.)"),
    (38, LrRc::NotSet, "Requested option/value is not set"),
    (39, LrRc::File, "File operation error"),
    (40, LrRc::KeyFile, "Key file parsing error"),
    (41, LrRc::Zck, "Zchunk error"),
];

/// Implements `lr_strerror`.
pub fn strerror(rc: i32) -> &'static str {
    RC_TABLE
        .iter()
        .find(|(c, _, _)| *c == rc)
        .map(|&(_, _, msg)| msg)
        .unwrap_or("Unknown error")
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
        write!(f, "{}: {}", strerror(self.code.code()), self.msg)
    }
}

impl std::error::Error for LrError {}

pub type LrResult<T> = Result<T, LrError>;

/// GQuark static strings for the librepo error domains (one per module).
pub mod quarks {
    pub const CHECKSUM: &str = "lr_checksum_error";
    pub const DOWNLOADER: &str = "lr_downloader_error";
    pub const FASTESTMIRROR: &str = "lr_fastestmirror_error";
    pub const GPG: &str = "lr_gpg_error";
    pub const HANDLE: &str = "lr_handle_error";
    pub const METALINK: &str = "lr_metalink_error";
    pub const MIRRORLIST: &str = "lr_mirrorlist_error";
    pub const PACKAGE_DOWNLOADER: &str = "lr_package_downloader_error";
    pub const REPOCONF: &str = "lr_repoconf_error";
    pub const REPOMD: &str = "lr_repomd_error";
    pub const REPOUTIL_YUM: &str = "lr_repoutil_yum_error";
    pub const RESULT: &str = "lr_result_error";
    pub const XML_PARSER: &str = "lr_xml_parser_error";
    pub const YUM: &str = "lr_yum_error";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_match_c_abi() {
        assert_eq!(LrRc::Ok.code(), 0);
        assert_eq!(LrRc::BadChecksum.code(), 17);
        assert_eq!(LrRc::Zck.code(), 41);
        assert_eq!(LrRc::UnknownError.code(), 42);
    }

    #[test]
    fn table_matches_enum() {
        for (code, rc, _) in RC_TABLE {
            assert_eq!(rc.code(), *code, "table entry for {}", code);
        }
        for code in 0..=41 {
            assert!(LrRc::from_code(code).is_some(), "missing code {}", code);
        }
        assert!(LrRc::from_code(42).is_none());
        assert_eq!(strerror(42), "Unknown error");
    }

    #[test]
    fn strerror_matches() {
        assert_eq!(strerror(0), "No error");
        assert_eq!(strerror(17), "Bad checksum");
        assert_eq!(strerror(9999), "Unknown error");
    }
}
