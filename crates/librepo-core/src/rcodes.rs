// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
    /// Zchunk error (kept for ABI compatibility; librepo-rs has no zchunk
    /// support built in).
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
        use LrRc::*;
        Some(match code {
            0 => Ok,
            1 => BadFuncArg,
            2 => BadOptArg,
            3 => UnknownOpt,
            4 => CurlSetopt,
            5 => AlreadyUsedResult,
            6 => IncompleteResult,
            7 => CurlDup,
            8 => Curl,
            9 => CurlM,
            10 => BadStatus,
            11 => TemporaryErr,
            12 => NotLocal,
            13 => CannotCreateDir,
            14 => Io,
            15 => MlBad,
            16 => MlXml,
            17 => BadChecksum,
            18 => RepomdXml,
            19 => NoUrl,
            20 => CannotCreateTmp,
            21 => UnknownChecksum,
            22 => BadUrl,
            23 => GpgNotSupported,
            24 => GpgError,
            25 => BadGpg,
            26 => IncompleteRepo,
            27 => Interrupted,
            28 => Sigaction,
            29 => AlreadyDownloaded,
            30 => Unfinished,
            31 => Select,
            32 => OpenSsl,
            33 => Memory,
            34 => XmlParser,
            35 => CbInterrupted,
            36 => Repomd,
            37 => Value,
            38 => NotSet,
            39 => File,
            40 => KeyFile,
            41 => Zck,
            _ => return None,
        })
    }
}

/// Implements `lr_strerror`.
pub fn strerror(rc: i32) -> &'static str {
    use LrRc::*;
    match LrRc::from_code(rc) {
        Some(Ok) => "No error",
        Some(BadFuncArg) => "Bad function argument(s)",
        Some(BadOptArg) => "Bad argument of a handle option",
        Some(UnknownOpt) => "Unknown option",
        Some(CurlSetopt) => "curl_*_setopt() failed (too old curl version?)",
        Some(AlreadyUsedResult) => "LrResult object is not clean",
        Some(IncompleteResult) => "LrResult object doesn't contain all needed info",
        Some(CurlDup) => "Cannot duplicate curl handle",
        Some(Curl) => "An Curl handle error",
        Some(CurlM) => "An Curl multi handle error",
        Some(BadStatus) => "Error HTTP/FTP status code",
        Some(TemporaryErr) => "Temporary error (operation timeout, ...), next try could work",
        Some(NotLocal) => "Repository URL is not a local path",
        Some(CannotCreateDir) => "Cannot create output directory",
        Some(Io) => "Input/Output error",
        Some(MlBad) => "Bad mirrorlist or metalink file",
        Some(MlXml) => "Metalink XML parse error",
        Some(BadChecksum) => "Bad checksum",
        Some(RepomdXml) => "repomd.xml XML parse error",
        Some(NoUrl) => "Usable URL not found",
        Some(CannotCreateTmp) => "Cannot create temp directory",
        Some(UnknownChecksum) => "Unknown type of checksum is needed to verify one or more file(s)",
        Some(BadUrl) => "Bad URL specified",
        Some(GpgNotSupported) => "GPGME protocol is not supported",
        Some(GpgError) => "Error while GPG check",
        Some(BadGpg) => "Bad GPG signature",
        Some(IncompleteRepo) => "Repository metadata are not complete",
        Some(Interrupted) => "Interrupted by SIGINT",
        Some(Sigaction) => "Cannot set own signal handler - sigaction system call failed",
        Some(AlreadyDownloaded) => "File already exists and checksum is ok",
        Some(Unfinished) => "Download wasn't or cannot be finished",
        Some(Select) => "select() call failed",
        Some(OpenSsl) => "OpenSSL library related error",
        Some(Memory) => "Cannot allocate more memory",
        Some(XmlParser) => "XML parser error",
        Some(CbInterrupted) => "Interrupted by user cb",
        Some(Repomd) => "Error in repomd.xml",
        Some(Value) => "Bad value (no value, unknown unit, etc.)",
        Some(NotSet) => "Requested option/value is not set",
        Some(File) => "File operation error",
        Some(KeyFile) => "Key file parsing error",
        Some(Zck) => "Zchunk error",
        _ => "Unknown error",
    }
}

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
    fn strerror_matches() {
        assert_eq!(strerror(0), "No error");
        assert_eq!(strerror(17), "Bad checksum");
        assert_eq!(strerror(9999), "Unknown error");
    }
}
