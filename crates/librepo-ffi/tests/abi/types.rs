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

//! The structures and constants of the ABI, as the tests expect them.

#![allow(non_camel_case_types, non_upper_case_globals, dead_code)]

use std::ffi::{c_char, c_int, c_long, c_void};

pub type gboolean = c_int;
pub const FALSE: gboolean = 0;
pub const TRUE: gboolean = 1;

#[repr(C)]
pub struct GError {
    pub domain: u32,
    pub code: c_int,
    pub message: *mut c_char,
}

#[repr(C)]
pub struct GSList {
    pub data: *mut c_void,
    pub next: *mut GSList,
}

macro_rules! opaque {
    ($($name:ident)*) => {$(
        #[repr(C)]
        pub struct $name {
            _private: [u8; 0],
        }
    )*};
}

opaque! {
    GStringChunk LrHandle LrResult LrYumRepoConfs LrYumRepoConf LrGpgKey LrGpgSubkey LrCurlHandle
    LrChecksumCtx
}

pub type LrProgressCb =
    Option<unsafe extern "C" fn(data: *mut c_void, total: f64, now: f64) -> c_int>;
pub type LrEndCb =
    Option<unsafe extern "C" fn(data: *mut c_void, status: c_int, msg: *const c_char) -> c_int>;
pub type LrMirrorFailureCb = Option<
    unsafe extern "C" fn(data: *mut c_void, msg: *const c_char, url: *const c_char) -> c_int,
>;
pub type LrXmlParserWarningCb = Option<
    unsafe extern "C" fn(
        kind: c_int,
        msg: *mut c_char,
        data: *mut c_void,
        err: *mut *mut GError,
    ) -> c_int,
>;

pub struct Field {
    pub name: &'static str,
    pub offset: usize,
    pub size: usize,
}

pub struct Layout {
    pub name: &'static str,
    pub size: usize,
    pub fields: Vec<Field>,
}

macro_rules! structs {
    ($($name:ident { $($field:ident: $ty:ty,)* })*) => {
        $(
            #[repr(C)]
            pub struct $name {
                $(pub $field: $ty,)*
            }
        )*

        /// The layout of every structure of the public header.
        pub fn layouts() -> Vec<Layout> {
            vec![$(Layout {
                name: stringify!($name),
                size: size_of::<$name>(),
                fields: vec![$(Field {
                    name: stringify!($field).trim_start_matches("r#"),
                    offset: std::mem::offset_of!($name, $field),
                    size: size_of::<$ty>(),
                },)*],
            },)*]
        }
    };
}

structs! {
    LrVar {
        var: *mut c_char,
        val: *mut c_char,
    }
    LrMetalinkHash {
        r#type: *mut c_char,
        value: *mut c_char,
    }
    LrMetalinkUrl {
        protocol: *mut c_char,
        r#type: *mut c_char,
        location: *mut c_char,
        preference: c_int,
        url: *mut c_char,
    }
    LrMetalinkAlternate {
        timestamp: i64,
        size: i64,
        hashes: *mut GSList,
    }
    LrMetalink {
        filename: *mut c_char,
        timestamp: i64,
        size: i64,
        hashes: *mut GSList,
        urls: *mut GSList,
        alternates: *mut GSList,
    }
    LrMirrorlist {
        urls: *mut GSList,
    }
    LrYumRepoPath {
        r#type: *mut c_char,
        path: *mut c_char,
    }
    LrYumRepo {
        paths: *mut GSList,
        repomd: *mut c_char,
        url: *mut c_char,
        destdir: *mut c_char,
        signature: *mut c_char,
        mirrorlist: *mut c_char,
        metalink: *mut c_char,
        use_zchunk: gboolean,
    }
    LrYumDistroTag {
        cpeid: *mut c_char,
        tag: *mut c_char,
    }
    LrYumRepoMdRecord {
        r#type: *mut c_char,
        location_href: *mut c_char,
        location_base: *mut c_char,
        checksum: *mut c_char,
        checksum_type: *mut c_char,
        checksum_open: *mut c_char,
        checksum_open_type: *mut c_char,
        header_checksum: *mut c_char,
        header_checksum_type: *mut c_char,
        timestamp: i64,
        size: i64,
        size_open: i64,
        size_header: i64,
        db_version: c_int,
        chunk: *mut GStringChunk,
    }
    LrYumRepoMd {
        revision: *mut c_char,
        repoid: *mut c_char,
        repoid_type: *mut c_char,
        repo_tags: *mut GSList,
        content_tags: *mut GSList,
        distro_tags: *mut GSList,
        records: *mut GSList,
        chunk: *mut GStringChunk,
    }
    LrDownloadTargetChecksum {
        r#type: c_int,
        value: *mut c_char,
    }
    LrDownloadTarget {
        handle: *mut LrHandle,
        path: *mut c_char,
        baseurl: *mut c_char,
        fd: c_int,
        r#fn: *mut c_char,
        checksums: *mut GSList,
        expectedsize: i64,
        origsize: i64,
        resume: gboolean,
        progresscb: LrProgressCb,
        cbdata: *mut c_void,
        endcb: LrEndCb,
        mirrorfailurecb: LrMirrorFailureCb,
        chunk: *mut GStringChunk,
        byterangestart: i64,
        byterangeend: i64,
        no_cache: gboolean,
        usedmirror: *mut c_char,
        effectiveurl: *mut c_char,
        rcode: c_int,
        err: *mut c_char,
        userdata: *mut c_void,
        is_zchunk: gboolean,
        range: *mut c_char,
        zck_dl: *mut c_void,
        zck_header_size: i64,
        total_to_download: f64,
        downloaded: f64,
    }
    LrPackageTarget {
        handle: *mut LrHandle,
        relative_url: *mut c_char,
        dest: *mut c_char,
        base_url: *mut c_char,
        checksum_type: c_int,
        checksum: *mut c_char,
        expectedsize: i64,
        resume: gboolean,
        progresscb: LrProgressCb,
        cbdata: *mut c_void,
        endcb: LrEndCb,
        mirrorfailurecb: LrMirrorFailureCb,
        byterangestart: i64,
        byterangeend: i64,
        local_path: *mut c_char,
        err: *mut c_char,
        chunk: *mut GStringChunk,
    }
    LrMetadataTarget {
        handle: *mut LrHandle,
        repo: *mut LrYumRepo,
        repomd: *mut LrYumRepoMd,
        repomd_records_to_download: c_int,
        repomd_records_downloaded: c_int,
        cbdata: *mut c_void,
        progresscb: LrProgressCb,
        mirrorfailurecb: LrMirrorFailureCb,
        endcb: LrEndCb,
        err: *mut c_void,
        chunk: *mut GStringChunk,
        download_target: *mut LrDownloadTarget,
        gnupghomedir: *mut c_char,
    }
    LrFastestMirror {
        url: *mut c_char,
        curl: *mut LrCurlHandle,
        plain_connect_time: f64,
        cached: gboolean,
    }
}

/// An element of the internal mirror list.  Not in the public header.
#[repr(C)]
pub struct LrInternalMirror {
    pub url: *mut c_char,
    pub preference: c_int,
    pub protocol: c_int,
}

pub const PROTOCOL_OTHER: c_int = 0;
pub const PROTOCOL_FILE: c_int = 1;
pub const PROTOCOL_HTTP: c_int = 2;
pub const PROTOCOL_FTP: c_int = 3;
pub const PROTOCOL_RSYNC: c_int = 4;

macro_rules! enums {
    ($($name:ident { $($value_name:ident = $value:expr,)* })*) => {
        $($(pub const $value_name: c_int = $value;)*)*

        /// The values of every enum of the public header.
        pub const ENUM_VALUES: &[(&str, c_int)] = &[
            $($((stringify!($value_name), $value),)*)*
        ];
    };
}

enums! {
    LrTransferStatus {
        LR_TRANSFER_SUCCESSFUL = 0,
        LR_TRANSFER_ALREADYEXISTS = 1,
        LR_TRANSFER_ERROR = 2,
    }
    LrRc {
        LRE_OK = 0,
        LRE_BADFUNCARG = 1,
        LRE_BADOPTARG = 2,
        LRE_UNKNOWNOPT = 3,
        LRE_CURLSETOPT = 4,
        LRE_ALREADYUSEDRESULT = 5,
        LRE_INCOMPLETERESULT = 6,
        LRE_CURLDUP = 7,
        LRE_CURL = 8,
        LRE_CURLM = 9,
        LRE_BADSTATUS = 10,
        LRE_TEMPORARYERR = 11,
        LRE_NOTLOCAL = 12,
        LRE_CANNOTCREATEDIR = 13,
        LRE_IO = 14,
        LRE_MLBAD = 15,
        LRE_MLXML = 16,
        LRE_BADCHECKSUM = 17,
        LRE_REPOMDXML = 18,
        LRE_NOURL = 19,
        LRE_CANNOTCREATETMP = 20,
        LRE_UNKNOWNCHECKSUM = 21,
        LRE_BADURL = 22,
        LRE_GPGNOTSUPPORTED = 23,
        LRE_GPGERROR = 24,
        LRE_BADGPG = 25,
        LRE_INCOMPLETEREPO = 26,
        LRE_INTERRUPTED = 27,
        LRE_SIGACTION = 28,
        LRE_ALREADYDOWNLOADED = 29,
        LRE_UNFINISHED = 30,
        LRE_SELECT = 31,
        LRE_OPENSSL = 32,
        LRE_MEMORY = 33,
        LRE_XMLPARSER = 34,
        LRE_CBINTERRUPTED = 35,
        LRE_REPOMD = 36,
        LRE_VALUE = 37,
        LRE_NOTSET = 38,
        LRE_FILE = 39,
        LRE_KEYFILE = 40,
        LRE_ZCK = 41,
        LRE_UNKNOWNERROR = 42,
    }
    LrChecksumType {
        LR_CHECKSUM_UNKNOWN = 0,
        LR_CHECKSUM_MD5 = 1,
        LR_CHECKSUM_SHA1 = 2,
        LR_CHECKSUM_SHA224 = 3,
        LR_CHECKSUM_SHA256 = 4,
        LR_CHECKSUM_SHA384 = 5,
        LR_CHECKSUM_SHA512 = 6,
    }
    LrPackageDownloadFlag {
        LR_PACKAGEDOWNLOAD_FAILFAST = 1,
        LR_PACKAGEDOWNLOAD_TRANSIENT = 2,
    }
    LrPackageCheckFlag {
        LR_PACKAGECHECK_FAILFAST = 1,
    }
    LrXmlParserWarningType {
        LR_XML_WARNING_UNKNOWNTAG = 0,
        LR_XML_WARNING_MISSINGATTR = 1,
        LR_XML_WARNING_UNKNOWNVAL = 2,
        LR_XML_WARNING_BADATTRVAL = 3,
        LR_XML_WARNING_MISSINGVAL = 4,
        LR_XML_WARNING_SENTINEL = 5,
    }
    LrAuth {
        LR_AUTH_NONE = 0,
        LR_AUTH_BASIC = 1,
        LR_AUTH_DIGEST = 2,
        LR_AUTH_NEGOTIATE = 4,
        LR_AUTH_NTLM = 8,
        LR_AUTH_DIGEST_IE = 16,
        LR_AUTH_NTLM_WB = 32,
        LR_AUTH_ONLY = -2147483648,
        LR_AUTH_ANY = -17,
    }
    LrCbReturnCode {
        LR_CB_OK = 0,
        LR_CB_ABORT = 1,
        LR_CB_ERROR = 2,
    }
    LrChecks {
        LR_CHECK_GPG = 1,
        LR_CHECK_CHECKSUM = 2,
    }
    LrHandleInfoOption {
        LRI_UPDATE = 0,
        LRI_URLS = 1,
        LRI_MIRRORLIST = 2,
        LRI_MIRRORLISTURL = 3,
        LRI_METALINKURL = 4,
        LRI_LOCAL = 5,
        LRI_PROGRESSCB = 6,
        LRI_PROGRESSDATA = 7,
        LRI_DESTDIR = 8,
        LRI_REPOTYPE = 9,
        LRI_USERAGENT = 10,
        LRI_YUMDLIST = 11,
        LRI_YUMBLIST = 12,
        LRI_FETCHMIRRORS = 13,
        LRI_MAXMIRRORTRIES = 14,
        LRI_VARSUB = 15,
        LRI_MIRRORS = 16,
        LRI_METALINK = 17,
        LRI_FASTESTMIRROR = 18,
        LRI_FASTESTMIRRORCACHE = 19,
        LRI_FASTESTMIRRORMAXAGE = 20,
        LRI_HMFCB = 21,
        LRI_SSLVERIFYPEER = 22,
        LRI_SSLVERIFYHOST = 23,
        LRI_IPRESOLVE = 24,
        LRI_ALLOWEDMIRRORFAILURES = 25,
        LRI_ADAPTIVEMIRRORSORTING = 26,
        LRI_GNUPGHOMEDIR = 27,
        LRI_FASTESTMIRRORTIMEOUT = 28,
        LRI_HTTPHEADER = 29,
        LRI_OFFLINE = 30,
        LRI_SSLCLIENTCERT = 31,
        LRI_SSLCLIENTKEY = 32,
        LRI_SSLCACERT = 33,
        LRI_LOWSPEEDTIME = 34,
        LRI_LOWSPEEDLIMIT = 35,
        LRI_HTTPAUTHMETHODS = 36,
        LRI_PROXYAUTHMETHODS = 37,
        LRI_FTPUSEEPSV = 38,
        LRI_YUMSLIST = 39,
        LRI_CACHEDIR = 40,
        LRI_SSLVERIFYSTATUS = 41,
        LRI_PROXY_SSLVERIFYPEER = 42,
        LRI_PROXY_SSLVERIFYHOST = 43,
        LRI_PROXY_SSLCLIENTCERT = 44,
        LRI_PROXY_SSLCLIENTKEY = 45,
        LRI_PROXY_SSLCACERT = 46,
        LRI_SENTINEL = 47,
    }
    LrHandleOption {
        LRO_UPDATE = 0,
        LRO_URLS = 1,
        LRO_MIRRORLIST = 2,
        LRO_MIRRORLISTURL = 3,
        LRO_METALINKURL = 4,
        LRO_LOCAL = 5,
        LRO_HTTPAUTH = 6,
        LRO_USERPWD = 7,
        LRO_PROXY = 8,
        LRO_PROXYPORT = 9,
        LRO_PROXYTYPE = 10,
        LRO_PROXYAUTH = 11,
        LRO_PROXYUSERPWD = 12,
        LRO_PROGRESSCB = 13,
        LRO_PROGRESSDATA = 14,
        LRO_MAXSPEED = 15,
        LRO_DESTDIR = 16,
        LRO_REPOTYPE = 17,
        LRO_CONNECTTIMEOUT = 18,
        LRO_IGNOREMISSING = 19,
        LRO_INTERRUPTIBLE = 20,
        LRO_USERAGENT = 21,
        LRO_FETCHMIRRORS = 22,
        LRO_MAXMIRRORTRIES = 23,
        LRO_MAXPARALLELDOWNLOADS = 24,
        LRO_MAXDOWNLOADSPERMIRROR = 25,
        LRO_VARSUB = 26,
        LRO_FASTESTMIRROR = 27,
        LRO_FASTESTMIRRORCACHE = 28,
        LRO_FASTESTMIRRORMAXAGE = 29,
        LRO_FASTESTMIRRORCB = 30,
        LRO_FASTESTMIRRORDATA = 31,
        LRO_LOWSPEEDTIME = 32,
        LRO_LOWSPEEDLIMIT = 33,
        LRO_GPGCHECK = 34,
        LRO_CHECKSUM = 35,
        LRO_YUMDLIST = 36,
        LRO_YUMBLIST = 37,
        LRO_HMFCB = 38,
        LRO_SSLVERIFYPEER = 39,
        LRO_SSLVERIFYHOST = 40,
        LRO_IPRESOLVE = 41,
        LRO_ALLOWEDMIRRORFAILURES = 42,
        LRO_ADAPTIVEMIRRORSORTING = 43,
        LRO_GNUPGHOMEDIR = 44,
        LRO_FASTESTMIRRORTIMEOUT = 45,
        LRO_HTTPHEADER = 46,
        LRO_OFFLINE = 47,
        LRO_SSLCLIENTCERT = 48,
        LRO_SSLCLIENTKEY = 49,
        LRO_SSLCACERT = 50,
        LRO_HTTPAUTHMETHODS = 51,
        LRO_PROXYAUTHMETHODS = 52,
        LRO_FTPUSEEPSV = 53,
        LRO_YUMSLIST = 54,
        LRO_CACHEDIR = 55,
        LRO_PRESERVETIME = 56,
        LRO_ONETIMEFLAG = 57,
        LRO_SSLVERIFYSTATUS = 58,
        LRO_PROXY_SSLVERIFYPEER = 59,
        LRO_PROXY_SSLVERIFYHOST = 60,
        LRO_PROXY_SSLCLIENTCERT = 61,
        LRO_PROXY_SSLCLIENTKEY = 62,
        LRO_PROXY_SSLCACERT = 63,
        LRO_USERNAME = 64,
        LRO_PASSWORD = 65,
        LRO_METALINK_EXCLUDE_DOMAIN = 66,
        LRO_METALINK_EXCLUDE_LOCATION = 67,
        LRO_SENTINEL = 68,
    }
    LrIpResolveType {
        LR_IPRESOLVE_WHATEVER = 0,
        LR_IPRESOLVE_V4 = 1,
        LR_IPRESOLVE_V6 = 2,
    }
    LrProxyType {
        LR_PROXY_HTTP = 0,
        LR_PROXY_HTTP_1_0 = 1,
        LR_PROXY_SOCKS4 = 2,
        LR_PROXY_SOCKS5 = 3,
        LR_PROXY_SOCKS4A = 4,
        LR_PROXY_SOCKS5_HOSTNAME = 5,
    }
    LrRepotype {
        LR_YUMREPO = 2,
        LR_SUSEREPO = 4,
        LR_DEBREPO = 8,
    }
    LrResultInfoOption {
        LRR_YUM_REPO = 0,
        LRR_YUM_REPOMD = 1,
        LRR_YUM_TIMESTAMP = 2,
        LRR_RPMMD_REPO = 3,
        LRR_RPMMD_REPOMD = 4,
        LRR_RPMMD_TIMESTAMP = 5,
        LRR_SENTINEL = 6,
    }
    LrYumRepoConfOption {
        LR_YRC_ID = 0,
        LR_YRC_NAME = 1,
        LR_YRC_ENABLED = 2,
        LR_YRC_BASEURL = 3,
        LR_YRC_MIRRORLIST = 4,
        LR_YRC_METALINK = 5,
        LR_YRC_MEDIAID = 6,
        LR_YRC_GPGKEY = 7,
        LR_YRC_GPGCAKEY = 8,
        LR_YRC_EXCLUDE = 9,
        LR_YRC_INCLUDE = 10,
        LR_YRC_FASTESTMIRROR = 11,
        LR_YRC_PROXY = 12,
        LR_YRC_PROXY_USERNAME = 13,
        LR_YRC_PROXY_PASSWORD = 14,
        LR_YRC_USERNAME = 15,
        LR_YRC_PASSWORD = 16,
        LR_YRC_GPGCHECK = 17,
        LR_YRC_REPO_GPGCHECK = 18,
        LR_YRC_ENABLEGROUPS = 19,
        LR_YRC_BANDWIDTH = 20,
        LR_YRC_THROTTLE = 21,
        LR_YRC_IP_RESOLVE = 22,
        LR_YRC_METADATA_EXPIRE = 23,
        LR_YRC_COST = 24,
        LR_YRC_PRIORITY = 25,
        LR_YRC_SSLCACERT = 26,
        LR_YRC_SSLVERIFY = 27,
        LR_YRC_SSLCLIENTCERT = 28,
        LR_YRC_SSLCLIENTKEY = 29,
        LR_YRC_DELTAREPOBASEURL = 30,
        LR_YRC_FAILOVERMETHOD = 31,
        LR_YRC_SKIP_IF_UNAVAILABLE = 32,
    }
    LrFastestMirrorStages {
        LR_FMSTAGE_INIT = 0,
        LR_FMSTAGE_CACHELOADING = 1,
        LR_FMSTAGE_CACHELOADINGSTATUS = 2,
        LR_FMSTAGE_DETECTION = 3,
        LR_FMSTAGE_FINISHING = 4,
        LR_FMSTAGE_STATUS = 5,
    }
}

macro_rules! defaults {
    ($($name:ident = $value:expr,)*) => {
        $(pub const $name: c_long = $value;)*

        /// The macros of the public header with a number for a value.
        pub const DEFAULTS: &[(&str, c_long)] = &[$((stringify!($name), $value),)*];
    };
}

defaults! {
    LRO_FASTESTMIRRORMAXAGE_DEFAULT = 2592000,
    LRO_PROXYPORT_DEFAULT = 1080,
    LRO_MAXSPEED_DEFAULT = 0,
    LRO_CONNECTTIMEOUT_DEFAULT = 30,
    LRO_MAXMIRRORTRIES_DEFAULT = 0,
    LRO_MAXPARALLELDOWNLOADS_DEFAULT = 3,
    LRO_MAXPARALLELDOWNLOADS_MIN = 1,
    LRO_MAXPARALLELDOWNLOADS_MAX = 20,
    LRO_MAXDOWNLOADSPERMIRROR_DEFAULT = 3,
    LRO_MAXDOWNLOADSPERMIRROR_MIN = 1,
    LRO_LOWSPEEDTIME_DEFAULT = 30,
    LRO_LOWSPEEDLIMIT_DEFAULT = 1000,
    LRO_IPRESOLVE_DEFAULT = LR_IPRESOLVE_WHATEVER as c_long,
    LRO_ALLOWEDMIRRORFAILURES_DEFAULT = 4,
    LRO_ADAPTIVEMIRRORSORTING_DEFAULT = 1,
    LRO_OFFLINE_DEFAULT = 0,
    LRO_HTTPAUTHMETHODS_DEFAULT = LR_AUTH_BASIC as c_long,
    LRO_PROXYAUTHMETHODS_DEFAULT = LR_AUTH_BASIC as c_long,
    LRO_FTPUSEEPSV_DEFAULT = 1,
}

pub const LRO_FASTESTMIRRORTIMEOUT_DEFAULT: f64 = 2.0;
