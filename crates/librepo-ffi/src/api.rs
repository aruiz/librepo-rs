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

//! The enums of the C API.  cbindgen reads this file for librepo.h, and
//! takes the docs along.
//!
//! C may pass any number for an enum, which a Rust enum must never hold:
//! the exported functions take the plain integers of [`crate::raw`].

#![allow(non_camel_case_types, clippy::upper_case_acronyms)]

/// Version of the API.
pub const LR_VERSION_MAJOR: i32 = 1;
/// See `LR_VERSION_MAJOR`.
pub const LR_VERSION_MINOR: i32 = 22;
/// See `LR_VERSION_MAJOR`.
pub const LR_VERSION_PATCH: i32 = 1;

/// Error codes, reported in `GError.code`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrRc {
    /// No error.
    LRE_OK = 0,
    /// A function got an invalid argument.
    LRE_BADFUNCARG = 1,
    /// An option got an invalid value.
    LRE_BADOPTARG = 2,
    /// Unknown option.
    LRE_UNKNOWNOPT = 3,
    /// libcurl refused an option.
    LRE_CURLSETOPT = 4,
    /// The result object already holds a result.
    LRE_ALREADYUSEDRESULT = 5,
    /// The result object lacks what an update needs.
    LRE_INCOMPLETERESULT = 6,
    /// A curl handle could not be duplicated.
    LRE_CURLDUP = 7,
    /// A transfer failed in libcurl.
    LRE_CURL = 8,
    /// libcurl's multi interface failed.
    LRE_CURLM = 9,
    /// The server answered with an error status.
    LRE_BADSTATUS = 10,
    /// An error that may go away on a retry.
    LRE_TEMPORARYERR = 11,
    /// The URL is not a local path.
    LRE_NOTLOCAL = 12,
    /// A directory could not be created.
    LRE_CANNOTCREATEDIR = 13,
    /// Reading or writing failed.
    LRE_IO = 14,
    /// Unusable mirrorlist or metalink.
    LRE_MLBAD = 15,
    /// The metalink is not valid XML.
    LRE_MLXML = 16,
    /// A file does not match its checksum.
    LRE_BADCHECKSUM = 17,
    /// repomd.xml is not usable.
    LRE_REPOMDXML = 18,
    /// There is no URL to download from.
    LRE_NOURL = 19,
    /// A temporary file or directory could not be created.
    LRE_CANNOTCREATETMP = 20,
    /// Unknown checksum type.
    LRE_UNKNOWNCHECKSUM = 21,
    /// Malformed URL.
    LRE_BADURL = 22,
    /// OpenPGP checks are not available.
    LRE_GPGNOTSUPPORTED = 23,
    /// gpg failed.
    LRE_GPGERROR = 24,
    /// A signature is bad or cannot be verified.
    LRE_BADGPG = 25,
    /// A local repository lacks files.
    LRE_INCOMPLETEREPO = 26,
    /// Interrupted by a signal.
    LRE_INTERRUPTED = 27,
    /// The signal handler could not be installed.
    LRE_SIGACTION = 28,
    /// The file is already there and complete.
    LRE_ALREADYDOWNLOADED = 29,
    /// A transfer did not run to its end.
    LRE_UNFINISHED = 30,
    /// Waiting for transfers failed.
    LRE_SELECT = 31,
    /// The TLS library failed.
    LRE_OPENSSL = 32,
    /// Out of memory.
    LRE_MEMORY = 33,
    /// The XML parser failed.
    LRE_XMLPARSER = 34,
    /// Interrupted by a callback.
    LRE_CBINTERRUPTED = 35,
    /// The contents of repomd.xml are not usable.
    LRE_REPOMD = 36,
    /// A value could not be parsed.
    LRE_VALUE = 37,
    /// The option is not set.
    LRE_NOTSET = 38,
    /// A file operation failed.
    LRE_FILE = 39,
    /// A .repo file could not be parsed.
    LRE_KEYFILE = 40,
    /// A zchunk file is not usable.
    LRE_ZCK = 41,
    /// Any other error.
    LRE_UNKNOWNERROR = 42,
}

/// Checksum algorithms, weakest first.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrChecksumType {
    /// Not a known algorithm.
    LR_CHECKSUM_UNKNOWN = 0,
    /// MD5.
    LR_CHECKSUM_MD5 = 1,
    /// SHA-1.
    LR_CHECKSUM_SHA1 = 2,
    /// SHA-224.
    LR_CHECKSUM_SHA224 = 3,
    /// SHA-256.
    LR_CHECKSUM_SHA256 = 4,
    /// SHA-384.
    LR_CHECKSUM_SHA384 = 5,
    /// SHA-512.
    LR_CHECKSUM_SHA512 = 6,
}

/// Bits for checks to make on downloaded files.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrChecks {
    /// Verify the signature of repomd.xml.
    LR_CHECK_GPG = 1,
    /// Verify checksums.
    LR_CHECK_CHECKSUM = 2,
}

/// Kinds of repositories. Only `LR_YUMREPO` is supported.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrRepotype {
    /// A repository with a repomd.xml.
    LR_YUMREPO = 2,
    /// Not supported.
    LR_SUSEREPO = 4,
    /// Not supported.
    LR_DEBREPO = 8,
}

/// Values of `LRO_PROXYTYPE`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrProxyType {
    /// HTTP proxy.
    LR_PROXY_HTTP = 0,
    /// HTTP proxy, spoken to in HTTP/1.0.
    LR_PROXY_HTTP_1_0 = 1,
    /// SOCKS4 proxy.
    LR_PROXY_SOCKS4 = 2,
    /// SOCKS5 proxy.
    LR_PROXY_SOCKS5 = 3,
    /// SOCKS4a proxy, which resolves host names.
    LR_PROXY_SOCKS4A = 4,
    /// SOCKS5 proxy, which resolves host names.
    LR_PROXY_SOCKS5_HOSTNAME = 5,
}

/// Values of `LRO_IPRESOLVE`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrIpResolveType {
    /// Any address family.
    LR_IPRESOLVE_WHATEVER = 0,
    /// IPv4 only.
    LR_IPRESOLVE_V4 = 1,
    /// IPv6 only.
    LR_IPRESOLVE_V6 = 2,
}

/// Bits for the authentication methods to allow.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrAuth {
    /// No authentication.
    LR_AUTH_NONE = 0,
    /// Basic.
    LR_AUTH_BASIC = 1,
    /// Digest.
    LR_AUTH_DIGEST = 2,
    /// Negotiate (SPNEGO).
    LR_AUTH_NEGOTIATE = 4,
    /// NTLM.
    LR_AUTH_NTLM = 8,
    /// Digest, the way old Internet Explorer did it.
    LR_AUTH_DIGEST_IE = 16,
    /// NTLM through the winbind helper.
    LR_AUTH_NTLM_WB = 32,
    /// Use the one method given with this bit, without probing.
    LR_AUTH_ONLY = -2147483648,
    /// Any method but `LR_AUTH_DIGEST_IE`.
    LR_AUTH_ANY = -17,
}

/// What a callback can answer.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrCbReturnCode {
    /// Go on.
    LR_CB_OK = 0,
    /// Give up this transfer.
    LR_CB_ABORT = 1,
    /// Give up everything.
    LR_CB_ERROR = 2,
}

/// How a transfer ended, as told to `LrEndCb`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrTransferStatus {
    /// The file was downloaded.
    LR_TRANSFER_SUCCESSFUL = 0,
    /// The file was already there.
    LR_TRANSFER_ALREADYEXISTS = 1,
    /// The transfer failed.
    LR_TRANSFER_ERROR = 2,
}

/// Stages told to `LrFastestMirrorCb`, with the type of its `ptr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrFastestMirrorStages {
    /// Start; NULL.
    LR_FMSTAGE_INIT = 0,
    /// Loading the cache; `char *` path.
    LR_FMSTAGE_CACHELOADING = 1,
    /// Cache loaded, or not; `char *` error or NULL.
    LR_FMSTAGE_CACHELOADINGSTATUS = 2,
    /// Probing mirrors; `long *` count.
    LR_FMSTAGE_DETECTION = 3,
    /// Probing is over; NULL.
    LR_FMSTAGE_FINISHING = 4,
    /// End; `char *` error or NULL.
    LR_FMSTAGE_STATUS = 5,
}

/// Problems told to `LrXmlParserWarningCb`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrXmlParserWarningType {
    /// Unknown element.
    LR_XML_WARNING_UNKNOWNTAG = 0,
    /// Missing attribute.
    LR_XML_WARNING_MISSINGATTR = 1,
    /// Unknown value.
    LR_XML_WARNING_UNKNOWNVAL = 2,
    /// Malformed attribute value.
    LR_XML_WARNING_BADATTRVAL = 3,
    /// Missing value.
    LR_XML_WARNING_MISSINGVAL = 4,
    /// End of the list.
    LR_XML_WARNING_SENTINEL = 5,
}

/// Bits for `lr_download_packages()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrPackageDownloadFlag {
    /// Stop at the first failure.
    LR_PACKAGEDOWNLOAD_FAILFAST = 1,
    /// The files are not kept for long: do not cache their checksums.
    LR_PACKAGEDOWNLOAD_TRANSIENT = 2,
}

/// Bits for `lr_check_packages()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrPackageCheckFlag {
    /// Accepted, but without effect.
    LR_PACKAGECHECK_FAILFAST = 1,
}

/// What `lr_result_getinfo()` can return.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrResultInfoOption {
    /// The files of the repository, `LrYumRepo **`.
    LRR_YUM_REPO = 0,
    /// The parsed repomd.xml, `LrYumRepoMd **`.
    LRR_YUM_REPOMD = 1,
    /// The newest timestamp in repomd.xml, `gint64 *`.
    LRR_YUM_TIMESTAMP = 2,
    /// Same as `LRR_YUM_REPO`.
    LRR_RPMMD_REPO = 3,
    /// Same as `LRR_YUM_REPOMD`.
    LRR_RPMMD_REPOMD = 4,
    /// Same as `LRR_YUM_TIMESTAMP`.
    LRR_RPMMD_TIMESTAMP = 5,
    /// End of the list.
    LRR_SENTINEL = 6,
}

/// Options for `lr_handle_setopt()`, with the type of their value.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrHandleOption {
    /// `long`: Add to the result of an earlier perform.
    LRO_UPDATE = 0,
    /// `const char **`: Base URLs of the repository.
    LRO_URLS = 1,
    /// `const char *`: URL or path of a mirrorlist, or of a metalink if it
    /// contains "metalink".
    LRO_MIRRORLIST = 2,
    /// `const char *`: URL or path of a mirrorlist.
    LRO_MIRRORLISTURL = 3,
    /// `const char *`: URL or path of a metalink.
    LRO_METALINKURL = 4,
    /// `long`: Use a local repository in place instead of copying it.
    LRO_LOCAL = 5,
    /// `long`: Allow any HTTP authentication method.
    LRO_HTTPAUTH = 6,
    /// `const char *`: `user:password` for the server.
    LRO_USERPWD = 7,
    /// `const char *`: Proxy URL; an empty string disables proxies.
    LRO_PROXY = 8,
    /// `long`: Proxy port.
    LRO_PROXYPORT = 9,
    /// `long`: An `LrProxyType`.
    LRO_PROXYTYPE = 10,
    /// `long`: Allow any proxy authentication method.
    LRO_PROXYAUTH = 11,
    /// `const char *`: `user:password` for the proxy.
    LRO_PROXYUSERPWD = 12,
    /// `LrProgressCb`: Progress callback.
    LRO_PROGRESSCB = 13,
    /// `void *`: First argument of the progress and mirror failure
    /// callbacks.
    LRO_PROGRESSDATA = 14,
    /// `gint64`: Speed limit for all transfers together, in bytes per
    /// second; 0 is no limit.
    LRO_MAXSPEED = 15,
    /// `const char *`: Directory to download to.
    LRO_DESTDIR = 16,
    /// `long`: An `LrRepotype`.
    LRO_REPOTYPE = 17,
    /// `long`: Seconds to wait for a connection.
    LRO_CONNECTTIMEOUT = 18,
    /// `long`: Accept a local repository that lacks files.
    LRO_IGNOREMISSING = 19,
    /// `long`: Handle SIGINT while performing.
    LRO_INTERRUPTIBLE = 20,
    /// `const char *`: User-Agent header.
    LRO_USERAGENT = 21,
    /// `long`: Only fetch the mirrorlist or metalink.
    LRO_FETCHMIRRORS = 22,
    /// `long`: Mirrors to try for a file; 0 is all.
    LRO_MAXMIRRORTRIES = 23,
    /// `long`: Transfers at the same time.
    LRO_MAXPARALLELDOWNLOADS = 24,
    /// `long`: Transfers at the same time from one mirror.
    LRO_MAXDOWNLOADSPERMIRROR = 25,
    /// `LrUrlVars *`: Variables to substitute in URLs. The handle takes the
    /// list over.
    LRO_VARSUB = 26,
    /// `long`: Sort the mirrors by connection time.
    LRO_FASTESTMIRROR = 27,
    /// `const char *`: File to cache connection times in.
    LRO_FASTESTMIRRORCACHE = 28,
    /// `long`: Seconds a cached connection time is good for.
    LRO_FASTESTMIRRORMAXAGE = 29,
    /// `LrFastestMirrorCb`: Callback for the stages of mirror sorting.
    LRO_FASTESTMIRRORCB = 30,
    /// `void *`: First argument of `LRO_FASTESTMIRRORCB`.
    LRO_FASTESTMIRRORDATA = 31,
    /// `long`: Seconds below `LRO_LOWSPEEDLIMIT` after which a transfer
    /// fails.
    LRO_LOWSPEEDTIME = 32,
    /// `long`: Lowest acceptable speed, in bytes per second.
    LRO_LOWSPEEDLIMIT = 33,
    /// `long`: Verify the signature of repomd.xml.
    LRO_GPGCHECK = 34,
    /// `long`: Verify checksums.
    LRO_CHECKSUM = 35,
    /// `const char **`: Metadata types to download. NULL is all of them, an
    /// empty list only repomd.xml.
    LRO_YUMDLIST = 36,
    /// `const char **`: Metadata types not to download.
    LRO_YUMBLIST = 37,
    /// `LrHandleMirrorFailureCb`: Mirror failure callback.
    LRO_HMFCB = 38,
    /// `long`: Verify the server's certificate.
    LRO_SSLVERIFYPEER = 39,
    /// `long`: Verify that the certificate is for this host.
    LRO_SSLVERIFYHOST = 40,
    /// `long`: An `LrIpResolveType`.
    LRO_IPRESOLVE = 41,
    /// `long`: Failures after which a mirror without a success is avoided;
    /// 0 is no limit.
    LRO_ALLOWEDMIRRORFAILURES = 42,
    /// `long`: Prefer the mirrors that worked best so far.
    LRO_ADAPTIVEMIRRORSORTING = 43,
    /// `const char *`: gpg home directory with the keys to trust.
    LRO_GNUPGHOMEDIR = 44,
    /// `double`: Seconds to spend on probing mirrors.
    LRO_FASTESTMIRRORTIMEOUT = 45,
    /// `const char **`: Extra HTTP headers.
    LRO_HTTPHEADER = 46,
    /// `long`: Do not use the network.
    LRO_OFFLINE = 47,
    /// `const char *`: Client certificate file.
    LRO_SSLCLIENTCERT = 48,
    /// `const char *`: Client key file.
    LRO_SSLCLIENTKEY = 49,
    /// `const char *`: CA certificate file.
    LRO_SSLCACERT = 50,
    /// `long`: `LrAuth` bits for the server.
    LRO_HTTPAUTHMETHODS = 51,
    /// `long`: `LrAuth` bits for the proxy.
    LRO_PROXYAUTHMETHODS = 52,
    /// `long`: Use EPSV for FTP.
    LRO_FTPUSEEPSV = 53,
    /// `LrUrlVars *`: Substitutes: if the repository lacks the wanted type
    /// `var`, take type `val`. The handle takes the list over.
    LRO_YUMSLIST = 54,
    /// `const char *`: Directory to look for reusable zchunk files in; also
    /// turns zchunk on.
    LRO_CACHEDIR = 55,
    /// `long`: Give files the server's timestamp.
    LRO_PRESERVETIME = 56,
    /// `const char *`: Query parameter to add to one mirrorlist, metalink
    /// or other lone request, once.
    LRO_ONETIMEFLAG = 57,
    /// `long`: Verify the revocation status of the certificate.
    LRO_SSLVERIFYSTATUS = 58,
    /// `long`: `LRO_SSLVERIFYPEER` for the proxy.
    LRO_PROXY_SSLVERIFYPEER = 59,
    /// `long`: `LRO_SSLVERIFYHOST` for the proxy.
    LRO_PROXY_SSLVERIFYHOST = 60,
    /// `const char *`: `LRO_SSLCLIENTCERT` for the proxy.
    LRO_PROXY_SSLCLIENTCERT = 61,
    /// `const char *`: `LRO_SSLCLIENTKEY` for the proxy.
    LRO_PROXY_SSLCLIENTKEY = 62,
    /// `const char *`: `LRO_SSLCACERT` for the proxy.
    LRO_PROXY_SSLCACERT = 63,
    /// `const char *`: User name for the server.
    LRO_USERNAME = 64,
    /// `const char *`: Password for the server.
    LRO_PASSWORD = 65,
    /// `const char *`: Regular expression for the hosts of metalink URLs to
    /// skip.
    LRO_METALINK_EXCLUDE_DOMAIN = 66,
    /// `const char *`: Regular expression for the locations of metalink
    /// URLs to skip.
    LRO_METALINK_EXCLUDE_LOCATION = 67,
    /// End of the list.
    LRO_SENTINEL = 68,
}

/// Options for `lr_handle_getinfo()`, with the type of the pointer to pass.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrHandleInfoOption {
    /// `long *`: see `LRO_UPDATE`.
    LRI_UPDATE = 0,
    /// `char ***`: see `LRO_URLS`. Free with `g_strfreev()`.
    LRI_URLS = 1,
    /// `char **`: see `LRO_MIRRORLIST`.
    LRI_MIRRORLIST = 2,
    /// `char **`: see `LRO_MIRRORLISTURL`.
    LRI_MIRRORLISTURL = 3,
    /// `char **`: see `LRO_METALINKURL`.
    LRI_METALINKURL = 4,
    /// `long *`: see `LRO_LOCAL`.
    LRI_LOCAL = 5,
    /// `LrProgressCb *`: see `LRO_PROGRESSCB`.
    LRI_PROGRESSCB = 6,
    /// `void **`: see `LRO_PROGRESSDATA`.
    LRI_PROGRESSDATA = 7,
    /// `char **`: see `LRO_DESTDIR`.
    LRI_DESTDIR = 8,
    /// `long *`: see `LRO_REPOTYPE`.
    LRI_REPOTYPE = 9,
    /// `char **`: see `LRO_USERAGENT`.
    LRI_USERAGENT = 10,
    /// `char ***`: see `LRO_YUMDLIST`. Free with `g_strfreev()`.
    LRI_YUMDLIST = 11,
    /// `char ***`: see `LRO_YUMBLIST`. Free with `g_strfreev()`.
    LRI_YUMBLIST = 12,
    /// `long *`: see `LRO_FETCHMIRRORS`.
    LRI_FETCHMIRRORS = 13,
    /// `long *`: see `LRO_MAXMIRRORTRIES`.
    LRI_MAXMIRRORTRIES = 14,
    /// `LrUrlVars **`: see `LRO_VARSUB`.
    LRI_VARSUB = 15,
    /// `char ***`: Mirror URLs found. Free with `g_strfreev()`.
    LRI_MIRRORS = 16,
    /// `LrMetalink **`: The parsed metalink. The handle owns it.
    LRI_METALINK = 17,
    /// `long *`: see `LRO_FASTESTMIRROR`.
    LRI_FASTESTMIRROR = 18,
    /// `char **`: see `LRO_FASTESTMIRRORCACHE`.
    LRI_FASTESTMIRRORCACHE = 19,
    /// `long *`: see `LRO_FASTESTMIRRORMAXAGE`.
    LRI_FASTESTMIRRORMAXAGE = 20,
    /// `LrHandleMirrorFailureCb *`: see `LRO_HMFCB`.
    LRI_HMFCB = 21,
    /// `long *`: see `LRO_SSLVERIFYPEER`.
    LRI_SSLVERIFYPEER = 22,
    /// `long *`: see `LRO_SSLVERIFYHOST`.
    LRI_SSLVERIFYHOST = 23,
    /// `LrIpResolveType *`: see `LRO_IPRESOLVE`.
    LRI_IPRESOLVE = 24,
    /// `long *`: see `LRO_ALLOWEDMIRRORFAILURES`.
    LRI_ALLOWEDMIRRORFAILURES = 25,
    /// `long *`: see `LRO_ADAPTIVEMIRRORSORTING`.
    LRI_ADAPTIVEMIRRORSORTING = 26,
    /// `char **`: see `LRO_GNUPGHOMEDIR`.
    LRI_GNUPGHOMEDIR = 27,
    /// `double *`: see `LRO_FASTESTMIRRORTIMEOUT`.
    LRI_FASTESTMIRRORTIMEOUT = 28,
    /// `char ***`: see `LRO_HTTPHEADER`. Free with `g_strfreev()`.
    LRI_HTTPHEADER = 29,
    /// `long *`: see `LRO_OFFLINE`.
    LRI_OFFLINE = 30,
    /// `char **`: see `LRO_SSLCLIENTCERT`.
    LRI_SSLCLIENTCERT = 31,
    /// `char **`: see `LRO_SSLCLIENTKEY`.
    LRI_SSLCLIENTKEY = 32,
    /// `char **`: see `LRO_SSLCACERT`.
    LRI_SSLCACERT = 33,
    /// `long *`: see `LRO_LOWSPEEDTIME`.
    LRI_LOWSPEEDTIME = 34,
    /// `long *`: see `LRO_LOWSPEEDLIMIT`.
    LRI_LOWSPEEDLIMIT = 35,
    /// `LrAuth *`: see `LRO_HTTPAUTHMETHODS`.
    LRI_HTTPAUTHMETHODS = 36,
    /// `LrAuth *`: see `LRO_PROXYAUTHMETHODS`.
    LRI_PROXYAUTHMETHODS = 37,
    /// `long *`: see `LRO_FTPUSEEPSV`.
    LRI_FTPUSEEPSV = 38,
    /// `LrUrlVars **`: see `LRO_YUMSLIST`.
    LRI_YUMSLIST = 39,
    /// `char **`: see `LRO_CACHEDIR`.
    LRI_CACHEDIR = 40,
    /// `long *`: see `LRO_SSLVERIFYSTATUS`.
    LRI_SSLVERIFYSTATUS = 41,
    /// `long *`: see `LRO_PROXY_SSLVERIFYPEER`.
    LRI_PROXY_SSLVERIFYPEER = 42,
    /// `long *`: see `LRO_PROXY_SSLVERIFYHOST`.
    LRI_PROXY_SSLVERIFYHOST = 43,
    /// `char **`: see `LRO_PROXY_SSLCLIENTCERT`.
    LRI_PROXY_SSLCLIENTCERT = 44,
    /// `char **`: see `LRO_PROXY_SSLCLIENTKEY`.
    LRI_PROXY_SSLCLIENTKEY = 45,
    /// `char **`: see `LRO_PROXY_SSLCACERT`.
    LRI_PROXY_SSLCACERT = 46,

    LRI_SENTINEL = 47,
}

/// Keys of a .repo section, with the type of their value. A `gboolean` is
/// set as such, but read into a `long`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LrYumRepoConfOption {
    /// `char *`: section name, read-only.
    LR_YRC_ID = 0,
    /// `const char *`: `name`.
    LR_YRC_NAME = 1,
    /// `gboolean`: `enabled`.
    LR_YRC_ENABLED = 2,
    /// `const char **`: `baseurl`.
    LR_YRC_BASEURL = 3,
    /// `const char *`: `mirrorlist`.
    LR_YRC_MIRRORLIST = 4,
    /// `const char *`: `metalink`.
    LR_YRC_METALINK = 5,
    /// `const char *`: `mediaid`.
    LR_YRC_MEDIAID = 6,
    /// `const char **`: `gpgkey`.
    LR_YRC_GPGKEY = 7,
    /// `const char **`: `gpgcakey`.
    LR_YRC_GPGCAKEY = 8,
    /// `const char **`: `exclude`.
    LR_YRC_EXCLUDE = 9,
    /// `const char **`: `include`.
    LR_YRC_INCLUDE = 10,
    /// `gboolean`: `fastestmirror`.
    LR_YRC_FASTESTMIRROR = 11,
    /// `const char *`: `proxy`.
    LR_YRC_PROXY = 12,
    /// `const char *`: `proxy_username`.
    LR_YRC_PROXY_USERNAME = 13,
    /// `const char *`: `proxy_password`.
    LR_YRC_PROXY_PASSWORD = 14,
    /// `const char *`: `username`.
    LR_YRC_USERNAME = 15,
    /// `const char *`: `password`.
    LR_YRC_PASSWORD = 16,
    /// `gboolean`: `gpgcheck`.
    LR_YRC_GPGCHECK = 17,
    /// `gboolean`: `repo_gpgcheck`.
    LR_YRC_REPO_GPGCHECK = 18,
    /// `gboolean`: `enablegroups`.
    LR_YRC_ENABLEGROUPS = 19,
    /// `guint64`: `bandwidth`.
    LR_YRC_BANDWIDTH = 20,
    /// `const char *`: `throttle`.
    LR_YRC_THROTTLE = 21,
    /// `LrIpResolveType`: `ip_resolve`.
    LR_YRC_IP_RESOLVE = 22,
    /// `gint64`: `metadata_expire`.
    LR_YRC_METADATA_EXPIRE = 23,
    /// `int`: `cost`.
    LR_YRC_COST = 24,
    /// `int`: `priority`.
    LR_YRC_PRIORITY = 25,
    /// `const char *`: `sslcacert`.
    LR_YRC_SSLCACERT = 26,
    /// `gboolean`: `sslverify`.
    LR_YRC_SSLVERIFY = 27,
    /// `const char *`: `sslclientcert`.
    LR_YRC_SSLCLIENTCERT = 28,
    /// `const char *`: `sslclientkey`.
    LR_YRC_SSLCLIENTKEY = 29,
    /// `const char **`: `deltarepobaseurl`.
    LR_YRC_DELTAREPOBASEURL = 30,
    /// `const char *`: `failovermethod`.
    LR_YRC_FAILOVERMETHOD = 31,
    /// `gboolean`: `skip_if_unavailable`.
    LR_YRC_SKIP_IF_UNAVAILABLE = 32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use librepo_core::handle::lro;

    #[test]
    fn options_have_the_numbers_of_the_core() {
        use LrHandleOption::*;
        let pairs = [
            (LRO_UPDATE as i32, lro::UPDATE),
            (LRO_URLS as i32, lro::URLS),
            (LRO_MIRRORLIST as i32, lro::MIRRORLIST),
            (LRO_MIRRORLISTURL as i32, lro::MIRRORLISTURL),
            (LRO_METALINKURL as i32, lro::METALINKURL),
            (LRO_LOCAL as i32, lro::LOCAL),
            (LRO_HTTPAUTH as i32, lro::HTTPAUTH),
            (LRO_USERPWD as i32, lro::USERPWD),
            (LRO_PROXY as i32, lro::PROXY),
            (LRO_PROXYPORT as i32, lro::PROXYPORT),
            (LRO_PROXYTYPE as i32, lro::PROXYTYPE),
            (LRO_PROXYAUTH as i32, lro::PROXYAUTH),
            (LRO_PROXYUSERPWD as i32, lro::PROXYUSERPWD),
            (LRO_PROGRESSCB as i32, lro::PROGRESSCB),
            (LRO_PROGRESSDATA as i32, lro::PROGRESSDATA),
            (LRO_MAXSPEED as i32, lro::MAXSPEED),
            (LRO_DESTDIR as i32, lro::DESTDIR),
            (LRO_REPOTYPE as i32, lro::REPOTYPE),
            (LRO_CONNECTTIMEOUT as i32, lro::CONNECTTIMEOUT),
            (LRO_IGNOREMISSING as i32, lro::IGNOREMISSING),
            (LRO_INTERRUPTIBLE as i32, lro::INTERRUPTIBLE),
            (LRO_USERAGENT as i32, lro::USERAGENT),
            (LRO_FETCHMIRRORS as i32, lro::FETCHMIRRORS),
            (LRO_MAXMIRRORTRIES as i32, lro::MAXMIRRORTRIES),
            (LRO_MAXPARALLELDOWNLOADS as i32, lro::MAXPARALLELDOWNLOADS),
            (LRO_MAXDOWNLOADSPERMIRROR as i32, lro::MAXDOWNLOADSPERMIRROR),
            (LRO_VARSUB as i32, lro::VARSUB),
            (LRO_FASTESTMIRROR as i32, lro::FASTESTMIRROR),
            (LRO_FASTESTMIRRORCACHE as i32, lro::FASTESTMIRRORCACHE),
            (LRO_FASTESTMIRRORMAXAGE as i32, lro::FASTESTMIRRORMAXAGE),
            (LRO_FASTESTMIRRORCB as i32, lro::FASTESTMIRRORCB),
            (LRO_FASTESTMIRRORDATA as i32, lro::FASTESTMIRRORDATA),
            (LRO_LOWSPEEDTIME as i32, lro::LOWSPEEDTIME),
            (LRO_LOWSPEEDLIMIT as i32, lro::LOWSPEEDLIMIT),
            (LRO_GPGCHECK as i32, lro::GPGCHECK),
            (LRO_CHECKSUM as i32, lro::CHECKSUM),
            (LRO_YUMDLIST as i32, lro::YUMDLIST),
            (LRO_YUMBLIST as i32, lro::YUMBLIST),
            (LRO_HMFCB as i32, lro::HMFCB),
            (LRO_SSLVERIFYPEER as i32, lro::SSLVERIFYPEER),
            (LRO_SSLVERIFYHOST as i32, lro::SSLVERIFYHOST),
            (LRO_IPRESOLVE as i32, lro::IPRESOLVE),
            (LRO_ALLOWEDMIRRORFAILURES as i32, lro::ALLOWEDMIRRORFAILURES),
            (LRO_ADAPTIVEMIRRORSORTING as i32, lro::ADAPTIVEMIRRORSORTING),
            (LRO_GNUPGHOMEDIR as i32, lro::GNUPGHOMEDIR),
            (LRO_FASTESTMIRRORTIMEOUT as i32, lro::FASTESTMIRRORTIMEOUT),
            (LRO_HTTPHEADER as i32, lro::HTTPHEADER),
            (LRO_OFFLINE as i32, lro::OFFLINE),
            (LRO_SSLCLIENTCERT as i32, lro::SSLCLIENTCERT),
            (LRO_SSLCLIENTKEY as i32, lro::SSLCLIENTKEY),
            (LRO_SSLCACERT as i32, lro::SSLCACERT),
            (LRO_HTTPAUTHMETHODS as i32, lro::HTTPAUTHMETHODS),
            (LRO_PROXYAUTHMETHODS as i32, lro::PROXYAUTHMETHODS),
            (LRO_FTPUSEEPSV as i32, lro::FTPUSEEPSV),
            (LRO_YUMSLIST as i32, lro::YUMSLIST),
            (LRO_CACHEDIR as i32, lro::CACHEDIR),
            (LRO_PRESERVETIME as i32, lro::PRESERVETIME),
            (LRO_ONETIMEFLAG as i32, lro::ONETIMEFLAG),
            (LRO_SSLVERIFYSTATUS as i32, lro::SSLVERIFYSTATUS),
            (LRO_PROXY_SSLVERIFYPEER as i32, lro::PROXY_SSLVERIFYPEER),
            (LRO_PROXY_SSLVERIFYHOST as i32, lro::PROXY_SSLVERIFYHOST),
            (LRO_PROXY_SSLCLIENTCERT as i32, lro::PROXY_SSLCLIENTCERT),
            (LRO_PROXY_SSLCLIENTKEY as i32, lro::PROXY_SSLCLIENTKEY),
            (LRO_PROXY_SSLCACERT as i32, lro::PROXY_SSLCACERT),
            (LRO_USERNAME as i32, lro::USERNAME),
            (LRO_PASSWORD as i32, lro::PASSWORD),
            (LRO_METALINK_EXCLUDE_DOMAIN as i32, lro::METALINK_EXCLUDE_DOMAIN),
            (LRO_METALINK_EXCLUDE_LOCATION as i32, lro::METALINK_EXCLUDE_LOCATION),
            (LRO_SENTINEL as i32, lro::SENTINEL),
        ];
        for (api, core) in pairs {
            assert_eq!(api, core);
        }
        let version = format!("{LR_VERSION_MAJOR}.{LR_VERSION_MINOR}.{LR_VERSION_PATCH}");
        assert_eq!(version, librepo_core::VERSION);
    }
}
