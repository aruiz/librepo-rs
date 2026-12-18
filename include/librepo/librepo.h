/* Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
 * Copyright (C) 2026 Red Hat, LLC
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef LIBREPO_H
#define LIBREPO_H

#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
/* libdnf relies on getting this one from here. */
#include <sys/time.h>
#include <glib.h>
#include <gio/gio.h>

/** Settings of a repository and everything around it. */
typedef struct _LrHandle LrHandle;
/** What `lr_handle_perform()` found. */
typedef struct _LrResult LrResult;
/** The repositories of a set of .repo files. */
typedef struct _LrYumRepoConfs LrYumRepoConfs;
/** One repository of a .repo file. */
typedef struct _LrYumRepoConf LrYumRepoConf;
/** A key in a gpg home. */
typedef struct tLrGpgKey LrGpgKey;
/** A subkey of an `LrGpgKey`. */
typedef struct tLrGpgSubkey LrGpgSubkey;
/** Not for callers. */
typedef struct _LrCurlHandle LrCurlHandle;


/**
 * Version of the API.
 */
#define LR_VERSION_MAJOR 1

/**
 * See `LR_VERSION_MAJOR`.
 */
#define LR_VERSION_MINOR 22

/**
 * See `LR_VERSION_MAJOR`.
 */
#define LR_VERSION_PATCH 1

/**
 * How a transfer ended, as told to `LrEndCb`.
 */
typedef enum {
  /**
   * The file was downloaded.
   */
  LR_TRANSFER_SUCCESSFUL = 0,
  /**
   * The file was already there.
   */
  LR_TRANSFER_ALREADYEXISTS = 1,
  /**
   * The transfer failed.
   */
  LR_TRANSFER_ERROR = 2,
} LrTransferStatus;

/**
 * Error codes, reported in `GError.code`.
 */
typedef enum {
  /**
   * No error.
   */
  LRE_OK = 0,
  /**
   * A function got an invalid argument.
   */
  LRE_BADFUNCARG = 1,
  /**
   * An option got an invalid value.
   */
  LRE_BADOPTARG = 2,
  /**
   * Unknown option.
   */
  LRE_UNKNOWNOPT = 3,
  /**
   * libcurl refused an option.
   */
  LRE_CURLSETOPT = 4,
  /**
   * The result object already holds a result.
   */
  LRE_ALREADYUSEDRESULT = 5,
  /**
   * The result object lacks what an update needs.
   */
  LRE_INCOMPLETERESULT = 6,
  /**
   * A curl handle could not be duplicated.
   */
  LRE_CURLDUP = 7,
  /**
   * A transfer failed in libcurl.
   */
  LRE_CURL = 8,
  /**
   * libcurl's multi interface failed.
   */
  LRE_CURLM = 9,
  /**
   * The server answered with an error status.
   */
  LRE_BADSTATUS = 10,
  /**
   * An error that may go away on a retry.
   */
  LRE_TEMPORARYERR = 11,
  /**
   * The URL is not a local path.
   */
  LRE_NOTLOCAL = 12,
  /**
   * A directory could not be created.
   */
  LRE_CANNOTCREATEDIR = 13,
  /**
   * Reading or writing failed.
   */
  LRE_IO = 14,
  /**
   * Unusable mirrorlist or metalink.
   */
  LRE_MLBAD = 15,
  /**
   * The metalink is not valid XML.
   */
  LRE_MLXML = 16,
  /**
   * A file does not match its checksum.
   */
  LRE_BADCHECKSUM = 17,
  /**
   * repomd.xml is not usable.
   */
  LRE_REPOMDXML = 18,
  /**
   * There is no URL to download from.
   */
  LRE_NOURL = 19,
  /**
   * A temporary file or directory could not be created.
   */
  LRE_CANNOTCREATETMP = 20,
  /**
   * Unknown checksum type.
   */
  LRE_UNKNOWNCHECKSUM = 21,
  /**
   * Malformed URL.
   */
  LRE_BADURL = 22,
  /**
   * OpenPGP checks are not available.
   */
  LRE_GPGNOTSUPPORTED = 23,
  /**
   * gpg failed.
   */
  LRE_GPGERROR = 24,
  /**
   * A signature is bad or cannot be verified.
   */
  LRE_BADGPG = 25,
  /**
   * A local repository lacks files.
   */
  LRE_INCOMPLETEREPO = 26,
  /**
   * Interrupted by a signal.
   */
  LRE_INTERRUPTED = 27,
  /**
   * The signal handler could not be installed.
   */
  LRE_SIGACTION = 28,
  /**
   * The file is already there and complete.
   */
  LRE_ALREADYDOWNLOADED = 29,
  /**
   * A transfer did not run to its end.
   */
  LRE_UNFINISHED = 30,
  /**
   * Waiting for transfers failed.
   */
  LRE_SELECT = 31,
  /**
   * The TLS library failed.
   */
  LRE_OPENSSL = 32,
  /**
   * Out of memory.
   */
  LRE_MEMORY = 33,
  /**
   * The XML parser failed.
   */
  LRE_XMLPARSER = 34,
  /**
   * Interrupted by a callback.
   */
  LRE_CBINTERRUPTED = 35,
  /**
   * The contents of repomd.xml are not usable.
   */
  LRE_REPOMD = 36,
  /**
   * A value could not be parsed.
   */
  LRE_VALUE = 37,
  /**
   * The option is not set.
   */
  LRE_NOTSET = 38,
  /**
   * A file operation failed.
   */
  LRE_FILE = 39,
  /**
   * A .repo file could not be parsed.
   */
  LRE_KEYFILE = 40,
  /**
   * A zchunk file is not usable.
   */
  LRE_ZCK = 41,
  /**
   * Any other error.
   */
  LRE_UNKNOWNERROR = 42,
} LrRc;

/**
 * Checksum algorithms, weakest first.
 */
typedef enum {
  /**
   * Not a known algorithm.
   */
  LR_CHECKSUM_UNKNOWN = 0,
  /**
   * MD5.
   */
  LR_CHECKSUM_MD5 = 1,
  /**
   * SHA-1.
   */
  LR_CHECKSUM_SHA1 = 2,
  /**
   * SHA-224.
   */
  LR_CHECKSUM_SHA224 = 3,
  /**
   * SHA-256.
   */
  LR_CHECKSUM_SHA256 = 4,
  /**
   * SHA-384.
   */
  LR_CHECKSUM_SHA384 = 5,
  /**
   * SHA-512.
   */
  LR_CHECKSUM_SHA512 = 6,
} LrChecksumType;

/**
 * Bits for `lr_download_packages()`.
 */
typedef enum {
  /**
   * Stop at the first failure.
   */
  LR_PACKAGEDOWNLOAD_FAILFAST = 1,
  /**
   * The files are not kept for long: do not cache their checksums.
   */
  LR_PACKAGEDOWNLOAD_TRANSIENT = 2,
} LrPackageDownloadFlag;

/**
 * Bits for `lr_check_packages()`.
 */
typedef enum {
  /**
   * Accepted, but without effect.
   */
  LR_PACKAGECHECK_FAILFAST = 1,
} LrPackageCheckFlag;

/**
 * Problems told to `LrXmlParserWarningCb`.
 */
typedef enum {
  /**
   * Unknown element.
   */
  LR_XML_WARNING_UNKNOWNTAG = 0,
  /**
   * Missing attribute.
   */
  LR_XML_WARNING_MISSINGATTR = 1,
  /**
   * Unknown value.
   */
  LR_XML_WARNING_UNKNOWNVAL = 2,
  /**
   * Malformed attribute value.
   */
  LR_XML_WARNING_BADATTRVAL = 3,
  /**
   * Missing value.
   */
  LR_XML_WARNING_MISSINGVAL = 4,
  /**
   * End of the list.
   */
  LR_XML_WARNING_SENTINEL = 5,
} LrXmlParserWarningType;

/**
 * Bits for the authentication methods to allow.
 */
typedef enum {
  /**
   * No authentication.
   */
  LR_AUTH_NONE = 0,
  /**
   * Basic.
   */
  LR_AUTH_BASIC = 1,
  /**
   * Digest.
   */
  LR_AUTH_DIGEST = 2,
  /**
   * Negotiate (SPNEGO).
   */
  LR_AUTH_NEGOTIATE = 4,
  /**
   * NTLM.
   */
  LR_AUTH_NTLM = 8,
  /**
   * Digest, the way old Internet Explorer did it.
   */
  LR_AUTH_DIGEST_IE = 16,
  /**
   * NTLM through the winbind helper.
   */
  LR_AUTH_NTLM_WB = 32,
  /**
   * Use the one method given with this bit, without probing.
   */
  LR_AUTH_ONLY = -2147483648,
  /**
   * Any method but `LR_AUTH_DIGEST_IE`.
   */
  LR_AUTH_ANY = -17,
} LrAuth;

/**
 * What a callback can answer.
 */
typedef enum {
  /**
   * Go on.
   */
  LR_CB_OK = 0,
  /**
   * Give up this transfer.
   */
  LR_CB_ABORT = 1,
  /**
   * Give up everything.
   */
  LR_CB_ERROR = 2,
} LrCbReturnCode;

/**
 * Bits for checks to make on downloaded files.
 */
typedef enum {
  /**
   * Verify the signature of repomd.xml.
   */
  LR_CHECK_GPG = 1,
  /**
   * Verify checksums.
   */
  LR_CHECK_CHECKSUM = 2,
} LrChecks;

/**
 * Options for `lr_handle_getinfo()`, with the type of the pointer to pass.
 */
typedef enum {
  /**
   * `long *`: see `LRO_UPDATE`.
   */
  LRI_UPDATE = 0,
  /**
   * `char ***`: see `LRO_URLS`. Free with `g_strfreev()`.
   */
  LRI_URLS = 1,
  /**
   * `char **`: see `LRO_MIRRORLIST`.
   */
  LRI_MIRRORLIST = 2,
  /**
   * `char **`: see `LRO_MIRRORLISTURL`.
   */
  LRI_MIRRORLISTURL = 3,
  /**
   * `char **`: see `LRO_METALINKURL`.
   */
  LRI_METALINKURL = 4,
  /**
   * `long *`: see `LRO_LOCAL`.
   */
  LRI_LOCAL = 5,
  /**
   * `LrProgressCb *`: see `LRO_PROGRESSCB`.
   */
  LRI_PROGRESSCB = 6,
  /**
   * `void **`: see `LRO_PROGRESSDATA`.
   */
  LRI_PROGRESSDATA = 7,
  /**
   * `char **`: see `LRO_DESTDIR`.
   */
  LRI_DESTDIR = 8,
  /**
   * `long *`: see `LRO_REPOTYPE`.
   */
  LRI_REPOTYPE = 9,
  /**
   * `char **`: see `LRO_USERAGENT`.
   */
  LRI_USERAGENT = 10,
  /**
   * `char ***`: see `LRO_YUMDLIST`. Free with `g_strfreev()`.
   */
  LRI_YUMDLIST = 11,
  /**
   * `char ***`: see `LRO_YUMBLIST`. Free with `g_strfreev()`.
   */
  LRI_YUMBLIST = 12,
  /**
   * `long *`: see `LRO_FETCHMIRRORS`.
   */
  LRI_FETCHMIRRORS = 13,
  /**
   * `long *`: see `LRO_MAXMIRRORTRIES`.
   */
  LRI_MAXMIRRORTRIES = 14,
  /**
   * `LrUrlVars **`: see `LRO_VARSUB`.
   */
  LRI_VARSUB = 15,
  /**
   * `char ***`: Mirror URLs found. Free with `g_strfreev()`.
   */
  LRI_MIRRORS = 16,
  /**
   * `LrMetalink **`: The parsed metalink. The handle owns it.
   */
  LRI_METALINK = 17,
  /**
   * `long *`: see `LRO_FASTESTMIRROR`.
   */
  LRI_FASTESTMIRROR = 18,
  /**
   * `char **`: see `LRO_FASTESTMIRRORCACHE`.
   */
  LRI_FASTESTMIRRORCACHE = 19,
  /**
   * `long *`: see `LRO_FASTESTMIRRORMAXAGE`.
   */
  LRI_FASTESTMIRRORMAXAGE = 20,
  /**
   * `LrHandleMirrorFailureCb *`: see `LRO_HMFCB`.
   */
  LRI_HMFCB = 21,
  /**
   * `long *`: see `LRO_SSLVERIFYPEER`.
   */
  LRI_SSLVERIFYPEER = 22,
  /**
   * `long *`: see `LRO_SSLVERIFYHOST`.
   */
  LRI_SSLVERIFYHOST = 23,
  /**
   * `long *`: see `LRO_IPRESOLVE`.
   */
  LRI_IPRESOLVE = 24,
  /**
   * `long *`: see `LRO_ALLOWEDMIRRORFAILURES`.
   */
  LRI_ALLOWEDMIRRORFAILURES = 25,
  /**
   * `long *`: see `LRO_ADAPTIVEMIRRORSORTING`.
   */
  LRI_ADAPTIVEMIRRORSORTING = 26,
  /**
   * `char **`: see `LRO_GNUPGHOMEDIR`.
   */
  LRI_GNUPGHOMEDIR = 27,
  /**
   * `double *`: see `LRO_FASTESTMIRRORTIMEOUT`.
   */
  LRI_FASTESTMIRRORTIMEOUT = 28,
  /**
   * `char ***`: see `LRO_HTTPHEADER`. Free with `g_strfreev()`.
   */
  LRI_HTTPHEADER = 29,
  /**
   * `long *`: see `LRO_OFFLINE`.
   */
  LRI_OFFLINE = 30,
  /**
   * `char **`: see `LRO_SSLCLIENTCERT`.
   */
  LRI_SSLCLIENTCERT = 31,
  /**
   * `char **`: see `LRO_SSLCLIENTKEY`.
   */
  LRI_SSLCLIENTKEY = 32,
  /**
   * `char **`: see `LRO_SSLCACERT`.
   */
  LRI_SSLCACERT = 33,
  /**
   * `long *`: see `LRO_LOWSPEEDTIME`.
   */
  LRI_LOWSPEEDTIME = 34,
  /**
   * `long *`: see `LRO_LOWSPEEDLIMIT`.
   */
  LRI_LOWSPEEDLIMIT = 35,
  /**
   * `long *`: see `LRO_HTTPAUTHMETHODS`.
   */
  LRI_HTTPAUTHMETHODS = 36,
  /**
   * `long *`: see `LRO_PROXYAUTHMETHODS`.
   */
  LRI_PROXYAUTHMETHODS = 37,
  /**
   * `long *`: see `LRO_FTPUSEEPSV`.
   */
  LRI_FTPUSEEPSV = 38,
  /**
   * `LrUrlVars **`: see `LRO_YUMSLIST`.
   */
  LRI_YUMSLIST = 39,
  /**
   * `char **`: see `LRO_CACHEDIR`.
   */
  LRI_CACHEDIR = 40,
  /**
   * `long *`: see `LRO_SSLVERIFYSTATUS`.
   */
  LRI_SSLVERIFYSTATUS = 41,
  /**
   * `long *`: see `LRO_PROXY_SSLVERIFYPEER`.
   */
  LRI_PROXY_SSLVERIFYPEER = 42,
  /**
   * `long *`: see `LRO_PROXY_SSLVERIFYHOST`.
   */
  LRI_PROXY_SSLVERIFYHOST = 43,
  /**
   * `char **`: see `LRO_PROXY_SSLCLIENTCERT`.
   */
  LRI_PROXY_SSLCLIENTCERT = 44,
  /**
   * `char **`: see `LRO_PROXY_SSLCLIENTKEY`.
   */
  LRI_PROXY_SSLCLIENTKEY = 45,
  /**
   * `char **`: see `LRO_PROXY_SSLCACERT`.
   */
  LRI_PROXY_SSLCACERT = 46,
  LRI_SENTINEL = 47,
} LrHandleInfoOption;

/**
 * Options for `lr_handle_setopt()`, with the type of their value.
 */
typedef enum {
  /**
   * `long`: Add to the result of an earlier perform.
   */
  LRO_UPDATE = 0,
  /**
   * `const char **`: Base URLs of the repository.
   */
  LRO_URLS = 1,
  /**
   * `const char *`: URL or path of a mirrorlist, or of a metalink if it
   * contains "metalink".
   */
  LRO_MIRRORLIST = 2,
  /**
   * `const char *`: URL or path of a mirrorlist.
   */
  LRO_MIRRORLISTURL = 3,
  /**
   * `const char *`: URL or path of a metalink.
   */
  LRO_METALINKURL = 4,
  /**
   * `long`: Use a local repository in place instead of copying it.
   */
  LRO_LOCAL = 5,
  /**
   * `long`: Allow any HTTP authentication method.
   */
  LRO_HTTPAUTH = 6,
  /**
   * `const char *`: `user:password` for the server.
   */
  LRO_USERPWD = 7,
  /**
   * `const char *`: Proxy URL; an empty string disables proxies.
   */
  LRO_PROXY = 8,
  /**
   * `long`: Proxy port.
   */
  LRO_PROXYPORT = 9,
  /**
   * `long`: An `LrProxyType`.
   */
  LRO_PROXYTYPE = 10,
  /**
   * `long`: Allow any proxy authentication method.
   */
  LRO_PROXYAUTH = 11,
  /**
   * `const char *`: `user:password` for the proxy.
   */
  LRO_PROXYUSERPWD = 12,
  /**
   * `LrProgressCb`: Progress callback.
   */
  LRO_PROGRESSCB = 13,
  /**
   * `void *`: First argument of the progress and mirror failure
   * callbacks.
   */
  LRO_PROGRESSDATA = 14,
  /**
   * `gint64`: Speed limit for all transfers together, in bytes per
   * second; 0 is no limit.
   */
  LRO_MAXSPEED = 15,
  /**
   * `const char *`: Directory to download to.
   */
  LRO_DESTDIR = 16,
  /**
   * `long`: An `LrRepotype`.
   */
  LRO_REPOTYPE = 17,
  /**
   * `long`: Seconds to wait for a connection.
   */
  LRO_CONNECTTIMEOUT = 18,
  /**
   * `long`: Accept a local repository that lacks files.
   */
  LRO_IGNOREMISSING = 19,
  /**
   * `long`: Handle SIGINT while performing.
   */
  LRO_INTERRUPTIBLE = 20,
  /**
   * `const char *`: User-Agent header.
   */
  LRO_USERAGENT = 21,
  /**
   * `long`: Only fetch the mirrorlist or metalink.
   */
  LRO_FETCHMIRRORS = 22,
  /**
   * `long`: Mirrors to try for a file; 0 is all.
   */
  LRO_MAXMIRRORTRIES = 23,
  /**
   * `long`: Transfers at the same time.
   */
  LRO_MAXPARALLELDOWNLOADS = 24,
  /**
   * `long`: Transfers at the same time from one mirror.
   */
  LRO_MAXDOWNLOADSPERMIRROR = 25,
  /**
   * `LrUrlVars *`: Variables to substitute in URLs. The handle takes the
   * list over.
   */
  LRO_VARSUB = 26,
  /**
   * `long`: Sort the mirrors by connection time.
   */
  LRO_FASTESTMIRROR = 27,
  /**
   * `const char *`: File to cache connection times in.
   */
  LRO_FASTESTMIRRORCACHE = 28,
  /**
   * `long`: Seconds a cached connection time is good for.
   */
  LRO_FASTESTMIRRORMAXAGE = 29,
  /**
   * `LrFastestMirrorCb`: Callback for the stages of mirror sorting.
   */
  LRO_FASTESTMIRRORCB = 30,
  /**
   * `void *`: First argument of `LRO_FASTESTMIRRORCB`.
   */
  LRO_FASTESTMIRRORDATA = 31,
  /**
   * `long`: Seconds below `LRO_LOWSPEEDLIMIT` after which a transfer
   * fails.
   */
  LRO_LOWSPEEDTIME = 32,
  /**
   * `long`: Lowest acceptable speed, in bytes per second.
   */
  LRO_LOWSPEEDLIMIT = 33,
  /**
   * `long`: Verify the signature of repomd.xml.
   */
  LRO_GPGCHECK = 34,
  /**
   * `long`: Verify checksums.
   */
  LRO_CHECKSUM = 35,
  /**
   * `const char **`: Metadata types to download. NULL is all of them, an
   * empty list only repomd.xml.
   */
  LRO_YUMDLIST = 36,
  /**
   * `const char **`: Metadata types not to download.
   */
  LRO_YUMBLIST = 37,
  /**
   * `LrHandleMirrorFailureCb`: Mirror failure callback.
   */
  LRO_HMFCB = 38,
  /**
   * `long`: Verify the server's certificate.
   */
  LRO_SSLVERIFYPEER = 39,
  /**
   * `long`: Verify that the certificate is for this host.
   */
  LRO_SSLVERIFYHOST = 40,
  /**
   * `long`: An `LrIpResolveType`.
   */
  LRO_IPRESOLVE = 41,
  /**
   * `long`: Failures after which a mirror without a success is avoided;
   * 0 is no limit.
   */
  LRO_ALLOWEDMIRRORFAILURES = 42,
  /**
   * `long`: Prefer the mirrors that worked best so far.
   */
  LRO_ADAPTIVEMIRRORSORTING = 43,
  /**
   * `const char *`: gpg home directory with the keys to trust.
   */
  LRO_GNUPGHOMEDIR = 44,
  /**
   * `double`: Seconds to spend on probing mirrors.
   */
  LRO_FASTESTMIRRORTIMEOUT = 45,
  /**
   * `const char **`: Extra HTTP headers.
   */
  LRO_HTTPHEADER = 46,
  /**
   * `long`: Do not use the network.
   */
  LRO_OFFLINE = 47,
  /**
   * `const char *`: Client certificate file.
   */
  LRO_SSLCLIENTCERT = 48,
  /**
   * `const char *`: Client key file.
   */
  LRO_SSLCLIENTKEY = 49,
  /**
   * `const char *`: CA certificate file.
   */
  LRO_SSLCACERT = 50,
  /**
   * `long`: `LrAuth` bits for the server.
   */
  LRO_HTTPAUTHMETHODS = 51,
  /**
   * `long`: `LrAuth` bits for the proxy.
   */
  LRO_PROXYAUTHMETHODS = 52,
  /**
   * `long`: Use EPSV for FTP.
   */
  LRO_FTPUSEEPSV = 53,
  /**
   * `LrUrlVars *`: Substitutes: if the repository lacks the wanted type
   * `var`, take type `val`. The handle takes the list over.
   */
  LRO_YUMSLIST = 54,
  /**
   * `const char *`: Directory to look for reusable zchunk files in; also
   * turns zchunk on.
   */
  LRO_CACHEDIR = 55,
  /**
   * `long`: Give files the server's timestamp.
   */
  LRO_PRESERVETIME = 56,
  /**
   * `const char *`: Query parameter to add to one mirrorlist, metalink
   * or other lone request, once.
   */
  LRO_ONETIMEFLAG = 57,
  /**
   * `long`: Verify the revocation status of the certificate.
   */
  LRO_SSLVERIFYSTATUS = 58,
  /**
   * `long`: `LRO_SSLVERIFYPEER` for the proxy.
   */
  LRO_PROXY_SSLVERIFYPEER = 59,
  /**
   * `long`: `LRO_SSLVERIFYHOST` for the proxy.
   */
  LRO_PROXY_SSLVERIFYHOST = 60,
  /**
   * `const char *`: `LRO_SSLCLIENTCERT` for the proxy.
   */
  LRO_PROXY_SSLCLIENTCERT = 61,
  /**
   * `const char *`: `LRO_SSLCLIENTKEY` for the proxy.
   */
  LRO_PROXY_SSLCLIENTKEY = 62,
  /**
   * `const char *`: `LRO_SSLCACERT` for the proxy.
   */
  LRO_PROXY_SSLCACERT = 63,
  /**
   * `const char *`: User name for the server.
   */
  LRO_USERNAME = 64,
  /**
   * `const char *`: Password for the server.
   */
  LRO_PASSWORD = 65,
  /**
   * `const char *`: Regular expression for the hosts of metalink URLs to
   * skip.
   */
  LRO_METALINK_EXCLUDE_DOMAIN = 66,
  /**
   * `const char *`: Regular expression for the locations of metalink
   * URLs to skip.
   */
  LRO_METALINK_EXCLUDE_LOCATION = 67,
  /**
   * End of the list.
   */
  LRO_SENTINEL = 68,
} LrHandleOption;

/**
 * Values of `LRO_IPRESOLVE`.
 */
typedef enum {
  /**
   * Any address family.
   */
  LR_IPRESOLVE_WHATEVER = 0,
  /**
   * IPv4 only.
   */
  LR_IPRESOLVE_V4 = 1,
  /**
   * IPv6 only.
   */
  LR_IPRESOLVE_V6 = 2,
} LrIpResolveType;

/**
 * Values of `LRO_PROXYTYPE`.
 */
typedef enum {
  /**
   * HTTP proxy.
   */
  LR_PROXY_HTTP = 0,
  /**
   * HTTP proxy, spoken to in HTTP/1.0.
   */
  LR_PROXY_HTTP_1_0 = 1,
  /**
   * SOCKS4 proxy.
   */
  LR_PROXY_SOCKS4 = 2,
  /**
   * SOCKS5 proxy.
   */
  LR_PROXY_SOCKS5 = 3,
  /**
   * SOCKS4a proxy, which resolves host names.
   */
  LR_PROXY_SOCKS4A = 4,
  /**
   * SOCKS5 proxy, which resolves host names.
   */
  LR_PROXY_SOCKS5_HOSTNAME = 5,
} LrProxyType;

/**
 * Kinds of repositories. Only `LR_YUMREPO` is supported.
 */
typedef enum {
  /**
   * A repository with a repomd.xml.
   */
  LR_YUMREPO = 2,
  /**
   * Not supported.
   */
  LR_SUSEREPO = 4,
  /**
   * Not supported.
   */
  LR_DEBREPO = 8,
} LrRepotype;

/**
 * What `lr_result_getinfo()` can return.
 */
typedef enum {
  /**
   * The files of the repository, `LrYumRepo **`.
   */
  LRR_YUM_REPO = 0,
  /**
   * The parsed repomd.xml, `LrYumRepoMd **`.
   */
  LRR_YUM_REPOMD = 1,
  /**
   * The newest timestamp in repomd.xml, `gint64 *`.
   */
  LRR_YUM_TIMESTAMP = 2,
  /**
   * Same as `LRR_YUM_REPO`.
   */
  LRR_RPMMD_REPO = 3,
  /**
   * Same as `LRR_YUM_REPOMD`.
   */
  LRR_RPMMD_REPOMD = 4,
  /**
   * Same as `LRR_YUM_TIMESTAMP`.
   */
  LRR_RPMMD_TIMESTAMP = 5,
  /**
   * End of the list.
   */
  LRR_SENTINEL = 6,
} LrResultInfoOption;

/**
 * Keys of a .repo section, with the type of their value.
 */
typedef enum {
  /**
   * `char *`: section name, read-only.
   */
  LR_YRC_ID = 0,
  /**
   * `const char *`: `name`.
   */
  LR_YRC_NAME = 1,
  /**
   * `gboolean`: `enabled`.
   */
  LR_YRC_ENABLED = 2,
  /**
   * `const char **`: `baseurl`.
   */
  LR_YRC_BASEURL = 3,
  /**
   * `const char *`: `mirrorlist`.
   */
  LR_YRC_MIRRORLIST = 4,
  /**
   * `const char *`: `metalink`.
   */
  LR_YRC_METALINK = 5,
  /**
   * `const char *`: `mediaid`.
   */
  LR_YRC_MEDIAID = 6,
  /**
   * `const char **`: `gpgkey`.
   */
  LR_YRC_GPGKEY = 7,
  /**
   * `const char **`: `gpgcakey`.
   */
  LR_YRC_GPGCAKEY = 8,
  /**
   * `const char **`: `exclude`.
   */
  LR_YRC_EXCLUDE = 9,
  /**
   * `const char **`: `include`.
   */
  LR_YRC_INCLUDE = 10,
  /**
   * `gboolean`: `fastestmirror`.
   */
  LR_YRC_FASTESTMIRROR = 11,
  /**
   * `const char *`: `proxy`.
   */
  LR_YRC_PROXY = 12,
  /**
   * `const char *`: `proxy_username`.
   */
  LR_YRC_PROXY_USERNAME = 13,
  /**
   * `const char *`: `proxy_password`.
   */
  LR_YRC_PROXY_PASSWORD = 14,
  /**
   * `const char *`: `username`.
   */
  LR_YRC_USERNAME = 15,
  /**
   * `const char *`: `password`.
   */
  LR_YRC_PASSWORD = 16,
  /**
   * `gboolean`: `gpgcheck`.
   */
  LR_YRC_GPGCHECK = 17,
  /**
   * `gboolean`: `repo_gpgcheck`.
   */
  LR_YRC_REPO_GPGCHECK = 18,
  /**
   * `gboolean`: `enablegroups`.
   */
  LR_YRC_ENABLEGROUPS = 19,
  /**
   * `guint64`: `bandwidth`.
   */
  LR_YRC_BANDWIDTH = 20,
  /**
   * `const char *`: `throttle`.
   */
  LR_YRC_THROTTLE = 21,
  /**
   * `long`: `ip_resolve`.
   */
  LR_YRC_IP_RESOLVE = 22,
  /**
   * `gint64`: `metadata_expire`.
   */
  LR_YRC_METADATA_EXPIRE = 23,
  /**
   * `long`: `cost`.
   */
  LR_YRC_COST = 24,
  /**
   * `long`: `priority`.
   */
  LR_YRC_PRIORITY = 25,
  /**
   * `const char *`: `sslcacert`.
   */
  LR_YRC_SSLCACERT = 26,
  /**
   * `gboolean`: `sslverify`.
   */
  LR_YRC_SSLVERIFY = 27,
  /**
   * `const char *`: `sslclientcert`.
   */
  LR_YRC_SSLCLIENTCERT = 28,
  /**
   * `const char *`: `sslclientkey`.
   */
  LR_YRC_SSLCLIENTKEY = 29,
  /**
   * `const char **`: `deltarepobaseurl`.
   */
  LR_YRC_DELTAREPOBASEURL = 30,
  /**
   * `const char *`: `failovermethod`.
   */
  LR_YRC_FAILOVERMETHOD = 31,
  /**
   * `gboolean`: `skip_if_unavailable`.
   */
  LR_YRC_SKIP_IF_UNAVAILABLE = 32,
} LrYumRepoConfOption;

/**
 * Stages told to `LrFastestMirrorCb`, with the type of its `ptr`.
 */
typedef enum {
  /**
   * Start; NULL.
   */
  LR_FMSTAGE_INIT = 0,
  /**
   * Loading the cache; `char *` path.
   */
  LR_FMSTAGE_CACHELOADING = 1,
  /**
   * Cache loaded, or not; `char *` error or NULL.
   */
  LR_FMSTAGE_CACHELOADINGSTATUS = 2,
  /**
   * Probing mirrors; `long *` count.
   */
  LR_FMSTAGE_DETECTION = 3,
  /**
   * Probing is over; NULL.
   */
  LR_FMSTAGE_FINISHING = 4,
  /**
   * End; `char *` error or NULL.
   */
  LR_FMSTAGE_STATUS = 5,
} LrFastestMirrorStages;

/**
 * The files of a repository.
 */
typedef struct {
  /**
   * List of `LrYumRepoPath`.
   */
  GSList *paths;
  /**
   * Path of repomd.xml.
   */
  char *repomd;
  /**
   * URL it came from.
   */
  char *url;
  /**
   * Directory it is in.
   */
  char *destdir;
  /**
   * Path of repomd.xml.asc.
   */
  char *signature;
  /**
   * Path of the mirrorlist.
   */
  char *mirrorlist;
  /**
   * Path of the metalink.
   */
  char *metalink;
  /**
   * Whether zchunk files were allowed.
   */
  gboolean use_zchunk;
} LrYumRepo;

/**
 * Reports the progress of a transfer. Returns an `LrCbReturnCode`.
 */
typedef int (*LrProgressCb)(void *clientp, double total_to_download, double now_downloaded);

/**
 * Reports the end of a transfer. Returns an `LrCbReturnCode`.
 */
typedef int (*LrEndCb)(void *clientp, LrTransferStatus status, const char *msg);

/**
 * Reports that a mirror failed. Returns an `LrCbReturnCode`.
 */
typedef int (*LrMirrorFailureCb)(void *clientp, const char *msg, const char *url);

/**
 * A file for `lr_download()`. Create it with `lr_downloadtarget_new()`.
 *
 */
typedef struct {
  /**
   * Settings to use, or NULL.
   */
  LrHandle *handle;
  /**
   * Path below the base URL, or a full URL.
   */
  char *path;
  /**
   * Base URL, instead of the mirrors of the handle.
   */
  char *baseurl;
  /**
   * Descriptor to write to, or -1.
   */
  int fd;
  /**
   * File to write to, if there is no descriptor.
   */
  char *fn;
  /**
   * List of `LrDownloadTargetChecksum`; one has to match.
   */
  GSList *checksums;
  /**
   * In bytes, or 0 if unknown.
   */
  int64_t expectedsize;
  /**
   * `expectedsize` as given.
   */
  int64_t origsize;
  /**
   * Continue a partial file.
   */
  gboolean resume;
  LrProgressCb progresscb;
  /**
   * First argument of the callbacks.
   */
  void *cbdata;
  LrEndCb endcb;
  LrMirrorFailureCb mirrorfailurecb;
  /**
   * Holds the strings.
   */
  GStringChunk *chunk;
  /**
   * First byte to download.
   */
  int64_t byterangestart;
  /**
   * Last byte to download, or 0.
   */
  int64_t byterangeend;
  /**
   * Ask proxies for a fresh copy.
   */
  gboolean no_cache;
  /**
   * Outcome: mirror used.
   */
  char *usedmirror;
  /**
   * Outcome: URL after redirects.
   */
  char *effectiveurl;
  /**
   * Outcome: error code.
   */
  LrRc rcode;
  /**
   * Outcome: error message, or NULL.
   */
  char *err;
  /**
   * For the caller.
   */
  void *userdata;
  /**
   * Whether the file is zchunk.
   */
  gboolean is_zchunk;
  /**
   * Value of the Range header.
   */
  char *range;
  /**
   * Not used.
   */
  void *zck_dl;
  /**
   * Size of the zchunk header.
   */
  int64_t zck_header_size;
  /**
   * For zchunk, bytes to download.
   */
  double total_to_download;
  /**
   * For zchunk, bytes downloaded.
   */
  double downloaded;
} LrDownloadTarget;

/**
 * A package for `lr_download_packages()`. Create it with
 * `lr_packagetarget_new()`.
 */
typedef struct {
  LrHandle *handle;
  char *relative_url;
  /**
   * Directory or file to download to.
   */
  char *dest;
  /**
   * Base URL, instead of the mirrors of the handle.
   */
  char *base_url;
  LrChecksumType checksum_type;
  char *checksum;
  /**
   * In bytes, or 0 if unknown.
   */
  int64_t expectedsize;
  /**
   * Continue a partial file.
   */
  gboolean resume;
  LrProgressCb progresscb;
  /**
   * First argument of the callbacks.
   */
  void *cbdata;
  LrEndCb endcb;
  LrMirrorFailureCb mirrorfailurecb;
  /**
   * First byte to download.
   */
  int64_t byterangestart;
  /**
   * Last byte to download, or 0.
   */
  int64_t byterangeend;
  /**
   * Outcome: path of the file.
   */
  char *local_path;
  /**
   * Outcome: error message, or NULL.
   */
  char *err;
  /**
   * Holds the strings.
   */
  GStringChunk *chunk;
} LrPackageTarget;

/**
 * The contents of repomd.xml.
 */
typedef struct {
  char *revision;
  char *repoid;
  char *repoid_type;
  /**
   * List of strings.
   */
  GSList *repo_tags;
  /**
   * List of strings.
   */
  GSList *content_tags;
  /**
   * List of `LrYumDistroTag`.
   */
  GSList *distro_tags;
  /**
   * List of `LrYumRepoMdRecord`.
   */
  GSList *records;
  /**
   * Holds the strings.
   */
  GStringChunk *chunk;
} LrYumRepoMd;

/**
 * A repository for `lr_download_metadata()`. Create it with
 * `lr_metadatatarget_new2()`.
 */
typedef struct {
  LrHandle *handle;
  /**
   * Outcome: the files.
   */
  LrYumRepo *repo;
  /**
   * Outcome: the contents of repomd.xml.
   */
  LrYumRepoMd *repomd;
  int repomd_records_to_download;
  int repomd_records_downloaded;
  /**
   * First argument of the callbacks.
   */
  void *cbdata;
  LrProgressCb progresscb;
  LrMirrorFailureCb mirrorfailurecb;
  LrEndCb endcb;
  /**
   * Outcome: list of error messages.
   */
  GList *err;
  /**
   * Holds the strings.
   */
  GStringChunk *chunk;
  /**
   * Not used.
   */
  LrDownloadTarget *download_target;
  /**
   * gpg home directory, instead of that of the handle.
   */
  char *gnupghomedir;
} LrMetadataTarget;

/**
 * A list of `LrVar`.
 */
typedef GSList LrUrlVars;

/**
 * A mirrorlist.
 */
typedef struct {
  /**
   * List of strings.
   */
  GSList *urls;
} LrMirrorlist;

/**
 * The entry of one file in a metalink.
 */
typedef struct {
  char *filename;
  int64_t timestamp;
  int64_t size;
  /**
   * List of `LrMetalinkHash`.
   */
  GSList *hashes;
  /**
   * List of `LrMetalinkUrl`.
   */
  GSList *urls;
  /**
   * List of `LrMetalinkAlternate`.
   */
  GSList *alternates;
} LrMetalink;

/**
 * Reports a problem in an XML file. Returns `LR_CB_RET_OK` to go on.
 */
typedef int (*LrXmlParserWarningCb)(LrXmlParserWarningType type_,
                                    char *msg,
                                    void *cbdata,
                                    GError **err);

/**
 * A record of repomd.xml.
 *
 */
typedef struct {
  /**
   * Metadata type.
   */
  char *type;
  /**
   * Path in the repository.
   */
  char *location_href;
  /**
   * Base URL, if not that of the repository.
   */
  char *location_base;
  char *checksum;
  char *checksum_type;
  /**
   * Checksum of the uncompressed file.
   */
  char *checksum_open;
  char *checksum_open_type;
  /**
   * Checksum of the zchunk header.
   */
  char *header_checksum;
  char *header_checksum_type;
  int64_t timestamp;
  /**
   * In bytes.
   */
  int64_t size;
  /**
   * Size of the uncompressed file.
   */
  int64_t size_open;
  /**
   * Size of the zchunk header.
   */
  int64_t size_header;
  int db_version;
  /**
   * Holds the strings.
   */
  GStringChunk *chunk;
} LrYumRepoMdRecord;

/**
 * A probed mirror.
 */
typedef struct {
  /**
   * The string that was passed in.
   */
  char *url;
  /**
   * Not for the caller.
   */
  LrCurlHandle *curl;
  /**
   * In seconds, or negative if there was no answer.
   */
  double plain_connect_time;
  /**
   * Whether the time comes from the cache.
   */
  gboolean cached;
} LrFastestMirror;

/**
 * A checksum to accept.
 *
 */
typedef struct {
  LrChecksumType type;
  /**
   * In hexadecimal.
   */
  char *value;
} LrDownloadTargetChecksum;

/**
 * A variable for `lr_url_substitute()`.
 */
typedef struct {
  /**
   * Name.
   */
  char *var;
  /**
   * Value.
   */
  char *val;
} LrVar;

/**
 * An older version of the file that is also accepted.
 */
typedef struct {
  int64_t timestamp;
  int64_t size;
  /**
   * List of `LrMetalinkHash`.
   */
  GSList *hashes;
} LrMetalinkAlternate;

/**
 * A checksum in a metalink.
 *
 */
typedef struct {
  /**
   * Algorithm.
   */
  char *type;
  /**
   * In hexadecimal.
   */
  char *value;
} LrMetalinkHash;

/**
 * A mirror in a metalink.
 *
 */
typedef struct {
  char *protocol;
  char *type;
  /**
   * Country code.
   */
  char *location;
  /**
   * Up to 100, higher is better.
   */
  int preference;
  char *url;
} LrMetalinkUrl;

/**
 * A distro tag of repomd.xml.
 */
typedef struct {
  char *cpeid;
  char *tag;
} LrYumDistroTag;

/**
 * A downloaded or located metadata file.
 *
 */
typedef struct {
  /**
   * Metadata type.
   */
  char *type;
  char *path;
} LrYumRepoPath;

/**
 * Like `LrMirrorFailureCb`, for the metadata type `metadata`.
 */
typedef int (*LrHandleMirrorFailureCb)(void *clientp,
                                       const char *msg,
                                       const char *url,
                                       const char *metadata);

/**
 * Reports a stage of mirror sorting; the stage tells the type of `ptr`.
 */
typedef void (*LrFastestMirrorCb)(void *clientp, LrFastestMirrorStages stage, void *ptr);

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * Create a handle.
 */
LrHandle *lr_handle_init(void);

/**
 * Free a handle.
 */
void lr_handle_free(LrHandle *handle);

/**
 * Download or locate the repository the handle describes, and fill
 * `result`.
 */
gboolean lr_handle_perform(LrHandle *handle, LrResult *result, GError **err);

/**
 * Wait up to `seconds` for the network to come up. Running out of time is
 * not an error. `cancellable` is ignored.
 */
gboolean lr_handle_network_wait(LrHandle *handle,
                                GError **err,
                                uint32_t seconds,
                                GCancellable *cancellable);

/**
 * Create an empty result.
 */
LrResult *lr_result_init(void);

/**
 * Empty a result.
 */
void lr_result_clear(LrResult *result);

/**
 * Free a result and everything obtained from it.
 */
void lr_result_free(LrResult *result);

/**
 * Create an empty repository description.
 */
LrYumRepo *lr_yum_repo_init(void);

/**
 * Free a repository description.
 */
void lr_yum_repo_free(LrYumRepo *repo);

/**
 * Path of the file of a metadata type, or NULL. A type downloaded as
 * zchunk is found under its plain name.
 */
const char *lr_yum_repo_path(LrYumRepo *repo, const char *type_);

/**
 * Create the repodata directory in the destination of a handle.
 */
gboolean lr_prepare_repodata_dir(LrHandle *handle, GError **err);

/**
 * Store the mirrorlist of a handle in its destination.
 */
gboolean lr_store_mirrorlist_files(LrHandle *handle, LrYumRepo *repo, GError **err);

/**
 * Store the metalink of a handle in its destination.
 */
gboolean lr_copy_metalink_content(LrHandle *handle, LrYumRepo *repo, GError **err);

/**
 * Signal handler that makes running downloads stop.
 */
void lr_sigint_handler(int sig);

/**
 * Create a download target. The strings are copied; the target takes over
 * `possiblechecksums`, a list of `LrDownloadTargetChecksum`.
 */
LrDownloadTarget *lr_downloadtarget_new(LrHandle *handle,
                                        const char *path,
                                        const char *baseurl,
                                        int fd,
                                        const char *fn_,
                                        GSList *possiblechecksums,
                                        int64_t expectedsize,
                                        gboolean resume,
                                        LrProgressCb progresscb,
                                        void *cbdata,
                                        LrEndCb endcb,
                                        LrMirrorFailureCb mirrorfailurecb,
                                        void *userdata,
                                        int64_t byterangestart,
                                        int64_t byterangeend,
                                        char *range,
                                        gboolean no_cache,
                                        gboolean is_zchunk);

/**
 * Clear the outcome, to download the target again.
 */
void lr_downloadtarget_reset(LrDownloadTarget *target);

/**
 * Free a download target.
 */
void lr_downloadtarget_free(LrDownloadTarget *target);

/**
 * Download a list of `LrDownloadTarget`. With `failfast`, stop at the
 * first failure.
 */
gboolean lr_download(GSList *targets, gboolean failfast, GError **err);

/**
 * Download one target.
 */
gboolean lr_download_target(LrDownloadTarget *target, GError **err);

/**
 * Download a URL into a file descriptor, and rewind it.
 */
gboolean lr_download_url(LrHandle *handle, const char *url, int fd, GError **err);

/**
 * Like `lr_download()`, with the progress of all targets added up for one
 * callback.
 */
gboolean lr_download_single_cb(GSList *targets,
                               gboolean failfast,
                               LrProgressCb cb,
                               LrMirrorFailureCb mfcb,
                               GError **err);

/**
 * Create a package target. The strings are copied. `dest` is a directory
 * or a file; NULL means the working directory.
 */
LrPackageTarget *lr_packagetarget_new(LrHandle *handle,
                                      const char *relative_url,
                                      const char *dest,
                                      LrChecksumType checksum_type,
                                      const char *checksum,
                                      int64_t expectedsize,
                                      const char *base_url,
                                      gboolean resume,
                                      LrProgressCb progresscb,
                                      void *cbdata,
                                      GError **err);

/**
 * Like `lr_packagetarget_new()`, with end and mirror failure callbacks.
 */
LrPackageTarget *lr_packagetarget_new_v2(LrHandle *handle,
                                         const char *relative_url,
                                         const char *dest,
                                         LrChecksumType checksum_type,
                                         const char *checksum,
                                         int64_t expectedsize,
                                         const char *base_url,
                                         gboolean resume,
                                         LrProgressCb progresscb,
                                         void *cbdata,
                                         LrEndCb endcb,
                                         LrMirrorFailureCb mirrorfailurecb,
                                         GError **err);

/**
 * Like `lr_packagetarget_new_v2()`, for a range of bytes. 0 leaves an end
 * of the range open.
 */
LrPackageTarget *lr_packagetarget_new_v3(LrHandle *handle,
                                         const char *relative_url,
                                         const char *dest,
                                         LrChecksumType checksum_type,
                                         const char *checksum,
                                         int64_t expectedsize,
                                         const char *base_url,
                                         gboolean resume,
                                         LrProgressCb progresscb,
                                         void *cbdata,
                                         LrEndCb endcb,
                                         LrMirrorFailureCb mirrorfailurecb,
                                         int64_t byterangestart,
                                         int64_t byterangeend,
                                         GError **err);

/**
 * Free a package target.
 */
void lr_packagetarget_free(LrPackageTarget *target);

/**
 * Download a list of `LrPackageTarget`. The outcome of each is in its
 * `err`.
 */
gboolean lr_download_packages(GSList *targets, LrPackageDownloadFlag flags, GError **err);

/**
 * Check whether the packages of a list of `LrPackageTarget` are there and
 * match their checksums. The outcome of each is in its `err`.
 */
gboolean lr_check_packages(GSList *targets, LrPackageCheckFlag flags, GError **err);

/**
 * Download one package.
 */
gboolean lr_download_package(LrHandle *handle,
                             const char *relative_url,
                             const char *dest,
                             LrChecksumType checksum_type,
                             const char *checksum,
                             int64_t expectedsize,
                             const char *base_url,
                             gboolean resume,
                             GError **err);

/**
 * Create a metadata target for `lr_download_metadata()`.
 */
LrMetadataTarget *lr_metadatatarget_new(LrHandle *handle,
                                        LrYumRepo *repo,
                                        LrYumRepoMd *repomd,
                                        void *cbdata,
                                        GError **err);

/**
 * Like `lr_metadatatarget_new()`, with callbacks and a gpg home directory
 * of its own.
 */
LrMetadataTarget *lr_metadatatarget_new2(LrHandle *handle,
                                         void *cbdata,
                                         LrProgressCb progresscb,
                                         LrMirrorFailureCb mirror_failure_cb,
                                         LrEndCb endcb,
                                         const char *gnupghomedir,
                                         GError **err);

/**
 * Free a metadata target.
 */
void lr_metadatatarget_free(LrMetadataTarget *target);

/**
 * Download the metadata of several repositories in parallel. `targets` is
 * a list of `LrMetadataTarget`; the errors of each are in its `err`.
 */
gboolean lr_download_metadata(GSList *targets, GError **err);

/**
 * Set a variable, or remove it if `value` is NULL. Returns the new list.
 */
LrUrlVars *lr_urlvars_set(LrUrlVars *list, const char *var, const char *value);

/**
 * Free a list of variables.
 */
void lr_urlvars_free(LrUrlVars *list);

/**
 * Replace the variables of a URL. `$name` and `${name}` work; a name is
 * made of letters and digits, with single underscores inside. Unknown
 * variables stay as they are.
 */
char *lr_url_substitute(const char *url, LrUrlVars *list);

/**
 * Create an empty mirrorlist.
 */
LrMirrorlist *lr_mirrorlist_init(void);

/**
 * Parse a mirrorlist.
 */
gboolean lr_mirrorlist_parse_file(LrMirrorlist *mirrorlist, int fd, GError **err);

/**
 * Free a mirrorlist.
 */
void lr_mirrorlist_free(LrMirrorlist *mirrorlist);

/**
 * Create an empty metalink.
 */
LrMetalink *lr_metalink_init(void);

/**
 * Parse the entry of `filename` in a metalink.
 */
gboolean lr_metalink_parse_file(LrMetalink *metalink,
                                int fd,
                                const char *filename,
                                LrXmlParserWarningCb warningcb,
                                void *warningcb_data,
                                GError **err);

/**
 * Free a metalink.
 */
void lr_metalink_free(LrMetalink *metalink);

/**
 * Create an empty index.
 */
LrYumRepoMd *lr_yum_repomd_init(void);

/**
 * Parse a repomd.xml.
 */
gboolean lr_yum_repomd_parse_file(LrYumRepoMd *repomd,
                                  int fd,
                                  LrXmlParserWarningCb warningcb,
                                  void *warningcb_data,
                                  GError **err);

/**
 * Free an index.
 */
void lr_yum_repomd_free(LrYumRepoMd *repomd);

/**
 * The record of a metadata type, or NULL.
 */
LrYumRepoMdRecord *lr_yum_repomd_get_record(LrYumRepoMd *repomd, const char *type_);

/**
 * The newest timestamp of all records.
 */
int64_t lr_yum_repomd_get_highest_timestamp(LrYumRepoMd *repomd, GError **err);

/**
 * Verify the detached signature of an open file with the keys in
 * `home_dir`, or in the default gpg home if NULL.
 */
gboolean lr_gpg_check_signature_fd(int signature_fd,
                                   int data_fd,
                                   const char *home_dir,
                                   GError **err);

/**
 * Verify the detached signature of a file.
 */
gboolean lr_gpg_check_signature(const char *signature_fn,
                                const char *data_fn,
                                const char *home_dir,
                                GError **err);

/**
 * Import a key from memory.
 */
gboolean lr_gpg_import_key_from_memory(const char *key,
                                       size_t key_len,
                                       const char *home_dir,
                                       GError **err);

/**
 * Import a key from an open file.
 */
gboolean lr_gpg_import_key_from_fd(int key_fd, const char *home_dir, GError **err);

/**
 * Import a key from a file.
 */
gboolean lr_gpg_import_key(const char *key_fn, const char *home_dir, GError **err);

/**
 * List the keys in `home_dir`. With `export_keys`, also export them in
 * ASCII armor. Free with `lr_gpg_keys_free()`.
 */
LrGpgKey *lr_gpg_list_keys(gboolean export_keys, const char *home_dir, GError **err);

/**
 * The next key of a list, or NULL.
 */
const LrGpgKey *lr_gpg_key_get_next(const LrGpgKey *key);

/**
 * The user IDs of a key, ending with NULL.
 */
char *const *lr_gpg_key_get_userids(const LrGpgKey *key);

/**
 * The key in ASCII armor, or NULL if it was not exported.
 */
const char *lr_gpg_key_get_raw_key(const LrGpgKey *key);

/**
 * The subkeys of a key, the primary key first.
 */
const LrGpgSubkey *lr_gpg_key_get_subkeys(const LrGpgKey *key);

/**
 * Free a list of keys.
 */
void lr_gpg_keys_free(LrGpgKey *key_array);

/**
 * The next subkey of a list, or NULL.
 */
const LrGpgSubkey *lr_gpg_subkey_get_next(const LrGpgSubkey *subkey);

/**
 * The ID of a subkey.
 */
const char *lr_gpg_subkey_get_id(const LrGpgSubkey *subkey);

/**
 * The fingerprint of a subkey.
 */
const char *lr_gpg_subkey_get_fingerprint(const LrGpgSubkey *subkey);

/**
 * When a subkey was created, as a Unix time.
 */
long lr_gpg_subkey_get_timestamp(const LrGpgSubkey *subkey);

/**
 * Whether a subkey can sign.
 */
gboolean lr_gpg_subkey_get_can_sign(const LrGpgSubkey *subkey);

/**
 * Free an entry.
 */
void lr_lrfastestmirror_free(LrFastestMirror *mirror);

/**
 * Sort a list of mirror URLs by connection time, in place.
 */
gboolean lr_fastestmirror(LrHandle *handle, GSList **list, GError **err);

/**
 * Probe a list of mirror URLs. `outlist` gets a list of `LrFastestMirror`,
 * the fastest first.
 */
gboolean lr_fastestmirror_detailed(LrHandle *handle,
                                   GSList *inlist,
                                   GSList **outlist,
                                   GError **err);

/**
 * Create an empty set of repository configurations.
 */
LrYumRepoConfs *lr_yum_repoconfs_init(void);

/**
 * Free a set of repository configurations.
 */
void lr_yum_repoconfs_free(LrYumRepoConfs *confs);

/**
 * The configurations as a list of `LrYumRepoConf`. The set owns it.
 */
GSList *lr_yum_repoconfs_get_list(LrYumRepoConfs *confs, GError **err);

/**
 * Add a file with an empty section for each ID.
 */
gboolean lr_yum_repoconfs_add_empty_conf(LrYumRepoConfs *confs,
                                         const char *filename,
                                         const char **ids,
                                         GError **err);

/**
 * Add the repositories of a .repo file.
 */
gboolean lr_yum_repoconfs_parse(LrYumRepoConfs *confs, const char *filename, GError **err);

/**
 * Add the repositories of every .repo file in a directory.
 */
gboolean lr_yum_repoconfs_load_dir(LrYumRepoConfs *confs, const char *path, GError **err);

/**
 * Save every changed file.
 */
gboolean lr_yum_repoconfs_save(LrYumRepoConfs *confs, GError **err);

/**
 * Save the file of one repository, if it changed.
 */
gboolean lr_yum_repoconf_save(LrYumRepoConf *repoconf, GError **err);

/**
 * Check that a local repository is complete and its checksums match.
 */
gboolean lr_repoutil_yum_check_repo(const char *path, GError **err);

/**
 * Parse the repomd.xml of a local repository.
 */
gboolean lr_repoutil_yum_parse_repomd(const char *path, LrYumRepoMd *repomd, GError **err);

/**
 * Seconds since repomd.xml was last modified, or a negative number on
 * error.
 */
double lr_yum_repomd_get_age(LrResult *result);

/**
 * Describe an `LrRc`.
 */
const char *lr_strerror(int32_t rc);

/**
 * Initialize the library. Called on demand; calling it again does nothing.
 */
void lr_global_init(void);

/**
 * Log the versions in use.
 */
void lr_log_librepo_summary(void);

/**
 * Print a message and abort.
 */
void lr_out_of_memory(void);

/**
 * Allocate memory; abort if there is none.
 */
void *lr_malloc(size_t len);

/**
 * Allocate zeroed memory; abort if there is none.
 */
void *lr_malloc0(size_t len);

/**
 * Resize an allocation; abort if there is no memory.
 */
void *lr_realloc(void *ptr, size_t len);

/**
 * Free memory allocated by this library.
 */
void lr_free(void *mem);

/**
 * Open an unlinked temporary file. Returns its descriptor, or -1.
 */
int lr_gettmpfile(void);

/**
 * Create a temporary directory. Returns its path, or NULL.
 */
char *lr_gettmpdir(void);

/**
 * Remove a directory and everything in it.
 */
int lr_remove_dir(const char *path);

/**
 * Copy the contents of an open file to another. Returns 0, or -1 on error.
 */
int lr_copy_content(int source, int dest);

/**
 * Turn an absolute path into a file:// URL.
 */
char *lr_prepend_url_protocol(const char *path);

/**
 * Copy a string into a chunk. NULL stays NULL.
 */
char *lr_string_chunk_insert(GStringChunk *chunk, const char *string);

/**
 * An `LrXmlParserWarningCb` that logs the warning.
 */
int lr_xml_parser_warning_logger(LrXmlParserWarningType type_,
                                 char *msg,
                                 void *cbdata,
                                 GError **err);

/**
 * Find the strongest supported checksum in a list of `LrMetalinkHash`.
 * `value` points into the list. FALSE if there is none.
 */
gboolean lr_best_checksum(GSList *list, LrChecksumType *type_, char **value);

/**
 * The scheme and host of a URL.
 */
char *lr_url_without_path(const char *url);

/**
 * Copy an array of strings that ends with NULL.
 */
char **lr_strv_dup(char **array);

/**
 * Whether a string is a path or file:// URL.
 */
gboolean lr_is_local_path(const char *path);

/**
 * Save a key file.
 */
gboolean lr_key_file_save_to_file(GKeyFile *key_file, const char *filename, GError **error);

/**
 * List the files with an extension under a directory.
 */
GSList *lr_get_recursive_files(char *path, char *extension, GError **err);

/**
 * The algorithm of a name such as "sha256".
 */
LrChecksumType lr_checksum_type(const char *type_);

/**
 * The name of an algorithm, or NULL.
 */
const char *lr_checksum_type_to_str(LrChecksumType type_);

/**
 * The checksum of an open file, in hexadecimal.
 */
char *lr_checksum_fd(LrChecksumType type_, int fd, GError **err);

/**
 * Compare the checksum of an open file with an expected one. With
 * `caching`, keep it in the file's extended attributes and use the one
 * found there.
 */
gboolean lr_checksum_fd_cmp(LrChecksumType type_,
                            int fd,
                            const char *expected,
                            gboolean caching,
                            gboolean *matches,
                            GError **err);

/**
 * Like `lr_checksum_fd_cmp()`, and also return the checksum in
 * `calculated`.
 */
gboolean lr_checksum_fd_compare(LrChecksumType type_,
                                int fd,
                                const char *expected,
                                gboolean caching,
                                gboolean *matches,
                                char **calculated,
                                GError **err);

/**
 * Remove the cached checksums of an open file.
 */
void lr_checksum_clear_cache(int fd);

/**
 * Create a checksum for a download target.
 */
LrDownloadTargetChecksum *lr_downloadtargetchecksum_new(LrChecksumType type_, const char *value);

/**
 * Free a checksum.
 */
void lr_downloadtargetchecksum_free(LrDownloadTargetChecksum *c);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

/* What cbindgen can't take from the Rust sources: variadic functions, which
 * shim.c defines, functions made by Rust macros, and C macros. */

G_BEGIN_DECLS

/** Set an option of a handle. The option tells the type of the value. */
gboolean lr_handle_setopt(LrHandle *handle, GError **err, LrHandleOption option, ...);
/** Read an option of a handle into a pointer, whose type the option tells. */
gboolean lr_handle_getinfo(LrHandle *handle, GError **err, LrHandleInfoOption option, ...);
/** Read a part of a result into a pointer, whose type the option tells. */
gboolean lr_result_getinfo(LrResult *result, GError **err, LrResultInfoOption option, ...);
/** Set a key of a repository. The option tells the type of the value. */
gboolean lr_yum_repoconf_setopt(LrYumRepoConf *repoconf, GError **err, LrYumRepoConfOption option, ...);
/** Read a key of a repository into a pointer to the type the option tells. */
gboolean lr_yum_repoconf_getinfo(LrYumRepoConf *repoconf, GError **err, LrYumRepoConfOption option, ...);
/** Join paths with single slashes. The list ends with NULL. */
char *lr_pathconcat(const char *str, ...) G_GNUC_NULL_TERMINATED;

/** Not zero after `lr_sigint_handler()` ran. */
extern volatile sig_atomic_t lr_interrupt;

/* Error domains. */
GQuark lr_checksum_error_quark(void);
GQuark lr_downloader_error_quark(void);
GQuark lr_fastestmirror_error_quark(void);
GQuark lr_gpg_error_quark(void);
GQuark lr_handle_error_quark(void);
GQuark lr_metalink_error_quark(void);
GQuark lr_mirrorlist_error_quark(void);
GQuark lr_package_downloader_error_quark(void);
GQuark lr_repoconf_error_quark(void);
GQuark lr_repomd_error_quark(void);
GQuark lr_repoutil_yum_error_quark(void);
GQuark lr_result_error_quark(void);
GQuark lr_xml_parser_error_quark(void);
GQuark lr_yum_error_quark(void);

G_END_DECLS

#define LR_CHECKSUM_ERROR lr_checksum_error_quark()
#define LR_DOWNLOADER_ERROR lr_downloader_error_quark()
#define LR_FASTESTMIRROR_ERROR lr_fastestmirror_error_quark()
#define LR_GPG_ERROR lr_gpg_error_quark()
#define LR_HANDLE_ERROR lr_handle_error_quark()
#define LR_METALINK_ERROR lr_metalink_error_quark()
#define LR_MIRRORLIST_ERROR lr_mirrorlist_error_quark()
#define LR_PACKAGE_DOWNLOADER_ERROR lr_package_downloader_error_quark()
#define LR_REPOCONF_ERROR lr_repoconf_error_quark()
#define LR_REPOMD_ERROR lr_repomd_error_quark()
#define LR_REPOUTIL_YUM_ERROR lr_repoutil_yum_error_quark()
#define LR_RESULT_ERROR lr_result_error_quark()
#define LR_XML_PARSER_ERROR lr_xml_parser_error_quark()
#define LR_YUM_ERROR lr_yum_error_quark()

/** Tells that `LRO_CACHEDIR` exists. */
#define LRO_SUPPORTS_CACHEDIR

/* Defaults and limits of the options. */
#define LRO_FASTESTMIRRORMAXAGE_DEFAULT 2592000L
#define LRO_FASTESTMIRRORMAXAGE_MIN 0L
#define LRO_PROXYPORT_DEFAULT 1080L
#define LRO_PROXYTYPE_DEFAULT LR_PROXY_HTTP
#define LRO_MAXSPEED_DEFAULT G_GINT64_CONSTANT(0)
#define LRO_CONNECTTIMEOUT_DEFAULT 30L
#define LRO_MAXMIRRORTRIES_DEFAULT 0L
#define LRO_MAXMIRRORTRIES_MIN 0L
#define LRO_MAXPARALLELDOWNLOADS_DEFAULT 3L
#define LRO_MAXPARALLELDOWNLOADS_MIN 1L
#define LRO_MAXPARALLELDOWNLOADS_MAX 20L
#define LRO_MAXDOWNLOADSPERMIRROR_DEFAULT 3L
#define LRO_MAXDOWNLOADSPERMIRROR_MIN 1L
#define LRO_LOWSPEEDTIME_MIN 0L
#define LRO_LOWSPEEDTIME_DEFAULT 30L
#define LRO_LOWSPEEDLIMIT_MIN 0L
#define LRO_LOWSPEEDLIMIT_DEFAULT 1000L
#define LRO_IPRESOLVE_DEFAULT LR_IPRESOLVE_WHATEVER
#define LRO_ALLOWEDMIRRORFAILURES_DEFAULT 4L
#define LRO_ADAPTIVEMIRRORSORTING_DEFAULT 1L
#define LRO_GNUPGHOMEDIR_DEFAULT NULL
#define LRO_FASTESTMIRRORTIMEOUT_DEFAULT 2.0
#define LRO_OFFLINE_DEFAULT 0L
#define LRO_HTTPAUTHMETHODS_DEFAULT LR_AUTH_BASIC
#define LRO_PROXYAUTHMETHODS_DEFAULT LR_AUTH_BASIC
#define LRO_FTPUSEEPSV_DEFAULT 1L

#define LR_YUMREPOCONF_BANDWIDTH_DEFAULT G_GUINT64_CONSTANT(0)
#define LR_YUMREPOCONF_IP_RESOLVE_DEFAULT LR_IPRESOLVE_WHATEVER
#define LR_YUMREPOCONF_METADATA_EXPIRE_DEFAULT G_GINT64_CONSTANT(172800)
#define LR_YUMREPOCONF_COST_DEFAULT 1000
#define LR_YUMREPOCONF_PRIORITY_DEFAULT 99

/* Second names. */
#define LRO_RPMMDDLIST LRO_YUMDLIST
#define LRO_RPMMDBLIST LRO_YUMBLIST
#define LRI_RPMMDDLIST LRI_YUMDLIST
#define LRI_RPMMDBLIST LRI_YUMBLIST
#define LR_RPMMDREPO LR_YUMREPO
#define LR_TRANSFER_ALREDYEXISTS LR_TRANSFER_ALREADYEXISTS

/* Values for `LRO_YUMDLIST`. */
#define LR_YUM_FULL NULL
#define LR_YUM_REPOMDONLY {NULL}
#define LR_YUM_BASEXML {"primary", "filelists", "other", NULL}
#define LR_YUM_BASEDB {"primary_db", "filelists_db", "other_db", NULL}
#define LR_YUM_HAWKEY {"primary", "filelists", "prestodelta", NULL}
#define LR_RPMMD_FULL LR_YUM_FULL
#define LR_RPMMD_REPOMDONLY LR_YUM_REPOMDONLY
#define LR_RPMMD_BASEXML LR_YUM_BASEXML
#define LR_RPMMD_BASEDB LR_YUM_BASEDB
#define LR_RPMMD_HAWKEY LR_YUM_HAWKEY

/* What an `LrXmlParserWarningCb` returns. */
#define LR_CB_RET_OK 0
#define LR_CB_RET_ERR 1

/** How often a transfer is resumed before it starts over. */
#define LR_DOWNLOADER_MAXIMAL_RESUME_COUNT 1

/** `lr_download_package()` with only the necessary arguments. */
#define lr_download_simple(handle, relative_url, err) \
    lr_download_package((handle), (relative_url), NULL, LR_CHECKSUM_UNKNOWN, NULL, 0, NULL, FALSE, (err))

#define LR_VERSION \
    G_STRINGIFY(LR_VERSION_MAJOR) "." G_STRINGIFY(LR_VERSION_MINOR) "." G_STRINGIFY(LR_VERSION_PATCH)

/** Whether the version is at least this one. */
#define LR_VERSION_CHECK(major, minor, patch) \
    (LR_VERSION_MAJOR > (major) || \
     (LR_VERSION_MAJOR == (major) && (LR_VERSION_MINOR > (minor) || \
      (LR_VERSION_MINOR == (minor) && LR_VERSION_PATCH >= (patch)))))

#endif
