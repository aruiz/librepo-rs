// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `LrHandle` core state.
//!
//! Every `LRO_*` option is stored here (the C ABI layer maps varargs to
//! typed `setopt` calls).  Curl-backed options are applied to a template
//! easy handle that the downloader `curl_easy_duphandle`s per transfer, so
//! transfers inherit them and share connections.

use std::collections::BTreeMap;
use std::cell::RefCell;
use std::ffi::c_void;
use std::rc::Rc;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::checksum::{LrError, LrResult};
use crate::curl::*;
use crate::lrmirrorlist::InternalMirror;
use crate::metalink::Metalink;
use crate::rcodes::LrRc;
use crate::url_substitution::LrVar;

/// LRO_* option numbers (must match the C enum exactly).
pub mod lro {
    pub const UPDATE: i32 = 0;
    pub const URLS: i32 = 1;
    pub const MIRRORLIST: i32 = 2;
    pub const MIRRORLISTURL: i32 = 3;
    pub const METALINKURL: i32 = 4;
    pub const LOCAL: i32 = 5;
    pub const HTTPAUTH: i32 = 6;
    pub const USERPWD: i32 = 7;
    pub const PROXY: i32 = 8;
    pub const PROXYPORT: i32 = 9;
    pub const PROXYTYPE: i32 = 10;
    pub const PROXYAUTH: i32 = 11;
    pub const PROXYUSERPWD: i32 = 12;
    pub const PROGRESSCB: i32 = 13;
    pub const PROGRESSDATA: i32 = 14;
    pub const MAXSPEED: i32 = 15;
    pub const DESTDIR: i32 = 16;
    pub const REPOTYPE: i32 = 17;
    pub const CONNECTTIMEOUT: i32 = 18;
    pub const IGNOREMISSING: i32 = 19;
    pub const INTERRUPTIBLE: i32 = 20;
    pub const USERAGENT: i32 = 21;
    pub const FETCHMIRRORS: i32 = 22;
    pub const MAXMIRRORTRIES: i32 = 23;
    pub const MAXPARALLELDOWNLOADS: i32 = 24;
    pub const MAXDOWNLOADSPERMIRROR: i32 = 25;
    pub const VARSUB: i32 = 26;
    pub const FASTESTMIRROR: i32 = 27;
    pub const FASTESTMIRRORCACHE: i32 = 28;
    pub const FASTESTMIRRORMAXAGE: i32 = 29;
    pub const FASTESTMIRRORCB: i32 = 30;
    pub const FASTESTMIRRORDATA: i32 = 31;
    pub const LOWSPEEDTIME: i32 = 32;
    pub const LOWSPEEDLIMIT: i32 = 33;
    pub const GPGCHECK: i32 = 34;
    pub const CHECKSUM: i32 = 35;
    pub const YUMDLIST: i32 = 36;
    pub const YUMBLIST: i32 = 37;
    pub const HMFCB: i32 = 38;
    pub const SSLVERIFYPEER: i32 = 39;
    pub const SSLVERIFYHOST: i32 = 40;
    pub const IPRESOLVE: i32 = 41;
    pub const ALLOWEDMIRRORFAILURES: i32 = 42;
    pub const ADAPTIVEMIRRORSORTING: i32 = 43;
    pub const GNUPGHOMEDIR: i32 = 44;
    pub const FASTESTMIRRORTIMEOUT: i32 = 45;
    pub const HTTPHEADER: i32 = 46;
    pub const OFFLINE: i32 = 47;
    pub const SSLCLIENTCERT: i32 = 48;
    pub const SSLCLIENTKEY: i32 = 49;
    pub const SSLCACERT: i32 = 50;
    pub const HTTPAUTHMETHODS: i32 = 51;
    pub const PROXYAUTHMETHODS: i32 = 52;
    pub const FTPUSEEPSV: i32 = 53;
    pub const YUMSLIST: i32 = 54;
    pub const CACHEDIR: i32 = 55;
    pub const PRESERVETIME: i32 = 56;
    pub const ONETIMEFLAG: i32 = 57;
    pub const SSLVERIFYSTATUS: i32 = 58;
    pub const PROXY_SSLVERIFYPEER: i32 = 59;
    pub const PROXY_SSLVERIFYHOST: i32 = 60;
    pub const PROXY_SSLCLIENTCERT: i32 = 61;
    pub const PROXY_SSLCLIENTKEY: i32 = 62;
    pub const PROXY_SSLCACERT: i32 = 63;
    pub const USERNAME: i32 = 64;
    pub const PASSWORD: i32 = 65;
    pub const METALINK_EXCLUDE_DOMAIN: i32 = 66;
    pub const METALINK_EXCLUDE_LOCATION: i32 = 67;
    pub const SENTINEL: i32 = 68;
}

/// LRI_* info option numbers.
pub mod lri {
    pub const UPDATE: i32 = 0;
    pub const URLS: i32 = 1;
    pub const MIRRORLIST: i32 = 2;
    pub const MIRRORLISTURL: i32 = 3;
    pub const METALINKURL: i32 = 4;
    pub const LOCAL: i32 = 5;
    pub const PROGRESSCB: i32 = 6;
    pub const PROGRESSDATA: i32 = 7;
    pub const DESTDIR: i32 = 8;
    pub const REPOTYPE: i32 = 9;
    pub const USERAGENT: i32 = 10;
    pub const YUMDLIST: i32 = 11;
    pub const YUMBLIST: i32 = 12;
    pub const FETCHMIRRORS: i32 = 13;
    pub const MAXMIRRORTRIES: i32 = 14;
    pub const VARSUB: i32 = 15;
    pub const MIRRORS: i32 = 16;
    pub const METALINK: i32 = 17;
    pub const FASTESTMIRROR: i32 = 18;
    pub const FASTESTMIRRORCACHE: i32 = 19;
    pub const FASTESTMIRRORMAXAGE: i32 = 20;
    pub const HMFCB: i32 = 21;
    pub const SSLVERIFYPEER: i32 = 22;
    pub const SSLVERIFYHOST: i32 = 23;
    pub const IPRESOLVE: i32 = 24;
    pub const ALLOWEDMIRRORFAILURES: i32 = 25;
    pub const ADAPTIVEMIRRORSORTING: i32 = 26;
    pub const GNUPGHOMEDIR: i32 = 27;
    pub const FASTESTMIRRORTIMEOUT: i32 = 28;
    pub const HTTPHEADER: i32 = 29;
    pub const OFFLINE: i32 = 30;
    pub const SSLCLIENTCERT: i32 = 31;
    pub const SSLCLIENTKEY: i32 = 32;
    pub const SSLCACERT: i32 = 33;
    pub const LOWSPEEDTIME: i32 = 34;
    pub const LOWSPEEDLIMIT: i32 = 35;
    pub const HTTPAUTHMETHODS: i32 = 36;
    pub const PROXYAUTHMETHODS: i32 = 37;
    pub const FTPUSEEPSV: i32 = 38;
    pub const YUMSLIST: i32 = 39;
    pub const CACHEDIR: i32 = 40;
    pub const SSLVERIFYSTATUS: i32 = 41;
    pub const PROXY_SSLVERIFYPEER: i32 = 42;
    pub const PROXY_SSLVERIFYHOST: i32 = 43;
    pub const PROXY_SSLCLIENTCERT: i32 = 44;
    pub const PROXY_SSLCLIENTKEY: i32 = 45;
    pub const PROXY_SSLCACERT: i32 = 46;
    pub const SENTINEL: i32 = 47;
}

/// Repo types (`LrRepotype`).
pub mod repotype {
    pub const YUMREPO: i64 = 1 << 1;
    pub const RPMMDREPO: i64 = YUMREPO;
}

/// Checks (`LrChecks`).
pub const LR_CHECK_GPG: i64 = 1 << 0;
pub const LR_CHECK_CHECKSUM: i64 = 1 << 1;

/// IP resolve types.
pub mod ipresolve {
    pub const WHATEVER: i64 = 0;
    pub const V4: i64 = 1;
    pub const V6: i64 = 2;
}

/// Proxy types.
pub mod proxytype {
    pub const HTTP: i64 = 0;
    pub const HTTP_1_0: i64 = 1;
    pub const SOCKS4: i64 = 2;
    pub const SOCKS5: i64 = 3;
    pub const SOCKS4A: i64 = 4;
    pub const SOCKS5_HOSTNAME: i64 = 5;
}

/// Auth methods (`LrAuth`) — bit values match the C enum.
pub mod auth {
    pub const NONE: i64 = 0;
    pub const BASIC: i64 = 1 << 0;
    pub const DIGEST: i64 = 1 << 1;
    pub const NEGOTIATE: i64 = 1 << 2;
    pub const NTLM: i64 = 1 << 3;
    pub const DIGEST_IE: i64 = 1 << 4;
    pub const NTLM_WB: i64 = 1 << 5;
    pub const ONLY: i64 = 1 << 31;
    pub const ANY: i64 = !DIGEST_IE;
}

pub const LRO_FASTESTMIRRORMAXAGE_DEFAULT: i64 = 2592000;
pub const LRO_PROXYPORT_DEFAULT: i64 = 1080;
pub const LRO_MAXSPEED_DEFAULT: i64 = 0;
pub const LRO_CONNECTTIMEOUT_DEFAULT: i64 = 30;
pub const LRO_MAXMIRRORTRIES_DEFAULT: i64 = 0;
pub const LRO_MAXPARALLELDOWNLOADS_DEFAULT: i64 = 3;
pub const LRO_MAXPARALLELDOWNLOADS_MIN: i64 = 1;
pub const LRO_MAXPARALLELDOWNLOADS_MAX: i64 = 20;
pub const LRO_MAXDOWNLOADSPERMIRROR_DEFAULT: i64 = 3;
pub const LRO_MAXDOWNLOADSPERMIRROR_MIN: i64 = 1;
pub const LRO_LOWSPEEDTIME_DEFAULT: i64 = 30;
pub const LRO_LOWSPEEDLIMIT_DEFAULT: i64 = 1000;
pub const LRO_ALLOWEDMIRRORFAILURES_DEFAULT: i64 = 4;
pub const LRO_ADAPTIVEMIRRORSORTING_DEFAULT: i64 = 1;
pub const LRO_FASTESTMIRRORTIMEOUT_DEFAULT: f64 = 2.0;
pub const LRO_FTPUSEEPSV_DEFAULT: i64 = 1;

/// Callback return codes (`LrCbReturnCode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CbReturn {
    Ok = 0,
    Abort = 1,
    Error = 2,
}

impl CbReturn {
    pub fn from_int(v: i32) -> CbReturn {
        match v {
            0 => CbReturn::Ok,
            1 => CbReturn::Abort,
            _ => CbReturn::Error,
        }
    }
}

/// Value passed to `Handle::setopt` by the ABI layer.
pub enum OptValue {
    Long(i64),
    Str(Option<String>),
    Strv(Option<Vec<String>>),
    Ptr(*mut c_void),
    Int64(i64),
    Double(f64),
    /// LRO_VARSUB / LRO_YUMSLIST: ownership is taken over.
    UrlVars(Vec<LrVar>),
    /// LRO_METALINK_EXCLUDE_*: compiled predicate (regex matching).
    Regex(std::rc::Rc<dyn Fn(&str) -> bool + Send>),
}

/// A predicate over URLs/locations for metalink filtering
/// (GRegex-backed in the ABI layer).
pub type ExclusionPredicate = std::rc::Rc<dyn Fn(&str) -> bool + Send>;

/// Unique handle id.
static HANDLE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Data shared between libcurl (lock callbacks) and us.
struct ShareLocks {
    mutexes: [Mutex<()>; 3],
}

impl ShareLocks {
    fn idx(data: i32) -> usize {
        match data {
            CURL_LOCK_DATA_DNS => 0,
            CURL_LOCK_DATA_SSL_SESSION => 1,
            CURL_LOCK_DATA_CONNECT => 2,
            _ => 0,
        }
    }
}

thread_local! {
    // (userptr, slot index) -> guard; popped by the unlock callback.
    static LOCK_STACK: std::cell::RefCell<Vec<(usize, usize, MutexGuard<'static, ()>)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

unsafe extern "C" fn share_lock(_ch: *mut CURL, data: i32, _access: i32, user: *mut c_void) {
    if data == CURL_LOCK_DATA_NONE {
        return;
    }
    let locks = unsafe { &*(user as *const ShareLocks) };
    let idx = ShareLocks::idx(data);
    let guard = locks.mutexes[idx]
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    // Extend lifetime to 'static: the guard is dropped by share_unlock on
    // the same thread before the ShareLocks is destroyed (curl guarantees
    // lock/unlock pairing before share_cleanup returns).
    let guard: MutexGuard<'static, ()> = unsafe { std::mem::transmute(guard) };
    LOCK_STACK.with(|s| s.borrow_mut().push((user as usize, idx, guard)));
}

unsafe extern "C" fn share_unlock(_ch: *mut CURL, data: i32, user: *mut c_void) {
    if data == CURL_LOCK_DATA_NONE {
        return;
    }
    LOCK_STACK.with(|s| {
        let mut v = s.borrow_mut();
        if let Some((u, _idx, guard)) = v.pop() {
            debug_assert_eq!(u, user as usize);
            drop(guard);
        }
    });
}

/// Core handle state.  The ABI layer owns `Rc<RefCell<Handle>>` inside
/// the C `LrHandle` struct.
pub struct Handle {
    pub id: u64,

    // Curl template + share
    pub curl_handle: *mut CURL,
    pub curl_share: *mut CURLSH,
    share_locks: *mut ShareLocks,

    // Options
    pub update: bool,
    pub urls: Option<Vec<String>>,
    pub mirrorlist: Option<String>, // deprecated alias
    pub mirrorlisturl: Option<String>,
    pub metalinkurl: Option<String>,
    pub local: bool,
    pub used_mirror: Option<String>,
    pub destdir: Option<String>,
    pub repotype: i64,
    pub useragent: Option<String>,
    pub user_cb: Option<*mut c_void>, // LrProgressCb as raw ptr (ABI layer)
    pub user_data: *mut c_void,
    pub hmfcb: Option<*mut c_void>, // LrHandleMirrorFailureCb
    /// Rust-side progress callback (wraps the ABI callback); the first
    /// argument is the user data pointer (LRO_PROGRESSDATA).
    pub progress_closure: Option<
        Rc<RefCell<dyn FnMut(*mut std::ffi::c_void, f64, f64) -> crate::handle::CbReturn>>,
    >,
    /// Rust-side handle-mirror-failure callback
    /// (data, msg, url, metadata).
    pub hmf_closure: Option<
        Rc<RefCell<dyn FnMut(*mut std::ffi::c_void, String, String, String) -> crate::handle::CbReturn>>,
    >,
    pub ignoremissing: bool,
    pub interruptible: bool,
    pub yumdlist: Option<Vec<String>>,
    pub yumblist: Option<Vec<String>>,
    pub yumslist: Option<Vec<LrVar>>,
    pub urlvars: Option<Vec<LrVar>>,
    pub fetchmirrors: bool,
    pub maxmirrortries: i64,
    pub maxparalleldownloads: i64,
    pub maxdownloadspermirror: i64,
    pub maxspeed: i64,
    pub checks: i64,
    pub fastestmirror: bool,
    pub fastestmirrorcache: Option<String>,
    pub fastestmirrormaxage: i64,
    pub fastestmirrorcb: Option<*mut c_void>,
    pub fastestmirrordata: *mut c_void,
    pub fastestmirrortimeout: f64,
    pub httpheader: Option<Vec<String>>,
    pub offline: bool,
    pub gnupghomedir: Option<String>,
    pub cachedir: Option<String>,
    pub preservetime: bool,
    pub onetimeflag: Option<String>,
    pub onetimeflag_apply: bool,
    pub lowspeedtime: i64,
    pub lowspeedlimit: i64,
    pub allowed_mirror_failures: i64,
    pub adaptivemirrorsorting: i64,
    pub httpauthmethods: i64,
    pub proxyauthmethods: i64,
    pub ftpuseepsv: bool,
    pub sslverifypeer: i64,
    pub sslverifyhost: i64,
    pub sslverifystatus: i64,
    pub proxy_sslverifypeer: i64,
    pub proxy_sslverifyhost: i64,
    pub ipresolve: i64,
    pub sslcert: Option<String>,
    pub sslkey: Option<String>,
    pub cacert: Option<String>,
    pub proxy_sslcert: Option<String>,
    pub proxy_sslkey: Option<String>,
    pub proxy_cacert: Option<String>,

    // Prepared mirror sources (persist across performs)
    pub mirrorlist_fd: RawFd,
    pub metalink_fd: RawFd,
    pub mirrorlist_mirrors: Vec<InternalMirror>,
    pub metalink_mirrors: Vec<InternalMirror>,
    pub urls_mirrors: Vec<InternalMirror>,
    pub internal_mirrorlist: Vec<InternalMirror>,
    pub metalink: Option<Metalink>,
    pub metalink_raw: Option<std::rc::Rc<std::cell::RefCell<Metalink>>>,

    // Exclusion predicates (GRegex in the ABI layer)
    pub metalink_exclude_domain: Option<ExclusionPredicate>,
    pub metalink_exclude_location: Option<ExclusionPredicate>,
}

unsafe impl Send for Handle {}

impl Handle {
    /// Implements `lr_handle_init`.
    pub fn new() -> LrResult<Handle> {
        global_init();

        let curl_handle = unsafe { curl_easy_init() };
        if curl_handle.is_null() {
            return Err(LrError::new(LrRc::Memory, "curl_easy_init() failed"));
        }
        unsafe {
            // Defaults
            curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1i64);
            curl_easy_setopt(curl_handle, CURLOPT_MAXREDIRS, 6i64);
            curl_easy_setopt(curl_handle, CURLOPT_CONNECTTIMEOUT, LRO_CONNECTTIMEOUT_DEFAULT);
            curl_easy_setopt(curl_handle, CURLOPT_LOW_SPEED_TIME, LRO_LOWSPEEDTIME_DEFAULT);
            curl_easy_setopt(curl_handle, CURLOPT_LOW_SPEED_LIMIT, LRO_LOWSPEEDLIMIT_DEFAULT);
            curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST, 2i64);
            curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER, 1i64);
            curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYSTATUS, 0i64);
            curl_easy_setopt(curl_handle, CURLOPT_FTP_USE_EPSV, 1i64);
            curl_easy_setopt(curl_handle, CURLOPT_FILETIME, 0i64);
        }

        // Shared DNS cache (+ connection cache with curl >= 8.3.0)
        let locks = Box::into_raw(Box::new(ShareLocks {
            mutexes: [Mutex::new(()), Mutex::new(()), Mutex::new(())],
        }));
        let curl_share = unsafe { curl_share_init() };
        if !curl_share.is_null() {
            unsafe {
                curl_share_setopt(curl_share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS);
                curl_share_setopt(curl_share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION);
                if supports_shared_connect() {
                    curl_share_setopt(curl_share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
                }
                curl_share_setopt(curl_share, CURLSHOPT_LOCKFUNC, share_lock as *const c_void);
                curl_share_setopt(curl_share, CURLSHOPT_UNLOCKFUNC, share_unlock as *const c_void);
                curl_share_setopt(curl_share, CURLSHOPT_USERDATA, locks as *mut c_void);
            }
        }

        Ok(Handle {
            id: HANDLE_SEQ.fetch_add(1, Ordering::Relaxed),
            curl_handle,
            curl_share,
            share_locks: locks,
            update: false,
            urls: None,
            mirrorlist: None,
            mirrorlisturl: None,
            metalinkurl: None,
            local: false,
            used_mirror: None,
            destdir: None,
            repotype: 0,
            useragent: None,
            user_cb: None,
            user_data: std::ptr::null_mut(),
            hmfcb: None,
            progress_closure: None,
            hmf_closure: None,
            ignoremissing: false,
            interruptible: false,
            yumdlist: None,
            yumblist: None,
            yumslist: None,
            urlvars: None,
            fetchmirrors: false,
            maxmirrortries: LRO_MAXMIRRORTRIES_DEFAULT,
            maxparalleldownloads: LRO_MAXPARALLELDOWNLOADS_DEFAULT,
            maxdownloadspermirror: LRO_MAXDOWNLOADSPERMIRROR_DEFAULT,
            maxspeed: LRO_MAXSPEED_DEFAULT,
            checks: LR_CHECK_CHECKSUM,
            fastestmirror: false,
            fastestmirrorcache: None,
            fastestmirrormaxage: LRO_FASTESTMIRRORMAXAGE_DEFAULT,
            fastestmirrorcb: None,
            fastestmirrordata: std::ptr::null_mut(),
            fastestmirrortimeout: LRO_FASTESTMIRRORTIMEOUT_DEFAULT,
            httpheader: None,
            offline: false,
            gnupghomedir: None,
            cachedir: None,
            preservetime: false,
            onetimeflag: None,
            onetimeflag_apply: false,
            lowspeedtime: LRO_LOWSPEEDTIME_DEFAULT,
            lowspeedlimit: LRO_LOWSPEEDLIMIT_DEFAULT,
            allowed_mirror_failures: LRO_ALLOWEDMIRRORFAILURES_DEFAULT,
            adaptivemirrorsorting: LRO_ADAPTIVEMIRRORSORTING_DEFAULT,
            httpauthmethods: auth::BASIC,
            proxyauthmethods: auth::BASIC,
            ftpuseepsv: true,
            sslverifypeer: 1,
            sslverifyhost: 2,
            sslverifystatus: 0,
            proxy_sslverifypeer: 1,
            proxy_sslverifyhost: 2,
            ipresolve: ipresolve::WHATEVER,
            sslcert: None,
            sslkey: None,
            cacert: None,
            proxy_sslcert: None,
            proxy_sslkey: None,
            proxy_cacert: None,
            mirrorlist_fd: -1,
            metalink_fd: -1,
            mirrorlist_mirrors: Vec::new(),
            metalink_mirrors: Vec::new(),
            urls_mirrors: Vec::new(),
            internal_mirrorlist: Vec::new(),
            metalink: None,
            metalink_raw: None,
            metalink_exclude_domain: None,
            metalink_exclude_location: None,
        })
    }

    /// Invalidate sources derived from LRO_URLS / mirrorlist / metalink /
    /// LRO_LOCAL / LRO_OFFLINE / exclude regexes.
    fn invalidate_remote_sources(&mut self, drop_mirrorlist: bool, drop_metalink: bool, drop_urls: bool) {
        self.internal_mirrorlist.clear();
        self.used_mirror = None;
        if drop_urls {
            self.urls_mirrors.clear();
        }
        if drop_mirrorlist {
            if self.mirrorlist_fd >= 0 {
                unsafe { libc::close(self.mirrorlist_fd) };
                self.mirrorlist_fd = -1;
            }
            self.mirrorlist_mirrors.clear();
        }
        if drop_metalink {
            if self.metalink_fd >= 0 {
                unsafe { libc::close(self.metalink_fd) };
                self.metalink_fd = -1;
            }
            self.metalink_mirrors.clear();
            self.metalink = None;
            self.metalink_raw = None;
        }
    }

    fn bad_opt(msg: impl Into<String>) -> LrError {
        LrError::new(LrRc::BadOptArg, msg)
    }

    fn setopt_curl_str(&self, opt: CURLoption, s: &str) -> LrResult<()> {
        let rc = setopt_str(self.curl_handle, opt, s);
        if rc == CURLE_FAILED_INIT {
            return Err(LrError::new(
                LrRc::CurlSetopt,
                format!("curl_easy_setopt({}, ...) failed", opt),
            ));
        } else if rc != CURLE_OK {
            return Err(LrError::new(LrRc::Curl, format!("curl_easy_setopt() failed: {}", rc)));
        }
        Ok(())
    }

    fn setopt_curl_long(&self, opt: CURLoption, v: i64) -> LrResult<()> {
        let rc = setopt_long(self.curl_handle, opt, v as libc::c_long);
        if rc == CURLE_FAILED_INIT {
            return Err(LrError::new(LrRc::CurlSetopt, "curl_easy_setopt() failed"));
        } else if rc != CURLE_OK {
            return Err(LrError::new(LrRc::Curl, format!("curl_easy_setopt() failed: {}", rc)));
        }
        Ok(())
    }

    /// Map an `LrAuth` bitmask to CURLAUTH_*.
    fn curlauth_bitmask(methods: i64) -> i64 {
        if methods == auth::NONE {
            return CURLAUTH_NONE;
        }
        let mut out: i64 = 0;
        if methods & auth::BASIC != 0 {
            out |= CURLAUTH_BASIC;
        }
        if methods & auth::DIGEST != 0 {
            out |= CURLAUTH_DIGEST;
        }
        if methods & auth::NEGOTIATE != 0 {
            out |= CURLAUTH_NEGOTIATE;
        }
        if methods & auth::NTLM != 0 {
            out |= CURLAUTH_NTLM;
        }
        if methods & auth::DIGEST_IE != 0 {
            out |= CURLAUTH_DIGEST_IE;
        }
        if methods & auth::NTLM_WB != 0 {
            out |= CURLAUTH_NTLM_WB;
        }
        if methods & auth::ONLY != 0 {
            out |= CURLAUTH_ONLY;
        }
        if methods == auth::ANY {
            out = CURLAUTH_ANY;
        }
        out
    }

    /// SSL cert type helper for pkcs11: URIs: "PROV" for OpenSSL >= 4.0,
    /// "ENG" otherwise.
    fn cert_type_for() -> &'static str {
        let v = crate::curl::version();
        if let Some(rest) = v.find("OpenSSL/") {
            let ver = &v[rest + "OpenSSL/".len()..];
            let major: i64 = ver
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap_or(0);
            if major >= 4 {
                return "PROV";
            }
        }
        "ENG"
    }

    /// Implements `lr_handle_setopt` (typed).
    pub fn setopt(&mut self, option: i32, value: OptValue) -> LrResult<()> {
        use lro::*;
        match (option, value) {
            (METALINK_EXCLUDE_DOMAIN, OptValue::Regex(re)) => {
                self.invalidate_remote_sources(false, true, false);
                self.metalink_exclude_domain = Some(re);
                Ok(())
            }
            (METALINK_EXCLUDE_LOCATION, OptValue::Regex(re)) => {
                self.invalidate_remote_sources(false, true, false);
                self.metalink_exclude_location = Some(re);
                Ok(())
            }
            (UPDATE, OptValue::Long(v)) => {
                self.update = v != 0;
                Ok(())
            }
            (MIRRORLIST, OptValue::Str(s)) => {
                // Deprecated: contains "metalink" -> metalinkurl else mirrorlisturl
                self.mirrorlist = s.clone();
                self.mirrorlisturl = None;
                self.metalinkurl = None;
                self.invalidate_remote_sources(true, true, false);
                if let Some(s) = &s {
                    if s.contains("metalink") {
                        self.metalinkurl = Some(s.clone());
                    } else {
                        self.mirrorlisturl = Some(s.clone());
                    }
                }
                Ok(())
            }
            (MIRRORLISTURL, OptValue::Str(s)) => {
                self.invalidate_remote_sources(true, false, false);
                self.mirrorlisturl = s;
                Ok(())
            }
            (METALINKURL, OptValue::Str(s)) => {
                self.invalidate_remote_sources(false, true, false);
                self.metalinkurl = s;
                Ok(())
            }
            (ONETIMEFLAG, OptValue::Str(s)) => {
                self.onetimeflag = s;
                Ok(())
            }
            (LOCAL, OptValue::Long(v)) => {
                self.invalidate_remote_sources(false, false, true);
                self.local = v != 0;
                Ok(())
            }
            (OFFLINE, OptValue::Long(v)) => {
                self.invalidate_remote_sources(false, false, true);
                self.offline = v != 0;
                Ok(())
            }
            (HTTPAUTH, OptValue::Long(v)) => {
                // Deprecated: 0 -> BASIC, else ANY
                let m = if v == 0 { auth::BASIC } else { auth::ANY };
                self.httpauthmethods = m;
                self.setopt_curl_long(CURLOPT_HTTPAUTH, Self::curlauth_bitmask(m))
            }
            (PROXYAUTH, OptValue::Long(v)) => {
                let m = if v == 0 { auth::BASIC } else { auth::ANY };
                self.proxyauthmethods = m;
                self.setopt_curl_long(CURLOPT_PROXYAUTH, Self::curlauth_bitmask(m))
            }
            (USERPWD, OptValue::Str(s)) => match s {
                Some(s) => self.setopt_curl_str(CURLOPT_USERPWD, &s),
                None => self.setopt_curl_str(CURLOPT_USERPWD, ""),
            },
            (USERNAME, OptValue::Str(s)) => match s {
                Some(s) => self.setopt_curl_str(CURLOPT_USERNAME, &s),
                None => self.setopt_curl_str(CURLOPT_USERNAME, ""),
            },
            (PASSWORD, OptValue::Str(s)) => match s {
                Some(s) => self.setopt_curl_str(CURLOPT_PASSWORD, &s),
                None => self.setopt_curl_str(CURLOPT_PASSWORD, ""),
            },
            (PROXY, OptValue::Str(s)) => match s {
                Some(s) => self.setopt_curl_str(CURLOPT_PROXY, &s),
                None => self.setopt_curl_str(CURLOPT_PROXY, ""),
            },
            (PROXYPORT, OptValue::Long(v)) => self.setopt_curl_long(CURLOPT_PROXYPORT, v),
            (PROXYTYPE, OptValue::Long(v)) => {
                let curl_type = match v {
                    proxytype::HTTP => CURLPROXY_HTTP,
                    proxytype::HTTP_1_0 => CURLPROXY_HTTP_1_0,
                    proxytype::SOCKS4 => CURLPROXY_SOCKS4,
                    proxytype::SOCKS5 => CURLPROXY_SOCKS5,
                    proxytype::SOCKS4A => CURLPROXY_SOCKS4A,
                    proxytype::SOCKS5_HOSTNAME => CURLPROXY_SOCKS5_HOSTNAME,
                    _ => return Err(Self::bad_opt("Bad LRO_PROXYTYPE value")),
                };
                self.setopt_curl_long(CURLOPT_PROXYTYPE, curl_type)
            }
            (PROXYUSERPWD, OptValue::Str(s)) => match s {
                Some(s) => self.setopt_curl_str(CURLOPT_PROXYUSERPWD, &s),
                None => self.setopt_curl_str(CURLOPT_PROXYUSERPWD, ""),
            },
            (PROGRESSCB, OptValue::Ptr(p)) => {
                self.user_cb = if p.is_null() { None } else { Some(p) };
                Ok(())
            }
            (PROGRESSDATA, OptValue::Ptr(p)) => {
                self.user_data = p;
                Ok(())
            }
            (MAXSPEED, OptValue::Int64(v)) => {
                if v < 0 {
                    return Err(Self::bad_opt("Bad LRO_MAXSPEED value"));
                }
                if v != 0 && v < self.lowspeedlimit {
                    return Err(Self::bad_opt(format!(
                        "LRO_MAXSPEED ({}) is less than LRO_LOWSPEEDLIMIT ({})",
                        v, self.lowspeedlimit
                    )));
                }
                self.maxspeed = v;
                Ok(())
            }
            (DESTDIR, OptValue::Str(s)) => {
                self.destdir = s;
                Ok(())
            }
            (REPOTYPE, OptValue::Long(v)) => {
                self.repotype = v;
                if v != repotype::YUMREPO {
                    return Err(Self::bad_opt("Bad LRO_REPOTYPE value"));
                }
                Ok(())
            }
            (CONNECTTIMEOUT, OptValue::Long(v)) => self.setopt_curl_long(CURLOPT_CONNECTTIMEOUT, v),
            (IGNOREMISSING, OptValue::Long(v)) => {
                self.ignoremissing = v != 0;
                Ok(())
            }
            (INTERRUPTIBLE, OptValue::Long(v)) => {
                self.interruptible = v != 0;
                Ok(())
            }
            (USERAGENT, OptValue::Str(s)) => {
                self.useragent = s.clone();
                match s {
                    Some(s) => self.setopt_curl_str(CURLOPT_USERAGENT, &s),
                    None => Ok(()),
                }
            }
            (FETCHMIRRORS, OptValue::Long(v)) => {
                self.fetchmirrors = v != 0;
                Ok(())
            }
            (MAXMIRRORTRIES, OptValue::Long(v)) => {
                if v < 0 {
                    return Err(Self::bad_opt("Bad LRO_MAXMIRRORTRIES value"));
                }
                self.maxmirrortries = v;
                Ok(())
            }
            (MAXPARALLELDOWNLOADS, OptValue::Long(v)) => {
                if v < LRO_MAXPARALLELDOWNLOADS_MIN || v > LRO_MAXPARALLELDOWNLOADS_MAX {
                    return Err(Self::bad_opt("LRO_MAXPARALLELDOWNLOADS must be between 1 and 20"));
                }
                self.maxparalleldownloads = v;
                Ok(())
            }
            (MAXDOWNLOADSPERMIRROR, OptValue::Long(v)) => {
                if v < LRO_MAXDOWNLOADSPERMIRROR_MIN {
                    return Err(Self::bad_opt("Bad LRO_MAXDOWNLOADSPERMIRROR value"));
                }
                self.maxdownloadspermirror = v;
                Ok(())
            }
            (VARSUB, OptValue::UrlVars(list)) => {
                self.urlvars = Some(list);
                Ok(())
            }
            (FASTESTMIRROR, OptValue::Long(v)) => {
                self.fastestmirror = v != 0;
                Ok(())
            }
            (FASTESTMIRRORCACHE, OptValue::Str(s)) => {
                self.fastestmirrorcache = s;
                Ok(())
            }
            (FASTESTMIRRORMAXAGE, OptValue::Long(v)) => {
                if v < 0 {
                    return Err(Self::bad_opt("Bad LRO_FASTESTMIRRORMAXAGE value"));
                }
                self.fastestmirrormaxage = v;
                Ok(())
            }
            (FASTESTMIRRORCB, OptValue::Ptr(p)) => {
                self.fastestmirrorcb = if p.is_null() { None } else { Some(p) };
                Ok(())
            }
            (FASTESTMIRRORDATA, OptValue::Ptr(p)) => {
                self.fastestmirrordata = p;
                Ok(())
            }
            (LOWSPEEDTIME, OptValue::Long(v)) => {
                if v < 0 {
                    return Err(Self::bad_opt("Bad LRO_LOWSPEEDTIME value"));
                }
                self.lowspeedtime = v;
                self.setopt_curl_long(CURLOPT_LOW_SPEED_TIME, v)
            }
            (LOWSPEEDLIMIT, OptValue::Long(v)) => {
                if v < 0 {
                    return Err(Self::bad_opt("Bad LRO_LOWSPEEDLIMIT value"));
                }
                if self.maxspeed != 0 && v > self.maxspeed {
                    return Err(Self::bad_opt(format!(
                        "LRO_LOWSPEEDLIMIT ({}) is greater than LRO_MAXSPEED ({})",
                        v, self.maxspeed
                    )));
                }
                self.lowspeedlimit = v;
                self.setopt_curl_long(CURLOPT_LOW_SPEED_LIMIT, v)
            }
            (GPGCHECK, OptValue::Long(v)) => {
                if v != 0 {
                    self.checks |= LR_CHECK_GPG;
                } else {
                    self.checks &= !LR_CHECK_GPG;
                }
                Ok(())
            }
            (CHECKSUM, OptValue::Long(v)) => {
                if v != 0 {
                    self.checks |= LR_CHECK_CHECKSUM;
                } else {
                    self.checks &= !LR_CHECK_CHECKSUM;
                }
                Ok(())
            }
            (YUMDLIST, OptValue::Strv(list)) => {
                self.yumdlist = list.filter(|l| !l.is_empty());
                Ok(())
            }
            (YUMBLIST, OptValue::Strv(list)) => {
                self.yumblist = list.filter(|l| !l.is_empty());
                Ok(())
            }
            (HMFCB, OptValue::Ptr(p)) => {
                self.hmfcb = if p.is_null() { None } else { Some(p) };
                Ok(())
            }
            (SSLVERIFYPEER, OptValue::Long(v)) => {
                self.sslverifypeer = if v != 0 { 1 } else { 0 };
                self.setopt_curl_long(CURLOPT_SSL_VERIFYPEER, self.sslverifypeer)
            }
            (SSLVERIFYHOST, OptValue::Long(v)) => {
                self.sslverifyhost = if v != 0 { 2 } else { 0 };
                self.setopt_curl_long(CURLOPT_SSL_VERIFYHOST, self.sslverifyhost)
            }
            (SSLVERIFYSTATUS, OptValue::Long(v)) => {
                self.sslverifystatus = if v != 0 { 1 } else { 0 };
                self.setopt_curl_long(CURLOPT_SSL_VERIFYSTATUS, self.sslverifystatus)
            }
            (IPRESOLVE, OptValue::Long(v)) => {
                if v != ipresolve::WHATEVER && v != ipresolve::V4 && v != ipresolve::V6 {
                    return Err(Self::bad_opt("Bad LRO_IPRESOLVE value"));
                }
                self.ipresolve = v;
                self.setopt_curl_long(CURLOPT_IPRESOLVE, v)
            }
            (ALLOWEDMIRRORFAILURES, OptValue::Long(v)) => {
                self.allowed_mirror_failures = v;
                Ok(())
            }
            (ADAPTIVEMIRRORSORTING, OptValue::Long(v)) => {
                self.adaptivemirrorsorting = v;
                Ok(())
            }
            (GNUPGHOMEDIR, OptValue::Str(s)) => {
                self.gnupghomedir = s;
                Ok(())
            }
            (FASTESTMIRRORTIMEOUT, OptValue::Double(v)) => {
                self.fastestmirrortimeout = v;
                Ok(())
            }
            (HTTPHEADER, OptValue::Strv(list)) => {
                self.httpheader = list;
                Ok(())
            }
            (SSLCLIENTCERT, OptValue::Str(s)) => {
                self.sslcert = s.clone();
                if let Some(cert) = &s {
                    self.setopt_curl_str(CURLOPT_SSLCERT, cert)?;
                    if cert.to_ascii_lowercase().starts_with("pkcs11:") {
                        self.setopt_curl_str(CURLOPT_SSLCERTTYPE, Self::cert_type_for())?;
                    }
                }
                Ok(())
            }
            (SSLCLIENTKEY, OptValue::Str(s)) => {
                self.sslkey = s.clone();
                if let Some(key) = &s {
                    self.setopt_curl_str(CURLOPT_SSLKEY, key)?;
                    if key.to_ascii_lowercase().starts_with("pkcs11:") {
                        self.setopt_curl_str(CURLOPT_SSLKEYTYPE, Self::cert_type_for())?;
                    }
                }
                Ok(())
            }
            (SSLCACERT, OptValue::Str(s)) => {
                self.cacert = s.clone();
                if let Some(c) = &s {
                    self.setopt_curl_str(CURLOPT_CAINFO, c)?;
                }
                Ok(())
            }
            (HTTPAUTHMETHODS, OptValue::Long(v)) => {
                self.httpauthmethods = v;
                self.setopt_curl_long(CURLOPT_HTTPAUTH, Self::curlauth_bitmask(v))
            }
            (PROXYAUTHMETHODS, OptValue::Long(v)) => {
                self.proxyauthmethods = v;
                self.setopt_curl_long(CURLOPT_PROXYAUTH, Self::curlauth_bitmask(v))
            }
            (FTPUSEEPSV, OptValue::Long(v)) => {
                self.ftpuseepsv = v != 0;
                self.setopt_curl_long(CURLOPT_FTP_USE_EPSV, v)
            }
            (YUMSLIST, OptValue::UrlVars(list)) => {
                self.yumslist = Some(list);
                Ok(())
            }
            (CACHEDIR, OptValue::Str(s)) => {
                self.cachedir = s;
                Ok(())
            }
            (PRESERVETIME, OptValue::Long(v)) => {
                self.preservetime = v != 0;
                self.setopt_curl_long(CURLOPT_FILETIME, v)
            }
            (PROXY_SSLVERIFYPEER, OptValue::Long(v)) => {
                self.proxy_sslverifypeer = if v != 0 { 1 } else { 0 };
                self.setopt_curl_long(CURLOPT_PROXY_SSL_VERIFYPEER, self.proxy_sslverifypeer)
            }
            (PROXY_SSLVERIFYHOST, OptValue::Long(v)) => {
                self.proxy_sslverifyhost = if v != 0 { 2 } else { 0 };
                self.setopt_curl_long(CURLOPT_PROXY_SSL_VERIFYHOST, self.proxy_sslverifyhost)
            }
            (PROXY_SSLCLIENTCERT, OptValue::Str(s)) => {
                self.proxy_sslcert = s.clone();
                if let Some(cert) = &s {
                    self.setopt_curl_str(CURLOPT_PROXY_SSLCERT, cert)?;
                    if cert.to_ascii_lowercase().starts_with("pkcs11:") {
                        self.setopt_curl_str(CURLOPT_PROXY_SSLCERTTYPE, Self::cert_type_for())?;
                    }
                }
                Ok(())
            }
            (PROXY_SSLCLIENTKEY, OptValue::Str(s)) => {
                self.proxy_sslkey = s.clone();
                if let Some(key) = &s {
                    self.setopt_curl_str(CURLOPT_PROXY_SSLKEY, key)?;
                    if key.to_ascii_lowercase().starts_with("pkcs11:") {
                        self.setopt_curl_str(CURLOPT_PROXY_SSLKEYTYPE, Self::cert_type_for())?;
                    }
                }
                Ok(())
            }
            (PROXY_SSLCACERT, OptValue::Str(s)) => {
                self.proxy_cacert = s.clone();
                if let Some(c) = &s {
                    self.setopt_curl_str(CURLOPT_PROXY_CAINFO, c)?;
                }
                Ok(())
            }
            (URLS, OptValue::Strv(list)) => {
                self.invalidate_remote_sources(true, true, true);
                self.urls = list.filter(|l| !l.is_empty());
                Ok(())
            }
            _ => Err(LrError::new(LrRc::BadOptArg, "Unknown option")),
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            if !self.curl_handle.is_null() {
                curl_easy_cleanup(self.curl_handle);
            }
            if !self.curl_share.is_null() {
                // Best effort: if a download still runs the share is leaked
                // with a warning.
                if curl_share_cleanup(self.curl_share) == CURLE_OK {
                    // Only reclaim the locks when curl released the share.
                    drop(Box::from_raw(self.share_locks));
                }
                // else: intentionally leak both share and locks.
                self.curl_share = std::ptr::null_mut();
            }
            if self.mirrorlist_fd >= 0 {
                libc::close(self.mirrorlist_fd);
            }
            if self.metalink_fd >= 0 {
                libc::close(self.metalink_fd);
            }
        }
    }
}
