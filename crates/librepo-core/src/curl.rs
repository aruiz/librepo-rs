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

//! Minimal, hand-rolled libcurl FFI.
//!
//! librepo needs only a slice of libcurl's API (easy + multi + share +
//! slist).  We declare it here instead of pulling in `curl-sys` so the
//! crate links against the system `libcurl.so.4` directly and no
//! vendored build (which would require CMake) is needed.
//!
//! Option/code values below are frozen libcurl ABI; they were extracted
//! from curl 8.21 headers.

#![allow(non_upper_case_globals, non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct CURL {
    _private: [u8; 0],
}

#[repr(C)]
pub struct CURLM {
    _private: [u8; 0],
}

#[repr(C)]
pub struct CURLSH {
    _private: [u8; 0],
}

#[repr(C)]
pub struct curl_slist {
    pub data: *mut c_char,
    pub next: *mut curl_slist,
}

/// `CURLMsg` with a proper union for `data`.
#[repr(C)]
pub struct CURLMsg {
    pub msg: c_int,
    pub easy_handle: *mut CURL,
    pub data: CurlMsgData,
}

#[repr(C)]
pub union CurlMsgData {
    pub whatever: *mut c_void,
    pub result: CURLcode,
}

impl CURLMsg {
    /// `msg->data.result` (only valid when `msg == CURLMSG_DONE`).
    pub unsafe fn data_result(&self) -> CURLcode {
        unsafe { self.data.result }
    }
}

pub type CURLcode = c_int;
pub type CURLMcode = c_int;
pub type CURLoption = c_uint;
pub type CURLINFO = c_uint;

// ---------------------------------------------------------------------------
// Constants (frozen ABI, extracted from curl 8.21 headers)
// ---------------------------------------------------------------------------

pub const CURLOPT_URL: CURLoption = 10002;
pub const CURLOPT_ERRORBUFFER: CURLoption = 10010;
pub const CURLOPT_WRITEDATA: CURLoption = 10001;
pub const CURLOPT_WRITEFUNCTION: CURLoption = 20011;
pub const CURLOPT_HEADERDATA: CURLoption = 10029;
pub const CURLOPT_HEADERFUNCTION: CURLoption = 20079;
pub const CURLOPT_NOPROGRESS: CURLoption = 43;
pub const CURLOPT_XFERINFODATA: CURLoption = 10057;
pub const CURLOPT_XFERINFOFUNCTION: CURLoption = 20219;
pub const CURLOPT_FOLLOWLOCATION: CURLoption = 52;
pub const CURLOPT_MAXREDIRS: CURLoption = 68;
pub const CURLOPT_CONNECTTIMEOUT: CURLoption = 78;
pub const CURLOPT_LOW_SPEED_LIMIT: CURLoption = 19;
pub const CURLOPT_LOW_SPEED_TIME: CURLoption = 20;
pub const CURLOPT_MAX_RECV_SPEED_LARGE: CURLoption = 30146;
pub const CURLOPT_RESUME_FROM_LARGE: CURLoption = 30116;
pub const CURLOPT_RANGE: CURLoption = 10007;
pub const CURLOPT_HTTPHEADER: CURLoption = 10023;
pub const CURLOPT_USERAGENT: CURLoption = 10018;
pub const CURLOPT_PROXY: CURLoption = 10004;
pub const CURLOPT_PROXYPORT: CURLoption = 59;
pub const CURLOPT_PROXYTYPE: CURLoption = 101;
pub const CURLOPT_PROXYUSERPWD: CURLoption = 10006;
pub const CURLOPT_PROXYAUTH: CURLoption = 111;
pub const CURLOPT_USERPWD: CURLoption = 10005;
pub const CURLOPT_USERNAME: CURLoption = 10173;
pub const CURLOPT_PASSWORD: CURLoption = 10174;
pub const CURLOPT_HTTPAUTH: CURLoption = 107;
pub const CURLOPT_IPRESOLVE: CURLoption = 113;
pub const CURLOPT_SSL_VERIFYPEER: CURLoption = 64;
pub const CURLOPT_SSL_VERIFYHOST: CURLoption = 81;
pub const CURLOPT_SSL_VERIFYSTATUS: CURLoption = 232;
pub const CURLOPT_CAINFO: CURLoption = 10065;
pub const CURLOPT_SSLCERT: CURLoption = 10025;
pub const CURLOPT_SSLKEY: CURLoption = 10087;
pub const CURLOPT_FTP_USE_EPSV: CURLoption = 85;
pub const CURLOPT_FILETIME: CURLoption = 69;
pub const CURLOPT_PROXY_SSL_VERIFYPEER: CURLoption = 248;
pub const CURLOPT_PROXY_SSL_VERIFYHOST: CURLoption = 249;
pub const CURLOPT_PROXY_CAINFO: CURLoption = 10246;
pub const CURLOPT_PROXY_SSLCERT: CURLoption = 10254;
pub const CURLOPT_PROXY_SSLKEY: CURLoption = 10256;
pub const CURLOPT_PRIVATE: CURLoption = 10103;
pub const CURLOPT_CONNECT_ONLY: CURLoption = 141;
pub const CURLOPT_SUPPRESS_CONNECT_HEADERS: CURLoption = 265;
pub const CURLOPT_SHARE: CURLoption = 10100;
pub const CURLOPT_SSLCERTTYPE: CURLoption = 10086;
pub const CURLOPT_SSLKEYTYPE: CURLoption = 10088;
pub const CURLOPT_PROXY_SSLCERTTYPE: CURLoption = 10255;
pub const CURLOPT_PROXY_SSLKEYTYPE: CURLoption = 10257;

pub const CURLE_OK: CURLcode = 0;
pub const CURLE_WRITE_ERROR: CURLcode = 23;
pub const CURLE_OPERATION_TIMEDOUT: CURLcode = 28;
pub const CURLE_RANGE_ERROR: CURLcode = 33;
pub const CURLE_ABORTED_BY_CALLBACK: CURLcode = 42;
pub const CURLE_BAD_FUNCTION_ARGUMENT: CURLcode = 43;
pub const CURLE_CONV_REQD: CURLcode = 76;
pub const CURLE_COULDNT_RESOLVE_PROXY: CURLcode = 5;
pub const CURLE_FILESIZE_EXCEEDED: CURLcode = 63;
pub const CURLE_INTERFACE_FAILED: CURLcode = 45;
pub const CURLE_NOT_BUILT_IN: CURLcode = 4;
pub const CURLE_OUT_OF_MEMORY: CURLcode = 27;
pub const CURLE_SSL_CACERT_BADFILE: CURLcode = 77;
pub const CURLE_SSL_CRL_BADFILE: CURLcode = 82;
pub const CURLE_FAILED_INIT: CURLcode = 2;

pub const CURLINFO_EFFECTIVE_URL: CURLINFO = 1048577;
pub const CURLINFO_RESPONSE_CODE: CURLINFO = 2097154;
pub const CURLINFO_CONNECT_TIME: CURLINFO = 3145733;
pub const CURLINFO_NAMELOOKUP_TIME: CURLINFO = 3145732;
pub const CURLINFO_FILETIME: CURLINFO = 2097166;
pub const CURLINFO_PRIMARY_IP: CURLINFO = 1048608;

pub const CURLSHOPT_SHARE: c_int = 1;
pub const CURLSHOPT_LOCKFUNC: c_int = 3;
pub const CURLSHOPT_UNLOCKFUNC: c_int = 4;
pub const CURLSHOPT_USERDATA: c_int = 5;

pub const CURL_LOCK_DATA_NONE: c_int = 0;
pub const CURL_LOCK_DATA_DNS: c_int = 3;
pub const CURL_LOCK_DATA_SSL_SESSION: c_int = 4;
pub const CURL_LOCK_DATA_CONNECT: c_int = 5;

pub const CURLMSG_DONE: c_int = 1;

pub const CURLM_CALL_MULTI_PERFORM: CURLMcode = -1;
pub const CURLM_OK: CURLMcode = 0;

pub const CURL_GLOBAL_ALL: c_long = 3;

pub const CURLAUTH_NONE: i64 = 0;
pub const CURLAUTH_BASIC: i64 = 1;
pub const CURLAUTH_DIGEST: i64 = 2;
pub const CURLAUTH_NEGOTIATE: i64 = 4;
pub const CURLAUTH_NTLM: i64 = 8;
pub const CURLAUTH_DIGEST_IE: i64 = 16;
pub const CURLAUTH_NTLM_WB: i64 = 32;
pub const CURLAUTH_ONLY: i64 = -2147483648i64;
pub const CURLAUTH_ANY: i64 = -17;

pub const CURLPROXY_HTTP: c_long = 0;
pub const CURLPROXY_HTTP_1_0: c_long = 1;
pub const CURLPROXY_SOCKS4: c_long = 4;
pub const CURLPROXY_SOCKS5: c_long = 5;
pub const CURLPROXY_SOCKS4A: c_long = 6;
pub const CURLPROXY_SOCKS5_HOSTNAME: c_long = 7;

/// One-time initialization; refcounted inside libcurl.
pub fn global_init() {
    unsafe {
        let rc = curl_global_init(CURL_GLOBAL_ALL as c_int);
        debug_assert_eq!(rc, CURLE_OK);
    }
}

// ---------------------------------------------------------------------------
// extern declarations
// ---------------------------------------------------------------------------

extern "C" {
    pub fn curl_global_init(flags: c_int) -> CURLcode;
    pub fn curl_easy_init() -> *mut CURL;
    pub fn curl_easy_duphandle(curl: *mut CURL) -> *mut CURL;
    pub fn curl_easy_cleanup(curl: *mut CURL);
    pub fn curl_easy_setopt(curl: *mut CURL, option: CURLoption, ...) -> CURLcode;
    pub fn curl_easy_getinfo(curl: *mut CURL, info: CURLINFO, ...) -> CURLcode;
    pub fn curl_easy_strerror(code: CURLcode) -> *const c_char;

    pub fn curl_multi_init() -> *mut CURLM;
    pub fn curl_multi_add_handle(multi: *mut CURLM, curl: *mut CURL) -> CURLMcode;
    pub fn curl_multi_remove_handle(multi: *mut CURLM, curl: *mut CURL) -> CURLMcode;
    pub fn curl_multi_perform(multi: *mut CURLM, running: *mut c_int) -> CURLMcode;
    pub fn curl_multi_timeout(multi: *mut CURLM, ms: *mut c_long) -> CURLMcode;
    pub fn curl_multi_wait(
        multi: *mut CURLM,
        extra_fds: *mut c_void,
        num_fds: c_uint,
        timeout_ms: c_int,
        ret: *mut c_int,
    ) -> CURLMcode;
    pub fn curl_multi_info_read(multi: *mut CURLM, queued: *mut c_int) -> *mut CURLMsg;
    pub fn curl_multi_cleanup(multi: *mut CURLM) -> CURLMcode;

    pub fn curl_share_init() -> *mut CURLSH;
    pub fn curl_share_setopt(sh: *mut CURLSH, option: c_int, ...) -> CURLcode;
    pub fn curl_share_cleanup(sh: *mut CURLSH) -> CURLcode;

    pub fn curl_slist_append(list: *mut curl_slist, string: *const c_char) -> *mut curl_slist;
    pub fn curl_slist_free_all(list: *mut curl_slist);

    pub fn curl_version() -> *const c_char;
}

type MultiPoll = unsafe extern "C" fn(*mut CURLM, *mut c_void, c_uint, c_int, *mut c_int) -> CURLMcode;

/// Wait for socket activity or libcurl's next timer, for at most `max_wait_ms`.
/// The caller must pass a live multi handle and a nonnegative timeout.
pub(crate) unsafe fn wait_for_multi_activity(multi: *mut CURLM, max_wait_ms: c_int) -> CURLMcode {
    static POLL: OnceLock<Option<MultiPoll>> = OnceLock::new();
    let poll = POLL.get_or_init(|| {
        // curl_multi_poll was added in 7.66. Keep older libcurl.so.4 usable.
        let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"curl_multi_poll".as_ptr());
        (!symbol.is_null()).then(|| std::mem::transmute::<*mut c_void, MultiPoll>(symbol))
    });
    match poll {
        Some(poll) => poll(multi, std::ptr::null_mut(), 0, max_wait_ms, std::ptr::null_mut()),
        None => multi_wait_fallback(multi, max_wait_ms),
    }
}

unsafe fn multi_wait_fallback(multi: *mut CURLM, max_wait_ms: c_int) -> CURLMcode {
    let mut timer_ms: c_long = -1;
    let rc = curl_multi_timeout(multi, &mut timer_ms);
    if rc != CURLM_OK || timer_ms == 0 {
        return rc;
    }
    let wait_ms = if timer_ms < 0 {
        max_wait_ms
    } else {
        timer_ms.min(c_long::from(max_wait_ms)) as c_int
    };
    let started = Instant::now();
    let mut ready = 0;
    let rc = curl_multi_wait(multi, std::ptr::null_mut(), 0, wait_ms, &mut ready);
    if rc == CURLM_OK && ready == 0 {
        // With no sockets curl_multi_wait can return immediately. When it
        // already waited for the timer, do not add another delay.
        let remaining = Duration::from_millis(wait_ms as u64).saturating_sub(started.elapsed());
        if !remaining.is_zero() {
            std::thread::sleep(remaining);
        }
    }
    rc
}

// ---------------------------------------------------------------------------
// Safe wrappers
// ---------------------------------------------------------------------------

/// Set a string option (copies the string; the CString only needs to live
/// for the call).
pub fn setopt_str(curl: *mut CURL, opt: CURLoption, s: &str) -> CURLcode {
    let c = CString::new(s).unwrap_or_default();
    unsafe { curl_easy_setopt(curl, opt, c.as_ptr()) }
}

pub fn setopt_long(curl: *mut CURL, opt: CURLoption, v: c_long) -> CURLcode {
    unsafe { curl_easy_setopt(curl, opt, v) }
}

pub fn setopt_i64(curl: *mut CURL, opt: CURLoption, v: i64) -> CURLcode {
    unsafe { curl_easy_setopt(curl, opt, v) }
}

pub fn setopt_ptr(curl: *mut CURL, opt: CURLoption, p: *mut c_void) -> CURLcode {
    unsafe { curl_easy_setopt(curl, opt, p) }
}

pub fn getinfo_str(curl: *mut CURL, info: CURLINFO) -> Option<String> {
    let mut p: *const c_char = std::ptr::null();
    let rc = unsafe { curl_easy_getinfo(curl, info, &mut p as *mut _ as *mut c_void) };
    if rc != CURLE_OK || p.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

pub fn getinfo_long(curl: *mut CURL, info: CURLINFO) -> Option<i64> {
    let mut v: c_long = 0;
    let rc = unsafe { curl_easy_getinfo(curl, info, &mut v as *mut _ as *mut c_void) };
    if rc != CURLE_OK {
        return None;
    }
    Some(v as i64)
}

pub fn getinfo_double(curl: *mut CURL, info: CURLINFO) -> Option<f64> {
    let mut v: f64 = 0.0;
    let rc = unsafe { curl_easy_getinfo(curl, info, &mut v as *mut _ as *mut c_void) };
    if rc != CURLE_OK {
        return None;
    }
    Some(v)
}

pub fn strerror(code: CURLcode) -> String {
    unsafe {
        let p = curl_easy_strerror(code);
        if p.is_null() {
            return format!("Unknown curl error {}", code);
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// Append a string to a curl slist (returns the new head; takes ownership
/// of the old head pointer).
pub fn slist_append(mut list: *mut curl_slist, s: &str) -> *mut curl_slist {
    let c = CString::new(s).unwrap_or_default();
    unsafe {
        let head = curl_slist_append(list, c.as_ptr());
        if !head.is_null() {
            list = head;
        }
        list
    }
}

/// libcurl version string, e.g. "libcurl/8.21.0 OpenSSL/...".
pub fn version() -> String {
    unsafe {
        let p = curl_version();
        if p.is_null() {
            return "unknown".into();
        }
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

/// True when the system libcurl is >= 8.3.0 (connection-share capable).
pub fn supports_shared_connect() -> bool {
    version_info_num() >= ((8 << 16) | (3 << 8))
}

fn version_info_num() -> i64 {
    // Parse from the version string to avoid curl_version_info FFI.
    let v = version();
    let rest = v.strip_prefix("libcurl/").unwrap_or("");
    let mut it = rest.split(&['.', ' ', '-'][..]);
    let major: i64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: i64 = it.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (major << 16) | (minor << 8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_and_runs() {
        global_init();
        let easy = unsafe { curl_easy_init() };
        assert!(!easy.is_null());
        assert_eq!(setopt_str(easy, CURLOPT_URL, "http://example.com"), CURLE_OK);
        unsafe { curl_easy_cleanup(easy) };
    }

    #[test]
    fn multi_wait_honors_timeout_without_sockets() {
        global_init();
        for wait in [wait_for_multi_activity, multi_wait_fallback] {
            let multi = unsafe { curl_multi_init() };
            assert!(!multi.is_null());
            let start = Instant::now();
            let rc = unsafe { wait(multi, 15) };
            let elapsed = start.elapsed();
            unsafe { curl_multi_cleanup(multi) };
            assert_eq!(rc, CURLM_OK);
            assert!(elapsed >= Duration::from_millis(10), "returned after {elapsed:?}");
        }
    }

    #[test]
    fn version_detection() {
        let v = version();
        assert!(v.starts_with("libcurl/"), "unexpected version: {}", v);
        // The build machine has curl 8.21
        assert!(supports_shared_connect());
    }
}
