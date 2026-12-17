// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared helpers: error plumbing, string/list conversions, panic guard.

use std::ffi::{c_char, c_void, CStr, CString};

use librepo_core::checksum::LrError;
use librepo_core::rcodes;

use crate::glib_ffi::{self, GError, GQuark, GSList};

/// Panic guard for extern "C" entry points: panics become a FALSE/NULL
/// return with a GError instead of unwinding across the FFI boundary.
pub fn guard<T: Default>(err: *mut *mut GError, domain: GQuark, f: impl FnOnce() -> librepo_core::checksum::LrResult<T>) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            unsafe { glib_ffi::set_error(err, domain, e.code.code(), &e.msg) };
            T::default()
        }
        Err(_) => {
            unsafe {
                glib_ffi::set_error(
                    err,
                    domain,
                    rcodes::LrRc::UnknownError.code(),
                    "librepo-rs internal panic",
                )
            };
            T::default()
        }
    }
}

/// Boolean variant for functions returning gboolean with unit closures.
pub fn guard_bool(
    err: *mut *mut GError,
    domain: GQuark,
    f: impl FnOnce() -> librepo_core::checksum::LrResult<()>,
) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => 1,
        Ok(Err(e)) => {
            unsafe { glib_ffi::set_error(err, domain, e.code.code(), &e.msg) };
            0
        }
        Err(_) => {
            unsafe {
                glib_ffi::set_error(
                    err,
                    domain,
                    rcodes::LrRc::UnknownError.code(),
                    "librepo-rs internal panic",
                )
            };
            0
        }
    }
}

/// Set a plain (code, message) error.
pub fn set_err(err: *mut *mut GError, domain: GQuark, code: i32, msg: &str) {
    unsafe { glib_ffi::set_error(err, domain, code, msg) }
}

/// Cache of leaked CStrings returned as `const char*` from the ABI
/// (lr_strerror, lr_checksum_type_to_str, ...).  Each distinct value is
/// leaked once and stays valid forever.
pub fn static_cstr(s: &str) -> *const std::ffi::c_char {
    use std::collections::HashMap;
    thread_local! {
        static CACHE: std::cell::RefCell<HashMap<String, std::ffi::CString>> =
            std::cell::RefCell::new(HashMap::new());
    }
    CACHE.with(|c| {
        let mut map = c.borrow_mut();
        if let Some(existing) = map.get(s) {
            return existing.as_ptr();
        }
        let c = std::ffi::CString::new(s).unwrap_or_default();
        let ptr = c.as_ptr();
        map.insert(s.to_string(), c);
        ptr
    })
}

pub fn err_code(e: &LrError) -> i32 {
    e.code.code()
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

/// Borrow a C string as Option<String>.
pub unsafe fn cstr_opt(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
}

/// Borrow a C string as String ("" for NULL).
pub unsafe fn cstr(ptr: *const c_char) -> String {
    unsafe { cstr_opt(ptr) }.unwrap_or_default()
}

/// g_strdup a Rust string (caller frees with g_free/free).
pub unsafe fn strdup_rust(s: &str) -> *mut c_char {
    glib_ffi::strdup_rust(s)
}

/// Intern a string into a GStringChunk (NULL-safe, like
/// lr_string_chunk_insert).
pub unsafe fn chunk_insert(chunk: *mut glib_ffi::GStringChunk, s: &str) -> *mut c_char {
    if chunk.is_null() {
        return std::ptr::null_mut();
    }
    let c = CString::new(s).unwrap_or_default();
    glib_ffi::g_string_chunk_insert(chunk, c.as_ptr())
}

pub unsafe fn chunk_insert_opt(chunk: *mut glib_ffi::GStringChunk, s: Option<&str>) -> *mut c_char {
    match s {
        Some(s) => unsafe { chunk_insert(chunk, s) },
        None => std::ptr::null_mut(),
    }
}

/// Read a NULL-terminated char** into a Vec<String>.
pub unsafe fn strv_to_vec(ptr: *const *const c_char) -> Vec<String> {
    let mut out = Vec::new();
    if ptr.is_null() {
        return out;
    }
    let mut p = ptr;
    unsafe {
        while !(*p).is_null() {
            out.push(cstr(*p));
            p = p.add(1);
        }
    }
    out
}

/// Build a freshly malloced NULL-terminated char** from strings
/// (caller frees with g_strfreev).
pub unsafe fn vec_to_strv(v: &[String]) -> *mut *mut c_char {
    let mut out: Vec<*mut c_char> = Vec::with_capacity(v.len() + 1);
    for s in v {
        out.push(strdup_rust(s));
    }
    out.push(std::ptr::null_mut());
    let box_ = out.into_boxed_slice();
    Box::into_raw(box_) as *mut *mut c_char
}

// ---------------------------------------------------------------------------
// GSList building from Rust data
// ---------------------------------------------------------------------------

/// Append a malloced value (as raw pointer) to a GSList.
pub unsafe fn slist_push_str(list: *mut GSList, s: &str) -> *mut GSList {
    let dup = strdup_rust(s);
    glib_ffi::g_slist_append(list, dup as *mut c_void)
}

pub unsafe fn slist_push(list: *mut GSList, p: *mut c_void) -> *mut GSList {
    glib_ffi::g_slist_append(list, p)
}

/// Iterate a GSList yielding generic pointers.
pub unsafe fn slist_iter(list: *const GSList) -> Vec<*mut c_void> {
    let mut out = Vec::new();
    let mut cur = list;
    while !cur.is_null() {
        unsafe {
            out.push((*cur).data);
            cur = (*cur).next;
        }
    }
    out
}

pub unsafe fn slist_len(list: *const GSList) -> usize {
    if list.is_null() {
        0
    } else {
        glib_ffi::g_slist_length(list as *mut GSList) as usize
    }
}
