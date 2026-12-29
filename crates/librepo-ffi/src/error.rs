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

//! Shared helpers: error plumbing, string/list conversions, panic guard.

use std::ffi::{c_char, c_void, CStr, CString};

use librepo_core::rcodes::LrError;
use librepo_core::rcodes;

use crate::glib_ffi::{self, GError, GQuark, GSList};

/// Panic guard for extern "C" entry points: panics become a FALSE/NULL
/// return with a GError instead of unwinding across the FFI boundary.
pub fn guard<T: Default>(err: *mut *mut GError, domain: GQuark, f: impl FnOnce() -> librepo_core::rcodes::LrResult<T>) -> T {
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
    f: impl FnOnce() -> librepo_core::rcodes::LrResult<()>,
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
    unsafe { strv_from_iter(v.len(), v.iter().map(String::as_str)) }
}

/// Single-pass strv builder: one g_malloc0'd array of `n + 1` slots, filled
/// straight from `iter` (at most `n` items are taken).  Everything is
/// g_malloc'd so `g_strfreev` releases it.
pub unsafe fn strv_from_iter<'a>(
    n: usize,
    iter: impl Iterator<Item = &'a str>,
) -> *mut *mut c_char {
    unsafe {
        let out = glib_ffi::g_malloc0((n + 1) * std::mem::size_of::<*mut c_char>())
            as *mut *mut c_char;
        for (i, s) in iter.take(n).enumerate() {
            *out.add(i) = strdup_rust(s);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// GSList traversal
// ---------------------------------------------------------------------------

/// Iterate a GSList yielding generic pointers.
pub unsafe fn slist_iter(list: *const GSList) -> Vec<*mut c_void> {
    glib_ffi::gslist_iter(list as *mut GSList).collect()
}

pub unsafe fn slist_len(list: *const GSList) -> usize {
    if list.is_null() {
        0
    } else {
        glib_ffi::g_slist_length(list as *mut GSList) as usize
    }
}
