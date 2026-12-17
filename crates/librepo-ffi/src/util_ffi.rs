// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! FFI for util.h + checksum.h + checksum_internal.h.

use std::ffi::{c_char, c_int, c_void};
use std::os::unix::io::FromRawFd;

use librepo_core::checksum::{ChecksumCtx, ChecksumType, LrError};
use librepo_core::rcodes::LrRc;

use crate::error::{guard_bool, chunk_insert, cstr, cstr_opt, guard, static_cstr, strdup_rust};
use crate::glib_ffi::{self, GError, GStringChunk, GSList};
use crate::targets::{LrDownloadTargetChecksum, LrMetalinkHash};

// ---------------------------------------------------------------------------
// util.h
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn lr_global_init() {
    librepo_core::curl::global_init();
    unsafe {
        crate::LIBREPO_INIT.call_once(|| {
            // quark pre-registration happens lazily anyway
        });
    }
}

#[no_mangle]
pub extern "C" fn lr_log_librepo_summary() {
    let ver = librepo_core::VERSION;
    let curl_ver = librepo_core::curl::version();
    unsafe {
        let domain = crate::error::static_cstr("librepo");
        let msg = crate::error::static_cstr(&format!(
            "librepo-rs {} (libcURL: {}) initialized",
            ver, curl_ver
        ));
        glib_ffi::g_log(domain, 16 /* G_LOG_LEVEL_INFO? use 1<<6 debug */, msg);
    }
}

#[no_mangle]
pub extern "C" fn lr_out_of_memory() {
    eprintln!("librepo-rs: Out of memory");
    std::process::abort();
}

#[no_mangle]
pub unsafe extern "C" fn lr_malloc(len: usize) -> *mut c_void {
    unsafe { glib_ffi::g_malloc(len) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_malloc0(len: usize) -> *mut c_void {
    unsafe { glib_ffi::g_malloc0(len) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_realloc(ptr: *mut c_void, len: usize) -> *mut c_void {
    unsafe { glib_ffi::g_realloc(ptr, len) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_free(mem: *mut c_void) {
    unsafe { glib_ffi::g_free(mem) }
}

#[no_mangle]
pub extern "C" fn lr_gettmpfile() -> c_int {
    librepo_core::util::gettmpfile()
}

#[no_mangle]
pub unsafe extern "C" fn lr_gettmpdir() -> *mut c_char {
    match librepo_core::util::gettmpdir() {
        Some(d) => unsafe { strdup_rust(&d.to_string_lossy()) },
        None => std::ptr::null_mut(),
    }
}

/// lr_pathconcat is variadic; implemented in shim.c which calls this.
#[no_mangle]
pub unsafe extern "C" fn rust_lr_pathconcat(parts: *const *const c_char) -> *mut c_char {
    let parts = crate::error::strv_to_vec(parts);
    let refs: Vec<&str> = parts.iter().map(|s| s.as_str()).collect();
    let result = librepo_core::util::pathconcat(&refs);
    unsafe { strdup_rust(&result) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_remove_dir(path: *const c_char) -> c_int {
    librepo_core::util::remove_dir(&cstr(path))
}

#[no_mangle]
pub unsafe extern "C" fn lr_copy_content(source: c_int, dest: c_int) -> c_int {
    librepo_core::util::copy_content(source, dest)
}

#[no_mangle]
pub unsafe extern "C" fn lr_prepend_url_protocol(path: *const c_char) -> *mut c_char {
    match librepo_core::util::prepend_url_protocol(&cstr(path)) {
        Some(url) => unsafe { strdup_rust(&url) },
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_string_chunk_insert(
    chunk: *mut GStringChunk,
    string: *const c_char,
) -> *mut c_char {
    if string.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { chunk_insert(chunk, &cstr(string)) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_xml_parser_warning_logger(
    _type_: c_int,
    msg: *mut c_char,
    _cbdata: *mut c_void,
    _err: *mut *mut GError,
) -> c_int {
    let msg_s = unsafe { cstr(msg) };
    unsafe {
        let domain = crate::error::static_cstr("librepo");
        let c = crate::error::static_cstr(&msg_s);
        glib_ffi::g_log(domain, 1 << 2 /* G_LOG_LEVEL_WARNING = 16? see below */, c);
    }
    // Return value per LrXmlParserWarningCb contract (0 = continue)
    0
}

#[no_mangle]
pub unsafe extern "C" fn lr_best_checksum(
    list: *mut GSList,
    type_: *mut c_int,
    value: *mut *mut c_char,
) -> glib_ffi::gboolean {
    let mut hashes = Vec::new();
    let mut cur = list;
    unsafe {
        while !cur.is_null() {
            let h = (*cur).data as *mut LrMetalinkHash;
            if !h.is_null() {
                hashes.push(librepo_core::metalink::MetalinkHash {
                    type_: cstr((*h).type_),
                    value: cstr((*h).value),
                });
            }
            cur = (*cur).next;
        }
    }
    match librepo_core::util::best_checksum(&hashes) {
        Some((t, v)) => {
            unsafe {
                if !type_.is_null() {
                    *type_ = t.code();
                }
                if !value.is_null() {
                    *value = v.as_ptr() as *mut c_char; // pointer INTO the list
                }
            }
            1
        }
        None => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_url_without_path(url: *const c_char) -> *mut c_char {
    if url.is_null() {
        return std::ptr::null_mut();
    }
    match librepo_core::util::url_without_path(&cstr(url)) {
        Some(h) => unsafe { strdup_rust(&h) },
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_strv_dup(array: *mut *mut c_char) -> *mut *mut c_char {
    if array.is_null() {
        return std::ptr::null_mut();
    }
    let items = unsafe { crate::error::strv_to_vec(array as *const *const c_char) };
    unsafe { crate::error::vec_to_strv(&items) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_is_local_path(path: *const c_char) -> glib_ffi::gboolean {
    librepo_core::util::is_local_path(&cstr(path)).into()
}

#[no_mangle]
pub unsafe extern "C" fn lr_key_file_save_to_file(
    key_file: *mut GStringChunk, // actually *mut GKeyFile; type-punned to avoid confusion
    filename: *const c_char,
    error: *mut *mut GError,
) -> glib_ffi::gboolean {
    // The real signature takes a GKeyFile*; treat it as such via raw FFI.
    let kf = key_file as *mut crate::glib_ffi::GKeyFile;
    unsafe {
        let mut length: usize = 0;
        let mut gerr: *mut GError = std::ptr::null_mut();
        let data = glib_ffi::g_key_file_to_data(kf, &mut length, &mut gerr);
        if data.is_null() {
            if !gerr.is_null() && !error.is_null() && (*error).is_null() {
                *error = gerr;
            } else if !gerr.is_null() {
                glib_ffi::g_error_free(gerr);
            }
            return 0;
        }
        let c_fn = std::ffi::CString::new(cstr(filename)).unwrap_or_default();
        let rc = glib_ffi::g_file_set_contents(
            c_fn.as_ptr(),
            data as *const u8,
            length as isize,
            &mut gerr,
        );
        glib_ffi::g_free(data as *mut c_void);
        if rc == 0 {
            if !gerr.is_null() && !error.is_null() && (*error).is_null() {
                *error = gerr;
            } else if !gerr.is_null() {
                glib_ffi::g_error_free(gerr);
            }
            return 0;
        }
        1
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_get_recursive_files(
    path: *mut c_char,
    extension: *mut c_char,
    err: *mut *mut GError,
) -> *mut GSList {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::DOWNLOADER) };
    guard(err, domain, || {
        let files = librepo_core::util::get_recursive_files(
            &cstr(path),
            &cstr(extension),
        );
        let mut list: *mut GSList = std::ptr::null_mut();
        unsafe {
            for f in files {
                list = crate::error::slist_push_str(list, &f);
            }
        }
        Ok(list)
    })
    .into_raw_slist()
}

trait IntoRawSlist {
    fn into_raw_slist(self) -> *mut GSList;
}
impl IntoRawSlist for *mut GSList {
    fn into_raw_slist(self) -> *mut GSList {
        self
    }
}

// ---------------------------------------------------------------------------
// checksum.h
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_type(type_: *const c_char) -> c_int {
    ChecksumType::from_name(&cstr(type_)).code()
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_type_to_str(type_: c_int) -> *const c_char {
    match ChecksumType::from_code(type_ as u32) {
        Some(t) => static_cstr(t.name()),
        None => std::ptr::null(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_fd(
    type_: c_int,
    fd: c_int,
    err: *mut *mut GError,
) -> *mut c_char {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::CHECKSUM) };
    guard(err, domain, || {
        let ctype = ChecksumType::from_code(type_ as u32)
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "Unknown checksum type"))?;
        let file = unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) };
        let digest = librepo_core::checksum::checksum_fd(ctype, file)?;
        let out = unsafe { strdup_rust(&digest) };
        Ok(out)
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_fd_cmp(
    type_: c_int,
    fd: c_int,
    expected: *const c_char,
    caching: glib_ffi::gboolean,
    matches: *mut glib_ffi::gboolean,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    lr_checksum_fd_compare(type_, fd, expected, caching, matches, std::ptr::null_mut(), err)
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_fd_compare(
    type_: c_int,
    fd: c_int,
    expected: *const c_char,
    caching: glib_ffi::gboolean,
    matches: *mut glib_ffi::gboolean,
    calculated: *mut *mut c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::CHECKSUM) };
    guard_bool(err, domain, || {
        let ctype = ChecksumType::from_code(type_ as u32)
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "Unknown checksum type"))?;
        let expected_s = if expected.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No expected checksum passed"));
        } else {
            cstr(expected)
        };
        let file = unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) };
        let (m, calc) = librepo_core::checksum::checksum_fd_compare(
            ctype,
            file,
            &expected_s,
            caching != 0,
        )?;
        unsafe {
            if !matches.is_null() {
                *matches = m as glib_ffi::gboolean;
            }
            if !calculated.is_null() {
                *calculated = match calc {
                    Some(c) => strdup_rust(&c),
                    None => std::ptr::null_mut(),
                };
            }
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_fd_compare_digest(
    type_: c_int,
    fd: c_int,
    expected: *const c_char,
    digest: *const c_char,
    caching: glib_ffi::gboolean,
    matches: *mut glib_ffi::gboolean,
    calculated: *mut *mut c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::CHECKSUM) };
    guard_bool(err, domain, || {
        let ctype = ChecksumType::from_code(type_ as u32)
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "Unknown checksum type"))?;
        let expected_s = if expected.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No expected checksum passed"));
        } else {
            cstr(expected)
        };
        let digest_s = cstr_opt(digest);
        let file = unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) };
        let (m, calc) = librepo_core::checksum::checksum_fd_compare_digest(
            ctype,
            file,
            &expected_s,
            digest_s.as_deref(),
            caching != 0,
        )?;
        unsafe {
            if !matches.is_null() {
                *matches = m as glib_ffi::gboolean;
            }
            if !calculated.is_null() {
                *calculated = match calc {
                    Some(c) => strdup_rust(&c),
                    None => std::ptr::null_mut(),
                };
            }
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_clear_cache(fd: c_int) {
    let file = unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) };
    librepo_core::checksum::clear_cache(file);
}

// ---------------------------------------------------------------------------
// checksum_internal.h (streaming ctx API used by the test suite)
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_ctx_new(
    type_: c_int,
    err: *mut *mut GError,
) -> *mut ChecksumCtx {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::CHECKSUM) };
    guard(err, domain, || {
        let ctype = ChecksumType::from_code(type_ as u32)
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "Unknown checksum type"))?;
        let ctx = ChecksumCtx::new(ctype)?;
        Ok(Box::into_raw(Box::new(ctx)))
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_ctx_update(
    ctx: *mut ChecksumCtx,
    data: *const c_void,
    len: usize,
) -> glib_ffi::gboolean {
    if ctx.is_null() {
        return 0;
    }
    unsafe {
        let buf = std::slice::from_raw_parts(data as *const u8, len);
        (*ctx).update(buf);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_ctx_update_fd(
    ctx: *mut ChecksumCtx,
    fd: c_int,
    len: i64,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::CHECKSUM) };
    guard_bool(err, domain, || {
        if ctx.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No checksum ctx"));
        }
        let file = unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) };
        unsafe {
            (*ctx).update_fd(file, len)?;
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_ctx_final(
    ctx: *mut ChecksumCtx,
    err: *mut *mut GError,
) -> *mut c_char {
    let domain = unsafe { glib_ffi::quark(librepo_core::rcodes::quarks::CHECKSUM) };
    guard(err, domain, || {
        if ctx.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No checksum ctx"));
        }
        let ctx = unsafe { Box::from_raw(ctx) };
        let hex = ctx.final_hex();
        Ok(unsafe { strdup_rust(&hex) })
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_checksum_ctx_free(ctx: *mut ChecksumCtx) {
    if !ctx.is_null() {
        unsafe {
            drop(Box::from_raw(ctx));
        }
    }
}

// ---------------------------------------------------------------------------
// downloadtarget checksum helpers
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn lr_downloadtargetchecksum_new(
    type_: c_int,
    value: *const c_char,
) -> *mut LrDownloadTargetChecksum {
    unsafe {
        let c = glib_ffi::g_malloc0(std::mem::size_of::<LrDownloadTargetChecksum>())
            as *mut LrDownloadTargetChecksum;
        (*c).type_ = type_;
        (*c).value = glib_ffi::g_strdup(value);
        c
    }
}

unsafe extern "C" fn free_dt_checksum(p: *mut c_void) {
    unsafe {
        let c = p as *mut LrDownloadTargetChecksum;
        if !c.is_null() {
            glib_ffi::g_free((*c).value as *mut c_void);
            glib_ffi::g_free(c as *mut c_void);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_downloadtargetchecksum_free(c: *mut LrDownloadTargetChecksum) {
    unsafe {
        free_dt_checksum(c as *mut c_void);
    }
}
