// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! FFI for handle.h, result.h and the handle-related yum.h functions.

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void};
use std::rc::Rc;

use librepo_core::rcodes::LrError;
use librepo_core::handle::{CbReturn, Handle, OptValue};
use librepo_core::rcodes::LrRc;
use librepo_core::yum;

use crate::error::{guard_bool, cstr, cstr_opt, strv_to_vec, vec_to_strv};
use crate::glib_ffi::{self, GError, GSList};
use crate::rcodes_ffi;
use crate::targets::{LrHandle, LrProgressCb, LrYumRepo, LrYumRepoMd, LrYumRepoPath};

/// Rust state behind the opaque `LrHandle.state` pointer.
pub type HandleState = Rc<RefCell<Handle>>;

pub unsafe fn handle_state(h: *mut LrHandle) -> Option<&'static HandleState> {
    if h.is_null() {
        return None;
    }
    let p = (*h).state as *const HandleState;
    if p.is_null() {
        return None;
    }
    Some(unsafe { &*p })
}

pub unsafe fn core_handle_rc_of(h: *mut LrHandle) -> Option<Rc<RefCell<Handle>>> {
    unsafe { handle_state(h) }.cloned()
}

fn handle_domain() -> glib_ffi::GQuark {
    rcodes_ffi::lr_handle_error_quark()
}

// ---------------------------------------------------------------------------
// handle lifecycle
// ---------------------------------------------------------------------------

/// Create a handle.
#[no_mangle]
pub unsafe extern "C" fn lr_handle_init() -> *mut LrHandle {
    librepo_core::curl::global_init();
    match Handle::new() {
        Ok(core) => {
            let state: Box<HandleState> = Box::new(Rc::new(RefCell::new(core)));
            let h = Box::new(LrHandle {
                state: Box::into_raw(state) as *mut c_void,
                metalink_exclude_domain: std::ptr::null_mut(),
                metalink_exclude_location: std::ptr::null_mut(),
            });
            Box::into_raw(h)
        }
        Err(_) => std::ptr::null_mut(),
    }
}

/// Free a handle.
#[no_mangle]
pub unsafe extern "C" fn lr_handle_free(handle: *mut LrHandle) {
    if handle.is_null() {
        return;
    }
    unsafe {
        let h = &mut *handle;
        if !h.metalink_exclude_domain.is_null() {
            glib_ffi::g_regex_unref(h.metalink_exclude_domain);
        }
        if !h.metalink_exclude_location.is_null() {
            glib_ffi::g_regex_unref(h.metalink_exclude_location);
        }
        let state = h.state as *mut HandleState;
        if !state.is_null() {
            drop(Box::from_raw(state));
        }
        drop(Box::from_raw(handle));
    }
}

// ---------------------------------------------------------------------------
// setopt (typed entry points called from shim.c)
// ---------------------------------------------------------------------------

unsafe fn setopt_impl(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: OptValue,
) -> glib_ffi::gboolean {
    if std::env::var_os("LR_DEBUG_FFI").is_some() {
        eprintln!("TRACE setopt: handle={:p} option={}", handle, option);
    }
    guard_bool(err, handle_domain(), || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;

        // Metalink exclusion options also manage the GRegex pointers in
        // the C struct.
        if option == librepo_core::handle::lro::METALINK_EXCLUDE_DOMAIN
            || option == librepo_core::handle::lro::METALINK_EXCLUDE_LOCATION
        {
            if let OptValue::Str(pattern) = &value {
                let pattern = pattern.clone().unwrap_or_default();
                let h = unsafe { &mut *handle };
                let field = if option == librepo_core::handle::lro::METALINK_EXCLUDE_DOMAIN {
                    &mut h.metalink_exclude_domain
                } else {
                    &mut h.metalink_exclude_location
                };
                if pattern.is_empty() {
                    if !field.is_null() {
                        glib_ffi::g_regex_unref(*field);
                        *field = std::ptr::null_mut();
                    }
                } else {
                    let c = std::ffi::CString::new(pattern.clone()).unwrap_or_default();
                    let mut gerr: *mut GError = std::ptr::null_mut();
                    let re = unsafe {
                        glib_ffi::g_regex_new(
                            c.as_ptr(),
                            glib_ffi::G_REGEX_CASELESS,
                            0,
                            &mut gerr,
                        )
                    };
                    if re.is_null() {
                        if !gerr.is_null() {
                            unsafe { glib_ffi::g_error_free(gerr) };
                        }
                        return Err(LrError::new(
                            LrRc::BadOptArg,
                            "Bad LRO_METALINK_EXCLUDE value",
                        ));
                    }
                    if !field.is_null() {
                        glib_ffi::g_regex_unref(*field);
                    }
                    *field = re;
                }
                // Wrap the (possibly just-compiled) regex as a predicate.
                // The raw pointer is smuggled through usize (usize: Send).
                let re_addr = *field as usize;
                let value = OptValue::Regex(Rc::new(move |s: &str| {
                    if re_addr == 0 {
                        return false;
                    }
                    let re = re_addr as *mut glib_ffi::GRegex;
                    let c = std::ffi::CString::new(s).unwrap_or_default();
                    unsafe { glib_ffi::g_regex_match(re, c.as_ptr(), 0, std::ptr::null_mut()) != 0 }
                }));
                let mut core = state.borrow_mut();
                return core.setopt(option, value);
            }
        }

        let mut core = state.borrow_mut();
        core.setopt(option, value)
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_long(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: i64,
) -> glib_ffi::gboolean {
    unsafe { setopt_impl(handle, err, option, OptValue::Long(value)) }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_str(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: *const c_char,
) -> glib_ffi::gboolean {
    let v = cstr_opt(value);
    unsafe { setopt_impl(handle, err, option, OptValue::Str(v)) }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_strv(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: *const *const c_char,
) -> glib_ffi::gboolean {
    let v = if value.is_null() {
        None
    } else {
        Some(unsafe { strv_to_vec(value) })
    };
    unsafe { setopt_impl(handle, err, option, OptValue::Strv(v)) }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_ptr(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: *mut c_void,
) -> glib_ffi::gboolean {
    unsafe { setopt_impl(handle, err, option, OptValue::Ptr(value)) }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_int64(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: i64,
) -> glib_ffi::gboolean {
    unsafe { setopt_impl(handle, err, option, OptValue::Int64(value)) }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_double(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: f64,
) -> glib_ffi::gboolean {
    unsafe { setopt_impl(handle, err, option, OptValue::Double(value)) }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_urlvars(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    value: *mut GSList,
) -> glib_ffi::gboolean {
    // Take over the LrUrlVars list (GSList of LrVar*)
    let mut vars: Vec<librepo_core::url_substitution::LrVar> = Vec::new();
    let mut cur = value;
    unsafe {
        while !cur.is_null() {
            let lv = (*cur).data as *mut crate::targets::LrVar;
            if !lv.is_null() {
                vars.push(librepo_core::url_substitution::LrVar {
                    var: cstr((*lv).var),
                    val: cstr((*lv).val),
                });
                glib_ffi::g_free((*lv).var as *mut c_void);
                glib_ffi::g_free((*lv).val as *mut c_void);
                glib_ffi::g_free(lv as *mut c_void);
            }
            let next = (*cur).next;
            glib_ffi::g_slist_free_1(cur);
            cur = next;
        }
    }
    unsafe { setopt_impl(handle, err, option, OptValue::UrlVars(vars)) }
}

/// LRO_PROGRESSCB: wrap the C callback into a Rust closure for perform.
#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_progresscb(
    handle: *mut LrHandle,
    _err: *mut *mut GError,
    cb: LrProgressCb,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => return 0,
    };
    match cb {
        Some(f) => {
            let closure: Rc<
                RefCell<dyn FnMut(*mut c_void, f64, f64) -> CbReturn>,
            > = Rc::new(RefCell::new(move |data: *mut c_void, total, now| {
                let rc = unsafe { f(data, total, now) };
                CbReturn::from_int(rc)
            }));
            state.borrow_mut().progress_closure = Some(Rc::clone(&closure) as _);
            state.borrow_mut().user_cb = Some(f as *mut c_void);
        }
        None => {
            state.borrow_mut().progress_closure = None;
            state.borrow_mut().user_cb = None;
        }
    }
    1
}

/// LRO_HMFCB: wrap the C callback into a Rust closure for perform.
#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_setopt_hmfcb(
    handle: *mut LrHandle,
    _err: *mut *mut GError,
    cb: crate::targets::LrHandleMirrorFailureCb,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => return 0,
    };
    match cb {
        Some(f) => {
            let closure: Rc<
                RefCell<dyn FnMut(*mut c_void, String, String, String) -> CbReturn>,
            > = Rc::new(RefCell::new(
                move |data: *mut c_void, msg: String, url: String, metadata: String| {
                    let c_msg = std::ffi::CString::new(msg).unwrap_or_default();
                    let c_url = std::ffi::CString::new(url).unwrap_or_default();
                    let c_md = std::ffi::CString::new(metadata).unwrap_or_default();
                    let rc = unsafe { f(data, c_msg.as_ptr(), c_url.as_ptr(), c_md.as_ptr()) };
                    CbReturn::from_int(rc)
                },
            ));
            state.borrow_mut().hmf_closure = Some(Rc::clone(&closure) as _);
            state.borrow_mut().hmfcb = Some(f as *mut c_void);
        }
        None => {
            state.borrow_mut().hmf_closure = None;
            state.borrow_mut().hmfcb = None;
        }
    }
    1
}

// ---------------------------------------------------------------------------
// getinfo (typed entry points called from shim.c)
// ---------------------------------------------------------------------------

macro_rules! getinfo_fail {
    ($err:expr) => {{
        crate::error::set_err($err, handle_domain(), LrRc::UnknownOpt.code(), "Unknown option");
        return 0;
    }};
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_long(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut i64,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    let v: i64 = match option {
        0 => h.update as i64,                          // LRI_UPDATE
        5 => h.local as i64,                           // LRI_LOCAL
        9 => h.repotype,                               // LRI_REPOTYPE
        24 => h.ipresolve as i64,                      // LRI_IPRESOLVE (i32 store, see below)
        36 => h.httpauthmethods,                       // LRI_HTTPAUTHMETHODS (i32 store)
        37 => h.proxyauthmethods,                      // LRI_PROXYAUTHMETHODS (i32 store)
        13 => h.fetchmirrors as i64,                   // LRI_FETCHMIRRORS
        14 => h.maxmirrortries,                        // LRI_MAXMIRRORTRIES
        18 => h.fastestmirror as i64,                  // LRI_FASTESTMIRROR
        20 => h.fastestmirrormaxage,                   // LRI_FASTESTMIRRORMAXAGE
        22 => h.sslverifypeer,                         // LRI_SSLVERIFYPEER
        23 => {                                        // LRI_SSLVERIFYHOST (2 -> 1)
            if h.sslverifyhost != 0 { 1 } else { 0 }
        }
        25 => h.allowed_mirror_failures,               // LRI_ALLOWEDMIRRORFAILURES
        26 => h.adaptivemirrorsorting,                 // LRI_ADAPTIVEMIRRORSORTING
        30 => h.offline as i64,                        // LRI_OFFLINE
        34 => h.lowspeedtime,                          // LRI_LOWSPEEDTIME
        35 => h.lowspeedlimit,                         // LRI_LOWSPEEDLIMIT
        38 => h.ftpuseepsv as i64,                     // LRI_FTPUSEEPSV
        41 => h.sslverifystatus,                       // LRI_SSLVERIFYSTATUS
        42 => h.proxy_sslverifypeer,                   // LRI_PROXY_SSLVERIFYPEER
        43 => {                                        // LRI_PROXY_SSLVERIFYHOST (2 -> 1)
            if h.proxy_sslverifyhost != 0 { 1 } else { 0 }
        }
        _ => getinfo_fail!(err),
    };
    // LriIpResolveType / LrAuth are 4-byte enums; longs are 8 bytes.
    if option == 24 || option == 36 || option == 37 {
        std::ptr::write_unaligned(out as *mut i32, v as i32);
    } else {
        std::ptr::write_unaligned(out, v);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_str(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut c_char,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    let v: Option<&String> = match option {
        2 => h.mirrorlist.as_ref(),        // LRI_MIRRORLIST
        3 => h.mirrorlisturl.as_ref(),     // LRI_MIRRORLISTURL
        4 => h.metalinkurl.as_ref(),       // LRI_METALINKURL
        8 => h.destdir.as_ref(),           // LRI_DESTDIR
        10 => h.useragent.as_ref(),        // LRI_USERAGENT
        19 => h.fastestmirrorcache.as_ref(), // LRI_FASTESTMIRRORCACHE
        27 => h.gnupghomedir.as_ref(),     // LRI_GNUPGHOMEDIR
        31 => h.sslcert.as_ref(),          // LRI_SSLCLIENTCERT
        32 => h.sslkey.as_ref(),           // LRI_SSLCLIENTKEY
        33 => h.cacert.as_ref(),           // LRI_SSLCACERT
        40 => h.cachedir.as_ref(),         // LRI_CACHEDIR
        44 => h.proxy_sslcert.as_ref(),    // LRI_PROXY_SSLCLIENTCERT
        45 => h.proxy_sslkey.as_ref(),     // LRI_PROXY_SSLCLIENTKEY
        46 => h.proxy_cacert.as_ref(),     // LRI_PROXY_SSLCACERT
        _ => getinfo_fail!(err),
    };
    std::ptr::write_unaligned(
        out,
        match v {
            // Borrowed pointer into the handle (valid until the handle
            // changes).
            Some(s) => crate::error::static_cstr(s) as *mut c_char,
            None => std::ptr::null_mut(),
        },
    );
    1
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_strv(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut *mut c_char,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    let v: Option<&Vec<String>> = match option {
        1 => h.urls.as_ref(),        // LRI_URLS (malloced copy)
        11 => h.yumdlist.as_ref(),   // LRI_YUMDLIST
        12 => h.yumblist.as_ref(),   // LRI_YUMBLIST
        29 => h.httpheader.as_ref(), // LRI_HTTPHEADER
        _ => getinfo_fail!(err),
    };
    *out = match v {
        // An empty LRO_YUMDLIST is a choice of its own, not an unset one.
        Some(v) if !v.is_empty() || option == 11 => unsafe { vec_to_strv(v) },
        _ => std::ptr::null_mut(),
    };
    1
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_mirrors(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut *mut c_char,
) -> glib_ffi::gboolean {
    let _ = option; // only LRI_MIRRORS (16)
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    let n = h.mirrorlist_mirrors.len() + h.metalink_mirrors.len();
    std::ptr::write_unaligned(
        out,
        if n == 0 {
            std::ptr::null_mut()
        } else {
            let urls = h
                .mirrorlist_mirrors
                .iter()
                .chain(h.metalink_mirrors.iter())
                .map(|m| m.url.as_str());
            unsafe { crate::error::strv_from_iter(n, urls) }
        },
    );
    1
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_metalink(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut crate::targets::LrMetalink,
) -> glib_ffi::gboolean {
    let _ = option; // only LRI_METALINK (17)
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    match &h.metalink {
        Some(ml) => {
            // Build a C LrMetalink view owned by the handle state
            let view = build_metalink_view(ml);
            let raw = Box::into_raw(view);
            h_registry_put(state.clone(), raw);
            std::ptr::write_unaligned(out, raw);
            1
        }
        None => {
            std::ptr::write_unaligned(out, std::ptr::null_mut());
            1
        }
    }
}

thread_local! {
    /// C metalink views handed out by getinfo; kept alive until process end
    /// (callers may hold them until the handle changes).
    static METALINK_VIEWS: std::cell::RefCell<Vec<*mut crate::targets::LrMetalink>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn h_registry_put(_state: HandleState, view: *mut crate::targets::LrMetalink) {
    METALINK_VIEWS.with(|v| v.borrow_mut().push(view));
}

/// g_strdup of `s`; an interior NUL degrades to an empty string (the
/// CString::new().unwrap_or_default() fallback it replaces).
unsafe fn dup_str(s: &str) -> *mut c_char {
    unsafe { glib_ffi::g_strdup(std::ffi::CString::new(s).unwrap_or_default().as_ptr()) }
}

fn dup_metalink_url(
    u: &librepo_core::metalink::MetalinkUrl,
) -> *mut crate::targets::LrMetalinkUrl {
    unsafe {
        let cu = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrMetalinkUrl>())
            as *mut crate::targets::LrMetalinkUrl;
        (*cu).protocol = dup_str(&u.protocol);
        (*cu).type_ = dup_str(&u.type_);
        (*cu).location = dup_str(&u.location);
        (*cu).preference = u.preference;
        (*cu).url = dup_str(&u.url);
        cu
    }
}

fn dup_metalink_alternate(
    a: &librepo_core::metalink::MetalinkAlternate,
) -> *mut crate::targets::LrMetalinkAlternate {
    unsafe {
        let ca = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrMetalinkAlternate>())
            as *mut crate::targets::LrMetalinkAlternate;
        (*ca).timestamp = a.timestamp;
        (*ca).size = a.size;
        (*ca).hashes = crate::parsers_ffi::hashes_to_slist(&a.hashes);
        ca
    }
}

fn build_metalink_view(ml: &librepo_core::metalink::Metalink) -> Box<crate::targets::LrMetalink> {
    unsafe {
        let mut view = Box::new(crate::targets::LrMetalink {
            filename: std::ptr::null_mut(),
            timestamp: ml.timestamp,
            size: ml.size,
            hashes: std::ptr::null_mut(),
            urls: std::ptr::null_mut(),
            alternates: std::ptr::null_mut(),
        });
        view.filename = dup_str(&ml.filename);
        view.hashes = crate::parsers_ffi::hashes_to_slist(&ml.hashes);
        view.urls =
            glib_ffi::gslist_from_iter(ml.urls.iter().map(|u| dup_metalink_url(u).cast()));
        view.alternates = glib_ffi::gslist_from_iter(
            ml.alternates.iter().map(|a| dup_metalink_alternate(a).cast()),
        );
        view
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_double(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut f64,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    match option {
        28 => std::ptr::write_unaligned(out, h.fastestmirrortimeout), // LRI_FASTESTMIRRORTIMEOUT
        _ => getinfo_fail!(err),
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_handle_getinfo_ptr(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut c_void,
) -> glib_ffi::gboolean {
    let state = match unsafe { handle_state(handle) } {
        Some(s) => s.clone(),
        None => {
            crate::error::set_err(err, handle_domain(), LrRc::BadFuncArg.code(), "No handle specified");
            return 0;
        }
    };
    if out.is_null() {
        return 0;
    }
    let h = state.borrow();
    match option {
        6 => std::ptr::write_unaligned(out, h.user_cb.unwrap_or(std::ptr::null_mut())),   // LRI_PROGRESSCB
        7 => std::ptr::write_unaligned(out, h.user_data),                                 // LRI_PROGRESSDATA
        21 => std::ptr::write_unaligned(out, h.hmfcb.unwrap_or(std::ptr::null_mut())),    // LRI_HMFCB
        15 => {
            // LRI_VARSUB: borrowed pointer to the internal urlvars (built
            // as a fresh list each call; leaked intentionally, matching the
            // "do not free" contract loosely)
            let vars = h.urlvars.clone().unwrap_or_default();
            let mut list = glib_ffi::GsListBuilder::default();
            unsafe {
                for v in vars {
                    let lv = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrVar>())
                        as *mut crate::targets::LrVar;
                    (*lv).var = glib_ffi::g_strdup(
                        std::ffi::CString::new(v.var).unwrap_or_default().as_ptr(),
                    );
                    (*lv).val = glib_ffi::g_strdup(
                        std::ffi::CString::new(v.val).unwrap_or_default().as_ptr(),
                    );
                    list.push(lv.cast());
                }
            }
            std::ptr::write_unaligned(out, list.finish().cast());
        }
        39 => {
            // LRI_YUMSLIST: same treatment
            let vars = h.yumslist.clone().unwrap_or_default();
            let mut list = glib_ffi::GsListBuilder::default();
            unsafe {
                for v in vars {
                    let lv = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrVar>())
                        as *mut crate::targets::LrVar;
                    (*lv).var = glib_ffi::g_strdup(
                        std::ffi::CString::new(v.var).unwrap_or_default().as_ptr(),
                    );
                    (*lv).val = glib_ffi::g_strdup(
                        std::ffi::CString::new(v.val).unwrap_or_default().as_ptr(),
                    );
                    list.push(lv.cast());
                }
            }
            std::ptr::write_unaligned(out, list.finish().cast());
        }
        _ => getinfo_fail!(err),
    }
    1
}

// ---------------------------------------------------------------------------
// perform / network_wait / prepare_internal_mirrorlist
// ---------------------------------------------------------------------------

/// Download or locate the repository the handle describes, and fill
/// `result`.
#[no_mangle]
pub unsafe extern "C" fn lr_handle_perform(
    handle: *mut LrHandle,
    result: *mut crate::targets::LrResultState,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    if std::env::var_os("LR_DEBUG_FFI").is_some() {
        let state = unsafe { handle_state(handle) };
        let mirrors = state
            .map(|s| s.borrow().internal_mirrorlist.len())
            .unwrap_or(usize::MAX);
        eprintln!("TRACE perform: handle={:p} mirrors={}", handle, mirrors);
    }
    let domain = rcodes_ffi::lr_yum_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        if result.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result argument passed"));
        }
        let (update, fetchmirrors) = {
            let handle = state.borrow();
            (handle.update, handle.fetchmirrors)
        };
        let mut core_result = unsafe { (*result).take_core_result() };
        let already_used = core_result.repo.is_some() || core_result.repomd.is_some();
        let outcome = yum::perform(&state, &mut core_result);

        let rstate = unsafe { &mut *result };
        if fetchmirrors
            || (!update && already_used)
            || matches!(&outcome, Err(e) if e.code == LrRc::IncompleteResult)
        {
            // Mirror-only performs and freshness rejections do not modify
            // the result. Keep any C pointers already handed out.
            rstate.core = core_result;
        } else {
            // An update or a fresh perform may have changed the result even
            // on failure. Publish that state, but invalidate previous views.
            rstate.store_core_result(core_result);
        }
        outcome
    })
}

/// Wait up to `seconds` for the network to come up. Running out of time is
/// not an error. `cancellable` is ignored.
#[no_mangle]
#[allow(unused_variables)]
pub unsafe extern "C" fn lr_handle_network_wait(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    seconds: u32,
    cancellable: *mut crate::glib_ffi::GCancellable,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_handle_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        let base = {
            let h = state.borrow();
            h.metalinkurl
                .clone()
                .or(h.mirrorlisturl.clone())
                .or_else(|| h.urls.as_ref().and_then(|u| u.first().cloned()))
        };
        let base = match base {
            Some(b) => b,
            None => return Err(LrError::new(LrRc::BadFuncArg, "No URL specified")),
        };
        // file:// is always "connected"
        if base.starts_with("file:") {
            return Ok(());
        }
        // Poll the default GNetworkMonitor until available or the deadline
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds as u64);
        loop {
            unsafe {
                let monitor = glib_ffi::g_network_monitor_get_default();
                if glib_ffi::g_network_monitor_get_network_available(monitor) != 0 {
                    return Ok(());
                }
            }
            if std::time::Instant::now() >= deadline {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_handle_prepare_internal_mirrorlist(
    handle: *mut LrHandle,
    usefastestmirror: glib_ffi::gboolean,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_handle_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        yum::prepare_internal_mirrorlist(&state, usefastestmirror != 0)
    })
}

// ---------------------------------------------------------------------------
// result.h
// ---------------------------------------------------------------------------

/// Create an empty result.
#[no_mangle]
pub unsafe extern "C" fn lr_result_init() -> *mut crate::targets::LrResultState {
    Box::into_raw(Box::new(crate::targets::LrResultState::new()))
}

/// Empty a result.
#[no_mangle]
pub unsafe extern "C" fn lr_result_clear(result: *mut crate::targets::LrResultState) {
    if result.is_null() {
        return;
    }
    unsafe {
        (*result).clear();
    }
}

/// Free a result and everything obtained from it.
#[no_mangle]
pub unsafe extern "C" fn lr_result_free(result: *mut crate::targets::LrResultState) {
    if result.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(result));
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_result_getinfo_repo(
    result: *mut crate::targets::LrResultState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut LrYumRepo,
) -> glib_ffi::gboolean {
    let _ = option; // LRR_YUM_REPO / LRR_RPMMD_REPO
    let domain = rcodes_ffi::lr_result_error_quark();
    guard_bool(err, domain, || {
        if result.is_null() || out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result specified"));
        }
        let rstate = unsafe { &mut *result };
        unsafe { std::ptr::write_unaligned(out, rstate.ensure_repo_view()) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_result_getinfo_repomd(
    result: *mut crate::targets::LrResultState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut LrYumRepoMd,
) -> glib_ffi::gboolean {
    let _ = option; // LRR_YUM_REPOMD / LRR_RPMMD_REPOMD
    let domain = rcodes_ffi::lr_result_error_quark();
    guard_bool(err, domain, || {
        if result.is_null() || out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result specified"));
        }
        let rstate = unsafe { &mut *result };
        unsafe { std::ptr::write_unaligned(out, rstate.ensure_repomd_view()) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_result_getinfo_timestamp(
    result: *mut crate::targets::LrResultState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut i64,
) -> glib_ffi::gboolean {
    let _ = option; // LRR_YUM_TIMESTAMP
    let domain = rcodes_ffi::lr_result_error_quark();
    guard_bool(err, domain, || {
        if result.is_null() || out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result specified"));
        }
        let rstate = unsafe { &*result };
        match &rstate.core.repomd {
            Some(repomd) => {
                std::ptr::write_unaligned(out, repomd.highest_timestamp()?);
                Ok(())
            }
            None => {
                std::ptr::write_unaligned(out, 0);
                Err(LrError::new(
                    LrRc::Repomd,
                    "No repomd data available - cannot get a timestamp",
                ))
            }
        }
    })
}

// ---------------------------------------------------------------------------
// yum.h helpers exposed to tests
// ---------------------------------------------------------------------------

/// Create an empty repository description.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repo_init() -> *mut LrYumRepo {
    Box::into_raw(Box::new(LrYumRepo {
        paths: std::ptr::null_mut(),
        repomd: std::ptr::null_mut(),
        url: std::ptr::null_mut(),
        destdir: std::ptr::null_mut(),
        signature: std::ptr::null_mut(),
        mirrorlist: std::ptr::null_mut(),
        metalink: std::ptr::null_mut(),
        use_zchunk: 0,
    }))
}

/// Free a repository description.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repo_free(repo: *mut LrYumRepo) {
    if repo.is_null() {
        return;
    }
    unsafe {
        // Free the paths list nodes (strings are chunk-owned)
        glib_ffi::g_slist_free_full((*repo).paths, Some(free_repo_path_node));
        glib_ffi::g_free((*repo).repomd as *mut c_void);
        glib_ffi::g_free((*repo).url as *mut c_void);
        glib_ffi::g_free((*repo).destdir as *mut c_void);
        glib_ffi::g_free((*repo).signature as *mut c_void);
        glib_ffi::g_free((*repo).mirrorlist as *mut c_void);
        glib_ffi::g_free((*repo).metalink as *mut c_void);
        drop(Box::from_raw(repo));
    }
}

unsafe extern "C" fn free_repo_path_node(p: *mut c_void) {
    unsafe {
        let rp = p as *mut LrYumRepoPath;
        if !rp.is_null() {
            glib_ffi::g_free((*rp).type_ as *mut c_void);
            glib_ffi::g_free((*rp).path as *mut c_void);
            glib_ffi::g_free(rp as *mut c_void);
        }
    }
}

/// Path of the file of a metadata type, or NULL. A type downloaded as
/// zchunk is found under its plain name.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repo_path(
    repo: *mut LrYumRepo,
    type_: *const c_char,
) -> *const c_char {
    if repo.is_null() {
        return std::ptr::null();
    }
    let find = |wanted: &str| unsafe {
        glib_ffi::gslist_iter((*repo).paths)
            .map(|data| data as *mut LrYumRepoPath)
            .find(|&rp| !rp.is_null() && cstr((*rp).type_) == wanted)
            .map(|rp| (*rp).path as *const c_char)
    };
    let type_s = cstr(type_);
    // A zchunk repository answers for "X" with "X_zck" when it has one.
    if unsafe { (*repo).use_zchunk } != 0 {
        if let Some(path) = find(&format!("{type_s}_zck")) {
            return path;
        }
    }
    find(&type_s).unwrap_or(std::ptr::null())
}

/// Create the repodata directory in the destination of a handle.
#[no_mangle]
pub unsafe extern "C" fn lr_prepare_repodata_dir(
    handle: *mut LrHandle,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_yum_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        let h = state.borrow();
        yum::prepare_repodata_dir(&h).map(|_| ())
    })
}

/// Store the mirrorlist of a handle in its destination.
#[no_mangle]
pub unsafe extern "C" fn lr_store_mirrorlist_files(
    handle: *mut LrHandle,
    repo: *mut LrYumRepo,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_yum_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        if repo.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No repo specified"));
        }
        // Operate on a temporary core YumRepo view, then copy back the
        // mirrorlist field.
        let mut view = core_yum_repo_of(repo);
        let h = state.borrow();
        yum::store_mirrorlist_files(&h, &mut view)?;
        if let Some(m) = view.mirrorlist {
            unsafe {
                glib_ffi::g_free((*repo).mirrorlist as *mut c_void);
                (*repo).mirrorlist = glib_ffi::g_strdup(
                    std::ffi::CString::new(m).unwrap_or_default().as_ptr(),
                );
            }
        }
        Ok(())
    })
}

/// Store the metalink of a handle in its destination.
#[no_mangle]
pub unsafe extern "C" fn lr_copy_metalink_content(
    handle: *mut LrHandle,
    repo: *mut LrYumRepo,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_yum_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        if repo.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No repo specified"));
        }
        let mut view = core_yum_repo_of(repo);
        let h = state.borrow();
        yum::copy_metalink_content(&h, &mut view)?;
        if let Some(m) = view.metalink {
            unsafe {
                glib_ffi::g_free((*repo).metalink as *mut c_void);
                (*repo).metalink = glib_ffi::g_strdup(
                    std::ffi::CString::new(m).unwrap_or_default().as_ptr(),
                );
            }
        }
        Ok(())
    })
}

pub unsafe fn core_yum_repo_of(repo: *mut LrYumRepo) -> yum::YumRepo {
    let mut view = yum::YumRepo::default();
    if repo.is_null() {
        return view;
    }
    unsafe {
        view.repomd = cstr_opt((*repo).repomd);
        view.url = cstr_opt((*repo).url);
        view.destdir = cstr_opt((*repo).destdir);
        view.signature = cstr_opt((*repo).signature);
        view.mirrorlist = cstr_opt((*repo).mirrorlist);
        view.metalink = cstr_opt((*repo).metalink);
        view.use_zchunk = (*repo).use_zchunk != 0;
        for data in glib_ffi::gslist_iter((*repo).paths) {
            if let Some(rp) = (data as *mut LrYumRepoPath).as_ref() {
                view.update_path(&cstr((*rp).type_), &cstr((*rp).path));
            }
        }
    }
    view
}

#[cfg(test)]
mod result_tests {
    use super::*;
    use crate::misc_ffi::lr_yum_repomd_get_age;
    use crate::targets::LrResultState;
    use librepo_core::handle::{lro, repotype};
    use std::ffi::CString;
    use std::ptr::{null, null_mut};

    struct Fixture {
        dir: tempfile::TempDir,
        handle: *mut LrHandle,
        result: *mut LrResultState,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir(dir.path().join("repodata")).unwrap();
            std::fs::write(
                dir.path().join("repodata/repomd.xml"),
                r#"
                <repomd xmlns="http://linux.duke.edu/metadata/repo">
                    <revision>test revision</revision>
                    <tags><repo>first</repo><repo>second</repo><content>test</content>
                      <distro cpeid="cpe:/o:test">Test OS</distro></tags>
                    <data type="primary"><location href="repodata/primary"/>
                      <timestamp>12</timestamp><size>1</size></data>
                    <data type="other"><location href="repodata/other"/>
                      <timestamp>42</timestamp><size>1</size></data>
                </repomd>"#,
            )
            .unwrap();
            for name in ["primary", "other"] {
                std::fs::write(dir.path().join("repodata").join(name), b"x").unwrap();
            }
            unsafe {
                let handle = lr_handle_init();
                assert!(!handle.is_null());
                let fixture = Self {
                    dir,
                    handle,
                    result: lr_result_init(),
                };
                fixture.set_long(lro::LOCAL, 1);
                fixture.set_long(lro::REPOTYPE, repotype::YUMREPO);
                let url = CString::new(format!("file://{}", fixture.dir.path().display())).unwrap();
                let urls = [url.as_ptr(), null()];
                assert_eq!(
                    rust_lr_handle_setopt_strv(handle, null_mut(), lro::URLS, urls.as_ptr()),
                    1
                );
                fixture
            }
        }

        fn set_long(&self, option: c_int, value: i64) {
            assert_eq!(
                unsafe { rust_lr_handle_setopt_long(self.handle, null_mut(), option, value as _) },
                1
            );
        }

        fn perform(&self, expected_error: Option<LrRc>) {
            let mut err = null_mut();
            let ok = unsafe { lr_handle_perform(self.handle, self.result, &mut err) };
            if err.is_null() {
                assert_eq!(expected_error, None);
                assert_eq!(ok, 1);
            } else {
                let code = unsafe { (*err).code };
                let message = unsafe { cstr((*err).message) };
                unsafe { glib_ffi::g_error_free(err) };
                assert_eq!(Some(code), expected_error.map(LrRc::code), "{message}");
                assert_eq!(ok, 0);
            }
        }

        fn views(&self) -> (bool, bool, bool) {
            unsafe { (*self.result).materialized() }
        }

        fn repo(&self, option: c_int) -> *mut LrYumRepo {
            let mut out = std::ptr::dangling_mut();
            assert_eq!(
                unsafe { rust_lr_result_getinfo_repo(self.result, null_mut(), option, &mut out) },
                1
            );
            out
        }

        fn repomd(&self, option: c_int) -> *mut LrYumRepoMd {
            let mut out = std::ptr::dangling_mut();
            assert_eq!(
                unsafe { rust_lr_result_getinfo_repomd(self.result, null_mut(), option, &mut out) },
                1
            );
            out
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            unsafe {
                lr_result_free(self.result);
                lr_handle_free(self.handle);
            }
        }
    }

    // Values of the LrResultInfoOption aliases in result.h.
    const YUM_REPO: c_int = 0;
    const YUM_REPOMD: c_int = 1;
    const RPMMD_REPO: c_int = 3;
    const RPMMD_REPOMD: c_int = 4;
    const EMPTY: (bool, bool, bool) = (false, false, false);

    #[test]
    fn lazy_result_views_are_independent_ordered_and_stable() {
        for order in [
            &[][..],
            &[YUM_REPO],
            &[YUM_REPOMD],
            &[YUM_REPO, YUM_REPOMD],
            &[YUM_REPOMD, YUM_REPO],
        ] {
            let fixture = Fixture::new();
            assert!(fixture.repo(YUM_REPO).is_null());
            assert!(fixture.repomd(YUM_REPOMD).is_null());
            assert_eq!(fixture.views(), EMPTY);
            fixture.perform(None);
            // Make the repomd age distinguishable from the destdir fallback.
            let original = fixture.dir.path().join("repodata/repomd.xml");
            let renamed = original.with_file_name("actual.xml");
            std::fs::rename(original, &renamed).unwrap();
            unsafe {
                (*fixture.result).core.repo.as_mut().unwrap().repomd =
                    Some(renamed.to_str().unwrap().to_owned())
            };
            std::fs::File::open(&renamed)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH)
                .unwrap();
            let age = unsafe { lr_yum_repomd_get_age(fixture.result) };
            assert!(age > 1_000_000_000.0);
            let mut timestamp = 0;
            assert_eq!(
                unsafe {
                    rust_lr_result_getinfo_timestamp(fixture.result, null_mut(), 5, &mut timestamp)
                },
                1
            );
            assert_eq!(timestamp, 42);
            assert_eq!(fixture.views(), EMPTY);

            let (mut repo, mut md) = (null_mut(), null_mut());
            for &option in order {
                if option == YUM_REPO {
                    repo = fixture.repo(option);
                    assert!(!repo.is_null());
                } else {
                    md = fixture.repomd(option);
                    assert!(!md.is_null());
                }
                assert_eq!(fixture.views(), (!repo.is_null(), !md.is_null(), true));
            }
            unsafe {
                if !repo.is_null() {
                    assert_eq!(fixture.repo(RPMMD_REPO), repo);
                    assert_eq!(cstr((*repo).repomd), renamed.to_str().unwrap());
                    let paths = (*repo).paths;
                    assert_eq!(
                        cstr((*(*paths).data.cast::<LrYumRepoPath>()).type_),
                        "primary"
                    );
                    assert_eq!(
                        cstr((*(*(*paths).next).data.cast::<LrYumRepoPath>()).type_),
                        "other"
                    );
                    assert!((*(*paths).next).next.is_null());
                }
                if !md.is_null() {
                    assert_eq!(fixture.repomd(RPMMD_REPOMD), md);
                    assert_eq!(cstr((*md).revision), "test revision");
                    let tags = (*md).repo_tags;
                    assert_eq!(cstr((*tags).data.cast()), "first");
                    assert_eq!(cstr((*(*tags).next).data.cast()), "second");
                    assert_eq!(
                        cstr(
                            (*(*(*md).distro_tags)
                                .data
                                .cast::<crate::targets::LrYumDistroTag>())
                            .cpeid
                        ),
                        "cpe:/o:test"
                    );
                    let records = (*md).records;
                    let first = &*(*records).data.cast::<crate::targets::LrYumRepoMdRecord>();
                    let second = &*(*(*records).next)
                        .data
                        .cast::<crate::targets::LrYumRepoMdRecord>();
                    assert_eq!(cstr(first.type_), "primary");
                    assert_eq!(cstr(second.type_), "other");
                    assert_eq!(second.timestamp, 42);
                    assert_ne!(first.chunk, (*md).chunk);
                    assert_ne!(first.chunk, second.chunk);
                }
                assert!((lr_yum_repomd_get_age(fixture.result) - age).abs() < 5.0);
                std::fs::remove_file(renamed).unwrap();
                assert_eq!(lr_yum_repomd_get_age(fixture.result), -1.0);
                if !order.is_empty() {
                    lr_result_clear(fixture.result);
                    lr_result_clear(fixture.result);
                    assert_eq!(fixture.views(), EMPTY);
                    assert_eq!(lr_yum_repomd_get_age(fixture.result), -1.0);
                }
            }
        }
    }

    #[test]
    fn an_empty_yumdlist_differs_from_none() {
        let fixture = Fixture::new();
        let empty = [null::<c_char>()];
        for (list, is_set) in [(null(), false), (empty.as_ptr(), true)] {
            unsafe {
                assert_eq!(rust_lr_handle_setopt_strv(fixture.handle, null_mut(), lro::YUMDLIST, list), 1);
                let mut out: *mut *mut c_char = null_mut();
                assert_eq!(rust_lr_handle_getinfo_strv(fixture.handle, null_mut(), 11, &mut out), 1);
                assert_eq!(!out.is_null(), is_set);
                if is_set {
                    assert!((*out).is_null());
                    glib_ffi::g_strfreev(out);
                }
            }
        }
    }

    #[test]
    fn result_perform_reuse_update_failure_and_clear() {
        let fixture = Fixture::new();
        fixture.set_long(lro::UPDATE, 1);
        fixture.perform(Some(LrRc::IncompleteResult));
        assert_eq!(fixture.views(), EMPTY);
        fixture.set_long(lro::UPDATE, 0);

        let primary = [c"primary".as_ptr(), null()];
        unsafe {
            assert_eq!(
                rust_lr_handle_setopt_strv(
                    fixture.handle,
                    null_mut(),
                    lro::YUMDLIST,
                    primary.as_ptr()
                ),
                1
            );
        }
        fixture.perform(None);
        let repo = fixture.repo(YUM_REPO);
        let md = fixture.repomd(YUM_REPOMD);
        assert!(unsafe { lr_yum_repo_path(repo, c"other".as_ptr()) }.is_null());
        fixture.perform(Some(LrRc::AlreadyUsedResult));
        assert_eq!(fixture.repo(YUM_REPO), repo);
        assert_eq!(fixture.repomd(YUM_REPOMD), md);
        fixture.set_long(lro::FETCHMIRRORS, 1);
        fixture.perform(None);
        assert_eq!(fixture.repo(YUM_REPO), repo);
        assert_eq!(fixture.repomd(YUM_REPOMD), md);
        fixture.set_long(lro::FETCHMIRRORS, 0);

        fixture.set_long(lro::UPDATE, 1);
        unsafe {
            assert_eq!(
                rust_lr_handle_setopt_strv(fixture.handle, null_mut(), lro::YUMDLIST, null()),
                1
            );
        }
        std::fs::remove_file(fixture.dir.path().join("repodata/other")).unwrap();
        fixture.perform(Some(LrRc::IncompleteRepo));
        assert_eq!(fixture.views(), EMPTY);
        let repo = fixture.repo(YUM_REPO);
        assert!(!unsafe { lr_yum_repo_path(repo, c"primary".as_ptr()) }.is_null());
        assert!(unsafe { lr_yum_repo_path(repo, c"other".as_ptr()) }.is_null());
        std::fs::write(fixture.dir.path().join("repodata/other"), b"x").unwrap();
        fixture.perform(None);
        assert_eq!(fixture.views(), EMPTY);
        let repo = fixture.repo(YUM_REPO);
        assert!(!unsafe { lr_yum_repo_path(repo, c"primary".as_ptr()) }.is_null());
        assert!(!unsafe { lr_yum_repo_path(repo, c"other".as_ptr()) }.is_null());

        unsafe { lr_result_clear(fixture.result) };
        assert!(fixture.repo(YUM_REPO).is_null());
        assert!(fixture.repomd(YUM_REPOMD).is_null());
        fixture.perform(Some(LrRc::IncompleteResult));
        fixture.set_long(lro::UPDATE, 0);
        std::fs::remove_file(fixture.dir.path().join("repodata/repomd.xml")).unwrap();
        fixture.perform(Some(LrRc::Io));
        assert_eq!(fixture.views(), EMPTY);
        assert!(!fixture.repo(YUM_REPO).is_null());
        assert!(!fixture.repomd(YUM_REPOMD).is_null());
        fixture.perform(Some(LrRc::AlreadyUsedResult));
    }
}

#[cfg(test)]
mod repo_path_tests {
    use super::*;

    unsafe fn repo_with(paths: &[(&std::ffi::CStr, &std::ffi::CStr)], use_zchunk: bool) -> *mut LrYumRepo {
        unsafe {
            let repo = lr_yum_repo_init();
            for (type_, path) in paths {
                let rp = glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoPath>()) as *mut LrYumRepoPath;
                (*rp).type_ = glib_ffi::g_strdup(type_.as_ptr());
                (*rp).path = glib_ffi::g_strdup(path.as_ptr());
                (*repo).paths = glib_ffi::g_slist_append((*repo).paths, rp.cast());
            }
            (*repo).use_zchunk = i32::from(use_zchunk);
            repo
        }
    }

    #[test]
    fn zchunk_repositories_answer_with_zck_paths() {
        unsafe {
            let paths = [(c"primary", c"/r/primary.xml.gz"), (c"primary_zck", c"/r/primary.xml.zck"), (c"other", c"/r/other.xml.gz")];
            let zck = repo_with(&paths, true);
            assert_eq!(cstr(lr_yum_repo_path(zck, c"primary".as_ptr())), "/r/primary.xml.zck");
            assert_eq!(cstr(lr_yum_repo_path(zck, c"primary_zck".as_ptr())), "/r/primary.xml.zck");
            assert_eq!(cstr(lr_yum_repo_path(zck, c"other".as_ptr())), "/r/other.xml.gz");
            assert!(lr_yum_repo_path(zck, c"filelists".as_ptr()).is_null());
            lr_yum_repo_free(zck);

            let plain = repo_with(&paths, false);
            assert_eq!(cstr(lr_yum_repo_path(plain, c"primary".as_ptr())), "/r/primary.xml.gz");
            lr_yum_repo_free(plain);
        }
    }
}
