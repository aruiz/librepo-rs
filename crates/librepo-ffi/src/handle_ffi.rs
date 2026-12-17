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

use librepo_core::checksum::LrError;
use librepo_core::handle::{CbReturn, Handle, OptValue};
use librepo_core::rcodes::{self, LrRc};
use librepo_core::yum;

use crate::error::{guard_bool, cstr, cstr_opt, guard, strv_to_vec, vec_to_strv};
use crate::glib_ffi::{self, GError, GSList};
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
    unsafe { glib_ffi::quark(rcodes::quarks::HANDLE) }
}

// ---------------------------------------------------------------------------
// handle lifecycle
// ---------------------------------------------------------------------------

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
        24 => h.ipresolve,                             // LRI_IPRESOLVE
        25 => h.allowed_mirror_failures,               // LRI_ALLOWEDMIRRORFAILURES
        26 => h.adaptivemirrorsorting,                 // LRI_ADAPTIVEMIRRORSORTING
        30 => h.offline as i64,                        // LRI_OFFLINE
        34 => h.lowspeedtime,                          // LRI_LOWSPEEDTIME
        35 => h.lowspeedlimit,                         // LRI_LOWSPEEDLIMIT
        36 => h.httpauthmethods,                       // LRI_HTTPAUTHMETHODS
        37 => h.proxyauthmethods,                      // LRI_PROXYAUTHMETHODS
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
    let v: Option<Vec<String>> = match option {
        1 => h.urls.clone(),        // LRI_URLS (malloced copy)
        11 => h.yumdlist.clone(),   // LRI_YUMDLIST
        12 => h.yumblist.clone(),   // LRI_YUMBLIST
        29 => h.httpheader.clone(), // LRI_HTTPHEADER
        _ => getinfo_fail!(err),
    };
    *out = match v {
        Some(v) if !v.is_empty() => unsafe { vec_to_strv(&v) },
        Some(_) => std::ptr::null_mut(),
        None => std::ptr::null_mut(),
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
    let mut urls: Vec<String> = Vec::new();
    for m in &h.mirrorlist_mirrors {
        urls.push(m.url.clone());
    }
    for m in &h.metalink_mirrors {
        urls.push(m.url.clone());
    }
    std::ptr::write_unaligned(
        out,
        if urls.is_empty() {
            std::ptr::null_mut()
        } else {
            unsafe { vec_to_strv(&urls) }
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
        view.filename = glib_ffi::g_strdup(
            std::ffi::CString::new(ml.filename.clone()).unwrap_or_default().as_ptr(),
        );
        let mut hashes: *mut GSList = std::ptr::null_mut();
        for h in &ml.hashes {
            let ch = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrMetalinkHash>())
                as *mut crate::targets::LrMetalinkHash;
            (*ch).type_ = glib_ffi::g_strdup(
                std::ffi::CString::new(h.type_.clone()).unwrap_or_default().as_ptr(),
            );
            (*ch).value = glib_ffi::g_strdup(
                std::ffi::CString::new(h.value.clone()).unwrap_or_default().as_ptr(),
            );
            hashes = glib_ffi::g_slist_append(hashes, ch as *mut c_void);
        }
        view.hashes = hashes;
        let mut urls: *mut GSList = std::ptr::null_mut();
        for u in &ml.urls {
            let cu = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrMetalinkUrl>())
                as *mut crate::targets::LrMetalinkUrl;
            (*cu).protocol = glib_ffi::g_strdup(
                std::ffi::CString::new(u.protocol.clone()).unwrap_or_default().as_ptr(),
            );
            (*cu).type_ = glib_ffi::g_strdup(
                std::ffi::CString::new(u.type_.clone()).unwrap_or_default().as_ptr(),
            );
            (*cu).location = glib_ffi::g_strdup(
                std::ffi::CString::new(u.location.clone()).unwrap_or_default().as_ptr(),
            );
            (*cu).preference = u.preference;
            (*cu).url = glib_ffi::g_strdup(
                std::ffi::CString::new(u.url.clone()).unwrap_or_default().as_ptr(),
            );
            urls = glib_ffi::g_slist_append(urls, cu as *mut c_void);
        }
        view.urls = urls;
        let mut alternates: *mut GSList = std::ptr::null_mut();
        for a in &ml.alternates {
            let ca = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrMetalinkAlternate>())
                as *mut crate::targets::LrMetalinkAlternate;
            (*ca).timestamp = a.timestamp;
            (*ca).size = a.size;
            let mut ahashes: *mut GSList = std::ptr::null_mut();
            for h in &a.hashes {
                let ch = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::LrMetalinkHash>())
                    as *mut crate::targets::LrMetalinkHash;
                (*ch).type_ = glib_ffi::g_strdup(
                    std::ffi::CString::new(h.type_.clone()).unwrap_or_default().as_ptr(),
                );
                (*ch).value = glib_ffi::g_strdup(
                    std::ffi::CString::new(h.value.clone()).unwrap_or_default().as_ptr(),
                );
                ahashes = glib_ffi::g_slist_append(ahashes, ch as *mut c_void);
            }
            (*ca).hashes = ahashes;
            alternates = glib_ffi::g_slist_append(alternates, ca as *mut c_void);
        }
        view.alternates = alternates;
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
            let mut list: *mut GSList = std::ptr::null_mut();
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
                    list = glib_ffi::g_slist_append(list, lv as *mut c_void);
                }
            }
            std::ptr::write_unaligned(out, list as *mut c_void);
        }
        39 => {
            // LRI_YUMSLIST: same treatment
            let vars = h.yumslist.clone().unwrap_or_default();
            let mut list: *mut GSList = std::ptr::null_mut();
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
                    list = glib_ffi::g_slist_append(list, lv as *mut c_void);
                }
            }
            std::ptr::write_unaligned(out, list as *mut c_void);
        }
        _ => getinfo_fail!(err),
    }
    1
}

// ---------------------------------------------------------------------------
// perform / network_wait / prepare_internal_mirrorlist
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn lr_handle_perform(
    handle: *mut LrHandle,
    result: *mut crate::targets::LrResultState,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    if std::env::var_os("LR_DEBUG_FFI").is_some() {
        let state = unsafe { handle_state(handle) };
        let mirrors = state.map(|s| s.borrow().internal_mirrorlist.len()).unwrap_or(usize::MAX);
        eprintln!("TRACE perform: handle={:p} mirrors={}", handle, mirrors);
    }
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::YUM) };
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        if result.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result argument passed"));
        }
        let rstate = unsafe { &mut *result };

        // Run the core perform against the core result view
        let mut core_result = rstate.take_core_result();
        yum::perform(&state, &mut core_result)?;

        // Rebuild the C views for getinfo
        rstate.store_core_result(core_result);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_handle_network_wait(
    handle: *mut LrHandle,
    err: *mut *mut GError,
    seconds: u32,
    _cancellable: *mut crate::glib_ffi::GCancellable,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::HANDLE) };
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
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::HANDLE) };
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

#[no_mangle]
pub unsafe extern "C" fn lr_result_init() -> *mut crate::targets::LrResultState {
    Box::into_raw(Box::new(crate::targets::LrResultState::new()))
}

#[no_mangle]
pub unsafe extern "C" fn lr_result_clear(result: *mut crate::targets::LrResultState) {
    if result.is_null() {
        return;
    }
    unsafe {
        (*result).clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_result_free(result: *mut crate::targets::LrResultState) {
    if result.is_null() {
        return;
    }
    unsafe {
        (*result).clear();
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
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::RESULT) };
    guard_bool(err, domain, || {
        if result.is_null() || out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result specified"));
        }
        let rstate = unsafe { &mut *result };
        std::ptr::write_unaligned(
            out,
            match rstate.c_repo.as_mut() {
                Some(repo) => &mut **repo as *mut LrYumRepo,
                None => std::ptr::null_mut(),
            },
        );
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
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::RESULT) };
    guard_bool(err, domain, || {
        if result.is_null() || out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result specified"));
        }
        let rstate = unsafe { &mut *result };
        std::ptr::write_unaligned(
            out,
            match rstate.c_repomd.as_mut() {
                Some(repomd) => &mut **repomd as *mut LrYumRepoMd,
                None => std::ptr::null_mut(),
            },
        );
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
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::RESULT) };
    guard_bool(err, domain, || {
        if result.is_null() || out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No result specified"));
        }
        let rstate = unsafe { &mut *result };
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

#[no_mangle]
pub unsafe extern "C" fn lr_yum_repo_path(
    repo: *mut LrYumRepo,
    type_: *const c_char,
) -> *const c_char {
    if repo.is_null() {
        return std::ptr::null();
    }
    let type_s = cstr(type_);
    unsafe {
        let mut cur = (*repo).paths;
        while !cur.is_null() {
            let rp = (*cur).data as *mut LrYumRepoPath;
            if !rp.is_null() && cstr((*rp).type_) == type_s {
                return (*rp).path;
            }
            cur = (*cur).next;
        }
    }
    std::ptr::null()
}

#[no_mangle]
pub unsafe extern "C" fn lr_prepare_repodata_dir(
    handle: *mut LrHandle,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::YUM) };
    guard_bool(err, domain, || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        let h = state.borrow();
        yum::prepare_repodata_dir(&h).map(|_| ())
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_store_mirrorlist_files(
    handle: *mut LrHandle,
    repo: *mut LrYumRepo,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::YUM) };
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

#[no_mangle]
pub unsafe extern "C" fn lr_copy_metalink_content(
    handle: *mut LrHandle,
    repo: *mut LrYumRepo,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = unsafe { glib_ffi::quark(rcodes::quarks::YUM) };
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
        let mut cur = (*repo).paths;
        while !cur.is_null() {
            let rp = (*cur).data as *mut LrYumRepoPath;
            if !rp.is_null() {
                view.update_path(&cstr((*rp).type_), &cstr((*rp).path));
            }
            cur = (*cur).next;
        }
    }
    view
}
