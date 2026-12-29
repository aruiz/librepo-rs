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

//! FFI for gpg.h, fastestmirror.h, repoconf.h and repoutil_yum.h.

use std::ffi::{c_char, c_int, c_void};
use std::os::unix::io::FromRawFd;

use librepo_core::rcodes::LrError;
use librepo_core::rcodes::LrRc;

use crate::error::{guard_bool, cstr, cstr_opt, guard, strdup_rust};
use crate::glib_ffi::{self, GError, GSList};
use crate::rcodes_ffi;
use crate::targets::{
    LrFastestMirror, LrGpgKey, LrGpgSubkey, LrHandle, LrYumRepoConfState, LrYumRepoConfsState,
};

// ---------------------------------------------------------------------------
// gpg.h
// ---------------------------------------------------------------------------

/// Verify the detached signature of an open file with the keys in
/// `home_dir`, or in the default gpg home if NULL.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_check_signature_fd(
    signature_fd: c_int,
    data_fd: c_int,
    home_dir: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_gpg_error_quark();
    guard_bool(err, domain, || {
        let sig = unsafe { std::fs::File::from_raw_fd(libc::dup(signature_fd)) };
        let data = unsafe { std::fs::File::from_raw_fd(libc::dup(data_fd)) };
        librepo_core::gpg::check_signature_fd(sig, data, cstr_opt(home_dir).as_deref())
    })
}

/// Verify the detached signature of a file.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_check_signature(
    signature_fn: *const c_char,
    data_fn: *const c_char,
    home_dir: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_gpg_error_quark();
    guard_bool(err, domain, || {
        librepo_core::gpg::check_signature(
            &cstr(signature_fn),
            &cstr(data_fn),
            cstr_opt(home_dir).as_deref(),
        )
    })
}

/// Import a key from memory.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_import_key_from_memory(
    key: *const c_char,
    key_len: usize,
    home_dir: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_gpg_error_quark();
    guard_bool(err, domain, || {
        let data = unsafe { std::slice::from_raw_parts(key as *const u8, key_len) };
        librepo_core::gpg::import_key_from_memory(data, cstr_opt(home_dir).as_deref())
    })
}

/// Import a key from an open file.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_import_key_from_fd(
    key_fd: c_int,
    home_dir: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_gpg_error_quark();
    guard_bool(err, domain, || {
        let file = unsafe { std::fs::File::from_raw_fd(libc::dup(key_fd)) };
        librepo_core::gpg::import_key_from_fd(file, cstr_opt(home_dir).as_deref())
    })
}

/// Import a key from a file.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_import_key(
    key_fn: *const c_char,
    home_dir: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_gpg_error_quark();
    guard_bool(err, domain, || {
        librepo_core::gpg::import_key(&cstr(key_fn), cstr_opt(home_dir).as_deref())
    })
}

/// List the keys in `home_dir`. With `export_keys`, also export them in
/// ASCII armor. Free with `lr_gpg_keys_free()`.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_list_keys(
    export_keys: glib_ffi::gboolean,
    home_dir: *const c_char,
    err: *mut *mut GError,
) -> *mut LrGpgKey {
    let domain = rcodes_ffi::lr_gpg_error_quark();
    guard(err, domain, || {
        let keys = librepo_core::gpg::list_keys(export_keys != 0, cstr_opt(home_dir).as_deref())?;
        if keys.is_empty() {
            return Ok(std::ptr::null_mut());
        }
        // Build a contiguous array of LrGpgKey with subkey arrays.
        // All child allocations use glib (g_malloc0/g_strdup) so that
        // lr_gpg_keys_free can uniformly g_free them.
        unsafe {
            let arr = glib_ffi::g_malloc0(std::mem::size_of::<LrGpgKey>() * keys.len().max(1))
                as *mut LrGpgKey;
            for (i, k) in keys.iter().enumerate() {
                let key = arr.add(i);
                (*key).has_next = ((i + 1) < keys.len()) as i32;
                let uids_arr = glib_ffi::g_malloc0(
                    std::mem::size_of::<*mut c_char>() * (k.userids.len() + 1),
                ) as *mut *mut c_char;
                for (j, u) in k.userids.iter().enumerate() {
                    *uids_arr.add(j) = strdup_rust(u);
                }
                *uids_arr.add(k.userids.len()) = std::ptr::null_mut();
                (*key).uids = uids_arr;

                let subs_arr = if k.subkeys.is_empty() {
                    std::ptr::null_mut()
                } else {
                    glib_ffi::g_malloc0(std::mem::size_of::<LrGpgSubkey>() * k.subkeys.len())
                        as *mut LrGpgSubkey
                };
                for (j, sk) in k.subkeys.iter().enumerate() {
                    let sub = subs_arr.add(j);
                    (*sub).has_next = ((j + 1) < k.subkeys.len()) as i32;
                    (*sub).id = strdup_rust(&sk.id);
                    (*sub).fingerprint = strdup_rust(&sk.fingerprint);
                    (*sub).timestamp = sk.timestamp;
                    (*sub).can_sign = sk.can_sign as i32;
                }
                (*key).subkeys = subs_arr;
                (*key).raw_key = match &k.raw_key {
                    Some(rk) => strdup_rust(rk),
                    None => std::ptr::null_mut(),
                };
            }
            Ok(arr)
        }
    })
}

/// The next key of a list, or NULL.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_key_get_next(key: *const LrGpgKey) -> *const LrGpgKey {
    if key.is_null() || (*key).has_next == 0 {
        return std::ptr::null();
    }
    unsafe { key.add(1) }
}

/// The user IDs of a key, ending with NULL.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_key_get_userids(key: *const LrGpgKey) -> *const *mut c_char {
    if key.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { (*key).uids }
}

/// The key in ASCII armor, or NULL if it was not exported.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_key_get_raw_key(key: *const LrGpgKey) -> *const c_char {
    if key.is_null() {
        return std::ptr::null();
    }
    unsafe { (*key).raw_key }
}

/// The subkeys of a key, the primary key first.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_key_get_subkeys(key: *const LrGpgKey) -> *const LrGpgSubkey {
    if key.is_null() {
        return std::ptr::null();
    }
    unsafe { (*key).subkeys }
}

/// Free a NULL-terminated array of individually g_malloc'ed strings, then
/// the array itself.
unsafe fn free_cstr_array(arr: *mut *mut c_char) {
    unsafe {
        let mut p = arr;
        while !(*p).is_null() {
            glib_ffi::g_free(*p as *mut c_void);
            p = p.add(1);
        }
        glib_ffi::g_free(arr as *mut c_void);
    }
}

/// Free the per-subkey strings of a has_next-terminated subkey array, then
/// the array itself: the subkey structs form ONE allocation.
unsafe fn free_gpg_subkey_array(arr: *mut LrGpgSubkey) {
    unsafe {
        let mut s = arr;
        loop {
            glib_ffi::g_free((*s).id as *mut c_void);
            glib_ffi::g_free((*s).fingerprint as *mut c_void);
            if (*s).has_next == 0 {
                break;
            }
            s = s.add(1);
        }
        glib_ffi::g_free(arr as *mut c_void);
    }
}

/// Free a list of keys.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_keys_free(key_array: *mut LrGpgKey) {
    if key_array.is_null() {
        return;
    }
    unsafe {
        // Walk the contiguous array
        let mut cur = key_array;
        loop {
            let k = &mut *cur;
            if !k.uids.is_null() {
                free_cstr_array(k.uids);
            }
            if !k.subkeys.is_null() {
                free_gpg_subkey_array(k.subkeys);
            }
            if !k.raw_key.is_null() {
                glib_ffi::g_free(k.raw_key as *mut c_void);
            }
            if k.has_next == 0 {
                break;
            }
            cur = cur.add(1);
        }
        // Free the array itself (glib-allocated)
        glib_ffi::g_free(key_array as *mut c_void);
    }
}

/// The next subkey of a list, or NULL.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_subkey_get_next(subkey: *const LrGpgSubkey) -> *const LrGpgSubkey {
    if subkey.is_null() || (*subkey).has_next == 0 {
        return std::ptr::null();
    }
    unsafe { subkey.add(1) }
}

/// The ID of a subkey.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_subkey_get_id(subkey: *const LrGpgSubkey) -> *const c_char {
    if subkey.is_null() {
        return std::ptr::null();
    }
    unsafe { (*subkey).id }
}

/// The fingerprint of a subkey.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_subkey_get_fingerprint(subkey: *const LrGpgSubkey) -> *const c_char {
    if subkey.is_null() {
        return std::ptr::null();
    }
    unsafe { (*subkey).fingerprint }
}

/// When a subkey was created, as a Unix time.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_subkey_get_timestamp(subkey: *const LrGpgSubkey) -> std::ffi::c_long {
    if subkey.is_null() {
        return -1;
    }
    unsafe { (*subkey).timestamp }
}

/// Whether a subkey can sign.
#[no_mangle]
pub unsafe extern "C" fn lr_gpg_subkey_get_can_sign(subkey: *const LrGpgSubkey) -> glib_ffi::gboolean {
    if subkey.is_null() {
        return 0;
    }
    unsafe { (*subkey).can_sign }
}

// ---------------------------------------------------------------------------
// fastestmirror.h
// ---------------------------------------------------------------------------

/// Free an entry.
#[no_mangle]
pub unsafe extern "C" fn lr_lrfastestmirror_free(mirror: *mut LrFastestMirror) {
    if mirror.is_null() {
        return;
    }
    unsafe {
        drop(Box::from_raw(mirror));
    }
}

unsafe fn fm_cb_wrap(
    handle: *mut LrHandle,
) -> Option<Box<dyn FnMut(librepo_core::fastestmirror::FmStage, librepo_core::fastestmirror::FmStageData)>> {
    if handle.is_null() {
        return None;
    }
    let state = (*handle).state as *mut crate::handle_ffi::HandleState;
    if state.is_null() {
        return None;
    }
    let (cb, data) = unsafe {
        let h = (*state).borrow();
        (h.fastestmirrorcb, h.fastestmirrordata)
    };
    let cb = cb? as usize;
    let data = data as usize;
    Some(Box::new(move |stage, payload| {
        let ptr = match payload {
            librepo_core::fastestmirror::FmStageData::None => std::ptr::null_mut(),
            librepo_core::fastestmirror::FmStageData::Str(s) => {
                crate::error::static_cstr(s) as *mut c_void
            }
            librepo_core::fastestmirror::FmStageData::Count(c) => {
                Box::into_raw(Box::new(c as i64)) as *mut c_void
            }
        };
        let f: unsafe extern "C" fn(*mut c_void, i32, *mut c_void) =
            unsafe { std::mem::transmute(cb) };
        f(data as *mut c_void, stage as i32, ptr);
    }))
}

/// Sort a list of mirror URLs by connection time, in place.
#[no_mangle]
pub unsafe extern "C" fn lr_fastestmirror(
    handle: *mut LrHandle,
    list: *mut *mut GSList,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_fastestmirror_error_quark();
    guard_bool(err, domain, || {
        let inlist: Vec<String> = unsafe {
            glib_ffi::gslist_iter(*list)
                .map(|data| cstr(data as *const c_char))
                .collect()
        };
        let core_rc = unsafe { crate::handle_ffi::core_handle_rc_of(handle) };
        let borrow = core_rc.as_ref().map(|rc| rc.borrow());
        let core_ref: Option<&librepo_core::handle::Handle> = borrow.as_deref();
        let mut cb = unsafe { fm_cb_wrap(handle) };
        let sorted = librepo_core::fastestmirror::fastestmirror(
            core_ref,
            &inlist,
            cb.as_mut().map(|f| &mut **f),
        )?;
        drop(borrow);
        // Free input list shell (strings are reused by the output list)
        unsafe {
            glib_ffi::g_slist_free(*list);
        }
        // Build output list; its url pointers refer to duplicates of the
        // sorted Rust strings, since only the list shell was freed above.
        let mut out = glib_ffi::GsListBuilder::default();
        let mut keep: Vec<*mut c_char> = Vec::new();
        for e in sorted {
            let fm = glib_ffi::g_malloc0(std::mem::size_of::<LrFastestMirror>())
                as *mut LrFastestMirror;
            let dup = strdup_rust(&e.url.to_string());
            (*fm).url = dup;
            (*fm).curl = std::ptr::null_mut();
            (*fm).plain_connect_time = e.plain_connect_time;
            (*fm).cached = e.cached as i32;
            keep.push(dup);
            out.push(fm.cast());
        }
        std::mem::forget(keep);
        *list = out.finish();
        Ok(())
    })
}

/// Probe a list of mirror URLs. `outlist` gets a list of `LrFastestMirror`,
/// the fastest first.
#[no_mangle]
pub unsafe extern "C" fn lr_fastestmirror_detailed(
    handle: *mut LrHandle,
    inlist: *mut GSList,
    outlist: *mut *mut GSList,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_fastestmirror_error_quark();
    guard_bool(err, domain, || {
        let urls: Vec<String> = unsafe {
            glib_ffi::gslist_iter(inlist)
                .map(|data| cstr(data as *const c_char))
                .collect()
        };
        let core_rc = unsafe { crate::handle_ffi::core_handle_rc_of(handle) };
        let borrow = core_rc.as_ref().map(|rc| rc.borrow());
        let core_ref: Option<&librepo_core::handle::Handle> = borrow.as_deref();
        let mut cb = unsafe { fm_cb_wrap(handle) };
        let sorted = librepo_core::fastestmirror::fastestmirror_detailed(
            core_ref,
            &urls,
            cb.as_mut().map(|f| &mut **f),
        )?;
        drop(borrow);
        let mut out = glib_ffi::GsListBuilder::default();
        for e in sorted {
            let fm = glib_ffi::g_malloc0(std::mem::size_of::<LrFastestMirror>())
                as *mut LrFastestMirror;
            (*fm).url = strdup_rust(&e.url.to_string());
            (*fm).curl = std::ptr::null_mut();
            (*fm).plain_connect_time = e.plain_connect_time;
            (*fm).cached = e.cached as i32;
            out.push(fm.cast());
        }
        *outlist = out.finish();
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// repoconf.h
// ---------------------------------------------------------------------------

/// Key names per LR_YRC_* option.
fn yrc_key(option: c_int) -> Option<&'static str> {
    Some(match option {
        1 => "name",
        2 => "enabled",
        3 => "baseurl",
        4 => "mirrorlist",
        5 => "metalink",
        6 => "mediaid",
        7 => "gpgkey",
        8 => "gpgcakey",
        9 => "exclude",
        10 => "include",
        11 => "fastestmirror",
        12 => "proxy",
        13 => "proxy_username",
        14 => "proxy_password",
        15 => "username",
        16 => "password",
        17 => "gpgcheck",
        18 => "repo_gpgcheck",
        19 => "enablegroups",
        20 => "bandwidth",
        21 => "throttle",
        22 => "ip_resolve",
        23 => "metadata_expire",
        24 => "cost",
        25 => "priority",
        26 => "sslcacert",
        27 => "sslverify",
        28 => "sslclientcert",
        29 => "sslclientkey",
        30 => "deltarepobaseurl",
        31 => "failovermethod",
        32 => "skip_if_unavailable",
        _ => return None,
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_getinfo_str(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut c_char,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        if out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No output variable"));
        }
        if option == 0 {
            // LR_YRC_ID
            let id = unsafe { (*state.conf).id_str() };
            std::ptr::write_unaligned(out, unsafe { strdup_rust(&id) });
            return Ok(());
        }
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let v = unsafe { (*state.conf).get_string(option, key)? };
        std::ptr::write_unaligned(out, unsafe { strdup_rust(&v) });
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_getinfo_strv(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut *mut *mut c_char,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        if out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No output variable"));
        }
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let v = unsafe { (*state.conf).get_strv(option, key)? };
        std::ptr::write_unaligned(
            out,
            if v.is_empty() {
                std::ptr::null_mut()
            } else {
                unsafe { crate::error::vec_to_strv(&v) }
            },
        );
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_getinfo_bool(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut glib_ffi::gboolean,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        if out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No output variable"));
        }
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let v = unsafe { (*state.conf).get_bool(option, key)? };
        // a long* (8 bytes)
        std::ptr::write_unaligned(out as *mut i64, v as i64);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_getinfo_int(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut i64,
) -> glib_ffi::gboolean {
    // NOTE: writes only 4 bytes (gint/LrIpResolveType) via write_unaligned.
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        if out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No output variable"));
        }
        let v: i64 = match option {
            22 => {
                let key = "ip_resolve";
                unsafe { (*state.conf).get_ip_resolve(option, key)? }
            }
            24 | 25 => {
                let key = yrc_key(option).unwrap();
                unsafe { (*state.conf).get_integer(option, key)? }
            }
            _ => return Err(LrError::new(LrRc::UnknownOpt, "Unknown option")),
        };
        // a gint*/LrIpResolveType* (4 bytes)
        std::ptr::write_unaligned(out as *mut i32, v as i32);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_getinfo_int64(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut i64,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        if out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No output variable"));
        }
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let v = unsafe { (*state.conf).get_metadata_expire(option, key)? };
        std::ptr::write_unaligned(out, v);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_getinfo_uint64(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    out: *mut u64,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        if out.is_null() {
            return Err(LrError::new(LrRc::BadFuncArg, "No output variable"));
        }
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let v = unsafe { (*state.conf).get_bandwidth(option, key)? };
        std::ptr::write_unaligned(out, v as u64);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_str(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: *const c_char,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let v = cstr_opt(value);
        unsafe { (*state.conf).set_string(key, v.as_deref()) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_strv(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: *const *const c_char,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        let items = if value.is_null() {
            Vec::new()
        } else {
            unsafe { crate::error::strv_to_vec(value) }
        };
        let refs: Vec<&str> = items.iter().map(|s| s.as_str()).collect();
        unsafe { (*state.conf).set_strv(key, &refs) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_bool(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: glib_ffi::gboolean,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        unsafe { (*state.conf).set_bool(key, value != 0) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_int(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: i64,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        unsafe { (*state.conf).set_integer(key, value) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_int64(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: i64,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        unsafe { (*state.conf).set_integer(key, value) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_uint64(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: u64,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        unsafe { (*state.conf).set_integer(key, value as i64) };
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn rust_lr_yum_repoconf_setopt_ipresolve(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
    option: c_int,
    value: i64,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        let key = yrc_key(option)
            .ok_or_else(|| LrError::new(LrRc::UnknownOpt, "Unknown option"))?;
        unsafe { (*state.conf).set_ip_resolve(key, value) }
    })
}

// ---------------------------------------------------------------------------
// repoconf.h
// ---------------------------------------------------------------------------

/// Create an empty set of repository configurations.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconfs_init() -> *mut LrYumRepoConfsState {
    let state = Box::new(LrYumRepoConfsState {
        confs: Box::new(librepo_core::repoconf::RepoConfs::new()),
        list: std::ptr::null_mut(),
    });
    Box::into_raw(state)
}

/// Free a set of repository configurations.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconfs_free(confs: *mut LrYumRepoConfsState) {
    if confs.is_null() {
        return;
    }
    unsafe {
        let state = &mut *confs;
        if !state.list.is_null() {
            glib_ffi::g_slist_free(state.list);
        }
        drop(Box::from_raw(confs));
    }
}

/// The configurations as a list of `LrYumRepoConf`. The set owns it.
#[no_mangle]
#[allow(unused_variables)]
pub unsafe extern "C" fn lr_yum_repoconfs_get_list(
    confs: *mut LrYumRepoConfsState,
    err: *mut *mut GError,
) -> *mut GSList {
    if confs.is_null() {
        return std::ptr::null_mut();
    }
    unsafe {
        let state = &mut *confs;
        if !state.list.is_null() {
            glib_ffi::g_slist_free(state.list);
        }
        // Snapshot of stable pointers into the Vec<Box<RepoConf>>
        let mut list = glib_ffi::GsListBuilder::default();
        for conf in state.confs.list() {
            let cs = Box::new(LrYumRepoConfState {
                conf: &**conf as *const librepo_core::repoconf::RepoConf,
            });
            let raw = Box::into_raw(cs);
            list.push(raw.cast());
        }
        state.list = list.finish();
        state.list
    }
}

/// Add a file with an empty section for each ID.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconfs_add_empty_conf(
    confs: *mut LrYumRepoConfsState,
    filename: *const c_char,
    ids: *mut *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            confs
                .as_mut()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No confs specified"))?
        };
        let ids_vec = unsafe { crate::error::strv_to_vec(ids) };
        let refs: Vec<&str> = ids_vec.iter().map(|s| s.as_str()).collect();
        state.confs.add_empty_conf(&cstr(filename), &refs)?;
        Ok(())
    })
}

/// Add the repositories of a .repo file.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconfs_parse(
    confs: *mut LrYumRepoConfsState,
    filename: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            confs
                .as_mut()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No confs specified"))?
        };
        state.confs.parse(&cstr(filename))?;
        Ok(())
    })
}

/// Add the repositories of every .repo file in a directory.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconfs_load_dir(
    confs: *mut LrYumRepoConfsState,
    path: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            confs
                .as_mut()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No confs specified"))?
        };
        state.confs.load_dir(&cstr(path))?;
        Ok(())
    })
}

/// Save every changed file.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconfs_save(
    confs: *mut LrYumRepoConfsState,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            confs
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No confs specified"))?
        };
        state.confs.save_all()?;
        Ok(())
    })
}

/// Save the file of one repository, if it changed.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repoconf_save(
    repoconf: *mut LrYumRepoConfState,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoconf_error_quark();
    guard_bool(err, domain, || {
        let state = unsafe {
            repoconf
                .as_ref()
                .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No repoconf specified"))?
        };
        (*state.conf).save()?;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// repoutil_yum.h
// ---------------------------------------------------------------------------

/// Check that a local repository is complete and its checksums match.
#[no_mangle]
pub unsafe extern "C" fn lr_repoutil_yum_check_repo(
    path: *const c_char,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repoutil_yum_error_quark();
    guard_bool(err, domain, || {
        check_repo(&cstr(path))
    })
}

fn check_repo(path: &str) -> librepo_core::rcodes::LrResult<()> {
    // Checksums of all repomd records must match.
    let repomd_path = if path.ends_with("repomd.xml") {
        path.to_string()
    } else {
        librepo_core::util::pathconcat(&[path, "repodata/repomd.xml"])
    };
    let file = std::fs::File::open(&repomd_path)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open {}: {}", repomd_path, e)))?;
    let repomd = librepo_core::repomd::parse_file(file, None)?;
    let base = std::path::Path::new(&repomd_path)
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    for record in &repomd.records {
        let href = match &record.location_href {
            Some(h) => h.clone(),
            None => continue,
        };
        let file_path = librepo_core::util::pathconcat(&[&base, &href]);
        let (ctype_str, expected) = match (&record.checksum_type, &record.checksum) {
            (Some(t), Some(v)) if !v.is_empty() => (t.clone(), v.clone()),
            _ => continue,
        };
        let ctype = librepo_core::checksum::ChecksumType::from_name(&ctype_str);
        if ctype == librepo_core::checksum::ChecksumType::Unknown {
            return Err(LrError::new(
                LrRc::UnknownChecksum,
                format!("Unknown checksum type {}", ctype_str),
            ));
        }
        let file = std::fs::File::open(&file_path).map_err(|e| {
            LrError::new(LrRc::Io, format!("Cannot open {}: {}", file_path, e))
        })?;
        let (matches, _) =
            librepo_core::checksum::checksum_fd_compare(ctype, file, &expected, false)?;
        if !matches {
            return Err(LrError::new(
                LrRc::BadChecksum,
                format!("Checksum mismatch {}", file_path),
            ));
        }
    }
    Ok(())
}

/// Parse the repomd.xml of a local repository.
#[no_mangle]
pub unsafe extern "C" fn lr_repoutil_yum_parse_repomd(
    path: *const c_char,
    repomd: *mut crate::targets::LrYumRepoMd,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    // path may be the repomd file or a directory containing repodata/
    let path_s = cstr(path);
    let file = std::fs::File::open(&path_s).or_else(|_| {
        let p = librepo_core::util::pathconcat(&[&path_s, "repodata/repomd.xml"]);
        std::fs::File::open(p)
    })
    .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open {}: {}", path_s, e)));
    let domain = rcodes_ffi::lr_repoutil_yum_error_quark();
    guard_bool(err, domain, || {
        let file = file?;
        let fd = file.as_raw_fd_for_ffi();
        crate::parsers_ffi::lr_yum_repomd_parse_file(repomd, fd, None, std::ptr::null_mut(), err);
        let ok = unsafe { (*err).is_null() };
        if !ok {
            // propagate the GError as our error
            let e = unsafe { &**err };
            let msg = unsafe { cstr(e.message) };
            return Err(LrError::new(LrRc::RepomdXml, msg));
        }
        Ok(())
    })
}

trait RawFdForFfi {
    fn as_raw_fd_for_ffi(&self) -> c_int;
}
impl RawFdForFfi for std::fs::File {
    fn as_raw_fd_for_ffi(&self) -> c_int {
        std::os::unix::io::AsRawFd::as_raw_fd(self)
    }
}

/// Seconds since repomd.xml was last modified, or a negative number on
/// error.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repomd_get_age(result: *mut crate::targets::LrResultState) -> f64 {
    if result.is_null() {
        return -1.0;
    }
    unsafe { (*result).core_result_age() }
}

impl crate::targets::LrResultState {
    fn core_result_age(&self) -> f64 {
        let fallback;
        let path = if let Some(repo) = &self.core.repo {
            repo.repomd.as_deref()
        } else {
            fallback = self
                .core
                .destdir
                .as_deref()
                .map(|dir| librepo_core::util::pathconcat(&[dir, "repodata/repomd.xml"]));
            fallback.as_deref()
        };
        match path {
            Some(p) => match std::fs::metadata(p) {
                Ok(meta) => {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs_f64())
                        .unwrap_or(0.0);
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs_f64() - mtime)
                        .unwrap_or(-1.0)
                }
                Err(_) => -1.0,
            },
            None => -1.0,
        }
    }
}
