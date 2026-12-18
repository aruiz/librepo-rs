// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! FFI for downloader.h, downloadtarget.h, package_downloader.h and
//! metadata_downloader.h.

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_void};
use std::rc::Rc;

use librepo_core::checksum::ChecksumType;
use librepo_core::rcodes::LrError;
use librepo_core::downloader::{CbReturn, Target as CoreTarget, TargetSpec, TransferStatus};
use librepo_core::rcodes::LrRc;

use crate::error::{chunk_insert, chunk_insert_opt, cstr, cstr_opt, guard, guard_bool};
use crate::glib_ffi::{self, GError, GSList};
use crate::rcodes_ffi;
use crate::handle_ffi::{core_handle_rc_of, handle_state};
use crate::targets::{
    LrDownloadTarget, LrDownloadTargetChecksum, LrEndCb, LrHandle, LrMetadataTarget,
    LrMirrorFailureCb, LrPackageTarget, LrProgressCb,
};

fn downloader_domain() -> glib_ffi::GQuark {
    rcodes_ffi::lr_downloader_error_quark()
}

fn package_domain() -> glib_ffi::GQuark {
    rcodes_ffi::lr_package_downloader_error_quark()
}

// ---------------------------------------------------------------------------
// Global interrupt flag (downloader.h)
// ---------------------------------------------------------------------------

#[no_mangle]
pub static mut lr_interrupt: libc::c_int = 0;

#[no_mangle]
pub extern "C" fn lr_sigint_handler(_sig: c_int) {
    unsafe {
        lr_interrupt = 1;
    }
    librepo_core::downloader::LR_INTERRUPT.store(1, std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// LrDownloadTarget lifecycle
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn lr_downloadtarget_new(
    handle: *mut LrHandle,
    path: *const c_char,
    baseurl: *const c_char,
    fd: c_int,
    fn_: *const c_char,
    possiblechecksums: *mut GSList,
    expectedsize: i64,
    resume: glib_ffi::gboolean,
    progresscb: LrProgressCb,
    cbdata: *mut c_void,
    endcb: LrEndCb,
    mirrorfailurecb: LrMirrorFailureCb,
    userdata: *mut c_void,
    byterangestart: i64,
    byterangeend: i64,
    range: *mut c_char,
    no_cache: glib_ffi::gboolean,
    is_zchunk: glib_ffi::gboolean,
) -> *mut LrDownloadTarget {
    unsafe {
        let chunk = glib_ffi::g_string_chunk_new(0);
        let t = glib_ffi::g_malloc0(std::mem::size_of::<LrDownloadTarget>())
            as *mut LrDownloadTarget;
        (*t).handle = handle;
        (*t).path = chunk_insert(chunk, &cstr(path));
        (*t).baseurl = chunk_insert_opt(chunk, cstr_opt(baseurl).as_deref());
        (*t).fd = fd;
        (*t).fn_ = chunk_insert_opt(chunk, cstr_opt(fn_).as_deref());
        (*t).checksums = possiblechecksums; // ownership taken over
        (*t).expectedsize = expectedsize;
        (*t).origsize = expectedsize;
        (*t).resume = resume;
        (*t).progresscb = progresscb;
        (*t).cbdata = cbdata;
        (*t).endcb = endcb;
        (*t).mirrorfailurecb = mirrorfailurecb;
        (*t).chunk = chunk;
        (*t).byterangestart = byterangestart;
        (*t).byterangeend = byterangeend;
        (*t).no_cache = no_cache;
        (*t).rcode = LrRc::Ok.code();
        (*t).err = std::ptr::null_mut();
        (*t).userdata = userdata;
        (*t).is_zchunk = is_zchunk;
        (*t).range = chunk_insert_opt(chunk, cstr_opt(range).as_deref());
        t
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_downloadtarget_reset(target: *mut LrDownloadTarget) {
    if target.is_null() {
        return;
    }
    unsafe {
        (*target).usedmirror = std::ptr::null_mut();
        (*target).effectiveurl = std::ptr::null_mut();
        (*target).err = std::ptr::null_mut();
        (*target).rcode = LrRc::Ok.code();
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_downloadtarget_free(target: *mut LrDownloadTarget) {
    if target.is_null() {
        return;
    }
    unsafe {
        let t = &mut *target;
        let mut cur = t.checksums;
        while !cur.is_null() {
            let c = (*cur).data as *mut LrDownloadTargetChecksum;
            if !c.is_null() {
                glib_ffi::g_free((*c).value as *mut c_void);
                glib_ffi::g_free(c as *mut c_void);
            }
            let next = (*cur).next;
            glib_ffi::g_slist_free_1(cur);
            cur = next;
        }
        if !t.chunk.is_null() {
            glib_ffi::g_string_chunk_free(t.chunk);
        }
        glib_ffi::g_free(target as *mut c_void);
    }
}

// ---------------------------------------------------------------------------
// Building core targets from C targets
// ---------------------------------------------------------------------------

unsafe fn build_core_target(
    t: &LrDownloadTarget,
    use_target_progress_and_mirror: bool,
) -> CoreTarget<'static> {
    unsafe {
        let mut checksums = Vec::new();
        let mut cur = t.checksums;
        while !cur.is_null() {
            let c = (*cur).data as *mut LrDownloadTargetChecksum;
            if !c.is_null() && !(*c).value.is_null() {
                match ChecksumType::from_code((*c).type_ as u32) {
                    Some(cty) => checksums.push((cty, cstr((*c).value))),
                    None => checksums.push((ChecksumType::Unknown, cstr((*c).value))),
                }
            }
            cur = (*cur).next;
        }

        let cbdata = t.cbdata;
        let progress_cb_fn = t.progresscb.filter(|_| use_target_progress_and_mirror);
        let progresscb = progress_cb_fn.map(|f| {
            Box::new(move |total: f64, now: f64| -> CbReturn {
                CbReturn::from_int(f(cbdata, total, now))
            }) as Box<dyn FnMut(f64, f64) -> CbReturn>
        });

        let endcb = t.endcb.map(|f| {
            Box::new(
                move |status: TransferStatus, msg: Option<&str>| -> CbReturn {
                    let c_msg = msg.map(|m| crate::error::static_cstr(m) as *const c_char);
                    let rc = f(cbdata, status as c_int, c_msg.unwrap_or(std::ptr::null()));
                    CbReturn::from_int(rc)
                },
            ) as Box<dyn FnMut(TransferStatus, Option<&str>) -> CbReturn>
        });

        let mf_cb_fn = t.mirrorfailurecb.filter(|_| use_target_progress_and_mirror);
        let mirrorfailurecb = mf_cb_fn.map(|f| {
            Box::new(move |msg: &str, url: &str| -> CbReturn {
                let c_msg = crate::error::static_cstr(msg) as *const c_char;
                let c_url = crate::error::static_cstr(url) as *const c_char;
                CbReturn::from_int(f(cbdata, c_msg, c_url))
            }) as Box<dyn FnMut(&str, &str) -> CbReturn>
        });

        let handle = if t.handle.is_null() {
            None
        } else {
            core_handle_rc_of(t.handle)
        };

        let spec = TargetSpec {
            path: cstr(t.path),
            baseurl: cstr_opt(t.baseurl),
            fd: t.fd,
            fn_: cstr_opt(t.fn_),
            checksums,
            expectedsize: t.expectedsize,
            resume: t.resume != 0,
            byterangestart: t.byterangestart,
            byterangeend: t.byterangeend,
            range: cstr_opt(t.range),
            no_cache: t.no_cache != 0,
            is_zchunk: t.is_zchunk != 0,
            progresscb,
            endcb,
            mirrorfailurecb,
            cbdata: t.cbdata,
            userdata: t.userdata,
        };
        CoreTarget::new(spec, handle)
    }
}

#[cfg(test)]
mod callback_tests {
    use super::*;

    #[test]
    fn core_callbacks_copy_target_data_and_keep_end_in_single_cb_mode() {
        unsafe extern "C" fn progress(data: *mut c_void, total: f64, now: f64) -> c_int {
            unsafe { *data.cast::<f64>() = total - now };
            CbReturn::Abort as c_int
        }

        unsafe extern "C" fn end(data: *mut c_void, status: c_int, msg: *const c_char) -> c_int {
            if msg.is_null() && status == TransferStatus::Successful as c_int {
                unsafe { *data.cast::<f64>() = 0.0 };
            }
            CbReturn::Ok as c_int
        }

        unsafe extern "C" fn mirror_failure(
            _: *mut c_void,
            _: *const c_char,
            _: *const c_char,
        ) -> c_int {
            CbReturn::Error as c_int
        }

        let mut remaining = -1.0_f64;
        let (mut generic, mut single) = unsafe {
            // All fields of the C target allow zero or null.
            let mut target: LrDownloadTarget = std::mem::zeroed();
            target.cbdata = (&mut remaining as *mut f64).cast();
            target.progresscb = Some(progress);
            target.endcb = Some(end);
            target.mirrorfailurecb = Some(mirror_failure);
            (build_core_target(&target, true), build_core_target(&target, false))
        };

        assert_eq!(generic.spec.progresscb.as_mut().unwrap()(10.0, 4.0), CbReturn::Abort);
        assert_eq!(remaining, 6.0);
        assert!(generic.spec.endcb.is_some());
        assert_eq!(generic.spec.mirrorfailurecb.as_mut().unwrap()("error", "url"), CbReturn::Error);
        assert!(single.spec.progresscb.is_none());
        assert!(single.spec.mirrorfailurecb.is_none());
        assert_eq!(single.spec.endcb.as_mut().unwrap()(TransferStatus::Successful, None), CbReturn::Ok);
        assert_eq!(remaining, 0.0);
    }
}

unsafe fn store_outcome(ct: *mut LrDownloadTarget, core: &CoreTarget) {
    unsafe {
        let t = &mut *ct;
        let chunk = t.chunk;
        if let Some(um) = &core.usedmirror {
            t.usedmirror = chunk_insert(chunk, um);
        }
        if let Some(eu) = &core.effectiveurl {
            t.effectiveurl = chunk_insert(chunk, eu);
        }
        t.rcode = core.rcode.code();
        t.err = match &core.err {
            Some(e) => chunk_insert(chunk, e),
            None => std::ptr::null_mut(),
        };
    }
}

// ---------------------------------------------------------------------------
// lr_download family
// ---------------------------------------------------------------------------

unsafe fn download_impl(
    targets_list: *mut GSList,
    failfast: glib_ffi::gboolean,
    persist_checksum_cache: bool,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let ctargets: Vec<*mut LrDownloadTarget> = unsafe {
        let mut v = Vec::new();
        let mut cur = targets_list;
        while !cur.is_null() {
            v.push((*cur).data as *mut LrDownloadTarget);
            cur = (*cur).next;
        }
        v
    };
    if ctargets.is_empty() {
        return 1;
    }

    let mut core_targets: Vec<CoreTarget> = Vec::with_capacity(ctargets.len());
    for &ct in &ctargets {
        unsafe {
            lr_downloadtarget_reset(ct);
            (*ct).rcode = LrRc::Unfinished.code();
            (*ct).err = chunk_insert((*ct).chunk, "Not finished");
            core_targets.push(build_core_target(&*ct, true));
        }
    }

    let result = librepo_core::downloader::download(&mut core_targets, failfast != 0, persist_checksum_cache);

    for (ct, core) in ctargets.iter().zip(core_targets.iter()) {
        unsafe {
            store_outcome(*ct, core);
        }
    }

    match result {
        Ok(()) => 1,
        Err(e) => {
            crate::error::set_err(err, downloader_domain(), e.code.code(), &e.msg);
            0
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_download(
    targets: *mut GSList,
    failfast: glib_ffi::gboolean,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    unsafe { download_impl(targets, failfast, true, err) }
}

#[no_mangle]
pub unsafe extern "C" fn lr_download_target(
    target: *mut LrDownloadTarget,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    if target.is_null() {
        return unsafe { lr_download(std::ptr::null_mut(), 1, err) };
    }
    let list = unsafe { glib_ffi::g_slist_append(std::ptr::null_mut(), target as *mut c_void) };
    let rc = unsafe { lr_download(list, 1, err) };
    unsafe { glib_ffi::g_slist_free(list) };
    rc
}

#[no_mangle]
pub unsafe extern "C" fn lr_download_url(
    handle: *mut LrHandle,
    url: *const c_char,
    fd: c_int,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    guard_bool(err, downloader_domain(), || {
        let state = unsafe { handle_state(handle) }
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::BadFuncArg, "No handle specified"))?;
        librepo_core::yum::download_url(&state, &cstr(url), fd)
    })
}

// ---------------------------------------------------------------------------
// lr_download_single_cb
// ---------------------------------------------------------------------------

struct Shared {
    user_cb: LrProgressCb,
    user_mfcb: LrMirrorFailureCb,
    slots: Vec<std::cell::RefCell<(f64, f64)>>,
}

#[no_mangle]
pub unsafe extern "C" fn lr_download_single_cb(
    targets: *mut GSList,
    failfast: glib_ffi::gboolean,
    cb: LrProgressCb,
    mfcb: LrMirrorFailureCb,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let ctargets: Vec<*mut LrDownloadTarget> = unsafe {
        let mut v = Vec::new();
        let mut cur = targets;
        while !cur.is_null() {
            v.push((*cur).data as *mut LrDownloadTarget);
            cur = (*cur).next;
        }
        v
    };
    if ctargets.is_empty() {
        return 1;
    }

    let shared = Rc::new(RefCell::new(Shared {
        user_cb: cb,
        user_mfcb: mfcb,
        slots: (0..ctargets.len()).map(|_| std::cell::RefCell::new((0.0, 0.0))).collect(),
    }));

    let mut core_targets: Vec<CoreTarget> = Vec::with_capacity(ctargets.len());
    for (i, &ct) in ctargets.iter().enumerate() {
        let mut core = unsafe {
            lr_downloadtarget_reset(ct);
            (*ct).rcode = LrRc::Unfinished.code();
            (*ct).err = chunk_insert((*ct).chunk, "Not finished");
            build_core_target(&*ct, false)
        };

        let sh = Rc::clone(&shared);
        let idx = i;
        if cb.is_some() {
            core.spec.progresscb = Some(Box::new(move |total: f64, now: f64| -> CbReturn {
                let s = sh.borrow_mut();
                let mut slot = s.slots[idx].borrow_mut();
                let (prev_total, prev_now) = *slot;
                if total != prev_total || now < prev_now {
                    if let Some(f) = s.user_cb {
                        unsafe { f(std::ptr::null_mut(), 0.0, 0.0) };
                    }
                }
                *slot = (total, now);
                let (sum_total, sum_now): (f64, f64) = s
                    .slots
                    .iter()
                    .map(|sl| *sl.borrow())
                    .fold((0.0, 0.0), |acc, x| (acc.0 + x.0, acc.1 + x.1));
                let totalsize = sum_total.max(sum_now);
                if let Some(f) = s.user_cb {
                    return CbReturn::from_int(f(std::ptr::null_mut(), totalsize, sum_now));
                }
                CbReturn::Ok
            }));
        }
        let sh = Rc::clone(&shared);
        if mfcb.is_some() {
            core.spec.mirrorfailurecb = Some(Box::new(move |msg: &str, url: &str| -> CbReturn {
                let s = sh.borrow();
                if let Some(f) = s.user_mfcb {
                    let c_msg = crate::error::static_cstr(msg) as *const c_char;
                    let c_url = crate::error::static_cstr(url) as *const c_char;
                    return CbReturn::from_int(f(std::ptr::null_mut(), c_msg, c_url));
                }
                CbReturn::Ok
            }));
        }
        core_targets.push(core);
    }

    let result = librepo_core::downloader::download(&mut core_targets, failfast != 0, true);
    for (ct, core) in ctargets.iter().zip(core_targets.iter()) {
        unsafe {
            store_outcome(*ct, core);
        }
    }
    match result {
        Ok(()) => 1,
        Err(e) => {
            crate::error::set_err(err, downloader_domain(), e.code.code(), &e.msg);
            0
        }
    }
}

// ---------------------------------------------------------------------------
// package_downloader.h
// ---------------------------------------------------------------------------

unsafe fn packagetarget_new_impl(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: c_int,
    checksum: *const c_char,
    expectedsize: i64,
    base_url: *const c_char,
    resume: glib_ffi::gboolean,
    progresscb: LrProgressCb,
    cbdata: *mut c_void,
    endcb: LrEndCb,
    mirrorfailurecb: LrMirrorFailureCb,
    byterangestart: i64,
    byterangeend: i64,
    err: *mut *mut GError,
) -> *mut LrPackageTarget {
    guard(err, package_domain(), || {
        let rel = cstr(relative_url);
        let dest_s = cstr_opt(dest);
        let checksum_s = cstr_opt(checksum);
        let base_s = cstr_opt(base_url);
        if std::env::var_os("LR_DEBUG_FFI").is_some() {
            let state = unsafe { handle_state(handle) };
            let mirrors = state.map(|s| s.borrow().internal_mirrorlist.len()).unwrap_or(usize::MAX);
            eprintln!("TRACE lr_packagetarget_new_v3: handle={:p} mirrors={} base={:?} rel={}", handle, mirrors, base_s, rel);
        }

        if rel.is_empty() && base_s.is_none() {
            return Err(LrError::new(LrRc::BadFuncArg, "No relative URL specified"));
        }
        if byterangestart > 0 && resume != 0 {
            return Err(LrError::new(
                LrRc::BadFuncArg,
                "Byte range cannot be used with resume",
            ));
        }

        // local_path stays NULL until download time (lr_download_packages)
        let local_path: Option<String> = None;

        unsafe {
            let chunk = glib_ffi::g_string_chunk_new(0);
            let t = glib_ffi::g_malloc0(std::mem::size_of::<LrPackageTarget>())
                as *mut LrPackageTarget;
            (*t).handle = handle;
            (*t).relative_url = chunk_insert(chunk, &rel);
            (*t).dest = chunk_insert_opt(chunk, dest_s.as_deref());
            (*t).base_url = chunk_insert_opt(chunk, base_s.as_deref());
            (*t).checksum_type = checksum_type;
            (*t).checksum = chunk_insert_opt(chunk, checksum_s.as_deref());
            (*t).expectedsize = expectedsize;
            (*t).resume = resume;
            (*t).progresscb = progresscb;
            (*t).cbdata = cbdata;
            (*t).endcb = endcb;
            (*t).mirrorfailurecb = mirrorfailurecb;
            (*t).byterangestart = byterangestart;
            (*t).byterangeend = byterangeend;
            (*t).local_path = chunk_insert_opt(chunk, local_path.as_deref());
            (*t).err = std::ptr::null_mut();
            (*t).chunk = chunk;
            Ok(t)
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_new(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: c_int,
    checksum: *const c_char,
    expectedsize: i64,
    base_url: *const c_char,
    resume: glib_ffi::gboolean,
    progresscb: LrProgressCb,
    cbdata: *mut c_void,
    err: *mut *mut GError,
) -> *mut LrPackageTarget {
    unsafe {
        packagetarget_new_impl(
            handle, relative_url, dest, checksum_type, checksum, expectedsize, base_url,
            resume, progresscb, cbdata, None, None, 0, 0, err,
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_new_v2(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: c_int,
    checksum: *const c_char,
    expectedsize: i64,
    base_url: *const c_char,
    resume: glib_ffi::gboolean,
    progresscb: LrProgressCb,
    cbdata: *mut c_void,
    endcb: LrEndCb,
    mirrorfailurecb: LrMirrorFailureCb,
    err: *mut *mut GError,
) -> *mut LrPackageTarget {
    unsafe {
        packagetarget_new_impl(
            handle, relative_url, dest, checksum_type, checksum, expectedsize, base_url,
            resume, progresscb, cbdata, endcb, mirrorfailurecb, 0, 0, err,
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_new_v3(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: c_int,
    checksum: *const c_char,
    expectedsize: i64,
    base_url: *const c_char,
    resume: glib_ffi::gboolean,
    progresscb: LrProgressCb,
    cbdata: *mut c_void,
    endcb: LrEndCb,
    mirrorfailurecb: LrMirrorFailureCb,
    byterangestart: i64,
    byterangeend: i64,
    err: *mut *mut GError,
) -> *mut LrPackageTarget {
    unsafe {
        packagetarget_new_impl(
            handle, relative_url, dest, checksum_type, checksum, expectedsize, base_url,
            resume, progresscb, cbdata, endcb, mirrorfailurecb, byterangestart, byterangeend, err,
        )
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_free(target: *mut LrPackageTarget) {
    if target.is_null() {
        return;
    }
    unsafe {
        if !(*target).chunk.is_null() {
            glib_ffi::g_string_chunk_free((*target).chunk);
        }
        glib_ffi::g_free(target as *mut c_void);
    }
}

fn prepare_package_destination(
    dest: Option<String>,
    basename: &str,
    mut resume: bool,
    expected_size: i64,
) -> (String, bool, i64) {
    let (path, dest_metadata) = match dest {
        Some(dest) => {
            let metadata = std::fs::metadata(&dest);
            if metadata.as_ref().is_ok_and(|m| m.is_dir()) {
                (librepo_core::util::pathconcat(&[&dest, basename]), None)
            } else {
                (dest, Some(metadata))
            }
        }
        None => (basename.to_string(), None),
    };

    let mut actual_size = -1;
    if resume && expected_size > 0 {
        // If dest was the final path, reuse its lookup even if it failed.
        if let Ok(metadata) = dest_metadata.unwrap_or_else(|| std::fs::metadata(&path)) {
            actual_size = metadata.len() as i64;
            if expected_size < actual_size {
                resume = false;
            }
        }
    }

    (path, resume, actual_size)
}

#[cfg(test)]
mod package_resume_tests {
    use super::*;

    #[test]
    fn resume_size_checks_resolved_path_only_with_positive_expected_size() {
        let dir = tempfile::tempdir().unwrap();
        let package = dir.path().join("package.rpm");
        let missing = dir.path().join("missing.rpm");
        let symlink_loop = dir.path().join("loop.rpm");
        std::fs::write(&package, b"data").unwrap();
        std::os::unix::fs::symlink("loop.rpm", &symlink_loop).unwrap();

        for (dest, basename, expected_path, resume, expected_size, expected_resume, actual_size) in [
            (dir.path(), "package.rpm", package.as_path(), true, 4, true, 4),
            (&package, "unused", &package, true, 5, true, 4),
            (&package, "unused", &package, true, 3, false, 4),
            (&package, "unused", &package, true, 0, true, -1),
            (&package, "unused", &package, true, -1, true, -1),
            (&package, "unused", &package, false, 4, false, -1),
            (dir.path(), "missing.rpm", &missing, true, 4, true, -1),
            (&missing, "unused", &missing, true, 4, true, -1),
            (&symlink_loop, "unused", &symlink_loop, true, 4, true, -1),
        ] {
            let dest = dest.to_str().unwrap().to_string();
            assert_eq!(
                prepare_package_destination(Some(dest), basename, resume, expected_size),
                (expected_path.to_str().unwrap().to_string(), expected_resume, actual_size),
            );
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_download_packages(
    targets: *mut GSList,
    flags: c_int,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let failfast = flags & 1 != 0; // LR_PACKAGEDOWNLOAD_FAILFAST
    let transient = flags & 2 != 0; // LR_PACKAGEDOWNLOAD_TRANSIENT
    guard_bool(err, package_domain(), || {
        let ctargets: Vec<*mut LrPackageTarget> = unsafe {
            let mut v = Vec::new();
            let mut cur = targets;
            while !cur.is_null() {
                v.push((*cur).data as *mut LrPackageTarget);
                cur = (*cur).next;
            }
            v
        };
        if ctargets.is_empty() {
            return Ok(());
        }

        if std::env::var_os("LR_DEBUG_FFI").is_some() {
            eprintln!("TRACE lr_download_packages: {} targets", ctargets.len());
        }
        let mut dl_targets: Vec<CoreTarget> = Vec::new();
        let mut infos: Vec<(*mut LrPackageTarget, bool)> = Vec::new(); // (ptr, skipped)
        for pt in &ctargets {
            unsafe {
                let p = &mut **pt;

                // Reset output attributes
                p.local_path = std::ptr::null_mut();
                p.err = std::ptr::null_mut();

                // Prepare the handle's mirrorlist
                if !p.handle.is_null() {
                    if let Some(hrc) = core_handle_rc_of(p.handle) {
                        librepo_core::yum::prepare_internal_mirrorlist(&hrc, false)?;
                    }
                }

                // Resolve the destination and check its size for resume
                let rel = cstr(p.relative_url);
                let unescaped = uri_unescape(&rel);
                let basename = unescaped.rsplit('/').next().unwrap_or(&unescaped);
                let (local_path, doresume, realsize) = prepare_package_destination(
                    cstr_opt(p.dest),
                    basename,
                    p.resume != 0,
                    p.expectedsize,
                );
                p.local_path = chunk_insert(p.chunk, &local_path);

                // Already-downloaded
                if doresume && realsize != -1 && realsize == p.expectedsize {
                    let mut already = false;
                    if !p.checksum.is_null()
                        && p.checksum_type != ChecksumType::Unknown.code()
                    {
                        if let Some(cty) = ChecksumType::from_code(p.checksum_type as u32) {
                            if let Ok(file) = std::fs::File::open(&local_path) {
                                if let Ok(m) =
                                    librepo_core::checksum::checksum_package_preflight(
                                        cty, file, &cstr(p.checksum), transient, realsize,
                                    )
                                {
                                    already = m;
                                }
                            }
                        }
                    } else {
                        // No checksum known: size matches => assume done
                        already = true;
                    }
                    if already {
                        p.err = chunk_insert(p.chunk, "File already downloaded");
                        if let Some(f) = p.endcb {
                            f(p.cbdata,
                              librepo_core::downloader::TransferStatus::AlreadyExists as c_int,
                              crate::error::static_cstr("Already downloaded") as *const c_char);
                        }
                        infos.push((*pt, true));
                        continue;
                    }
                }

                let mut spec = TargetSpec {
                    path: rel,
                    baseurl: cstr_opt(p.base_url),
                    fn_: Some(local_path),
                    expectedsize: p.expectedsize,
                    resume: doresume,
                    byterangestart: p.byterangestart,
                    byterangeend: p.byterangeend,
                    ..Default::default()
                };
                if !p.checksum.is_null() {
                    if let Some(cty) = ChecksumType::from_code(p.checksum_type as u32) {
                        if cty != ChecksumType::Unknown {
                            spec.checksums.push((cty, cstr(p.checksum)));
                        }
                    }
                }
                let cbdata = p.cbdata;
                if let Some(f) = p.progresscb {
                    spec.progresscb = Some(Box::new(move |t, n| {
                        CbReturn::from_int(f(cbdata, t, n))
                    }));
                }
                if let Some(f) = p.endcb {
                    spec.endcb = Some(Box::new(move |status, msg| {
                        let c_msg = msg.map(|m| crate::error::static_cstr(m) as *const c_char);
                        CbReturn::from_int(
                            f(cbdata, status as c_int, c_msg.unwrap_or(std::ptr::null()))
                        )
                    }));
                }
                if let Some(f) = p.mirrorfailurecb {
                    spec.mirrorfailurecb = Some(Box::new(move |msg, url| {
                        CbReturn::from_int(
                            f(
                                cbdata,
                                crate::error::static_cstr(msg) as *const c_char,
                                crate::error::static_cstr(url) as *const c_char,
                            )
                        )
                    }));
                }
                let handle = if p.handle.is_null() {
                    None
                } else {
                    core_handle_rc_of(p.handle)
                };
                dl_targets.push(CoreTarget::new(spec, handle));
                infos.push((*pt, false));
            }
        }

        let result = librepo_core::downloader::download(&mut dl_targets, failfast, !transient);

        let mut dl_iter = dl_targets.iter();
        for (pt, skipped) in &infos {
            if *skipped {
                continue;
            }
            let core = dl_iter.next().unwrap();
            unsafe {
                let p = &mut **pt;
                if core.rcode == LrRc::Ok {
                    p.err = std::ptr::null_mut();
                } else {
                    p.err = chunk_insert(
                        p.chunk,
                        core.err.as_deref().unwrap_or("Download failed"),
                    );
                }
            }
        }

        result
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_check_packages(
    targets: *mut GSList,
    _flags: c_int,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    guard_bool(err, package_domain(), || {
        let mut cur = targets;
        unsafe {
            while !cur.is_null() {
                let p = (*cur).data as *mut LrPackageTarget;
                if !p.is_null() {
                    let t = &mut *p;
                    if t.local_path.is_null() {
                        t.err = chunk_insert(t.chunk, "No local path");
                    } else {
                        match std::fs::File::open(cstr(t.local_path)) {
                            Err(_) => {
                                t.err = chunk_insert(t.chunk, "File doesn't exist");
                            }
                            Ok(file) => {
                                if !t.checksum.is_null() {
                                    if let Some(cty) =
                                        ChecksumType::from_code(t.checksum_type as u32)
                                    {
                                        match librepo_core::checksum::checksum_fd_compare(
                                            cty, file, &cstr(t.checksum), true,
                                        ) {
                                            Ok((m, _)) if m => {
                                                t.err = std::ptr::null_mut();
                                            }
                                            Ok(_) => {
                                                t.err =
                                                    chunk_insert(t.chunk, "Checksum doesn't match");
                                            }
                                            Err(e) => {
                                                t.err = chunk_insert(t.chunk, &e.msg);
                                            }
                                        }
                                    } else {
                                        t.err = std::ptr::null_mut();
                                    }
                                } else {
                                    t.err = std::ptr::null_mut();
                                }
                            }
                        }
                    }
                }
                cur = (*cur).next;
            }
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn lr_download_package(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: c_int,
    checksum: *const c_char,
    expectedsize: i64,
    base_url: *const c_char,
    resume: glib_ffi::gboolean,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let pt = unsafe {
        packagetarget_new_impl(
            handle, relative_url, dest, checksum_type, checksum, expectedsize, base_url,
            resume, None, std::ptr::null_mut(), None, None, 0, 0, err,
        )
    };
    if pt.is_null() {
        return 0;
    }
    let list = unsafe { glib_ffi::g_slist_append(std::ptr::null_mut(), pt as *mut c_void) };
    let rc = unsafe { lr_download_packages(list, 1, err) };
    let msg = unsafe { cstr_opt((*pt).err) };
    unsafe {
        glib_ffi::g_slist_free(list);
        lr_packagetarget_free(pt);
    }
    match msg.as_deref() {
        None => rc,
        Some("File already downloaded") => 1,
        Some(_) => 0,
    }
}

// ---------------------------------------------------------------------------
// metadata_downloader.h
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn lr_metadatatarget_new(
    handle: *mut LrHandle,
    repo: *mut crate::targets::LrYumRepo,
    repomd: *mut crate::targets::LrYumRepoMd,
    cbdata: *mut c_void,
    _err: *mut *mut GError,
) -> *mut LrMetadataTarget {
    unsafe {
        let chunk = glib_ffi::g_string_chunk_new(0);
        let t = glib_ffi::g_malloc0(std::mem::size_of::<LrMetadataTarget>())
            as *mut LrMetadataTarget;
        (*t).handle = handle;
        (*t).repo = repo;
        (*t).repomd = repomd;
        (*t).repomd_records_to_download = 0;
        (*t).repomd_records_downloaded = 0;
        (*t).cbdata = cbdata;
        (*t).progresscb = None;
        (*t).mirrorfailurecb = None;
        (*t).endcb = None;
        (*t).err = std::ptr::null_mut();
        (*t).chunk = chunk;
        (*t).download_target = std::ptr::null_mut();
        (*t).gnupghomedir = std::ptr::null_mut();
        t
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_metadatatarget_new2(
    handle: *mut LrHandle,
    cbdata: *mut c_void,
    progresscb: LrProgressCb,
    mirror_failure_cb: LrMirrorFailureCb,
    endcb: LrEndCb,
    gnupghomedir: *const c_char,
    err: *mut *mut GError,
) -> *mut LrMetadataTarget {
    let t = unsafe {
        lr_metadatatarget_new(
            handle,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            cbdata,
            err,
        )
    };
    if !t.is_null() {
        unsafe {
            (*t).progresscb = progresscb;
            (*t).mirrorfailurecb = mirror_failure_cb;
            (*t).endcb = endcb;
            (*t).gnupghomedir = chunk_insert((*t).chunk, &cstr(gnupghomedir));
        }
    }
    t
}

#[no_mangle]
pub unsafe extern "C" fn lr_metadatatarget_free(target: *mut LrMetadataTarget) {
    if target.is_null() {
        return;
    }
    unsafe {
        if !(*target).chunk.is_null() {
            glib_ffi::g_string_chunk_free((*target).chunk);
        }
        glib_ffi::g_free(target as *mut c_void);
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_download_metadata(
    targets: *mut GSList,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    // Multi-repo metadata download: per metadata target, run the perform
    // flow and accumulate errors into the target's err list.
    let domain = rcodes_ffi::lr_yum_error_quark();
    guard_bool(err, domain, || {
        let mtargets: Vec<*mut LrMetadataTarget> = unsafe {
            let mut v = Vec::new();
            let mut cur = targets;
            while !cur.is_null() {
                v.push((*cur).data as *mut LrMetadataTarget);
                cur = (*cur).next;
            }
            v
        };
        for mt in mtargets {
            unsafe {
                let m = &mut *mt;
                if m.handle.is_null() {
                    continue;
                }
                let state = match core_handle_rc_of(m.handle) {
                    Some(s) => s,
                    None => continue,
                };
                let mut core_result = librepo_core::yum::ResultObj::default();
                if let Err(e) = librepo_core::yum::perform(&state, &mut core_result) {
                    let node = glib_ffi::g_malloc0(std::mem::size_of::<crate::targets::GList>())
                        as *mut crate::targets::GList;
                    (*node).data =
                        crate::error::static_cstr(&e.msg) as *mut c_void;
                    (*node).next = m.err;
                    (*node).prev = std::ptr::null_mut();
                    if !m.err.is_null() {
                        (*m.err).prev = node;
                    }
                    m.err = node;
                }
            }
        }
        Ok(())
    })
}

/// Like `g_uri_unescape_string(url, "")`, for the package basename.
fn uri_unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
