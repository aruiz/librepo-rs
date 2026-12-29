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

//! FFI for downloader.h, downloadtarget.h, package_downloader.h and
//! metadata_downloader.h.

use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_int, c_void};
use std::rc::Rc;

use librepo_core::checksum::ChecksumType;
use librepo_core::downloader::{CbReturn, Target as CoreTarget, TargetSpec, TransferStatus};
use librepo_core::rcodes::{LrError, LrResult, LrRc};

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

/// Signal handler that makes running downloads stop.
#[no_mangle]
pub extern "C" fn lr_sigint_handler(sig: c_int) {
    let _ = sig;
    unsafe {
        lr_interrupt = 1;
    }
    librepo_core::downloader::LR_INTERRUPT.store(1, std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// LrDownloadTarget lifecycle
// ---------------------------------------------------------------------------

/// Create a download target. The strings are copied; the target takes over
/// `possiblechecksums`, a list of `LrDownloadTargetChecksum`.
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

/// Clear the outcome, to download the target again.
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

/// Free a download target.
#[no_mangle]
pub unsafe extern "C" fn lr_downloadtarget_free(target: *mut LrDownloadTarget) {
    if target.is_null() {
        return;
    }
    unsafe {
        let t = &mut *target;
        glib_ffi::g_slist_free_full(t.checksums, Some(free_checksum_node));
        if !t.chunk.is_null() {
            glib_ffi::g_string_chunk_free(t.chunk);
        }
        glib_ffi::g_free(target as *mut c_void);
    }
}

unsafe extern "C" fn free_checksum_node(p: *mut c_void) {
    unsafe {
        let c = p as *mut LrDownloadTargetChecksum;
        if !c.is_null() {
            glib_ffi::g_free((*c).value as *mut c_void);
            glib_ffi::g_free(c as *mut c_void);
        }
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
        for data in glib_ffi::gslist_iter(t.checksums) {
            let c = data as *mut LrDownloadTargetChecksum;
            if !c.is_null() && !(*c).value.is_null() {
                match ChecksumType::from_code((*c).type_ as u32) {
                    Some(cty) => checksums.push((cty, cstr((*c).value))),
                    None => checksums.push((ChecksumType::Unknown, cstr((*c).value))),
                }
            }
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
            // A zchunk download may have replaced expectedsize; origsize is
            // the size of the whole file.
            expectedsize: if t.is_zchunk != 0 { t.origsize } else { t.expectedsize },
            resume: t.resume != 0,
            byterangestart: t.byterangestart,
            byterangeend: t.byterangeend,
            range: cstr_opt(t.range),
            no_cache: t.no_cache != 0,
            is_zchunk: t.is_zchunk != 0,
            zck_header_size: t.zck_header_size,
            zck_file_checksum: None,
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

#[cfg(test)]
mod zchunk_tests {
    use super::*;
    use librepo_core::checksum::ChecksumType;
    use librepo_zchunk::writer::{build, chunk_data, Options};
    use std::ffi::CString;

    /// A zchunk target built through the C API: the header size travels in
    /// the struct field, and expectedsize is replaced.
    #[test]
    fn c_api_zchunk_target_downloads_and_verifies() {
        let chunks: Vec<_> = (0..30).map(|i| chunk_data(4, i, 600)).collect();
        let built = build(&chunks, &Options::default());
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.zck");
        std::fs::write(&src, &built.bytes).unwrap();
        let url = CString::new(format!("file://{}", src.display())).unwrap();
        for (header, ok) in [(built.header_hex(), true), ("00".repeat(32), false)] {
            let dest = dir.path().join("dest.zck");
            let dest_c = CString::new(dest.to_str().unwrap()).unwrap();
            let header = CString::new(header).unwrap();
            unsafe {
                let checksum =
                    crate::util_ffi::lr_downloadtargetchecksum_new(ChecksumType::Sha256.code(), header.as_ptr());
                let checksums = glib_ffi::g_slist_append(std::ptr::null_mut(), checksum.cast());
                let t = lr_downloadtarget_new(
                    std::ptr::null_mut(),
                    url.as_ptr(),
                    std::ptr::null(),
                    -1,
                    dest_c.as_ptr(),
                    checksums,
                    0,
                    0,
                    None,
                    std::ptr::null_mut(),
                    None,
                    None,
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    0,
                    1,
                );
                (*t).zck_header_size = built.header_size as i64;
                (*t).expectedsize = built.header_size as i64;
                let mut err = std::ptr::null_mut();
                let done = lr_download_target(t, &mut err);
                assert_eq!(done != 0, ok);
                if ok {
                    assert_eq!((*t).rcode, LrRc::Ok.code());
                    assert_eq!(std::fs::read(&dest).unwrap(), built.bytes);
                } else {
                    assert_eq!((*t).rcode, LrRc::Zck.code());
                    assert!(!dest.exists());
                    glib_ffi::g_error_free(err);
                }
                lr_downloadtarget_free(t);
            }
        }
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
        if let Some((total, downloaded)) = core.zck_progress() {
            t.total_to_download = total;
            t.downloaded = downloaded;
        }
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
    let ctargets: Vec<*mut LrDownloadTarget> = glib_ffi::gslist_collect(targets_list);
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

/// Download a list of `LrDownloadTarget`. With `failfast`, stop at the
/// first failure.
#[no_mangle]
pub unsafe extern "C" fn lr_download(
    targets: *mut GSList,
    failfast: glib_ffi::gboolean,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    unsafe { download_impl(targets, failfast, true, err) }
}

/// Download one target.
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

/// Download a URL into a file descriptor, and rewind it.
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

/// Like `lr_download()`, with the progress of all targets added up for one
/// callback.
#[no_mangle]
pub unsafe extern "C" fn lr_download_single_cb(
    targets: *mut GSList,
    failfast: glib_ffi::gboolean,
    cb: LrProgressCb,
    mfcb: LrMirrorFailureCb,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let ctargets: Vec<*mut LrDownloadTarget> = glib_ffi::gslist_collect(targets);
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

/// Create a package target. The strings are copied. `dest` is a directory
/// or a file; NULL means the working directory.
#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_new(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: crate::raw::LrChecksumType,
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

/// Like `lr_packagetarget_new()`, with end and mirror failure callbacks.
#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_new_v2(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: crate::raw::LrChecksumType,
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

/// Like `lr_packagetarget_new_v2()`, for a range of bytes. 0 leaves an end
/// of the range open.
#[no_mangle]
pub unsafe extern "C" fn lr_packagetarget_new_v3(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: crate::raw::LrChecksumType,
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

/// Free a package target.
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

/// The "already downloaded" test: the resumed file's size matches and
/// either no usable checksum is known or the file verifies against it.
unsafe fn package_already_downloaded(
    p: &LrPackageTarget,
    local_path: &str,
    transient: bool,
    realsize: i64,
) -> bool {
    unsafe {
        if p.checksum.is_null() || p.checksum_type == ChecksumType::Unknown.code() {
            // No checksum known: size matches => assume done
            return true;
        }
        let cty = match ChecksumType::from_code(p.checksum_type as u32) {
            Some(cty) => cty,
            None => return false,
        };
        let file = match std::fs::File::open(local_path) {
            Ok(file) => file,
            Err(_) => return false,
        };
        match librepo_core::checksum::checksum_package_preflight(
            cty, file, &cstr(p.checksum), transient, realsize,
        ) {
            Ok(matches) => matches,
            Err(_) => false,
        }
    }
}

/// Download a list of `LrPackageTarget`. The outcome of each is in its
/// `err`.
#[no_mangle]
pub unsafe extern "C" fn lr_download_packages(
    targets: *mut GSList,
    flags: crate::raw::LrPackageDownloadFlag,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let failfast = flags & 1 != 0; // LR_PACKAGEDOWNLOAD_FAILFAST
    let transient = flags & 2 != 0; // LR_PACKAGEDOWNLOAD_TRANSIENT
    guard_bool(err, package_domain(), || {
        let ctargets: Vec<*mut LrPackageTarget> = glib_ffi::gslist_collect(targets);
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
                if doresume
                    && realsize != -1
                    && realsize == p.expectedsize
                    && package_already_downloaded(p, &local_path, transient, realsize)
                {
                    p.err = chunk_insert(p.chunk, "File already downloaded");
                    if let Some(f) = p.endcb {
                        f(p.cbdata,
                          librepo_core::downloader::TransferStatus::AlreadyExists as c_int,
                          crate::error::static_cstr("Already downloaded") as *const c_char);
                    }
                    infos.push((*pt, true));
                    continue;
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

/// Check whether the packages of a list of `LrPackageTarget` are there and
/// match their checksums. The outcome of each is in its `err`.
#[no_mangle]
#[allow(unused_variables)]
pub unsafe extern "C" fn lr_check_packages(
    targets: *mut GSList,
    flags: crate::raw::LrPackageCheckFlag,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    guard_bool(err, package_domain(), || {
        for data in glib_ffi::gslist_iter(targets) {
            if let Some(t) = (data as *mut LrPackageTarget).as_mut() {
                unsafe { check_package_target(t) };
            }
        }
        Ok(())
    })
}

/// Verify one downloaded package target in place, recording the outcome in
/// `t.err` (a chunk-allocated message, or NULL when the file checks out).
unsafe fn check_package_target(t: &mut LrPackageTarget) {
    unsafe {
        if t.local_path.is_null() {
            t.err = chunk_insert(t.chunk, "No local path");
            return;
        }
        let file = match std::fs::File::open(cstr(t.local_path)) {
            Ok(file) => file,
            Err(_) => {
                t.err = chunk_insert(t.chunk, "File doesn't exist");
                return;
            }
        };
        t.err = match ChecksumType::from_code(t.checksum_type as u32) {
            Some(cty) if !t.checksum.is_null() => {
                match librepo_core::checksum::checksum_fd_compare(
                    cty, file, &cstr(t.checksum), true,
                ) {
                    Ok((true, _)) => std::ptr::null_mut(),
                    Ok(_) => chunk_insert(t.chunk, "Checksum doesn't match"),
                    Err(e) => chunk_insert(t.chunk, &e.msg),
                }
            }
            // Unknown checksum type or no checksum: nothing to verify.
            _ => std::ptr::null_mut(),
        };
    }
}

/// Download one package.
#[no_mangle]
pub unsafe extern "C" fn lr_download_package(
    handle: *mut LrHandle,
    relative_url: *const c_char,
    dest: *const c_char,
    checksum_type: crate::raw::LrChecksumType,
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

use crate::handle_ffi::{lr_yum_repo_free, lr_yum_repo_init};
use crate::parsers_ffi::{lr_yum_repomd_free, lr_yum_repomd_init};
use crate::targets::{
    LrYumDistroTag, LrYumRepo, LrYumRepoMd, LrYumRepoMdRecord, LrYumRepoPath,
};
use librepo_core::handle::{Handle, LR_CHECK_GPG};
use librepo_core::repomd::{RepoMd, RepoMdRecord};
use librepo_core::yum::{RecordCount, ResultObj, YumRepo, YumRepoPath};
use std::ptr;

// Standalone metadata views must be compatible with the public yum free
// functions. LrResult's lazy views instead borrow its shared string chunk.
unsafe fn metadata_repo_view(repo: &librepo_core::yum::YumRepo) -> *mut LrYumRepo {
    unsafe {
        let copy = |s: Option<&str>| s.map_or(ptr::null_mut(), |s| glib_ffi::strdup_rust(s));
        let view = lr_yum_repo_init();
        (*view).paths = glib_ffi::gslist_from_iter(
            repo.paths
                .iter()
                .map(|path| metadata_path_view(path).cast()),
        );
        (*view).repomd = copy(repo.repomd.as_deref());
        (*view).url = copy(repo.url.as_deref());
        (*view).destdir = copy(repo.destdir.as_deref());
        (*view).signature = copy(repo.signature.as_deref());
        (*view).mirrorlist = copy(repo.mirrorlist.as_deref());
        (*view).metalink = copy(repo.metalink.as_deref());
        (*view).use_zchunk = i32::from(repo.use_zchunk);
        view
    }
}

unsafe fn metadata_path_view(path: &YumRepoPath) -> *mut LrYumRepoPath {
    unsafe {
        let item =
            glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoPath>()).cast::<LrYumRepoPath>();
        (*item).type_ = glib_ffi::strdup_rust(&path.type_);
        (*item).path = glib_ffi::strdup_rust(&path.path);
        item
    }
}

unsafe fn metadata_repomd_view(repomd: &RepoMd) -> *mut LrYumRepoMd {
    unsafe {
        let view = lr_yum_repomd_init();
        let chunk = (*view).chunk;
        (*view).revision = chunk_insert_opt(chunk, repomd.revision.as_deref());
        (*view).repoid = chunk_insert_opt(chunk, repomd.repoid.as_deref());
        (*view).repoid_type = chunk_insert_opt(chunk, repomd.repoid_type.as_deref());
        (*view).repo_tags = glib_ffi::gslist_from_iter(
            repomd
                .repo_tags
                .iter()
                .map(|tag| chunk_insert(chunk, tag).cast()),
        );
        (*view).content_tags = glib_ffi::gslist_from_iter(
            repomd
                .content_tags
                .iter()
                .map(|tag| chunk_insert(chunk, tag).cast()),
        );
        (*view).distro_tags = glib_ffi::gslist_from_iter(repomd.distro_tags.iter().map(|tag| {
            let item =
                glib_ffi::g_malloc0(std::mem::size_of::<LrYumDistroTag>()).cast::<LrYumDistroTag>();
            (*item).cpeid = chunk_insert_opt(chunk, tag.cpeid.as_deref());
            (*item).tag = chunk_insert(chunk, &tag.tag);
            item.cast()
        }));
        (*view).records = glib_ffi::gslist_from_iter(repomd.records.iter().map(|record| {
            let item = glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoMdRecord>())
                .cast::<LrYumRepoMdRecord>();
            let chunk = glib_ffi::g_string_chunk_new(0);
            item.write(LrYumRepoMdRecord {
                type_: chunk_insert(chunk, &record.type_),
                location_href: chunk_insert_opt(chunk, record.location_href.as_deref()),
                location_base: chunk_insert_opt(chunk, record.location_base.as_deref()),
                checksum: chunk_insert_opt(chunk, record.checksum.as_deref()),
                checksum_type: chunk_insert_opt(chunk, record.checksum_type.as_deref()),
                checksum_open: chunk_insert_opt(chunk, record.checksum_open.as_deref()),
                checksum_open_type: chunk_insert_opt(chunk, record.checksum_open_type.as_deref()),
                header_checksum: chunk_insert_opt(chunk, record.header_checksum.as_deref()),
                header_checksum_type: chunk_insert_opt(
                    chunk,
                    record.header_checksum_type.as_deref(),
                ),
                timestamp: record.timestamp,
                size: record.size,
                size_open: record.size_open,
                size_header: record.size_header,
                db_version: record.db_version,
                chunk,
            });
            item.cast()
        }));
        view
    }
}

type MetadataProgress = Rc<RefCell<dyn FnMut(*mut c_void, f64, f64) -> CbReturn>>;
type MetadataMirror = Rc<RefCell<dyn FnMut(*mut c_void, String, String, String) -> CbReturn>>;

struct MetadataHandleOverride<'a> {
    handle: &'a RefCell<Handle>,
    home: Option<String>,
    user_cb: Option<*mut c_void>,
    user_data: *mut c_void,
    hmfcb: Option<*mut c_void>,
    progress: Option<MetadataProgress>,
    mirror: Option<MetadataMirror>,
    progress_error: Rc<Cell<bool>>,
}

impl<'a> MetadataHandleOverride<'a> {
    unsafe fn install(handle: &'a RefCell<Handle>, target: *mut LrMetadataTarget) -> Self {
        let (progress, mirror, data, home) = unsafe {
            (
                (*target).progresscb,
                (*target).mirrorfailurecb,
                (*target).cbdata,
                cstr_opt((*target).gnupghomedir),
            )
        };
        let progress_error = Rc::new(Cell::new(false));
        let mut h = handle.borrow_mut();
        let saved = Self {
            handle,
            home: std::mem::replace(&mut h.gnupghomedir, home),
            user_cb: std::mem::replace(&mut h.user_cb, progress.map(|f| f as *mut c_void)),
            user_data: std::mem::replace(&mut h.user_data, data),
            hmfcb: h.hmfcb.take(),
            progress: h.progress_closure.take(),
            mirror: h.hmf_closure.take(),
            progress_error: Rc::clone(&progress_error),
        };
        // Metadata callbacks (including NULL slots) override handle callbacks.
        // Capture userdata once. The three-argument mirror callback is not a
        // valid raw LRO_HMFCB; only install it through an adapter.
        h.progress_closure = progress.map(|progress| {
            let progress_error = Rc::clone(&progress_error);
            Rc::new(RefCell::new(move |_: *mut c_void, total, now| {
                let rc = CbReturn::from_int(unsafe { progress(data, total, now) });
                if rc == CbReturn::Error {
                    progress_error.set(true);
                }
                rc
            })) as MetadataProgress
        });
        h.hmf_closure = mirror.map(|mirror| {
            Rc::new(RefCell::new(
                move |_: *mut c_void, msg: String, url: String, _: String| {
                    let msg = std::ffi::CString::new(msg).unwrap_or_default();
                    let url = std::ffi::CString::new(url).unwrap_or_default();
                    let rc =
                        CbReturn::from_int(unsafe { mirror(data, msg.as_ptr(), url.as_ptr()) });
                    if rc == CbReturn::Error {
                        // The downloader reports the mirror callback's error in
                        // preference to the original transfer error.
                        progress_error.set(false);
                    }
                    rc
                },
            )) as MetadataMirror
        });
        saved
    }
}

impl Drop for MetadataHandleOverride<'_> {
    fn drop(&mut self) {
        let mut h = self.handle.borrow_mut();
        h.gnupghomedir = self.home.take();
        h.user_cb = self.user_cb;
        h.user_data = self.user_data;
        h.hmfcb = self.hmfcb;
        h.progress_closure = self.progress.take();
        h.hmf_closure = self.mirror.take();
    }
}

unsafe fn publish_metadata_views(target: *mut LrMetadataTarget, result: &ResultObj) {
    unsafe {
        // Both slots own their contents. Preserve the address of a transferred
        // object (or an earlier result), replacing its payload without leaking it.
        if let Some(repo) = result.repo.as_ref() {
            let fresh = metadata_repo_view(repo);
            if (*target).repo.is_null() {
                (*target).repo = fresh;
            } else {
                ptr::swap((*target).repo, fresh);
                lr_yum_repo_free(fresh);
            }
        } else if (*target).repo.is_null() {
            (*target).repo = lr_yum_repo_init();
        }
        if let Some(repomd) = result.repomd.as_ref() {
            let fresh = metadata_repomd_view(repomd);
            if (*target).repomd.is_null() {
                (*target).repomd = fresh;
            } else {
                ptr::swap((*target).repomd, fresh);
                lr_yum_repomd_free(fresh);
            }
        } else if (*target).repomd.is_null() {
            (*target).repomd = lr_yum_repomd_init();
        }
    }
}

/// Snapshot only the fields needed to plan an update. The transferred C repomd
/// remains the owner of the full parsed index, including its lists and strings.
unsafe fn metadata_update_seed(
    target: *mut LrMetadataTarget,
    h: &Handle,
) -> librepo_core::rcodes::LrResult<ResultObj> {
    if h.local
        || h.offline
        || h.fetchmirrors
        || h.fastestmirror
        || h.checks & LR_CHECK_GPG != 0
        || h.metalinkurl.is_some()
        || h.mirrorlisturl.is_some()
    {
        return Err(LrError::new(
            LrRc::IncompleteResult,
            "Metadata update reuse requires an unsigned direct repository",
        ));
    }
    let incomplete = || {
        LrError::new(LrRc::IncompleteResult, "Metadata update requires a transferred repo and parsed repomd from an earlier download")
    };
    unsafe {
        let repo = (*target).repo.as_ref().ok_or_else(incomplete)?;
        let repomd = (*target).repomd.as_ref().ok_or_else(incomplete)?;
        let destdir = cstr_opt(repo.destdir)
            .filter(|dir| !dir.is_empty())
            .ok_or_else(incomplete)?;
        if cstr(repo.repomd).is_empty() {
            return Err(incomplete());
        }
        let mut paths = Vec::new();
        let mut node = repo.paths;
        while let Some(entry) = node.as_ref() {
            let path = &*entry.data.cast::<LrYumRepoPath>();
            paths.push(YumRepoPath {
                type_: cstr(path.type_),
                path: cstr(path.path),
            });
            node = entry.next;
        }
        let mut records = Vec::new();
        let mut node = repomd.records;
        while let Some(entry) = node.as_ref() {
            let record = &*entry.data.cast::<LrYumRepoMdRecord>();
            records.push(RepoMdRecord {
                type_: cstr(record.type_),
                location_href: cstr_opt(record.location_href),
                location_base: cstr_opt(record.location_base),
                checksum: cstr_opt(record.checksum),
                checksum_type: cstr_opt(record.checksum_type),
                // These decide whether and how a record is fetched as zchunk.
                header_checksum: cstr_opt(record.header_checksum),
                header_checksum_type: cstr_opt(record.header_checksum_type),
                timestamp: record.timestamp,
                size: record.size,
                size_header: record.size_header,
                ..Default::default()
            });
            node = entry.next;
        }
        Ok(ResultObj {
            destdir: Some(destdir),
            repo: Some(YumRepo {
                paths,
                ..Default::default()
            }),
            repomd: Some(RepoMd {
                revision: cstr_opt(repomd.revision),
                records,
                ..Default::default()
            }),
        })
    }
}

unsafe fn publish_metadata_update(repo: *mut LrYumRepo, paths: &[YumRepoPath]) {
    unsafe {
        // Core only changes a path in place or appends a new one. Keep the
        // original nodes, unchanged strings, and all other repo fields.
        let mut tail = &mut (*repo).paths;
        let mut paths = paths.iter();
        while let Some(entry) = tail.as_mut() {
            let path = paths.next().unwrap();
            let stored = &mut *entry.data.cast::<LrYumRepoPath>();
            if cstr(stored.path) != path.path {
                glib_ffi::g_free(stored.path.cast());
                stored.path = glib_ffi::strdup_rust(&path.path);
            }
            tail = &mut entry.next;
        }
        *tail = glib_ffi::gslist_from_iter(paths.map(|path| metadata_path_view(path).cast()));
    }
}

/// Create a metadata target for `lr_download_metadata()`.
#[no_mangle]
#[allow(unused_variables)]
pub unsafe extern "C" fn lr_metadatatarget_new(
    handle: *mut LrHandle,
    repo: *mut crate::targets::LrYumRepo,
    repomd: *mut crate::targets::LrYumRepoMd,
    cbdata: *mut c_void,
    err: *mut *mut GError,
) -> *mut LrMetadataTarget {
    unsafe {
        let chunk = glib_ffi::g_string_chunk_new(0);
        let t =
            glib_ffi::g_malloc0(std::mem::size_of::<LrMetadataTarget>()) as *mut LrMetadataTarget;
        // metadata_downloader.h transfers repo and repomd, not the handle or
        // callback data. In particular these cannot be borrowed LrResult views.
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

/// Like `lr_metadatatarget_new()`, with callbacks and a gpg home directory
/// of its own.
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
            (*t).gnupghomedir = chunk_insert_opt((*t).chunk, cstr_opt(gnupghomedir).as_deref());
        }
    }
    t
}

/// Free a metadata target.
#[no_mangle]
pub unsafe extern "C" fn lr_metadatatarget_free(target: *mut LrMetadataTarget) {
    if target.is_null() {
        return;
    }
    unsafe {
        glib_ffi::g_list_free_full((*target).err, Some(glib_ffi::g_free));
        lr_yum_repo_free((*target).repo);
        lr_yum_repomd_free((*target).repomd);
        if !(*target).chunk.is_null() {
            glib_ffi::g_string_chunk_free((*target).chunk);
        }
        glib_ffi::g_free(target as *mut c_void);
    }
}

/// Publish one metadata target's outcome: error-list population, error
/// code mapping and the terminal end callback.  Returns an error only
/// for conditions that abort the whole `lr_download_metadata()` call
/// (interrupt class, a progress `LR_CB_ERROR`, or an `LR_CB_ERROR`
/// from the end callback).
unsafe fn finish_metadata_target(
    mt: *mut LrMetadataTarget,
    update: bool,
    progress_error: bool,
    result: ResultObj,
    run: LrResult<()>,
) -> Result<(), LrError> {
    unsafe {
        let end = (*mt).endcb;
        let data = (*mt).cbdata;
        let (status, message) = match run {
            Ok(()) => {
                if update {
                    publish_metadata_update(
                        (*mt).repo,
                        &result.repo.as_ref().unwrap().paths,
                    );
                } else {
                    publish_metadata_views(mt, &result);
                }
                (0, c"Successfully downloaded".as_ptr()) // LR_TRANSFER_SUCCESSFUL
            }
            Err(mut e) => {
                let message = glib_ffi::strdup_rust(&e.msg);
                (*mt).err = glib_ffi::g_list_append((*mt).err, message.cast());
                if progress_error && matches!(e.code, LrRc::Curl | LrRc::CbInterrupted) {
                    // A progress LR_CB_ERROR aborts the batch, but the
                    // public downloader reports the curl callback error.
                    e.code = LrRc::Curl;
                    return Err(e);
                }
                if matches!(
                    e.code,
                    LrRc::Interrupted | LrRc::CbInterrupted | LrRc::CurlM
                ) {
                    return Err(e);
                }
                (2, message.cast_const()) // LR_TRANSFER_ERROR (public C enum)
            }
        };
        if let Some(end) = end {
            if end(data, status, message) == CbReturn::Error as c_int {
                return Err(LrError::new(
                    LrRc::CbInterrupted,
                    "Interrupted by LR_CB_ERROR from end callback",
                ));
            }
        }
    }
    Ok(())
}

/// The legacy sequential per-repository path: prepare, transfer and
/// finish one target before the next one is touched.
unsafe fn sequential_metadata_target(
    mt: *mut LrMetadataTarget,
    state: &Rc<RefCell<Handle>>,
) -> Result<(), LrError> {
    unsafe {
        (*mt).repomd_records_to_download = 0;
        (*mt).repomd_records_downloaded = 0;
        let end = (*mt).endcb;
        let update = state.borrow().update;
        let mut result = ResultObj::default();
        let (run, progress_error) = {
            // Restore before the terminal callback: it may inspect or
            // configure the same handle for a follow-up call.
            let callbacks = MetadataHandleOverride::install(state, mt);
            let run = (|| {
                if update {
                    result = metadata_update_seed(mt, &state.borrow())?;
                }
                let counts = Rc::new(move |count| match count {
                    RecordCount::Planned(n) => {
                        (*mt).repomd_records_to_download =
                            c_int::try_from(n).unwrap_or(c_int::MAX);
                    }
                    // The public completion count follows the end-callback
                    // path; a legacy target without endcb only gets planned.
                    RecordCount::Completed(n) if end.is_some() => {
                        (*mt).repomd_records_downloaded =
                            c_int::try_from(n).unwrap_or(c_int::MAX);
                    }
                    RecordCount::Completed(_) => {}
                });
                librepo_core::yum::perform_metadata(state, &mut result, counts)
            })();
            (run, callbacks.progress_error.get())
        };
        // No Rust borrows of the target or handle may span the callback.
        finish_metadata_target(mt, update, progress_error, result, run)
    }
}

/// Download the metadata of several repositories in parallel. `targets` is
/// a list of `LrMetadataTarget`; the errors of each are in its `err`.
#[no_mangle]
pub unsafe extern "C" fn lr_download_metadata(
    targets: *mut GSList,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    // Repositories are prepared in order (discovery, repomd, record
    // planning), then the record transfers of all eligible repositories run
    // in one batch.  Sets that cannot join the batch (any
    // update/local/offline repository, shared handles or overlapping
    // destdirs) keep the sequential interleaved behavior.
    let domain = downloader_domain();
    guard_bool(err, domain, || {
        let mtargets: Vec<*mut LrMetadataTarget> = glib_ffi::gslist_collect(targets);

        // Gate evaluatable before any repository is touched: every
        // repository is a fresh remote one, and handles and destdirs
        // are pairwise distinct.
        fn fresh_remote(h: &Handle) -> bool {
            !(h.update || h.local || h.offline || h.fetchmirrors || h.fastestmirror)
        }
        fn distinct(state: &Rc<RefCell<Handle>>, other: &Rc<RefCell<Handle>>) -> bool {
            if Rc::ptr_eq(state, other) {
                return false;
            }
            // A handle without an explicit destdir gets a fresh mkdtemp
            // during preparation; explicit destdirs must not overlap.
            let (a, b) = (
                state.borrow().destdir.clone(),
                other.borrow().destdir.clone(),
            );
            match (a, b) {
                (Some(a), Some(b)) => {
                    let (ca, cb) = (
                        std::fs::canonicalize(&a).unwrap_or_else(|_| a.clone().into()),
                        std::fs::canonicalize(&b).unwrap_or_else(|_| b.clone().into()),
                    );
                    !(ca == cb || ca.starts_with(&cb) || cb.starts_with(&ca))
                }
                _ => true,
            }
        }
        let states: Vec<Option<Rc<RefCell<Handle>>>> = mtargets
            .iter()
            .map(|mt| unsafe {
                if mt.is_null() || (**mt).handle.is_null() {
                    None
                } else {
                    core_handle_rc_of((**mt).handle)
                }
            })
            .collect();
        let share = mtargets.len() >= 2
            && states.iter().all(|s| {
                s.as_ref()
                    .map(|h| fresh_remote(&h.borrow()))
                    .unwrap_or(false)
            })
            && states.iter().enumerate().all(|(i, a)| {
                states.iter().take(i).all(|b| match (a, b) {
                    (Some(a), Some(b)) => distinct(a, b),
                    _ => false,
                })
            });

        // Valid (target, handle) pairs, in caller order.
        let valid: Vec<(*mut LrMetadataTarget, Rc<RefCell<Handle>>)> = mtargets
            .iter()
            .zip(&states)
            .filter_map(|(mt, s)| s.as_ref().map(|s| (*mt, s.clone())))
            .collect();

        if !share {
            // ---------------- sequential path (legacy interleaving)
            for (mt, state) in &valid {
                unsafe { sequential_metadata_target(*mt, state) }?;
            }
            return Ok(());
        }

        // ---------------- batched path
        // Phase 1: prepare every repository.  The handle override is
        // installed for the preparation phase only: the record targets bake
        // the metadata-target callbacks at planning time, so the batch
        // needs no override held across repositories.
        enum Repo {
            /// Fully handled during preparation (fetchmirrors-only);
            /// nothing left to transfer or publish.
            Handled,
            /// Prepared records awaiting the batch.
            Prepared(librepo_core::yum::PreparedMetadata),
            /// Prepared records taken by the batch.
            Taken,
        }
        let mut repos: Vec<Repo> = Vec::with_capacity(valid.len());
        for (mt, state) in &valid {
            let (mt, state) = (*mt, state);
            unsafe {
                (*mt).repomd_records_to_download = 0;
                (*mt).repomd_records_downloaded = 0;
                let end = (*mt).endcb;
                let counts = Rc::new(move |count| match count {
                    RecordCount::Planned(n) => {
                        (*mt).repomd_records_to_download =
                            c_int::try_from(n).unwrap_or(c_int::MAX);
                    }
                    // The public completion count follows the end-callback
                    // path; a legacy target without endcb only gets planned.
                    RecordCount::Completed(n) if end.is_some() => {
                        (*mt).repomd_records_downloaded =
                            c_int::try_from(n).unwrap_or(c_int::MAX);
                    }
                    RecordCount::Completed(_) => {}
                });
                let (outcome, progress_error) = {
                    let callbacks = MetadataHandleOverride::install(&state, mt);
                    let outcome = librepo_core::yum::prepare_metadata(
                        &state,
                        ResultObj::default(),
                        counts,
                    );
                    (outcome, callbacks.progress_error.get())
                };
                match outcome {
                    Ok(librepo_core::yum::MetadataOutcome::Handled(result)) => {
                        finish_metadata_target(mt, false, progress_error, result, Ok(()))?;
                        repos.push(Repo::Handled);
                    }
                    Ok(librepo_core::yum::MetadataOutcome::Prepared(p)) => {
                        repos.push(Repo::Prepared(p));
                    }
                    Err(e) => {
                        // Prepare failure: same mapping as the sequential
                        // path; interrupt-class errors abort the call.
                        finish_metadata_target(
                            mt,
                            false,
                            progress_error,
                            ResultObj::default(),
                            Err(e),
                        )?;
                        repos.push(Repo::Handled);
                    }
                }
            }
        }

        // Phase 2: one transfer batch for all prepared repositories.
        let prepared: Vec<librepo_core::yum::PreparedMetadata> = repos
            .iter_mut()
            .filter_map(|r| {
                if matches!(r, Repo::Prepared(_)) {
                    match std::mem::replace(r, Repo::Taken) {
                        Repo::Prepared(p) => Some(p),
                        _ => unreachable!("checked Prepared above"),
                    }
                } else {
                    None
                }
            })
            .collect();
        let mut results = librepo_core::yum::download_prepared_metadata(prepared).into_iter();

        // Phase 3: finish in order (publish, error mapping, endcb).
        for ((mt, _), repo) in valid.iter().zip(&repos) {
            let mt = *mt;
            if matches!(repo, Repo::Handled) {
                continue;
            }
            // Only Taken repos remain; each consumes one batch result.
            let (result, run) = results.next().unwrap();
            unsafe { finish_metadata_target(mt, false, false, result, run) }?;
        }
        debug_assert!(results.next().is_none());
        Ok(())
    })
}

#[cfg(test)]
mod metadata_contract_tests {
    use super::*;
    use crate::handle_ffi::{lr_handle_free, lr_handle_init, lr_yum_repo_path};
    use librepo_core::handle::{repotype, LR_CHECK_GPG};

    struct Fixture {
        source: tempfile::TempDir,
        dest: tempfile::TempDir,
        handle: *mut LrHandle,
    }

    impl Fixture {
        fn new() -> Self {
            let source = tempfile::tempdir().unwrap();
            let dest = tempfile::tempdir().unwrap();
            std::fs::create_dir(source.path().join("repodata")).unwrap();
            std::fs::write(source.path().join("repodata/primary"), "hello").unwrap();
            let handle = unsafe { lr_handle_init() };
            {
                let state = unsafe { core_handle_rc_of(handle) }.unwrap();
                let mut h = state.borrow_mut();
                h.urls = Some(vec![format!("file://{}", source.path().display())]);
                h.destdir = Some(dest.path().to_str().unwrap().to_string());
                h.repotype = repotype::YUMREPO;
                h.gnupghomedir = Some("/handle-home".into());
            }
            let fixture = Self {
                source,
                dest,
                handle,
            };
            fixture.write_index("one");
            fixture
        }

        fn write_index(&self, revision: &str) {
            std::fs::write(self.source.path().join("repodata/repomd.xml"), format!(
                "<repomd><revision>{revision}</revision><data type='primary'><location href='repodata/primary'/></data></repomd>"
            )).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            unsafe { lr_handle_free(self.handle) };
        }
    }

    #[derive(Default)]
    struct EndTrace {
        target: *mut LrMetadataTarget,
        calls: Vec<(i32, String, String, String)>,
        restored_home: Option<String>,
        moved: bool,
        destination: Option<std::path::PathBuf>,
        abort_batch: bool,
        counts: Vec<(i32, i32)>,
        progress: Vec<(f64, f64, (i32, i32))>,
        mirrors: Vec<(String, (i32, i32))>,
        borrow_conflicts: usize,
        owner: Option<std::thread::ThreadId>,
        wrong_thread: bool,
        progress_error: bool,
        mirror_return: Option<CbReturn>,
        cancel_records: bool,
    }

    unsafe fn record_callback(trace: &mut EndTrace) -> (i32, i32) {
        unsafe {
            trace.wrong_thread |= trace.owner != Some(std::thread::current().id());
            let state = core_handle_rc_of((*trace.target).handle).unwrap();
            trace.borrow_conflicts += usize::from(state.try_borrow_mut().is_err());
            (
                (*trace.target).repomd_records_to_download,
                (*trace.target).repomd_records_downloaded,
            )
        }
    }

    unsafe extern "C" fn progress(data: *mut c_void, total: f64, now: f64) -> c_int {
        let trace = unsafe { &mut *data.cast::<EndTrace>() };
        let counts = unsafe { record_callback(trace) };
        trace.progress.push((total, now, counts));
        if trace.cancel_records && counts.0 > 0 && now > 0.0 {
            lr_sigint_handler(libc::SIGINT);
        }
        if trace.progress_error && now > 0.0 {
            CbReturn::Error as c_int
        } else {
            CbReturn::Ok as c_int
        }
    }

    unsafe extern "C" fn mirror(data: *mut c_void, _: *const c_char, url: *const c_char) -> c_int {
        let trace = unsafe { &mut *data.cast::<EndTrace>() };
        let counts = unsafe { record_callback(trace) };
        trace.mirrors.push((unsafe { cstr(url) }, counts));
        trace.mirror_return.unwrap_or(CbReturn::Ok) as c_int
    }

    #[derive(Default)]
    struct HandleTrace {
        progress: usize,
        mirrors: Vec<String>,
    }

    unsafe extern "C" fn handle_progress(data: *mut c_void, _: f64, _: f64) -> c_int {
        unsafe { (*data.cast::<HandleTrace>()).progress += 1 };
        CbReturn::Ok as c_int
    }

    unsafe extern "C" fn handle_mirror(
        data: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        metadata: *const c_char,
    ) -> c_int {
        unsafe { (*data.cast::<HandleTrace>()).mirrors.push(cstr(metadata)) };
        CbReturn::Ok as c_int
    }

    unsafe fn set_handle_callbacks(
        fixture: &Fixture,
        trace: &mut HandleTrace,
    ) -> Rc<RefCell<Handle>> {
        use crate::handle_ffi::{rust_lr_handle_setopt_hmfcb, rust_lr_handle_setopt_progresscb};
        unsafe {
            assert_eq!(
                rust_lr_handle_setopt_progresscb(
                    fixture.handle,
                    ptr::null_mut(),
                    Some(handle_progress)
                ),
                1
            );
            assert_eq!(
                rust_lr_handle_setopt_hmfcb(fixture.handle, ptr::null_mut(), Some(handle_mirror)),
                1
            );
            let state = core_handle_rc_of(fixture.handle).unwrap();
            state.borrow_mut().user_data = ptr::from_mut(trace).cast();
            state
        }
    }

    fn assert_restored(state: &RefCell<Handle>, trace: &mut HandleTrace) {
        let h = state.borrow();
        assert_eq!(h.gnupghomedir.as_deref(), Some("/handle-home"));
        assert_eq!(h.user_data, ptr::from_mut(trace).cast());
        assert_eq!(h.user_cb, Some(handle_progress as *mut c_void));
        assert_eq!(h.hmfcb, Some(handle_mirror as *mut c_void));
    }

    unsafe extern "C" fn end(data: *mut c_void, status: c_int, message: *const c_char) -> c_int {
        unsafe {
            let trace = &mut *data.cast::<EndTrace>();
            let target = trace.target;
            let repo = (*target).repo;
            let repomd = (*target).repomd;
            let index = if repo.is_null() {
                String::new()
            } else {
                cstr((*repo).repomd)
            };
            let primary = cstr(lr_yum_repo_path(repo, c"primary".as_ptr()));
            let revision = if repomd.is_null() {
                String::new()
            } else {
                cstr((*repomd).revision)
            };
            trace.restored_home = core_handle_rc_of((*target).handle).and_then(|state| {
                state
                    .try_borrow_mut()
                    .ok()
                    .and_then(|h| h.gnupghomedir.clone())
            });
            // Like DNF's full-download callback, adopt the temporary metadata
            // synchronously; the downloader must not use these paths afterward.
            if let Some(dest) = &trace.destination {
                if status == 0 && !primary.is_empty() {
                    trace.moved = std::fs::rename(&primary, dest).is_ok();
                }
            }
            let counts = record_callback(trace);
            trace.counts.push(counts);
            trace.calls.push((status, cstr(message), index, revision));
            if trace.abort_batch {
                CbReturn::Error as c_int
            } else {
                CbReturn::Ok as c_int
            }
        }
    }

    unsafe fn new_target(fixture: &Fixture, trace: &mut EndTrace) -> *mut LrMetadataTarget {
        unsafe {
            let target = lr_metadatatarget_new2(
                fixture.handle,
                ptr::from_mut(trace).cast(),
                None,
                None,
                Some(end),
                c"/target-home".as_ptr(),
                ptr::null_mut(),
            );
            trace.target = target;
            trace.owner = Some(std::thread::current().id());
            target
        }
    }

    unsafe fn attach_callbacks(target: *mut LrMetadataTarget) {
        unsafe {
            (*target).progresscb = Some(progress);
            (*target).mirrorfailurecb = Some(mirror);
        }
    }

    unsafe fn run_one(target: *mut LrMetadataTarget, err: *mut *mut GError) -> i32 {
        let mut list = GSList {
            data: target.cast(),
            next: ptr::null_mut(),
        };
        unsafe { lr_download_metadata(&mut list, err) }
    }

    #[test]
    fn metadata_target_routes_mirrorlist_index_and_records_for_repeated_handle() {
        let fixture = Fixture::new();
        let mirrorlist = fixture.source.path().join("sources.txt");
        let url = format!("file://{}", fixture.source.path().display());
        std::fs::write(&mirrorlist, &url).unwrap();
        let mut original = HandleTrace::default();
        let mut a = EndTrace::default();
        let mut b = EndTrace::default();
        unsafe {
            let state = set_handle_callbacks(&fixture, &mut original);
            {
                let mut h = state.borrow_mut();
                h.urls = None;
                h.mirrorlisturl = Some(format!("file://{}", mirrorlist.display()));
            }
            let first = new_target(&fixture, &mut a);
            let second = new_target(&fixture, &mut b);
            attach_callbacks(first);
            attach_callbacks(second);
            let mut last = GSList {
                data: second.cast(),
                next: ptr::null_mut(),
            };
            let mut list = GSList {
                data: first.cast(),
                next: &mut last,
            };
            assert_eq!(lr_download_metadata(&mut list, ptr::null_mut()), 1);
            let mirror_len = url.len() as f64;
            assert!(a
                .progress
                .iter()
                .any(|&(_, now, counts)| now == mirror_len && counts == (0, 0)));
            assert!(!b
                .progress
                .iter()
                .any(|&(_, now, counts)| now == mirror_len && counts == (0, 0)));
            for trace in [&a, &b] {
                assert_eq!(trace.borrow_conflicts, 0);
                assert!(!trace.wrong_thread);
                assert!(trace
                    .progress
                    .iter()
                    .any(|&(_, now, counts)| now > mirror_len && counts == (0, 0)));
                assert!(trace.progress.contains(&(5.0, 5.0, (1, 0))));
                assert_eq!(trace.counts, [(1, 1)]);
                assert_eq!(trace.restored_home.as_deref(), Some("/handle-home"));
            }
            assert_eq!(original.progress, 0);
            assert!(original.mirrors.is_empty());
            assert_restored(&state, &mut original);
            lr_metadatatarget_free(first);
            lr_metadatatarget_free(second);
        }
    }

    #[test]
    fn metadata_target_mirror_callbacks_and_counters_distinguish_index_and_record_failure() {
        let fixture = Fixture::new();
        let mut original = HandleTrace::default();
        let mut trace = EndTrace::default();
        unsafe {
            let state = set_handle_callbacks(&fixture, &mut original);
            state.borrow_mut().checks |= LR_CHECK_GPG;
            let progress_slot = state.borrow().progress_closure.clone().unwrap();
            let mirror_slot = state.borrow().hmf_closure.clone().unwrap();
            let target = new_target(&fixture, &mut trace);
            attach_callbacks(target);
            assert_eq!(run_one(target, ptr::null_mut()), 1);
            assert_eq!(trace.calls[0].0, 2);
            assert!(trace
                .mirrors
                .iter()
                .any(|(url, count)| url.ends_with("/repomd.xml.asc") && *count == (0, 0)));
            assert_eq!(trace.counts, [(0, 0)]);
            assert_restored(&state, &mut original);

            state.borrow_mut().checks &= !LR_CHECK_GPG;
            std::fs::remove_file(fixture.source.path().join("repodata/primary")).unwrap();
            trace.mirror_return = Some(CbReturn::Abort);
            assert_eq!(run_one(target, ptr::null_mut()), 1);
            assert_eq!(trace.calls[1].0, 2);
            assert!(trace
                .mirrors
                .iter()
                .any(|(url, count)| url.ends_with("/primary") && *count == (1, 0)));
            assert_eq!(trace.counts, [(0, 0), (1, 1)]);
            assert_eq!(trace.borrow_conflicts, 0);
            assert!(!trace.wrong_thread);
            assert_eq!(original.progress, 0);
            assert!(original.mirrors.is_empty());
            assert_restored(&state, &mut original);
            assert!(Rc::ptr_eq(
                &progress_slot,
                state.borrow().progress_closure.as_ref().unwrap()
            ));
            assert!(Rc::ptr_eq(
                &mirror_slot,
                state.borrow().hmf_closure.as_ref().unwrap()
            ));
            assert!(librepo_core::yum::perform(&state, &mut ResultObj::default()).is_err());
            assert!(original.progress > 0);
            assert_eq!(original.mirrors, ["primary"]);
            lr_metadatatarget_free(target);
        }
    }

    #[test]
    fn metadata_target_callback_errors_leave_next_target_unstarted_and_restore_handle() {
        for (progress_error, expected) in [(true, LrRc::Curl), (false, LrRc::CbInterrupted)] {
            let fixture = Fixture::new();
            let mut original = HandleTrace::default();
            let mut trace = EndTrace {
                progress_error,
                mirror_return: Some(CbReturn::Error),
                ..Default::default()
            };
            let mut later = EndTrace::default();
            unsafe {
                let state = set_handle_callbacks(&fixture, &mut original);
                if !progress_error {
                    std::fs::remove_file(fixture.source.path().join("repodata/primary")).unwrap();
                } else {
                    trace.mirror_return = None;
                }
                let target = new_target(&fixture, &mut trace);
                let peer = new_target(&fixture, &mut later);
                attach_callbacks(target);
                attach_callbacks(peer);
                let mut last = GSList {
                    data: peer.cast(),
                    next: ptr::null_mut(),
                };
                let mut list = GSList {
                    data: target.cast(),
                    next: &mut last,
                };
                let mut err = ptr::null_mut();
                assert_eq!(lr_download_metadata(&mut list, &mut err), 0);
                assert!(!err.is_null());
                assert_eq!((*err).code, expected.code());
                assert_eq!((*err).domain, downloader_domain());
                assert!(!(*target).err.is_null());
                assert!((*peer).err.is_null());
                assert!(trace.calls.is_empty());
                assert!(later.calls.is_empty() && later.progress.is_empty());
                assert_eq!(trace.borrow_conflicts, 0);
                assert_restored(&state, &mut original);
                glib_ffi::g_error_free(err);
                lr_metadatatarget_free(target);
                lr_metadatatarget_free(peer);
            }
        }
    }

    #[test]
    fn metadata_target_cancellation_restores_callbacks_and_excludes_cancelled_records() {
        // The global interrupt flag cannot be set in the main test process.
        const CHILD: &str = "LIBREPO_METADATA_CANCEL_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "downloader_ffi::metadata_contract_tests::metadata_target_cancellation_restores_callbacks_and_excludes_cancelled_records"])
                .env(CHILD, "1")
                .output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let fixture = Fixture::new();
        let mut original = HandleTrace::default();
        let mut trace = EndTrace {
            cancel_records: true,
            ..Default::default()
        };
        unsafe {
            let state = set_handle_callbacks(&fixture, &mut original);
            let target = new_target(&fixture, &mut trace);
            attach_callbacks(target);
            let mut err = ptr::null_mut();
            assert_eq!(run_one(target, &mut err), 0);
            assert_eq!((*err).code, LrRc::Interrupted.code());
            assert_eq!((*target).repomd_records_to_download, 1);
            assert_eq!((*target).repomd_records_downloaded, 0);
            assert!(trace.calls.is_empty());
            assert_restored(&state, &mut original);
            glib_ffi::g_error_free(err);
            lr_metadatatarget_free(target);
        }
    }

    #[test]
    fn metadata_update_seed_keeps_what_zchunk_needs() {
        let text = |s: &'static std::ffi::CStr| s.as_ptr().cast_mut();
        unsafe {
            let mut record: LrYumRepoMdRecord = std::mem::zeroed();
            record.type_ = text(c"primary_zck");
            record.header_checksum = text(c"abcd");
            record.header_checksum_type = text(c"sha256");
            record.timestamp = 1_700_000_001;
            record.size = 5000;
            record.size_header = 300;
            let mut node: glib_ffi::GSList = std::mem::zeroed();
            node.data = (&raw mut record).cast();
            let mut repomd: LrYumRepoMd = std::mem::zeroed();
            repomd.revision = text(c"1700000000");
            repomd.records = &mut node;
            let mut repo: LrYumRepo = std::mem::zeroed();
            repo.destdir = text(c"/nonexistent");
            repo.repomd = text(c"/nonexistent/repomd.xml");
            let mut target: LrMetadataTarget = std::mem::zeroed();
            target.repo = &mut repo;
            target.repomd = &mut repomd;

            let seed = metadata_update_seed(&mut target, &Handle::new().unwrap()).unwrap();
            let seeded = seed.repomd.unwrap();
            assert_eq!(seeded.revision.as_deref(), Some("1700000000"));
            let record = &seeded.records[0];
            assert_eq!(record.header_checksum.as_deref(), Some("abcd"));
            assert_eq!(record.header_checksum_type.as_deref(), Some("sha256"));
            assert_eq!((record.timestamp, record.size, record.size_header), (1_700_000_001, 5000, 300));
        }
    }

    #[test]
    fn metadata_target_update_keeps_transferred_objects_and_existing_path_in_place() {
        let fixture = Fixture::new();
        let src = fixture.source.path().join("repodata");
        let dest = fixture.dest.path().join("repodata");
        std::fs::write(src.join("filelists"), "contents").unwrap();
        std::fs::write(src.join("repomd.xml"), "<repomd><revision>old</revision><data type='primary'><location href='repodata/primary'/></data><data type='filelists'><location href='repodata/filelists'/></data></repomd>").unwrap();
        let mut initial = EndTrace::default();
        let mut trace = EndTrace::default();
        unsafe {
            let state = core_handle_rc_of(fixture.handle).unwrap();
            state.borrow_mut().yumdlist = Some(vec!["primary".into()]);
            let first = new_target(&fixture, &mut initial);
            assert_eq!(run_one(first, ptr::null_mut()), 1);
            let (repo, md) = ((*first).repo, (*first).repomd);
            let (paths, records) = ((*repo).paths, (*md).records);
            let primary = lr_yum_repo_path(repo, c"primary".as_ptr());
            (*first).repo = ptr::null_mut();
            (*first).repomd = ptr::null_mut();
            lr_metadatatarget_free(first);

            std::fs::remove_file(src.join("repomd.xml")).unwrap();
            std::fs::remove_file(src.join("primary")).unwrap();
            std::fs::write(dest.join("repomd.xml"), "not the old index").unwrap();
            {
                let mut h = state.borrow_mut();
                h.update = true;
                h.yumdlist = None;
            }
            let target = new_target(&fixture, &mut trace);
            (*target).repo = repo;
            (*target).repomd = md;
            attach_callbacks(target);
            assert_eq!(run_one(target, ptr::null_mut()), 1);
            assert_eq!(trace.calls[0].0, 0);
            assert_eq!(trace.calls[0].3, "old");
            assert_eq!(trace.counts, [(1, 1)]);
            assert!(trace.progress.iter().all(|&(_, _, count)| count == (1, 0)));
            assert_eq!(((*target).repo, (*target).repomd), (repo, md));
            assert_eq!(((*repo).paths, (*md).records), (paths, records));
            assert_eq!(lr_yum_repo_path(repo, c"primary".as_ptr()), primary);
            assert_eq!(
                std::fs::read_to_string(dest.join("filelists")).unwrap(),
                "contents"
            );
            let num_progress = trace.progress.len();
            assert_eq!(run_one(target, ptr::null_mut()), 1);
            assert_eq!(trace.counts, [(1, 1), (0, 0)]);
            assert_eq!(trace.progress.len(), num_progress);
            assert!((*target).err.is_null());
            lr_metadatatarget_free(target);
        }
    }

    #[test]
    fn metadata_target_publishes_before_terminal_callback_and_replaces_in_place() {
        let fixture = Fixture::new();
        let mut trace = EndTrace {
            destination: Some(fixture.dest.path().join("adopted-primary")),
            ..Default::default()
        };
        unsafe {
            let target = new_target(&fixture, &mut trace);
            let mut list = GSList {
                data: target.cast(),
                next: ptr::null_mut(),
            };
            assert!((*target).repo.is_null() && (*target).repomd.is_null());
            assert_eq!(lr_download_metadata(&mut list, ptr::null_mut()), 1);
            let repo = (*target).repo;
            let repomd = (*target).repomd;
            assert_eq!(trace.calls.len(), 1);
            assert_eq!(trace.calls[0].0, 0);
            assert_eq!(
                trace.calls[0].2,
                fixture
                    .dest
                    .path()
                    .join("repodata/repomd.xml")
                    .to_str()
                    .unwrap()
            );
            assert_eq!(trace.calls[0].3, "one");
            assert!(trace.moved);
            assert_eq!(
                std::fs::read_to_string(trace.destination.as_ref().unwrap()).unwrap(),
                "hello"
            );
            assert_eq!(trace.restored_home.as_deref(), Some("/handle-home"));

            fixture.write_index("two");
            core_handle_rc_of(fixture.handle)
                .unwrap()
                .borrow_mut()
                .yumdlist = Some(vec![]);
            assert_eq!(lr_download_metadata(&mut list, ptr::null_mut()), 1);
            assert_eq!((*target).repo, repo);
            assert_eq!((*target).repomd, repomd);
            assert!((*repo).paths.is_null());
            assert_eq!(trace.counts, [(1, 1), (0, 0)]);
            assert_eq!(trace.calls.len(), 2);
            assert_eq!(trace.calls[1].0, 0);
            assert_eq!(trace.calls[1].3, "two");
            assert!(!(*repomd).records.is_null());
            lr_metadatatarget_free(target);
        }
    }

    #[test]
    fn metadata_target_populates_transferred_views_and_reports_failed_peer() {
        let success = Fixture::new();
        let unsigned = Fixture::new();
        let mut trace = EndTrace::default();
        unsafe {
            let repo = lr_yum_repo_init();
            let repomd = lr_yum_repomd_init();
            let supplied = lr_metadatatarget_new(
                success.handle,
                repo,
                repomd,
                ptr::null_mut(),
                ptr::null_mut(),
            );
            core_handle_rc_of(unsigned.handle)
                .unwrap()
                .borrow_mut()
                .checks |= LR_CHECK_GPG;
            let failed = new_target(&unsigned, &mut trace);
            let mut second = GSList {
                data: supplied.cast(),
                next: ptr::null_mut(),
            };
            let mut first = GSList {
                data: failed.cast(),
                next: &mut second,
            };
            let mut err = ptr::null_mut();
            assert_eq!(lr_download_metadata(&mut first, &mut err), 1);
            assert!(err.is_null());
            assert!(!(*failed).err.is_null());
            assert_eq!(trace.calls.len(), 1);
            assert_eq!(trace.calls[0].0, 2);
            assert!(trace.calls[0].1.contains("signature is not available"));
            assert!(trace.calls[0].2.is_empty());
            assert!(!unsigned.dest.path().join("repodata/primary").exists());
            assert_eq!((*supplied).repo, repo);
            assert_eq!((*supplied).repomd, repomd);
            assert_eq!((*supplied).repomd_records_to_download, 1);
            assert_eq!((*supplied).repomd_records_downloaded, 0);
            let path = cstr(lr_yum_repo_path(repo, c"primary".as_ptr()));
            assert_eq!(std::fs::read_to_string(path).unwrap(), "hello");
            assert_eq!(cstr((*repomd).revision), "one");
            lr_metadatatarget_free(failed);
            // No second free of repo/repomd; ownership transferred in new().
            lr_metadatatarget_free(supplied);
        }
    }

    #[test]
    fn metadata_target_end_error_sets_downloader_gerror() {
        let fixture = Fixture::new();
        let mut trace = EndTrace {
            abort_batch: true,
            ..Default::default()
        };
        unsafe {
            let target = new_target(&fixture, &mut trace);
            let mut list = GSList {
                data: target.cast(),
                next: ptr::null_mut(),
            };
            let mut err = ptr::null_mut();
            assert_eq!(lr_download_metadata(&mut list, &mut err), 0);
            assert!(!err.is_null());
            assert_eq!((*err).domain, downloader_domain());
            assert_eq!((*err).code, LrRc::CbInterrupted.code());
            assert_eq!(trace.calls.len(), 1);
            glib_ffi::g_error_free(err);
            lr_metadatatarget_free(target);
        }
    }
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
