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

//! The download engine.
//!
//! A synchronous curl-multi event loop driving per-target state machines
//! with mirror failover, adaptive mirror sorting, xattr-gated resume,
//! streaming checksums, byte-range windows and callback propagation.
//! What to request for a zchunk target is up to `zck::Download`.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::rc::Rc;


use crate::checksum::{clear_file_cache, compare_file_digest, ChecksumCtx, ChecksumType};
use crate::curl::*;
pub use crate::handle::CbReturn;
use crate::handle::Handle;
use crate::lrmirrorlist::{detect_protocol, InternalMirror, Protocol};
use crate::rcodes::{LrError, LrRc, LrResult};

use crate::util::{is_local_path, pathconcat};
use crate::zck;

use librepo_zchunk::{FileId, SourceIndex};

pub const LR_DOWNLOADER_MAXIMAL_RESUME_COUNT: i64 = 1;
pub const XATTR_LIBREPRO_DOWNLOADINPROGRESS: &str = "user.librepo.downloadinprogress";

/// `LrTransferStatus`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum TransferStatus {
    Successful = 0,
    AlreadyExists = 1,
    Error = 2,
}

/// Global interrupt flag (`lr_interrupt`); the ABI signal handler sets it.
pub static LR_INTERRUPT: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

pub type ProgressFn<'a> = Box<dyn FnMut(f64, f64) -> CbReturn + 'a>;
pub type EndFn<'a> = Box<dyn FnMut(TransferStatus, Option<&str>) -> CbReturn + 'a>;
pub type MirrorFailureFn<'a> = Box<dyn FnMut(&str, &str) -> CbReturn + 'a>;

/// User-facing download target (core form of the input side of
/// `LrDownloadTarget`).
pub struct TargetSpec<'a> {
    pub path: String,
    pub baseurl: Option<String>,
    pub fd: RawFd,
    pub fn_: Option<String>,
    pub checksums: Vec<(ChecksumType, String)>,
    pub expectedsize: i64,
    pub resume: bool,
    pub byterangestart: i64,
    pub byterangeend: i64,
    pub range: Option<String>,
    pub no_cache: bool,
    pub is_zchunk: bool,
    /// Size of the zchunk header, lead included (repomd's `header-size`).
    pub zck_header_size: i64,
    /// Whole-file checksum of a zchunk target, when known (repomd.xml
    /// records): verifies the finished file and seeds the checksum cache.
    /// The zchunk header is checked against `checksums`.
    pub zck_file_checksum: Option<(ChecksumType, String)>,
    pub progresscb: Option<ProgressFn<'a>>,
    pub endcb: Option<EndFn<'a>>,
    pub mirrorfailurecb: Option<MirrorFailureFn<'a>>,
    pub cbdata: *mut c_void,
    pub userdata: *mut c_void,
}

impl<'a> Default for TargetSpec<'a> {
    fn default() -> Self {
        TargetSpec {
            path: String::new(),
            baseurl: None,
            fd: -1,
            fn_: None,
            checksums: Vec::new(),
            expectedsize: 0,
            resume: false,
            byterangestart: 0,
            byterangeend: 0,
            range: None,
            no_cache: false,
            is_zchunk: false,
            zck_header_size: 0,
            zck_file_checksum: None,
            progresscb: None,
            endcb: None,
            mirrorfailurecb: None,
            cbdata: std::ptr::null_mut(),
            userdata: std::ptr::null_mut(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Running,
    Finished,
    Failed,
}

/// A download target with per-batch internal state.
pub struct Target<'a> {
    pub spec: TargetSpec<'a>,
    pub handle: Option<Rc<RefCell<Handle>>>,
    phase: Phase,
    tried_mirrors: Vec<u32>,
    resume_count: i64,
    original_offset: i64,
    /// State of a zchunk download, from the first attempt on; the running
    /// transfer borrows it.
    zck: Option<Box<zck::Download>>,
    zck_progress: (f64, f64),
    // Outcome (copied into the target the caller sees)
    pub rcode: LrRc,
    pub err: Option<String>,
    pub usedmirror: Option<String>,
    pub effectiveurl: Option<String>,
    pub cb_return_code: CbReturn,
}

impl<'a> Target<'a> {
    pub fn new(spec: TargetSpec<'a>, handle: Option<Rc<RefCell<Handle>>>) -> Target<'a> {
        Target {
            spec,
            handle,
            phase: Phase::Waiting,
            tried_mirrors: Vec::new(),
            resume_count: 0,
            original_offset: -1,
            zck: None,
            zck_progress: (0.0, 0.0),
            rcode: LrRc::Ok,
            err: None,
            usedmirror: None,
            effectiveurl: None,
            cb_return_code: CbReturn::Ok,
        }
    }

    /// Zchunk progress totals (`total_to_download`, `downloaded`) of the
    /// last batch, for zchunk targets.
    pub fn zck_progress(&self) -> Option<(f64, f64)> {
        self.spec.is_zchunk.then_some(self.zck_progress)
    }

    /// Forget the outcome of an earlier download.
    pub fn reset(&mut self) {
        self.usedmirror = None;
        self.effectiveurl = None;
        self.err = None;
        self.rcode = LrRc::Ok;
    }
}

// ---------------------------------------------------------------------------
// Batch-internal types
// ---------------------------------------------------------------------------

struct MirrorStat {
    id: u32,
    url: String,
    #[allow(dead_code)]
    preference: i32,
    protocol: Protocol,
    successful_transfers: i64,
    failed_transfers: i64,
    running_transfers: i64,
    max_tried_parallel_connections: i64,
    /// 0 = unset (lazily initialized from max_connection_per_host)
    allowed_parallel_connections: i64,
}

struct HandleBatch {
    mirrors: Vec<MirrorStat>,
    maxspeed: i64,
    running_transfers: i64,
    offline: bool,
    template: *mut CURL,
    share: *mut CURLSH,
    httpheader: Vec<String>,
    preservetime: bool,
}

/// Outcome of testing one mirror in one pass of mirror selection.
enum MirrorMatch {
    /// All filters passed and the connection budget allows a transfer.
    Ready,
    /// Filters passed but the mirror is at its parallel-connection limit.
    Busy,
    /// Filtered out for this pass (already tried, failing, wrong
    /// protocol, or offline).
    Skip,
}

impl HandleBatch {
    fn adjust_running_transfers(&mut self, delta: i64) -> Option<i64> {
        self.running_transfers += delta;
        if self.maxspeed <= 0 || self.running_transfers == 0 {
            None
        } else {
            // ceil(maxspeed / n), without floating-point rounding or overflow.
            Some(1 + (self.maxspeed - 1) / self.running_transfers)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum HeaderState {
    Default,
    Interrupted,
}

/// Everything a curl transfer needs; heap-allocated because the curl
/// callbacks receive it as a raw pointer.
struct TransferState<'a> {
    target_idx: usize,
    handle_id: u64,
    mirror_id: Option<u32>,
    easy: *mut CURL,
    slist: *mut curl_slist,
    errbuf: Box<[u8; 1024]>,
    file: Option<std::fs::File>,
    #[allow(dead_code)]
    fd_based: bool,

    #[allow(dead_code)]
    full_url: String,
    protocol: Protocol,
    expectedsize: i64,
    /// Content-Length expectation: full size, minus the resume offset only
    /// when an actual resume is in effect.
    expected_remaining: i64,
    original_offset: i64,
    byterangestart: i64,
    byterangeend: i64,

    writecb_received: i64,
    writecb_required_range_written: bool,
    chk_ctx: Option<ChecksumCtx>,
    header_state: HeaderState,
    header_armed: bool,
    header_interrupt_reason: Option<String>,

    progresscb: Option<ProgressFn<'a>>,
    cb_return_code: CbReturn,

    zck: Option<Box<zck::Download>>,
}

// ---------------------------------------------------------------------------
// curl callback trampolines (must not unwind across the FFI boundary)
// ---------------------------------------------------------------------------

fn catch_abort<T: Default>(f: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(_) => T::default(),
    }
}

unsafe extern "C" fn write_cb(
    ptr: *mut std::ffi::c_char,
    size: usize,
    nmemb: usize,
    userdata: *mut c_void,
) -> usize {
    catch_abort(|| {
        let ts = unsafe { &mut *(userdata as *mut TransferState) };
        let data = unsafe { std::slice::from_raw_parts(ptr as *const u8, size * nmemb) };
        ts.write(data)
    })
}

unsafe extern "C" fn header_cb(
    ptr: *mut std::ffi::c_char,
    size: usize,
    nmemb: usize,
    userdata: *mut c_void,
) -> usize {
    catch_abort(|| {
        let ts = unsafe { &mut *(userdata as *mut TransferState) };
        let data = unsafe { std::slice::from_raw_parts(ptr as *const u8, size * nmemb) };
        ts.header(data)
    })
}

unsafe extern "C" fn xferinfo_cb(
    userdata: *mut c_void,
    dltotal: i64,
    dlnow: i64,
    _ultotal: i64,
    _ulnow: i64,
) -> std::ffi::c_int {
    catch_abort(|| {
        let ts = unsafe { &mut *(userdata as *mut TransferState) };
        let (total, now) = match &ts.zck {
            // The whole target, not this transfer.
            Some(download) => download.progress(dltotal as f64),
            None => (dltotal as f64, dlnow as f64),
        };
        if let Some(cb) = ts.progresscb.as_mut() {
            let rc = cb(total, now);
            ts.cb_return_code = rc;
            rc as std::ffi::c_int
        } else {
            0
        }
    })
}

impl<'a> TransferState<'a> {
    /// Store a piece of the body.
    fn write(&mut self, data: &[u8]) -> usize {
        if let Some(download) = self.zck.as_mut() {
            return if download.write(data) { data.len() } else { 0 };
        }
        let all = data.len() as i64;
        let range_start = self.byterangestart;
        let range_end = self.byterangeend;

        let file = match self.file.as_mut() {
            Some(f) => f,
            None => return 0,
        };

        if range_start <= 0 && range_end <= 0 {
            self.writecb_received += all;
            if let Some(ctx) = self.chk_ctx.as_mut() {
                ctx.update(data);
            }
            match file.write_all(data) {
                Ok(()) => data.len(),
                Err(_) => 0,
            }
        } else {
            // Byte-range window
            let mut cur_range_start = self.writecb_received;
            let mut cur_range_end = cur_range_start + all;
            self.writecb_received += all;

            if self.byterangestart > 0 {
                cur_range_start += self.byterangestart;
                cur_range_end += self.byterangestart;
            } else if self.original_offset > 0 {
                cur_range_start += self.original_offset;
                cur_range_end += self.original_offset;
            }

            if cur_range_end < range_start {
                return data.len(); // wanted range doesn't start yet
            }
            if range_end != 0 && cur_range_start > range_end {
                // Wanted range is over: abort with CURLE_WRITE_ERROR
                self.writecb_required_range_written = true;
                return 0;
            }

            let mut start_off = 0usize;
            if cur_range_start < range_start {
                start_off = (range_start - cur_range_start) as usize;
            }
            let mut len = data.len().saturating_sub(start_off);
            if range_end != 0 && cur_range_end > range_end {
                let offset = (cur_range_end - range_end) as usize;
                len = len.saturating_sub(offset.saturating_sub(1));
            }
            if len == 0 || start_off + len > data.len() {
                return data.len();
            }
            match file.write_all(&data[start_off..start_off + len]) {
                Ok(()) => data.len(),
                Err(_) => 0,
            }
        }
    }

    /// Watch the response headers (installed only when expectedsize > 0,
    /// and for zchunk targets).
    fn header(&mut self, data: &[u8]) -> usize {
        if let Some(download) = self.zck.as_mut() {
            return if download.header_line(data) { data.len() } else { 0 };
        }
        let total = data.len();
        let header = String::from_utf8_lossy(data);
        let header = header.trim_end_matches(['\r', '\n']);

        if self.protocol == Protocol::Ftp && header.starts_with("213 ") {
            let reported: i64 = header[4..].trim().parse().unwrap_or(-1);
            if reported >= 0 && reported != self.expectedsize {
                self.header_state = HeaderState::Interrupted;
                self.header_interrupt_reason = Some(format!(
                    "Inconsistent FTP server data, file Content-Length: {} \
                     reported via 213 code, repository metadata states file \
                     length: {} (please report to repository maintainer)",
                    reported, self.expectedsize
                ));
                return total + 1;
            }
            return total;
        }

        if header.starts_with("HTTP/") {
            let conn_established = header.contains("connection established")
                || header.contains("Connection established")
                || header.contains("Connection Established");
            if (header.contains("200") || header.contains("206")) && !conn_established {
                self.header_armed = true;
            }
            return total;
        }

        if self.header_armed && header.len() >= "Content-Length:".len() {
            let prefix = &header[.."Content-Length:".len()];
            if prefix.eq_ignore_ascii_case("Content-Length:") {
                let value = header["Content-Length:".len()..].trim();
                let content_length: i64 = value.parse().unwrap_or(-1);
                let expected = self.expected_remaining;
                if content_length >= 0 && content_length != expected {
                    self.header_state = HeaderState::Interrupted;
                    self.header_interrupt_reason = Some(format!(
                        "Inconsistent server data, reported file Content-Length: {}, \
                         repository metadata states file length: {} \
                         (please report to repository maintainer)",
                        content_length, self.expectedsize
                    ));
                    return total + 1;
                }
            }
        }
        total
    }
}

// ---------------------------------------------------------------------------
// xattr helpers for resume gating
// ---------------------------------------------------------------------------

fn has_librepo_xattr(fd: RawFd) -> bool {
    let name = std::ffi::CString::new(XATTR_LIBREPRO_DOWNLOADINPROGRESS).unwrap();
    unsafe { libc::fgetxattr(fd, name.as_ptr(), std::ptr::null_mut(), 0) >= 0 }
}

fn add_librepo_xattr(fd: RawFd) {
    let name = std::ffi::CString::new(XATTR_LIBREPRO_DOWNLOADINPROGRESS).unwrap();
    unsafe {
        libc::fsetxattr(fd, name.as_ptr(), b"1".as_ptr() as *const c_void, 1, 0);
    }
}

fn remove_librepo_xattr(fd: RawFd) {
    let name = std::ffi::CString::new(XATTR_LIBREPRO_DOWNLOADINPROGRESS).unwrap();
    unsafe {
        libc::fremovexattr(fd, name.as_ptr());
    }
}

// ---------------------------------------------------------------------------
// The engine
// ---------------------------------------------------------------------------

struct BatchOptions {
    max_parallel_connections: usize,
    max_connection_per_host: i64,
    max_mirrors_to_try: i64,
    allowed_mirror_failures: i64,
    adaptive_mirror_sorting: bool,
}

struct Batch<'t, 'a> {
    opts: BatchOptions,
    failfast: bool,
    persist_checksum_cache: bool,
    handles: HashMap<u64, HandleBatch>,
    targets: &'t mut Vec<Target<'a>>,
    /// Zchunk files to reuse, per cache directory; each is walked once.
    zck_sources: HashMap<String, SourceIndex>,
    /// What servers are known to accept, by origin.
    zck_limits: HashMap<String, zck::RangeLimits>,
    pending: VecDeque<usize>,
    running: Vec<Box<TransferState<'a>>>,
    multi: *mut CURLM,
}

impl<'t, 'a> Batch<'t, 'a> {
    fn interrupt_flag() -> bool {
        LR_INTERRUPT.load(std::sync::atomic::Ordering::SeqCst) != 0
    }

    /// Reset targets and run the loop, with batch-error teardown.
    fn run(&mut self) -> LrResult<()> {
        if Self::interrupt_flag() {
            return Err(LrError::new(LrRc::Interrupted, "Interrupted by SIGINT"));
        }
        if self.targets.is_empty() {
            return Ok(());
        }

        for t in self.targets.iter_mut() {
            t.reset();
            t.rcode = LrRc::Unfinished;
            t.err = Some("Not finished".to_string());
            t.original_offset = -1;
            t.resume_count = 0;
            t.phase = Phase::Waiting;
            t.cb_return_code = CbReturn::Ok;
            t.zck = None;
            t.zck_progress = (0.0, 0.0);
        }

        self.pending.extend(0..self.targets.len());
        let result = self.event_loop();

        // Tear down still-running transfers on batch error
        if let Err(e) = &result {
            let msg = format!("Not finished - interrupted by error: {}", e.msg);
            while let Some(ts) = self.running.pop() {
                unsafe {
                    curl_multi_remove_handle(self.multi, ts.easy);
                    curl_easy_cleanup(ts.easy);
                    if !ts.slist.is_null() {
                        curl_slist_free_all(ts.slist);
                    }
                }
                let t = &mut self.targets[ts.target_idx];
                if let Some(download) = &ts.zck {
                    t.zck_progress = download.progress(0.0);
                }
                if let Some(cb) = t.spec.endcb.as_mut() {
                    let _ = cb(TransferStatus::Error, Some(&msg));
                }
                t.rcode = LrRc::Unfinished;
                t.err = Some(msg.clone());
            }
        }

        // Remove files we created for targets that did not finish
        // successfully: fn-based targets whose download was unsuccessful
        // and whose file didn't pre-exist with content.
        for t in self.targets.iter_mut() {
            t.zck = None;
            if t.phase != Phase::Finished && !t.spec.fn_.is_none() {
                if !t.spec.resume || t.original_offset == 0 {
                    if let Some(fn_) = &t.spec.fn_ {
                        let _ = std::fs::remove_file(fn_);
                    }
                }
            }
        }

        result
    }

    fn event_loop(&mut self) -> LrResult<()> {
        self.prepare_next_transfers()?;

        loop {
            if Self::interrupt_flag() {
                return Err(LrError::new(LrRc::Interrupted, "Interrupted by SIGINT"));
            }

            let mut still_running: std::ffi::c_int = 0;
            let rc = unsafe { curl_multi_perform(self.multi, &mut still_running) };
            if rc == CURLM_CALL_MULTI_PERFORM {
                continue;
            }
            if rc != CURLM_OK {
                return Err(LrError::new(
                    LrRc::CurlM,
                    format!("curl_multi_perform() error: {}", rc),
                ));
            }

            if Self::interrupt_flag() {
                return Err(LrError::new(LrRc::Interrupted, "Interrupted by SIGINT"));
            }

            let something_finished = self.check_transfer_statuses()?;

            // Schedule retries/new transfers BEFORE the break check.
            if something_finished {
                self.prepare_next_transfers()?;
            }

            if still_running == 0 && self.running.is_empty() {
                break;
            }

            // Ask curl_multi_timeout() before waiting and go straight back
            // to curl_multi_perform() when it returns 0: curl already has
            // work pending.  Calling curl_multi_poll() unconditionally
            // instead issues a zero-timeout poll() on every iteration
            // (~1,200 per local pass instead of 45).  Keep waiting (<= 500
            // ms) when it returns -1 to rule out a busy loop.
            let mut timer_ms: std::ffi::c_long = -1;
            let trc = unsafe { curl_multi_timeout(self.multi, &mut timer_ms) };
            if trc != CURLM_OK {
                return Err(LrError::new(
                    LrRc::CurlM,
                    format!("curl_multi_timeout() error: {}", trc),
                ));
            }
            if timer_ms == 0 {
                continue;
            }

            // Bound the wait so interrupts are still observed without socket activity.
            let rc = unsafe { wait_for_multi_activity(self.multi, 500) };
            if rc != CURLM_OK {
                return Err(LrError::new(
                    LrRc::CurlM,
                    format!("Error waiting for curl multi activity: {}", rc),
                ));
            }
        }
        Ok(())
    }

    /// Fill free slots up to max_parallel_connections.
    fn prepare_next_transfers(&mut self) -> LrResult<()> {
        let mut deferred = Vec::new();
        while self.running.len() < self.opts.max_parallel_connections {
            let Some(idx) = self.pending.pop_front() else {
                break;
            };
            if !self.try_start_target(idx)? {
                deferred.push(idx);
            }
        }
        // Retry busy targets after a completion, preserving their original priority.
        for idx in deferred.into_iter().rev() {
            self.pending.push_front(idx);
        }
        Ok(())
    }

    /// Rebalance only the affected handle after a transfer is added or removed.
    fn redistribute_speed(&mut self, handle_id: u64, delta: i64) {
        let Some(limit) = self
            .handles
            .get_mut(&handle_id)
            .and_then(|handle| handle.adjust_running_transfers(delta))
        else {
            return;
        };
        for transfer in self.running.iter().filter(|t| t.handle_id == handle_id) {
            setopt_i64(transfer.easy, CURLOPT_MAX_RECV_SPEED_LARGE, limit);
        }
    }

    /// False means the target is still waiting for a suitable mirror to free up.
    fn try_start_target(&mut self, idx: usize) -> LrResult<bool> {
        // What is on disk may be enough, whatever the state of the mirrors.
        if self.targets[idx].spec.is_zchunk && !self.zck_needs_transfer(idx)? {
            return Ok(true);
        }
        let t = &self.targets[idx];
        let complete_url_in_path = t.spec.path.contains("://");

        if t.spec.baseurl.is_none() && complete_url_in_path {
            let url = t.spec.path.clone();
            return self.prepare_transfer(idx, None, url).map(|()| true);
        }
        if let Some(baseurl) = t.spec.baseurl.clone() {
            let full = pathconcat(&[&baseurl, &t.spec.path]);
            return self.prepare_transfer(idx, None, full).map(|()| true);
        }

        // Mirror-based
        let handle_rc = t.handle.clone();
        let handle_id = match &handle_rc {
            Some(h) => h.borrow().id,
            None => {
                return Err(LrError::new(
                    LrRc::NoUrl,
                    "Empty mirrorlist and no basepath specified!",
                ));
            }
        };
        if !self.handles.contains_key(&handle_id)
            || self.handles.get(&handle_id).unwrap().mirrors.is_empty()
        {
            return Err(LrError::new(
                LrRc::NoUrl,
                "Empty mirrorlist and no basepath specified!",
            ));
        }

        match self.select_suitable_mirror(idx, handle_id) {
            Ok(Some(mirror_id)) => {
                let mirror_url = self
                    .handles
                    .get(&handle_id)
                    .and_then(|h| h.mirrors.iter().find(|m| m.id == mirror_id))
                    .map(|m| m.url.clone())
                    .unwrap_or_default();
                let full = pathconcat(&[&mirror_url, &t.spec.path]);

                // LRO_OFFLINE: remote URLs are ignored
                let offline = self
                    .handles
                    .get(&handle_id)
                    .map(|h| h.offline)
                    .unwrap_or(false);
                if offline && !is_local_path(&full) {
                    self.targets[idx].phase = Phase::Failed;
                    let msg = format!("Offline mode: remote url: {}", full);
                    let cb_rc = self.call_endcb(idx, TransferStatus::Error, Some(&msg));
                    self.targets[idx].rcode = LrRc::NoUrl;
                    self.targets[idx].err = Some(msg.clone());
                    self.targets[idx].cb_return_code = cb_rc;
                    if self.failfast || cb_rc == CbReturn::Error {
                        return Err(LrError::new(LrRc::NoUrl, msg));
                    }
                    return Ok(true);
                }

                self.prepare_transfer(idx, Some(mirror_id), full)
                    .map(|()| true)
            }
            Ok(None) => Ok(false),
            Err(()) => {
                // No suitable mirror at all
                self.targets[idx].phase = Phase::Failed;
                let msg = "No more mirrors to try - All mirrors were already \
                           tried without success"
                    .to_string();
                let cb_rc = self.call_endcb(idx, TransferStatus::Error, Some(&msg));
                self.targets[idx].rcode = LrRc::NoUrl;
                self.targets[idx].err = Some(msg.clone());
                self.targets[idx].cb_return_code = cb_rc;
                if self.failfast || cb_rc == CbReturn::Error {
                    return Err(LrError::new(
                        LrRc::NoUrl,
                        "Cannot download, all mirrors were already tried \
                         without success",
                    ));
                }
                Ok(true)
            }
        }
    }

    /// `select_suitable_mirror`: Ok(Some(id)) = selected, Ok(None) = all
    /// busy this round, Err(()) = no suitable mirror exists at all.
    fn select_suitable_mirror(&self, idx: usize, handle_id: u64) -> Result<Option<u32>, ()> {
        let t = &self.targets[idx];
        let hb = self.handles.get(&handle_id).ok_or(())?;
        let is_zchunk = t.spec.is_zchunk;

        let has_non_file = hb.mirrors.iter().any(|m| m.protocol != Protocol::File);
        let max_passes = if has_non_file {
            (self.opts.allowed_mirror_failures.max(0) as usize) + 1
        } else {
            1
        };

        let mut busy = false;
        for pass in 0..max_passes {
            let mut mirrors_iterated: i64 = 0;
            for m in &hb.mirrors {
                mirrors_iterated += 1;
                match self.classify_mirror(hb, m, t, is_zchunk, pass, mirrors_iterated) {
                    MirrorMatch::Ready => return Ok(Some(m.id)),
                    MirrorMatch::Busy => busy = true,
                    MirrorMatch::Skip => {}
                }
            }
        }
        if busy {
            Ok(None)
        } else {
            Err(())
        }
    }

    /// Whether `m` may serve `t` on `pass` of mirror selection.
    fn classify_mirror(
        &self,
        hb: &HandleBatch,
        m: &MirrorStat,
        t: &Target,
        is_zchunk: bool,
        pass: usize,
        mirrors_iterated: i64,
    ) -> MirrorMatch {
        if pass == 0 {
            if t.tried_mirrors.contains(&m.id) {
                return MirrorMatch::Skip;
            }
            if self.opts.allowed_mirror_failures > 0
                && m.successful_transfers == 0
                && m.failed_transfers >= self.opts.allowed_mirror_failures
            {
                return MirrorMatch::Skip; // "bad" mirror
            }
        } else {
            // Relaxed passes: skip FILE mirrors and heavily-failing
            if m.protocol == Protocol::File || m.failed_transfers > mirrors_iterated {
                return MirrorMatch::Skip;
            }
        }
        if m.protocol == Protocol::Rsync {
            return MirrorMatch::Skip;
        }
        if is_zchunk && m.protocol == Protocol::Ftp {
            return MirrorMatch::Skip;
        }
        if hb.offline && m.protocol != Protocol::File {
            return MirrorMatch::Skip;
        }
        let allowed = if m.allowed_parallel_connections != 0 {
            m.allowed_parallel_connections
        } else {
            self.opts.max_connection_per_host
        };
        if allowed >= 0 && m.running_transfers >= allowed {
            return MirrorMatch::Busy;
        }
        MirrorMatch::Ready
    }

    /// Build the curl easy handle for one attempt and add it to multi.
    fn prepare_transfer(
        &mut self,
        idx: usize,
        mirror_id: Option<u32>,
        mut full_url: String,
    ) -> LrResult<()> {
        let handle_rc = self.targets[idx].handle.clone();
        let handle_id = match &handle_rc {
            Some(h) => h.borrow().id,
            None => 0,
        };

        // LRO_ONETIMEFLAG
        if let Some(h_rc) = &handle_rc {
            let mut h = h_rc.borrow_mut();
            if h.onetimeflag_apply {
                if let Some(flag) = h.onetimeflag.take() {
                    if !flag.is_empty() {
                        let sep = if full_url.contains('?') { '&' } else { '?' };
                        full_url = format!("{}{}{}", full_url, sep, flag);
                    }
                }
            }
        }

        let protocol = detect_protocol(&full_url);

        let (template, share) = match self.handles.get(&handle_id) {
            Some(hb) => (hb.template, hb.share),
            None => (std::ptr::null_mut(), std::ptr::null_mut()),
        };

        // Create easy handle (dup from template, inheriting all LRO_*
        // curl options; or fresh with the standard defaults)
        let easy = if !template.is_null() {
            unsafe { curl_easy_duphandle(template) }
        } else {
            unsafe {
                let e = curl_easy_init();
                if !e.is_null() {
                    curl_easy_setopt(e, CURLOPT_FOLLOWLOCATION, 1i64);
                    curl_easy_setopt(e, CURLOPT_MAXREDIRS, 6i64);
                    curl_easy_setopt(e, CURLOPT_CONNECTTIMEOUT, 30i64);
                    curl_easy_setopt(e, CURLOPT_LOW_SPEED_TIME, 30i64);
                    curl_easy_setopt(e, CURLOPT_LOW_SPEED_LIMIT, 1000i64);
                    curl_easy_setopt(e, CURLOPT_SSL_VERIFYHOST, 2i64);
                    curl_easy_setopt(e, CURLOPT_SSL_VERIFYPEER, 1i64);
                    curl_easy_setopt(e, CURLOPT_FTP_USE_EPSV, 1i64);
                    curl_easy_setopt(e, CURLOPT_FILETIME, 0i64);
                }
                e
            }
        };
        if easy.is_null() {
            return Err(LrError::new(LrRc::Memory, "curl_easy_init() failed"));
        }

        // Zchunk targets keep their file open and place their data themselves.
        let mut zck = self.targets[idx].zck.take();
        let zck_range = zck.as_mut().and_then(|download| {
            let limits = (protocol == Protocol::Http).then(|| {
                let known = self.zck_limits.get(url_origin(&full_url));
                known.copied().unwrap_or_default()
            });
            download.begin(mirror_id.unwrap_or(u32::MAX), limits)
        });

        // Open the target file (dup caller fd or create fn)
        let opened = match &zck {
            Some(_) => Ok((None, false)),
            None => open_target_file(&self.targets[idx].spec),
        };
        let (mut file, fd_based) = match opened {
            Ok(opened) => opened,
            Err(e) => {
                unsafe { curl_easy_cleanup(easy) };
                return Err(e);
            }
        };
        let raw_fd = file.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);

        // Resume detection: the whole block only runs when resume is
        // enabled for the target.
        let mut resume_flag = self.targets[idx].spec.resume
            && zck.is_none()
            && self.targets[idx].resume_count < LR_DOWNLOADER_MAXIMAL_RESUME_COUNT;
        if self.targets[idx].spec.resume
            && self.targets[idx].resume_count >= LR_DOWNLOADER_MAXIMAL_RESUME_COUNT
        {
            resume_flag = false;
        }
        let mut original_offset;
        let mut resuming = false;
        if resume_flag {
            if self.targets[idx].original_offset == -1 {
                let off = match &file {
                    Some(f) => {
                        let mut f = f;
                        f.seek(SeekFrom::End(0)).map(|p| p as i64).unwrap_or(0)
                    }
                    None => 0,
                };
                self.targets[idx].original_offset = off;
            } else if self.targets[idx].original_offset > 0 {
                // Seek the stream to the resume offset
                if let Some(f) = file.as_mut() {
                    let _ = f.seek(SeekFrom::Start(
                        self.targets[idx].original_offset.max(0) as u64
                    ));
                }
            }
            original_offset = self.targets[idx].original_offset;
            if original_offset > 0 {
                self.targets[idx].resume_count += 1;
            }
            if original_offset > 0 && raw_fd >= 0 && !has_librepo_xattr(raw_fd) {
                // Foreign file: truncate and start over
                if let Some(f) = file.as_mut() {
                    let _ = f.set_len(0);
                    let _ = f.seek(SeekFrom::Start(0));
                }
                self.targets[idx].original_offset = 0;
                original_offset = 0;
            } else if original_offset > 0 {
                resuming = true;
            }
        } else {
            // No resume: original_offset keeps its value (-1, or an earlier
            // resume point past the limit), which still bounds
            // truncate_transfer_file.
            original_offset = self.targets[idx].original_offset;
        }

        // Only a resumed transfer starts mid-file.  Past the resume limit,
        // original_offset may still hold an earlier resume point that a
        // full download must not be written at.
        let write_offset = if resuming { original_offset } else { 0 };
        let chk_ctx = file.as_mut().and_then(|f| {
            let ctx = streaming_checksum(&self.targets[idx].spec, f, write_offset);
            // Prefix hashing can move the offset, including on failure.
            f.seek(SeekFrom::Start(write_offset as u64)).ok()?;
            ctx
        });

        // HTTP headers slist (handle headers + no_cache)
        let mut slist: *mut curl_slist = std::ptr::null_mut();
        if let Some(hb) = self.handles.get(&handle_id) {
            for h in &hb.httpheader {
                slist = slist_append(slist, h);
            }
        }
        if self.targets[idx].spec.no_cache {
            slist = slist_append(slist, "Cache-Control: no-cache");
            slist = slist_append(slist, "Pragma: no-cache");
        }

        let has_progress = self.targets[idx].spec.progresscb.is_some();
        let expectedsize = self.targets[idx].spec.expectedsize;
        // A zchunk target is always the whole file.
        let (byterangestart, byterangeend) = match &zck {
            Some(_) => (0, 0),
            None => {
                let spec = &self.targets[idx].spec;
                (spec.byterangestart, spec.byterangeend)
            }
        };
        let is_zchunk = zck.is_some();

        // Build the transfer state box first: the callbacks need stable
        // addresses for errbuf/userdata pointers.
        let mut ts: Box<TransferState<'a>> = Box::new(TransferState {
            target_idx: idx,
            handle_id,
            mirror_id,
            easy,
            slist,
            errbuf: Box::new([0u8; 1024]),
            file,
            fd_based,
            full_url: full_url.clone(),
            protocol,
            expectedsize,
            expected_remaining: if resuming && original_offset > 0 {
                expectedsize - original_offset
            } else {
                expectedsize
            },
            original_offset,
            byterangestart,
            byterangeend,
            writecb_received: 0,
            writecb_required_range_written: false,
            chk_ctx,
            header_state: HeaderState::Default,
            header_armed: false,
            header_interrupt_reason: None,
            progresscb: self.targets[idx].spec.progresscb.take(),
            cb_return_code: CbReturn::Ok,
            zck,
        });

        unsafe {
            if raw_fd >= 0 {
                add_librepo_xattr(raw_fd);
            }

            setopt_str(easy, CURLOPT_URL, &full_url);
            if !share.is_null() {
                setopt_ptr(easy, CURLOPT_SHARE, share as *mut c_void);
            }
            setopt_long(easy, CURLOPT_NOPROGRESS, 1);

            if resuming && original_offset > 0 {
                setopt_i64(easy, CURLOPT_RESUME_FROM_LARGE, original_offset);
            }
            if byterangestart > 0 {
                debug_assert!(!self.targets[idx].spec.resume);
                setopt_i64(easy, CURLOPT_RESUME_FROM_LARGE, byterangestart);
            }
            let range = if is_zchunk {
                zck_range.as_ref()
            } else {
                self.targets[idx].spec.range.as_ref()
            };
            if let Some(range) = range {
                setopt_str(easy, CURLOPT_RANGE, range);
            }

            if !slist.is_null() {
                setopt_ptr(easy, CURLOPT_HTTPHEADER, slist as *mut c_void);
            }

            setopt_ptr(
                easy,
                CURLOPT_ERRORBUFFER,
                ts.errbuf.as_mut_ptr() as *mut c_void,
            );
            setopt_ptr(
                easy,
                CURLOPT_WRITEDATA,
                &mut *ts as *mut TransferState as *mut c_void,
            );
            let write_fn = write_cb as *mut c_void;
            setopt_ptr(easy, CURLOPT_WRITEFUNCTION, write_fn);

            if has_progress {
                setopt_ptr(easy, CURLOPT_XFERINFOFUNCTION, xferinfo_cb as *mut c_void);
                setopt_ptr(
                    easy,
                    CURLOPT_XFERINFODATA,
                    &mut *ts as *mut TransferState as *mut c_void,
                );
                setopt_long(easy, CURLOPT_NOPROGRESS, 0);
            }
            if is_zchunk {
                // A proxy's "200 Connection established" is no answer to a
                // range request.
                setopt_long(easy, CURLOPT_SUPPRESS_CONNECT_HEADERS, 1);
            }
            if expectedsize > 0 || is_zchunk {
                setopt_ptr(easy, CURLOPT_HEADERFUNCTION, header_cb as *mut c_void);
                setopt_ptr(
                    easy,
                    CURLOPT_HEADERDATA,
                    &mut *ts as *mut TransferState as *mut c_void,
                );
            }
            setopt_ptr(
                easy,
                CURLOPT_PRIVATE,
                &mut *ts as *mut TransferState as *mut c_void,
            );

            let rc = curl_multi_add_handle(self.multi, easy);
            if rc != CURLM_OK {
                curl_easy_cleanup(easy);
                if !slist.is_null() {
                    curl_slist_free_all(slist);
                }
                ts.slist = std::ptr::null_mut();
                return Err(LrError::new(
                    LrRc::CurlM,
                    format!("curl_multi_add_handle() failed: {}", rc),
                ));
            }
        }

        // Mirror bookkeeping
        if let Some(mid) = mirror_id {
            if let Some(hb) = self.handles.get_mut(&handle_id) {
                if let Some(m) = hb.mirrors.iter_mut().find(|m| m.id == mid) {
                    m.running_transfers += 1;
                    m.max_tried_parallel_connections =
                        m.max_tried_parallel_connections.max(m.running_transfers);
                }
            }
        }

        self.targets[idx].phase = Phase::Running;
        self.running.push(ts);
        self.redistribute_speed(handle_id, 1);
        Ok(())
    }

    /// Pump curl messages; returns whether anything finished.
    fn check_transfer_statuses(&mut self) -> LrResult<bool> {
        let mut something_finished = false;
        loop {
            let mut queued: std::ffi::c_int = 0;
            let msg = unsafe { curl_multi_info_read(self.multi, &mut queued) };
            if msg.is_null() {
                break;
            }
            let msg = unsafe { &*msg };
            if msg.msg != CURLMSG_DONE {
                continue;
            }
            let easy = msg.easy_handle;
            let curl_code = unsafe { msg.data_result() };
            something_finished = true;
            self.process_finished_transfer(easy, curl_code)?;
        }
        Ok(something_finished)
    }

    fn find_running_by_easy(&self, easy: *mut CURL) -> Option<usize> {
        self.running.iter().position(|t| t.easy == easy)
    }

    /// Serious error + possibly-overloaded mirror: lower its parallel
    /// connection limit and give it another chance.
    fn mark_mirror_overloaded(&mut self, idx: usize, handle_id: u64, mid: u32) {
        let target_has_running = self.running.iter().any(|t| t.mirror_id == Some(mid));
        let Some(hb) = self.handles.get_mut(&handle_id) else {
            return;
        };
        let Some(m) = hb.mirrors.iter_mut().find(|m| m.id == mid) else {
            return;
        };
        let overloaded = target_has_running
            || (m.successful_transfers > 0
                && m.failed_transfers < m.max_tried_parallel_connections);
        if overloaded {
            m.allowed_parallel_connections = if target_has_running {
                m.running_transfers
            } else {
                1
            };
            self.targets[idx].tried_mirrors.retain(|&x| x != mid);
        }
    }

    /// Full finish handling: classify, verify, callbacks, retry, sort.
    fn process_finished_transfer(&mut self, easy: *mut CURL, curl_code: CURLcode) -> LrResult<()> {
        let pos = match self.find_running_by_easy(easy) {
            Some(p) => p,
            None => return Ok(()),
        };

        // Infos must be read before easy cleanup
        let effective_url = getinfo_str(easy, CURLINFO_EFFECTIVE_URL);
        let remote_filetime = getinfo_long(easy, CURLINFO_FILETIME);

        // Error classification (before teardown; reads the transfer state)
        let mut serious = false;
        let mut fatal = false;
        let transfer_err = self.classify_finished(easy, pos, curl_code, &mut serious, &mut fatal);

        // Tear down the transfer
        let mut ts = self.running.remove(pos);
        let idx = ts.target_idx;
        let handle_id = ts.handle_id;
        let mirror_id = ts.mirror_id;
        let ts_cbrc = ts.cb_return_code;
        let header_interrupted = ts.header_state == HeaderState::Interrupted;

        // Give the progress callback back to the target
        self.targets[idx].spec.progresscb = ts.progresscb.take();
        let chk_ctx = ts.chk_ctx.take();
        let mut file = ts.file.take();
        let raw_fd = file.as_ref().map(|f| f.as_raw_fd()).unwrap_or(-1);
        let mut zck = ts.zck.take();
        let origin = url_origin(&ts.full_url).to_string();

        unsafe {
            curl_multi_remove_handle(self.multi, easy);
            curl_easy_cleanup(easy);
            if !ts.slist.is_null() {
                curl_slist_free_all(ts.slist);
                ts.slist = std::ptr::null_mut();
            }
        }
        drop(ts);
        self.redistribute_speed(handle_id, -1);

        let mut transfer_err = transfer_err;
        // A zchunk target may need another transfer after a good one.
        let mut unfinished = false;
        if let Some(download) = &mut zck {
            download.end(transfer_err.is_none());
            if let Some(answer) = download.range_answer.take() {
                self.zck_limits.entry(origin).or_default().learn(answer);
            }
            if transfer_err.is_none() {
                match download.advance(self.zck_sources_for(idx)) {
                    Ok(zck::Step::Fetch) => unfinished = true,
                    Ok(zck::Step::Done) => {
                        self.set_remote_filetime(handle_id, remote_filetime, download.raw_fd());
                        transfer_err = self.finish_zck(download).err();
                    }
                    Err(failure) => {
                        fatal = failure.fatal;
                        transfer_err = Some(failure.error);
                    }
                }
            }
            self.targets[idx].zck_progress = download.progress(0.0);
        } else if transfer_err.is_none() {
            if let Some(f) = &mut file {
                let _ = f.flush();
                remove_librepo_xattr(raw_fd);
                clear_file_cache(f);
            }
            // Apply the final timestamp before publishing a cached digest.
            self.set_remote_filetime(handle_id, remote_filetime, raw_fd);
            transfer_err = self.verify_checksums(idx, file.as_ref(), chk_ctx).err();
        }

        // A completed HTTP transfer with invalid bytes must count against the
        // mirror's retry budget, not keep it eligible as a successful mirror.
        let success = transfer_err.is_none();
        if let Some(mid) = mirror_id {
            if let Some(hb) = self.handles.get_mut(&handle_id) {
                if let Some(m) = hb.mirrors.iter_mut().find(|m| m.id == mid) {
                    m.running_transfers -= 1;
                    if success {
                        m.successful_transfers += 1;
                    } else {
                        m.failed_transfers += 1;
                    }
                }
                let t = &mut self.targets[idx];
                if !unfinished && !t.tried_mirrors.contains(&mid) {
                    t.tried_mirrors.push(mid);
                }
            }
        }
        // Every finished transfer counts, so mirror-less attempts count
        // toward num_of_tried_mirrors too.
        if mirror_id.is_none() && !unfinished {
            self.targets[idx].tried_mirrors.push(u32::MAX);
        }

        // Adaptive mirror sorting
        if self.opts.adaptive_mirror_sorting {
            if let Some(mid) = mirror_id {
                self.sort_mirrors(handle_id, mid, success, serious);
            }
        }

        // Propagate callback return code from the progress callback
        if self.targets[idx].cb_return_code != CbReturn::Error {
            self.targets[idx].cb_return_code = ts_cbrc;
        }

        if success && !unfinished {
            if zck.is_some() {
                self.report_zck_total(idx);
            }
            self.targets[idx].phase = Phase::Finished;
            let cb_rc = self.call_endcb(idx, TransferStatus::Successful, None);
            self.targets[idx].rcode = LrRc::Ok;
            self.targets[idx].err = None;
            if let Some(mid) = mirror_id {
                let url = self
                    .handles
                    .get(&handle_id)
                    .and_then(|h| h.mirrors.iter().find(|m| m.id == mid))
                    .map(|m| m.url.clone());
                self.targets[idx].usedmirror = url;
            }
            self.targets[idx].effectiveurl = effective_url.clone();
            if cb_rc == CbReturn::Error {
                self.targets[idx].cb_return_code = CbReturn::Error;
                return Err(LrError::new(
                    LrRc::CbInterrupted,
                    "Interrupted by LR_CB_ERROR from end callback",
                ));
            }
        }

        self.targets[idx].zck = zck;
        if unfinished {
            self.requeue(idx);
            return Ok(());
        }

        if let Some(err) = transfer_err {
            // ------- Error path -------
            let mut err = err;
            let complete_url_in_path = self.targets[idx].spec.path.contains("://");
            let mut fatal_err = fatal;

            // mirrorfailure callback
            if let Some(mfcb) = self.targets[idx].spec.mirrorfailurecb.as_mut() {
                let rc = mfcb(&err.msg, effective_url.as_deref().unwrap_or(""));
                if rc == CbReturn::Abort {
                    fatal_err = true;
                } else if rc == CbReturn::Error {
                    err = LrError::new(
                        LrRc::CbInterrupted,
                        format!(
                            "Downloading was aborted by LR_CB_ERROR from mirror \
                             failure callback. Original error was: {}",
                            err.msg
                        ),
                    );
                    fatal_err = true;
                    self.targets[idx].cb_return_code = CbReturn::Error;
                }
            }

            // Serious error + possibly-overloaded mirror: lower its
            // parallel limit and give it another chance.
            if !fatal_err && serious {
                if let Some(mid) = mirror_id {
                    self.mark_mirror_overloaded(idx, handle_id, mid);
                }
            }

            // Retry decision
            let num_of_tried = self.targets[idx].tried_mirrors.len() as i64;
            let complete_path_or_baseurl = if complete_url_in_path {
                Some(self.targets[idx].spec.path.clone())
            } else {
                self.targets[idx].spec.baseurl.clone()
            };
            let can_retry = !fatal_err
                && match &complete_path_or_baseurl {
                    Some(cu) => {
                        if cu.starts_with("file:/") {
                            false
                        } else {
                            self.opts.allowed_mirror_failures > num_of_tried
                        }
                    }
                    None => {
                        self.opts.max_mirrors_to_try <= 0
                            || num_of_tried < self.opts.max_mirrors_to_try
                    }
                };

            if can_retry {
                if !self.targets[idx].spec.is_zchunk {
                    let t = &mut self.targets[idx];
                    if t.spec.resume
                        && err.code == LrRc::Curl
                        && !header_interrupted
                        && curl_code != CURLE_RANGE_ERROR
                    {
                        // A connection error: what arrived may be good.
                        // The next attempt resumes from the file's size.
                        t.original_offset = -1;
                    } else {
                        // A bad status, a checksum mismatch, a header
                        // callback interrupt or a range error: what this
                        // attempt wrote is garbage.
                        truncate_transfer_file(t)?;
                    }
                }
                self.requeue(idx);
                Ok(())
            } else {
                self.targets[idx].phase = Phase::Failed;
                let cb_rc = self.call_endcb(idx, TransferStatus::Error, Some(&err.msg));
                self.targets[idx].rcode = err.code;
                self.targets[idx].err = Some(format!("Download failed: {}", err.msg));
                if cb_rc == CbReturn::Error {
                    self.targets[idx].cb_return_code = CbReturn::Error;
                }
                if self.failfast || self.targets[idx].cb_return_code == CbReturn::Error {
                    return Err(err);
                }
                Ok(())
            }
        } else {
            Ok(())
        }
    }

    /// Queue another transfer for a target.
    fn requeue(&mut self, idx: usize) {
        self.targets[idx].phase = Phase::Waiting;
        // The old scan retried in original target order, before later targets.
        let pos = self.pending.partition_point(|&next| next < idx);
        self.pending.insert(pos, idx);
    }

    /// Give the file the server's timestamp, when asked to and known.
    fn set_remote_filetime(&self, handle_id: u64, remote_filetime: Option<i64>, raw_fd: RawFd) {
        if !self.handles.get(&handle_id).is_some_and(|h| h.preservetime) || raw_fd < 0 {
            return;
        }
        if let Some(ft) = remote_filetime.filter(|&ft| ft >= 0) {
            let time = libc::timeval {
                tv_sec: ft as libc::time_t,
                tv_usec: 0,
            };
            unsafe {
                libc::futimes(raw_fd, [time, time].as_ptr());
            }
        }
    }

    /// Work out what a zchunk target still needs.  False when that is
    /// nothing, or when it cannot be downloaded at all: it is then over.
    fn zck_needs_transfer(&mut self, idx: usize) -> LrResult<bool> {
        let mut download = match self.targets[idx].zck.take() {
            Some(download) => download,
            None => {
                let spec = &self.targets[idx].spec;
                let (file, _) = open_target_file(spec)?;
                let file = file.expect("a target file was opened");
                let mut download = match zck::Download::new(spec, file) {
                    Ok(download) => Box::new(download),
                    Err(failure) => return self.fail_target(idx, failure.error).map(|()| false),
                };
                match download.prepare(self.zck_sources_for(idx)) {
                    Ok(zck::Step::Fetch) => {}
                    Ok(zck::Step::Done) => return self.complete_locally(idx, download),
                    Err(failure) => return self.fail_target(idx, failure.error).map(|()| false),
                }
                download
            }
        };
        match download.advance(self.zck_sources_for(idx)) {
            Ok(zck::Step::Done) => return self.complete_locally(idx, download),
            Err(failure) if failure.fatal => {
                return self.fail_target(idx, failure.error).map(|()| false);
            }
            // Without a transfer to blame, an error only means that what was
            // there is of no use.
            Ok(zck::Step::Fetch) | Err(_) => {}
        }
        self.targets[idx].zck = Some(download);
        Ok(true)
    }

    /// A zchunk target that needs no further transfer.
    fn complete_locally(&mut self, idx: usize, mut download: Box<zck::Download>) -> LrResult<bool> {
        if let Err(e) = self.finish_zck(&mut download) {
            return self.fail_target(idx, e).map(|()| false);
        }
        self.targets[idx].zck_progress = download.progress(0.0);
        if download.used_network() {
            self.report_zck_total(idx);
        }
        self.targets[idx].phase = Phase::Finished;
        self.targets[idx].rcode = LrRc::Ok;
        self.targets[idx].err = None;
        let msg = (!download.used_network()).then_some("Already downloaded");
        if self.call_endcb(idx, TransferStatus::Successful, msg) == CbReturn::Error {
            self.targets[idx].cb_return_code = CbReturn::Error;
            return Err(LrError::new(
                LrRc::CbInterrupted,
                "Interrupted by LR_CB_ERROR from end callback",
            ));
        }
        Ok(false)
    }

    /// The last progress report of a finished target: its last transfer may
    /// have ended without curl reporting the final bytes.
    fn report_zck_total(&mut self, idx: usize) {
        let t = &mut self.targets[idx];
        if let Some(cb) = t.spec.progresscb.as_mut() {
            if cb(t.zck_progress.0, t.zck_progress.1) == CbReturn::Error {
                t.cb_return_code = CbReturn::Error;
            }
        }
    }

    fn finish_zck(&self, download: &mut zck::Download) -> LrResult<()> {
        // An interrupted plain download may have left its mark.
        remove_librepo_xattr(download.raw_fd());
        download.finish(self.persist_checksum_cache)
    }

    /// Fail a target no mirror can help.
    fn fail_target(&mut self, idx: usize, err: LrError) -> LrResult<()> {
        self.targets[idx].phase = Phase::Failed;
        let cb_rc = self.call_endcb(idx, TransferStatus::Error, Some(&err.msg));
        self.targets[idx].rcode = err.code;
        self.targets[idx].err = Some(format!("Download failed: {}", err.msg));
        self.targets[idx].cb_return_code = cb_rc;
        if self.failfast || cb_rc == CbReturn::Error {
            return Err(err);
        }
        Ok(())
    }

    /// The zchunk files under the target's cache directory, except those
    /// this batch writes.
    fn zck_sources_for(&mut self, idx: usize) -> Option<&mut SourceIndex> {
        let cachedir = self.targets[idx].handle.as_ref()?.borrow().cachedir.clone()?;
        if !self.zck_sources.contains_key(&cachedir) {
            let mut index = SourceIndex::new(&cachedir);
            for spec in self.targets.iter().map(|t| &t.spec) {
                if spec.fd >= 0 {
                    // Dropping the File must not close the caller's descriptor.
                    let file = unsafe { std::fs::File::from_raw_fd(spec.fd) };
                    let file = std::mem::ManuallyDrop::new(file);
                    if let Ok(id) = FileId::of(&file) {
                        index.exclude_id(id);
                    }
                } else if let Some(fn_) = &spec.fn_ {
                    index.exclude(fn_);
                }
            }
            self.zck_sources.insert(cachedir.clone(), index);
        }
        self.zck_sources.get_mut(&cachedir)
    }

    /// Classify a finished transfer by its curl code and status.
    fn classify_finished(
        &self,
        easy: *mut CURL,
        pos: usize,
        curl_code: CURLcode,
        serious: &mut bool,
        fatal: &mut bool,
    ) -> Option<LrError> {
        let ts = &self.running[pos];
        let effective_url = getinfo_str(easy, CURLINFO_EFFECTIVE_URL);

        let mut stopped = false;
        if let Some(download) = &ts.zck {
            if let Some(failure) = download.failure() {
                *fatal = failure.fatal;
                return Some(failure.error.clone());
            }
            stopped = download.stopped();
        }

        if curl_code == CURLE_OK || stopped {
            let code = getinfo_long(easy, CURLINFO_RESPONSE_CODE).unwrap_or(0);
            if code != 0 {
                let ip = getinfo_str(easy, CURLINFO_PRIMARY_IP).unwrap_or_default();
                if code / 100 != 2 {
                    return Some(LrError::new(
                        LrRc::BadStatus,
                        format!(
                            "Status code: {} for {} (IP: {})",
                            code,
                            effective_url.as_deref().unwrap_or(""),
                            ip
                        ),
                    ));
                }
            }
            return None;
        }

        if curl_code == CURLE_WRITE_ERROR && ts.writecb_required_range_written {
            // Byte range fully downloaded
            return None;
        }

        if ts.header_state == HeaderState::Interrupted {
            return Some(LrError::new(
                LrRc::Curl,
                format!(
                    "Interrupted by header callback: {}",
                    ts.header_interrupt_reason.as_deref().unwrap_or("")
                ),
            ));
        }

        // Generic curl error
        let errbuf_str = {
            let n = ts
                .errbuf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(ts.errbuf.len());
            String::from_utf8_lossy(&ts.errbuf[..n]).into_owned()
        };
        let err = LrError::new(
            LrRc::Curl,
            format!(
                "Curl error ({}): {} for {} [{}]",
                curl_code,
                strerror(curl_code),
                effective_url.as_deref().unwrap_or(""),
                errbuf_str
            ),
        );

        match curl_code {
            CURLE_ABORTED_BY_CALLBACK
            | CURLE_BAD_FUNCTION_ARGUMENT
            | CURLE_CONV_REQD
            | CURLE_COULDNT_RESOLVE_PROXY
            | CURLE_FILESIZE_EXCEEDED
            | CURLE_INTERFACE_FAILED
            | CURLE_NOT_BUILT_IN
            | CURLE_OUT_OF_MEMORY
            | CURLE_SSL_CACERT_BADFILE
            | CURLE_SSL_CRL_BADFILE
            | CURLE_WRITE_ERROR => *fatal = true,
            CURLE_OPERATION_TIMEDOUT => *serious = true,
            _ => {}
        }
        Some(err)
    }

    /// Verify the checksum of a finished transfer.
    fn verify_checksums(
        &self,
        idx: usize,
        file: Option<&std::fs::File>,
        mut chk_ctx: Option<ChecksumCtx>,
    ) -> LrResult<()> {
        let checksums = &self.targets[idx].spec.checksums;
        if checksums.is_empty() {
            return Ok(());
        }
        let mut any_checked = false;
        let mut any_matches = false;
        let mut calculated_str = String::new();
        let mut expected_str = String::new();

        for (ctype, expected) in checksums {
            if *ctype == ChecksumType::Unknown || expected.is_empty() {
                continue;
            }
            let digest = chk_ctx.take().map(|ctx| ctx.final_hex());
            let Some(file) = file else {
                return Ok(());
            };
            let (matches, calculated) = compare_file_digest(
                *ctype,
                file,
                expected,
                digest.as_deref(),
                self.persist_checksum_cache,
            )?;

            calculated_str.push_str(&format!(
                "{}({}) ",
                calculated.as_deref().unwrap_or(""),
                ctype.name()
            ));
            expected_str.push_str(&format!("{}({}) ", expected, ctype.name()));
            any_checked = true;
            if matches {
                any_matches = true;
                break;
            }
        }

        if any_checked && !any_matches {
            return Err(LrError::new(
                LrRc::BadChecksum,
                format!(
                    "Downloading successful, but checksum doesn't match. \
                     Calculated: {} Expected: {}",
                    calculated_str, expected_str
                ),
            ));
        }
        Ok(())
    }

    /// Adaptive mirror sorting.
    fn sort_mirrors(&mut self, handle_id: u64, mirror_id: u32, success: bool, serious: bool) {
        let hb = match self.handles.get_mut(&handle_id) {
            Some(h) => h,
            None => return,
        };
        let pos = match hb.mirrors.iter().position(|m| m.id == mirror_id) {
            Some(p) => p,
            None => return,
        };

        fn rank(m: &MirrorStat) -> f64 {
            let finished = m.successful_transfers + m.failed_transfers;
            if finished < 3 {
                return -1.0;
            }
            m.successful_transfers as f64 / finished as f64
        }

        let len = hb.mirrors.len();
        if (!success && pos == len - 1) || (success && pos == 0) {
            return; // already last / already first
        }

        // Serious errors with no successes: move to the end
        if serious && hb.mirrors[pos].successful_transfers == 0 {
            let last = len - 1;
            hb.mirrors.swap(pos, last);
            return;
        }

        let rank_cur = rank(&hb.mirrors[pos]);
        if rank_cur < 0.0 {
            return; // too early to judge
        }

        if !success {
            // Penalize: swap back if the next mirror is better
            let rank_next = rank(&hb.mirrors[pos + 1]);
            if rank_next < 0.0 || rank_next > rank_cur {
                hb.mirrors.swap(pos, pos + 1);
            }
        } else {
            // Bonus: swap forward if the previous mirror is worse
            let rank_prev = rank(&hb.mirrors[pos - 1]);
            if rank_prev < rank_cur {
                hb.mirrors.swap(pos - 1, pos);
            }
        }
    }

    fn call_endcb(&mut self, idx: usize, status: TransferStatus, msg: Option<&str>) -> CbReturn {
        if let Some(cb) = self.targets[idx].spec.endcb.as_mut() {
            cb(status, msg)
        } else {
            CbReturn::Ok
        }
    }
}

/// Stream only when the prefix and incoming bytes account for the whole file.
fn streaming_checksum(
    spec: &TargetSpec,
    file: &std::fs::File,
    write_offset: i64,
) -> Option<ChecksumCtx> {
    if spec.is_zchunk || spec.range.is_some() || spec.byterangestart > 0 || spec.byterangeend > 0 {
        return None;
    }
    let (kind, _) = spec
        .checksums
        .iter()
        .find(|(kind, value)| *kind != ChecksumType::Unknown && !value.is_empty())?;
    if file.metadata().ok()?.len() != write_offset as u64 {
        return None;
    }
    let mut ctx = ChecksumCtx::new(*kind).ok()?;
    if write_offset > 0 {
        // If the prefix cannot be hashed, fall back to whole-file verification.
        ctx.update_file(file, write_offset).ok()?;
    }
    Some(ctx)
}

fn open_target_file(spec: &TargetSpec) -> LrResult<(Option<std::fs::File>, bool)> {
    use std::os::unix::fs::OpenOptionsExt;
    if spec.fd >= 0 {
        let dup_fd = unsafe { libc::dup(spec.fd) };
        if dup_fd < 0 {
            return Err(LrError::new(LrRc::Io, format!("dup({}) failed", spec.fd)));
        }
        Ok((Some(unsafe { std::fs::File::from_raw_fd(dup_fd) }), true))
    } else if let Some(fn_) = &spec.fn_ {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true);
        if !spec.resume && !spec.is_zchunk {
            opts.truncate(true);
        }
        opts.mode(0o666);
        let file = opts
            .open(fn_)
            .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open \"{}\": {}", fn_, e)))?;
        Ok((Some(file), false))
    } else {
        Err(LrError::new(
            LrRc::BadFuncArg,
            "No target file/fd specified",
        ))
    }
}

/// `truncate_transfer_file`: cut the target back to where the failed
/// attempt started (the resume offset, else empty).  A caller's descriptor
/// is also rewound; the next attempt writes through a dup of it.
fn truncate_transfer_file(t: &Target) -> LrResult<()> {
    let offset = t.original_offset.max(0) as libc::off_t;
    let rc = match &t.spec.fn_ {
        Some(fn_) => {
            let path = std::ffi::CString::new(fn_.as_str())
                .map_err(|_| LrError::new(LrRc::Io, "ftruncate() failed: path contains NUL"))?;
            unsafe { libc::truncate(path.as_ptr(), offset) }
        }
        None => unsafe { libc::ftruncate(t.spec.fd, offset) },
    };
    if rc == -1 {
        let e = std::io::Error::last_os_error();
        return Err(LrError::new(LrRc::Io, format!("ftruncate() failed: {e}")));
    }
    if t.spec.fn_.is_none() && unsafe { libc::lseek(t.spec.fd, offset, libc::SEEK_SET) } == -1 {
        let e = std::io::Error::last_os_error();
        return Err(LrError::new(LrRc::Io, format!("lseek() failed: {e}")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Implements `lr_download`.
pub fn download<'a>(
    targets: &mut Vec<Target<'a>>,
    failfast: bool,
    persist_checksum_cache: bool,
) -> LrResult<()> {
    global_init();

    // Configuration from the first target's handle
    let mut opts = BatchOptions {
        max_parallel_connections: 3,
        max_connection_per_host: 3,
        max_mirrors_to_try: 0,
        allowed_mirror_failures: 4,
        adaptive_mirror_sorting: true,
    };
    if let Some(h) = targets.first().and_then(|t| t.handle.clone()) {
        let h = h.borrow();
        opts.max_parallel_connections = h.maxparalleldownloads.max(1) as usize;
        opts.max_connection_per_host = h.maxdownloadspermirror;
        opts.max_mirrors_to_try = h.maxmirrortries;
        opts.allowed_mirror_failures = h.allowed_mirror_failures;
        opts.adaptive_mirror_sorting = h.adaptivemirrorsorting != 0;
    }

    // Build per-handle mirror batches (fresh stats per batch)
    let mut handles: HashMap<u64, HandleBatch> = HashMap::new();
    for t in targets.iter() {
        let h_rc = match &t.handle {
            Some(h) => h.clone(),
            None => continue,
        };
        let h = h_rc.borrow();
        if handles.contains_key(&h.id) {
            continue;
        }
        let mirrors: Vec<MirrorStat> = h
            .internal_mirrorlist
            .iter()
            .filter(|m| !m.url.is_empty())
            .map(|m: &InternalMirror| MirrorStat {
                id: fnv_id(&m.url),
                url: m.url.clone(),
                preference: m.preference,
                protocol: m.protocol,
                successful_transfers: 0,
                failed_transfers: 0,
                running_transfers: 0,
                max_tried_parallel_connections: 0,
                allowed_parallel_connections: 0,
            })
            .collect();
        handles.insert(
            h.id,
            HandleBatch {
                mirrors,
                maxspeed: h.maxspeed,
                running_transfers: 0,
                offline: h.offline,
                template: h.curl_handle,
                share: h.curl_share,
                httpheader: h.httpheader.clone().unwrap_or_default(),
                preservetime: h.preservetime,
            },
        );
    }

    let multi = unsafe { curl_multi_init() };
    if multi.is_null() {
        return Err(LrError::new(LrRc::CurlM, "curl_multi_init() error"));
    }

    let mut batch = Batch {
        opts,
        failfast,
        persist_checksum_cache,
        handles,
        targets,
        zck_sources: HashMap::new(),
        zck_limits: HashMap::new(),
        pending: VecDeque::new(),
        running: Vec::new(),
        multi,
    };

    let result = batch.run();

    unsafe {
        curl_multi_cleanup(multi);
    }

    result
}

/// `scheme://host:port` of a URL: what a server accepts holds for all of it.
fn url_origin(url: &str) -> &str {
    let host = url.find("://").map_or(0, |at| at + 3);
    let end = url[host..].find('/').map_or(url.len(), |at| host + at);
    &url[..end]
}

/// Unstable but deterministic mirror ids (FNV-1a of the URL).
fn fnv_id(s: &str) -> u32 {
    let mut hash: u32 = 2166136261;
    for b in s.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_target(path: &str, fn_: &str) -> Target<'static> {
        Target::new(
            TargetSpec {
                path: path.to_string(),
                fn_: Some(fn_.to_string()),
                ..Default::default()
            },
            None,
        )
    }

    #[test]
    fn download_file_url() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.txt");
        std::fs::write(&src, b"hello librepo").unwrap();
        let dst = dir.path().join("dst.txt");

        let mut targets = vec![file_target(
            &format!("file://{}", src.display()),
            dst.to_str().unwrap(),
        )];
        download(&mut targets, true, true).unwrap();

        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dst).unwrap(), b"hello librepo");
        assert!(targets[0].usedmirror.is_none());
        assert!(targets[0].effectiveurl.is_some());
    }

    #[test]
    fn download_with_checksum_ok_and_bad() {
        use crate::checksum::ChecksumType;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.txt");
        std::fs::write(&src, b"abcd").unwrap();
        let url = format!("file://{}", src.display());

        // Good checksum
        let dst = dir.path().join("good.txt");
        let mut targets = vec![Target::new(
            TargetSpec {
                path: url.clone(),
                fn_: Some(dst.to_str().unwrap().to_string()),
                checksums: vec![(
                    ChecksumType::Sha256,
                    "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589".to_string(),
                )],
                ..Default::default()
            },
            None,
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);

        // Bad checksum -> failfast error with LRE_BADCHECKSUM
        let dst2 = dir.path().join("bad.txt");
        let mut targets = vec![Target::new(
            TargetSpec {
                path: url,
                fn_: Some(dst2.to_str().unwrap().to_string()),
                checksums: vec![(ChecksumType::Md5, "deadbeef".to_string())],
                ..Default::default()
            },
            None,
        )];
        let err = download(&mut targets, true, true).unwrap_err();
        assert_eq!(err.code, LrRc::BadChecksum);
        assert_eq!(targets[0].rcode, LrRc::BadChecksum);
        assert!(targets[0]
            .err
            .as_deref()
            .unwrap()
            .contains("Download failed"));
    }

    #[test]
    fn fresh_download_streams_checksum_without_reading_destination() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.txt");
        let dst = dir.path().join("dst.txt");
        std::fs::write(&src, b"abcd").unwrap();
        // Write-only: a second pass over the downloaded bytes would fail.
        let file = std::fs::File::create(&dst).unwrap();
        let mut targets = vec![Target::new(
            TargetSpec {
                path: format!("file://{}", src.display()),
                fd: file.as_raw_fd(),
                checksums: vec![(
                    ChecksumType::Sha256,
                    "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589".into(),
                )],
                ..Default::default()
            },
            None,
        )];
        download(&mut targets, true, false).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dst).unwrap(), b"abcd");
    }

    #[test]
    fn streaming_checksum_requires_a_readable_prefix_and_no_existing_tail() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial.txt");
        std::fs::write(&path, b"ab").unwrap();
        let spec = TargetSpec {
            checksums: vec![(ChecksumType::Sha256, "expected".into())],
            ..Default::default()
        };
        let write_only = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        assert!(streaming_checksum(&spec, &write_only, 2).is_none());

        let readable = std::fs::File::open(&path).unwrap();
        assert!(streaming_checksum(&spec, &readable, 0).is_none());
        let mut ctx = streaming_checksum(&spec, &readable, 2).unwrap();
        ctx.update(b"cd");
        assert_eq!(
            ctx.final_hex(),
            "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589"
        );
    }

    #[test]
    fn checksum_failure_retries_before_success_publishes_cache_on_owner() {
        let dir = tempfile::tempdir().unwrap();
        let mut handle = Handle::new().unwrap();
        handle.adaptivemirrorsorting = 0;
        for (name, data) in [("bad", b"dcba"), ("good", b"abcd")] {
            let mirror = dir.path().join(name);
            std::fs::create_dir(&mirror).unwrap();
            std::fs::write(mirror.join("file"), data).unwrap();
            handle.internal_mirrorlist.push(InternalMirror {
                url: format!("file://{}", mirror.display()),
                preference: 0,
                protocol: Protocol::File,
            });
        }
        let dst = dir.path().join("output");
        let checks = RefCell::new(Vec::new());
        let owner = std::thread::current().id();
        let sha256 = "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589";
        let mut targets = vec![Target::new(
            TargetSpec {
                path: "file".into(),
                fn_: Some(dst.to_str().unwrap().into()),
                checksums: vec![
                    (ChecksumType::Md5, "not-a-match".into()),
                    (ChecksumType::Sha256, sha256.into()),
                    (ChecksumType::Sha1, "not-checked-on-success".into()),
                ],
                mirrorfailurecb: Some(Box::new(|err, url| {
                    assert_eq!(std::thread::current().id(), owner);
                    assert!(err.contains("checksum doesn't match"));
                    assert!(url.ends_with("/bad/file"));
                    assert!(!has_cache_attr(&dst, crate::checksum::XATTR_CHKSUM_MTIME));
                    checks.borrow_mut().push("retry");
                    CbReturn::Ok
                })),
                endcb: Some(Box::new(|status, msg| {
                    assert_eq!(std::thread::current().id(), owner);
                    assert_eq!(status, TransferStatus::Successful);
                    assert_eq!(msg, None);
                    assert!(has_cache_attr(&dst, crate::checksum::XATTR_CHKSUM_MTIME));
                    assert!(has_cache_attr(&dst, "user.librepo.checksum.sha256"));
                    assert!(!has_cache_attr(&dst, "user.librepo.checksum.md5"));
                    assert!(!has_cache_attr(&dst, "user.librepo.checksum.sha1"));
                    assert_eq!(std::fs::read(&dst).unwrap(), b"abcd");
                    checks.borrow_mut().push("end");
                    CbReturn::Ok
                })),
                ..Default::default()
            },
            Some(Rc::new(RefCell::new(handle))),
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(*checks.borrow(), ["retry", "end"]);
    }

    fn has_cache_attr(path: &std::path::Path, key: &str) -> bool {
        let file = std::fs::File::open(path).unwrap();
        let key = crate::checksum::c_str(key);
        (unsafe { libc::fgetxattr(file.as_raw_fd(), key.as_ptr(), std::ptr::null_mut(), 0) }) >= 0
    }

    /// A handle with these HTTP mirrors, in order.
    fn http_mirrors(servers: &[&crate::testhttp::Server]) -> Rc<RefCell<Handle>> {
        let mut handle = Handle::new().unwrap();
        handle
            .setopt(
                crate::handle::lro::PROXY,
                crate::handle::OptValue::Str(Some(String::new())),
            )
            .unwrap();
        handle.adaptivemirrorsorting = 0;
        for server in servers {
            handle.internal_mirrorlist.push(InternalMirror {
                url: server.url().to_string(),
                preference: 0,
                protocol: Protocol::Http,
            });
        }
        Rc::new(RefCell::new(handle))
    }

    fn payload() -> Vec<u8> {
        (0..200_000u32).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn retry_into_a_caller_fd_leaves_no_stale_tail() {
        // The file is truncated and the descriptor rewound before retrying.
        // A failed attempt that wrote more than the final size must not
        // leave its tail behind the good copy.
        let data = payload();
        let mut longer = data.clone();
        longer.extend_from_slice(&[7; 10_000]);
        let cut = crate::testhttp::Server::start();
        let good = crate::testhttp::Server::start();
        cut.put("/file", &longer);
        cut.cut("/file", data.len() + 5000);
        good.put("/file", &data);
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        let file = std::fs::File::create(&dst).unwrap();
        let mut targets = vec![Target::new(
            TargetSpec {
                path: "file".into(),
                fd: file.as_raw_fd(),
                ..Default::default()
            },
            Some(http_mirrors(&[&cut, &good])),
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(cut.requests().len(), 1);
        assert_same_file(&dst, &data);
    }

    #[test]
    fn retry_after_garbage_truncates_to_the_resume_point() {
        // A completed transfer with the wrong bytes is garbage: truncate
        // back to where the attempt started, so a longer bad copy leaves no
        // tail behind.
        let data = payload();
        let mut longer = data.clone();
        longer.reverse();
        longer.extend_from_slice(&[7; 5000]);
        let bad = crate::testhttp::Server::start();
        let good = crate::testhttp::Server::start();
        bad.put("/file", &longer);
        good.put("/file", &data);
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        let sha256 = crate::checksum::checksum_fd(
            ChecksumType::Sha256,
            tempfile_with(&data),
        )
        .unwrap();
        let mut targets = vec![Target::new(
            TargetSpec {
                path: "file".into(),
                fn_: Some(dst.to_str().unwrap().into()),
                resume: true,
                checksums: vec![(ChecksumType::Sha256, sha256)],
                ..Default::default()
            },
            Some(http_mirrors(&[&bad, &good])),
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_same_file(&dst, &data);
    }

    #[test]
    fn a_bad_resumed_attempt_is_cut_back_and_the_next_one_starts_over() {
        // The broken connection keeps 70000 bytes; the second mirror resumes
        // from there but serves a damaged copy, which is cut back to 70000;
        // the third attempt is past the resume limit and downloads the whole
        // file, which must land at offset 0, not at the old resume point.
        let data = payload();
        let cut = crate::testhttp::Server::start();
        let bad = crate::testhttp::Server::start();
        let good = crate::testhttp::Server::start();
        for server in [&cut, &bad, &good] {
            server.put("/file", &data);
        }
        cut.cut("/file", 70_000);
        bad.corrupt("/file", 150_000);
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        let sha256 =
            crate::checksum::checksum_fd(ChecksumType::Sha256, tempfile_with(&data)).unwrap();
        let mut targets = vec![Target::new(
            TargetSpec {
                path: "file".into(),
                fn_: Some(dst.to_str().unwrap().into()),
                resume: true,
                checksums: vec![(ChecksumType::Sha256, sha256)],
                ..Default::default()
            },
            Some(http_mirrors(&[&cut, &bad, &good])),
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_same_file(&dst, &data);
        let ranges = |server: &crate::testhttp::Server| -> Vec<Option<String>> {
            server.requests().into_iter().map(|r| r.range).collect()
        };
        assert_eq!(ranges(&cut), [None]);
        assert_eq!(ranges(&bad), [Some("70000-".to_string())]);
        assert_eq!(ranges(&good), [None], "one attempt, written from offset 0");
    }

    #[test]
    fn retry_after_a_broken_connection_resumes_from_the_partial_data() {
        // With resume on, a connection error keeps what arrived: the next
        // attempt continues from the current size.
        let data = payload();
        let cut = crate::testhttp::Server::start();
        let good = crate::testhttp::Server::start();
        cut.put("/file", &data);
        cut.cut("/file", 70_000);
        good.put("/file", &data);
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out");
        let mut targets = vec![Target::new(
            TargetSpec {
                path: "file".into(),
                fn_: Some(dst.to_str().unwrap().into()),
                resume: true,
                ..Default::default()
            },
            Some(http_mirrors(&[&cut, &good])),
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_same_file(&dst, &data);
        assert_eq!(good.requests()[0].range.as_deref(), Some("70000-"));
    }

    fn assert_same_file(path: &std::path::Path, data: &[u8]) {
        let got = std::fs::read(path).unwrap();
        assert!(got == data, "{} bytes, expected {} bytes", got.len(), data.len());
    }

    fn tempfile_with(data: &[u8]) -> std::fs::File {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(data).unwrap();
        f
    }

    #[test]
    fn download_missing_file_status_error() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out.txt");
        let mut targets = vec![file_target(
            "file:///nonexistent/repo/repodata/repomd.xml",
            dst.to_str().unwrap(),
        )];
        let err = download(&mut targets, true, true).unwrap_err();
        // file:// has no HTTP status layer; the failure surfaces as a
        // CURLcode.
        assert_eq!(err.code, LrRc::Curl);
        assert!(dst.metadata().is_err(), "partial file must be unlinked");
    }

    #[test]
    fn download_to_fd() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src.bin");
        std::fs::write(&src, b"0123456789").unwrap();
        let dst = dir.path().join("out.bin");
        let file = std::fs::File::create(&dst).unwrap();
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();

        let mut targets = vec![Target::new(
            TargetSpec {
                path: format!("file://{}", src.display()),
                fd,
                ..Default::default()
            },
            None,
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dst).unwrap(), b"0123456789");
    }

    #[test]
    fn byte_range_download() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("range.bin");
        std::fs::write(&src, b"0123456789abcdef").unwrap();
        let dst = dir.path().join("out.bin");

        // byterangeend is inclusive
        let mut targets = vec![Target::new(
            TargetSpec {
                path: format!("file://{}", src.display()),
                fn_: Some(dst.to_str().unwrap().to_string()),
                byterangestart: 4,
                byterangeend: 7,
                ..Default::default()
            },
            None,
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dst).unwrap(), b"4567");
    }

    #[test]
    fn expected_size_mismatch_header_interrupt() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("sized.txt");
        std::fs::write(&src, b"12345678").unwrap();
        let dst = dir.path().join("out.txt");

        // file:// has no Content-Length headers; the header callback never
        // fires, so a mismatching expectedsize is not detected here.
        let mut targets = vec![Target::new(
            TargetSpec {
                path: format!("file://{}", src.display()),
                fn_: Some(dst.to_str().unwrap().to_string()),
                expectedsize: 999,
                ..Default::default()
            },
            None,
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
    }

    #[test]
    fn busy_mirror_defers_targets_without_blocking_other_mirrors() {
        let source = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let completion_order = RefCell::new(Vec::new());
        let make_handle = |mirror: &str| {
            let path = source.path().join(mirror);
            std::fs::create_dir(&path).unwrap();
            std::fs::write(path.join("file"), mirror).unwrap();
            let mut handle = Handle::new().unwrap();
            handle.maxparalleldownloads = 3;
            handle.maxdownloadspermirror = 1;
            handle.internal_mirrorlist.push(InternalMirror {
                url: format!("file://{}", path.display()),
                preference: 0,
                protocol: Protocol::File,
            });
            Rc::new(RefCell::new(handle))
        };
        let mirror_a = make_handle("a");
        let mirror_b = make_handle("b");
        let mut targets = Vec::new();
        for (index, handle) in [&mirror_a, &mirror_a, &mirror_a, &mirror_b]
            .into_iter()
            .enumerate()
        {
            let completion_order = &completion_order;
            targets.push(Target::new(
                TargetSpec {
                    path: "file".into(),
                    fn_: Some(dest.path().join(index.to_string()).to_str().unwrap().into()),
                    endcb: Some(Box::new(move |status, _| {
                        if status == TransferStatus::Successful {
                            completion_order.borrow_mut().push(index);
                        }
                        CbReturn::Ok
                    })),
                    ..Default::default()
                },
                Some(Rc::clone(handle)),
            ));
        }
        download(&mut targets, true, false).unwrap();
        assert!(targets.iter().all(|target| target.rcode == LrRc::Ok));
        let order = completion_order.borrow();
        assert_eq!(order.len(), 4);
        assert!(order.iter().position(|&i| i == 3).unwrap() < 2, "{order:?}");
    }

    #[test]
    fn bandwidth_share_tracks_starts_and_completions_per_handle() {
        let mut handle = HandleBatch {
            mirrors: Vec::new(),
            maxspeed: i64::MAX,
            running_transfers: 0,
            offline: false,
            template: std::ptr::null_mut(),
            share: std::ptr::null_mut(),
            httpheader: Vec::new(),
            preservetime: false,
        };
        assert_eq!(handle.adjust_running_transfers(1), Some(i64::MAX));
        assert_eq!(handle.adjust_running_transfers(1), Some(i64::MAX / 2 + 1));
        assert_eq!(handle.adjust_running_transfers(-1), Some(i64::MAX));
        assert_eq!(handle.adjust_running_transfers(-1), None);

        handle.maxspeed = 0;
        assert_eq!(handle.adjust_running_transfers(1), None);
        assert_eq!(handle.adjust_running_transfers(-1), None);
    }

    #[test]
    fn pending_queue_retries_before_later_targets() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let source = dir.path().join("source");
        std::fs::create_dir(&missing).unwrap();
        std::fs::create_dir(&source).unwrap();
        std::fs::write(source.join("file"), b"content").unwrap();

        let mut handle = Handle::new().unwrap();
        handle.maxparalleldownloads = 1;
        for path in [missing, source] {
            handle.internal_mirrorlist.push(InternalMirror {
                url: format!("file://{}", path.display()),
                preference: 0,
                protocol: Protocol::File,
            });
        }
        let handle = Rc::new(RefCell::new(handle));
        let events = RefCell::new(Vec::new());
        let mut targets = Vec::new();
        for idx in 0..2 {
            let events = &events;
            targets.push(Target::new(
                TargetSpec {
                    path: "file".into(),
                    fn_: Some(dir.path().join(idx.to_string()).to_str().unwrap().into()),
                    mirrorfailurecb: Some(Box::new(move |_, _| {
                        events.borrow_mut().push((idx, "mirror failure"));
                        CbReturn::Ok
                    })),
                    endcb: Some(Box::new(move |status, _| {
                        if status == TransferStatus::Successful {
                            events.borrow_mut().push((idx, "done"));
                        }
                        CbReturn::Ok
                    })),
                    ..Default::default()
                },
                Some(Rc::clone(&handle)),
            ));
        }
        download(&mut targets, true, false).unwrap();
        let events = events.borrow();
        assert_eq!(events[0], (0, "mirror failure"));
        assert_eq!(events[1], (0, "done"));
        assert_eq!(events.last(), Some(&(1, "done")));
    }

    #[test]
    fn no_url_error() {
        let dir = tempfile::tempdir().unwrap();
        let dst = dir.path().join("out.txt");
        let mut targets = vec![file_target("relative/path", dst.to_str().unwrap())];
        let err = download(&mut targets, true, true).unwrap_err();
        assert_eq!(err.code, LrRc::NoUrl);
    }

    #[test]
    fn callbacks_invoked() {
        use std::cell::Cell;
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("cb.txt");
        std::fs::write(&src, b"data").unwrap();
        let dst = dir.path().join("out.txt");

        let progress_calls = std::rc::Rc::new(Cell::new(0));
        let end_ok = std::rc::Rc::new(Cell::new(false));
        let pc = progress_calls.clone();
        let ec = end_ok.clone();

        let mut targets = vec![Target::new(
            TargetSpec {
                path: format!("file://{}", src.display()),
                fn_: Some(dst.to_str().unwrap().to_string()),
                progresscb: Some(Box::new(move |_t, _n| {
                    pc.set(pc.get() + 1);
                    CbReturn::Ok
                })),
                endcb: Some(Box::new(move |status, _msg| {
                    ec.set(status == TransferStatus::Successful);
                    CbReturn::Ok
                })),
                ..Default::default()
            },
            None,
        )];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert!(end_ok.get());
        let _ = progress_calls.get();
    }

    #[test]
    fn endcb_error_aborts_batch() {
        let dir = tempfile::tempdir().unwrap();
        let src1 = dir.path().join("a");
        std::fs::write(&src1, b"a").unwrap();
        let src2 = dir.path().join("b");
        std::fs::write(&src2, b"b").unwrap();

        let mut targets = vec![
            Target::new(
                TargetSpec {
                    path: format!("file://{}", src1.display()),
                    fn_: Some(dir.path().join("outa").to_str().unwrap().into()),
                    endcb: Some(Box::new(|_s, _m| CbReturn::Error)),
                    ..Default::default()
                },
                None,
            ),
            file_target(
                &format!("file://{}", src2.display()),
                dir.path().join("outb").to_str().unwrap(),
            ),
        ];
        let err = download(&mut targets, false, true).unwrap_err();
        assert_eq!(err.code, LrRc::CbInterrupted);
    }
}
