// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fastest mirror detection.
//!
//! Probes mirrors concurrently with a curl multi handle (CONNECT_ONLY),
//! caches plain connect times in a GKeyFile-format cache and reorders
//! mirror lists by measured latency with a small random shuffle among
//! near-best mirrors for load spreading.

use std::collections::HashMap;
use std::io::Read;
use std::rc::Rc;
use std::time::{Duration, Instant};

use crate::checksum::{LrError, LrResult};
use crate::curl::*;
use crate::handle::Handle;
use crate::lrmirrorlist::InternalMirror;
use crate::rcodes::LrRc;
use crate::repoconf::KeyFile;
use crate::util::url_without_path;

pub const CACHE_GROUP: &str = ":_librepo_:";
pub const CACHE_VERSION: i64 = 1;
/// Prune cache records older than maxage*6 (180 days with defaults).
pub fn cache_record_max_age(maxage: i64) -> i64 {
    maxage * 6
}

/// `LrFastestMirrorStages`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum FmStage {
    Init = 0,
    CacheLoading = 1,
    CacheLoadingStatus = 2,
    Detection = 3,
    Finishing = 4,
    Status = 5,
}

/// Stage-specific payload passed to the callback.
#[derive(Debug, Clone)]
pub enum FmStageData<'a> {
    None,
    /// A message string (cache path, status message).
    Str(&'a str),
    /// Number of mirrors to ping (LR_FMSTAGE_DETECTION).
    Count(i64),
}

pub type FmCb<'a> = dyn FnMut(FmStage, FmStageData) + 'a;

/// Rust side of `LrFastestMirror`, without the curl pointer.
#[derive(Debug, Clone)]
pub struct FastestMirror {
    pub url: Rc<String>,
    pub plain_connect_time: f64,
    pub cached: bool,
}

struct CacheEntry {
    ts: i64,
    connectime: f64,
}

// -- cache load ---------------------------------------------------------------

fn cache_load(path: Option<&str>, cb: &mut Option<&mut FmCb>) -> KeyFile {
    let path = match path {
        Some(p) => p,
        None => return KeyFile::default(),
    };
    let mut emit_status = |msg: &str, cb: &mut Option<&mut FmCb>| {
        if let Some(cb) = cb.as_mut() {
            cb(FmStage::CacheLoadingStatus, FmStageData::Str(msg));
        }
    };

    let data = match std::fs::read_to_string(path) {
        Ok(d) => d,
        Err(_) => {
            emit_status("Cache doesn't exist", cb);
            return KeyFile::default();
        }
    };
    let kf = match KeyFile::load_from_data(&data) {
        Ok(kf) => kf,
        Err(_) => {
            emit_status(&format!("Cannot parse fastestmirror cache {}", path), cb);
            return KeyFile::default();
        }
    };
    match kf.get_integer(CACHE_GROUP, "version") {
        Ok(v) if v == CACHE_VERSION => {}
        _ => {
            emit_status("File is not a fastestmirror cache", cb);
            return KeyFile::default();
        }
    }
    kf
}

fn cache_lookup(kf: &KeyFile, url: &str, maxage: i64, now: i64) -> Option<f64> {
    let ts = kf.get_integer(url, "ts").ok()?;
    let connectime = kf.get_double(url, "connectime").ok()?;
    if ts >= now - maxage {
        Some(connectime)
    } else {
        None
    }
}

fn cache_write(kf: &KeyFile, path: Option<&str>) -> LrResult<()> {
    let path = match path {
        Some(p) => p,
        None => return Ok(()),
    };
    let data = kf.to_data();
    std::fs::write(path, data).map_err(|e| LrError::new(LrRc::Io, format!("fopen({}): {}", path, e)))
}

// -- probing ------------------------------------------------------------------

fn probe_mirrors(
    template: *mut CURL,
    share: *mut CURLSH,
    urls: &[Rc<String>],
    budget: Duration,
) -> LrResult<Vec<f64>> {
    use std::os::unix::io::RawFd;
    let _ = RawFd::from(0);

    let multi = unsafe { curl_multi_init() };
    if multi.is_null() {
        return Err(LrError::new(LrRc::CurlM, "curl_multi_init() error"));
    }

    let mut handles: Vec<*mut CURL> = Vec::with_capacity(urls.len());
    let mut times = vec![-1.0f64; urls.len()];

    for url in urls {
        let easy = if !template.is_null() {
            unsafe { curl_easy_duphandle(template) }
        } else {
            unsafe { curl_easy_init() }
        };
        if easy.is_null() {
            unsafe { curl_multi_cleanup(multi) };
            return Err(LrError::new(LrRc::Memory, "curl_easy_init() failed"));
        }
        unsafe {
            setopt_str(easy, CURLOPT_URL, url);
            setopt_long(easy, CURLOPT_CONNECT_ONLY, 1);
            if !share.is_null() {
                setopt_ptr(easy, CURLOPT_SHARE, share as *mut std::ffi::c_void);
            }
            if curl_multi_add_handle(multi, easy) == CURLM_OK {
                handles.push(easy);
            } else {
                curl_easy_cleanup(easy);
                handles.push(std::ptr::null_mut());
            }
        }
    }

    let start = Instant::now();
    let mut probe_failed = false;
    loop {
        let mut still_running: std::ffi::c_int = 0;
        let rc = unsafe { curl_multi_perform(multi, &mut still_running) };
        if rc == CURLM_CALL_MULTI_PERFORM {
            continue;
        }
        if rc != CURLM_OK {
            probe_failed = true;
            break;
        }
        if still_running == 0 || start.elapsed() >= budget {
            break;
        }
        let mut timeout_ms: std::ffi::c_long = 500;
        unsafe { curl_multi_timeout(multi, &mut timeout_ms) };
        if timeout_ms < 0 {
            timeout_ms = 100;
        }
        if timeout_ms > 500 {
            timeout_ms = 500;
        }
        let mut numfds: std::ffi::c_int = 0;
        unsafe {
            curl_multi_wait(multi, std::ptr::null_mut(), 0, timeout_ms as _, &mut numfds)
        };
        if numfds == 0 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    for (i, easy) in handles.iter().enumerate() {
        if easy.is_null() {
            continue;
        }
        let effective = getinfo_str(*easy, CURLINFO_EFFECTIVE_URL);
        match effective {
            None => times[i] = -1.0,
            Some(u) if u.starts_with("file:") => times[i] = 0.0,
            Some(_) => {
                let connect = getinfo_double(*easy, CURLINFO_CONNECT_TIME).unwrap_or(0.0);
                let namelookup = getinfo_double(*easy, CURLINFO_NAMELOOKUP_TIME).unwrap_or(0.0);
                if connect == 0.0 {
                    times[i] = -1.0;
                } else {
                    times[i] = connect - namelookup;
                }
            }
        }
    }

    for easy in handles.iter() {
        if !easy.is_null() {
            unsafe {
                curl_multi_remove_handle(multi, *easy);
                curl_easy_cleanup(*easy);
            }
        }
    }
    unsafe { curl_multi_cleanup(multi) };

    if probe_failed {
        return Err(LrError::new(LrRc::CurlM, "curl_multi_perform() error"));
    }
    Ok(times)
}

// -- public API -----------------------------------------------------------------

/// Implements `lr_fastestmirror_detailed`.
pub fn fastestmirror_detailed(
    handle: Option<&Handle>,
    inlist: &[String],
    mut cb: Option<&mut FmCb>,
) -> LrResult<Vec<FastestMirror>> {
    let offline = handle.map(|h| h.offline).unwrap_or(false);
    if offline {
        return Ok(Vec::new());
    }

    if let Some(cb) = cb.as_mut() {
        cb(FmStage::Init, FmStageData::None);
    }

    if inlist.is_empty() {
        if let Some(cb) = cb.as_mut() {
            cb(FmStage::Status, FmStageData::None);
        }
        return Ok(Vec::new());
    }

    let cache_path = handle.and_then(|h| h.fastestmirrorcache.clone());
    let maxage = handle.map(|h| h.fastestmirrormaxage).unwrap_or(crate::handle::LRO_FASTESTMIRRORMAXAGE_DEFAULT);
    let timeout = handle.map(|h| h.fastestmirrortimeout).unwrap_or(crate::handle::LRO_FASTESTMIRRORTIMEOUT_DEFAULT);
    let template = handle.map(|h| h.curl_handle).unwrap_or(std::ptr::null_mut());
    let share = handle.map(|h| h.curl_share).unwrap_or(std::ptr::null_mut());

    // Cache loading
    if let Some(cb) = cb.as_mut() {
        if let Some(p) = &cache_path {
            cb(FmStage::CacheLoading, FmStageData::Str(p));
        }
    }
    let mut kf = cache_load(cache_path.as_deref(), &mut cb.as_deref_mut());
    if let Some(cb) = cb.as_mut() {
        cb(FmStage::CacheLoadingStatus, FmStageData::None);
    }

    // Prepare entries: cached or to-be-probed
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let urls: Vec<Rc<String>> = inlist.iter().map(|s| Rc::new(s.clone())).collect();
    let mut entries: Vec<FastestMirror> = Vec::with_capacity(urls.len());
    let mut to_probe: Vec<usize> = Vec::new();

    for (i, url) in urls.iter().enumerate() {
        match cache_lookup(&kf, url, maxage, now) {
            Some(t) => {
                entries.push(FastestMirror {
                    url: Rc::clone(url),
                    plain_connect_time: t,
                    cached: true,
                });
            }
            None => {
                entries.push(FastestMirror {
                    url: Rc::clone(url),
                    plain_connect_time: -1.0,
                    cached: false,
                });
                to_probe.push(i);
            }
        }
    }

    // Probe non-cached mirrors
    let handles_added = to_probe.len() as i64;
    if handles_added > 0 {
        if let Some(cb) = cb.as_mut() {
            cb(FmStage::Detection, FmStageData::Count(handles_added));
        }
        let probe_urls: Vec<Rc<String>> = to_probe.iter().map(|&i| Rc::clone(&urls[i])).collect();
        let times = probe_mirrors(template, share, &probe_urls, Duration::from_secs_f64(timeout))?;
        for (slot, time) in to_probe.iter().zip(times.iter()) {
            entries[*slot].plain_connect_time = *time;
        }
    }

    // Sort (negatives last, ascending otherwise; stable)
    let mut order: Vec<usize> = (0..entries.len()).collect();
    order.sort_by(|&a, &b| {
        let (ta, tb) = (entries[a].plain_connect_time, entries[b].plain_connect_time);
        if ta < 0.0 && tb < 0.0 {
            std::cmp::Ordering::Equal
        } else if ta < 0.0 {
            std::cmp::Ordering::Greater
        } else if tb < 0.0 {
            std::cmp::Ordering::Less
        } else {
            ta.partial_cmp(&tb).unwrap_or(std::cmp::Ordering::Equal)
        }
    });
    let entries: Vec<FastestMirror> = order.into_iter().map(|i| entries[i].clone()).collect();

    if let Some(cb) = cb.as_mut() {
        cb(FmStage::Finishing, FmStageData::None);
        cb(FmStage::Status, FmStageData::None);
    }
    Ok(entries)
}

/// Tiny PRNG for the load-spreading shuffle (xorshift64).
fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Implements `lr_fastestmirror`: sort and shuffle near-best mirrors.
pub fn fastestmirror(
    handle: Option<&Handle>,
    list: &[String],
    cb: Option<&mut FmCb>,
) -> LrResult<Vec<FastestMirror>> {
    let mut sorted = fastestmirror_detailed(handle, list, cb)?;

    // Update cache with freshly probed times
    if let Some(h) = handle {
        if let Some(cache_path) = &h.fastestmirrorcache {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut kf = cache_load(Some(cache_path), &mut None);
            prune_cache(&mut kf, now, cache_record_max_age(h.fastestmirrormaxage));
            for e in &sorted {
                if !e.cached {
                    kf.set_integer(&e.url, "ts", now);
                    kf.set_double(&e.url, "connectime", e.plain_connect_time);
                }
            }
            let _ = cache_write(&kf, Some(cache_path));
        }
    }

    // Shuffle mirrors with 0 <= t < 2*best
    if let Some(best_entry) = sorted.iter().find(|e| e.plain_connect_time >= 0.0) {
        let best = best_entry.plain_connect_time;
        let mut state = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64 ^ (d.as_secs() << 20))
            .unwrap_or(42);
        let mut result: Vec<FastestMirror> = Vec::with_capacity(sorted.len());
        let mut rest: Vec<FastestMirror> = Vec::new();
        for e in sorted.into_iter() {
            if e.plain_connect_time >= 0.0 && e.plain_connect_time < 2.0 * best {
                let len = result.len() as u64;
                let pos = xorshift(&mut state) % (len + 1) as u64;
                result.insert(pos as usize, e);
            } else {
                rest.push(e);
            }
        }
        result.extend(rest);
        return Ok(result);
    }

    Ok(sorted)
}

fn prune_cache(kf: &mut KeyFile, now: i64, max_age: i64) {
    let groups = kf.group_names_pub();
    for g in groups {
        if g.starts_with(":_") {
            continue;
        }
        let ts = kf.get_integer(&g, "ts").unwrap_or(0);
        if ts < now - max_age {
            kf.remove_group_pub(&g);
        }
    }
}

/// Probe the distinct hosts of the handle's internal mirrorlist and
/// reorder.
pub fn sort_internal_mirrorlist(handle: &mut Handle, cb: Option<&mut FmCb>) -> LrResult<()> {
    if handle.internal_mirrorlist.len() < 2 {
        return Ok(());
    }
    // Dedup hosts preserving order
    let mut hosts: Vec<String> = Vec::new();
    for m in &handle.internal_mirrorlist {
        if let Some(host) = url_without_path(&m.url) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    if hosts.len() < 2 {
        return Ok(());
    }

    // Probe by host URL
    let sorted = fastestmirror(Some(handle), &hosts, cb)?;
    let host_order: Vec<String> = sorted.iter().map(|e| e.url.to_string()).collect();

    // Reorder mirrorlist: mirrors grouped by host order, leftovers appended
    let old = std::mem::take(&mut handle.internal_mirrorlist);
    let mut remaining = old;
    let mut result: Vec<InternalMirror> = Vec::with_capacity(remaining.len());
    for host in &host_order {
        let mut i = 0;
        while i < remaining.len() {
            if let Some(h) = url_without_path(&remaining[i].url) {
                if &h == host {
                    result.push(remaining.remove(i));
                    continue;
                }
            }
            i += 1;
        }
    }
    result.extend(remaining);
    handle.internal_mirrorlist = result;
    Ok(())
}

// Convenience: read whole fd (unused, keeps Read import purposeful).
#[allow(dead_code)]
fn read_fd(fd: std::fs::File) -> std::io::Result<Vec<u8>> {
    let mut f = fd;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}
