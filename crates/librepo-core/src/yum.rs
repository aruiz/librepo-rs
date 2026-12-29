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

//! Yum repository download/localize flow.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::io::{AsRawFd as _, FromRawFd as _, IntoRawFd as _, RawFd};
use std::rc::Rc;

use crate::checksum::{checksum_fd_compare, compare_file_digest, ChecksumType};
use crate::downloader::{self, Target as DlTarget, TargetSpec};
use crate::fastestmirror;
use crate::handle::{CbReturn, Handle, LR_CHECK_CHECKSUM, LR_CHECK_GPG};
use crate::lrmirrorlist::{
    append_lrmirrorlist, append_metalink, append_mirrorlist, append_url, InternalMirror,
};
use crate::metalink::{self, Metalink, MetalinkUrl};
use crate::mirrorlist;
use crate::rcodes::{LrError, LrRc, LrResult};
use crate::repomd::{RepoMd, RepoMdRecord};

use crate::url_substitution::LrVar;
use crate::util::{pathconcat, prepend_url_protocol};

/// `LrYumRepoPath`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YumRepoPath {
    pub type_: String,
    pub path: String,
}

/// `LrYumRepo`
#[derive(Debug, Clone, Default)]
pub struct YumRepo {
    pub paths: Vec<YumRepoPath>,
    pub repomd: Option<String>,
    pub url: Option<String>,
    pub destdir: Option<String>,
    pub signature: Option<String>,
    pub mirrorlist: Option<String>,
    pub metalink: Option<String>,
    pub use_zchunk: bool,
}

impl YumRepo {
    /// `lr_yum_repo_path`
    pub fn path(&self, type_: &str) -> Option<&str> {
        self.paths
            .iter()
            .find(|p| p.type_ == type_)
            .map(|p| p.path.as_str())
    }

    /// Record or overwrite the path of a type.
    pub fn update_path(&mut self, type_: &str, path: &str) {
        if let Some(existing) = self.paths.iter_mut().find(|p| p.type_ == type_) {
            existing.path = path.to_string();
        } else {
            self.paths.push(YumRepoPath {
                type_: type_.to_string(),
                path: path.to_string(),
            });
        }
    }
}

/// `LrResult` (the result object)
#[derive(Debug, Clone, Default)]
pub struct ResultObj {
    pub destdir: Option<String>,
    pub repo: Option<YumRepo>,
    pub repomd: Option<RepoMd>,
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Strip `file://`/`file:` prefix; other URLs are remote (LRE_NOTLOCAL).
fn local_path_of_url(url: &str) -> LrResult<String> {
    if let Some(rest) = url.strip_prefix("file://") {
        return Ok(rest.to_string());
    }
    if let Some(rest) = url.strip_prefix("file:") {
        return Ok(rest.to_string());
    }
    if url.contains("://") {
        return Err(LrError::new(
            LrRc::NotLocal,
            format!("URL \"{}\" is not a local address", url),
        ));
    }
    Ok(url.to_string())
}

/// Create <destdir>/repodata (mode 0775 & umask).
pub fn prepare_repodata_dir(handle: &Handle) -> LrResult<String> {
    let destdir = handle.destdir.as_deref().unwrap_or(".");
    let path = pathconcat(&[destdir, "repodata"]);
    if handle.update {
        if let Ok(m) = std::fs::metadata(&path) {
            if m.is_dir() {
                return Ok(path);
            }
        }
    }
    match std::fs::create_dir(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(LrError::new(
                LrRc::CannotCreateDir,
                format!("Cannot create directory: {}: {}", path, e),
            ))
        }
    }
    Ok(path)
}

/// Single-target download of a full URL into an fd, rewound to 0
/// afterwards.
pub fn download_url(handle_rc: &Rc<RefCell<Handle>>, url: &str, fd: RawFd) -> LrResult<()> {
    download_url_attempt(handle_rc, url, fd).0
}

fn download_url_attempt(
    handle_rc: &Rc<RefCell<Handle>>,
    url: &str,
    fd: RawFd,
) -> (LrResult<()>, CbReturn) {
    {
        let mut h = handle_rc.borrow_mut();
        h.onetimeflag_apply = true;
    }
    let (progresscb, mirrorfailurecb) = {
        let h = handle_rc.borrow();
        handle_callbacks_for(&h, "")
    };
    let mirror_return = Cell::new(CbReturn::Ok);
    let mirrorfailurecb = mirrorfailurecb.map(|mut callback| {
        let mirror_return = &mirror_return;
        Box::new(move |message: &str, url: &str| {
            let rc = callback(message, url);
            mirror_return.set(rc);
            rc
        }) as downloader::MirrorFailureFn<'_>
    });
    let spec = TargetSpec {
        path: url.to_string(),
        fd,
        progresscb,
        mirrorfailurecb,
        ..Default::default()
    };
    let mut targets = vec![DlTarget::new(spec, Some(Rc::clone(handle_rc)))];
    // These targets (mirrorlist/metalink) carry no checksums, so whether to
    // persist the checksum cache makes no difference.
    let run = downloader::download(&mut targets, true, true);
    if run.is_ok() {
        // Rewind the caller's fd without taking ownership.
        unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    }
    let rc = targets[0].cb_return_code;
    (
        run,
        if rc == CbReturn::Ok {
            mirror_return.get()
        } else {
            rc
        },
    )
}

/// The same, up to 3 attempts with ftruncate between.
pub fn download_url_retry(handle_rc: &Rc<RefCell<Handle>>, url: &str, fd: RawFd) -> LrResult<()> {
    let mut last_err = None;
    for _ in 0..3 {
        unsafe {
            libc::ftruncate(fd, 0);
            libc::lseek(fd, 0, libc::SEEK_SET);
        }
        match download_url_attempt(handle_rc, url, fd) {
            (Ok(()), _) => return Ok(()),
            (Err(e), _) if interrupts_batch(e.code) => return Err(e),
            (Err(e), CbReturn::Error) => return Err(LrError::new(LrRc::CbInterrupted, e.msg)),
            (Err(e), CbReturn::Abort) => return Err(e),
            (Err(e), CbReturn::Ok) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| LrError::new(LrRc::UnknownError, "download failed")))
}

/// Copy the prepared fd into `<destdir>/<filename>` and return the
/// destination.  `label` is used in error messages only.
fn store_fd_content(
    handle: &Handle,
    fd: RawFd,
    filename: &str,
    label: &str,
) -> LrResult<Option<String>> {
    if fd < 0 {
        return Ok(None);
    }
    let destdir = match &handle.destdir {
        Some(d) => d,
        None => return Ok(None),
    };
    let dest = pathconcat(&[destdir, filename]);
    let out = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o666)
        .open(&dest)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot create {}: {}", dest, e)))?;
    if crate::util::copy_content(fd, out.as_raw_fd()) != 0 {
        return Err(LrError::new(
            LrRc::Io,
            format!("Cannot copy content of {} file to {}", label, dest),
        ));
    }
    Ok(Some(dest))
}

/// Store the mirrorlist in the destination.
pub fn store_mirrorlist_files(handle: &Handle, repo: &mut YumRepo) -> LrResult<()> {
    repo.mirrorlist = store_fd_content(handle, handle.mirrorlist_fd, "mirrorlist", "mirrorlist")?;
    Ok(())
}

/// Store the metalink in the destination.
pub fn copy_metalink_content(handle: &Handle, repo: &mut YumRepo) -> LrResult<()> {
    repo.metalink = store_fd_content(handle, handle.metalink_fd, "metalink.xml", "metalink")?;
    Ok(())
}

/// Metalink hashes + all alternates' hashes, strongest first.
pub fn get_best_checksum(metalink: &Metalink) -> Vec<(ChecksumType, String)> {
    let mut all: Vec<(ChecksumType, String)> = Vec::new();
    let push_hashes = |hashes: &[metalink::MetalinkHash], all: &mut Vec<(ChecksumType, String)>| {
        for h in crate::util::known_checksums(hashes) {
            all.push((h.0, h.1.to_string()));
        }
    };
    push_hashes(&metalink.hashes, &mut all);
    for alt in &metalink.alternates {
        push_hashes(&alt.hashes, &mut all);
    }
    all.sort_by(|a, b| b.0.code().cmp(&a.0.code()));
    all
}

// ---------------------------------------------------------------------------
// Internal mirrorlist preparation
// ---------------------------------------------------------------------------

/// Strip `file://`/`file:` prefix; other URLs are returned unchanged
/// (remote URLs stay remote: `local_path_of_url` errors on them).
fn strip_local_prefix(url: &str) -> String {
    local_path_of_url(url).unwrap_or_else(|_| url.to_string())
}

/// Host part of a URL (simple scheme split; file: has no host).
/// Built on `util::url_without_path` plus port/query stripping.
pub fn host_of(url: &str) -> Option<String> {
    let base = crate::util::url_without_path(url)?;
    if base.starts_with("file:") {
        return None;
    }
    let after = base
        .rsplit_once("://")
        .map(|(_, host)| host)
        .unwrap_or(base.as_str());
    let host = after.split([':', '?']).next().unwrap_or(after);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Prepare the mirrors of a handle.
pub fn prepare_internal_mirrorlist(
    handle_rc: &Rc<RefCell<Handle>>,
    usefastestmirror: bool,
) -> LrResult<()> {
    {
        let h = handle_rc.borrow();
        if !h.internal_mirrorlist.is_empty() {
            return Ok(());
        }
    }

    let urlvars = handle_rc.borrow().urlvars.clone().unwrap_or_default();
    let local_path: Option<String> = {
        let h = handle_rc.borrow();
        h.urls
            .as_ref()
            .and_then(|u| u.first())
            .map(|u| strip_local_prefix(u))
    };

    // ---- LRO_URLS ----
    {
        let urls = handle_rc.borrow().urls.clone();
        let mut h = handle_rc.borrow_mut();
        if let Some(urls) = &urls {
            let mut list = std::mem::take(&mut h.urls_mirrors);
            for url in urls {
                if let Some(url_with_proto) = prepend_url_protocol(url) {
                    list = append_url(list, &url_with_proto, &urlvars);
                } else {
                    return Err(LrError::new(
                        LrRc::BadUrl,
                        format!("Cannot resolve path for: {}", url),
                    ));
                }
            }
            h.urls_mirrors = list;
        }
    }

    let mut any_source_present = false;
    let mut last_error: Option<LrError> = None;
    let mut all_failed = true;

    // ---- mirrorlist ----
    {
        let has_url = handle_rc.borrow().mirrorlisturl.is_some();
        if has_url || local_path.is_some() {
            any_source_present = true;
            match prepare_mirrorlist_source(handle_rc, local_path.as_deref(), &urlvars) {
                Ok(()) => all_failed = false,
                Err(e) if interrupts_batch(e.code) => return Err(e),
                Err(e) => last_error = Some(e),
            }
        }
    }

    // ---- metalink ----
    {
        let has_url = handle_rc.borrow().metalinkurl.is_some();
        if has_url || local_path.is_some() {
            any_source_present = true;
            match prepare_metalink_source(handle_rc, local_path.as_deref(), &urlvars) {
                Ok(()) => all_failed = false,
                Err(e) if interrupts_batch(e.code) => return Err(e),
                Err(e) => last_error = Some(e),
            }
        }
    }

    if any_source_present && all_failed {
        if let Some(e) = last_error {
            return Err(LrError::new(
                e.code,
                format!("Cannot prepare internal mirrorlist: {}", e.msg),
            ));
        }
    }

    // ---- compose ----
    {
        let mut h = handle_rc.borrow_mut();
        let mut list: Vec<InternalMirror> = Vec::new();
        if h.mirrorlisturl.is_some() {
            list = append_lrmirrorlist(list, &h.mirrorlist_mirrors);
        }
        if h.metalinkurl.is_some() {
            list = append_lrmirrorlist(list, &h.metalink_mirrors);
        }
        list = append_lrmirrorlist(list, &h.urls_mirrors);
        h.internal_mirrorlist = list;

        // ---- fastest mirror ----
        if usefastestmirror && !h.offline {
            fastestmirror::sort_internal_mirrorlist(&mut h, None)?;
        }
    }
    Ok(())
}

fn prepare_mirrorlist_source(
    handle_rc: &Rc<RefCell<Handle>>,
    local_path: Option<&str>,
    urlvars: &[LrVar],
) -> LrResult<()> {
    if handle_rc.borrow().mirrorlist_fd >= 0 {
        return Ok(());
    }
    let mirrorlisturl = handle_rc.borrow().mirrorlisturl.clone();
    let mirrorlisturl = match mirrorlisturl {
        Some(u) => u,
        None => {
            // localpath and no mirrorlisturl -> open <local>/mirrorlist
            if let Some(lp) = local_path {
                let path = pathconcat(&[lp, "mirrorlist"]);
                if let Ok(meta) = std::fs::metadata(&path) {
                    if meta.is_file() {
                        let file = std::fs::File::open(&path)
                            .map_err(|e| LrError::new(LrRc::Io, format!("open {}: {}", path, e)))?;
                        handle_rc.borrow_mut().mirrorlist_fd = file.into_raw_fd();
                    }
                }
            }
            return Ok(());
        }
    };
    // offline/local + remote mirrorlist -> ignored
    {
        let h = handle_rc.borrow();
        if h.offline || h.local {
            return Ok(());
        }
    }
    // Keep ownership through download and give the parser its own descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(crate::util::gettmpfile()) };
    let url = prepend_url_protocol(&mirrorlisturl).unwrap_or(mirrorlisturl);
    download_url_retry(handle_rc, &url, file.as_raw_fd())?;
    {
        let parser_file = file.try_clone().map_err(|e| {
            LrError::new(LrRc::Io, format!("Cannot duplicate mirrorlist fd: {}", e))
        })?;
        let ml = mirrorlist::parse_file(parser_file)
            .map_err(|e| LrError::new(e.code, format!("Mirrorlist parser error: {}", e.msg)))?;
        if ml.urls.is_empty() {
            return Err(LrError::new(LrRc::MlBad, "No URLs in mirrorlist"));
        }
        let mut h = handle_rc.borrow_mut();
        let list = std::mem::take(&mut h.mirrorlist_mirrors);
        h.mirrorlist_mirrors = append_mirrorlist(list, &ml, urlvars);
    }
    handle_rc.borrow_mut().mirrorlist_fd = file.into_raw_fd();
    Ok(())
}

fn prepare_metalink_source(
    handle_rc: &Rc<RefCell<Handle>>,
    local_path: Option<&str>,
    urlvars: &[LrVar],
) -> LrResult<()> {
    if handle_rc.borrow().metalink_fd >= 0 {
        return Ok(());
    }
    let metalinkurl = handle_rc.borrow().metalinkurl.clone();
    let metalinkurl = match metalinkurl {
        Some(u) => u,
        None => {
            if let Some(lp) = local_path {
                let path = pathconcat(&[lp, "metalink.xml"]);
                if let Ok(meta) = std::fs::metadata(&path) {
                    if meta.is_file() {
                        let file = std::fs::File::open(&path)
                            .map_err(|e| LrError::new(LrRc::Io, format!("open {}: {}", path, e)))?;
                        handle_rc.borrow_mut().metalink_fd = file.into_raw_fd();
                    }
                }
            }
            return Ok(());
        }
    };
    {
        let h = handle_rc.borrow();
        if h.offline || h.local {
            return Ok(());
        }
    }
    let file = unsafe { std::fs::File::from_raw_fd(crate::util::gettmpfile()) };
    let url = prepend_url_protocol(&metalinkurl).unwrap_or(metalinkurl);
    download_url_retry(handle_rc, &url, file.as_raw_fd())?;
    {
        let parser_file = file
            .try_clone()
            .map_err(|e| LrError::new(LrRc::Io, format!("Cannot duplicate metalink fd: {}", e)))?;
        let mut ml = metalink::parse_file(parser_file, "repomd.xml", None)
            .map_err(|e| LrError::new(e.code, format!("Metalink parser error: {}", e.msg)))?;

        // Exclusion filters (GRegex-backed predicates from the ABI layer)
        let (domain, location) = {
            let h = handle_rc.borrow();
            (
                h.metalink_exclude_domain.clone(),
                h.metalink_exclude_location.clone(),
            )
        };
        if domain.is_some() || location.is_some() {
            metalink::filter(&mut ml, |u: &MetalinkUrl| {
                if let Some(d) = &domain {
                    if let Some(host) = host_of(&u.url) {
                        if d(&host) {
                            return true;
                        }
                    }
                }
                if let Some(l) = &location {
                    if l(&u.location) {
                        return true;
                    }
                }
                false
            });
        }

        if ml.urls.is_empty() {
            return Err(LrError::new(LrRc::MlBad, "No URLs in metalink"));
        }
        let mut h = handle_rc.borrow_mut();
        let list = std::mem::take(&mut h.metalink_mirrors);
        h.metalink_mirrors = append_metalink(list, &ml, Some("repodata/repomd.xml"), urlvars);
        h.metalink = Some(ml);
    }
    handle_rc.borrow_mut().metalink_fd = file.into_raw_fd();
    Ok(())
}

/// Build (progresscb, mirrorfailurecb) closures from the handle's
/// registered callbacks, tagged with a metadata name.
fn handle_callbacks_for(
    handle: &Handle,
    metadata: &str,
) -> (
    Option<downloader::ProgressFn<'static>>,
    Option<downloader::MirrorFailureFn<'static>>,
) {
    let user_data = handle.user_data;
    let progresscb = handle.progress_closure.clone().map(|cb| {
        Box::new(move |total: f64, now: f64| -> CbReturn {
            (cb.borrow_mut())(user_data, total, now)
        }) as Box<dyn FnMut(f64, f64) -> CbReturn>
    });
    let mirrorfailurecb = handle.hmf_closure.clone().map(|cb| {
        let metadata = metadata.to_string();
        Box::new(move |msg: &str, url: &str| -> CbReturn {
            (cb.borrow_mut())(
                user_data,
                msg.to_string(),
                url.to_string(),
                metadata.clone(),
            )
        }) as Box<dyn FnMut(&str, &str) -> CbReturn>
    });
    (progresscb, mirrorfailurecb)
}

// ---------------------------------------------------------------------------
// Record filtering
// ---------------------------------------------------------------------------

fn repomd_record_enabled(handle: &Handle, repomd: &RepoMd, record: &RepoMdRecord) -> bool {
    let type_ = &record.type_;
    if let Some(blist) = &handle.yumblist {
        if blist.iter().any(|t| t == type_) {
            return false;
        }
    }
    match &handle.yumdlist {
        None => true,
        Some(dlist) => {
            if dlist.iter().any(|t| t == type_) {
                return true;
            }
            // yumslist substitution
            if let Some(slist) = &handle.yumslist {
                for var_val in slist {
                    if &var_val.val == type_
                        && dlist.iter().any(|t| t == &var_val.var)
                        && repomd.get_record(&var_val.var).is_none()
                    {
                        return true;
                    }
                }
            }
            false
        }
    }
}

/// Repository metadata older than this is treated as frozen (see
/// `select_zchunk`).  Fedora's release repositories stop changing on
/// release day; its updates repositories change daily.
pub const FROZEN_REPOSITORY_AGE: i64 = 30 * 24 * 60 * 60;

/// When the repository metadata was generated, as a Unix time: the newest
/// of the revision -- createrepo_c writes the generation time there by
/// default, but it is free-form, so only values that look like a Unix
/// time count -- and the record timestamps.
fn repomd_generated_at(repomd: &RepoMd) -> Option<i64> {
    // Before 2001-09-09: not a generation time.
    const PLAUSIBLE: i64 = 1_000_000_000;
    let revision = repomd.revision.as_deref().and_then(|r| r.trim().parse::<i64>().ok());
    revision
        .into_iter()
        .chain(repomd.records.iter().map(|r| r.timestamp))
        .filter(|&t| t >= PLAUSIBLE)
        .max()
}

/// The header a zchunk record announces.
fn record_zck_header(record: &RepoMdRecord) -> Option<librepo_zchunk::Expected> {
    let hash = match ChecksumType::from_name(record.header_checksum_type.as_deref()?) {
        ChecksumType::Sha1 => librepo_zchunk::HashType::Sha1,
        ChecksumType::Sha256 => librepo_zchunk::HashType::Sha256,
        _ => return None,
    };
    let digest = record.header_checksum.as_deref()?;
    librepo_zchunk::Expected::new(hash, digest, record.size_header.max(0) as u64).ok()
}

/// Where `select_zchunk` runs.
enum ZckSelection<'a> {
    /// Loading the local repository at this path.
    Local(&'a str),
    /// Downloading (or updating) the repository.
    Remote,
}

/// Choose per listed record between its plain and its zchunk form.
///
/// A `.zck` is bigger than the plain file
/// (Fedora 45: 5.7 vs 4.4 MB for updates primary, 37 vs 16 MB for the
/// release primary) and pays off only when a later refresh fetches just
/// the chunks that changed, so a record stays plain when downloaded:
///
/// - with checksum checks off: the header could not be verified, so the
///   `.zck` would be fetched whole;
/// - from a frozen repository, whose metadata is older than
///   `FROZEN_REPOSITORY_AGE` and so will not be refreshed -- unless an
///   identical `.zck` is already in the cache directory, which is free.
///
/// Updates keep the form already located, and local loads take whichever
/// form is on disk, so they follow what the download chose.
fn select_zchunk(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &mut ResultObj,
    selection: ZckSelection<'_>,
) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    select_zchunk_at(handle_rc, result, selection, now);
}

fn select_zchunk_at(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &mut ResultObj,
    selection: ZckSelection<'_>,
    now: i64,
) {
    let mut h = handle_rc.borrow_mut();
    let Some(cachedir) = h.cachedir.clone() else {
        if let Some(repo) = result.repo.as_mut() {
            repo.use_zchunk = false;
        }
        return;
    };
    let checksum_enabled = h.checks & LR_CHECK_CHECKSUM != 0;
    let update = h.update;
    let ResultObj { repo, repomd, .. } = result;
    if let Some(repo) = repo.as_mut() {
        repo.use_zchunk = true;
    }
    let (Some(repomd), Some(dlist)) = (repomd.as_ref(), h.yumdlist.as_mut()) else {
        return;
    };
    let frozen = repomd_generated_at(repomd).is_some_and(|t| now - t > FROZEN_REPOSITORY_AGE);
    let mut sources: Option<librepo_zchunk::SourceIndex> = None;
    let mut prefer_zchunk = |plain: &RepoMdRecord, zck: &RepoMdRecord| -> bool {
        match selection {
            ZckSelection::Local(base) => {
                let exists = |r: &RepoMdRecord| {
                    r.location_href.as_deref().is_some_and(|href| {
                        std::fs::metadata(pathconcat(&[base, href])).is_ok_and(|m| m.is_file())
                    })
                };
                exists(zck) || !exists(plain)
            }
            ZckSelection::Remote => {
                let located = |r: &RepoMdRecord| {
                    repo.as_ref().is_some_and(|repo| repo.path(&r.type_).is_some())
                };
                if update && located(zck) {
                    return true;
                }
                if update && located(plain) {
                    return false;
                }
                if !checksum_enabled {
                    return false;
                }
                if !frozen {
                    return true;
                }
                let Some(expected) = record_zck_header(zck) else {
                    return false;
                };
                let index = sources
                    .get_or_insert_with(|| librepo_zchunk::SourceIndex::new(&cachedir));
                // A complete copy only: a leftover partial download would
                // cost most of the .zck.
                let complete = |path: std::path::PathBuf| {
                    zck.size <= 0
                        || std::fs::metadata(path).is_ok_and(|m| m.len() == zck.size as u64)
                };
                index.find_any_identical(&expected).is_some_and(complete)
            }
        }
    };
    let listed = dlist.clone();
    for wanted in dlist.iter_mut() {
        let name = format!("{wanted}_zck");
        let Some(zck) = repomd.get_record(&name) else {
            continue;
        };
        if listed.contains(&name) {
            continue; // both forms were asked for by name
        }
        if repomd.get_record(wanted).is_none_or(|plain| prefer_zchunk(plain, zck)) {
            *wanted = name;
        }
    }
}

/// Whether a record is downloaded as zchunk: with a cache directory, for
/// records carrying a zchunk header checksum.  The record must point at a
/// `.zck` file (the pre-1.0 format put the header checksum on the plain
/// record), and checksum checking must be on (there is nothing else to
/// verify the header with).
fn zchunk_record(record: &RepoMdRecord, cachedir: bool, checksum_enabled: bool) -> bool {
    cachedir
        && checksum_enabled
        && record.header_checksum.as_deref().is_some_and(|c| !c.is_empty())
        && record.location_href.as_deref().is_some_and(|h| h.ends_with(".zck"))
}

// ---------------------------------------------------------------------------
// perform
// ---------------------------------------------------------------------------

fn interrupts_batch(code: LrRc) -> bool {
    matches!(code, LrRc::Interrupted | LrRc::CbInterrupted | LrRc::CurlM)
}

/// Record counters for a single metadata call. Index and mirror discovery are
/// separate transfers, and retry attempts are not completions.
pub enum RecordCount {
    Planned(usize),
    Completed(usize),
}

/// Implements `lr_handle_perform`: the record batch of one repository, with
/// per-repository progress aggregation.
pub fn perform(handle_rc: &Rc<RefCell<Handle>>, result: &mut ResultObj) -> LrResult<()> {
    match prepare_perform(handle_rc, result)? {
        PerformStage::Done => Ok(()),
        PerformStage::Local => use_local(handle_rc, result),
        PerformStage::Remote => {
            let records = prepare_remote_records(handle_rc, result, false)?;
            download_repo_metadata(records, result)
        }
    }
}

/// One prepared repository of a batched metadata download.  Opaque:
/// built by `prepare_metadata()`, consumed by
/// `download_prepared_metadata()`.
pub struct PreparedMetadata {
    result: ResultObj,
    plan: RecordPlan,
    counts: Rc<dyn Fn(RecordCount)>,
}

/// Outcome of preparing one metadata target.
pub enum MetadataOutcome {
    /// Fully handled during preparation (fetchmirrors-only or a local
    /// repository).  Carries the finished result.
    Handled(ResultObj),
    /// Prepared for the batched record transfer.
    Prepared(PreparedMetadata),
}

/// Prepare one metadata target: discovery, repomd, record planning and
/// the per-repository progress/count wrapping.  Does not transfer.
pub fn prepare_metadata(
    handle_rc: &Rc<RefCell<Handle>>,
    mut result: ResultObj,
    counts: Rc<dyn Fn(RecordCount)>,
) -> LrResult<MetadataOutcome> {
    match prepare_perform(handle_rc, &mut result)? {
        PerformStage::Done => Ok(MetadataOutcome::Handled(result)),
        PerformStage::Local => {
            use_local(handle_rc, &mut result)?;
            let located = result.repo.as_ref().map(|r| r.paths.len()).unwrap_or(0);
            counts(RecordCount::Planned(located));
            counts(RecordCount::Completed(located));
            Ok(MetadataOutcome::Handled(result))
        }
        PerformStage::Remote => {
            let mut plan = prepare_remote_records(handle_rc, &mut result, true)?;
            wrap_planned_records(&mut plan, &counts);
            Ok(MetadataOutcome::Prepared(PreparedMetadata {
                result,
                plan,
                counts,
            }))
        }
    }
}

/// Wrap every planned record with the per-repository aggregation and
/// the completion counters (`download_repo_metadata`'s metadata-path
/// block, applied at planning time so the records can be batched).
fn wrap_planned_records(plan: &mut RecordPlan, counts: &Rc<dyn Fn(RecordCount)>) {
    counts(RecordCount::Planned(plan.targets.len()));
    let progress = Rc::new(Cell::new((0.0, 0.0)));
    let completed = Rc::new(Cell::new(0));
    for target in plan.targets.iter_mut() {
        aggregate_record_progress(&mut target.spec, Rc::clone(&progress));
        let (counts, completed) = (Rc::clone(counts), Rc::clone(&completed));
        target.spec.endcb = Some(Box::new(move |_, _| {
            completed.set(completed.get() + 1);
            counts(RecordCount::Completed(completed.get()));
            CbReturn::Ok
        }));
        target.rcode = LrRc::Unfinished;
    }
}

/// Download the records of several prepared repositories in one transfer
/// batch, for `lr_download_metadata()`: per-repository progress aggregation
/// and completion counting stay per repository, but all records share one
/// curl-multi run.
///
/// repos are not starved behind large ones.  A batch-level error (interrupt
/// class) is reported to every repository.
///
/// Returns one `(result, outcome)` pair per repository, in order.
pub fn download_prepared_metadata(
    repos: Vec<PreparedMetadata>,
) -> Vec<(ResultObj, LrResult<()>)> {
    let n = repos.len();
    let mut states: Vec<(ResultObj, Rc<dyn Fn(RecordCount)>)> = Vec::with_capacity(n);
    let mut pending: VecDeque<_> = VecDeque::new();
    for (index, repo) in repos.into_iter().enumerate() {
        let PreparedMetadata { result, plan, counts } = repo;
        states.push((result, counts));
        let mut records = plan.targets.into_iter().zip(plan.paths).peekable();
        if records.peek().is_some() {
            pending.push_back((index, records));
        }
    }

    let mut targets = Vec::new();
    let mut owners = Vec::new();
    while let Some((index, mut records)) = pending.pop_front() {
        let (target, path) = records.next().unwrap();
        targets.push(target);
        owners.push((index, path));
        if records.peek().is_some() {
            pending.push_back((index, records));
        }
    }

    let batch = download_records(&mut targets);

    let mut out = Vec::with_capacity(n);
    for (index, (result, counts)) in states.iter_mut().enumerate() {
        let own: Vec<usize> = owners
            .iter()
            .enumerate()
            .filter(|(_, (i, _))| *i == index)
            .map(|(t, _)| t)
            .collect();
        let run = match &batch {
            Err(e) => {
                // The batch failed; every repository sees the error.  Count
                // the records that did finish.
                let finished = own
                    .iter()
                    .filter(|t| targets[**t].rcode != LrRc::Unfinished)
                    .count();
                counts(RecordCount::Completed(finished));
                Err(e.clone())
            }
            Ok(()) => {
                let mut errors = Vec::new();
                for t in &own {
                    let (_, path) = &owners[*t];
                    apply_record(&targets[*t], path, result, &mut errors);
                }
                record_errors(errors)
            }
        };
        out.push((std::mem::take(result), run));
    }
    out
}

/// Sequential metadata-target path, with per-repository record progress and counts.
pub fn perform_metadata(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &mut ResultObj,
    counts: Rc<dyn Fn(RecordCount)>,
) -> LrResult<()> {
    // The batched path with a single repository: prepare, then one
    // transfer set.  Used by the sequential fallback of
    // lr_download_metadata() and by the core tests.
    let taken = std::mem::take(result);
    match prepare_metadata(handle_rc, taken, counts)? {
        MetadataOutcome::Handled(returned) => {
            *result = returned;
            Ok(())
        }
        MetadataOutcome::Prepared(prepared) => {
            let (returned, run) =
                download_prepared_metadata(vec![prepared]).remove(0);
            *result = returned;
            run
        }
    }
}

enum PerformStage {
    Done,
    Local,
    Remote,
}

fn prepare_perform(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &mut ResultObj,
) -> LrResult<PerformStage> {
    // Sanity checks
    {
        let h = handle_rc.borrow();
        let has_urls = h.urls.as_ref().map(|u| !u.is_empty()).unwrap_or(false);
        if !has_urls && h.mirrorlisturl.is_none() && h.metalinkurl.is_none() {
            return Err(LrError::new(
                LrRc::NoUrl,
                "No LRO_URLS, LRO_MIRRORLISTURL nor LRO_METALINKURL specified",
            ));
        }
        if h.repotype != crate::handle::repotype::YUMREPO {
            return Err(LrError::new(LrRc::BadFuncArg, "Bad LRO_REPOTYPE specified"));
        }
    }

    // Destdir
    {
        let mut h = handle_rc.borrow_mut();
        if h.update {
            if result.destdir.is_none() {
                return Err(LrError::new(
                    LrRc::IncompleteResult,
                    "LrResult object doesn't contain destdir",
                ));
            }
            h.destdir = result.destdir.clone();
        } else if h.destdir.is_none() && !h.local {
            let dir = crate::util::gettmpdir()
                .ok_or_else(|| LrError::new(LrRc::CannotCreateTmp, "Cannot create temp dir"))?;
            h.destdir = dir.to_str().map(|s| s.to_string());
        }
    }

    // Prepare mirrors
    let use_fastest = handle_rc.borrow().fastestmirror;
    prepare_internal_mirrorlist(handle_rc, use_fastest)?;

    // Fetch mirrors only?
    if handle_rc.borrow().fetchmirrors {
        return Ok(PerformStage::Done);
    }

    // Result freshness
    {
        let update = handle_rc.borrow().update;
        if update {
            if result.repo.is_none() || result.repomd.is_none() {
                return Err(LrError::new(
                    LrRc::IncompleteResult,
                    "LrResult object doesn't contain all needed info",
                ));
            }
        } else if result.repo.is_some() || result.repomd.is_some() {
            return Err(LrError::new(
                LrRc::AlreadyUsedResult,
                "LrResult object is not clean",
            ));
        } else {
            result.repo = Some(YumRepo::default());
            result.repomd = Some(RepoMd::default());
        }
    }

    Ok(if handle_rc.borrow().local {
        PerformStage::Local
    } else {
        PerformStage::Remote
    })
}

/// Load a local repository in place.
fn use_local(handle_rc: &Rc<RefCell<Handle>>, result: &mut ResultObj) -> LrResult<()> {
    let base = {
        let h = handle_rc.borrow();
        let baseurl = h
            .urls
            .as_ref()
            .and_then(|u| u.first())
            .cloned()
            .ok_or_else(|| LrError::new(LrRc::NoUrl, "Localrepo specified, but no LRO_URLS set"))?;
        local_path_of_url(&baseurl)?
    };

    let (mirrorlist_fd, metalink_fd, gpg_enabled, ignoremissing, checksum_enabled, gnupghomedir) = {
        let h = handle_rc.borrow();
        (
            h.mirrorlist_fd,
            h.metalink_fd,
            h.checks & LR_CHECK_GPG != 0,
            h.ignoremissing,
            h.checks & LR_CHECK_CHECKSUM != 0,
            h.gnupghomedir.clone(),
        )
    };

    let repo = result.repo.as_mut().unwrap();
    result.destdir = Some(base.clone());
    repo.destdir = Some(base.clone());

    if mirrorlist_fd >= 0 {
        let p = pathconcat(&[&base, "mirrorlist"]);
        if std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) {
            repo.mirrorlist = Some(p);
        }
    }
    if metalink_fd >= 0 {
        let p = pathconcat(&[&base, "metalink.xml"]);
        if std::fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) {
            repo.metalink = Some(p);
        }
    }

    // repomd
    let repomd_path = pathconcat(&[&base, "repodata/repomd.xml"]);
    let file = std::fs::File::open(&repomd_path)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open {}: {}", repomd_path, e)))?;
    let repomd = crate::repomd::parse_file(file, None)
        .map_err(|e| LrError::new(e.code, format!("repomd.xml parser error: {}", e.msg)))?;
    repo.repomd = Some(repomd_path.clone());
    result.repomd = Some(repomd);

    // GPG signature check
    if gpg_enabled {
        let sig_path = format!("{}.asc", repomd_path);
        if std::fs::metadata(&sig_path).is_err() {
            return Err(LrError::new(
                LrRc::BadGpg,
                "GPG verification is enabled, but GPG signature repomd.xml.asc \
                 is not available for the repository",
            ));
        }
        crate::gpg::check_signature(&sig_path, &repomd_path, gnupghomedir.as_deref()).map_err(
            |e| {
                LrError::new(
                    e.code,
                    format!("repomd.xml GPG signature verification failed: {}", e.msg),
                )
            },
        )?;
        repo.signature = Some(sig_path);
    }

    // Locate records
    select_zchunk(handle_rc, result, ZckSelection::Local(&base));
    {
        let h = handle_rc.borrow();
        let repomd = result.repomd.as_ref().unwrap();
        let repo = result.repo.as_mut().unwrap();
        locate_local_records(&h, &base, repomd, repo, ignoremissing)?;
    }

    // Checksums of located records
    if checksum_enabled {
        let repomd = result.repomd.as_ref().unwrap();
        let repo0 = result.repo.as_ref().unwrap();
        verify_local_checksums(repomd, repo0)?;
    }

    Ok(())
}

/// Record location for a local repository: resolve each enabled repomd
/// record under `base` and register the paths of the ones present.
fn locate_local_records(
    h: &Handle,
    base: &str,
    repomd: &RepoMd,
    repo: &mut YumRepo,
    ignoremissing: bool,
) -> LrResult<()> {
    for record in &repomd.records {
        if !repomd_record_enabled(h, repomd, record) {
            continue;
        }
        let href = match &record.location_href {
            Some(hh) => hh,
            None => continue,
        };
        let path = pathconcat(&[base, href]);
        if !std::fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false) {
            if !ignoremissing {
                return Err(LrError::new(
                    LrRc::IncompleteRepo,
                    format!("Incomplete repository - {} is missing", record.type_),
                ));
            }
            continue;
        }
        repo.update_path(&record.type_, &path);
    }
    Ok(())
}

/// Verify the checksums of the records located by `locate_local_records`.
fn verify_local_checksums(repomd: &RepoMd, repo: &YumRepo) -> LrResult<()> {
    for record in &repomd.records {
        let path = match repo.path(&record.type_) {
            Some(p) => p.to_string(),
            None => continue,
        };
        check_md_record_checksum(record, &path)?;
    }
    Ok(())
}

fn check_md_record_checksum(record: &RepoMdRecord, path: &str) -> LrResult<()> {
    if record.header_checksum.as_deref().is_some_and(|c| !c.is_empty()) {
        return check_zck_record_checksum(record, path);
    }
    let (ctype_str, expected) = match (&record.checksum_type, &record.checksum) {
        (Some(t), Some(v)) if !v.is_empty() => (t.clone(), v.clone()),
        _ => return Ok(()), // no checksum -> pass
    };
    let ctype = ChecksumType::from_name(&ctype_str);
    if ctype == ChecksumType::Unknown {
        return Err(LrError::new(
            LrRc::UnknownChecksum,
            format!("Unknown checksum type {} for {}", ctype_str, path),
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open {}: {}", path, e)))?;
    // Ask the checksum cache first, fill it on a miss.
    let (matches, _) = checksum_fd_compare(ctype, file, &expected, true)?;
    if !matches {
        return Err(LrError::new(
            LrRc::BadChecksum,
            format!("Checksum mismatch {}", path),
        ));
    }
    Ok(())
}

/// Verify a local zchunk record.  The whole-file checksum goes first: its
/// cache can answer without reading the file.
fn check_zck_record_checksum(record: &RepoMdRecord, path: &str) -> LrResult<()> {
    let io_error = |e: std::io::Error| LrError::new(LrRc::Io, format!("Cannot read {path}: {e}"));
    let zck_error = |why: &str| LrError::new(LrRc::Zck, format!("Cannot verify {path}: {why}"));
    let file = std::fs::File::open(path)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open {path}: {e}")))?;

    if let (Some(name), Some(expected)) = (&record.checksum_type, &record.checksum) {
        let ctype = ChecksumType::from_name(name);
        if ctype != ChecksumType::Unknown
            && !expected.is_empty()
            && compare_file_digest(ctype, &file, expected, None, true)?.0
        {
            return Ok(());
        }
    }

    let header_type = record.header_checksum_type.as_deref().unwrap_or("");
    if ChecksumType::from_name(header_type) == ChecksumType::Unknown {
        return Err(LrError::new(
            LrRc::UnknownChecksum,
            format!("Unknown header checksum type \"{header_type}\" for {path}"),
        ));
    }
    let expected = record_zck_header(record)
        .ok_or_else(|| zck_error("no usable zchunk header checksum"))?;
    let header = match librepo_zchunk::Header::read_from(&file, Some(&expected)) {
        Ok(header) => header,
        Err(librepo_zchunk::Error::Io(e)) => return Err(io_error(e)),
        Err(e) => return Err(zck_error(&e.to_string())),
    };
    if librepo_zchunk::validate_data(&file, &header).map_err(io_error)? {
        Ok(())
    } else {
        Err(zck_error("the data does not match its digest"))
    }
}

/// Download a repository.
fn prepare_remote_records(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &mut ResultObj,
    metadata_target: bool,
) -> LrResult<RecordPlan> {
    {
        let h = handle_rc.borrow();
        prepare_repodata_dir(&h)?;
    }

    let (update, checksum_enabled, gpg_enabled) = {
        let h = handle_rc.borrow();
        (
            h.update,
            h.checks & LR_CHECK_CHECKSUM != 0,
            h.checks & LR_CHECK_GPG != 0,
        )
    };

    {
        let h = handle_rc.borrow();
        let repo = result.repo.as_mut().unwrap();
        result.destdir = h.destdir.clone();
        repo.destdir = h.destdir.clone();
    }

    // Updates extend the metadata selected from the existing result, not a
    // possibly different index now on disk or at the origin.
    if update && metadata_target {
        select_zchunk(handle_rc, result, ZckSelection::Remote);
        return plan_records(handle_rc, result, true);
    }

    let destdir = handle_rc
        .borrow()
        .destdir
        .clone()
        .unwrap_or_else(|| ".".to_string());
    let repomd_path = pathconcat(&[&destdir, "repodata/repomd.xml"]);

    if !update {
        {
            let h = handle_rc.borrow();
            store_mirrorlist_files(&h, result.repo.as_mut().unwrap())?;
            copy_metalink_content(&h, result.repo.as_mut().unwrap())?;
        }

        // Download repomd.xml
        let checksums = if checksum_enabled {
            let h = handle_rc.borrow();
            h.metalink
                .as_ref()
                .map(get_best_checksum)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o666)
            .open(&repomd_path)
            .map_err(|e| LrError::new(LrRc::Io, format!("Cannot create {}: {}", repomd_path, e)))?;

        let (progresscb, mirrorfailurecb) = {
            let h = handle_rc.borrow();
            handle_callbacks_for(&h, "repomd.xml")
        };
        let spec = TargetSpec {
            path: "repodata/repomd.xml".to_string(),
            fd: file.as_raw_fd(),
            checksums,
            no_cache: true,
            progresscb,
            mirrorfailurecb,
            ..Default::default()
        };
        let mut targets = vec![DlTarget::new(spec, Some(Rc::clone(handle_rc)))];
        // Metalink-supplied checksums get cached.
        downloader::download(&mut targets, true, true)
            .map_err(|e| LrError::new(e.code, format!("Cannot download repomd.xml: {}", e.msg)))?;
        // The downloader closes its duplicate; close the original here.
        drop(file);
        if let Some(used) = targets[0].usedmirror.clone() {
            handle_rc.borrow_mut().used_mirror = Some(used);
        }

        // GPG: download repomd.xml.asc from the single mirror that
        // supplied repomd.xml (no failover)
        if gpg_enabled {
            let used_mirror = {
                let h = handle_rc.borrow();
                h.used_mirror
                    .clone()
                    .or_else(|| h.urls.as_ref().and_then(|u| u.first().cloned()))
            }
            .ok_or_else(|| LrError::new(LrRc::NoUrl, "No usable URL found"))?;
            let sig_path = format!("{}.asc", repomd_path);
            let sig_file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o666)
                .open(&sig_path)
                .map_err(|e| {
                    LrError::new(LrRc::Io, format!("Cannot create {}: {}", sig_path, e))
                })?;

            let url = pathconcat(&[&used_mirror, "repodata/repomd.xml.asc"]);
            let (progresscb, mirrorfailurecb) = if metadata_target {
                handle_callbacks_for(&handle_rc.borrow(), "repomd.xml.asc")
            } else {
                (None, None)
            };
            let spec = TargetSpec {
                path: url,
                fd: sig_file.as_raw_fd(),
                progresscb,
                mirrorfailurecb,
                ..Default::default()
            };
            let mut targets = vec![DlTarget::new(spec, None)];
            let download = downloader::download(&mut targets, true, true);
            drop(sig_file);
            match download {
                Ok(()) => {
                    let gnupghomedir = handle_rc.borrow().gnupghomedir.clone();
                    crate::gpg::check_signature(&sig_path, &repomd_path, gnupghomedir.as_deref())
                        .map_err(|e| {
                        LrError::new(
                            e.code,
                            format!("repomd.xml GPG signature verification error: {}", e.msg),
                        )
                    })?;
                    result.repo.as_mut().unwrap().signature = Some(sig_path);
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&sig_path);
                    if interrupts_batch(e.code) || targets[0].cb_return_code == CbReturn::Error {
                        return Err(e);
                    }
                    return Err(LrError::new(
                        LrRc::BadGpg,
                        format!(
                            "GPG verification is enabled, but GPG signature is not \
                             available. This may be an error or the repository does not \
                             support GPG verification: {}",
                            e.msg
                        ),
                    ));
                }
            }
        }
    }

    // Parse repomd
    {
        let file = std::fs::File::open(&repomd_path)
            .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open {}: {}", repomd_path, e)))?;
        let repomd = crate::repomd::parse_file(file, None)
            .map_err(|e| LrError::new(e.code, format!("repomd.xml parser error: {}", e.msg)))?;
        result.repomd = Some(repomd);
    }
    {
        let h = handle_rc.borrow();
        let repo = result.repo.as_mut().unwrap();
        repo.repomd = Some(repomd_path);
        repo.url = h
            .used_mirror
            .clone()
            .or_else(|| h.urls.as_ref().and_then(|u| u.first().cloned()));
    }

    select_zchunk(handle_rc, result, ZckSelection::Remote);
    plan_records(handle_rc, result, false)
}

#[derive(Default)]
struct RecordPlan {
    targets: Vec<DlTarget<'static>>,
    paths: Vec<(String, String)>, // (metadata type, destination)
}

/// True when update mode already located this record locally and it is
/// still usable: a plain file that also verifies when the current
/// checksum policy requires it.
fn record_already_located(
    result: &ResultObj,
    record: &RepoMdRecord,
    checksum_enabled: bool,
    verify_reused_records: bool,
) -> bool {
    result
        .repo
        .as_ref()
        .unwrap()
        .path(&record.type_)
        .is_some_and(|p| {
            if verify_reused_records {
                std::path::Path::new(p).is_file()
                    && (!checksum_enabled || check_md_record_checksum(record, p).is_ok())
            } else {
                std::fs::metadata(p).is_ok()
            }
        })
}

/// Reject destinations whose resolved parent directory escapes the
/// repository destination directory.
fn ensure_path_within(href: &str, dest: &str, real_destdir: &std::path::Path) -> LrResult<()> {
    let Some(parent) = std::path::Path::new(dest).parent() else {
        return Ok(());
    };
    let Ok(real_parent) = std::fs::canonicalize(parent) else {
        return Ok(());
    };
    if !real_parent.starts_with(real_destdir) {
        return Err(LrError::new(LrRc::Io, format!("Invalid path: {}", href)));
    }
    Ok(())
}

/// The checksum spec for a repomd record when checksum verification is
/// enabled; empty when disabled or the record has no usable checksum.
fn record_checksums(record: &RepoMdRecord, checksum_enabled: bool) -> Vec<(ChecksumType, String)> {
    let mut checksums = Vec::new();
    if !checksum_enabled {
        return checksums;
    }
    let (Some(t), Some(v)) = (&record.checksum_type, &record.checksum) else {
        return checksums;
    };
    if v.is_empty() {
        return checksums;
    }
    let ct = ChecksumType::from_name(t);
    if ct != ChecksumType::Unknown {
        checksums.push((ct, v.clone()));
    }
    checksums
}

fn plan_records(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &ResultObj,
    verify_reused_records: bool,
) -> LrResult<RecordPlan> {
    let Some(repomd) = result.repomd.as_ref() else {
        return Ok(RecordPlan::default());
    };
    let (destdir, checksum_enabled, update, cachedir) = {
        let h = handle_rc.borrow();
        (
            h.destdir.clone().unwrap_or_default(),
            h.checks & LR_CHECK_CHECKSUM != 0,
            h.update,
            h.cachedir.is_some(),
        )
    };

    let real_destdir =
        std::fs::canonicalize(&destdir).unwrap_or_else(|_| std::path::PathBuf::from(&destdir));

    let mut plan = RecordPlan::default();

    {
        let h = handle_rc.borrow();
        for record in &repomd.records {
            if !repomd_record_enabled(&h, repomd, record) {
                continue;
            }
            let href = match &record.location_href {
                Some(hh) => hh.clone(),
                None => continue,
            };
            let dest = pathconcat(&[&destdir, &href]);

            // Reuse a located record only if it is still a usable file under
            // the current checksum policy. Otherwise plan a replacement.
            if update
                && record_already_located(result, record, checksum_enabled, verify_reused_records)
            {
                continue;
            }

            // Path safety
            ensure_path_within(&href, &dest, &real_destdir)?;

            let checksums = record_checksums(record, checksum_enabled);
            let is_zchunk = zchunk_record(record, cachedir, checksum_enabled);

            let (progresscb, mirrorfailurecb) = handle_callbacks_for(&h, &record.type_);
            let mut spec = TargetSpec {
                path: href,
                baseurl: record.location_base.clone(),
                fn_: Some(dest.clone()),
                checksums,
                progresscb,
                mirrorfailurecb,
                ..Default::default()
            };
            if is_zchunk {
                // prepare_repo_download_zck_target: the header checksum
                // verifies the header, the header the chunks.
                spec.zck_file_checksum = spec.checksums.pop();
                spec.checksums = vec![(
                    ChecksumType::from_name(record.header_checksum_type.as_deref().unwrap_or("")),
                    record.header_checksum.clone().unwrap_or_default(),
                )];
                spec.is_zchunk = true;
                spec.zck_header_size = record.size_header;
            }
            plan.paths.push((record.type_.clone(), dest));
            plan.targets
                .push(DlTarget::new(spec, Some(Rc::clone(handle_rc))));
        }
    }

    Ok(plan)
}

/// The record batch of one `lr_handle_perform()`.
fn download_repo_metadata(plan: RecordPlan, result: &mut ResultObj) -> LrResult<()> {
    let RecordPlan { mut targets, paths } = plan;
    // The user callback receives per-repository sums, not interleaved
    // per-file values.
    let sum = Rc::new(Cell::new((0.0, 0.0)));
    for target in &mut targets {
        wrap_multi_progress(&mut target.spec, Rc::clone(&sum));
    }
    if targets.is_empty() {
        return Ok(());
    }
    download_records(&mut targets)?;
    let mut errors = Vec::new();
    for (target, path) in targets.iter().zip(&paths) {
        apply_record(target, path, result, &mut errors);
    }
    record_errors(errors)
}

/// Per-repository progress aggregation.  Every target keeps its last-seen
/// `(total, now)`; a `(0.0, 0.0)` pulse is emitted when a target's total
/// changes or its byte count goes backwards (a mirror retry), and
/// afterwards the user callback receives the sum over all targets, with the
/// total clamped up to the downloaded bytes.
fn wrap_multi_progress(spec: &mut TargetSpec<'_>, sum: Rc<Cell<(f64, f64)>>) {
    let Some(mut user_cb) = spec.progresscb.take() else {
        return;
    };
    let state = Rc::new(Cell::new((0.0, 0.0)));
    spec.progresscb = Some(Box::new(move |total: f64, now: f64| -> CbReturn {
        let (old_total, old_downloaded) = state.get();
        let pulse = old_downloaded > now || old_total != total;
        // Fold this target's update into the running sum before the
        // pulse (the pulse's arguments are literal zeros, the sums are
        // not part of its signature).
        let (sum_total, sum_now) = sum.get();
        sum.set((
            sum_total - old_total + total,
            sum_now - old_downloaded + now,
        ));
        state.set((total, now));
        if pulse {
            let rc = user_cb(0.0, 0.0);
            if rc != CbReturn::Ok {
                return rc;
            }
        }
        let (sum_total, sum_now) = sum.get();
        user_cb(sum_total.max(sum_now), sum_now)
    }));
    // A pure pass-through: the failed attempt's contribution is dropped
    // lazily, by the pulse of the retry's first progress callback (its
    // `now` is behind the failed attempt's).
}

fn aggregate_record_progress(spec: &mut TargetSpec<'_>, sum: Rc<Cell<(f64, f64)>>) {
    wrap_multi_progress(spec, sum);
}

fn download_records(targets: &mut Vec<DlTarget<'_>>) -> LrResult<()> {
    // Verified records go into the checksum cache.
    downloader::download(targets, false, true).map_err(|e| {
        LrError::new(
            e.code,
            format!("Yum repo downloading error: Downloading error: {}", e.msg),
        )
    })
}

fn apply_record(
    target: &DlTarget<'_>,
    (type_, dest): &(String, String),
    result: &mut ResultObj,
    errors: &mut Vec<String>,
) {
    if target.rcode == LrRc::Ok {
        result.repo.as_mut().unwrap().update_path(type_, dest);
    } else {
        errors.push(format!(
            "{} - {}",
            target.spec.path,
            target.err.as_deref().unwrap_or("unknown error")
        ));
    }
}

fn record_errors(errors: Vec<String>) -> LrResult<()> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(LrError::new(
            LrRc::Io,
            format!("Downloading error(s): {}", errors.join("; ")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::{lro, repotype, OptValue};

    #[test]
    fn metadata_progress_sums_per_repository_and_pulses_on_retry() {
        // A (0, 0) pulse when a target's total changes or its byte count
        // goes backwards, then the sum over all targets with the total
        // clamped up to the downloaded bytes.
        let sum = Rc::new(Cell::new((0.0, 0.0)));
        let events = Rc::new(RefCell::new(Vec::new()));
        let make_spec = || {
            let events = Rc::clone(&events);
            let mut spec = TargetSpec {
                progresscb: Some(Box::new(move |total, now| {
                    events.borrow_mut().push((total, now));
                    CbReturn::Ok
                })),
                mirrorfailurecb: Some(Box::new(|_, _| CbReturn::Abort)),
                ..Default::default()
            };
            aggregate_record_progress(&mut spec, Rc::clone(&sum));
            spec
        };
        let (mut a, mut b) = (make_spec(), make_spec());
        let a_progress = a.progresscb.as_mut().unwrap();
        let b_progress = b.progresscb.as_mut().unwrap();
        a_progress(10.0, 4.0); // first sample: total becomes known -> pulse
        b_progress(0.0, 3.0); // unknown content length, no pulse
        a_progress(10.0, 4.0); // repeated cumulative sample
        b_progress(0.0, 6.0); // b's total still unknown: 10 -> 12 clamp
        assert_eq!(
            a.mirrorfailurecb.as_mut().unwrap()("error", "url"),
            CbReturn::Abort
        );
        b_progress(0.0, 8.0); // mirror failure does not reset; sum keeps a's stale attempt
        a_progress(6.0, 2.0); // retry: smaller total and bytes -> pulse drops the stale attempt
        a_progress(6.0, 6.0);
        assert_eq!(
            *events.borrow(),
            [
                (0.0, 0.0),  // a: total changed
                (10.0, 4.0),
                (10.0, 7.0),
                (10.0, 7.0),
                (10.0, 10.0),
                (12.0, 12.0), // downloaded > totalsize -> clamp
                (0.0, 0.0),   // a: retry after mirror failure
                (10.0, 10.0),
                (14.0, 14.0),
            ],
        );
    }

    // Keep this driver out of the ABI until metadata-target ownership, callbacks,
    // counters and error reporting are per repository. No staged mirror/index I/O.
    mod record_batch {
        use super::*;
        use std::collections::{HashSet, VecDeque};
        use std::os::unix::fs::MetadataExt;
        use std::path::{Path, PathBuf};

        type RepoHandle = Rc<RefCell<Handle>>;

        #[derive(Default)]
        struct Repository {
            result: ResultObj,
            plan: RecordPlan,
            record_errors: Vec<String>,
            error: Option<LrError>,
        }

        // Only fresh remote repositories with independent existing output roots
        // are candidates. Reject conflicts before any setup, including mkdir/callbacks.
        fn independent_roots(handles: &[RepoHandle]) -> Option<Vec<PathBuf>> {
            let mut ids = HashSet::new();
            let mut inodes = HashSet::new();
            let mut roots: Vec<PathBuf> = Vec::new();
            for handle in handles {
                let h = handle.borrow();
                if h.local
                    || h.offline
                    || h.update
                    || h.fetchmirrors
                    || h.fastestmirror
                    || !ids.insert(h.id)
                {
                    return None;
                }
                let root = Path::new(h.destdir.as_deref()?).canonicalize().ok()?;
                let meta = root.metadata().ok()?;
                if !inodes.insert((meta.dev(), meta.ino()))
                    || roots
                        .iter()
                        .any(|r| r.starts_with(&root) || root.starts_with(r))
                    || root.read_dir().ok()?.next().is_some()
                {
                    return None;
                }
                roots.push(root);
            }
            Some(roots)
        }

        // After parsing, restrict the prototype further to distinct, new files
        // directly under each real repodata directory. Don't broaden existing path rules.
        fn independent_records(repositories: &[Repository], roots: &[PathBuf]) -> bool {
            let mut dirs = HashSet::new();
            let mut files = HashSet::new();
            for (repo, root) in repositories.iter().zip(roots) {
                if repo.plan.targets.is_empty() {
                    continue;
                }
                let dir = root.join("repodata");
                let Ok(meta) = dir.symlink_metadata() else {
                    return false;
                };
                if !meta.is_dir() || !dirs.insert((meta.dev(), meta.ino())) {
                    return false;
                }
                for (target, (_, dest)) in repo.plan.targets.iter().zip(&repo.plan.paths) {
                    let mut components = Path::new(&target.spec.path).components();
                    use std::path::Component::Normal;
                    if components.next() != Some(Normal("repodata".as_ref())) {
                        return false;
                    }
                    let Some(Normal(name)) = components.next() else {
                        return false;
                    };
                    let dest = Path::new(dest);
                    if components.next().is_some()
                        || dest.parent().and_then(|p| p.canonicalize().ok()).as_ref() != Some(&dir)
                        || !files.insert(dir.join(name))
                        || !matches!(dest.symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
                    {
                        return false;
                    }
                }
            }
            true
        }

        fn repo_failure(repo: &mut Repository, run: LrResult<()>) -> LrResult<()> {
            if let Err(e) = run {
                if matches!(
                    e.code,
                    LrRc::Interrupted | LrRc::CbInterrupted | LrRc::CurlM
                ) {
                    return Err(e);
                }
                repo.error = Some(e);
            }
            Ok(())
        }

        #[derive(Debug, PartialEq, Eq)]
        enum Schedule {
            Sequential,
            PreparedSequential,
            Shared,
        }

        fn run(handles: &[RepoHandle], share: bool) -> LrResult<(Schedule, Vec<Repository>)> {
            let mut repositories: Vec<_> =
                (0..handles.len()).map(|_| Repository::default()).collect();
            let Some(roots) = share.then(|| independent_roots(handles)).flatten() else {
                for (handle, repo) in handles.iter().zip(&mut repositories) {
                    let run = perform(handle, &mut repo.result);
                    repo_failure(repo, run)?;
                }
                return Ok((Schedule::Sequential, repositories));
            };

            for (handle, repo) in handles.iter().zip(&mut repositories) {
                let prepared =
                    prepare_perform(handle, &mut repo.result).and_then(|stage| match stage {
                        PerformStage::Remote => {
                            prepare_remote_records(handle, &mut repo.result, false)
                        }
                        // A callback may change the handle's settings during preparation.
                        PerformStage::Done => Ok(RecordPlan::default()),
                        PerformStage::Local => {
                            use_local(handle, &mut repo.result).map(|()| RecordPlan::default())
                        }
                    });
                // The signature helper currently wraps a download failure as BadGpg.
                if downloader::LR_INTERRUPT.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                    return Err(LrError::new(LrRc::Interrupted, "Interrupted by SIGINT"));
                }
                match prepared {
                    Ok(plan) => repo.plan = plan,
                    Err(e) => repo_failure(repo, Err(e))?,
                }
            }

            if !independent_records(&repositories, &roots) {
                // No replay of mirror/index downloads or their callbacks.
                for repo in &mut repositories {
                    let run = download_repo_metadata(
                        std::mem::take(&mut repo.plan),
                        &mut repo.result,
                    );
                    repo_failure(repo, run)?;
                }
                return Ok((Schedule::PreparedSequential, repositories));
            }

            // Take one record per repository per round. Keep the first actual
            // record first: curl multi snapshots its handle's original limits.
            let mut pending = VecDeque::new();
            for (index, repo) in repositories.iter_mut().enumerate() {
                let plan = std::mem::take(&mut repo.plan);
                let mut records = plan.targets.into_iter().zip(plan.paths).peekable();
                if records.peek().is_some() {
                    pending.push_back((index, records));
                }
            }
            let mut targets = Vec::new();
            let mut owners = Vec::new();
            while let Some((index, mut records)) = pending.pop_front() {
                let (target, path) = records.next().unwrap();
                targets.push(target);
                owners.push((index, path));
                if records.peek().is_some() {
                    pending.push_back((index, records));
                }
            }
            if !targets.is_empty() {
                download_records(&mut targets)?;
            }
            for (target, (index, path)) in targets.iter().zip(owners) {
                let repo = &mut repositories[index];
                apply_record(target, &path, &mut repo.result, &mut repo.record_errors);
            }
            for repo in &mut repositories {
                if repo.error.is_none() {
                    repo.error = record_errors(std::mem::take(&mut repo.record_errors)).err();
                }
            }
            Ok((Schedule::Shared, repositories))
        }

        use std::io::{BufRead, BufReader, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};
        use std::thread;
        use std::time::{Duration, Instant};

        const BODY: &str = "hello";
        const RECORD_DELAY: Duration = Duration::from_millis(30);

        fn index() -> String {
            let mut xml = "<repomd>".to_string();
            for name in ["a", "b", "alias", "missing", "baddigest"] {
                let href = if name == "alias" { "a" } else { name };
                let digest = if name == "baddigest" {
                    "0000000000000000000000000000000000000000000000000000000000000000"
                } else {
                    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
                };
                xml.push_str(&format!("<data type='{name}'><location href='repodata/{href}'/><checksum type='sha256'>{digest}</checksum></data>"));
            }
            xml.push_str("</repomd>");
            xml
        }

        #[derive(Default)]
        struct Trace {
            requests: Vec<String>,
            peak_records: usize,
            overlapped_distinct_repos: bool,
        }

        struct Server {
            url: String,
            trace: Arc<Mutex<Trace>>,
            stop: Arc<AtomicBool>,
            worker: Option<thread::JoinHandle<()>>,
        }

        impl Server {
            fn start() -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                listener.set_nonblocking(true).unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let trace = Arc::new(Mutex::new(Trace::default()));
                let stop = Arc::new(AtomicBool::new(false));
                let (events, stop_signal) = (trace.clone(), stop.clone());
                let worker = thread::spawn(move || {
                    let xml = index();
                    let mut pending = VecDeque::<(Instant, TcpStream, String)>::new();
                    while !stop_signal.load(Ordering::Relaxed) {
                        while pending.front().is_some_and(|x| x.0 <= Instant::now()) {
                            let (_, stream, path) = pending.pop_front().unwrap();
                            if path.starts_with("/broken/") || path.ends_with("/missing") {
                                reply(stream, "404 Not Found", "");
                            } else {
                                reply(stream, "200 OK", BODY);
                            }
                        }
                        match listener.accept() {
                            Ok((stream, _)) => {
                                stream
                                    .set_read_timeout(Some(Duration::from_secs(2)))
                                    .unwrap();
                                stream
                                    .set_write_timeout(Some(Duration::from_secs(2)))
                                    .unwrap();
                                let mut reader = BufReader::new(stream);
                                let mut line = String::new();
                                reader.read_line(&mut line).unwrap();
                                let path = line.split_whitespace().nth(1).unwrap().to_string();
                                loop {
                                    line.clear();
                                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                                        break;
                                    }
                                }
                                let stream = reader.into_inner();
                                let mut trace = events.lock().unwrap();
                                trace.requests.push(path.clone());
                                if path.ends_with("/repomd.xml") {
                                    let body = if path.starts_with("/badparse/") {
                                        "<repomd></wrong>"
                                    } else {
                                        &xml
                                    };
                                    reply(stream, "200 OK", body);
                                } else if path.ends_with("/repomd.xml.asc") {
                                    reply(stream, "404 Not Found", "");
                                } else {
                                    let base = path.split("/repodata/").next();
                                    trace.overlapped_distinct_repos |= pending
                                        .iter()
                                        .any(|other| other.2.split("/repodata/").next() != base);
                                    pending.push_back((
                                        Instant::now() + RECORD_DELAY,
                                        stream,
                                        path,
                                    ));
                                    trace.peak_records = trace.peak_records.max(pending.len());
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(e) => panic!("loopback accept: {e}"),
                        }
                    }
                });
                Self {
                    url,
                    trace,
                    stop,
                    worker: Some(worker),
                }
            }

            fn handle(
                &self,
                dest: &Path,
                base: &str,
                types: &[&str],
                parallel: i64,
                per_mirror: i64,
            ) -> RepoHandle {
                let mut h = Handle::new().unwrap();
                h.setopt(
                    crate::handle::lro::PROXY,
                    crate::handle::OptValue::Str(Some(String::new())),
                )
                .unwrap();
                h.urls = Some(vec![format!("{}{base}", self.url)]);
                h.destdir = Some(dest.to_str().unwrap().to_string());
                h.repotype = crate::handle::repotype::YUMREPO;
                h.checks |= LR_CHECK_CHECKSUM;
                h.yumdlist = Some(types.iter().map(|s| s.to_string()).collect());
                h.maxparalleldownloads = parallel;
                h.maxdownloadspermirror = per_mirror;
                Rc::new(RefCell::new(h))
            }
        }

        impl Drop for Server {
            fn drop(&mut self) {
                self.stop.store(true, Ordering::Relaxed);
                self.worker.take().unwrap().join().unwrap();
            }
        }

        fn reply(mut stream: TcpStream, status: &str, body: &str) {
            // Cancellation can close a socket before the fixture sends its response.
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }

        #[test]
        fn metadata_update_requests_only_missing_or_invalid_records_from_saved_index() {
            let server = Server::start();
            let dest = tempfile::tempdir().unwrap();
            let handle = server.handle(dest.path(), "", &["a"], 1, 1);
            let mut result = ResultObj::default();
            perform(&handle, &mut result).unwrap();
            // Neither the origin nor a stray replacement index on disk should
            // change what the already parsed result allows us to download.
            std::fs::write(dest.path().join("repodata/repomd.xml"), "not the old index").unwrap();
            {
                let mut h = handle.borrow_mut();
                h.update = true;
                h.yumdlist = Some(vec!["a".into(), "b".into()]);
            }
            let run = |result: &mut ResultObj| {
                let counts = Rc::new(Cell::new((0, 0)));
                let seen = Rc::clone(&counts);
                perform_metadata(
                    &handle,
                    result,
                    Rc::new(move |event| {
                        let (planned, completed) = seen.get();
                        seen.set(match event {
                            RecordCount::Planned(n) => (n, completed),
                            RecordCount::Completed(n) => (planned, n),
                        });
                    }),
                )
                .unwrap();
                counts.get()
            };
            assert_eq!(run(&mut result), (1, 1));
            assert_eq!(run(&mut result), (0, 0));
            std::fs::write(dest.path().join("repodata/a"), "wrong").unwrap();
            assert_eq!(run(&mut result), (1, 1));
            assert_eq!(
                std::fs::read_to_string(dest.path().join("repodata/a")).unwrap(),
                BODY
            );
            assert_eq!(
                server.trace.lock().unwrap().requests,
                [
                    "/repodata/repomd.xml",
                    "/repodata/a",
                    "/repodata/b",
                    "/repodata/a",
                ]
            );
        }

        #[test]
        fn overlaps_repositories_with_original_first_record_limits() {
            for (parallel, per_mirror, expected_peak) in
                [(1, 3, 1), (2, 3, 2), (3, 1, 2), (3, 3, 3)]
            {
                let server = Server::start();
                let [filtered, a, b] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
                let handles = [
                    server.handle(filtered.path(), "", &[], 8, 8),
                    server.handle(a.path(), "", &["a", "b"], parallel, per_mirror),
                    server.handle(b.path(), "", &["a"], 8, 8),
                ];
                let (schedule, results) = run(&handles, true).unwrap();
                assert_eq!(schedule, Schedule::Shared);
                assert!(results.iter().all(|repo| repo.error.is_none()));
                assert!(results[0].result.repo.as_ref().unwrap().paths.is_empty());
                for path in [
                    a.path().join("repodata/a"),
                    a.path().join("repodata/b"),
                    b.path().join("repodata/a"),
                ] {
                    assert_eq!(std::fs::read_to_string(path).unwrap(), BODY);
                }
                let trace = server.trace.lock().unwrap();
                assert_eq!(trace.peak_records, expected_peak, "{:?}", trace.requests);
                assert_eq!(
                    trace
                        .requests
                        .iter()
                        .filter(|p| p.ends_with("repomd.xml"))
                        .count(),
                    3
                );
                assert_eq!(handles[1].borrow().maxparalleldownloads, parallel);
                assert_eq!(handles[1].borrow().maxdownloadspermirror, per_mirror);
            }
        }

        #[test]
        fn attributes_errors_and_never_queues_records_before_trust() {
            let server = Server::start();
            let [bad_sig, bad_parse, mixed, peer] =
                std::array::from_fn(|_| tempfile::tempdir().unwrap());
            let handles = [
                server.handle(bad_sig.path(), "/unsigned", &["a"], 4, 4),
                server.handle(bad_parse.path(), "/badparse", &["a"], 4, 4),
                server.handle(mixed.path(), "/mixed", &["a", "missing", "baddigest"], 4, 4),
                server.handle(peer.path(), "/peer", &["b"], 4, 4),
            ];
            {
                let mut h = handles[0].borrow_mut();
                h.checks |= LR_CHECK_GPG;
                h.urls
                    .as_mut()
                    .unwrap()
                    .push(format!("{}/backup", server.url));
            }
            let caller = thread::current().id();
            let callback_calls = Rc::new(std::cell::Cell::new(0));
            let weak = Rc::downgrade(&handles[2]);
            let calls = callback_calls.clone();
            handles[2].borrow_mut().hmf_closure =
                Some(Rc::new(RefCell::new(move |_, _, _, metadata: String| {
                    assert_eq!(thread::current().id(), caller);
                    assert!(weak.upgrade().unwrap().try_borrow_mut().is_ok());
                    assert!(matches!(metadata.as_str(), "missing" | "baddigest"));
                    calls.set(calls.get() + 1);
                    crate::handle::CbReturn::Abort
                })));
            let (schedule, results) = run(&handles, true).unwrap();
            assert_eq!(schedule, Schedule::Shared);
            assert_eq!(results[0].error.as_ref().unwrap().code, LrRc::BadGpg);
            assert!(results[1].error.is_some());
            let err = results[2].error.as_ref().unwrap();
            assert_eq!(err.code, LrRc::Io);
            assert!(err.msg.contains("repodata/missing") && err.msg.contains("repodata/baddigest"));
            let mixed = results[2].result.repo.as_ref().unwrap();
            assert!(mixed.path("a").is_some());
            assert!(mixed.path("missing").is_none() && mixed.path("baddigest").is_none());
            assert!(results[3].error.is_none());
            assert!(results[3].result.repo.as_ref().unwrap().path("b").is_some());
            assert_eq!(callback_calls.get(), 2);
            let trace = server.trace.lock().unwrap();
            assert!(trace
                .requests
                .iter()
                .any(|p| p == "/unsigned/repodata/repomd.xml.asc"));
            assert!(trace
                .requests
                .iter()
                .filter(|p| p.starts_with("/unsigned/"))
                .all(|p| { p.ends_with("/repomd.xml") || p.ends_with("/repomd.xml.asc") }));
            assert_eq!(
                trace
                    .requests
                    .iter()
                    .filter(|p| p.starts_with("/badparse/"))
                    .count(),
                1
            );
            assert!(trace.requests.iter().all(|p| !p.starts_with("/backup/")));
            assert!(trace.overlapped_distinct_repos);
        }

        #[test]
        fn failed_record_checksum_exhausts_mirror_without_discarding_peer() {
            let server = Server::start();
            let [bad, peer] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
            let handles = [
                server.handle(bad.path(), "/bad", &["baddigest"], 2, 2),
                server.handle(peer.path(), "/peer", &["a"], 2, 2),
            ];
            let failures = Rc::new(Cell::new(0));
            let seen = Rc::clone(&failures);
            handles[0].borrow_mut().hmf_closure = Some(Rc::new(RefCell::new(
                move |_, _: String, _: String, _: String| {
                    seen.set(seen.get() + 1);
                    // A broken retry budget must fail this test without hanging it.
                    if seen.get() > 4 {
                        CbReturn::Error
                    } else {
                        CbReturn::Ok
                    }
                },
            )));
            let (schedule, results) = run(&handles, true).unwrap();
            assert_eq!(schedule, Schedule::Shared);
            assert_eq!(failures.get(), 2);
            assert!(results[0].error.is_some());
            assert!(results[1].error.is_none());
            assert_eq!(
                std::fs::read_to_string(peer.path().join("repodata/a")).unwrap(),
                BODY
            );
        }

        #[test]
        fn failed_record_mirror_retries_without_discarding_peer() {
            let server = Server::start();
            let [a, b] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
            let handles = [
                server.handle(a.path(), "/broken", &["a"], 2, 1),
                server.handle(b.path(), "/peer", &["b"], 8, 8),
            ];
            handles[0]
                .borrow_mut()
                .urls
                .as_mut()
                .unwrap()
                .push(format!("{}/backup", server.url));
            let (schedule, results) = run(&handles, true).unwrap();
            assert_eq!(schedule, Schedule::Shared);
            assert!(results.iter().all(|repo| repo.error.is_none()));
            assert_eq!(
                std::fs::read_to_string(a.path().join("repodata/a")).unwrap(),
                BODY
            );
            let trace = server.trace.lock().unwrap();
            let failed = trace
                .requests
                .iter()
                .position(|p| p == "/broken/repodata/a")
                .unwrap();
            let retry = trace
                .requests
                .iter()
                .position(|p| p == "/backup/repodata/a")
                .unwrap();
            assert!(failed < retry);
            assert!(trace.overlapped_distinct_repos);
            assert_eq!(trace.peak_records, 2);
        }

        #[test]
        fn mirror_failure_callback_error_is_batch_fatal() {
            let server = Server::start();
            let [a, b] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
            let handles = [
                server.handle(a.path(), "", &["missing"], 1, 1),
                server.handle(b.path(), "", &["b"], 3, 3),
            ];
            handles[0].borrow_mut().hmf_closure = Some(Rc::new(RefCell::new(|_, _, _, _| {
                crate::handle::CbReturn::Error
            })));
            let Err(error) = run(&handles, true) else {
                panic!("callback error was not fatal")
            };
            assert_eq!(error.code, LrRc::CbInterrupted);
            assert!(!b.path().join("repodata/b").exists());
        }

        #[test]
        fn interrupted_shared_batch_leaves_unscheduled_peer_unwritten() {
            // LR_INTERRUPT is process-wide; isolate the transfer from other tests.
            const CHILD: &str = "LIBREPO_RECORD_BATCH_INTERRUPT_CHILD";
            if std::env::var_os(CHILD).is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "yum::tests::record_batch::interrupted_shared_batch_leaves_unscheduled_peer_unwritten"])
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
            let server = Server::start();
            let [a, b] = std::array::from_fn(|_| tempfile::tempdir().unwrap());
            let handles = [
                server.handle(a.path(), "/a", &["a"], 1, 1),
                server.handle(b.path(), "/b", &["b"], 8, 8),
            ];
            let caller = thread::current().id();
            let trace = server.trace.clone();
            handles[0].borrow_mut().progress_closure =
                Some(Rc::new(RefCell::new(move |_, _, _| {
                    assert_eq!(thread::current().id(), caller);
                    if trace
                        .lock()
                        .unwrap()
                        .requests
                        .iter()
                        .any(|p| p == "/a/repodata/a")
                    {
                        downloader::LR_INTERRUPT.store(1, Ordering::SeqCst);
                    }
                    crate::handle::CbReturn::Ok
                })));
            let Err(error) = run(&handles, true) else {
                panic!("interruption was not fatal")
            };
            assert_eq!(error.code, LrRc::Interrupted);
            assert!(!b.path().join("repodata/b").exists());
        }

        #[test]
        fn conflicting_handles_and_destinations_fall_back() {
            let server = Server::start();
            let parent = tempfile::tempdir().unwrap();
            let a = parent.path().join("a");
            let alias = parent.path().join("alias");
            std::fs::create_dir(&a).unwrap();
            std::os::unix::fs::symlink(&a, &alias).unwrap();
            let h = server.handle(&a, "", &["a"], 3, 3);
            assert!(independent_roots(&[h.clone(), h.clone()]).is_none());
            let peer = server.handle(&alias, "", &["b"], 3, 3);
            let (schedule, results) = run(&[h, peer], true).unwrap();
            assert_eq!(schedule, Schedule::Sequential);
            assert!(results.iter().all(|repo| repo.error.is_none()));
            assert_eq!(server.trace.lock().unwrap().peak_records, 1);
        }

        #[test]
        fn duplicate_record_destinations_fall_back_without_replaying_index() {
            let server = Server::start();
            let a = tempfile::tempdir().unwrap();
            let b = tempfile::tempdir().unwrap();
            let handles = [
                server.handle(a.path(), "/a", &["a", "alias"], 1, 1),
                server.handle(b.path(), "/b", &["b"], 3, 3),
            ];
            let (schedule, results) = run(&handles, true).unwrap();
            assert_eq!(schedule, Schedule::PreparedSequential);
            assert!(results.iter().all(|repo| repo.error.is_none()));
            let trace = server.trace.lock().unwrap();
            assert_eq!(
                trace
                    .requests
                    .iter()
                    .filter(|p| p.ends_with("repomd.xml"))
                    .count(),
                2
            );
            assert_eq!(trace.peak_records, 1);
        }

        #[test]
        #[ignore = "manual paired loopback timing; not a release benchmark"]
        fn paired_record_stage_timing() {
            for count in [1, 2, 4, 8] {
                let mut samples = [Vec::new(), Vec::new()];
                for pair in 0..31 {
                    for share in [pair % 2 == 1, pair % 2 == 0] {
                        let server = Server::start();
                        let roots: Vec<_> =
                            (0..count).map(|_| tempfile::tempdir().unwrap()).collect();
                        let handles: Vec<_> = roots
                            .iter()
                            .enumerate()
                            .map(|(i, root)| {
                                server.handle(root.path(), &format!("/repo{i}"), &["a"], 3, 3)
                            })
                            .collect();
                        let start = Instant::now();
                        let (_, repos) = run(&handles, share).unwrap();
                        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                        assert!(repos.iter().all(|repo| repo.error.is_none()));
                        assert_eq!(
                            server.trace.lock().unwrap().peak_records,
                            if share { count.min(3) } else { 1 }
                        );
                        if pair > 0 {
                            samples[usize::from(share)].push(elapsed);
                        }
                    }
                }
                eprintln!("{count} repos: sequential/shared ms (paired) = {samples:.2?}");
            }
        }
    }

    #[test]
    fn local_path_extraction() {
        assert_eq!(local_path_of_url("file:///repo/x").unwrap(), "/repo/x");
        assert_eq!(local_path_of_url("file:/repo/x").unwrap(), "/repo/x");
        assert_eq!(local_path_of_url("/repo/x").unwrap(), "/repo/x");
        assert!(local_path_of_url("http://repo/x").is_err());
    }

    #[test]
    fn host_extraction() {
        assert_eq!(host_of("http://foo.bar/x").unwrap(), "foo.bar");
        assert_eq!(host_of("http://foo.bar:8080/x").unwrap(), "foo.bar");
        assert!(host_of("file:///x").is_none());
    }

    #[cfg(target_os = "linux")]
    fn check_refresh_fds(gpg: bool) {
        let source = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let dest_path = dest.path().canonicalize().unwrap();
        std::fs::create_dir(source.path().join("repodata")).unwrap();
        std::fs::write(
            source.path().join("repodata/repomd.xml"),
            b"<repomd><revision>1</revision></repomd>",
        )
        .unwrap();

        let mut handle = Handle::new().unwrap();
        handle.urls = Some(vec![format!("file://{}", source.path().display())]);
        handle.destdir = Some(dest_path.to_str().unwrap().to_string());
        handle.repotype = crate::handle::repotype::YUMREPO;
        if gpg {
            handle.checks |= LR_CHECK_GPG;
        }
        let handle = Rc::new(RefCell::new(handle));
        let mut result = ResultObj::default();
        let refresh = perform(&handle, &mut result);
        assert!(dest_path.join("repodata/repomd.xml").is_file());
        if gpg {
            // No signature at the source: the destination .asc was opened and then unlinked.
            let err = refresh.unwrap_err();
            assert_eq!(err.code, LrRc::BadGpg);
            assert!(
                err.msg.contains("signature is not available"),
                "{}",
                err.msg
            );
            assert!(!dest_path.join("repodata/repomd.xml.asc").exists());
        } else {
            refresh.unwrap();
        }

        // Linux appends " (deleted)" to an unlinked file's fd symlink target.
        // Both existing and unlinked metadata files still have the private destination prefix.
        let mut leaked = Vec::new();
        for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
            match std::fs::read_link(entry.unwrap().path()) {
                Ok(path) if path.starts_with(&dest_path) => leaked.push(path),
                Ok(_) => {}
                // Another test may close an unrelated fd while we scan.
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => panic!("cannot inspect fd: {err}"),
            }
        }
        assert!(leaked.is_empty(), "leaked metadata fds: {leaked:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refresh_closes_metadata_fd_on_success() {
        check_refresh_fds(false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn refresh_closes_metadata_fds_on_signature_download_failure() {
        check_refresh_fds(true);
    }

    #[test]
    fn downloaded_mirror_sources_remain_open_for_copying() {
        let sources = tempfile::tempdir().unwrap();
        let mirrorlist = sources.path().join("mirrorlist");
        std::fs::write(&mirrorlist, "# two mirrors\nhttps://one.example/repo/\nftp://two.example/repo/\n")
            .unwrap();
        let metalink = sources.path().join("metalink.xml");
        std::fs::write(
            &metalink,
            r#"<?xml version="1.0" encoding="utf-8"?>
<metalink version="3.0" xmlns="http://www.metalinker.org/">
  <files>
    <file name="repomd.xml">
      <size>3089</size>
      <resources maxconnections="1">
        <url protocol="https" type="https" location="PT" preference="90">https://three.example/repo/repodata/repomd.xml</url>
      </resources>
    </file>
  </files>
</metalink>
"#,
        )
        .unwrap();
        let dest = tempfile::tempdir().unwrap();
        let mut handle = Handle::new().unwrap();
        handle.destdir = Some(dest.path().to_str().unwrap().to_string());
        handle.mirrorlisturl = Some(format!("file://{}", mirrorlist.display()));
        handle.metalinkurl = Some(format!("file://{}", metalink.display()));
        let handle = Rc::new(RefCell::new(handle));

        prepare_mirrorlist_source(&handle, None, &[]).unwrap();
        prepare_metalink_source(&handle, None, &[]).unwrap();
        let mut repo = YumRepo::default();
        store_mirrorlist_files(&handle.borrow(), &mut repo).unwrap();
        copy_metalink_content(&handle.borrow(), &mut repo).unwrap();
        assert_eq!(
            std::fs::read(repo.mirrorlist.unwrap()).unwrap(),
            std::fs::read(mirrorlist).unwrap(),
        );
        assert_eq!(
            std::fs::read(repo.metalink.unwrap()).unwrap(),
            std::fs::read(metalink).unwrap(),
        );
    }

    mod zchunk {
        use super::*;
        use crate::testhttp::Server;
        use librepo_zchunk::writer::{build, chunk_data, Built, Options};
        use std::path::Path;

        fn sha256(bytes: &[u8]) -> String {
            librepo_zchunk::to_hex(&librepo_zchunk::HashType::Sha256.digest(bytes))
        }

        fn generation(seed: u64) -> Built {
            let chunks: Vec<_> = (0..80)
                .map(|i| chunk_data(if i % 9 == 0 { seed } else { 1 }, i, 700))
                .collect();
            build(&chunks, &Options::default())
        }

        fn now() -> i64 {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
        }

        const DAY: i64 = 24 * 60 * 60;

        /// repomd.xml publishing `primary` as gzip and as zchunk.
        fn repomd(zck: &Built, zck_href: &str, plain: &[u8]) -> String {
            repomd_at(zck, zck_href, plain, now())
        }

        fn repomd_at(zck: &Built, zck_href: &str, plain: &[u8], revision: i64) -> String {
            format!(
                "<repomd><revision>{revision}</revision>\
                 <data type='primary'><checksum type='sha256'>{plain_sum}</checksum>\
                 <location href='repodata/primary.xml.gz'/><size>{plain_len}</size></data>\
                 <data type='primary_zck'><checksum type='sha256'>{zck_sum}</checksum>\
                 <header-checksum type='sha256'>{header}</header-checksum>\
                 <location href='{zck_href}'/><size>{zck_len}</size>\
                 <header-size>{header_size}</header-size></data></repomd>",
                plain_sum = sha256(plain),
                plain_len = plain.len(),
                zck_sum = sha256(&zck.bytes),
                header = zck.header_hex(),
                zck_len = zck.bytes.len(),
                header_size = zck.header_size,
            )
        }

        fn handle(url: &str, dest: &Path, cachedir: Option<&Path>) -> Rc<RefCell<Handle>> {
            let mut h = Handle::new().unwrap();
            h.setopt(
                crate::handle::lro::PROXY,
                crate::handle::OptValue::Str(Some(String::new())),
            )
            .unwrap();
            h.urls = Some(vec![url.to_string()]);
            h.destdir = Some(dest.to_str().unwrap().to_string());
            h.repotype = crate::handle::repotype::YUMREPO;
            h.checks |= LR_CHECK_CHECKSUM;
            h.yumdlist = Some(vec!["primary".into()]);
            h.cachedir = cachedir.map(|p| p.to_str().unwrap().to_string());
            Rc::new(RefCell::new(h))
        }

        #[test]
        fn dlist_switches_to_zchunk_records_with_a_cache_directory() {
            let mut result = ResultObj {
                repo: Some(YumRepo::default()),
                repomd: Some(RepoMd {
                    records: ["primary", "primary_zck", "other", "other_zck", "group"]
                        .iter()
                        .map(|t| RepoMdRecord {
                            type_: t.to_string(),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let h = Rc::new(RefCell::new(Handle::new().unwrap()));
            let dlist = |l: &[&str]| Some(l.iter().map(|s| s.to_string()).collect::<Vec<_>>());
            h.borrow_mut().yumdlist = dlist(&["primary", "other", "group", "updateinfo"]);
            select_zchunk(&h, &mut result, ZckSelection::Remote);
            assert!(!result.repo.as_ref().unwrap().use_zchunk);
            assert_eq!(h.borrow().yumdlist, dlist(&["primary", "other", "group", "updateinfo"]));

            // No generation time: not known to be frozen.
            h.borrow_mut().cachedir = Some("/nonexistent".into());
            select_zchunk(&h, &mut result, ZckSelection::Remote);
            assert!(result.repo.as_ref().unwrap().use_zchunk);
            assert_eq!(h.borrow().yumdlist, dlist(&["primary_zck", "other_zck", "group", "updateinfo"]));

            // An explicit X_zck keeps X as asked.
            h.borrow_mut().yumdlist = dlist(&["primary", "primary_zck"]);
            select_zchunk(&h, &mut result, ZckSelection::Remote);
            assert_eq!(h.borrow().yumdlist, dlist(&["primary", "primary_zck"]));
        }

        #[test]
        fn generation_time_is_the_newest_unix_time_published() {
            let md = |revision: &str, stamps: &[i64]| RepoMd {
                revision: Some(revision.to_string()),
                records: stamps
                    .iter()
                    .map(|&timestamp| RepoMdRecord {
                        timestamp,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            };
            assert_eq!(repomd_generated_at(&md("1797553467", &[1797553000])), Some(1797553467));
            assert_eq!(repomd_generated_at(&md(" 1797553467\n", &[])), Some(1797553467));
            // A newer record outweighs the revision.
            assert_eq!(repomd_generated_at(&md("1700000000", &[1797553000])), Some(1797553000));
            // Free-form or tiny revisions are not times.
            assert_eq!(repomd_generated_at(&md("f45-updates", &[1700000000])), Some(1700000000));
            assert_eq!(repomd_generated_at(&md("42", &[])), None);
            assert_eq!(repomd_generated_at(&RepoMd::default()), None);
        }

        /// A result for repomd.xml publishing `primary` both ways, generated
        /// at `revision`, with a handle downloading it into `cache`.
        fn selection_fixture(
            new: &Built,
            revision: i64,
            cache: &Path,
        ) -> (Rc<RefCell<Handle>>, ResultObj) {
            let href = format!("repodata/{}-primary.xml.zck", new.header_hex());
            let xml = repomd_at(new, &href, b"plain primary", revision);
            let repomd = crate::repomd::parse_file(tempfile_with(xml.as_bytes()), None).unwrap();
            let result = ResultObj {
                repo: Some(YumRepo::default()),
                repomd: Some(repomd),
                ..Default::default()
            };
            let h = handle("http://unused", cache, Some(cache));
            (h, result)
        }

        fn tempfile_with(data: &[u8]) -> std::fs::File {
            use std::io::{Seek, Write};
            let mut f = tempfile::tempfile().unwrap();
            f.write_all(data).unwrap();
            f.rewind().unwrap();
            f
        }

        fn chosen(h: &Rc<RefCell<Handle>>) -> String {
            h.borrow().yumdlist.as_ref().unwrap()[0].clone()
        }

        #[test]
        fn frozen_repositories_keep_plain_records_unless_the_cache_has_the_zck() {
            let new = generation(3);
            let dir = tempfile::tempdir().unwrap();
            let now = 1_800_000_000;
            let select = |revision: i64| {
                let (h, mut result) = selection_fixture(&new, revision, dir.path());
                select_zchunk_at(&h, &mut result, ZckSelection::Remote, now);
                assert!(result.repo.as_ref().unwrap().use_zchunk);
                chosen(&h)
            };
            assert_eq!(select(now - DAY), "primary_zck", "active");
            assert_eq!(select(now - FROZEN_REPOSITORY_AGE + DAY), "primary_zck");
            assert_eq!(select(now - FROZEN_REPOSITORY_AGE - DAY), "primary", "frozen");
            assert_eq!(select(now + 365 * DAY), "primary_zck", "clock skew is not age");

            // A partial copy of the .zck in the cache does not count...
            let cached = dir.path().join("old-repo/repodata/x-primary.xml.zck");
            std::fs::create_dir_all(cached.parent().unwrap()).unwrap();
            std::fs::write(&cached, &new.bytes[..new.header_size as usize]).unwrap();
            assert_eq!(select(now - 400 * DAY), "primary");
            // ...a complete one is reused for free.
            std::fs::write(&cached, &new.bytes).unwrap();
            assert_eq!(select(now - 400 * DAY), "primary_zck");
        }

        #[test]
        fn plain_records_without_checksums_and_updates_keep_their_form() {
            let new = generation(3);
            let dir = tempfile::tempdir().unwrap();
            let now = 1_800_000_000;

            // Without checksums the header cannot be verified: the .zck
            // would be fetched whole.
            let (h, mut result) = selection_fixture(&new, now, dir.path());
            h.borrow_mut().checks = 0;
            select_zchunk_at(&h, &mut result, ZckSelection::Remote, now);
            assert_eq!(chosen(&h), "primary");

            // An update keeps whatever the result already holds.
            for located in ["primary", "primary_zck"] {
                for revision in [now, now - 400 * DAY] {
                    let (h, mut result) = selection_fixture(&new, revision, dir.path());
                    h.borrow_mut().update = true;
                    result.repo.as_mut().unwrap().update_path(located, "/somewhere");
                    select_zchunk_at(&h, &mut result, ZckSelection::Remote, now);
                    assert_eq!(chosen(&h), located);
                }
            }
        }

        #[test]
        fn local_loads_take_the_form_on_disk() {
            let new = generation(3);
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().to_str().unwrap();
            let zck_path =
                dir.path().join(format!("repodata/{}-primary.xml.zck", new.header_hex()));
            let plain_path = dir.path().join("repodata/primary.xml.gz");
            std::fs::create_dir_all(dir.path().join("repodata")).unwrap();
            let select = || {
                // Active, so a download would pick the .zck.
                let (h, mut result) = selection_fixture(&new, 1_800_000_000, dir.path());
                select_zchunk_at(&h, &mut result, ZckSelection::Local(base), 1_800_000_000);
                chosen(&h)
            };
            assert_eq!(select(), "primary_zck", "neither: report the .zck missing");
            std::fs::write(&plain_path, b"plain primary").unwrap();
            assert_eq!(select(), "primary");
            std::fs::write(&zck_path, &new.bytes).unwrap();
            assert_eq!(select(), "primary_zck");
            std::fs::remove_file(&plain_path).unwrap();
            assert_eq!(select(), "primary_zck");
        }

        #[test]
        fn frozen_repository_downloads_plain_records_and_loads_them_locally() {
            let new = generation(3);
            let plain = b"plain primary".to_vec();
            let href = format!("repodata/{}-primary.xml.zck", new.header_hex());
            let server = Server::start();
            let release_day = now() - 120 * DAY;
            server.put(
                "/repo/repodata/repomd.xml",
                repomd_at(&new, &href, &plain, release_day).as_bytes(),
            );
            server.put(&format!("/repo/{href}"), &new.bytes);
            server.put("/repo/repodata/primary.xml.gz", &plain);

            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let dest = cache.join("repo-1234");
            std::fs::create_dir_all(&dest).unwrap();
            let h = handle(&format!("{}/repo", server.url()), &dest, Some(&cache));
            let mut result = ResultObj::default();
            perform(&h, &mut result).unwrap();
            let repo = result.repo.as_ref().unwrap();
            let plain_path = format!("{}/repodata/primary.xml.gz", dest.display());
            assert_eq!(repo.path("primary"), Some(&*plain_path));
            assert!(repo.path("primary_zck").is_none());
            assert_eq!(h.borrow().yumdlist, Some(vec!["primary".to_string()]));
            assert!(
                server.requests().iter().all(|r| !r.path.ends_with(".zck")),
                "{:?}",
                server.requests()
            );

            // dnf's next start: a local load with the cache directory set.
            let local = Rc::new(RefCell::new(Handle::new().unwrap()));
            {
                let mut l = local.borrow_mut();
                l.urls = Some(vec![dest.to_str().unwrap().to_string()]);
                l.local = true;
                l.repotype = crate::handle::repotype::YUMREPO;
                l.checks |= LR_CHECK_CHECKSUM;
                l.yumdlist = Some(vec!["primary".into()]);
                l.cachedir = Some(cache.to_str().unwrap().to_string());
            }
            let mut loaded = ResultObj::default();
            perform(&local, &mut loaded).unwrap();
            let repo = loaded.repo.as_ref().unwrap();
            assert!(repo.use_zchunk);
            assert_eq!(repo.path("primary"), Some(&*plain_path));

            // Once the .zck is cached (say, fetched before the repository
            // froze), a fresh download reuses it without a transfer.
            let old = cache.join("old/repodata");
            std::fs::create_dir_all(&old).unwrap();
            std::fs::write(old.join("primary.xml.zck"), &new.bytes).unwrap();
            let dest2 = cache.join("repo-5678");
            std::fs::create_dir_all(&dest2).unwrap();
            let before = server.requests().len();
            let h = handle(&format!("{}/repo", server.url()), &dest2, Some(&cache));
            let mut result = ResultObj::default();
            perform(&h, &mut result).unwrap();
            let path = result.repo.as_ref().unwrap().path("primary_zck").unwrap().to_string();
            assert_eq!(std::fs::read(path).unwrap(), new.bytes);
            let requests: Vec<_> =
                server.requests()[before..].iter().map(|r| r.path.clone()).collect();
            assert_eq!(requests, ["/repo/repodata/repomd.xml"]);
        }

        #[test]
        fn only_zck_records_with_checksums_become_zchunk_targets() {
            let record = |href: &str| RepoMdRecord {
                type_: "primary_zck".into(),
                location_href: Some(href.into()),
                header_checksum: Some("ab".repeat(32)),
                header_checksum_type: Some("sha256".into()),
                ..Default::default()
            };
            assert!(zchunk_record(&record("repodata/x.xml.zck"), true, true));
            assert!(!zchunk_record(&record("repodata/x.xml.zck"), false, true));
            assert!(!zchunk_record(&record("repodata/x.xml.zck"), true, false));
            // the pre-1.0 layout: header checksum on the gzip record
            assert!(!zchunk_record(&record("repodata/x.xml.gz"), true, true));
        }

        #[test]
        fn perform_fetches_only_the_delta_of_a_zchunk_record() {
            let old = generation(2);
            let new = generation(3);
            let plain = b"plain primary".to_vec();
            let href = format!("repodata/{}-primary.xml.zck", new.header_hex());
            let server = Server::start();
            server.put("/repo/repodata/repomd.xml", repomd(&new, &href, &plain).as_bytes());
            server.put(&format!("/repo/{href}"), &new.bytes);
            server.put("/repo/repodata/primary.xml.gz", &plain);

            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            std::fs::create_dir_all(cache.join("repo-1234/repodata")).unwrap();
            std::fs::write(cache.join("repo-1234/repodata/old-primary.xml.zck"), &old.bytes).unwrap();
            // dnf downloads into a temporary directory inside the cache
            let dest = cache.join("repo-1234/tmpdir");
            std::fs::create_dir_all(&dest).unwrap();
            let h = handle(&format!("{}/repo", server.url()), &dest, Some(&cache));
            let mut result = ResultObj::default();
            perform(&h, &mut result).unwrap();

            let repo = result.repo.as_ref().unwrap();
            assert!(repo.use_zchunk);
            assert!(repo.path("primary").is_none(), "only the zchunk record is fetched");
            let path = repo.path("primary_zck").unwrap();
            assert_eq!(std::fs::read(path).unwrap(), new.bytes);
            assert_eq!(h.borrow().yumdlist, Some(vec!["primary_zck".to_string()]));

            let requests = server.requests();
            let zck: Vec<_> = requests.iter().filter(|r| r.path.ends_with(".zck")).collect();
            assert_eq!(zck.len(), 2, "header, then the changed chunks: {requests:?}");
            assert!(zck.iter().map(|r| r.sent).sum::<usize>() < new.bytes.len() / 3);

            // The finished file carries a checksum cache entry, so a local
            // load does not hash it again.
            let file = std::fs::File::open(path).unwrap();
            assert!(crate::checksum::cached_digest_matches(
                ChecksumType::Sha256,
                &file,
                &sha256(&new.bytes)
            ));
        }

        #[test]
        fn local_zchunk_records_verify_like_c() {
            let new = generation(3);
            let href = format!("repodata/{}-primary.xml.zck", new.header_hex());
            let dir = tempfile::tempdir().unwrap();
            let repo_dir = dir.path().join("repo");
            std::fs::create_dir_all(repo_dir.join("repodata")).unwrap();
            let write_repomd = |zck_sum_source: &[u8]| {
                let mut xml = repomd(&new, &href, b"plain");
                xml = xml.replace(&sha256(&new.bytes), &sha256(zck_sum_source));
                std::fs::write(repo_dir.join("repodata/repomd.xml"), xml).unwrap();
            };
            let local = |cachedir: bool| {
                let h = handle(&format!("file://{}", repo_dir.display()), dir.path(), None);
                {
                    let mut h = h.borrow_mut();
                    h.local = true;
                    h.ignoremissing = true;
                    h.destdir = None;
                    if cachedir {
                        h.cachedir = Some(dir.path().to_str().unwrap().to_string());
                    }
                }
                let mut result = ResultObj::default();
                perform(&h, &mut result).map(|()| result)
            };

            std::fs::write(repo_dir.join(&href), &new.bytes).unwrap();
            write_repomd(&new.bytes);
            let result = local(true).unwrap();
            assert!(result.repo.as_ref().unwrap().path("primary_zck").is_some());

            // A wrong whole-file checksum: the header digest decides for
            // zchunk records.
            write_repomd(b"something else");
            assert!(local(true).is_ok());

            // Damaged data fails.
            let mut damaged = new.bytes.clone();
            let last = damaged.len() - 5;
            damaged[last] ^= 1;
            std::fs::write(repo_dir.join(&href), &damaged).unwrap();
            let err = local(true).unwrap_err();
            assert_eq!(err.code, LrRc::Zck, "{}", err.msg);
        }

        #[test]
        fn zck_replaces_a_wanted_type_without_a_plain_record() {
            let record = |t: &str| RepoMdRecord {
                type_: t.to_string(),
                ..Default::default()
            };
            let mut result = ResultObj {
                repo: Some(YumRepo::default()),
                repomd: Some(RepoMd {
                    records: vec![record("primary_zck"), record("other")],
                    ..Default::default()
                }),
                ..Default::default()
            };
            let mut h = Handle::new().unwrap();
            h.cachedir = Some("/nonexistent".into());
            h.checks = 0; // would prefer a plain record if there was one
            h.yumdlist = Some(vec!["primary".into(), "other".into()]);
            let h = Rc::new(RefCell::new(h));
            select_zchunk(&h, &mut result, ZckSelection::Remote);
            assert_eq!(h.borrow().yumdlist, Some(vec!["primary_zck".into(), "other".into()]));
        }

        #[test]
        fn local_zchunk_records_tell_their_errors_apart() {
            let new = generation(3);
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("x.zck");
            let path = path.to_str().unwrap();
            let record = RepoMdRecord {
                checksum: Some(sha256(b"something else")),
                checksum_type: Some("sha256".into()),
                header_checksum: Some(new.header_hex()),
                header_checksum_type: Some("sha256".into()),
                size_header: new.header_size as i64,
                ..Default::default()
            };
            let code = |record: &RepoMdRecord| {
                check_zck_record_checksum(record, path).map_err(|e| e.code)
            };
            assert_eq!(code(&record), Err(LrRc::Io));
            std::fs::write(path, &new.bytes).unwrap();
            assert_eq!(code(&record), Ok(()));
            let with_type = |t: &str| RepoMdRecord {
                header_checksum_type: Some(t.into()),
                ..record.clone()
            };
            assert_eq!(code(&with_type("rot13")), Err(LrRc::UnknownChecksum));
            assert_eq!(code(&with_type("md5")), Err(LrRc::Zck));
            std::fs::write(path, &new.bytes[..new.bytes.len() - 1]).unwrap();
            assert_eq!(code(&record), Err(LrRc::Zck));
        }
    }

    /// Full local perform flow against a generated repository.
    #[test]
    fn perform_local_repo() {
        let repo_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data/basic");
        let hrc = Rc::new(RefCell::new(Handle::new().unwrap()));
        {
            let mut h = hrc.borrow_mut();
            h.setopt(
                crate::handle::lro::URLS,
                crate::handle::OptValue::Strv(Some(vec![format!("file://{}", repo_path)])),
            )
            .unwrap();
            h.setopt(
                crate::handle::lro::REPOTYPE,
                crate::handle::OptValue::Long(crate::handle::repotype::YUMREPO),
            )
            .unwrap();
            h.setopt(crate::handle::lro::LOCAL, crate::handle::OptValue::Long(1))
                .unwrap();
        }

        let mut result = ResultObj::default();
        perform(&hrc, &mut result).unwrap();

        let repo = result.repo.as_ref().unwrap();
        assert!(repo.repomd.is_some());
        assert_eq!(repo.paths.len(), 6);
        assert!(repo.path("primary").is_some());
        assert!(repo.path("primary_db").is_some());
        // repomd content
        let repomd = result.repomd.as_ref().unwrap();
        assert_eq!(repomd.records.len(), 6);
        assert_eq!(repomd.highest_timestamp().unwrap(), 1721310607);
    }

    #[test]
    fn an_empty_record_list_loads_repomd_only() {
        let repo = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data/basic");
        for (list, records) in [(None, 6), (Some(vec![]), 0)] {
            let handle = Rc::new(RefCell::new(Handle::new().unwrap()));
            for (option, value) in [
                (lro::URLS, OptValue::Strv(Some(vec![format!("file://{repo}")]))),
                (lro::REPOTYPE, OptValue::Long(repotype::YUMREPO)),
                (lro::LOCAL, OptValue::Long(1)),
                (lro::YUMDLIST, OptValue::Strv(list)),
            ] {
                handle.borrow_mut().setopt(option, value).unwrap();
            }
            let mut result = ResultObj::default();
            perform(&handle, &mut result).unwrap();
            assert_eq!(result.repo.unwrap().paths.len(), records);
            assert_eq!(result.repomd.unwrap().records.len(), 6);
        }
    }
}
