// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Yum repository download/localize flow.

use std::cell::RefCell;
use std::io::Seek as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::io::{AsRawFd as _, RawFd};
use std::rc::Rc;

use crate::checksum::{checksum_fd_compare, ChecksumType, LrError, LrResult};
use crate::downloader::{self, CbReturn, Target as DlTarget, TargetSpec};
use crate::fastestmirror;
use crate::handle::{Handle, LR_CHECK_CHECKSUM, LR_CHECK_GPG};
use crate::lrmirrorlist::{append_lrmirrorlist, append_metalink, append_mirrorlist, append_url, InternalMirror};
use crate::metalink::{self, Metalink, MetalinkUrl};
use crate::mirrorlist;
use crate::repomd::{RepoMd, RepoMdRecord};
use crate::rcodes::LrRc;
use crate::url_substitution::{LrVar, url_substitute};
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

impl ResultObj {
    /// Mtime-based age in seconds.
    pub fn repomd_age(&self) -> f64 {
        let path = self
            .repo
            .as_ref()
            .and_then(|r| r.repomd.clone())
            .or_else(|| self.destdir.clone().map(|d| pathconcat(&[&d, "repodata/repomd.xml"])));
        let path = match path {
            Some(p) => p,
            None => return -1.0,
        };
        match std::fs::metadata(&path) {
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
        }
    }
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
    {
        let mut h = handle_rc.borrow_mut();
        h.onetimeflag_apply = true;
    }
    let (progresscb, mirrorfailurecb) = {
        let h = handle_rc.borrow();
        handle_callbacks_for(&h, "")
    };
    let spec = TargetSpec {
        path: url.to_string(),
        fd,
        progresscb,
        mirrorfailurecb,
        ..Default::default()
    };
    let mut targets = vec![DlTarget::new(spec, Some(Rc::clone(handle_rc)))];
    downloader::download(&mut targets, true, false)?;
    // Rewind the caller's fd
    {
        use std::os::unix::io::FromRawFd;
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = f.seek(std::io::SeekFrom::Start(0));
        std::mem::forget(f);
    }
    Ok(())
}

/// The same, up to 3 attempts with ftruncate between.
pub fn download_url_retry(handle_rc: &Rc<RefCell<Handle>>, url: &str, fd: RawFd) -> LrResult<()> {
    use std::os::unix::io::FromRawFd;
    let mut last_err = None;
    for _ in 0..3 {
        {
            let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
            let _ = f.set_len(0);
            let _ = f.seek(std::io::SeekFrom::Start(0));
            std::mem::forget(f);
        }
        match download_url(handle_rc, url, fd) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| LrError::new(LrRc::UnknownError, "download failed")))
}

/// Store the mirrorlist in the destination.
pub fn store_mirrorlist_files(handle: &Handle, repo: &mut YumRepo) -> LrResult<()> {
    if handle.mirrorlist_fd < 0 {
        return Ok(());
    }
    let destdir = match &handle.destdir {
        Some(d) => d,
        None => return Ok(()),
    };
    let dest = pathconcat(&[destdir, "mirrorlist"]);
    let out = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o666)
        .open(&dest)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot create {}: {}", dest, e)))?;
    let rc = crate::util::copy_content(handle.mirrorlist_fd, out.as_raw_fd());
    if rc != 0 {
        return Err(LrError::new(
            LrRc::Io,
            format!("Cannot copy content of mirrorlist file to {}", dest),
        ));
    }
    repo.mirrorlist = Some(dest);
    Ok(())
}

/// Store the metalink in the destination.
pub fn copy_metalink_content(handle: &Handle, repo: &mut YumRepo) -> LrResult<()> {
    if handle.metalink_fd < 0 {
        return Ok(());
    }
    let destdir = match &handle.destdir {
        Some(d) => d,
        None => return Ok(()),
    };
    let dest = pathconcat(&[destdir, "metalink.xml"]);
    let out = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o666)
        .open(&dest)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot create {}: {}", dest, e)))?;
    let rc = crate::util::copy_content(handle.metalink_fd, out.as_raw_fd());
    if rc != 0 {
        return Err(LrError::new(
            LrRc::Io,
            format!("Cannot copy content of metalink file to {}", dest),
        ));
    }
    repo.metalink = Some(dest);
    Ok(())
}

/// Metalink hashes + all alternates' hashes, strongest first.
pub fn get_best_checksum(metalink: &Metalink) -> Vec<(ChecksumType, String)> {
    let mut all: Vec<(ChecksumType, String)> = Vec::new();
    let mut push_hashes = |hashes: &[metalink::MetalinkHash],
                           all: &mut Vec<(ChecksumType, String)>| {
        for h in hashes {
            let t = ChecksumType::from_name(&h.type_);
            if t == ChecksumType::Unknown {
                continue;
            }
            all.push((t, h.value.clone()));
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

fn strip_local_prefix(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("file://") {
        return rest.to_string();
    }
    if let Some(rest) = url.strip_prefix("file:") {
        return rest.to_string();
    }
    if !url.contains("://") {
        return url.to_string();
    }
    url.to_string()
}

/// Host part of a URL (simple scheme split; file: has no host).
pub fn host_of(url: &str) -> Option<String> {
    if url.starts_with("file:") {
        return None;
    }
    let after = match url.find("://") {
        Some(i) => &url[i + 3..],
        None => url,
    };
    let host_end = after.find(['/', ':', '?']).unwrap_or(after.len());
    let host = &after[..host_end];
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
                        let file = std::fs::File::open(&path).map_err(|e| {
                            LrError::new(LrRc::Io, format!("open {}: {}", path, e))
                        })?;
                        let fd = file.as_raw_fd();
                        std::mem::forget(file); // handle owns the fd now
                        handle_rc.borrow_mut().mirrorlist_fd = fd;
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
    // Download
    let fd = crate::util::gettmpfile();
    let url = prepend_url_protocol(&mirrorlisturl).unwrap_or(mirrorlisturl);
    download_url_retry(handle_rc, &url, fd)?;
    {
        use std::os::unix::io::FromRawFd;
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = f.seek(std::io::SeekFrom::Start(0));
        let ml = mirrorlist::parse_file(f)
            .map_err(|e| LrError::new(e.code, format!("Mirrorlist parser error: {}", e.msg)))?;
        if ml.urls.is_empty() {
            return Err(LrError::new(LrRc::MlBad, "No URLs in mirrorlist"));
        }
        let mut h = handle_rc.borrow_mut();
        let list = std::mem::take(&mut h.mirrorlist_mirrors);
        h.mirrorlist_mirrors = append_mirrorlist(list, &ml, urlvars);
    }
    handle_rc.borrow_mut().mirrorlist_fd = fd;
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
                        let file = std::fs::File::open(&path).map_err(|e| {
                            LrError::new(LrRc::Io, format!("open {}: {}", path, e))
                        })?;
                        let fd = file.as_raw_fd();
                        std::mem::forget(file);
                        handle_rc.borrow_mut().metalink_fd = fd;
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
    let fd = crate::util::gettmpfile();
    let url = prepend_url_protocol(&metalinkurl).unwrap_or(metalinkurl);
    download_url_retry(handle_rc, &url, fd)?;
    {
        use std::os::unix::io::FromRawFd;
        let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
        let _ = f.seek(std::io::SeekFrom::Start(0));
        let mut ml = metalink::parse_file(f, "repomd.xml", None)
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
    handle_rc.borrow_mut().metalink_fd = fd;
    Ok(())
}

/// Build (progresscb, mirrorfailurecb) closures from the handle's
/// registered callbacks, tagged with a metadata name.
fn handle_callbacks_for(
    handle: &Handle,
    metadata: &str,
) -> (
    Option<Box<dyn FnMut(f64, f64) -> crate::handle::CbReturn>>,
    Option<Box<dyn FnMut(&str, &str) -> crate::handle::CbReturn>>,
) {
    use crate::handle::CbReturn;
    let user_data = handle.user_data;
    let progresscb = handle.progress_closure.clone().map(|cb| {
        Box::new(move |total: f64, now: f64| -> CbReturn {
            (cb.borrow_mut())(user_data, total, now)
        }) as Box<dyn FnMut(f64, f64) -> CbReturn>
    });
    let mirrorfailurecb = handle.hmf_closure.clone().map(|cb| {
        let metadata = metadata.to_string();
        Box::new(move |msg: &str, url: &str| -> CbReturn {
            (cb.borrow_mut())(user_data, msg.to_string(), url.to_string(), metadata.clone())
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

// ---------------------------------------------------------------------------
// perform
// ---------------------------------------------------------------------------

/// Implements `lr_handle_perform`.
pub fn perform(handle_rc: &Rc<RefCell<Handle>>, result: &mut ResultObj) -> LrResult<()> {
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
            let tmpl = b"librepo-XXXXXX\0";
            let mut buf = tmpl.to_vec();
            unsafe {
                if libc::mkdtemp(buf.as_mut_ptr() as *mut libc::c_char).is_null() {
                    return Err(LrError::new(LrRc::CannotCreateTmp, "Cannot create temp dir"));
                }
            }
            let dir = String::from_utf8_lossy(&buf[..buf.len() - 1]).into_owned();
            h.destdir = Some(dir);
        }
    }

    // Prepare mirrors
    let use_fastest = handle_rc.borrow().fastestmirror;
    prepare_internal_mirrorlist(handle_rc, use_fastest)?;

    // Fetch mirrors only?
    if handle_rc.borrow().fetchmirrors {
        return Ok(());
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
            return Err(LrError::new(LrRc::AlreadyUsedResult, "LrResult object is not clean"));
        } else {
            result.repo = Some(YumRepo::default());
            result.repomd = Some(RepoMd::default());
        }
    }

    let local = handle_rc.borrow().local;
    if local {
        use_local(handle_rc, result)
    } else {
        download_remote(handle_rc, result)
    }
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
            .ok_or_else(|| {
                LrError::new(LrRc::NoUrl, "Localrepo specified, but no LRO_URLS set")
            })?;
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
    {
        let h = handle_rc.borrow();
        let repomd = result.repomd.as_ref().unwrap();
        for record in &repomd.records {
            if !repomd_record_enabled(&h, repomd, record) {
                continue;
            }
            let href = match &record.location_href {
                Some(hh) => hh,
                None => continue,
            };
            let path = pathconcat(&[&base, href]);
            if !std::fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false) {
                if ignoremissing {
                    continue;
                }
                return Err(LrError::new(
                    LrRc::IncompleteRepo,
                    format!("Incomplete repository - {} is missing", record.type_),
                ));
            }
            result
                .repo
                .as_mut()
                .unwrap()
                .update_path(&record.type_, &path);
        }
    }

    // Checksums of located records
    if checksum_enabled {
        let h = handle_rc.borrow();
        let repomd = result.repomd.as_ref().unwrap();
        let repo0 = result.repo.as_ref().unwrap();
        for record in &repomd.records {
            let path = match repo0.path(&record.type_) {
                Some(p) => p.to_string(),
                None => continue,
            };
            check_md_record_checksum(record, &path)?;
        }
    }

    Ok(())
}

fn check_md_record_checksum(record: &RepoMdRecord, path: &str) -> LrResult<()> {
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
    let (matches, _) = checksum_fd_compare(ctype, file, &expected, false)?;
    if !matches {
        return Err(LrError::new(
            LrRc::BadChecksum,
            format!("Checksum mismatch {}", path),
        ));
    }
    Ok(())
}

/// Download a repository.
fn download_remote(handle_rc: &Rc<RefCell<Handle>>, result: &mut ResultObj) -> LrResult<()> {
    {
        let mut h = handle_rc.borrow_mut();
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
        let mut h = handle_rc.borrow_mut();
        let repo = result.repo.as_mut().unwrap();
        result.destdir = h.destdir.clone();
        repo.destdir = h.destdir.clone();
    }

    let destdir = handle_rc.borrow().destdir.clone().unwrap_or_else(|| ".".to_string());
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
        let fd = file.as_raw_fd();
        std::mem::forget(file);

        let (progresscb, mirrorfailurecb) = {
            let h = handle_rc.borrow();
            handle_callbacks_for(&h, "repomd.xml")
        };
        let spec = TargetSpec {
            path: "repodata/repomd.xml".to_string(),
            fd,
            checksums,
            no_cache: true,
            progresscb,
            mirrorfailurecb,
            ..Default::default()
        };
        let mut targets = vec![DlTarget::new(spec, Some(Rc::clone(handle_rc)))];
        downloader::download(&mut targets, true, false)
            .map_err(|e| LrError::new(e.code, format!("Cannot download repomd.xml: {}", e.msg)))?;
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
                .map_err(|e| LrError::new(LrRc::Io, format!("Cannot create {}: {}", sig_path, e)))?;
            let sig_fd = sig_file.as_raw_fd();
            std::mem::forget(sig_file);

            let url = pathconcat(&[&used_mirror, "repodata/repomd.xml.asc"]);
            let spec = TargetSpec {
                path: url.clone(),
                fd: sig_fd,
                ..Default::default()
            };
            let mut targets = vec![DlTarget::new(spec, None)];
            match downloader::download(&mut targets, true, false) {
                Ok(()) => {
                    let gnupghomedir = handle_rc.borrow().gnupghomedir.clone();
                    crate::gpg::check_signature(&sig_path, &repomd_path, gnupghomedir.as_deref())
                        .map_err(|e| {
                            LrError::new(
                                e.code,
                                format!(
                                    "repomd.xml GPG signature verification error: {}",
                                    e.msg
                                ),
                            )
                        })?;
                    result.repo.as_mut().unwrap().signature = Some(sig_path);
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&sig_path);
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
        let mut h = handle_rc.borrow_mut();
        let repo = result.repo.as_mut().unwrap();
        repo.repomd = Some(repomd_path);
        repo.url = h
            .used_mirror
            .clone()
            .or_else(|| h.urls.as_ref().and_then(|u| u.first().cloned()));
    }

    download_repo_metadata(handle_rc, result)
}

/// Download the records of the repository and collect their errors.
fn download_repo_metadata(
    handle_rc: &Rc<RefCell<Handle>>,
    result: &mut ResultObj,
) -> LrResult<()> {
    let (repomd, destdir, checksum_enabled, update) = {
        let h = handle_rc.borrow();
        (
            result.repomd.clone().unwrap_or_default(),
            h.destdir.clone().unwrap_or_default(),
            h.checks & LR_CHECK_CHECKSUM != 0,
            h.update,
        )
    };

    let real_destdir = std::fs::canonicalize(&destdir)
        .unwrap_or_else(|_| std::path::PathBuf::from(&destdir));

    let mut targets: Vec<DlTarget> = Vec::new();
    let mut target_info: Vec<(String, String)> = Vec::new(); // (type, dest path)

    {
        let h = handle_rc.borrow();
        for record in &repomd.records {
            if !repomd_record_enabled(&h, &repomd, record) {
                continue;
            }
            let href = match &record.location_href {
                Some(hh) => hh.clone(),
                None => continue,
            };
            let dest = pathconcat(&[&destdir, &href]);

            // Update mode: skip records we already located
            if update
                && result
                    .repo
                    .as_ref()
                    .unwrap()
                    .path(&record.type_)
                    .map(|p| std::fs::metadata(p).is_ok())
                    .unwrap_or(false)
            {
                continue;
            }

            // Path safety
            if let Some(parent) = std::path::Path::new(&dest).parent() {
                if let Ok(real_parent) = std::fs::canonicalize(parent) {
                    if !real_parent.starts_with(&real_destdir) {
                        return Err(LrError::new(LrRc::Io, format!("Invalid path: {}", href)));
                    }
                }
            }

            let mut checksums: Vec<(ChecksumType, String)> = Vec::new();
            if checksum_enabled {
                if let (Some(t), Some(v)) = (&record.checksum_type, &record.checksum) {
                    if !v.is_empty() {
                        let ct = ChecksumType::from_name(t);
                        if ct != ChecksumType::Unknown {
                            checksums.push((ct, v.clone()));
                        }
                    }
                }
            }

            let (progresscb, mirrorfailurecb) = {
                let h = handle_rc.borrow();
                handle_callbacks_for(&h, &record.type_)
            };
            let spec = TargetSpec {
                path: href,
                baseurl: record.location_base.clone(),
                fn_: Some(dest.clone()),
                checksums,
                progresscb,
                mirrorfailurecb,
                ..Default::default()
            };
            target_info.push((record.type_.clone(), dest));
            targets.push(DlTarget::new(spec, Some(Rc::clone(handle_rc))));
        }
    }

    if targets.is_empty() {
        return Ok(());
    }

    let dl_result = downloader::download(&mut targets, false, false);

    match dl_result {
        Ok(()) => {
            let mut errors: Vec<String> = Vec::new();
            for (t, (type_, dest)) in targets.iter().zip(target_info.iter()) {
                if t.rcode != LrRc::Ok {
                    errors.push(format!(
                        "{} - {}",
                        t.spec.path,
                        t.err.as_deref().unwrap_or("unknown error")
                    ));
                } else {
                    result.repo.as_mut().unwrap().update_path(type_, dest);
                }
            }
            if !errors.is_empty() {
                return Err(LrError::new(
                    LrRc::Io,
                    format!("Downloading error(s): {}", errors.join("; ")),
                ));
            }
            Ok(())
        }
        Err(e) => Err(LrError::new(
            e.code,
            format!("Yum repo downloading error: Downloading error: {}", e.msg),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Full local perform flow against a generated repository.
    #[test]
    fn perform_local_repo() {
        let repo_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data/basic");
        let hrc = Rc::new(RefCell::new(Handle::new().unwrap()));
        {
            let mut h = hrc.borrow_mut();
            h.setopt(crate::handle::lro::URLS, crate::handle::OptValue::Strv(Some(vec![
                format!("file://{}", repo_path),
            ])))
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
}
