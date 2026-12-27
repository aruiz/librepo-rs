// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! C-layout struct definitions (must match the public headers exactly).
//!
//! Transparent structs (tests and consumers access fields directly) are
//! `#[repr(C)]` mirrors of the headers.  Opaque handles box their Rust
//! state behind a single pointer.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{c_char, c_int, c_void};
use std::ptr::{self, NonNull};

use crate::glib_ffi::{self, gboolean, GError, GList, GSList, GStringChunk};
use crate::raw;

// ---------------------------------------------------------------------------
// Callbacks (types.h)
// ---------------------------------------------------------------------------

/// Reports the progress of a transfer. Returns an `LrCbReturnCode`.
pub type LrProgressCb = Option<
    unsafe extern "C" fn(clientp: *mut c_void, total_to_download: f64, now_downloaded: f64) -> c_int,
>;
/// Reports the end of a transfer. Returns an `LrCbReturnCode`.
pub type LrEndCb = Option<
    unsafe extern "C" fn(clientp: *mut c_void, status: raw::LrTransferStatus, msg: *const c_char) -> c_int,
>;
/// Reports that a mirror failed. Returns an `LrCbReturnCode`.
pub type LrMirrorFailureCb = Option<
    unsafe extern "C" fn(clientp: *mut c_void, msg: *const c_char, url: *const c_char) -> c_int,
>;
/// Like `LrMirrorFailureCb`, for the metadata type `metadata`.
pub type LrHandleMirrorFailureCb = Option<
    unsafe extern "C" fn(
        clientp: *mut c_void,
        msg: *const c_char,
        url: *const c_char,
        metadata: *const c_char,
    ) -> c_int,
>;
/// Reports a stage of mirror sorting; the stage tells the type of `ptr`.
pub type LrFastestMirrorCb =
    Option<unsafe extern "C" fn(clientp: *mut c_void, stage: raw::LrFastestMirrorStages, ptr: *mut c_void)>;
/// Reports a problem in an XML file. Returns `LR_CB_RET_OK` to go on.
pub type LrXmlParserWarningCb = Option<
    unsafe extern "C" fn(
        type_: raw::LrXmlParserWarningType,
        msg: *mut c_char,
        cbdata: *mut c_void,
        err: *mut *mut GError,
    ) -> c_int,
>;

/// A list of `LrVar`.
pub type LrUrlVars = GSList;

// ---------------------------------------------------------------------------
// Handles / results
// ---------------------------------------------------------------------------

/// `LrHandle` (handle_internal.h): Rust state + the two GRegex pointers.
#[repr(C)]
pub struct LrHandle {
    pub state: *mut c_void, // Box<Rc<RefCell<librepo_core::handle::Handle>>>
    pub metalink_exclude_domain: *mut crate::glib_ffi::GRegex,
    pub metalink_exclude_location: *mut crate::glib_ffi::GRegex,
}

/// `LrResult` state (opaque in result.h).
#[repr(C)]
pub struct LrResultState {
    /// Core result object.
    pub core: librepo_core::yum::ResultObj,
    // Owned, stable addresses: repeated getters return raw pointers without
    // creating unique references to objects already borrowed by C callers.
    c_repo: Option<NonNull<LrYumRepo>>,
    c_repomd: Option<NonNull<LrYumRepoMd>>,
    // Shared by the two views; individual repomd records own separate chunks.
    repo_chunk: *mut GStringChunk,
}

impl Default for LrResultState {
    fn default() -> Self {
        Self {
            core: Default::default(),
            c_repo: None,
            c_repomd: None,
            repo_chunk: ptr::null_mut(),
        }
    }
}

impl Drop for LrResultState {
    fn drop(&mut self) {
        self.release_views();
    }
}

unsafe extern "C" fn free_result_record(data: *mut c_void) {
    let record = data.cast::<LrYumRepoMdRecord>();
    if !record.is_null() {
        if !(*record).chunk.is_null() {
            glib_ffi::g_string_chunk_free((*record).chunk);
        }
        glib_ffi::g_free(data);
    }
}

impl LrResultState {
    pub fn new() -> Self {
        Self::default()
    }

    fn release_views(&mut self) {
        unsafe {
            // Only free list nodes and payload structs here, not chunk strings.
            if let Some(repo) = self.c_repo.take() {
                let repo = Box::from_raw(repo.as_ptr());
                glib_ffi::g_slist_free_full(repo.paths, Some(glib_ffi::g_free));
            }
            if let Some(repomd) = self.c_repomd.take() {
                let repomd = Box::from_raw(repomd.as_ptr());
                glib_ffi::g_slist_free(repomd.repo_tags);
                glib_ffi::g_slist_free(repomd.content_tags);
                glib_ffi::g_slist_free_full(repomd.distro_tags, Some(glib_ffi::g_free));
                glib_ffi::g_slist_free_full(repomd.records, Some(free_result_record));
            }
            if !self.repo_chunk.is_null() {
                glib_ffi::g_string_chunk_free(std::mem::replace(
                    &mut self.repo_chunk,
                    ptr::null_mut(),
                ));
            }
        }
    }

    pub fn clear(&mut self) {
        self.release_views();
        self.core = Default::default();
    }

    pub fn take_core_result(&mut self) -> librepo_core::yum::ResultObj {
        std::mem::take(&mut self.core)
    }

    /// Publish the core result of a perform that may have changed it, even
    /// when it failed partway through. Any previous C views are now stale.
    pub fn store_core_result(&mut self, core: librepo_core::yum::ResultObj) {
        self.release_views();
        self.core = core;
    }

    #[cfg(test)]
    pub(crate) fn materialized(&self) -> (bool, bool, bool) {
        (
            self.c_repo.is_some(),
            self.c_repomd.is_some(),
            !self.repo_chunk.is_null(),
        )
    }

    fn ensure_chunk(chunk: &mut *mut GStringChunk) -> *mut GStringChunk {
        if chunk.is_null() {
            *chunk = unsafe { glib_ffi::g_string_chunk_new(0) };
        }
        *chunk
    }

    pub fn ensure_repo_view(&mut self) -> *mut LrYumRepo {
        let Some(repo) = self.core.repo.as_ref() else {
            return ptr::null_mut();
        };
        if let Some(view) = self.c_repo {
            return view.as_ptr();
        }
        let chunk = Self::ensure_chunk(&mut self.repo_chunk);
        unsafe {
            let mut view = Box::new(LrYumRepo {
                paths: std::ptr::null_mut(),
                repomd: std::ptr::null_mut(),
                url: std::ptr::null_mut(),
                destdir: std::ptr::null_mut(),
                signature: std::ptr::null_mut(),
                mirrorlist: std::ptr::null_mut(),
                metalink: std::ptr::null_mut(),
                use_zchunk: 0,
            });
            let mut paths = glib_ffi::GsListBuilder::default();
            for p in &repo.paths {
                let cp = crate::glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoPath>())
                    as *mut LrYumRepoPath;
                (*cp).type_ = crate::error::chunk_insert(chunk, &p.type_);
                (*cp).path = crate::error::chunk_insert(chunk, &p.path);
                paths.push(cp.cast());
            }
            view.paths = paths.finish();
            view.repomd = crate::error::chunk_insert_opt(chunk, repo.repomd.as_deref());
            view.url = crate::error::chunk_insert_opt(chunk, repo.url.as_deref());
            view.destdir = crate::error::chunk_insert_opt(chunk, repo.destdir.as_deref());
            view.signature = crate::error::chunk_insert_opt(chunk, repo.signature.as_deref());
            view.mirrorlist = crate::error::chunk_insert_opt(chunk, repo.mirrorlist.as_deref());
            view.metalink = crate::error::chunk_insert_opt(chunk, repo.metalink.as_deref());
            view.use_zchunk = repo.use_zchunk as i32;
            let view = NonNull::from(Box::leak(view));
            self.c_repo = Some(view);
            view.as_ptr()
        }
    }

    pub fn ensure_repomd_view(&mut self) -> *mut LrYumRepoMd {
        let Some(repomd) = self.core.repomd.as_ref() else {
            return ptr::null_mut();
        };
        if let Some(view) = self.c_repomd {
            return view.as_ptr();
        }
        let chunk = Self::ensure_chunk(&mut self.repo_chunk);
        unsafe {
            let mut view = Box::new(LrYumRepoMd {
                revision: std::ptr::null_mut(),
                repoid: std::ptr::null_mut(),
                repoid_type: std::ptr::null_mut(),
                repo_tags: std::ptr::null_mut(),
                content_tags: std::ptr::null_mut(),
                distro_tags: std::ptr::null_mut(),
                records: std::ptr::null_mut(),
                chunk: chunk,
            });
            view.revision = crate::error::chunk_insert_opt(chunk, repomd.revision.as_deref());
            view.repoid = crate::error::chunk_insert_opt(chunk, repomd.repoid.as_deref());
            view.repoid_type = crate::error::chunk_insert_opt(chunk, repomd.repoid_type.as_deref());

            view.repo_tags = glib_ffi::gslist_from_iter(
                repomd
                    .repo_tags
                    .iter()
                    .map(|t| crate::error::chunk_insert(chunk, t).cast()),
            );
            view.content_tags = glib_ffi::gslist_from_iter(
                repomd
                    .content_tags
                    .iter()
                    .map(|t| crate::error::chunk_insert(chunk, t).cast()),
            );
            let mut distro = glib_ffi::GsListBuilder::default();
            for d in &repomd.distro_tags {
                let cd = crate::glib_ffi::g_malloc0(std::mem::size_of::<LrYumDistroTag>())
                    as *mut LrYumDistroTag;
                (*cd).cpeid = crate::error::chunk_insert_opt(chunk, d.cpeid.as_deref());
                (*cd).tag = crate::error::chunk_insert(chunk, &d.tag);
                distro.push(cd.cast());
            }
            view.distro_tags = distro.finish();

            let mut records = glib_ffi::GsListBuilder::default();
            for r in &repomd.records {
                let rec_chunk = crate::glib_ffi::g_string_chunk_new(0);
                let cr = crate::glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoMdRecord>())
                    as *mut LrYumRepoMdRecord;
                (*cr).type_ = crate::error::chunk_insert(rec_chunk, &r.type_);
                (*cr).location_href =
                    crate::error::chunk_insert_opt(rec_chunk, r.location_href.as_deref());
                (*cr).location_base =
                    crate::error::chunk_insert_opt(rec_chunk, r.location_base.as_deref());
                (*cr).checksum = crate::error::chunk_insert_opt(rec_chunk, r.checksum.as_deref());
                (*cr).checksum_type =
                    crate::error::chunk_insert_opt(rec_chunk, r.checksum_type.as_deref());
                (*cr).checksum_open =
                    crate::error::chunk_insert_opt(rec_chunk, r.checksum_open.as_deref());
                (*cr).checksum_open_type =
                    crate::error::chunk_insert_opt(rec_chunk, r.checksum_open_type.as_deref());
                (*cr).header_checksum =
                    crate::error::chunk_insert_opt(rec_chunk, r.header_checksum.as_deref());
                (*cr).header_checksum_type =
                    crate::error::chunk_insert_opt(rec_chunk, r.header_checksum_type.as_deref());
                (*cr).timestamp = r.timestamp;
                (*cr).size = r.size;
                (*cr).size_open = r.size_open;
                (*cr).size_header = r.size_header;
                (*cr).db_version = r.db_version;
                (*cr).chunk = rec_chunk;
                records.push(cr.cast());
            }
            view.records = records.finish();
            let view = NonNull::from(Box::leak(view));
            self.c_repomd = Some(view);
            view.as_ptr()
        }
    }
}

// ---------------------------------------------------------------------------
// Yum repo / repomd (yum.h, repomd.h)
// ---------------------------------------------------------------------------

/// A downloaded or located metadata file.
///
/// cbindgen:field-names=[type, path]
#[repr(C)]
pub struct LrYumRepoPath {
    /// Metadata type.
    pub type_: *mut c_char,
    pub path: *mut c_char,
}

/// The files of a repository.
#[repr(C)]
pub struct LrYumRepo {
    /// List of `LrYumRepoPath`.
    pub paths: *mut GSList,
    /// Path of repomd.xml.
    pub repomd: *mut c_char,
    /// URL it came from.
    pub url: *mut c_char,
    /// Directory it is in.
    pub destdir: *mut c_char,
    /// Path of repomd.xml.asc.
    pub signature: *mut c_char,
    /// Path of the mirrorlist.
    pub mirrorlist: *mut c_char,
    /// Path of the metalink.
    pub metalink: *mut c_char,
    /// Whether zchunk files were allowed.
    pub use_zchunk: gboolean,
}

/// A distro tag of repomd.xml.
#[repr(C)]
pub struct LrYumDistroTag {
    pub cpeid: *mut c_char,
    pub tag: *mut c_char,
}

/// A record of repomd.xml.
///
/// cbindgen:field-names=[type, location_href, location_base, checksum, checksum_type, checksum_open, checksum_open_type, header_checksum, header_checksum_type, timestamp, size, size_open, size_header, db_version, chunk]
#[repr(C)]
pub struct LrYumRepoMdRecord {
    /// Metadata type.
    pub type_: *mut c_char,
    /// Path in the repository.
    pub location_href: *mut c_char,
    /// Base URL, if not that of the repository.
    pub location_base: *mut c_char,
    pub checksum: *mut c_char,
    pub checksum_type: *mut c_char,
    /// Checksum of the uncompressed file.
    pub checksum_open: *mut c_char,
    pub checksum_open_type: *mut c_char,
    /// Checksum of the zchunk header.
    pub header_checksum: *mut c_char,
    pub header_checksum_type: *mut c_char,
    pub timestamp: i64,
    /// In bytes.
    pub size: i64,
    /// Size of the uncompressed file.
    pub size_open: i64,
    /// Size of the zchunk header.
    pub size_header: i64,
    pub db_version: c_int,
    /// Holds the strings.
    pub chunk: *mut GStringChunk,
}

/// The contents of repomd.xml.
#[repr(C)]
pub struct LrYumRepoMd {
    pub revision: *mut c_char,
    pub repoid: *mut c_char,
    pub repoid_type: *mut c_char,
    /// List of strings.
    pub repo_tags: *mut GSList,
    /// List of strings.
    pub content_tags: *mut GSList,
    /// List of `LrYumDistroTag`.
    pub distro_tags: *mut GSList,
    /// List of `LrYumRepoMdRecord`.
    pub records: *mut GSList,
    /// Holds the strings.
    pub chunk: *mut GStringChunk,
}

// ---------------------------------------------------------------------------
// Metalink / mirrorlist
// ---------------------------------------------------------------------------

/// A checksum in a metalink.
///
/// cbindgen:field-names=[type, value]
#[repr(C)]
pub struct LrMetalinkHash {
    /// Algorithm.
    pub type_: *mut c_char,
    /// In hexadecimal.
    pub value: *mut c_char,
}

/// A mirror in a metalink.
///
/// cbindgen:field-names=[protocol, type, location, preference, url]
#[repr(C)]
pub struct LrMetalinkUrl {
    pub protocol: *mut c_char,
    pub type_: *mut c_char,
    /// Country code.
    pub location: *mut c_char,
    /// Up to 100, higher is better.
    pub preference: c_int,
    pub url: *mut c_char,
}

/// An older version of the file that is also accepted.
#[repr(C)]
pub struct LrMetalinkAlternate {
    pub timestamp: i64,
    pub size: i64,
    /// List of `LrMetalinkHash`.
    pub hashes: *mut GSList,
}

/// The entry of one file in a metalink.
#[repr(C)]
pub struct LrMetalink {
    pub filename: *mut c_char,
    pub timestamp: i64,
    pub size: i64,
    /// List of `LrMetalinkHash`.
    pub hashes: *mut GSList,
    /// List of `LrMetalinkUrl`.
    pub urls: *mut GSList,
    /// List of `LrMetalinkAlternate`.
    pub alternates: *mut GSList,
}

/// A mirrorlist.
#[repr(C)]
pub struct LrMirrorlist {
    /// List of strings.
    pub urls: *mut GSList,
}

// ---------------------------------------------------------------------------
// URL vars (url_substitution.h)
// ---------------------------------------------------------------------------

/// A variable for `lr_url_substitute()`.
#[repr(C)]
pub struct LrVar {
    /// Name.
    pub var: *mut c_char,
    /// Value.
    pub val: *mut c_char,
}

// ---------------------------------------------------------------------------
// Download targets (downloadtarget.h)
// ---------------------------------------------------------------------------

/// A checksum to accept.
///
/// cbindgen:field-names=[type, value]
#[repr(C)]
pub struct LrDownloadTargetChecksum {
    pub type_: raw::LrChecksumType,
    /// In hexadecimal.
    pub value: *mut c_char,
}

/// A file for `lr_download()`. Create it with `lr_downloadtarget_new()`.
///
/// cbindgen:field-names=[handle, path, baseurl, fd, fn, checksums, expectedsize, origsize, resume, progresscb, cbdata, endcb, mirrorfailurecb, chunk, byterangestart, byterangeend, no_cache, usedmirror, effectiveurl, rcode, err, userdata, is_zchunk, range, zck_dl, zck_header_size, total_to_download, downloaded]
#[repr(C)]
pub struct LrDownloadTarget {
    /// Settings to use, or NULL.
    pub handle: *mut LrHandle,
    /// Path below the base URL, or a full URL.
    pub path: *mut c_char,
    /// Base URL, instead of the mirrors of the handle.
    pub baseurl: *mut c_char,
    /// Descriptor to write to, or -1.
    pub fd: c_int,
    /// File to write to, if there is no descriptor.
    pub fn_: *mut c_char,
    /// List of `LrDownloadTargetChecksum`; one has to match.
    pub checksums: *mut GSList,
    /// In bytes, or 0 if unknown.
    pub expectedsize: i64,
    /// `expectedsize` as given.
    pub origsize: i64,
    /// Continue a partial file.
    pub resume: gboolean,
    pub progresscb: LrProgressCb,
    /// First argument of the callbacks.
    pub cbdata: *mut c_void,
    pub endcb: LrEndCb,
    pub mirrorfailurecb: LrMirrorFailureCb,
    /// Holds the strings.
    pub chunk: *mut GStringChunk,
    /// First byte to download.
    pub byterangestart: i64,
    /// Last byte to download, or 0.
    pub byterangeend: i64,
    /// Ask proxies for a fresh copy.
    pub no_cache: gboolean,
    /// Outcome: mirror used.
    pub usedmirror: *mut c_char,
    /// Outcome: URL after redirects.
    pub effectiveurl: *mut c_char,
    /// Outcome: error code.
    pub rcode: raw::LrRc,
    /// Outcome: error message, or NULL.
    pub err: *mut c_char,
    /// For the caller.
    pub userdata: *mut c_void,
    /// Whether the file is zchunk.
    pub is_zchunk: gboolean,
    /// Value of the Range header.
    pub range: *mut c_char,
    /// Not used.
    pub zck_dl: *mut c_void,
    /// Size of the zchunk header.
    pub zck_header_size: i64,
    /// For zchunk, bytes to download.
    pub total_to_download: f64,
    /// For zchunk, bytes downloaded.
    pub downloaded: f64,
}

// ---------------------------------------------------------------------------
// Package / metadata targets (package_downloader.h, metadata_downloader.h)
// ---------------------------------------------------------------------------

/// A package for `lr_download_packages()`. Create it with
/// `lr_packagetarget_new()`.
#[repr(C)]
pub struct LrPackageTarget {
    pub handle: *mut LrHandle,
    pub relative_url: *mut c_char,
    /// Directory or file to download to.
    pub dest: *mut c_char,
    /// Base URL, instead of the mirrors of the handle.
    pub base_url: *mut c_char,
    pub checksum_type: raw::LrChecksumType,
    pub checksum: *mut c_char,
    /// In bytes, or 0 if unknown.
    pub expectedsize: i64,
    /// Continue a partial file.
    pub resume: gboolean,
    pub progresscb: LrProgressCb,
    /// First argument of the callbacks.
    pub cbdata: *mut c_void,
    pub endcb: LrEndCb,
    pub mirrorfailurecb: LrMirrorFailureCb,
    /// First byte to download.
    pub byterangestart: i64,
    /// Last byte to download, or 0.
    pub byterangeend: i64,
    /// Outcome: path of the file.
    pub local_path: *mut c_char,
    /// Outcome: error message, or NULL.
    pub err: *mut c_char,
    /// Holds the strings.
    pub chunk: *mut GStringChunk,
}

/// A repository for `lr_download_metadata()`. Create it with
/// `lr_metadatatarget_new2()`.
#[repr(C)]
pub struct LrMetadataTarget {
    pub handle: *mut LrHandle,
    /// Outcome: the files.
    pub repo: *mut LrYumRepo,
    /// Outcome: the contents of repomd.xml.
    pub repomd: *mut LrYumRepoMd,
    pub repomd_records_to_download: c_int,
    pub repomd_records_downloaded: c_int,
    /// First argument of the callbacks.
    pub cbdata: *mut c_void,
    pub progresscb: LrProgressCb,
    pub mirrorfailurecb: LrMirrorFailureCb,
    pub endcb: LrEndCb,
    /// Outcome: list of error messages.
    pub err: *mut GList,
    /// Holds the strings.
    pub chunk: *mut GStringChunk,
    /// Not used.
    pub download_target: *mut LrDownloadTarget,
    /// gpg home directory, instead of that of the handle.
    pub gnupghomedir: *mut c_char,
}

// ---------------------------------------------------------------------------
// Fastestmirror (fastestmirror.h)
// ---------------------------------------------------------------------------

/// Never used; librepo.h declares it without contents.
pub enum LrCurlHandle {}

/// A probed mirror.
#[repr(C)]
pub struct LrFastestMirror {
    /// The string that was passed in.
    pub url: *mut c_char,
    /// Not for the caller.
    pub curl: *mut LrCurlHandle,
    /// In seconds, or negative if there was no answer.
    pub plain_connect_time: f64,
    /// Whether the time comes from the cache.
    pub cached: gboolean,
}

// ---------------------------------------------------------------------------
// GPG (gpg_internal.h)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrGpgSubkey {
    pub has_next: i32,
    pub id: *mut c_char,
    pub fingerprint: *mut c_char,
    pub timestamp: i64,
    pub can_sign: i32,
}

#[repr(C)]
pub struct LrGpgKey {
    pub has_next: i32,
    pub uids: *mut *mut c_char, // NULL-terminated
    pub subkeys: *mut LrGpgSubkey,
    pub raw_key: *mut c_char,
}

// ---------------------------------------------------------------------------
// Repoconf (opaque)
// ---------------------------------------------------------------------------

/// `LrYumRepoConf` — opaque wrapper around a borrowed core RepoConf
/// (stable pointer into the owning RepoConfs).
#[repr(C)]
pub struct LrYumRepoConfState {
    pub conf: *const librepo_core::repoconf::RepoConf,
}

/// `LrYumRepoConfs`
#[repr(C)]
pub struct LrYumRepoConfsState {
    pub confs: Box<librepo_core::repoconf::RepoConfs>,
    /// GSList snapshot handed out by get_list.
    pub list: *mut crate::glib_ffi::GSList,
}
