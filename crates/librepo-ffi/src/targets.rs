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

use crate::glib_ffi::{GError, GSList, GStringChunk};

// ---------------------------------------------------------------------------
// Callbacks (types.h)
// ---------------------------------------------------------------------------

pub type LrProgressCb = Option<unsafe extern "C" fn(*mut c_void, f64, f64) -> c_int>;
pub type LrEndCb = Option<unsafe extern "C" fn(*mut c_void, c_int, *const c_char) -> c_int>;
pub type LrMirrorFailureCb = Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int>;
pub type LrHandleMirrorFailureCb =
    Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char) -> c_int>;
pub type LrFastestMirrorCb = Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_void)>;
pub type LrXmlParserWarningCb =
    Option<unsafe extern "C" fn(c_int, *mut c_char, *mut c_void, *mut *mut GError) -> c_int>;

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
    /// C-layout repo view (paths GSList etc.), rebuilt by perform.
    pub c_repo: Option<Box<LrYumRepo>>,
    /// C-layout repomd view.
    pub c_repomd: Option<Box<LrYumRepoMd>>,
    /// Chunk for the C repo view strings.
    pub repo_chunk: *mut GStringChunk,
}

impl Default for LrResultState {
    fn default() -> Self {
        LrResultState {
            core: Default::default(),
            c_repo: None,
            c_repomd: None,
            repo_chunk: std::ptr::null_mut(),
        }
    }
}

impl LrResultState {
    pub fn new() -> LrResultState {
        LrResultState::default()
    }

    /// Drop the C views (strings live in the chunk / strdup'ed fields).
    pub fn clear(&mut self) {
        unsafe {
            // NOTE on ownership: strings created by chunk_insert() live
            // inside the GStringChunk and MUST NOT be individually freed;
            // the chunk itself frees them all at once.
            if std::env::var_os("LR_DEBUG_FFI").is_some() {
                eprintln!("TRACE clear: enter c_repo={} c_repomd={} chunk={:?}",
                    self.c_repo.is_some(), self.c_repomd.is_some(), self.repo_chunk);
            }
            if let Some(repo) = self.c_repo.take() {
                let r: &LrYumRepo = &repo;
                // path nodes are g_malloc'ed; their strings are chunk-owned
                let mut cur = r.paths;
                while !cur.is_null() {
                    let rp = (*cur).data as *mut LrYumRepoPath;
                    if !rp.is_null() {
                        crate::glib_ffi::g_free(rp as *mut std::ffi::c_void);
                    }
                    let next = (*cur).next;
                    crate::glib_ffi::g_slist_free_1(cur);
                    cur = next;
                }
                // repomd/url/destdir/signature/mirrorlist/metalink: chunk-owned
                if std::env::var_os("LR_DEBUG_FFI").is_some() {
                    eprintln!("TRACE clear: c_repo freed");
                }
            }
            if let Some(repomd) = self.c_repomd.take() {
                let rm: &LrYumRepoMd = &repomd;
                // repo_tags/content_tags data are chunk strings: free shells only
                for list in [rm.repo_tags, rm.content_tags] {
                    let mut cur = list;
                    while !cur.is_null() {
                        let next = (*cur).next;
                        crate::glib_ffi::g_slist_free_1(cur);
                        cur = next;
                    }
                }
                // distro nodes are g_malloc'ed; their strings are chunk-owned
                let mut cur = rm.distro_tags;
                while !cur.is_null() {
                    let p = (*cur).data;
                    let next = (*cur).next;
                    crate::glib_ffi::g_slist_free_1(cur);
                    if !p.is_null() {
                        crate::glib_ffi::g_free(p);
                    }
                    cur = next;
                }
                // records own their own chunk + the node
                let mut cur = rm.records;
                while !cur.is_null() {
                    let rec = (*cur).data as *mut LrYumRepoMdRecord;
                    let next = (*cur).next;
                    crate::glib_ffi::g_slist_free_1(cur);
                    if !rec.is_null() {
                        if std::env::var_os("LR_DEBUG_FFI").is_some() {
                            eprintln!("TRACE clear: freeing record {:p} chunk {:p}", rec, (*rec).chunk);
                        }
                        if !(*rec).chunk.is_null() {
                            crate::glib_ffi::g_string_chunk_free((*rec).chunk);
                        }
                        crate::glib_ffi::g_free(rec as *mut std::ffi::c_void);
                    }
                    cur = next;
                }
                // rm.chunk aliases self.repo_chunk (freed below)
            }
            if !self.repo_chunk.is_null() {
                if std::env::var_os("LR_DEBUG_FFI").is_some() {
                    eprintln!("TRACE clear: freeing chunk {:p}", self.repo_chunk);
                }
                crate::glib_ffi::g_string_chunk_free(self.repo_chunk);
                self.repo_chunk = std::ptr::null_mut();
            }
            if std::env::var_os("LR_DEBUG_FFI").is_some() {
                eprintln!("TRACE clear: done");
            }
        }
        self.core = Default::default();
    }

    pub fn take_core_result(&mut self) -> librepo_core::yum::ResultObj {
        self.clear();
        std::mem::take(&mut self.core)
    }

    /// Rebuild the C views from a core result after a successful perform.
    pub fn store_core_result(&mut self, core: librepo_core::yum::ResultObj) {
        self.clear();
        self.core = core;
        self.rebuild_views();
    }

    fn rebuild_views(&mut self) {
        unsafe {
            let chunk = crate::glib_ffi::g_string_chunk_new(0);
            self.repo_chunk = chunk;

            // Repo view
            if let Some(repo) = &self.core.repo {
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
                let mut paths: *mut GSList = std::ptr::null_mut();
                for p in &repo.paths {
                    let cp = crate::glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoPath>())
                        as *mut LrYumRepoPath;
                    (*cp).type_ = crate::error::chunk_insert(chunk, &p.type_);
                    (*cp).path = crate::error::chunk_insert(chunk, &p.path);
                    paths = crate::glib_ffi::g_slist_append(paths, cp as *mut std::ffi::c_void);
                }
                view.paths = paths;
                view.repomd = crate::error::chunk_insert_opt(chunk, repo.repomd.as_deref());
                view.url = crate::error::chunk_insert_opt(chunk, repo.url.as_deref());
                view.destdir = crate::error::chunk_insert_opt(chunk, repo.destdir.as_deref());
                view.signature = crate::error::chunk_insert_opt(chunk, repo.signature.as_deref());
                view.mirrorlist = crate::error::chunk_insert_opt(chunk, repo.mirrorlist.as_deref());
                view.metalink = crate::error::chunk_insert_opt(chunk, repo.metalink.as_deref());
                view.use_zchunk = repo.use_zchunk as i32;
                self.c_repo = Some(view);
            }

            // Repomd view
            if let Some(repomd) = &self.core.repomd {
                let rm_chunk = chunk;
                let mut view = Box::new(LrYumRepoMd {
                    revision: std::ptr::null_mut(),
                    repoid: std::ptr::null_mut(),
                    repoid_type: std::ptr::null_mut(),
                    repo_tags: std::ptr::null_mut(),
                    content_tags: std::ptr::null_mut(),
                    distro_tags: std::ptr::null_mut(),
                    records: std::ptr::null_mut(),
                    chunk: rm_chunk,
                });
                view.revision = crate::error::chunk_insert_opt(rm_chunk, repomd.revision.as_deref());
                view.repoid = crate::error::chunk_insert_opt(rm_chunk, repomd.repoid.as_deref());
                view.repoid_type =
                    crate::error::chunk_insert_opt(rm_chunk, repomd.repoid_type.as_deref());

                let mut tags: *mut GSList = std::ptr::null_mut();
                for t in &repomd.repo_tags {
                    tags = crate::glib_ffi::g_slist_append(
                        tags,
                        crate::error::chunk_insert(rm_chunk, t) as *mut std::ffi::c_void,
                    );
                }
                view.repo_tags = tags;
                let mut tags: *mut GSList = std::ptr::null_mut();
                for t in &repomd.content_tags {
                    tags = crate::glib_ffi::g_slist_append(
                        tags,
                        crate::error::chunk_insert(rm_chunk, t) as *mut std::ffi::c_void,
                    );
                }
                view.content_tags = tags;
                let mut distro: *mut GSList = std::ptr::null_mut();
                for d in &repomd.distro_tags {
                    let cd = crate::glib_ffi::g_malloc0(std::mem::size_of::<LrYumDistroTag>())
                        as *mut LrYumDistroTag;
                    (*cd).cpeid = crate::error::chunk_insert_opt(rm_chunk, d.cpeid.as_deref());
                    (*cd).tag = crate::error::chunk_insert(rm_chunk, &d.tag);
                    distro = crate::glib_ffi::g_slist_append(distro, cd as *mut std::ffi::c_void);
                }
                view.distro_tags = distro;

                let mut records: *mut GSList = std::ptr::null_mut();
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
                    records = crate::glib_ffi::g_slist_append(records, cr as *mut std::ffi::c_void);
                }
                view.records = records;
                self.c_repomd = Some(view);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Yum repo / repomd (yum.h, repomd.h)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrYumRepoPath {
    pub type_: *mut c_char,
    pub path: *mut c_char,
}

#[repr(C)]
pub struct LrYumRepo {
    pub paths: *mut GSList, // of *mut LrYumRepoPath
    pub repomd: *mut c_char,
    pub url: *mut c_char,
    pub destdir: *mut c_char,
    pub signature: *mut c_char,
    pub mirrorlist: *mut c_char,
    pub metalink: *mut c_char,
    pub use_zchunk: i32,
}

#[repr(C)]
pub struct LrYumDistroTag {
    pub cpeid: *mut c_char,
    pub tag: *mut c_char,
}

#[repr(C)]
pub struct LrYumRepoMdRecord {
    pub type_: *mut c_char,
    pub location_href: *mut c_char,
    pub location_base: *mut c_char,
    pub checksum: *mut c_char,
    pub checksum_type: *mut c_char,
    pub checksum_open: *mut c_char,
    pub checksum_open_type: *mut c_char,
    pub header_checksum: *mut c_char,
    pub header_checksum_type: *mut c_char,
    pub timestamp: i64,
    pub size: i64,
    pub size_open: i64,
    pub size_header: i64,
    pub db_version: c_int,
    pub chunk: *mut GStringChunk,
}

#[repr(C)]
pub struct LrYumRepoMd {
    pub revision: *mut c_char,
    pub repoid: *mut c_char,
    pub repoid_type: *mut c_char,
    pub repo_tags: *mut GSList,    // of *mut c_char
    pub content_tags: *mut GSList, // of *mut c_char
    pub distro_tags: *mut GSList,  // of *mut LrYumDistroTag
    pub records: *mut GSList,      // of *mut LrYumRepoMdRecord
    pub chunk: *mut GStringChunk,
}

// ---------------------------------------------------------------------------
// Metalink / mirrorlist
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrMetalinkHash {
    pub type_: *mut c_char,
    pub value: *mut c_char,
}

#[repr(C)]
pub struct LrMetalinkUrl {
    pub protocol: *mut c_char,
    pub type_: *mut c_char,
    pub location: *mut c_char,
    pub preference: c_int,
    pub url: *mut c_char,
}

#[repr(C)]
pub struct LrMetalinkAlternate {
    pub timestamp: i64,
    pub size: i64,
    pub hashes: *mut GSList, // of *mut LrMetalinkHash
}

#[repr(C)]
pub struct LrMetalink {
    pub filename: *mut c_char,
    pub timestamp: i64,
    pub size: i64,
    pub hashes: *mut GSList,   // of *mut LrMetalinkHash
    pub urls: *mut GSList,     // of *mut LrMetalinkUrl
    pub alternates: *mut GSList, // of *mut LrMetalinkAlternate
}

#[repr(C)]
pub struct LrMirrorlist {
    pub urls: *mut GSList, // of *mut c_char
}

// ---------------------------------------------------------------------------
// URL vars (url_substitution.h)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrVar {
    pub var: *mut c_char,
    pub val: *mut c_char,
}

/// `LrUrlVars` is a GSList of `LrVar*`.
pub type LrUrlVars = GSList;

// ---------------------------------------------------------------------------
// Download targets (downloadtarget.h)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrDownloadTargetChecksum {
    pub type_: c_int, // LrChecksumType
    pub value: *mut c_char,
}

#[repr(C)]
pub struct LrDownloadTarget {
    pub handle: *mut LrHandle,
    pub path: *mut c_char,
    pub baseurl: *mut c_char,
    pub fd: c_int,
    pub fn_: *mut c_char,
    pub checksums: *mut GSList, // of *mut LrDownloadTargetChecksum
    pub expectedsize: i64,
    pub origsize: i64,
    pub resume: i32,
    pub progresscb: LrProgressCb,
    pub cbdata: *mut c_void,
    pub endcb: LrEndCb,
    pub mirrorfailurecb: LrMirrorFailureCb,
    pub chunk: *mut GStringChunk,
    pub byterangestart: i64,
    pub byterangeend: i64,
    pub no_cache: i32,
    // Filled by downloader:
    pub usedmirror: *mut c_char,
    pub effectiveurl: *mut c_char,
    pub rcode: c_int,
    pub err: *mut c_char,
    // Other:
    pub userdata: *mut c_void,
    pub is_zchunk: i32,
    pub range: *mut c_char,
}

// ---------------------------------------------------------------------------
// Package / metadata targets (package_downloader.h, metadata_downloader.h)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrPackageTarget {
    pub handle: *mut LrHandle,
    pub relative_url: *mut c_char,
    pub dest: *mut c_char,
    pub base_url: *mut c_char,
    pub checksum_type: c_int,
    pub checksum: *mut c_char,
    pub expectedsize: i64,
    pub resume: i32,
    pub progresscb: LrProgressCb,
    pub cbdata: *mut c_void,
    pub endcb: LrEndCb,
    pub mirrorfailurecb: LrMirrorFailureCb,
    pub byterangestart: i64,
    pub byterangeend: i64,
    // Filled by lr_download_packages:
    pub local_path: *mut c_char,
    pub err: *mut c_char,
    pub chunk: *mut GStringChunk,
}

#[repr(C)]
pub struct GList {
    pub data: *mut c_void,
    pub next: *mut GList,
    pub prev: *mut GList,
}

#[repr(C)]
pub struct LrMetadataTarget {
    pub handle: *mut LrHandle,
    pub repo: *mut LrYumRepo,
    pub repomd: *mut LrYumRepoMd,
    pub repomd_records_to_download: c_int,
    pub repomd_records_downloaded: c_int,
    pub cbdata: *mut c_void,
    pub progresscb: LrProgressCb,
    pub mirrorfailurecb: LrMirrorFailureCb,
    pub endcb: LrEndCb,
    pub err: *mut GList, // of *mut c_char
    pub chunk: *mut GStringChunk,
    pub download_target: *mut LrDownloadTarget,
    pub gnupghomedir: *mut c_char,
}

// ---------------------------------------------------------------------------
// Fastestmirror (fastestmirror.h)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct LrFastestMirror {
    pub url: *mut c_char, // points to a string passed by the user
    pub curl: *mut c_void, // opaque internal handle
    pub plain_connect_time: f64,
    pub cached: i32,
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
