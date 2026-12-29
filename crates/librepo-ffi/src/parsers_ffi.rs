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

//! FFI for mirrorlist, metalink, repomd parsers, url_substitution and
//! lrmirrorlist.

use std::ffi::{c_char, c_int, c_void, CStr};
use std::os::unix::io::FromRawFd;

use librepo_core::metalink::MetalinkHash;
use librepo_core::rcodes::LrRc;

use crate::error::{
    chunk_insert, chunk_insert_opt, cstr, cstr_opt, guard, guard_bool, strdup_rust,
};
use crate::glib_ffi::{self, GError, GSList};
use crate::rcodes_ffi;
use crate::targets::{
    LrMetalink, LrMetalinkAlternate, LrMetalinkHash, LrMetalinkUrl, LrMirrorlist, LrVar,
    LrYumDistroTag, LrYumRepoMd, LrYumRepoMdRecord,
};

unsafe fn file_from_fd(fd: c_int) -> Option<std::fs::File> {
    if fd < 0 {
        return None;
    }
    Some(unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) })
}

// ---------------------------------------------------------------------------
// url_substitution
// ---------------------------------------------------------------------------

/// Set a variable, or remove it if `value` is NULL. Returns the new list.
#[no_mangle]
pub unsafe extern "C" fn lr_urlvars_set(
    list: *mut crate::targets::LrUrlVars,
    var: *const c_char,
    value: *const c_char,
) -> *mut crate::targets::LrUrlVars {
    let var_s = cstr(var);
    let value_s = cstr_opt(value);
    // The list stores g_strdup'ed LrVars: consume the existing one into a
    // Rust Vec, then rebuild.
    let mut vars: Vec<librepo_core::url_substitution::LrVar> = Vec::new();
    let mut cur = list;
    unsafe {
        while !cur.is_null() {
            let lv = (*cur).data as *mut LrVar;
            if !lv.is_null() {
                vars.push(librepo_core::url_substitution::LrVar {
                    var: cstr((*lv).var),
                    val: cstr((*lv).val),
                });
                // free the LrVar struct + strings
                glib_ffi::g_free((*lv).var as *mut c_void);
                glib_ffi::g_free((*lv).val as *mut c_void);
                glib_ffi::g_free(lv as *mut c_void);
            }
            let next = (*cur).next;
            glib_ffi::g_slist_free_1(cur);
            cur = next;
        }
    }
    let vars = librepo_core::url_substitution::urlvars_set(vars, &var_s, value_s.as_deref());
    let mut out = glib_ffi::GsListBuilder::default();
    for v in &vars {
        unsafe {
            let lv = glib_ffi::g_malloc0(std::mem::size_of::<LrVar>()) as *mut LrVar;
            (*lv).var = strdup_rust(&v.var);
            (*lv).val = strdup_rust(&v.val);
            out.push(lv.cast());
        }
    }
    out.finish()
}

unsafe extern "C" fn free_lrv(v: *mut c_void) {
    unsafe {
        let lv = v as *mut LrVar;
        if !lv.is_null() {
            glib_ffi::g_free((*lv).var as *mut c_void);
            glib_ffi::g_free((*lv).val as *mut c_void);
            glib_ffi::g_free(lv as *mut c_void);
        }
    }
}

/// Free a list of variables.
#[no_mangle]
pub unsafe extern "C" fn lr_urlvars_free(list: *mut crate::targets::LrUrlVars) {
    unsafe {
        glib_ffi::g_slist_free_full(list, Some(free_lrv));
    }
}

/// Borrowing view of an `LrUrlVars` GSList: yields `(name, value)` byte
/// slices straight out of the C nodes, so no per-call copy is made.
#[derive(Clone)]
struct UrlVarsIter<'a> {
    node: *const GSList,
    _list: std::marker::PhantomData<&'a GSList>,
}

impl<'a> Iterator for UrlVarsIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        unsafe {
            while !self.node.is_null() {
                let lv = (*self.node).data as *const LrVar;
                self.node = (*self.node).next;
                if !lv.is_null() && !(*lv).var.is_null() && !(*lv).val.is_null() {
                    return Some((
                        CStr::from_ptr((*lv).var).to_bytes(),
                        CStr::from_ptr((*lv).val).to_bytes(),
                    ));
                }
            }
            None
        }
    }
}

/// Replace the variables of a URL. `$name` and `${name}` work; a name is
/// made of letters and digits, with single underscores inside. Unknown
/// variables stay as they are.
#[no_mangle]
pub unsafe extern "C" fn lr_url_substitute(
    url: *const c_char,
    list: *mut crate::targets::LrUrlVars,
) -> *mut c_char {
    let url_b: &[u8] = if url.is_null() {
        b""
    } else {
        unsafe { CStr::from_ptr(url) }.to_bytes()
    };
    let vars = UrlVarsIter {
        node: list,
        _list: std::marker::PhantomData,
    };
    let mut out = Vec::with_capacity(url_b.len() + 32);
    librepo_core::url_substitution::url_substitute_into(&mut out, url_b, vars);
    unsafe { glib_ffi::strdup_bytes(&out) }
}

// ---------------------------------------------------------------------------
// mirrorlist
// ---------------------------------------------------------------------------

/// Create an empty mirrorlist.
#[no_mangle]
pub unsafe extern "C" fn lr_mirrorlist_init() -> *mut LrMirrorlist {
    let ml = Box::new(LrMirrorlist {
        urls: std::ptr::null_mut(),
    });
    Box::into_raw(ml)
}

/// Parse a mirrorlist.
#[no_mangle]
pub unsafe extern "C" fn lr_mirrorlist_parse_file(
    mirrorlist: *mut LrMirrorlist,
    fd: c_int,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_mirrorlist_error_quark();
    guard_bool(err, domain, || {
        let ml = unsafe {
            mirrorlist
                .as_mut()
                .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::BadFuncArg, "No mirrorlist specified"))?
        };
        let file = unsafe { file_from_fd(fd) }
            .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::Io, "Bad file descriptor"))?;
        let parsed = librepo_core::mirrorlist::parse_file(file)?;
        // Replace the URL list
        unsafe {
            glib_ffi::g_slist_free_full(ml.urls, Some(free_cstring_list_item));
            ml.urls = std::ptr::null_mut();
            ml.urls =
                glib_ffi::gslist_from_iter(parsed.urls.iter().map(|url| strdup_rust(url).cast()));
        }
        Ok(())
    })
}

unsafe extern "C" fn free_cstring_list_item(p: *mut c_void) {
    unsafe {
        glib_ffi::g_free(p);
    }
}

/// Free a mirrorlist.
#[no_mangle]
pub unsafe extern "C" fn lr_mirrorlist_free(mirrorlist: *mut LrMirrorlist) {
    if mirrorlist.is_null() {
        return;
    }
    unsafe {
        glib_ffi::g_slist_free_full((*mirrorlist).urls, Some(free_cstring_list_item));
        drop(Box::from_raw(mirrorlist));
    }
}

// ---------------------------------------------------------------------------
// metalink
// ---------------------------------------------------------------------------

/// Create an empty metalink.
#[no_mangle]
pub unsafe extern "C" fn lr_metalink_init() -> *mut LrMetalink {
    let ml = Box::new(LrMetalink {
        filename: std::ptr::null_mut(),
        timestamp: 0,
        size: 0,
        hashes: std::ptr::null_mut(),
        urls: std::ptr::null_mut(),
        alternates: std::ptr::null_mut(),
    });
    Box::into_raw(ml)
}

pub(crate) fn hashes_to_slist(hashes: &[MetalinkHash]) -> *mut GSList {
    let mut list = glib_ffi::GsListBuilder::default();
    unsafe {
        for h in hashes {
            let ch = glib_ffi::g_malloc0(std::mem::size_of::<LrMetalinkHash>())
                as *mut LrMetalinkHash;
            (*ch).type_ = strdup_rust(&h.type_);
            (*ch).value = strdup_rust(&h.value);
            list.push(ch.cast());
        }
    }
    list.finish()
}

/// Parse the entry of `filename` in a metalink.
#[no_mangle]
pub unsafe extern "C" fn lr_metalink_parse_file(
    metalink: *mut LrMetalink,
    fd: c_int,
    filename: *const c_char,
    warningcb: crate::targets::LrXmlParserWarningCb,
    warningcb_data: *mut c_void,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_metalink_error_quark();
    guard_bool(err, domain, || {
        let ml = unsafe {
            metalink
                .as_mut()
                .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::BadFuncArg, "No metalink specified"))?
        };
        let file = unsafe { file_from_fd(fd) }
            .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::Io, "Bad file descriptor"))?;
        let filename_s = cstr(filename);

        let mut warn_rc: Option<librepo_core::rcodes::LrError> = None;
        let cb_holder = warningcb;
        let data_holder = warningcb_data;
        let mut wcb = |t: librepo_core::xmlparser::WarningType,
                       msg: String|
         -> librepo_core::rcodes::LrResult<()> {
            match cb_holder {
                Some(f) => {
                    let c_msg = std::ffi::CString::new(msg.clone()).unwrap_or_default();
                    let mut gerr: *mut GError = std::ptr::null_mut();
                    let rc = unsafe { f(t as c_int, c_msg.as_ptr() as *mut c_char, data_holder, &mut gerr) };
                    if rc != 0 {
                        let msg = if !gerr.is_null() {
                            unsafe { cstr((*gerr).message) }
                        } else {
                            msg
                        };
                        warn_rc = Some(librepo_core::rcodes::LrError::new(
                            LrRc::CbInterrupted,
                            format!("Parsing interrupted: {}", msg),
                        ));
                        unsafe {
                            if !gerr.is_null() {
                                glib_ffi::g_error_free(gerr);
                            }
                        }
                        return Err(librepo_core::rcodes::LrError::new(
                            LrRc::CbInterrupted,
                            "Parsing interrupted",
                        ));
                    }
                    Ok(())
                }
                None => Ok(()),
            }
        };

        let parsed = librepo_core::metalink::parse_file(file, &filename_s, Some(&mut wcb))?;
        if let Some(e) = warn_rc {
            return Err(e);
        }

        unsafe {
            // Free previous content
            free_metalink_content(ml);
            (*ml).filename = strdup_rust(&parsed.filename);
            (*ml).timestamp = parsed.timestamp;
            (*ml).size = parsed.size;
            (*ml).hashes = hashes_to_slist(&parsed.hashes);
            let mut urls = glib_ffi::GsListBuilder::default();
            for u in &parsed.urls {
                let cu = glib_ffi::g_malloc0(std::mem::size_of::<LrMetalinkUrl>())
                    as *mut LrMetalinkUrl;
                (*cu).protocol = opt_strdup(&u.protocol);
                (*cu).type_ = opt_strdup(&u.type_);
                (*cu).location = opt_strdup(&u.location);
                (*cu).preference = u.preference;
                (*cu).url = strdup_rust(&u.url);
                urls.push(cu.cast());
            }
            (*ml).urls = urls.finish();
            let mut alternates = glib_ffi::GsListBuilder::default();
            for a in &parsed.alternates {
                let ca = glib_ffi::g_malloc0(std::mem::size_of::<LrMetalinkAlternate>())
                    as *mut LrMetalinkAlternate;
                (*ca).timestamp = a.timestamp;
                (*ca).size = a.size;
                (*ca).hashes = hashes_to_slist(&a.hashes);
                alternates.push(ca.cast());
            }
            (*ml).alternates = alternates.finish();
        }
        Ok(())
    })
}

/// g_strdup or NULL for empty strings (missing attrs are NULL).
unsafe fn opt_strdup(s: &str) -> *mut c_char {
    if s.is_empty() {
        std::ptr::null_mut()
    } else {
        strdup_rust(s)
    }
}

unsafe extern "C" fn free_hash_node(p: *mut c_void) {
    unsafe {
        let h = p as *mut LrMetalinkHash;
        if !h.is_null() {
            glib_ffi::g_free((*h).type_ as *mut c_void);
            glib_ffi::g_free((*h).value as *mut c_void);
            glib_ffi::g_free(h as *mut c_void);
        }
    }
}

unsafe extern "C" fn free_url_node(p: *mut c_void) {
    unsafe {
        let u = p as *mut LrMetalinkUrl;
        if !u.is_null() {
            glib_ffi::g_free((*u).protocol as *mut c_void);
            glib_ffi::g_free((*u).type_ as *mut c_void);
            glib_ffi::g_free((*u).location as *mut c_void);
            glib_ffi::g_free((*u).url as *mut c_void);
            glib_ffi::g_free(u as *mut c_void);
        }
    }
}

unsafe extern "C" fn free_alternate_node(p: *mut c_void) {
    unsafe {
        let a = p as *mut LrMetalinkAlternate;
        if !a.is_null() {
            if !(*a).hashes.is_null() {
                glib_ffi::g_slist_free_full((*a).hashes, Some(free_hash_node));
            }
            glib_ffi::g_free(a as *mut c_void);
        }
    }
}

unsafe fn free_metalink_content(ml: *mut LrMetalink) {
    unsafe {
        let ml = &mut *ml;
        glib_ffi::g_free(ml.filename as *mut c_void);
        ml.filename = std::ptr::null_mut();
        if !ml.hashes.is_null() {
            glib_ffi::g_slist_free_full(ml.hashes, Some(free_hash_node));
            ml.hashes = std::ptr::null_mut();
        }
        if !ml.urls.is_null() {
            glib_ffi::g_slist_free_full(ml.urls, Some(free_url_node));
            ml.urls = std::ptr::null_mut();
        }
        if !ml.alternates.is_null() {
            glib_ffi::g_slist_free_full(ml.alternates, Some(free_alternate_node));
            ml.alternates = std::ptr::null_mut();
        }
    }
}

/// Free a metalink.
#[no_mangle]
pub unsafe extern "C" fn lr_metalink_free(metalink: *mut LrMetalink) {
    if metalink.is_null() {
        return;
    }
    unsafe {
        free_metalink_content(metalink);
        drop(Box::from_raw(metalink));
    }
}

// ---------------------------------------------------------------------------
// repomd
// ---------------------------------------------------------------------------

/// Create an empty index.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repomd_init() -> *mut LrYumRepoMd {
    let repomd = Box::new(LrYumRepoMd {
        revision: std::ptr::null_mut(),
        repoid: std::ptr::null_mut(),
        repoid_type: std::ptr::null_mut(),
        repo_tags: std::ptr::null_mut(),
        content_tags: std::ptr::null_mut(),
        distro_tags: std::ptr::null_mut(),
        records: std::ptr::null_mut(),
        chunk: unsafe { glib_ffi::g_string_chunk_new(0) },
    });
    Box::into_raw(repomd)
}

/// Parse a repomd.xml.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repomd_parse_file(
    repomd: *mut LrYumRepoMd,
    fd: c_int,
    warningcb: crate::targets::LrXmlParserWarningCb,
    warningcb_data: *mut c_void,
    err: *mut *mut GError,
) -> glib_ffi::gboolean {
    let domain = rcodes_ffi::lr_repomd_error_quark();
    guard_bool(err, domain, || {
        let rm = unsafe {
            repomd
                .as_mut()
                .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::BadFuncArg, "No repomd specified"))?
        };
        let file = unsafe { file_from_fd(fd) }
            .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::Io, "Bad file descriptor"))?;

        let mut warn_rc: Option<librepo_core::rcodes::LrError> = None;
        let cb_holder = warningcb;
        let data_holder = warningcb_data;
        let mut wcb = |t: librepo_core::xmlparser::WarningType,
                       msg: String|
         -> librepo_core::rcodes::LrResult<()> {
            match cb_holder {
                Some(f) => {
                    let c_msg = std::ffi::CString::new(msg.clone()).unwrap_or_default();
                    let mut gerr: *mut GError = std::ptr::null_mut();
                    let rc = unsafe { f(t as c_int, c_msg.as_ptr() as *mut c_char, data_holder, &mut gerr) };
                    if rc != 0 {
                        warn_rc = Some(librepo_core::rcodes::LrError::new(
                            LrRc::CbInterrupted,
                            "Parsing interrupted",
                        ));
                        unsafe {
                            if !gerr.is_null() {
                                glib_ffi::g_error_free(gerr);
                            }
                        }
                        return Err(librepo_core::rcodes::LrError::new(
                            LrRc::CbInterrupted,
                            "Parsing interrupted",
                        ));
                    }
                    Ok(())
                }
                None => Ok(()),
            }
        };

        let parsed = librepo_core::repomd::parse_file(file, Some(&mut wcb))?;
        if let Some(e) = warn_rc {
            return Err(e);
        }

        unsafe {
            // Reset previous content (chunk strings stay owned by chunk;
            // only the list shells and g_malloc'ed nodes are freed)
            glib_ffi::g_slist_free(rm.repo_tags);
            glib_ffi::g_slist_free(rm.content_tags);
            glib_ffi::g_slist_free_full(rm.distro_tags, Some(free_distro_node));
            glib_ffi::g_slist_free_full(rm.records, Some(free_record));
            rm.repo_tags = std::ptr::null_mut();
            rm.content_tags = std::ptr::null_mut();
            rm.distro_tags = std::ptr::null_mut();
            rm.records = std::ptr::null_mut();

            let chunk = rm.chunk;
            rm.revision = chunk_insert_opt(chunk, parsed.revision.as_deref());
            rm.repoid = chunk_insert_opt(chunk, parsed.repoid.as_deref());
            rm.repoid_type = chunk_insert_opt(chunk, parsed.repoid_type.as_deref());

            rm.repo_tags = glib_ffi::gslist_from_iter(
                parsed
                    .repo_tags
                    .iter()
                    .map(|t| chunk_insert(chunk, t).cast()),
            );
            rm.content_tags = glib_ffi::gslist_from_iter(
                parsed
                    .content_tags
                    .iter()
                    .map(|t| chunk_insert(chunk, t).cast()),
            );

            let mut distro_tags = glib_ffi::GsListBuilder::default();
            for d in &parsed.distro_tags {
                let cd = glib_ffi::g_malloc0(std::mem::size_of::<LrYumDistroTag>())
                    as *mut LrYumDistroTag;
                (*cd).cpeid = chunk_insert_opt(chunk, d.cpeid.as_deref());
                (*cd).tag = chunk_insert(chunk, &d.tag);
                distro_tags.push(cd.cast());
            }
            rm.distro_tags = distro_tags.finish();

            let mut records = glib_ffi::GsListBuilder::default();
            for r in &parsed.records {
                let rec_chunk = glib_ffi::g_string_chunk_new(0);
                let cr = glib_ffi::g_malloc0(std::mem::size_of::<LrYumRepoMdRecord>())
                    as *mut LrYumRepoMdRecord;
                (*cr).type_ = chunk_insert(rec_chunk, &r.type_);
                (*cr).location_href = chunk_insert_opt(rec_chunk, r.location_href.as_deref());
                (*cr).location_base = chunk_insert_opt(rec_chunk, r.location_base.as_deref());
                (*cr).checksum = chunk_insert_opt(rec_chunk, r.checksum.as_deref());
                (*cr).checksum_type = chunk_insert_opt(rec_chunk, r.checksum_type.as_deref());
                (*cr).checksum_open = chunk_insert_opt(rec_chunk, r.checksum_open.as_deref());
                (*cr).checksum_open_type =
                    chunk_insert_opt(rec_chunk, r.checksum_open_type.as_deref());
                (*cr).header_checksum = chunk_insert_opt(rec_chunk, r.header_checksum.as_deref());
                (*cr).header_checksum_type =
                    chunk_insert_opt(rec_chunk, r.header_checksum_type.as_deref());
                (*cr).timestamp = r.timestamp;
                (*cr).size = r.size;
                (*cr).size_open = r.size_open;
                (*cr).size_header = r.size_header;
                (*cr).db_version = r.db_version;
                (*cr).chunk = rec_chunk;
                records.push(cr.cast());
            }
            rm.records = records.finish();
        }
        Ok(())
    })
}

unsafe extern "C" fn free_distro_node(p: *mut c_void) {
    unsafe {
        // strings live in the repomd chunk
        glib_ffi::g_free(p);
    }
}

unsafe extern "C" fn free_record(p: *mut c_void) {
    unsafe {
        let rec = p as *mut LrYumRepoMdRecord;
        if !rec.is_null() {
            if !(*rec).chunk.is_null() {
                glib_ffi::g_string_chunk_free((*rec).chunk);
            }
            glib_ffi::g_free(rec as *mut c_void);
        }
    }
}

/// Free an index.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repomd_free(repomd: *mut LrYumRepoMd) {
    if repomd.is_null() {
        return;
    }
    unsafe {
        let rm = &mut *repomd;
        glib_ffi::g_slist_free(rm.repo_tags);
        glib_ffi::g_slist_free(rm.content_tags);
        glib_ffi::g_slist_free_full(rm.distro_tags, Some(free_distro_node));
        glib_ffi::g_slist_free_full(rm.records, Some(free_record));
        if !rm.chunk.is_null() {
            glib_ffi::g_string_chunk_free(rm.chunk);
        }
        drop(Box::from_raw(repomd));
    }
}

/// The record of a metadata type, or NULL.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repomd_get_record(
    repomd: *mut LrYumRepoMd,
    type_: *const c_char,
) -> *mut LrYumRepoMdRecord {
    if repomd.is_null() {
        return std::ptr::null_mut();
    }
    let type_s = cstr(type_);
    unsafe {
        for data in glib_ffi::gslist_iter((*repomd).records) {
            let rec = data as *mut LrYumRepoMdRecord;
            if !rec.is_null() && cstr((*rec).type_) == type_s {
                return rec;
            }
        }
    }
    std::ptr::null_mut()
}

/// The newest timestamp of all records.
#[no_mangle]
pub unsafe extern "C" fn lr_yum_repomd_get_highest_timestamp(
    repomd: *mut LrYumRepoMd,
    err: *mut *mut GError,
) -> i64 {
    let domain = rcodes_ffi::lr_repomd_error_quark();
    guard(err, domain, || {
        let rm = unsafe {
            repomd
                .as_ref()
                .ok_or_else(|| librepo_core::rcodes::LrError::new(LrRc::BadFuncArg, "No repomd specified"))?
        };
        let mut max_ts: i64 = -1;
        let mut count = 0;
        for data in glib_ffi::gslist_iter(rm.records) {
            if let Some(rec) = (data as *mut LrYumRepoMdRecord).as_ref() {
                max_ts = max_ts.max(rec.timestamp);
                count += 1;
            }
        }
        if count == 0 {
            return Err(librepo_core::rcodes::LrError::new(
                LrRc::Repomd,
                "repomd.xml has no records",
            ));
        }
        Ok(max_ts)
    })
}

// ---------------------------------------------------------------------------
// lrmirrorlist
// ---------------------------------------------------------------------------

/// Internal mirror representation: keep C-compatible LrInternalMirror.
#[repr(C)]
pub struct LrInternalMirrorC {
    pub url: *mut c_char,
    pub preference: c_int,
    pub protocol: c_int,
}

#[no_mangle]
pub extern "C" fn lr_detect_protocol(url: *const c_char) -> c_int {
    let url_s = unsafe { cstr(url) };
    librepo_core::lrmirrorlist::detect_protocol(&url_s) as c_int
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_append_url(
    list: *mut GSList,
    url: *const c_char,
    urlvars: *mut crate::targets::LrUrlVars,
) -> *mut GSList {
    let url_s = cstr(url);
    let vars = urlvars_to_vec(urlvars);
    let im = librepo_core::lrmirrorlist::append_url(Vec::new(), &url_s, &vars);
    match im.first() {
        Some(m) => glib_ffi::g_slist_append(list, alloc_internal_mirror(m).cast()),
        None => list,
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_append_mirrorlist(
    list: *mut GSList,
    mirrorlist: *mut LrMirrorlist,
    urlvars: *mut crate::targets::LrUrlVars,
) -> *mut GSList {
    let vars = urlvars_to_vec(urlvars);
    let mut suffix = glib_ffi::GsListBuilder::default();
    if !mirrorlist.is_null() {
        for data in glib_ffi::gslist_iter((*mirrorlist).urls) {
            let url = cstr(data as *const c_char);
            let im = librepo_core::lrmirrorlist::append_url(Vec::new(), &url, &vars);
            if let Some(m) = im.first() {
                suffix.push(alloc_internal_mirror(m).cast());
            }
        }
    }
    suffix.append_to(list)
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_append_metalink(
    list: *mut GSList,
    metalink: *mut LrMetalink,
    suffix: *const c_char,
    urlvars: *mut crate::targets::LrUrlVars,
) -> *mut GSList {
    let vars = urlvars_to_vec(urlvars);
    let suffix_s = cstr_opt(suffix);
    let mut suffix_list = glib_ffi::GsListBuilder::default();
    if !metalink.is_null() {
        // Build a core metalink view from the C struct
        let ml = c_metalink_to_core(metalink);
        let im = librepo_core::lrmirrorlist::append_metalink(Vec::new(), &ml, suffix_s.as_deref(), &vars);
        for m in &im {
            suffix_list.push(alloc_internal_mirror(m).cast());
        }
    }
    suffix_list.append_to(list)
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_append_lrmirrorlist(
    list: *mut GSList,
    other: *mut GSList,
) -> *mut GSList {
    let mut suffix = glib_ffi::GsListBuilder::default();
    if !other.is_null() {
        for data in glib_ffi::gslist_iter(other) {
            let im = data as *mut LrInternalMirrorC;
            if !im.is_null() && unsafe { !(*im).url.is_null() } {
                let new_im = glib_ffi::g_malloc0(std::mem::size_of::<LrInternalMirrorC>())
                    as *mut LrInternalMirrorC;
                unsafe {
                    (*new_im).url = strdup_rust(&cstr((*im).url));
                    (*new_im).preference = (*im).preference;
                    (*new_im).protocol = (*im).protocol;
                }
                suffix.push(new_im.cast());
            }
        }
    }
    suffix.append_to(list)
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_nth(
    list: *mut GSList,
    nth: u32,
) -> *mut LrInternalMirrorC {
    unsafe {
        let node = glib_ffi::g_slist_nth(list, nth);
        if node.is_null() {
            std::ptr::null_mut()
        } else {
            (*node).data as *mut LrInternalMirrorC
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_nth_url(list: *mut GSList, nth: u32) -> *mut c_char {
    unsafe {
        let im = lr_lrmirrorlist_nth(list, nth);
        if im.is_null() {
            return std::ptr::null_mut();
        }
        strdup_rust(&cstr((*im).url))
    }
}

#[no_mangle]
pub unsafe extern "C" fn lr_lrmirrorlist_free(list: *mut GSList) {
    unsafe extern "C" fn free_im(p: *mut c_void) {
        unsafe {
            let im = p as *mut LrInternalMirrorC;
            if !im.is_null() {
                glib_ffi::g_free((*im).url as *mut c_void);
                glib_ffi::g_free(im as *mut c_void);
            }
        }
    }
    unsafe {
        glib_ffi::g_slist_free_full(list, Some(free_im));
    }
}

fn urlvars_to_vec(list: *mut GSList) -> Vec<librepo_core::url_substitution::LrVar> {
    let mut vars = Vec::new();
    unsafe {
        for data in glib_ffi::gslist_iter(list) {
            if let Some(lv) = (data as *mut LrVar).as_ref() {
                vars.push(librepo_core::url_substitution::LrVar {
                    var: cstr((*lv).var),
                    val: cstr((*lv).val),
                });
            }
        }
    }
    vars
}

unsafe fn alloc_internal_mirror(
    m: &librepo_core::lrmirrorlist::InternalMirror,
) -> *mut LrInternalMirrorC {
    let cim =
        glib_ffi::g_malloc0(std::mem::size_of::<LrInternalMirrorC>()) as *mut LrInternalMirrorC;
    (*cim).url = strdup_rust(&m.url);
    (*cim).preference = m.preference;
    (*cim).protocol = m.protocol as c_int;
    cim
}

unsafe fn c_metalink_to_core(ml: *mut LrMetalink) -> librepo_core::metalink::Metalink {
    let ml = unsafe { &*ml };
    let mut core = librepo_core::metalink::Metalink::default();
    core.filename = cstr(ml.filename);
    core.timestamp = ml.timestamp;
    core.size = ml.size;
    for data in glib_ffi::gslist_iter(ml.hashes) {
        if let Some(h) = (data as *mut LrMetalinkHash).as_ref() {
            core.hashes.push(librepo_core::metalink::MetalinkHash {
                type_: cstr(h.type_),
                value: cstr(h.value),
            });
        }
    }
    for data in glib_ffi::gslist_iter(ml.urls) {
        if let Some(u) = (data as *mut LrMetalinkUrl).as_ref() {
            core.urls.push(librepo_core::metalink::MetalinkUrl {
                protocol: cstr(u.protocol),
                type_: cstr(u.type_),
                location: cstr(u.location),
                preference: u.preference,
                url: cstr(u.url),
            });
        }
    }
    for data in glib_ffi::gslist_iter(ml.alternates) {
        let a = data as *mut LrMetalinkAlternate;
        if a.is_null() {
            continue;
        }
        let hashes = glib_ffi::gslist_iter(unsafe { (*a).hashes })
            .filter_map(|data| (data as *mut LrMetalinkHash).as_ref())
            .map(|h| librepo_core::metalink::MetalinkHash {
                type_: cstr(h.type_),
                value: cstr(h.value),
            })
            .collect();
        core.alternates.push(librepo_core::metalink::MetalinkAlternate {
            timestamp: unsafe { (*a).timestamp },
            size: unsafe { (*a).size },
            hashes,
        });
    }
    core
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    #[test]
    fn append_mirrorlist_keeps_existing_nodes_and_order_with_filtered_urls() {
        unsafe {
            let head =
                lr_lrmirrorlist_append_url(null_mut(), c"https://a.example".as_ptr(), null_mut());
            lr_lrmirrorlist_append_url(head, c"https://b.example".as_ptr(), null_mut());
            let second = (*head).next;

            let mut input = LrMirrorlist {
                urls: glib_ffi::gslist_from_iter(
                    [c"https://c.example", c"", c"https://d.example"]
                        .into_iter()
                        .map(|url| url.as_ptr().cast_mut().cast()),
                ),
            };
            let result = lr_lrmirrorlist_append_mirrorlist(head, &mut input, null_mut());
            glib_ffi::g_slist_free(input.urls);
            let urls: Vec<_> = (*result)
                .iter()
                .map(|data| cstr((*data.cast::<LrInternalMirrorC>()).url))
                .collect();
            let result_second = (*result).next;
            lr_lrmirrorlist_free(result);

            assert_eq!(result, head);
            assert_eq!(result_second, second);
            assert_eq!(
                urls,
                [
                    "https://a.example",
                    "https://b.example",
                    "https://c.example",
                    "https://d.example"
                ]
            );
        }
    }
}
