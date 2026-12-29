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

//! Hand-rolled GLib/GObject/GIO FFI declarations.
//!
//! librepo-rs links the system glib directly; this module declares exactly
//! the ~40 symbols the ABI layer needs (errors, quarks, slists, string
//! chunks, regexes, keyfiles, network monitor).  Keeping this in-repo
//! (instead of pulling the gtk-rs stack) keeps the build dependency-free
//! beyond glib itself and pins full control over the ABI surface.

#![allow(non_camel_case_types, non_snake_case, dead_code, clippy::upper_case_acronyms)]

use std::ffi::c_void;

pub type gboolean = i32;
pub type gint = i32;
pub type guint = u32;
pub type gulong = u64;
pub type glong = i64;
pub type gsize = usize;
pub type gssize = isize;
pub type gdouble = f64;
pub type GQuark = u32;

#[repr(C)]
pub struct GError {
    pub domain: GQuark,
    pub code: gint,
    pub message: *mut std::ffi::c_char,
}

#[repr(C)]
pub struct GList {
    pub data: *mut c_void,
    pub next: *mut GList,
    pub prev: *mut GList,
}

#[repr(C)]
pub struct GSList {
    pub data: *mut c_void,
    pub next: *mut GSList,
}

impl GSList {
    pub fn iter(&self) -> GsListIter<'_> {
        GsListIter {
            cur: Some(self as *const GSList),
            _marker: std::marker::PhantomData,
        }
    }
}

pub struct GsListIter<'a> {
    cur: Option<*const GSList>,
    _marker: std::marker::PhantomData<&'a ()>,
}

impl<'a> Iterator for GsListIter<'a> {
    type Item = *mut c_void;
    fn next(&mut self) -> Option<*mut c_void> {
        let cur = self.cur?;
        unsafe {
            let node = &*cur;
            self.cur = if node.next.is_null() {
                None
            } else {
                Some(node.next as *const GSList)
            };
            Some(node.data)
        }
    }
}

/// Opaque GStringChunk
#[repr(C)]
pub struct GStringChunk {
    _private: [u8; 0],
}

/// Opaque GRegex
#[repr(C)]
pub struct GRegex {
    _private: [u8; 0],
}

/// Opaque GKeyFile
#[repr(C)]
pub struct GKeyFile {
    _private: [u8; 0],
}

/// Opaque GObject (base of GNetworkMonitor)
#[repr(C)]
pub struct GObject {
    _private: [u8; 0],
}

/// Opaque GNetworkMonitor
#[repr(C)]
pub struct GNetworkMonitor {
    _private: [u8; 0],
}

/// Opaque GCancellable
#[repr(C)]
pub struct GCancellable {
    _private: [u8; 0],
}

/// Opaque GSocketConnectable
#[repr(C)]
pub struct GSocketConnectable {
    _private: [u8; 0],
}

/// Opaque GMainContext
#[repr(C)]
pub struct GMainContext {
    _private: [u8; 0],
}

// GRegexCompileFlags
pub const G_REGEX_CASELESS: i32 = 1;
pub const G_REGEX_OPTIMIZE: i32 = 1 << 13; // renamed from G_REGEX_OPTIMIZE in newer glib; same value
pub const G_REGEX_MATCH_DEFAULT: i32 = 0;

extern "C" {
    pub fn g_list_append(list: *mut GList, data: *mut c_void) -> *mut GList;
    pub fn g_list_free_full(list: *mut GList, free_func: Option<unsafe extern "C" fn(*mut c_void)>);
    // Errors
    pub fn g_error_new_literal(domain: GQuark, code: gint, message: *const std::ffi::c_char) -> *mut GError;
    pub fn g_error_free(error: *mut GError);
    pub fn g_error_copy(error: *const GError) -> *mut GError;

    // Quarks
    pub fn g_quark_from_string(string: *const std::ffi::c_char) -> GQuark;
    pub fn g_quark_to_string(quark: GQuark) -> *const std::ffi::c_char;

    // Memory
    pub fn g_malloc(n_bytes: gsize) -> *mut c_void;
    pub fn g_malloc0(n_bytes: gsize) -> *mut c_void;
    pub fn g_realloc(mem: *mut c_void, n_bytes: gsize) -> *mut c_void;
    pub fn g_free(mem: *mut c_void);
    pub fn g_strdup(str: *const std::ffi::c_char) -> *mut std::ffi::c_char;
    pub fn g_strfreev(str_array: *mut *mut std::ffi::c_char);

    // GSList
    pub fn g_slist_append(list: *mut GSList, data: *mut c_void) -> *mut GSList;
    pub fn g_slist_prepend(list: *mut GSList, data: *mut c_void) -> *mut GSList;
    fn g_slist_concat(list: *mut GSList, suffix: *mut GSList) -> *mut GSList;
    pub fn g_slist_length(list: *mut GSList) -> guint;
    pub fn g_slist_nth(list: *mut GSList, n: guint) -> *mut GSList;
    pub fn g_slist_free(list: *mut GSList);
    pub fn g_slist_free_1(list: *mut GSList);
    pub fn g_slist_free_full(list: *mut GSList, free_func: Option<unsafe extern "C" fn(*mut c_void)>);
    pub fn g_slist_remove(list: *mut GSList, data: *mut c_void) -> *mut GSList;

    // GStringChunk
    pub fn g_string_chunk_new(size: gsize) -> *mut GStringChunk;
    pub fn g_string_chunk_free(chunk: *mut GStringChunk);
    pub fn g_string_chunk_insert(chunk: *mut GStringChunk, string: *const std::ffi::c_char) -> *mut std::ffi::c_char;
    pub fn g_string_chunk_insert_const(chunk: *mut GStringChunk, string: *const std::ffi::c_char) -> *mut std::ffi::c_char;

    // GRegex
    pub fn g_regex_new(
        pattern: *const std::ffi::c_char,
        compile_options: i32,
        match_options: i32,
        error: *mut *mut GError,
    ) -> *mut GRegex;
    pub fn g_regex_unref(regex: *mut GRegex);
    pub fn g_regex_match(
        regex: *const GRegex,
        string: *const std::ffi::c_char,
        match_options: i32,
        match_info: *mut *mut c_void,
    ) -> gboolean;

    // GKeyFile (for lr_key_file_save_to_file)
    pub fn g_key_file_to_data(
        key_file: *mut GKeyFile,
        length: *mut gsize,
        error: *mut *mut GError,
    ) -> *mut std::ffi::c_char;
    pub fn g_file_set_contents(
        filename: *const std::ffi::c_char,
        contents: *const u8,
        length: gssize,
        error: *mut *mut GError,
    ) -> gboolean;

    // GIO network monitor
    pub fn g_network_monitor_get_default() -> *mut GNetworkMonitor;
    pub fn g_network_monitor_get_network_available(monitor: *mut GNetworkMonitor) -> gboolean;
    pub fn g_object_unref(object: *mut GObject);
    pub fn g_network_address_new(hostname: *const std::ffi::c_char, port: u16) -> *mut GSocketConnectable;
    pub fn g_network_monitor_can_reach(
        monitor: *mut GNetworkMonitor,
        connectable: *mut GSocketConnectable,
        cancellable: *mut GCancellable,
        error: *mut *mut GError,
    ) -> gboolean;

    // Misc
    pub fn g_get_monotonic_time() -> i64;
    pub fn g_log_default_handler(
        log_domain: *const std::ffi::c_char,
        log_level: i32,
        message: *const std::ffi::c_char,
        unused_data: *mut c_void,
    );
    pub fn g_log(
        log_domain: *const std::ffi::c_char,
        log_level: i32,
        format: *const std::ffi::c_char,
        ...
    );
    pub fn g_get_prgname() -> *const std::ffi::c_char;
}

// glib convenience helpers -------------------------------------------------

/// Create a GError in `err` from an LrError (only when err != NULL and
/// *err == NULL, like g_set_error).
pub unsafe fn set_error(err: *mut *mut GError, domain: GQuark, code: i32, msg: &str) {
    if err.is_null() || !(*err).is_null() {
        return;
    }
    let c = std::ffi::CString::new(msg.replace('\0', " ")).unwrap_or_default();
    *err = g_error_new_literal(domain, code, c.as_ptr());
}

/// Builds a list in insertion order without scanning for the tail.
/// Nodes use GLib's allocator; ownership of the payloads is unchanged.
#[must_use = "finish the builder to take ownership of the list"]
#[derive(Default)]
pub(crate) struct GsListBuilder {
    head: *mut GSList,
    tail: *mut GSList,
}

impl GsListBuilder {
    pub(crate) fn push(&mut self, data: *mut c_void) {
        unsafe {
            let node = g_slist_prepend(std::ptr::null_mut(), data);
            if self.tail.is_null() {
                self.head = node;
            } else {
                (*self.tail).next = node;
            }
            self.tail = node;
        }
    }

    pub(crate) fn finish(self) -> *mut GSList {
        self.head
    }

    /// Links the new nodes after `list`, preserving its head if nonempty.
    /// `list` must be a valid, writable GSList or null.
    pub(crate) unsafe fn append_to(self, list: *mut GSList) -> *mut GSList {
        if self.head.is_null() {
            list
        } else {
            g_slist_concat(list, self.finish())
        }
    }
}

/// Walk a possibly-null `GSList`, yielding each node's `data` payload in
/// list order.  Read-only: neither frees nor unlinks nodes, so the list
/// stays owned by the caller.
pub fn gslist_iter(list: *mut GSList) -> impl Iterator<Item = *mut c_void> {
    let mut cur = list;
    std::iter::from_fn(move || {
        let node = unsafe { cur.as_ref()? };
        cur = node.next;
        Some(node.data)
    })
}

/// Collect a possibly-null `GSList`'s payloads into typed pointers.
/// Null payloads are preserved as null pointers, matching a plain walk.
pub fn gslist_collect<T>(list: *mut GSList) -> Vec<*mut T> {
    gslist_iter(list).map(|data| data as *mut T).collect()
}

/// Build a GSList (append order) from pointers.
pub fn gslist_from_iter(iter: impl Iterator<Item = *mut c_void>) -> *mut GSList {
    let mut list = GsListBuilder::default();
    for item in iter {
        list.push(item);
    }
    list.finish()
}

/// Convert a Rust String to a g_strdup'd C string.
pub unsafe fn strdup_rust(s: &str) -> *mut std::ffi::c_char {
    unsafe { strdup_bytes(s.as_bytes()) }
}

/// g_malloc'd NUL-terminated copy of `b` (one allocation, one copy).  A
/// slice with an interior NUL yields an empty string.
pub unsafe fn strdup_bytes(b: &[u8]) -> *mut std::ffi::c_char {
    let b = if b.contains(&0) { &b[..0] } else { b };
    unsafe {
        let p = g_malloc(b.len() + 1) as *mut u8;
        std::ptr::copy_nonoverlapping(b.as_ptr(), p, b.len());
        *p.add(b.len()) = 0;
        p as *mut std::ffi::c_char
    }
}
