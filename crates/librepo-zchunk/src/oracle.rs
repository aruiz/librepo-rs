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

//! The system libzck, loaded at test time when installed, as the reference
//! the tests compare against.  Tests skip the comparison without it.

// The symbol types come from the `Api` fields the macro fills in.
#![allow(clippy::missing_transmute_annotations)]

use std::ffi::{c_char, c_int, c_void, CStr};
use std::fs::File;
use std::os::unix::io::AsRawFd as _;

type Ctx = *mut c_void;
type Chunk = *mut c_void;
type Range = *mut c_void;

#[allow(non_snake_case)]
struct Api {
    zck_create: unsafe extern "C" fn() -> Ctx,
    zck_init_read: unsafe extern "C" fn(Ctx, c_int) -> bool,
    zck_free: unsafe extern "C" fn(*mut Ctx),
    zck_set_log_level: unsafe extern "C" fn(c_int),
    zck_get_chunk_count: unsafe extern "C" fn(Ctx) -> isize,
    zck_get_first_chunk: unsafe extern "C" fn(Ctx) -> Chunk,
    zck_get_next_chunk: unsafe extern "C" fn(Chunk) -> Chunk,
    zck_get_chunk_comp_size: unsafe extern "C" fn(Chunk) -> isize,
    zck_get_chunk_size: unsafe extern "C" fn(Chunk) -> isize,
    zck_get_chunk_valid: unsafe extern "C" fn(Chunk) -> c_int,
    zck_get_header_length: unsafe extern "C" fn(Ctx) -> isize,
    zck_find_valid_chunks: unsafe extern "C" fn(Ctx) -> c_int,
    zck_reset_failed_chunks: unsafe extern "C" fn(Ctx),
    zck_get_missing_range: unsafe extern "C" fn(Ctx, c_int) -> Range,
    zck_get_range_char: unsafe extern "C" fn(Ctx, Range) -> *mut c_char,
    zck_get_range_count: unsafe extern "C" fn(Range) -> c_int,
    zck_range_free: unsafe extern "C" fn(*mut Range),
    zck_copy_chunks: unsafe extern "C" fn(Ctx, Ctx) -> bool,
}

pub struct Libzck {
    api: Api,
}

macro_rules! sym {
    ($lib:expr, $name:ident) => {{
        let name = concat!(stringify!($name), "\0");
        let p = unsafe { libc::dlsym($lib, name.as_ptr() as *const c_char) };
        if p.is_null() {
            return None;
        }
        unsafe { std::mem::transmute::<*mut c_void, _>(p) }
    }};
}

impl Libzck {
    /// `None` (and a note on stderr) when libzck is not installed.
    pub fn load() -> Option<Libzck> {
        let lib = unsafe { libc::dlopen(c"libzck.so.1".as_ptr(), libc::RTLD_NOW) };
        if lib.is_null() {
            eprintln!("libzck.so.1 not found: skipping the libzck comparison");
            return None;
        }
        let api = Api {
            zck_create: sym!(lib, zck_create),
            zck_init_read: sym!(lib, zck_init_read),
            zck_free: sym!(lib, zck_free),
            zck_set_log_level: sym!(lib, zck_set_log_level),
            zck_get_chunk_count: sym!(lib, zck_get_chunk_count),
            zck_get_first_chunk: sym!(lib, zck_get_first_chunk),
            zck_get_next_chunk: sym!(lib, zck_get_next_chunk),
            zck_get_chunk_comp_size: sym!(lib, zck_get_chunk_comp_size),
            zck_get_chunk_size: sym!(lib, zck_get_chunk_size),
            zck_get_chunk_valid: sym!(lib, zck_get_chunk_valid),
            zck_get_header_length: sym!(lib, zck_get_header_length),
            zck_find_valid_chunks: sym!(lib, zck_find_valid_chunks),
            zck_reset_failed_chunks: sym!(lib, zck_reset_failed_chunks),
            zck_get_missing_range: sym!(lib, zck_get_missing_range),
            zck_get_range_char: sym!(lib, zck_get_range_char),
            zck_get_range_count: sym!(lib, zck_get_range_count),
            zck_range_free: sym!(lib, zck_range_free),
            zck_copy_chunks: sym!(lib, zck_copy_chunks),
        };
        // ZCK_LOG_NONE: keep expected failures off the test output.
        unsafe { (api.zck_set_log_level)(4) };
        Some(Libzck { api })
    }

    /// Open `file`, which must be positioned at offset 0.
    pub fn read<'a>(&'a self, file: &'a File) -> Option<Reader<'a>> {
        let a = &self.api;
        let mut ctx = unsafe { (a.zck_create)() };
        if !unsafe { (a.zck_init_read)(ctx, file.as_raw_fd()) } {
            unsafe { (a.zck_free)(&mut ctx) };
            return None;
        }
        Some(Reader { lib: self, ctx })
    }
}

pub struct Reader<'a> {
    lib: &'a Libzck,
    ctx: Ctx,
}

impl Reader<'_> {
    fn api(&self) -> &Api {
        &self.lib.api
    }

    /// (compressed length, length, validity) of every chunk.
    pub fn chunks(&self) -> Vec<(u64, u64, i8)> {
        let a = self.api();
        let mut out = Vec::new();
        let mut chunk = unsafe { (a.zck_get_first_chunk)(self.ctx) };
        while !chunk.is_null() {
            unsafe {
                out.push((
                    (a.zck_get_chunk_comp_size)(chunk) as u64,
                    (a.zck_get_chunk_size)(chunk) as u64,
                    (a.zck_get_chunk_valid)(chunk) as i8,
                ));
                chunk = (a.zck_get_next_chunk)(chunk);
            }
        }
        assert_eq!(out.len() as isize, unsafe { (a.zck_get_chunk_count)(self.ctx) });
        out
    }

    pub fn header_length(&self) -> u64 {
        unsafe { (self.api().zck_get_header_length)(self.ctx) as u64 }
    }

    pub fn find_valid_chunks(&self) -> i32 {
        unsafe { (self.api().zck_find_valid_chunks)(self.ctx) }
    }

    pub fn reset_failed_chunks(&self) {
        unsafe { (self.api().zck_reset_failed_chunks)(self.ctx) }
    }

    /// The `Range` header value and range count for the missing chunks.
    pub fn missing_range(&self, max_ranges: i32) -> (String, i32) {
        let a = self.api();
        unsafe {
            let mut range = (a.zck_get_missing_range)(self.ctx, max_ranges);
            assert!(!range.is_null());
            let s = (a.zck_get_range_char)(self.ctx, range);
            let value = CStr::from_ptr(s).to_string_lossy().into_owned();
            libc::free(s as *mut c_void);
            let count = (a.zck_get_range_count)(range);
            (a.zck_range_free)(&mut range);
            (value, count)
        }
    }

    /// Copy the chunks `src` has too.
    pub fn copy_chunks_from(&self, src: &Reader<'_>) -> bool {
        unsafe { (self.api().zck_copy_chunks)(src.ctx, self.ctx) }
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        unsafe { (self.api().zck_free)(&mut self.ctx) };
    }
}
