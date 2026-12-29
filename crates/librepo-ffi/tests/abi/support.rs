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

//! Conversions between Rust and the C types, and errors.

use std::ffi::{c_char, c_int, c_long, c_void, CStr, CString};
use std::fs::File;
use std::io::{Seek, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr::null_mut;

use crate::sys::*;
use crate::types::*;

/// A `GError`, copied.
#[derive(Debug)]
pub struct Error {
    pub domain: String,
    pub code: c_int,
    pub message: String,
}

unsafe fn take_error(error: *mut GError) -> Option<Error> {
    let e = error.as_ref()?;
    let copy = Error {
        domain: text(g_quark_to_string(e.domain)).unwrap_or_default(),
        code: e.code,
        message: text(e.message).unwrap_or_default(),
    };
    g_error_free(error);
    Some(copy)
}

/// Calls a function that returns a `gboolean` and takes a `GError **`, and
/// checks that the two agree.
#[track_caller]
pub fn attempt(call: impl FnOnce(*mut *mut GError) -> gboolean) -> Result<(), Error> {
    let mut error = null_mut();
    let ok = call(&mut error) != FALSE;
    match unsafe { take_error(error) } {
        None if ok => Ok(()),
        Some(error) if !ok => Err(error),
        None => panic!("the call failed without setting the error"),
        Some(error) => panic!("the call succeeded, but set the error: {error:?}"),
    }
}

/// The same for a function that returns a pointer; NULL is no failure.
#[track_caller]
pub fn attempt_ptr<T>(call: impl FnOnce(*mut *mut GError) -> *mut T) -> Result<*mut T, Error> {
    let mut error = null_mut();
    let result = call(&mut error);
    match unsafe { take_error(error) } {
        None => Ok(result),
        Some(error) if result.is_null() => Err(error),
        Some(error) => panic!("the call returned a value and the error {error:?}"),
    }
}

#[track_caller]
pub fn assert_error<T>(result: Result<T, Error>, domain: &str, code: c_int, case: &str) {
    let error = result.err().unwrap_or_else(|| panic!("{case}: no error"));
    assert_eq!((error.domain.as_str(), error.code), (domain, code), "{case}: {error:?}");
    assert!(!error.message.is_empty(), "{case}: the error has no message");
}

pub fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

pub fn c_path(path: &Path) -> CString {
    c(path.to_str().unwrap())
}

pub fn file_url(path: &Path) -> String {
    format!("file://{}", path.display())
}

/// An optional string to pass to C.
pub struct OptStr(Option<CString>);

impl OptStr {
    pub fn new(s: Option<&str>) -> OptStr {
        OptStr(s.map(c))
    }

    pub fn as_ptr(&self) -> *const c_char {
        self.0.as_ref().map_or(std::ptr::null(), |s| s.as_ptr())
    }
}

/// A copy of a string that belongs to the library.
pub unsafe fn text(s: *const c_char) -> Option<String> {
    (!s.is_null()).then(|| CStr::from_ptr(s).to_str().unwrap().to_string())
}

/// A copy of a string that is ours to free.
pub unsafe fn take_text(s: *mut c_char) -> Option<String> {
    let copy = text(s);
    g_free(s.cast());
    copy
}

/// A NULL-terminated array of strings to pass to C.
pub struct Strv {
    _strings: Vec<CString>,
    pointers: Vec<*const c_char>,
}

impl Strv {
    pub fn new(strings: &[&str]) -> Strv {
        let strings: Vec<CString> = strings.iter().map(|s| c(s)).collect();
        let mut pointers: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
        pointers.push(std::ptr::null());
        Strv { _strings: strings, pointers }
    }

    pub fn as_ptr(&self) -> *const *const c_char {
        self.pointers.as_ptr()
    }
}

pub unsafe fn strings(array: *const *mut c_char) -> Option<Vec<String>> {
    if array.is_null() {
        return None;
    }
    Some((0..).map_while(|i| text(*array.add(i))).collect())
}

pub unsafe fn take_strings(array: *mut *mut c_char) -> Option<Vec<String>> {
    let copy = strings(array);
    g_strfreev(array);
    copy
}

/// The elements of a list.
pub unsafe fn items<'a, T>(list: *mut GSList) -> Vec<&'a T> {
    let mut items = Vec::new();
    let mut node = list;
    while let Some(n) = node.as_ref() {
        items.push(n.data.cast::<T>().as_ref().expect("the list has a NULL element"));
        node = n.next;
    }
    items
}

pub unsafe fn string_items(list: *mut GSList) -> Vec<String> {
    items::<c_char>(list).into_iter().map(|s| text(s).unwrap()).collect()
}

/// A list of pointers.  Doesn't own what they point to.
pub struct List(pub *mut GSList);

impl List {
    pub fn new<T>(pointers: &[*mut T]) -> List {
        let append = |list, &p: &*mut T| unsafe { g_slist_append(list, p.cast()) };
        List(pointers.iter().fold(null_mut(), append))
    }
}

impl Drop for List {
    fn drop(&mut self) {
        unsafe { g_slist_free(self.0) }
    }
}

/// Defines the owner of a C object, which frees it.
macro_rules! owner {
    ($($name:ident($ty:ty): $free:ident;)*) => {$(
        pub struct $name(pub *mut $ty);

        impl Drop for $name {
            fn drop(&mut self) {
                unsafe { $free(self.0) }
            }
        }
    )*};
}

owner! {
    Handle(LrHandle): lr_handle_free;
    LibraryResult(LrResult): lr_result_free;
    Metalink(LrMetalink): lr_metalink_free;
    Mirrorlist(LrMirrorlist): lr_mirrorlist_free;
    InternalMirrors(GSList): lr_lrmirrorlist_free;
    UrlVars(GSList): lr_urlvars_free;
    RepoConfs(LrYumRepoConfs): lr_yum_repoconfs_free;
    RepoMd(LrYumRepoMd): lr_yum_repomd_free;
    Target(LrDownloadTarget): lr_downloadtarget_free;
    PackageTarget(LrPackageTarget): lr_packagetarget_free;
    GpgKeys(LrGpgKey): lr_gpg_keys_free;
}

impl UrlVars {
    pub fn new(vars: &[(&str, &str)]) -> UrlVars {
        let mut list = UrlVars(null_mut());
        for (name, value) in vars {
            list.set(name, Some(value));
        }
        list
    }

    pub fn set(&mut self, name: &str, value: Option<&str>) {
        self.0 = unsafe { lr_urlvars_set(self.0, c(name).as_ptr(), OptStr::new(value).as_ptr()) };
    }

    /// Gives the list away.
    pub fn into_raw(mut self) -> *mut GSList {
        std::mem::replace(&mut self.0, null_mut())
    }
}

/// The names and values in a list of variables, sorted.
pub unsafe fn url_vars(list: *mut GSList) -> Vec<(String, String)> {
    let pair = |var: &LrVar| (text(var.var).unwrap(), text(var.val).unwrap());
    let mut pairs: Vec<_> = items::<LrVar>(list).into_iter().map(pair).collect();
    pairs.sort();
    pairs
}

impl Handle {
    pub fn new() -> Handle {
        let handle = unsafe { lr_handle_init() };
        assert!(!handle.is_null());
        Handle(handle)
    }

    pub fn set_long(&self, option: c_int, value: c_long) -> Result<(), Error> {
        attempt(|err| unsafe { lr_handle_setopt()(self.0, err, option, value) })
    }

    pub fn set_str(&self, option: c_int, value: Option<&str>) -> Result<(), Error> {
        let value = OptStr::new(value);
        attempt(|err| unsafe { lr_handle_setopt()(self.0, err, option, value.as_ptr()) })
    }

    pub fn set_list(&self, option: c_int, value: Option<&[&str]>) -> Result<(), Error> {
        let value = value.map(Strv::new);
        let array = value.as_ref().map_or(std::ptr::null(), Strv::as_ptr);
        attempt(|err| unsafe { lr_handle_setopt()(self.0, err, option, array) })
    }

    pub fn set_pointer(&self, option: c_int, value: *mut c_void) -> Result<(), Error> {
        attempt(|err| unsafe { lr_handle_setopt()(self.0, err, option, value) })
    }

    #[track_caller]
    fn get<T>(&self, option: c_int, mut value: T) -> T {
        let place: *mut T = &mut value;
        attempt(|err| unsafe { lr_handle_getinfo()(self.0, err, option, place) })
            .unwrap_or_else(|e| panic!("info option {option}: {e:?}"));
        value
    }

    #[track_caller]
    pub fn get_long(&self, option: c_int) -> c_long {
        self.get(option, 0)
    }

    #[track_caller]
    pub fn get_double(&self, option: c_int) -> f64 {
        self.get(option, 0.0)
    }

    #[track_caller]
    pub fn get_str(&self, option: c_int) -> Option<String> {
        unsafe { text(self.get::<*mut c_char>(option, null_mut())) }
    }

    #[track_caller]
    pub fn get_list(&self, option: c_int) -> Option<Vec<String>> {
        unsafe { take_strings(self.get(option, null_mut())) }
    }

    #[track_caller]
    pub fn get_pointer<T>(&self, option: c_int) -> *mut T {
        self.get(option, null_mut())
    }

    pub fn perform(&self, result: &LibraryResult) -> Result<(), Error> {
        attempt(|err| unsafe { lr_handle_perform(self.0, result.0, err) })
    }
}

impl LibraryResult {
    pub fn new() -> LibraryResult {
        LibraryResult(unsafe { lr_result_init() })
    }
}

/// An unnamed file with this content, at its start.
pub fn file_with(content: impl AsRef<[u8]>) -> File {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(content.as_ref()).unwrap();
    file.rewind().unwrap();
    file
}

pub const MD5: c_int = 0;
pub const SHA1: c_int = 1;
pub const SHA256: c_int = 2;
pub const SHA512: c_int = 3;

/// The checksum of `data` as GLib calculates it; `kind` is a `GChecksumType`.
pub fn glib_checksum(kind: c_int, data: &[u8]) -> String {
    unsafe { take_text(g_compute_checksum_for_data(kind, data.as_ptr(), data.len())) }.unwrap()
}

/// Bytes that look random and don't repeat.
pub fn noise(length: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (state >> 56) as u8
    };
    (0..length).map(|_| next()).collect()
}

pub const DOWNLOAD_IN_PROGRESS: &str = "user.librepo.downloadinprogress";

pub fn get_attribute(file: &File, name: &str) -> Option<String> {
    let mut value = [0u8; 256];
    let name = c(name);
    let length = unsafe {
        libc::fgetxattr(file.as_raw_fd(), name.as_ptr(), value.as_mut_ptr().cast(), value.len())
    };
    let length = usize::try_from(length).ok()?;
    Some(String::from_utf8(value[..length].to_vec()).unwrap())
}

pub fn set_attribute(file: &File, name: &str, value: &str) -> bool {
    let (name, value) = (c(name), value.as_bytes());
    let fd = file.as_raw_fd();
    0 == unsafe { libc::fsetxattr(fd, name.as_ptr(), value.as_ptr().cast(), value.len(), 0) }
}

/// Whether the file system of `file` has extended attributes.  Says so if
/// it has none.
pub fn has_attributes(file: &File) -> bool {
    let has = set_attribute(file, "user.abi-test", "1");
    if !has {
        eprintln!("skipped: the file system has no extended attributes");
    }
    has
}
