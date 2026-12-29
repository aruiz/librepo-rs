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

//! Loads the library and declares its functions.

#![allow(clippy::too_many_arguments, clippy::missing_safety_doc)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::types::*;

struct Library(*mut c_void);

unsafe impl Send for Library {}
unsafe impl Sync for Library {}

impl Library {
    fn open(path: &Path) -> Library {
        let name = CString::new(path.to_str().unwrap()).unwrap();
        let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            let why = unsafe { CStr::from_ptr(libc::dlerror()) };
            panic!("cannot load {}: {}", path.display(), why.to_string_lossy());
        }
        Library(handle)
    }

    /// Looks in the library and in those it depends on.
    fn find(&self, name: &str) -> Option<usize> {
        let name = CString::new(name).unwrap();
        let address = unsafe { libc::dlsym(self.0, name.as_ptr()) };
        (!address.is_null()).then_some(address as usize)
    }
}

fn library() -> &'static Library {
    static LIBRARY: OnceLock<Library> = OnceLock::new();
    LIBRARY.get_or_init(|| {
        if let Some(path) = std::env::var_os("LIBREPO_SO").filter(|path| !path.is_empty()) {
            return Library::open(Path::new(&path));
        }
        // The library of the same build, linked the way the installed one is.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("librepo.so");
        link_archive(&build_archive(), &path);
        Library::open(&path)
    })
}

/// Has cargo build librepo.a, or find the one it built for the tests, and
/// tell where it is.  That depends on the version of cargo.
fn build_archive() -> PathBuf {
    let target_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap();
    let mut cargo = Command::new(env!("CARGO"));
    cargo
        .args(["build", "--lib", "--message-format=json-render-diagnostics", "--manifest-path"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .arg("--target-dir")
        .arg(target_dir);
    if !cfg!(debug_assertions) {
        cargo.arg("--release");
    }
    if cfg!(feature = "rpm") {
        cargo.args(["--features", "rpm"]);
    }
    let output = cargo.output().expect("cannot run cargo");
    let messages = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "cannot build librepo.a: {errors}");
    let archive = messages.split('"').find(|part| part.ends_with("/librepo.a"));
    archive.expect("cargo built no librepo.a").into()
}

fn link_archive(archive: &Path, output: &Path) {
    let output = Command::new(std::env::var_os("CC").unwrap_or("cc".into()))
        .args(["-shared", "-Wl,-soname,librepo.so.0", "-Wl,-S", "-o"])
        .arg(output)
        .arg("-Wl,--whole-archive")
        .arg(archive)
        .arg("-Wl,--no-whole-archive")
        .args(pkg_config("--libs"))
        .args(cfg!(feature = "rpm").then_some("-lrpmio"))
        .args(["-Wl,-l:libcurl.so.4", "-lpthread", "-ldl", "-lm"])
        .output()
        .expect("cannot run the C compiler");
    assert!(
        output.status.success(),
        "cannot link {}: {}",
        archive.display(),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The flags to build against GLib.
pub fn pkg_config(what: &str) -> Vec<String> {
    let output = Command::new("pkg-config")
        .args([what, "glib-2.0", "gio-2.0"])
        .output()
        .expect("cannot run pkg-config");
    assert!(output.status.success(), "pkg-config {what} failed");
    let flags = String::from_utf8(output.stdout).unwrap();
    flags.split_whitespace().map(String::from).collect()
}

pub fn exports(name: &str) -> bool {
    library().find(name).is_some()
}

fn symbol(name: &str) -> usize {
    library()
        .find(name)
        .unwrap_or_else(|| panic!("the library doesn't export {name}"))
}

macro_rules! functions {
    ($(fn $name:ident($($arg:ident: $ty:ty),* $(,)?) $(-> $ret:ty)?;)*) => {$(
        pub unsafe fn $name($($arg: $ty),*) $(-> $ret)? {
            static ADDRESS: OnceLock<usize> = OnceLock::new();
            let address = *ADDRESS.get_or_init(|| symbol(stringify!($name)));
            let function: unsafe extern "C" fn($($ty),*) $(-> $ret)? =
                std::mem::transmute(address);
            function($($arg),*)
        }
    )*};
}

/// Each function returns the C function, to be called with what follows the
/// fixed arguments: `lr_handle_setopt()(handle, err, LRO_LOCAL, 1 as c_long)`.
macro_rules! variadic_functions {
    ($(fn $name:ident($($ty:ty),*; ...) -> $ret:ty;)*) => {$(
        pub fn $name() -> unsafe extern "C" fn($($ty),*, ...) -> $ret {
            static ADDRESS: OnceLock<usize> = OnceLock::new();
            let address = *ADDRESS.get_or_init(|| symbol(stringify!($name)));
            unsafe { std::mem::transmute(address) }
        }
    )*};
}

type Err = *mut *mut GError;

variadic_functions! {
    fn lr_handle_setopt(*mut LrHandle, Err, c_int; ...) -> gboolean;
    fn lr_handle_getinfo(*mut LrHandle, Err, c_int; ...) -> gboolean;
    fn lr_result_getinfo(*mut LrResult, Err, c_int; ...) -> gboolean;
    fn lr_yum_repoconf_setopt(*mut LrYumRepoConf, Err, c_int; ...) -> gboolean;
    fn lr_yum_repoconf_getinfo(*mut LrYumRepoConf, Err, c_int; ...) -> gboolean;
    fn lr_pathconcat(*const c_char; ...) -> *mut c_char;
}

functions! {
    fn g_free(memory: *mut c_void);
    fn g_strfreev(strings: *mut *mut c_char);
    fn g_error_free(error: *mut GError);
    fn g_quark_to_string(quark: u32) -> *const c_char;
    fn g_slist_append(list: *mut GSList, data: *mut c_void) -> *mut GSList;
    fn g_slist_free(list: *mut GSList);
    fn g_compute_checksum_for_data(
        kind: c_int, data: *const u8, length: usize,
    ) -> *mut c_char;

    fn lr_malloc0(len: usize) -> *mut c_void;
    fn lr_free(memory: *mut c_void);
    fn lr_gettmpfile() -> c_int;
    fn lr_gettmpdir() -> *mut c_char;
    fn lr_remove_dir(path: *const c_char) -> c_int;
    fn lr_url_without_path(url: *const c_char) -> *mut c_char;
    fn lr_strv_dup(strings: *mut *mut c_char) -> *mut *mut c_char;
    fn lr_is_local_path(path: *const c_char) -> gboolean;
    fn lr_prepend_url_protocol(path: *const c_char) -> *mut c_char;

    fn lr_urlvars_set(
        list: *mut GSList, name: *const c_char, value: *const c_char,
    ) -> *mut GSList;
    fn lr_urlvars_free(list: *mut GSList);
    fn lr_url_substitute(url: *const c_char, list: *mut GSList) -> *mut c_char;

    fn lr_checksum_fd(kind: c_int, fd: c_int, err: Err) -> *mut c_char;
    fn lr_checksum_fd_cmp(
        kind: c_int, fd: c_int, expected: *const c_char, caching: gboolean,
        matches: *mut gboolean, err: Err,
    ) -> gboolean;
    fn lr_checksum_fd_compare(
        kind: c_int, fd: c_int, expected: *const c_char, caching: gboolean,
        matches: *mut gboolean, calculated: *mut *mut c_char, err: Err,
    ) -> gboolean;
    fn lr_checksum_clear_cache(fd: c_int);
    fn lr_checksum_ctx_new(kind: c_int, err: Err) -> *mut LrChecksumCtx;
    fn lr_checksum_ctx_update(
        ctx: *mut LrChecksumCtx, data: *const c_void, len: usize,
    ) -> gboolean;
    fn lr_checksum_ctx_update_fd(
        ctx: *mut LrChecksumCtx, fd: c_int, len: i64, err: Err,
    ) -> gboolean;
    fn lr_checksum_ctx_final(ctx: *mut LrChecksumCtx, err: Err) -> *mut c_char;
    fn lr_checksum_ctx_free(ctx: *mut LrChecksumCtx);

    fn lr_handle_init() -> *mut LrHandle;
    fn lr_handle_free(handle: *mut LrHandle);
    fn lr_handle_perform(handle: *mut LrHandle, result: *mut LrResult, err: Err) -> gboolean;
    fn lr_handle_prepare_internal_mirrorlist(
        handle: *mut LrHandle, fastest: gboolean, err: Err,
    ) -> gboolean;
    fn lr_result_init() -> *mut LrResult;
    fn lr_result_free(result: *mut LrResult);

    fn lr_lrmirrorlist_append_url(
        list: *mut GSList, url: *const c_char, vars: *mut GSList,
    ) -> *mut GSList;
    fn lr_lrmirrorlist_append_mirrorlist(
        list: *mut GSList, mirrorlist: *mut LrMirrorlist, vars: *mut GSList,
    ) -> *mut GSList;
    fn lr_lrmirrorlist_append_metalink(
        list: *mut GSList, metalink: *mut LrMetalink, suffix: *const c_char, vars: *mut GSList,
    ) -> *mut GSList;
    fn lr_lrmirrorlist_append_lrmirrorlist(
        list: *mut GSList, other: *mut GSList,
    ) -> *mut GSList;
    fn lr_lrmirrorlist_nth(list: *mut GSList, nth: c_uint) -> *mut LrInternalMirror;
    fn lr_lrmirrorlist_nth_url(list: *mut GSList, nth: c_uint) -> *mut c_char;
    fn lr_lrmirrorlist_free(list: *mut GSList);

    fn lr_metalink_init() -> *mut LrMetalink;
    fn lr_metalink_parse_file(
        metalink: *mut LrMetalink, fd: c_int, filename: *const c_char,
        warning: LrXmlParserWarningCb, data: *mut c_void, err: Err,
    ) -> gboolean;
    fn lr_metalink_free(metalink: *mut LrMetalink);

    fn lr_mirrorlist_init() -> *mut LrMirrorlist;
    fn lr_mirrorlist_parse_file(mirrorlist: *mut LrMirrorlist, fd: c_int, err: Err) -> gboolean;
    fn lr_mirrorlist_free(mirrorlist: *mut LrMirrorlist);

    fn lr_yum_repoconfs_init() -> *mut LrYumRepoConfs;
    fn lr_yum_repoconfs_free(confs: *mut LrYumRepoConfs);
    fn lr_yum_repoconfs_get_list(confs: *mut LrYumRepoConfs, err: Err) -> *mut GSList;
    fn lr_yum_repoconfs_add_empty_conf(
        confs: *mut LrYumRepoConfs, filename: *const c_char, ids: *const *const c_char, err: Err,
    ) -> gboolean;
    fn lr_yum_repoconfs_parse(
        confs: *mut LrYumRepoConfs, filename: *const c_char, err: Err,
    ) -> gboolean;
    fn lr_yum_repoconfs_save(confs: *mut LrYumRepoConfs, err: Err) -> gboolean;

    fn lr_yum_repomd_init() -> *mut LrYumRepoMd;
    fn lr_yum_repomd_parse_file(
        repomd: *mut LrYumRepoMd, fd: c_int, warning: LrXmlParserWarningCb, data: *mut c_void,
        err: Err,
    ) -> gboolean;
    fn lr_yum_repomd_free(repomd: *mut LrYumRepoMd);
    fn lr_yum_repomd_get_record(
        repomd: *mut LrYumRepoMd, kind: *const c_char,
    ) -> *mut LrYumRepoMdRecord;

    fn lr_downloadtarget_new(
        handle: *mut LrHandle, path: *const c_char, baseurl: *const c_char, fd: c_int,
        filename: *const c_char, checksums: *mut GSList, expectedsize: i64, resume: gboolean,
        progress: LrProgressCb, cbdata: *mut c_void, end: LrEndCb,
        mirror_failure: LrMirrorFailureCb, userdata: *mut c_void, byterangestart: i64,
        byterangeend: i64, range: *mut c_char, no_cache: gboolean, is_zchunk: gboolean,
    ) -> *mut LrDownloadTarget;
    fn lr_downloadtarget_free(target: *mut LrDownloadTarget);
    fn lr_downloadtargetchecksum_new(
        kind: c_int, value: *const c_char,
    ) -> *mut LrDownloadTargetChecksum;
    fn lr_download(targets: *mut GSList, failfast: gboolean, err: Err) -> gboolean;

    fn lr_packagetarget_new(
        handle: *mut LrHandle, relative_url: *const c_char, dest: *const c_char,
        checksum_type: c_int, checksum: *const c_char, expectedsize: i64,
        base_url: *const c_char, resume: gboolean, progress: LrProgressCb, cbdata: *mut c_void,
        err: Err,
    ) -> *mut LrPackageTarget;
    fn lr_packagetarget_new_v3(
        handle: *mut LrHandle, relative_url: *const c_char, dest: *const c_char,
        checksum_type: c_int, checksum: *const c_char, expectedsize: i64,
        base_url: *const c_char, resume: gboolean, progress: LrProgressCb, cbdata: *mut c_void,
        end: LrEndCb, mirror_failure: LrMirrorFailureCb, byterangestart: i64, byterangeend: i64,
        err: Err,
    ) -> *mut LrPackageTarget;
    fn lr_packagetarget_free(target: *mut LrPackageTarget);
    fn lr_download_packages(targets: *mut GSList, flags: c_int, err: Err) -> gboolean;

    fn lr_gpg_check_signature(
        signature: *const c_char, data: *const c_char, home: *const c_char, err: Err,
    ) -> gboolean;
    fn lr_gpg_import_key(file: *const c_char, home: *const c_char, err: Err) -> gboolean;
    fn lr_gpg_import_key_from_fd(fd: c_int, home: *const c_char, err: Err) -> gboolean;
    fn lr_gpg_import_key_from_memory(
        key: *const c_char, len: usize, home: *const c_char, err: Err,
    ) -> gboolean;
    fn lr_gpg_list_keys(export: gboolean, home: *const c_char, err: Err) -> *mut LrGpgKey;
    fn lr_gpg_keys_free(keys: *mut LrGpgKey);
    fn lr_gpg_key_get_next(key: *const LrGpgKey) -> *const LrGpgKey;
    fn lr_gpg_key_get_userids(key: *const LrGpgKey) -> *const *mut c_char;
    fn lr_gpg_key_get_raw_key(key: *const LrGpgKey) -> *const c_char;
    fn lr_gpg_key_get_subkeys(key: *const LrGpgKey) -> *const LrGpgSubkey;
    fn lr_gpg_subkey_get_next(subkey: *const LrGpgSubkey) -> *const LrGpgSubkey;
    fn lr_gpg_subkey_get_id(subkey: *const LrGpgSubkey) -> *const c_char;
    fn lr_gpg_subkey_get_fingerprint(subkey: *const LrGpgSubkey) -> *const c_char;
    fn lr_gpg_subkey_get_timestamp(subkey: *const LrGpgSubkey) -> c_long;
    fn lr_gpg_subkey_get_can_sign(subkey: *const LrGpgSubkey) -> gboolean;
}
