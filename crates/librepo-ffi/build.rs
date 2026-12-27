// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Build script for librepo-ffi: compiles the variadic-function C shim
//! and links the system glib.

use std::path::{Path, PathBuf};

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();

    // glib cflags/libraries via pkg-config
    let out = std::process::Command::new("pkg-config")
        .args(["--cflags", "--libs", "glib-2.0", "gio-2.0"])
        .output()
        .expect("pkg-config not found");
    if !out.status.success() {
        eprintln!("pkg-config failed for glib-2.0/gio-2.0");
        std::process::exit(1);
    }
    let flags = String::from_utf8_lossy(&out.stdout);
    let mut include_dirs: Vec<String> = Vec::new();
    for flag in flags.split_whitespace() {
        if let Some(dir) = flag.strip_prefix("-I") {
            include_dirs.push(dir.to_string());
        } else if let Some(dir) = flag.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={}", dir);
        } else if let Some(lib) = flag.strip_prefix("-l") {
            println!("cargo:rustc-link-lib=dylib={}", lib);
        }
    }

    let include = generate_header(&manifest_dir);

    // Compile the shim, against the generated header: it won't build if
    // the two disagree.
    let mut build = cc::Build::new();
    build
        .file(manifest_dir.join("shim/shim.c"))
        .include(&include)
        .include(repo_root.join("include"))
        .flag("-std=c99")
        .flag("-Wno-cast-function-type")
        .warnings(true);
    for dir in &include_dirs {
        build.include(dir);
    }
    build.compile("lrshim");

    // The variadic shim entry points are not referenced by Rust code and
    // are not part of rustc's cdylib export list; keep them alive against
    // --gc-sections AND export them from the shared object.
    for sym in [
        "lr_pathconcat",
        "lr_handle_setopt",
        "lr_handle_getinfo",
        "lr_result_getinfo",
        "lr_yum_repoconf_getinfo",
        "lr_yum_repoconf_setopt",
    ] {
        println!("cargo:rustc-link-arg=-Wl,-u,{sym}");
        println!("cargo:rustc-link-arg=-Wl,--export-dynamic-symbol={sym}");
    }

    for path in ["build.rs", "shim", "include", "src"] {
        println!("cargo:rerun-if-changed={path}");
    }
    println!("cargo:rerun-if-changed={}/include/librepo", repo_root.display());
}

/// Functions that are exported but not part of the API.
const INTERNAL: &[&str] = &[
    "lr_checksum_ctx_final",
    "lr_checksum_ctx_free",
    "lr_checksum_ctx_new",
    "lr_checksum_ctx_update",
    "lr_checksum_ctx_update_fd",
    "lr_checksum_fd_compare_digest",
    "lr_detect_protocol",
    "lr_handle_prepare_internal_mirrorlist",
    "lr_interrupt",
    "lr_lrmirrorlist_append_lrmirrorlist",
    "lr_lrmirrorlist_append_metalink",
    "lr_lrmirrorlist_append_mirrorlist",
    "lr_lrmirrorlist_append_url",
    "lr_lrmirrorlist_free",
    "lr_lrmirrorlist_nth",
    "lr_lrmirrorlist_nth_url",
];

/// Write librepo.h from the Rust sources.  Returns the include directory.
fn generate_header(crate_dir: &Path) -> PathBuf {
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("include");
    let mut config = cbindgen::Config {
        language: cbindgen::Language::C,
        style: cbindgen::Style::Type,
        cpp_compat: true,
        no_includes: true,
        usize_is_size_t: true,
        documentation_style: cbindgen::DocumentationStyle::Doxy,
        header: Some(read(crate_dir, "include/head.h")),
        trailer: Some(read(crate_dir, "include/tail.h")),
        ..Default::default()
    };
    // Enums no signature mentions: they are values of options.
    config.export.include = [
        "LrAuth", "LrCbReturnCode", "LrChecks", "LrHandleInfoOption", "LrHandleOption",
        "LrIpResolveType", "LrProxyType", "LrRepotype", "LrResultInfoOption", "LrVar",
        "LrMetalinkAlternate", "LrMetalinkHash", "LrMetalinkUrl", "LrYumDistroTag",
        "LrYumRepoConfOption", "LrYumRepoPath", "LrFastestMirror", "LrHandleMirrorFailureCb",
        "LrFastestMirrorCb",
    ]
    .map(String::from)
    .to_vec();
    config.export.exclude = INTERNAL.iter().map(|s| s.to_string()).collect();
    // Rust names of types the head declares.
    for (rust, c) in [
        ("LrResultState", "LrResult"),
        ("LrYumRepoConfsState", "LrYumRepoConfs"),
        ("LrYumRepoConfState", "LrYumRepoConf"),
    ] {
        config.export.rename.insert(rust.into(), c.into());
    }
    for opaque in [
        "LrHandle", "LrResultState", "LrYumRepoConfsState", "LrYumRepoConfState", "LrGpgKey",
        "LrGpgSubkey", "LrCurlHandle",
    ] {
        config.export.exclude.push(opaque.into());
    }
    let mut sources = Vec::new();
    // Not glib_ffi.rs and raw.rs: their names are those of C types.
    for file in [
        "api", "targets", "handle_ffi", "downloader_ffi", "parsers_ffi", "misc_ffi", "rcodes_ffi",
        "util_ffi",
    ] {
        let file = format!("src/{file}.rs");
        // What the shim calls.
        for part in read(crate_dir, &file).split("fn rust_lr_").skip(1) {
            let name = part.split(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap();
            config.export.exclude.push(format!("rust_lr_{name}"));
        }
        sources.push(crate_dir.join(file));
    }
    let mut builder = cbindgen::Builder::new().with_config(config);
    for file in sources {
        builder = builder.with_src(file);
    }
    let header = builder.generate().expect("cannot generate librepo.h");
    header.write_to_file(out.join("librepo/librepo.h"));
    // meson installs it.
    println!("cargo:rerun-if-env-changed=LIBREPO_HEADER_DIR");
    if let Some(dir) = std::env::var_os("LIBREPO_HEADER_DIR") {
        let copy = PathBuf::from(dir).join("librepo/librepo.h");
        header.write_to_file(&copy);
        println!("cargo:rerun-if-changed={}", copy.display());
    }
    out
}

fn read(dir: &Path, name: &str) -> String {
    std::fs::read_to_string(dir.join(name)).unwrap()
}
