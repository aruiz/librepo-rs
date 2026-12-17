// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Build script for librepo-ffi: compiles the variadic-function C shim
//! and links the system glib.

use std::path::PathBuf;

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

    // Compile the shim
    let mut build = cc::Build::new();
    build
        .file(manifest_dir.join("shim/shim.c"))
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

    println!("cargo:rerun-if-changed=shim/shim.c");
    println!("cargo:rerun-if-changed={}/include/librepo", repo_root.display());
}
