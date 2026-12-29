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

//! Link against the system libcurl without requiring curl-devel.
//!
//! The runtime DSO (libcurl.so.4) is always present on the system, but the
//! unversioned `libcurl.so` symlink only comes with the -devel package.
//! If the dev symlink is missing we create one inside OUT_DIR and add it
//! to the link search path.

use std::path::{Path, PathBuf};

fn find_libcurl() -> Option<PathBuf> {
    // 1) dev symlink already present?
    for dir in ["/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib"] {
        let p = Path::new(dir).join("libcurl.so");
        if p.exists() {
            return None; // no shim needed
        }
    }
    // 2) runtime DSO
    for name in ["libcurl.so.4", "libcurl.so"] {
        for dir in ["/usr/lib64", "/usr/lib/x86_64-linux-gnu", "/usr/lib"] {
            let p = Path::new(dir).join(name);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

fn main() {
    match find_libcurl() {
        None => {
            println!("cargo:rustc-link-lib=dylib=curl");
        }
        Some(target) => {
            let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
            let link_dir = out_dir.join("link");
            std::fs::create_dir_all(&link_dir).expect("create link dir");
            let shim = link_dir.join("libcurl.so");
            if !shim.exists() {
                std::os::unix::fs::symlink(&target, &shim).expect("symlink libcurl.so");
            }
            println!("cargo:rustc-link-search=native={}", link_dir.display());
            println!("cargo:rustc-link-lib=dylib=curl");
        }
    }
    if std::env::var_os("CARGO_FEATURE_RPM").is_some() {
        link_rpmio();
    }
    println!("cargo:rerun-if-changed=build.rs");
}

/// rpm's pkg-config file also has librpm, which isn't needed.
fn link_rpmio() {
    let out = std::process::Command::new("pkg-config")
        .args(["--libs-only-L", "rpm"])
        .output()
        .expect("pkg-config not found");
    assert!(out.status.success(), "pkg-config failed for rpm");
    for flag in String::from_utf8_lossy(&out.stdout).split_whitespace() {
        if let Some(dir) = flag.strip_prefix("-L") {
            println!("cargo:rustc-link-search=native={dir}");
        }
    }
    println!("cargo:rustc-link-lib=dylib=rpmio");
}
