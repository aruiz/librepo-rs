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

//! librepo-ffi: C ABI (GLib-flavored) wrapper around librepo-core, API/ABI
//! compatible with librepo.
//!
//! Variadic entry points (lr_handle_setopt, lr_handle_getinfo,
//! lr_result_getinfo, lr_yum_repoconf_getinfo/setopt, lr_pathconcat) are
//! implemented in shim.c (compiled and linked in via the cc build script)
//! because defining variadic C functions from Rust is still unstable.
//! The shim forwards to the typed `rust_lr_*` exports of this crate.

pub mod downloader_ffi;
pub mod api;
pub mod error;
pub mod glib_ffi;
pub mod handle_ffi;
pub mod misc_ffi;
pub mod parsers_ffi;
pub mod raw;
pub mod rcodes_ffi;
pub mod targets;
pub mod util_ffi;

use std::sync::Once;

pub static LIBREPO_INIT: Once = Once::new();

// ---------------------------------------------------------------------------
// Keep the C shim (shim.c) alive in the library: referencing one symbol
// from the shim object pulls the whole archive member (all variadic
// entry points) into the link.
// ---------------------------------------------------------------------------

extern "C" {
    fn rust_shim_anchor();
}

#[used]
pub static KEEP_SHIM: unsafe extern "C" fn() = rust_shim_anchor;
