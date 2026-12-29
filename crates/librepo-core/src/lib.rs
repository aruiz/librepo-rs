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

//! librepo-core: pure Rust implementation of the librepo download engine.
//!
//! This crate contains all logic (parsing, download state machines, mirror
//! failover, checksums) and is free of GLib types.  The `librepo-ffi` crate
//! wraps it into the C ABI (GLib flavored) expected by librepo consumers.

pub mod checksum;
pub mod curl;
pub mod downloader;
pub mod fastestmirror;
pub mod gpg;
pub mod handle;
pub mod lrmirrorlist;
pub mod metalink;
pub mod mirrorlist;
pub mod rcodes;
pub mod repoconf;
pub mod repomd;
pub mod url_substitution;
pub mod util;
pub mod xmlparser;
pub mod yum;
mod zck;

#[cfg(test)]
mod testhttp;

/// The API version, as in version.h.
pub const VERSION: &str = "1.22.1";
