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

//! Tests of the C library `librepo.so`, through its C ABI.
//!
//! The library is loaded at run time, and everything it takes and returns
//! is declared here again, in `sys` and `types`.

mod checksum;
mod download;
mod gpg;
mod handle;
mod header;
mod internal_mirrors;
mod metalink;
mod mirrorlist;
mod packages;
mod repoconf;
mod repomd;
mod repository;
mod server;
mod support;
mod sys;
mod types;
mod urlvars;
mod util;
