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

//! The enums of [`crate::api`] as they come from C: plain integers, under
//! the same names so that librepo.h shows the enum.

#![allow(non_camel_case_types)]

pub type LrChecksumType = std::ffi::c_int;
pub type LrTransferStatus = std::ffi::c_int;
pub type LrFastestMirrorStages = std::ffi::c_int;
pub type LrXmlParserWarningType = std::ffi::c_int;
pub type LrPackageDownloadFlag = std::ffi::c_int;
pub type LrPackageCheckFlag = std::ffi::c_int;
pub type LrRc = std::ffi::c_int;
