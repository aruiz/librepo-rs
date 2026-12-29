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

//! `lr_strerror` + quark functions (rcodes.h).

use std::ffi::{c_char, CString};
use std::sync::OnceLock;

use librepo_core::rcodes;

use crate::glib_ffi::{self, GQuark};

/// Describe an `LrRc`.
#[no_mangle]
pub extern "C" fn lr_strerror(rc: i32) -> *const c_char {
    let s = rcodes::strerror(rc);
    crate::error::static_cstr(s)
}

// Quark functions, one per error domain (rcodes.h).
macro_rules! quark_fn {
    ($fname:ident, $name:expr) => {
        #[no_mangle]
        pub extern "C" fn $fname() -> GQuark {
            static QUARK: OnceLock<GQuark> = OnceLock::new();
            *QUARK.get_or_init(|| {
                let name = CString::new($name).expect("error domain contains a NUL");
                // GLib keeps its own copy; it does not borrow from the loaded DSO.
                unsafe { glib_ffi::g_quark_from_string(name.as_ptr()) }
            })
        }
    };
}

quark_fn!(lr_checksum_error_quark, rcodes::quarks::CHECKSUM);
quark_fn!(lr_downloader_error_quark, rcodes::quarks::DOWNLOADER);
quark_fn!(lr_fastestmirror_error_quark, rcodes::quarks::FASTESTMIRROR);
quark_fn!(lr_gpg_error_quark, rcodes::quarks::GPG);
quark_fn!(lr_handle_error_quark, rcodes::quarks::HANDLE);
quark_fn!(lr_metalink_error_quark, rcodes::quarks::METALINK);
quark_fn!(lr_mirrorlist_error_quark, rcodes::quarks::MIRRORLIST);
quark_fn!(lr_package_downloader_error_quark, rcodes::quarks::PACKAGE_DOWNLOADER);
quark_fn!(lr_repoconf_error_quark, rcodes::quarks::REPOCONF);
quark_fn!(lr_repomd_error_quark, rcodes::quarks::REPOMD);
quark_fn!(lr_repoutil_yum_error_quark, rcodes::quarks::REPOUTIL_YUM);
quark_fn!(lr_result_error_quark, rcodes::quarks::RESULT);
quark_fn!(lr_xml_parser_error_quark, rcodes::quarks::XML_PARSER);
quark_fn!(lr_yum_error_quark, rcodes::quarks::YUM);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_quarks_match_glib_domains() {
        let expected = unsafe { glib_ffi::g_quark_from_string(c"lr_handle_error".as_ptr()) };
        assert_eq!(lr_handle_error_quark(), expected);
        assert_eq!(lr_handle_error_quark(), expected);
        assert_ne!(lr_checksum_error_quark(), expected);
    }
}
