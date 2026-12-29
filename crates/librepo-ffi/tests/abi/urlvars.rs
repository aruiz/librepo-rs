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

//! Variables in URLs.

use crate::support::*;
use crate::sys::*;

#[test]
fn set_replace_and_remove() {
    let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
    let mut vars = UrlVars::new(&[("arch", "riscv64"), ("branch", "9")]);
    unsafe {
        assert_eq!(url_vars(vars.0), [pair("arch", "riscv64"), pair("branch", "9")]);
        vars.set("arch", Some("s390x"));
        assert_eq!(url_vars(vars.0), [pair("arch", "s390x"), pair("branch", "9")]);
        vars.set("arch", None);
        assert_eq!(url_vars(vars.0), [pair("branch", "9")]);
        vars.set("unknown", None);
        assert_eq!(url_vars(vars.0), [pair("branch", "9")]);
        vars.set("branch", None);
        assert!(vars.0.is_null());
    }
}

#[test]
fn substitute() {
    let vars = UrlVars::new(&[
        ("os", "linux"),
        ("osver", "45"),
        ("arch", "riscv64"),
        ("sub_dir", "extra"),
        ("none", ""),
    ]);
    let cases = [
        ("", ""),
        ("http://host.test/plain", "http://host.test/plain"),
        ("http://$os.test/$arch", "http://linux.test/riscv64"),
        ("http://${os}.test/${arch}/", "http://linux.test/riscv64/"),
        // The longest name counts.
        ("$osver", "45"),
        ("$osversion", "$osversion"),
        ("${osversion}", "${osversion}"),
        ("${os}version", "linuxversion"),
        ("$os-ver", "linux-ver"),
        ("$sub_dir/x", "extra/x"),
        ("[$none]", "[]"),
        // Side by side.
        ("$os$osver$arch", "linux45riscv64"),
        ("${os}${osver}$arch", "linux45riscv64"),
        // What can't be replaced stays, and doesn't stop what follows.
        ("$what/$os", "$what/linux"),
        ("${what}/$os", "${what}/linux"),
        ("${os/$arch", "${os/riscv64"),
        ("$/$os", "$/linux"),
        ("${}$os", "${}linux"),
        ("$$os", "$linux"),
        ("$os$", "linux$"),
        ("${os", "${os"),
    ];
    for (url, expected) in cases {
        let result = unsafe { take_text(lr_url_substitute(c(url).as_ptr(), vars.0)) };
        assert_eq!(result.as_deref(), Some(expected), "{url}");
    }
    let unchanged = unsafe { lr_url_substitute(c("$os/${arch}").as_ptr(), std::ptr::null_mut()) };
    assert_eq!(unsafe { take_text(unchanged) }.unwrap(), "$os/${arch}", "without variables");
}
