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

//! The options of a handle.

use std::ffi::{c_char, c_int, c_long, c_void};
use std::os::fd::AsRawFd;
use std::ptr::null_mut;

use crate::server::{Reply, Request, Server};
use crate::support::*;
use crate::sys::*;
use crate::types::*;

const DOMAIN: &str = "lr_handle_error";

/// String options, with what reads them back if anything does.
const STRINGS: [(c_int, Option<c_int>, &str); 22] = [
    (LRO_MIRRORLIST, Some(LRI_MIRRORLIST), "LRO_MIRRORLIST"),
    (LRO_MIRRORLISTURL, Some(LRI_MIRRORLISTURL), "LRO_MIRRORLISTURL"),
    (LRO_METALINKURL, Some(LRI_METALINKURL), "LRO_METALINKURL"),
    (LRO_DESTDIR, Some(LRI_DESTDIR), "LRO_DESTDIR"),
    (LRO_USERAGENT, Some(LRI_USERAGENT), "LRO_USERAGENT"),
    (LRO_FASTESTMIRRORCACHE, Some(LRI_FASTESTMIRRORCACHE), "LRO_FASTESTMIRRORCACHE"),
    (LRO_GNUPGHOMEDIR, Some(LRI_GNUPGHOMEDIR), "LRO_GNUPGHOMEDIR"),
    (LRO_CACHEDIR, Some(LRI_CACHEDIR), "LRO_CACHEDIR"),
    (LRO_SSLCLIENTCERT, Some(LRI_SSLCLIENTCERT), "LRO_SSLCLIENTCERT"),
    (LRO_SSLCLIENTKEY, Some(LRI_SSLCLIENTKEY), "LRO_SSLCLIENTKEY"),
    (LRO_SSLCACERT, Some(LRI_SSLCACERT), "LRO_SSLCACERT"),
    (LRO_PROXY_SSLCLIENTCERT, Some(LRI_PROXY_SSLCLIENTCERT), "LRO_PROXY_SSLCLIENTCERT"),
    (LRO_PROXY_SSLCLIENTKEY, Some(LRI_PROXY_SSLCLIENTKEY), "LRO_PROXY_SSLCLIENTKEY"),
    (LRO_PROXY_SSLCACERT, Some(LRI_PROXY_SSLCACERT), "LRO_PROXY_SSLCACERT"),
    (LRO_USERPWD, None, "LRO_USERPWD"),
    (LRO_USERNAME, None, "LRO_USERNAME"),
    (LRO_PASSWORD, None, "LRO_PASSWORD"),
    (LRO_PROXY, None, "LRO_PROXY"),
    (LRO_PROXYUSERPWD, None, "LRO_PROXYUSERPWD"),
    (LRO_ONETIMEFLAG, None, "LRO_ONETIMEFLAG"),
    (LRO_METALINK_EXCLUDE_DOMAIN, None, "LRO_METALINK_EXCLUDE_DOMAIN"),
    (LRO_METALINK_EXCLUDE_LOCATION, None, "LRO_METALINK_EXCLUDE_LOCATION"),
];

const LISTS: [(c_int, c_int, &str); 4] = [
    (LRO_URLS, LRI_URLS, "LRO_URLS"),
    (LRO_YUMDLIST, LRI_YUMDLIST, "LRO_YUMDLIST"),
    (LRO_YUMBLIST, LRI_YUMBLIST, "LRO_YUMBLIST"),
    (LRO_HTTPHEADER, LRI_HTTPHEADER, "LRO_HTTPHEADER"),
];

/// Number options that can be read, with the value of a fresh handle and
/// two others.
const NUMBERS: [(c_int, c_int, &str, c_long, [c_long; 2]); 18] = [
    (LRO_UPDATE, LRI_UPDATE, "LRO_UPDATE", 0, [1, 0]),
    (LRO_LOCAL, LRI_LOCAL, "LRO_LOCAL", 0, [1, 0]),
    (LRO_FETCHMIRRORS, LRI_FETCHMIRRORS, "LRO_FETCHMIRRORS", 0, [1, 0]),
    (LRO_FASTESTMIRROR, LRI_FASTESTMIRROR, "LRO_FASTESTMIRROR", 0, [1, 0]),
    (LRO_OFFLINE, LRI_OFFLINE, "LRO_OFFLINE", LRO_OFFLINE_DEFAULT, [1, 0]),
    (LRO_SSLVERIFYSTATUS, LRI_SSLVERIFYSTATUS, "LRO_SSLVERIFYSTATUS", 0, [1, 0]),
    (LRO_SSLVERIFYPEER, LRI_SSLVERIFYPEER, "LRO_SSLVERIFYPEER", 1, [0, 1]),
    (LRO_SSLVERIFYHOST, LRI_SSLVERIFYHOST, "LRO_SSLVERIFYHOST", 1, [0, 1]),
    (LRO_PROXY_SSLVERIFYPEER, LRI_PROXY_SSLVERIFYPEER, "LRO_PROXY_SSLVERIFYPEER", 1, [0, 1]),
    (LRO_PROXY_SSLVERIFYHOST, LRI_PROXY_SSLVERIFYHOST, "LRO_PROXY_SSLVERIFYHOST", 1, [0, 1]),
    (LRO_MAXMIRRORTRIES, LRI_MAXMIRRORTRIES, "LRO_MAXMIRRORTRIES", LRO_MAXMIRRORTRIES_DEFAULT, [6, 0]),
    (
        LRO_FASTESTMIRRORMAXAGE, LRI_FASTESTMIRRORMAXAGE, "LRO_FASTESTMIRRORMAXAGE",
        LRO_FASTESTMIRRORMAXAGE_DEFAULT, [0, 5_000_000_000],
    ),
    (
        LRO_ALLOWEDMIRRORFAILURES, LRI_ALLOWEDMIRRORFAILURES, "LRO_ALLOWEDMIRRORFAILURES",
        LRO_ALLOWEDMIRRORFAILURES_DEFAULT, [0, 11],
    ),
    (
        LRO_ADAPTIVEMIRRORSORTING, LRI_ADAPTIVEMIRRORSORTING, "LRO_ADAPTIVEMIRRORSORTING",
        LRO_ADAPTIVEMIRRORSORTING_DEFAULT, [0, 1],
    ),
    (LRO_LOWSPEEDTIME, LRI_LOWSPEEDTIME, "LRO_LOWSPEEDTIME", LRO_LOWSPEEDTIME_DEFAULT, [0, 12]),
    (LRO_LOWSPEEDLIMIT, LRI_LOWSPEEDLIMIT, "LRO_LOWSPEEDLIMIT", LRO_LOWSPEEDLIMIT_DEFAULT, [0, 77]),
    (LRO_FTPUSEEPSV, LRI_FTPUSEEPSV, "LRO_FTPUSEEPSV", LRO_FTPUSEEPSV_DEFAULT, [0, 1]),
    (
        LRO_IPRESOLVE, LRI_IPRESOLVE, "LRO_IPRESOLVE", LRO_IPRESOLVE_DEFAULT,
        [LR_IPRESOLVE_V6 as c_long, LR_IPRESOLVE_V4 as c_long],
    ),
];

/// Number options that can only be set, with two values.
const SET_ONLY_NUMBERS: [(c_int, &str, [c_long; 2]); 12] = [
    (LRO_HTTPAUTH, "LRO_HTTPAUTH", [1, 0]),
    (LRO_PROXYAUTH, "LRO_PROXYAUTH", [1, 0]),
    (LRO_PROXYPORT, "LRO_PROXYPORT", [LRO_PROXYPORT_DEFAULT, 3128]),
    (LRO_PROXYTYPE, "LRO_PROXYTYPE", [LR_PROXY_SOCKS5_HOSTNAME as c_long, LR_PROXY_HTTP as c_long]),
    (LRO_CONNECTTIMEOUT, "LRO_CONNECTTIMEOUT", [LRO_CONNECTTIMEOUT_DEFAULT, 5]),
    (LRO_IGNOREMISSING, "LRO_IGNOREMISSING", [1, 0]),
    (LRO_INTERRUPTIBLE, "LRO_INTERRUPTIBLE", [1, 0]),
    (LRO_GPGCHECK, "LRO_GPGCHECK", [1, 0]),
    (LRO_CHECKSUM, "LRO_CHECKSUM", [1, 0]),
    (LRO_PRESERVETIME, "LRO_PRESERVETIME", [1, 0]),
    (
        LRO_MAXPARALLELDOWNLOADS, "LRO_MAXPARALLELDOWNLOADS",
        [LRO_MAXPARALLELDOWNLOADS_MIN, LRO_MAXPARALLELDOWNLOADS_MAX],
    ),
    (LRO_MAXDOWNLOADSPERMIRROR, "LRO_MAXDOWNLOADSPERMIRROR", [LRO_MAXDOWNLOADSPERMIRROR_MIN, 50]),
];

const AUTH_METHODS: [(c_int, c_int, &str); 2] = [
    (LRO_HTTPAUTHMETHODS, LRI_HTTPAUTHMETHODS, "LRO_HTTPAUTHMETHODS"),
    (LRO_PROXYAUTHMETHODS, LRI_PROXYAUTHMETHODS, "LRO_PROXYAUTHMETHODS"),
];

#[test]
fn fresh_handle() {
    let handle = Handle::new();
    for (_, info, name) in STRINGS {
        if let Some(info) = info {
            assert_eq!(handle.get_str(info), None, "{name}");
        }
    }
    for (_, info, name) in LISTS {
        assert_eq!(handle.get_list(info), None, "{name}");
    }
    for (_, info, name, default, _) in NUMBERS {
        assert_eq!(handle.get_long(info), default, "{name}");
    }
    for (_, info, name) in AUTH_METHODS {
        assert_eq!(handle.get_long(info), LR_AUTH_BASIC as c_long, "{name}");
    }
    assert_eq!(handle.get_long(LRI_REPOTYPE), 0);
    assert_eq!(handle.get_double(LRI_FASTESTMIRRORTIMEOUT), LRO_FASTESTMIRRORTIMEOUT_DEFAULT);
    assert_eq!(handle.get_list(LRI_MIRRORS), None);
    for (info, name) in [
        (LRI_PROGRESSCB, "LRI_PROGRESSCB"),
        (LRI_PROGRESSDATA, "LRI_PROGRESSDATA"),
        (LRI_HMFCB, "LRI_HMFCB"),
        (LRI_VARSUB, "LRI_VARSUB"),
        (LRI_YUMSLIST, "LRI_YUMSLIST"),
        (LRI_METALINK, "LRI_METALINK"),
    ] {
        assert!(handle.get_pointer::<c_void>(info).is_null(), "{name}");
    }
    unsafe { lr_handle_free(null_mut()) };
}

#[test]
fn string_options() {
    let handle = Handle::new();
    for (option, info, name) in STRINGS {
        for value in [Some("http://first.test/a"), Some("/second"), None, Some("third"), None] {
            handle.set_str(option, value).unwrap_or_else(|e| panic!("{name} = {value:?}: {e:?}"));
            if let Some(info) = info {
                assert_eq!(handle.get_str(info).as_deref(), value, "{name}");
            }
        }
    }
}

#[test]
fn options_do_not_mix() {
    let handle = Handle::new();
    // LRO_MIRRORLIST stands for one of the next two.
    let options = || STRINGS.into_iter().filter(|(option, ..)| *option != LRO_MIRRORLIST);
    for (option, _, name) in options() {
        handle.set_str(option, Some(name)).unwrap();
    }
    for (option, _, name) in LISTS {
        // LRO_URLS doesn't clear the other sources.
        handle.set_list(option, Some(&[name, "second"])).unwrap();
    }
    for (_, info, name) in options() {
        if let Some(info) = info {
            assert_eq!(handle.get_str(info).as_deref(), Some(name));
        }
    }
    for (_, info, name) in LISTS {
        assert_eq!(handle.get_list(info).unwrap(), [name, "second"]);
    }
}

#[test]
fn mirrorlist_option_tells_metalinks_apart() {
    let handle = Handle::new();
    for (url, info, other) in [
        ("http://host.test/list?repo=x", LRI_MIRRORLISTURL, LRI_METALINKURL),
        ("http://host.test/metalink?repo=x", LRI_METALINKURL, LRI_MIRRORLISTURL),
    ] {
        handle.set_str(LRO_MIRRORLIST, Some(url)).unwrap();
        assert_eq!(handle.get_str(info).as_deref(), Some(url));
        assert_eq!(handle.get_str(other), None, "{url}");
    }
}

#[test]
fn list_options() {
    let handle = Handle::new();
    for (option, info, name) in LISTS {
        for value in [Some(&["one", "two", "three"][..]), Some(&["other"]), None] {
            handle.set_list(option, value).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let list = handle.get_list(info);
            assert_eq!(list, value.map(|v| v.iter().map(|s| s.to_string()).collect()), "{name}");
        }
    }
    // Unlike no list at all, this means nothing but repomd.xml.
    handle.set_list(LRO_YUMDLIST, Some(&[])).unwrap();
    assert_eq!(handle.get_list(LRI_YUMDLIST), Some(Vec::new()));
}

#[test]
fn number_options() {
    let handle = Handle::new();
    for (option, info, name, _, values) in NUMBERS {
        for value in values {
            handle.set_long(option, value).unwrap_or_else(|e| panic!("{name} = {value}: {e:?}"));
            assert_eq!(handle.get_long(info), value, "{name}");
        }
    }
    for (option, name, values) in SET_ONLY_NUMBERS {
        for value in values {
            handle.set_long(option, value).unwrap_or_else(|e| panic!("{name} = {value}: {e:?}"));
        }
    }
    handle.set_long(LRO_REPOTYPE, LR_YUMREPO as c_long).unwrap();
    assert_eq!(handle.get_long(LRI_REPOTYPE), LR_YUMREPO as c_long);

    for value in [0.25, 90.5] {
        attempt(|err| unsafe {
            lr_handle_setopt()(handle.0, err, LRO_FASTESTMIRRORTIMEOUT, value)
        })
        .unwrap();
        assert_eq!(handle.get_double(LRI_FASTESTMIRRORTIMEOUT), value);
    }
    for value in [5_000_000_000i64, 0] {
        attempt(|err| unsafe { lr_handle_setopt()(handle.0, err, LRO_MAXSPEED, value) }).unwrap();
    }
}

#[test]
fn authentication_methods() {
    let handle = Handle::new();
    for (option, info, name) in AUTH_METHODS {
        for value in [LR_AUTH_DIGEST, LR_AUTH_NEGOTIATE | LR_AUTH_NTLM, LR_AUTH_NONE, LR_AUTH_BASIC] {
            handle.set_long(option, value.into()).unwrap();
            assert_eq!(handle.get_long(info), value as c_long, "{name}");
        }
    }
}

#[test]
fn refused_numbers() {
    let handle = Handle::new();
    for (option, info, name, good, bad) in [
        (LRO_MAXMIRRORTRIES, Some(LRI_MAXMIRRORTRIES), "LRO_MAXMIRRORTRIES", 8, &[-1, -500][..]),
        (LRO_FASTESTMIRRORMAXAGE, Some(LRI_FASTESTMIRRORMAXAGE), "LRO_FASTESTMIRRORMAXAGE", 9, &[-1]),
        (LRO_LOWSPEEDTIME, Some(LRI_LOWSPEEDTIME), "LRO_LOWSPEEDTIME", 10, &[-1]),
        (LRO_LOWSPEEDLIMIT, Some(LRI_LOWSPEEDLIMIT), "LRO_LOWSPEEDLIMIT", 11, &[-1]),
        (LRO_IPRESOLVE, Some(LRI_IPRESOLVE), "LRO_IPRESOLVE", 1, &[-1, 3]),
        (LRO_PROXYTYPE, None, "LRO_PROXYTYPE", 0, &[-1, 6]),
        (LRO_MAXPARALLELDOWNLOADS, None, "LRO_MAXPARALLELDOWNLOADS", 5, &[0, 21]),
        (LRO_MAXDOWNLOADSPERMIRROR, None, "LRO_MAXDOWNLOADSPERMIRROR", 5, &[0]),
    ] {
        handle.set_long(option, good).unwrap();
        for &value in bad {
            let case = format!("{name} = {value}");
            assert_error(handle.set_long(option, value), DOMAIN, LRE_BADOPTARG, &case);
            let ignored = unsafe { lr_handle_setopt()(handle.0, null_mut(), option, value) };
            assert_eq!(ignored, FALSE, "{case}, without an error pointer");
            if let Some(info) = info {
                assert_eq!(handle.get_long(info), good, "after {case}");
            }
        }
    }
}

/// The enums among the options are read as enums, not as `long`.
#[test]
fn enums_are_read_as_ints() {
    let handle = Handle::new();
    for (info, name) in [
        (LRI_IPRESOLVE, "LRI_IPRESOLVE"),
        (LRI_HTTPAUTHMETHODS, "LRI_HTTPAUTHMETHODS"),
        (LRI_PROXYAUTHMETHODS, "LRI_PROXYAUTHMETHODS"),
    ] {
        let mut value: [c_int; 2] = [-7; 2];
        let place = value.as_mut_ptr();
        attempt(|err| unsafe { lr_handle_getinfo()(handle.0, err, info, place) }).unwrap();
        assert!((0..=1).contains(&value[0]), "{name}: {value:?}");
        assert_eq!(value[1], -7, "{name}: wrote past the enum");
    }
}

#[test]
fn exclusion_expressions() {
    let handle = Handle::new();
    for option in [LRO_METALINK_EXCLUDE_DOMAIN, LRO_METALINK_EXCLUDE_LOCATION] {
        for value in [Some(r"^mirror\d+\.(test|example)$"), Some(""), Some("x"), None, None] {
            handle.set_str(option, value).unwrap_or_else(|e| panic!("{value:?}: {e:?}"));
        }
        for bad in ["(", "[z-a]", "*"] {
            assert_error(handle.set_str(option, Some(bad)), DOMAIN, LRE_BADOPTARG, bad);
            let bad = c(bad);
            let ok = unsafe { lr_handle_setopt()(handle.0, null_mut(), option, bad.as_ptr()) };
            assert_eq!(ok, FALSE, "{bad:?}, without an error pointer");
        }
    }
}

#[test]
fn variables() {
    let handle = Handle::new();
    for (option, info) in [(LRO_VARSUB, LRI_VARSUB), (LRO_YUMSLIST, LRI_YUMSLIST)] {
        for vars in [&[("a", "1"), ("b", "2")][..], &[("d", "3")], &[]] {
            // The handle takes the list.
            handle.set_pointer(option, UrlVars::new(vars).into_raw().cast()).unwrap();
            let read = unsafe { url_vars(handle.get_pointer(info)) };
            let expected: Vec<_> =
                vars.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            assert_eq!(read, expected, "option {option}");
        }
    }
}

unsafe extern "C" fn progress(_: *mut c_void, _: f64, _: f64) -> c_int {
    LR_CB_OK
}

unsafe extern "C" fn mirror_failure(
    _: *mut c_void,
    _: *const c_char,
    _: *const c_char,
    _: *const c_char,
) -> c_int {
    LR_CB_OK
}

#[test]
fn callbacks() {
    let handle = Handle::new();
    let mut data = 0;
    for (option, info, value) in [
        (LRO_PROGRESSCB, LRI_PROGRESSCB, progress as *mut c_void),
        (LRO_HMFCB, LRI_HMFCB, mirror_failure as *mut c_void),
        (LRO_PROGRESSDATA, LRI_PROGRESSDATA, (&raw mut data).cast()),
    ] {
        for value in [value, null_mut()] {
            handle.set_pointer(option, value).unwrap();
            assert_eq!(handle.get_pointer::<c_void>(info), value, "option {option}");
        }
    }
    for option in [LRO_FASTESTMIRRORCB, LRO_FASTESTMIRRORDATA] {
        handle.set_pointer(option, (&raw mut data).cast()).unwrap();
        handle.set_pointer(option, null_mut()).unwrap();
    }
}

#[test]
fn no_handle_and_unknown_options() {
    let nothing = std::mem::ManuallyDrop::new(Handle(null_mut()));
    assert_error(nothing.set_long(LRO_LOCAL, 1), DOMAIN, LRE_BADFUNCARG, "no handle");
    let handle = Handle::new();
    assert!(handle.set_long(LRO_SENTINEL, 1).is_err());
    let mut value: c_long = 0;
    let place: *mut c_long = &mut value;
    let result = attempt(|err| unsafe { lr_handle_getinfo()(handle.0, err, LRI_SENTINEL, place) });
    assert_error(result, DOMAIN, LRE_UNKNOWNOPT, "LRI_SENTINEL");
}

/// Downloads a URL and returns the request for it.
fn request(handle: &Handle, server: &Server, url: &str) -> Request {
    let file = file_with("");
    let target = Target(unsafe {
        lr_downloadtarget_new(
            handle.0, c(url).as_ptr(), std::ptr::null(), file.as_raw_fd(), std::ptr::null(),
            null_mut(), 0, FALSE, None, null_mut(), None, None, null_mut(), 0, 0, null_mut(),
            FALSE, FALSE,
        )
    });
    let list = List::new(&[target.0]);
    attempt(|err| unsafe { lr_download(list.0, TRUE, err) }).unwrap();
    server.requests().pop().unwrap()
}

/// These options have no `LRI_*` counterpart that would show them.
#[test]
fn what_the_server_and_the_proxy_get() {
    let server = Server::start(&[("/file", Reply::ok("content"))]);
    let url = server.url("/file");
    let handle = Handle::new();
    assert_eq!(request(&handle, &server, &url).header("authorization"), None);

    handle.set_list(LRO_HTTPHEADER, Some(&["X-One: 1", "X-Two: second value"])).unwrap();
    handle.set_str(LRO_USERAGENT, Some("abi-tests/7")).unwrap();
    handle.set_str(LRO_USERPWD, Some("ann:secret")).unwrap();
    let r = request(&handle, &server, &url);
    assert_eq!(r.header("x-one"), Some("1"));
    assert_eq!(r.header("x-two"), Some("second value"));
    assert_eq!(r.header("user-agent"), Some("abi-tests/7"));
    // "ann:secret" and below "bob:p:w" in base64.
    assert_eq!(r.header("authorization"), Some("Basic YW5uOnNlY3JldA=="));

    handle.set_list(LRO_HTTPHEADER, None).unwrap();
    handle.set_str(LRO_USERNAME, Some("bob")).unwrap();
    handle.set_str(LRO_PASSWORD, Some("p:w")).unwrap();
    let r = request(&handle, &server, &url);
    assert_eq!(r.header("x-one"), None);
    assert_eq!(r.header("authorization"), Some("Basic Ym9iOnA6dw=="));

    let handle = Handle::new();
    handle.set_str(LRO_PROXY, Some("http://127.0.0.1")).unwrap();
    handle.set_long(LRO_PROXYPORT, server.port().into()).unwrap();
    handle.set_long(LRO_PROXYTYPE, LR_PROXY_HTTP.into()).unwrap();
    handle.set_str(LRO_PROXYUSERPWD, Some("ann:secret")).unwrap();
    let r = request(&handle, &server, "http://behind-the-proxy.test/file");
    assert_eq!(r.target, "http://behind-the-proxy.test/file");
    assert_eq!(r.header("proxy-authorization"), Some("Basic YW5uOnNlY3JldA=="));
    assert_eq!(r.header("authorization"), None);
}
