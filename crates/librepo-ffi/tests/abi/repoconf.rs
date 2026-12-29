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

//! .repo files.

use std::ffi::{c_char, c_int, c_long};
use std::path::Path;
use std::ptr::null_mut;

use crate::support::*;
use crate::sys::*;
use crate::types::*;

const DOMAIN: &str = "lr_repoconf_error";

/// The value of an option, by the C type that the header tells.
#[derive(Clone, Debug, PartialEq)]
enum Value {
    Text(String),
    List(Vec<String>),
    /// `gboolean`
    Bool(bool),
    /// `long`
    Long(c_long),
    /// `gint64`
    Int64(i64),
    /// `guint64`
    Uint64(u64),
}

fn t(value: &str) -> Value {
    Value::Text(value.to_string())
}

fn l(values: &[&str]) -> Value {
    Value::List(values.iter().map(|value| value.to_string()).collect())
}

use Value::{Bool, Int64, Long, Uint64};

/// Every option but the ID, with values to set and read back.
fn examples() -> Vec<(c_int, &'static str, [Value; 2])> {
    vec![
        (LR_YRC_NAME, "LR_YRC_NAME", [t("Tools for $basearch"), t("Other = tools")]),
        (LR_YRC_ENABLED, "LR_YRC_ENABLED", [Bool(true), Bool(false)]),
        (LR_YRC_BASEURL, "LR_YRC_BASEURL", [l(&["http://a.test/", "ftp://b.test/"]), l(&["file:///d"])]),
        (LR_YRC_MIRRORLIST, "LR_YRC_MIRRORLIST", [t("http://m.test/list"), t("/list")]),
        (LR_YRC_METALINK, "LR_YRC_METALINK", [t("http://m.test/?a=b&c=$d"), t("/metalink")]),
        (LR_YRC_MEDIAID, "LR_YRC_MEDIAID", [t("1690000000.123456"), t("0")]),
        (LR_YRC_GPGKEY, "LR_YRC_GPGKEY", [l(&["file:///k1", "file:///k2", "http://k3"]), l(&["/k"])]),
        (LR_YRC_GPGCAKEY, "LR_YRC_GPGCAKEY", [l(&["file:///ca"]), l(&["/ca1", "/ca2"])]),
        (LR_YRC_EXCLUDE, "LR_YRC_EXCLUDE", [l(&["kernel*", "bash"]), l(&["*-debuginfo"])]),
        (LR_YRC_INCLUDE, "LR_YRC_INCLUDE", [l(&["vim-?im", "nano"]), l(&["emacs"])]),
        (LR_YRC_FASTESTMIRROR, "LR_YRC_FASTESTMIRROR", [Bool(true), Bool(false)]),
        (LR_YRC_PROXY, "LR_YRC_PROXY", [t("socks5://p.test:1080"), t("http://q.test")]),
        (LR_YRC_PROXY_USERNAME, "LR_YRC_PROXY_USERNAME", [t("ann"), t("bob")]),
        (LR_YRC_PROXY_PASSWORD, "LR_YRC_PROXY_PASSWORD", [t("a;b,c#d"), t("x")]),
        (LR_YRC_USERNAME, "LR_YRC_USERNAME", [t("eve"), t("dan")]),
        (LR_YRC_PASSWORD, "LR_YRC_PASSWORD", [t("[secret]"), t("y z")]),
        (LR_YRC_GPGCHECK, "LR_YRC_GPGCHECK", [Bool(false), Bool(true)]),
        (LR_YRC_REPO_GPGCHECK, "LR_YRC_REPO_GPGCHECK", [Bool(true), Bool(false)]),
        (LR_YRC_ENABLEGROUPS, "LR_YRC_ENABLEGROUPS", [Bool(false), Bool(true)]),
        (LR_YRC_BANDWIDTH, "LR_YRC_BANDWIDTH", [Uint64(6_000_000_000), Uint64(0)]),
        (LR_YRC_THROTTLE, "LR_YRC_THROTTLE", [t("50%"), t("10M")]),
        (LR_YRC_IP_RESOLVE, "LR_YRC_IP_RESOLVE", [Long(LR_IPRESOLVE_V6.into()), Long(LR_IPRESOLVE_WHATEVER.into())]),
        (LR_YRC_METADATA_EXPIRE, "LR_YRC_METADATA_EXPIRE", [Int64(5_000_000_000), Int64(60)]),
        (LR_YRC_COST, "LR_YRC_COST", [Long(1), Long(12345)]),
        (LR_YRC_PRIORITY, "LR_YRC_PRIORITY", [Long(99), Long(10)]),
        (LR_YRC_SSLCACERT, "LR_YRC_SSLCACERT", [t("/etc/ca.pem"), t("/ca")]),
        (LR_YRC_SSLVERIFY, "LR_YRC_SSLVERIFY", [Bool(false), Bool(true)]),
        (LR_YRC_SSLCLIENTCERT, "LR_YRC_SSLCLIENTCERT", [t("/etc/cert.pem"), t("/cert")]),
        (LR_YRC_SSLCLIENTKEY, "LR_YRC_SSLCLIENTKEY", [t("/etc/key.pem"), t("/key")]),
        (LR_YRC_DELTAREPOBASEURL, "LR_YRC_DELTAREPOBASEURL", [l(&["http://d.test/1", "http://d.test/2"]), l(&["/d"])]),
        (LR_YRC_FAILOVERMETHOD, "LR_YRC_FAILOVERMETHOD", [t("priority"), t("roundrobin")]),
        (LR_YRC_SKIP_IF_UNAVAILABLE, "LR_YRC_SKIP_IF_UNAVAILABLE", [Bool(true), Bool(false)]),
    ]
}

#[derive(Clone, Copy)]
struct Conf(*mut LrYumRepoConf);

impl Conf {
    fn read<T>(self, option: c_int, mut value: T) -> Result<T, Error> {
        let place: *mut T = &mut value;
        attempt(|err| unsafe { lr_yum_repoconf_getinfo()(self.0, err, option, place) })?;
        Ok(value)
    }

    fn text(self, option: c_int) -> Result<String, Error> {
        let value = self.read::<*mut c_char>(option, null_mut())?;
        Ok(unsafe { take_text(value) }.unwrap())
    }

    /// Reads an option of the type of `like`.
    fn get(self, option: c_int, like: &Value) -> Result<Value, Error> {
        Ok(match like {
            Value::Text(_) => Value::Text(self.text(option)?),
            Value::List(_) => {
                let value = self.read::<*mut *mut c_char>(option, null_mut())?;
                Value::List(unsafe { take_strings(value) }.unwrap())
            }
            // More room than a gboolean needs, because the library writes
            // more.  See `values_have_the_documented_size`.
            Value::Bool(_) => match self.read::<[c_int; 2]>(option, [0; 2])? {
                [value @ (FALSE | TRUE), _] => Value::Bool(value == TRUE),
                value => panic!("option {option} is {value:?}"),
            },
            Value::Long(_) => Value::Long(self.read(option, 0)?),
            Value::Int64(_) => Value::Int64(self.read(option, 0)?),
            Value::Uint64(_) => Value::Uint64(self.read(option, 0)?),
        })
    }

    fn set(self, option: c_int, value: &Value) -> Result<(), Error> {
        let set = lr_yum_repoconf_setopt();
        attempt(|err| unsafe {
            match value {
                Value::Text(value) => set(self.0, err, option, c(value).as_ptr()),
                Value::List(values) => {
                    let values: Vec<&str> = values.iter().map(String::as_str).collect();
                    set(self.0, err, option, Strv::new(&values).as_ptr())
                }
                Value::Bool(value) => set(self.0, err, option, c_int::from(*value)),
                Value::Long(value) => set(self.0, err, option, *value),
                Value::Int64(value) => set(self.0, err, option, *value),
                Value::Uint64(value) => set(self.0, err, option, *value),
            }
        })
    }

    #[track_caller]
    fn assert_not_set(self, option: c_int, like: &Value, name: &str) {
        assert_error(self.get(option, like), DOMAIN, LRE_NOTSET, name);
    }
}

impl RepoConfs {
    fn new() -> RepoConfs {
        RepoConfs(unsafe { lr_yum_repoconfs_init() })
    }

    fn parse(path: &Path) -> Result<RepoConfs, Error> {
        let confs = RepoConfs::new();
        let path = c_path(path);
        attempt(|err| unsafe { lr_yum_repoconfs_parse(confs.0, path.as_ptr(), err) })?;
        Ok(confs)
    }

    /// Parses a file with this content.
    fn from_text(content: &str) -> Result<RepoConfs, Error> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.repo");
        std::fs::write(&path, content).unwrap();
        RepoConfs::parse(&path)
    }

    fn list(&self) -> Vec<Conf> {
        let list = attempt_ptr(|err| unsafe { lr_yum_repoconfs_get_list(self.0, err) }).unwrap();
        let confs = unsafe { items::<LrYumRepoConf>(list) };
        confs.into_iter().map(|conf| Conf((conf as *const LrYumRepoConf).cast_mut())).collect()
    }
}

/// The value of `option` in a section that has only this.
fn parse_option(content: &str, option: c_int, like: &Value) -> Result<Value, Error> {
    let confs = RepoConfs::from_text(&format!("[x]\n{content}\n"))?;
    let conf = confs.list()[0];
    conf.get(option, like)
}

#[test]
fn minimal_file() {
    let confs = RepoConfs::from_text(
        "# A comment\n\
         [tools]\nname=Tools for $basearch\nbaseurl=http://host.test/$releasever/$basearch/\n\n\
         [tools-source]\nname=Sources of the tools\nbaseurl=http://host.test/source/\n",
    )
    .unwrap();
    let expected = [
        ("tools", "Tools for $basearch", "http://host.test/$releasever/$basearch/"),
        ("tools-source", "Sources of the tools", "http://host.test/source/"),
    ];
    let list = confs.list();
    assert_eq!(list.len(), expected.len());
    for (conf, (id, name, baseurl)) in list.into_iter().zip(expected) {
        assert_eq!(conf.text(LR_YRC_ID).unwrap(), id);
        assert_eq!(conf.text(LR_YRC_NAME).unwrap(), name, "{id}");
        assert_eq!(conf.get(LR_YRC_BASEURL, &l(&[])).unwrap(), l(&[baseurl]), "{id}");
        for (option, name, [like, _]) in examples() {
            if option != LR_YRC_NAME && option != LR_YRC_BASEURL {
                conf.assert_not_set(option, &like, name);
            }
        }
    }
}

#[test]
fn file_with_every_option() {
    let content = "[all]\n\
        name=Everything at once\n\
        enabled=1\n\
        baseurl=http://a.test/one/ http://a.test/two/\n\
        mirrorlist=http://m.test/list?arch=$basearch\n\
        metalink=http://m.test/metalink\n\
        mediaid=1234.5678\n\
        gpgkey=file:///key-1\n\
        \x20      file:///key-2\n\
        \tfile:///key-3\n\
        gpgcakey=file:///ca-1,file:///ca-2\n\
        exclude=first* second?\n\
        \x20third,fourth\n\
        include=only\n\
        fastestmirror=yes\n\
        proxy=http://proxy.test:3128\n\
        proxy_username=ann\n\
        proxy_password=se=cret\n\
        username=bob\n\
        password=hidden\n\
        gpgcheck=true\n\
        repo_gpgcheck=0\n\
        enablegroups=no\n\
        bandwidth=3M\n\
        throttle=30%\n\
        ip_resolve=IPv4\n\
        metadata_expire=2h\n\
        cost=750\n\
        priority=5\n\
        sslcacert=/tls/ca.pem\n\
        sslverify=False\n\
        sslclientcert=/tls/cert.pem\n\
        sslclientkey=/tls/key.pem\n\
        deltarepobaseurl=http://d.test/1 http://d.test/2\n\
        failovermethod=roundrobin\n\
        skip_if_unavailable=TRUE\n";
    let expected = [
        (LR_YRC_NAME, t("Everything at once")),
        (LR_YRC_ENABLED, Bool(true)),
        (LR_YRC_BASEURL, l(&["http://a.test/one/", "http://a.test/two/"])),
        (LR_YRC_MIRRORLIST, t("http://m.test/list?arch=$basearch")),
        (LR_YRC_METALINK, t("http://m.test/metalink")),
        (LR_YRC_MEDIAID, t("1234.5678")),
        (LR_YRC_GPGKEY, l(&["file:///key-1", "file:///key-2", "file:///key-3"])),
        (LR_YRC_GPGCAKEY, l(&["file:///ca-1", "file:///ca-2"])),
        (LR_YRC_EXCLUDE, l(&["first*", "second?", "third", "fourth"])),
        (LR_YRC_INCLUDE, l(&["only"])),
        (LR_YRC_FASTESTMIRROR, Bool(true)),
        (LR_YRC_PROXY, t("http://proxy.test:3128")),
        (LR_YRC_PROXY_USERNAME, t("ann")),
        (LR_YRC_PROXY_PASSWORD, t("se=cret")),
        (LR_YRC_USERNAME, t("bob")),
        (LR_YRC_PASSWORD, t("hidden")),
        (LR_YRC_GPGCHECK, Bool(true)),
        (LR_YRC_REPO_GPGCHECK, Bool(false)),
        (LR_YRC_ENABLEGROUPS, Bool(false)),
        (LR_YRC_BANDWIDTH, Uint64(3 << 20)),
        (LR_YRC_THROTTLE, t("30%")),
        (LR_YRC_IP_RESOLVE, Long(LR_IPRESOLVE_V4.into())),
        (LR_YRC_METADATA_EXPIRE, Int64(7200)),
        (LR_YRC_COST, Long(750)),
        (LR_YRC_PRIORITY, Long(5)),
        (LR_YRC_SSLCACERT, t("/tls/ca.pem")),
        (LR_YRC_SSLVERIFY, Bool(false)),
        (LR_YRC_SSLCLIENTCERT, t("/tls/cert.pem")),
        (LR_YRC_SSLCLIENTKEY, t("/tls/key.pem")),
        (LR_YRC_DELTAREPOBASEURL, l(&["http://d.test/1", "http://d.test/2"])),
        (LR_YRC_FAILOVERMETHOD, t("roundrobin")),
        (LR_YRC_SKIP_IF_UNAVAILABLE, Bool(true)),
    ];
    assert_eq!(expected.len(), examples().len());
    let confs = RepoConfs::from_text(content).unwrap();
    let conf = confs.list()[0];
    for ((option, value), (_, name, _)) in expected.into_iter().zip(examples()) {
        let read = conf.get(option, &value).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(read, value, "{name}");
    }
}

#[test]
fn spellings() {
    let b = |value| (LR_YRC_ENABLED, Bool(value));
    let bandwidth = |value| (LR_YRC_BANDWIDTH, Uint64(value));
    let expire = |value| (LR_YRC_METADATA_EXPIRE, Int64(value));
    let resolve = |value: c_int| (LR_YRC_IP_RESOLVE, Long(value.into()));
    for (line, (option, expected)) in [
        ("enabled=1", b(true)),
        ("enabled=yes", b(true)),
        ("enabled=Yes", b(true)),
        ("enabled=true", b(true)),
        ("enabled=TRUE", b(true)),
        ("enabled=0", b(false)),
        ("enabled=no", b(false)),
        ("enabled=false", b(false)),
        ("bandwidth=0", bandwidth(0)),
        ("bandwidth=1500", bandwidth(1500)),
        ("bandwidth=7k", bandwidth(7 << 10)),
        ("bandwidth=7K", bandwidth(7 << 10)),
        ("bandwidth=2m", bandwidth(2 << 20)),
        ("bandwidth=5G", bandwidth(5 << 30)),
        ("metadata_expire=90", expire(90)),
        ("metadata_expire=90s", expire(90)),
        ("metadata_expire=15m", expire(900)),
        ("metadata_expire=6h", expire(21_600)),
        ("metadata_expire=6H", expire(21_600)),
        ("metadata_expire=7d", expire(604_800)),
        ("ip_resolve=ipv4", resolve(LR_IPRESOLVE_V4)),
        ("ip_resolve=IPv6", resolve(LR_IPRESOLVE_V6)),
        ("ip_resolve=whatever", resolve(LR_IPRESOLVE_WHATEVER)),
    ] {
        let value = parse_option(line, option, &expected);
        assert_eq!(value.unwrap_or_else(|e| panic!("{line}: {e:?}")), expected, "{line}");
    }
    for (line, (option, like)) in [
        ("bandwidth=fast", bandwidth(0)),
        ("bandwidth=1X", bandwidth(0)),
        ("metadata_expire=soon", expire(0)),
        ("ip_resolve=ipv5", resolve(0)),
        ("cost=cheap", (LR_YRC_COST, Long(0))),
    ] {
        let error = parse_option(line, option, &like).err();
        let error = error.unwrap_or_else(|| panic!("{line}: no error"));
        assert!(error.domain == DOMAIN && error.code != LRE_NOTSET, "{line}: {error:?}");
    }
}

#[test]
fn unusable_files() {
    let missing = RepoConfs::parse(Path::new("/nonexistent/x.repo"));
    assert_eq!(missing.err().unwrap().domain, DOMAIN);
    let result = RepoConfs::from_text("no section\n");
    assert_error(result, DOMAIN, LRE_KEYFILE, "no section");
}

#[test]
fn spaces_around_the_equals_sign() {
    let name = parse_option("name = Spaced out", LR_YRC_NAME, &t(""));
    assert_eq!(name.unwrap(), t("Spaced out"));
    let list = parse_option("baseurl = http://a.test/", LR_YRC_BASEURL, &l(&[]));
    assert_eq!(list.unwrap(), l(&["http://a.test/"]));
}

#[test]
fn list_on_the_following_lines() {
    let content = "baseurl=\n  http://a.test/\n  http://b.test/";
    let list = parse_option(content, LR_YRC_BASEURL, &l(&[]));
    assert_eq!(list.unwrap(), l(&["http://a.test/", "http://b.test/"]));
}

#[test]
fn values_have_the_documented_size() {
    let confs = RepoConfs::from_text("[x]\nenabled=1\ncost=7\npriority=-7\nip_resolve=ipv4\n").unwrap();
    let conf = confs.list()[0];
    assert_eq!(conf.read::<c_long>(LR_YRC_ENABLED, -1).unwrap(), 1);
    for (option, expected) in [(LR_YRC_COST, 7), (LR_YRC_PRIORITY, -7), (LR_YRC_IP_RESOLVE, 1)] {
        let value = conf.read::<[c_int; 2]>(option, [99; 2]).unwrap();
        assert_eq!(value, [expected, 99], "option {option}");
    }
}

#[test]
fn metadata_that_never_expires() {
    let confs = RepoConfs::from_text("[x]\nname=x\n").unwrap();
    let conf = confs.list()[0];
    conf.set(LR_YRC_METADATA_EXPIRE, &Int64(-1)).unwrap();
    assert_eq!(conf.get(LR_YRC_METADATA_EXPIRE, &Int64(0)).unwrap(), Int64(-1));
}

#[test]
fn set_save_and_parse_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("new.repo");
    let confs = RepoConfs::new();
    assert!(confs.list().is_empty());
    let ids = Strv::new(&["alpha", "beta", "gamma"]);
    attempt(|err| unsafe {
        lr_yum_repoconfs_add_empty_conf(confs.0, c_path(&path).as_ptr(), ids.as_ptr(), err)
    })
    .unwrap();

    let list = confs.list();
    let read_ids: Vec<_> = list.iter().map(|conf| conf.text(LR_YRC_ID).unwrap()).collect();
    assert_eq!(read_ids, ["alpha", "beta", "gamma"]);
    let [alpha, beta, gamma] = list[..] else { unreachable!() };
    for (option, name, [like, _]) in examples() {
        for conf in &list {
            conf.assert_not_set(option, &like, name);
        }
    }

    for (option, name, [first, second]) in examples() {
        // Different values in the two sections, and one after another.
        for (conf, value) in [(alpha, &second), (beta, &second), (alpha, &first)] {
            conf.set(option, value).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(conf.get(option, value).unwrap(), *value, "{name}");
        }
        gamma.assert_not_set(option, &first, name);
    }
    assert_error(alpha.set(LR_YRC_ID, &t("omega")), DOMAIN, LRE_BADOPTARG, "LR_YRC_ID");

    attempt(|err| unsafe { lr_yum_repoconfs_save(confs.0, err) }).unwrap();
    drop(confs);

    let confs = RepoConfs::parse(&path).unwrap();
    let [alpha, beta, gamma] = confs.list()[..] else { panic!("not three sections") };
    assert_eq!(gamma.text(LR_YRC_ID).unwrap(), "gamma");
    for (option, name, [first, second]) in examples() {
        assert_eq!(alpha.get(option, &first).unwrap(), first, "{name}, saved");
        assert_eq!(beta.get(option, &second).unwrap(), second, "{name}, saved");
        gamma.assert_not_set(option, &first, name);
    }

    // NULL takes a value away, also from the file.
    attempt(|err| unsafe {
        lr_yum_repoconf_setopt()(alpha.0, err, LR_YRC_NAME, null_mut::<c_char>())
    })
    .unwrap();
    attempt(|err| unsafe { lr_yum_repoconfs_save(confs.0, err) }).unwrap();
    let confs = RepoConfs::parse(&path).unwrap();
    confs.list()[0].assert_not_set(LR_YRC_NAME, &t(""), "LR_YRC_NAME");
    assert_eq!(confs.list()[1].text(LR_YRC_NAME).unwrap(), "Other = tools");
}
