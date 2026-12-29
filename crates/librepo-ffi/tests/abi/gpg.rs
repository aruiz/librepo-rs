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

//! OpenPGP keys and signatures, compared with what `gpg` says.

use std::fs::File;
use std::io::{Seek, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::support::*;
use crate::sys::*;
use crate::types::*;

const DOMAIN: &str = "lr_gpg_error";

/// A gpg home directory.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Home {
        // Not in $TMPDIR: the path of the agent's socket has to be short.
        // The directory is accessible only to us.
        Home { dir: tempfile::Builder::new().prefix("g").tempdir_in("/tmp").unwrap() }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn gpg(&self, arguments: &[&str]) -> Vec<u8> {
        let output = Command::new("gpg")
            .arg("--homedir")
            .arg(self.path())
            .args(["--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", ""])
            .args(arguments)
            .output()
            .expect("cannot run gpg");
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "gpg {arguments:?}: {errors}");
        output.stdout
    }

    /// A home with a new key that signs.
    fn with_key(user: &str) -> Home {
        let home = Home::new();
        home.gpg(&["--quick-gen-key", user, "ed25519", "sign", "never"]);
        home
    }

    /// Writes a file and its signature, next to each other.
    fn sign(&self, name: &str, content: &str, options: &[&str]) -> (PathBuf, PathBuf) {
        let data = self.path().join(name);
        let signature = self.path().join(format!("{name}.sig"));
        std::fs::write(&data, content).unwrap();
        let mut arguments = options.to_vec();
        arguments.extend(["--output", signature.to_str().unwrap(), "--detach-sign"]);
        arguments.push(data.to_str().unwrap());
        self.gpg(&arguments);
        (data, signature)
    }

    fn export(&self) -> Vec<u8> {
        self.gpg(&["--export"])
    }

    fn export_armored(&self) -> String {
        String::from_utf8(self.gpg(&["--armor", "--export"])).unwrap()
    }

    /// The records of a type in the machine-readable key list, as fields.
    fn records(&self, types: &[&str]) -> Vec<Vec<String>> {
        let output = String::from_utf8(self.gpg(&["--with-colons", "--list-keys"])).unwrap();
        output
            .lines()
            .map(|line| line.split(':').map(String::from).collect::<Vec<_>>())
            .filter(|fields| types.contains(&fields[0].as_str()))
            .collect()
    }

    /// The fingerprints of the primary keys and subkeys.
    fn fingerprints(&self) -> Vec<String> {
        self.records(&["fpr"]).into_iter().map(|fields| fields[9].clone()).collect()
    }

    fn import(&self, key: &[u8], length: usize) -> Result<(), Error> {
        assert!(length <= key.len());
        let home = c_path(self.path());
        attempt(|err| unsafe {
            lr_gpg_import_key_from_memory(key.as_ptr().cast(), length, home.as_ptr(), err)
        })
    }

    /// A new home, where the library imported the keys of this one.
    fn imported(&self) -> Home {
        let (home, key) = (Home::new(), self.export());
        home.import(&key, key.len()).unwrap();
        home
    }

    fn check(&self, data: &Path, signature: &Path) -> Result<(), Error> {
        let [data, signature, home] = [data, signature, self.path()].map(c_path);
        attempt(|err| unsafe {
            lr_gpg_check_signature(signature.as_ptr(), data.as_ptr(), home.as_ptr(), err)
        })
    }

    fn list_keys(&self, export: bool) -> GpgKeys {
        let home = c_path(self.path());
        let keys = attempt_ptr(|err| unsafe { lr_gpg_list_keys(export.into(), home.as_ptr(), err) });
        GpgKeys(keys.unwrap())
    }

    /// The fingerprints of the primary keys and subkeys, by the library.
    fn listed_fingerprints(&self) -> Vec<String> {
        let keys = self.list_keys(false);
        let mut fingerprints = Vec::new();
        unsafe {
            let mut key = keys.0.cast_const();
            while !key.is_null() {
                let mut subkey = lr_gpg_key_get_subkeys(key);
                while !subkey.is_null() {
                    fingerprints.push(text(lr_gpg_subkey_get_fingerprint(subkey)).unwrap());
                    subkey = lr_gpg_subkey_get_next(subkey);
                }
                key = lr_gpg_key_get_next(key);
            }
        }
        fingerprints
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        // The agents that gpg started for this directory.
        let kill = Command::new("gpgconf")
            .arg("--homedir")
            .arg(self.path())
            .args(["--kill", "all"])
            .output();
        if let Err(e) = kill {
            eprintln!("cannot run gpgconf: {e}");
        }
    }
}

#[test]
fn import() {
    let source = Home::with_key("Import <import@tests.test>");
    let expected = source.fingerprints();
    let (binary, armored) = (source.export(), source.export_armored().into_bytes());
    assert!(armored.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----"));
    for (format, key) in [("binary", binary), ("armored", armored)] {
        let file = source.path().join(format);
        std::fs::write(&file, &key).unwrap();
        for way in ["file", "descriptor", "memory"] {
            let home = Home::new();
            let result = match way {
                "file" => {
                    let [file, home] = [&file, home.path()].map(c_path);
                    attempt(|err| unsafe { lr_gpg_import_key(file.as_ptr(), home.as_ptr(), err) })
                }
                "descriptor" => {
                    let (file, home) = (File::open(&file).unwrap(), c_path(home.path()));
                    attempt(|err| unsafe {
                        lr_gpg_import_key_from_fd(file.as_raw_fd(), home.as_ptr(), err)
                    })
                }
                _ => home.import(&key, key.len()),
            };
            result.unwrap_or_else(|e| panic!("{format} key from {way}: {e:?}"));
            assert_eq!(home.listed_fingerprints(), expected, "{format} key from {way}");
        }
    }
}

#[test]
fn import_of_something_else() {
    let home = Home::new();
    let result = home.import(b"This is no key.", 15);
    assert_error(result, DOMAIN, LRE_GPGERROR, "text");
    let [file, path] = [Path::new("/nonexistent/key"), home.path()].map(c_path);
    let result = attempt(|err| unsafe { lr_gpg_import_key(file.as_ptr(), path.as_ptr(), err) });
    assert_eq!(result.unwrap_err().domain, DOMAIN);
}

#[test]
fn import_reads_only_the_given_length() {
    let (first, second) = (Home::with_key("First <a@tests.test>"), Home::with_key("Second <b@tests.test>"));
    let mut memory = b"The key of the first one:\n\n".to_vec();
    memory.extend(first.export_armored().bytes());
    let length = memory.len();
    memory.extend(second.export_armored().bytes());

    let home = Home::new();
    home.import(&memory, length).unwrap();
    assert_eq!(home.listed_fingerprints(), first.fingerprints());

    // The whole of it has two keys.
    home.import(&memory, memory.len()).unwrap();
    assert_eq!(home.listed_fingerprints().len(), 2);
}

#[test]
fn check_signature() {
    let (ann, bob) = (Home::with_key("Ann <ann@tests.test>"), Home::with_key("Bob <bob@tests.test>"));
    let (one, one_sig) = ann.sign("one", "the first file", &[]);
    let (two, two_sig) = ann.sign("two", "the second file", &["--armor"]);
    let (three, three_sig) = bob.sign("three", "the third file", &[]);

    let home = Home::new();
    let key = ann.export();
    home.import(&key, key.len()).unwrap();
    home.check(&one, &one_sig).unwrap();
    home.check(&two, &two_sig).unwrap();
    assert_error(home.check(&one, &two_sig), DOMAIN, LRE_BADGPG, "another file's signature");
    assert_error(home.check(&one, &one), DOMAIN, LRE_BADGPG, "no signature at all");
    assert!(home.check(&one, Path::new("/nonexistent/x.sig")).is_err());

    // Programs look for the end of this message.
    let error = home.check(&three, &three_sig).unwrap_err();
    assert_eq!((error.domain.as_str(), error.code), (DOMAIN, LRE_BADGPG));
    assert!(error.message.ends_with("Signing key not found"), "{error:?}");

    let key = bob.export();
    home.import(&key, key.len()).unwrap();
    home.check(&three, &three_sig).unwrap();

    let mut file = File::options().append(true).open(&three).unwrap();
    file.write_all(b"!").unwrap();
    file.rewind().unwrap();
    assert_error(home.check(&three, &three_sig), DOMAIN, LRE_BADGPG, "a changed file");
}

#[test]
fn list_keys() {
    let home = Home::new();
    assert!(home.list_keys(true).0.is_null(), "an empty home");

    home.gpg(&["--quick-gen-key", "Lister <list@tests.test>", "ed25519", "cert", "never"]);
    let fingerprint = home.fingerprints().remove(0);
    home.gpg(&["--quick-add-uid", &fingerprint, "Lister (work) <work@tests.test>"]);
    home.gpg(&["--quick-add-key", &fingerprint, "ed25519", "sign", "never"]);
    home.gpg(&["--quick-add-key", &fingerprint, "cv25519", "encr", "never"]);

    let users: Vec<_> = home.records(&["uid"]).into_iter().map(|fields| fields[9].clone()).collect();
    assert_eq!(users.len(), 2);
    let records = home.records(&["pub", "sub"]);
    let expected: Vec<_> = records
        .iter()
        .zip(home.fingerprints())
        // The key ID, the creation time, and small letters for what the key
        // itself can do.
        .map(|(r, fpr)| (r[4].clone(), fpr, r[5].parse().unwrap(), r[11].contains('s')))
        .collect();
    let can_sign: Vec<_> = expected.iter().map(|key| key.3).collect();
    assert_eq!(can_sign, [false, true, false], "what the test needs");

    let library_home = home.imported();
    for export in [true, false] {
        let keys = library_home.list_keys(export);
        unsafe {
            assert!(!keys.0.is_null());
            assert_eq!(strings(lr_gpg_key_get_userids(keys.0)).unwrap(), users);
            let mut subkeys = Vec::new();
            let mut subkey = lr_gpg_key_get_subkeys(keys.0);
            while !subkey.is_null() {
                subkeys.push((
                    text(lr_gpg_subkey_get_id(subkey)).unwrap(),
                    text(lr_gpg_subkey_get_fingerprint(subkey)).unwrap(),
                    lr_gpg_subkey_get_timestamp(subkey),
                    lr_gpg_subkey_get_can_sign(subkey) != FALSE,
                ));
                subkey = lr_gpg_subkey_get_next(subkey);
            }
            assert_eq!(subkeys, expected);
            let raw = text(lr_gpg_key_get_raw_key(keys.0));
            assert_eq!(raw.is_some(), export);
            if let Some(raw) = raw {
                // The same key, whatever the headers of the armor say.
                let (file, again) = (home.path().join("raw"), Home::new());
                std::fs::write(&file, raw).unwrap();
                again.gpg(&["--import", file.to_str().unwrap()]);
                assert_eq!(again.export(), home.export());
            }
            assert!(lr_gpg_key_get_next(keys.0).is_null());
        }
    }
}

#[test]
fn list_several_keys() {
    let home = Home::with_key("One <one@tests.test>");
    for user in ["Two <two@tests.test>", "Three <three@tests.test>"] {
        home.gpg(&["--quick-gen-key", user, "ed25519", "sign", "never"]);
    }
    // In no particular order.
    let sorted = |mut list: Vec<String>| {
        list.sort();
        list
    };
    let expected = sorted(home.fingerprints());
    assert_eq!(expected.len(), 3);
    assert_eq!(sorted(home.imported().listed_fingerprints()), expected);
}

#[test]
fn expired_signature() {
    let home = Home::with_key("Brief <brief@tests.test>");
    let past = ["--faked-system-time", "20200101T000000!", "--ignore-time-conflict", "--ignore-valid-from"];
    let args = [&past[..], &["--default-sig-expire", "1m"]].concat();
    let (data, signature) = home.sign("data", "content", &args);
    assert_error(home.imported().check(&data, &signature), DOMAIN, LRE_BADGPG, "expired signature");
}
