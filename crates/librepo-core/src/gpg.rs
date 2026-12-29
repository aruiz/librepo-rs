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

//! OpenPGP keys and signatures.
//!
//! The work is done by one of two backends: the `gpg` program or, with the
//! `rpm` feature, rpm's library.

#[cfg(not(feature = "rpm"))]
#[path = "gpg/command.rs"]
mod backend;
#[cfg(feature = "rpm")]
#[path = "gpg/packets.rs"]
mod packets;
#[cfg(feature = "rpm")]
#[path = "gpg/rpm.rs"]
mod backend;

use crate::rcodes::{LrError, LrResult, LrRc};

/// Rust side of `LrGpgSubkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpgSubkey {
    pub id: String,
    pub fingerprint: String,
    /// Creation timestamp (-1 invalid, 0 unavailable).
    pub timestamp: i64,
    pub can_sign: bool,
}

/// Rust side of `LrGpgKey` (first subkey is the primary key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpgKey {
    pub userids: Vec<String>,
    pub subkeys: Vec<GpgSubkey>,
    /// ASCII-armored export (only with `export = true`).
    pub raw_key: Option<String>,
}

/// `lr_gpg_import_key_from_memory`.
pub fn import_key_from_memory(key: &[u8], home_dir: Option<&str>) -> LrResult<()> {
    backend::import_key_from_memory(key, home_dir)
}

/// `lr_gpg_import_key`.
pub fn import_key(key_fn: &str, home_dir: Option<&str>) -> LrResult<()> {
    let data = std::fs::read(key_fn).map_err(|e| {
        LrError::new(LrRc::Io, format!("Cannot open file {}: {}", key_fn, e))
    })?;
    import_key_from_memory(&data, home_dir)
}

/// `lr_gpg_import_key_from_fd`.
pub fn import_key_from_fd(mut key_fd: std::fs::File, home_dir: Option<&str>) -> LrResult<()> {
    let mut data = Vec::new();
    use std::io::Read;
    key_fd
        .read_to_end(&mut data)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot read key: {}", e)))?;
    import_key_from_memory(&data, home_dir)
}

/// `lr_gpg_check_signature` (detached, path based).
pub fn check_signature(
    signature_fn: &str,
    data_fn: &str,
    home_dir: Option<&str>,
) -> LrResult<()> {
    let sig = std::fs::read(signature_fn)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open file {}: {}", signature_fn, e)))?;
    let data = std::fs::read(data_fn)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot open file {}: {}", data_fn, e)))?;
    backend::check_signature(&sig, &data, home_dir)
}

/// `lr_gpg_check_signature_fd`.
pub fn check_signature_fd(
    signature_fd: std::fs::File,
    data_fd: std::fs::File,
    home_dir: Option<&str>,
) -> LrResult<()> {
    let sig = read_all_fd(signature_fd)?;
    let data = read_all_fd(data_fd)?;
    backend::check_signature(&sig, &data, home_dir)
}

fn read_all_fd(mut fd: std::fs::File) -> LrResult<Vec<u8>> {
    let mut data = Vec::new();
    use std::io::Read;
    fd.read_to_end(&mut data)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot read fd: {}", e)))?;
    Ok(data)
}

/// `lr_gpg_list_keys`.
///
/// Returns keys with their subkeys (first subkey = primary key) and,
/// with `export_keys = true`, the ASCII-armored export of each key.
pub fn list_keys(export_keys: bool, home_dir: Option<&str>) -> LrResult<Vec<GpgKey>> {
    backend::list_keys(export_keys, home_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-data");
    /// The key that signed the repository, and another one.
    const SIGNER: &[u8] = include_bytes!("../../../test-data/keys/signer.asc");
    const STRANGER: &[u8] = include_bytes!("../../../test-data/keys/stranger.asc");
    /// Fingerprints of the signer's primary key and subkey.
    const SIGNER_FINGERPRINTS: &str = include_str!("../../../test-data/keys/signer.fpr");
    /// When the data generator says the keys were made.
    const KEY_TIME: i64 = 1721310600;

    fn repomd() -> String {
        format!("{DATA}/basic/repodata/repomd.xml")
    }

    fn signature() -> String {
        format!("{DATA}/basic/repodata/repomd.xml.asc")
    }

    fn tmp_home() -> String {
        crate::util::gettmpdir()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn signatures_need_the_right_data_and_a_known_key() {
        let home = tmp_home();
        import_key_from_memory(SIGNER, Some(&home)).unwrap();
        check_signature(&signature(), &repomd(), Some(&home)).unwrap();

        // One changed byte
        let mut damaged = std::fs::read(repomd()).unwrap();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 1;
        let damaged_path = format!("{home}/damaged.xml");
        std::fs::write(&damaged_path, damaged).unwrap();
        let err = check_signature(&signature(), &damaged_path, Some(&home)).unwrap_err();
        assert_eq!(err.code, LrRc::BadGpg);
        assert_eq!(err.msg, "Bad PGP signature");

        // A good signature is no use until its key is imported
        let by_stranger = format!("{DATA}/keys/repomd.xml.stranger.asc");
        let err = check_signature(&by_stranger, &repomd(), Some(&home)).unwrap_err();
        assert_eq!(err.code, LrRc::BadGpg);
        assert!(err.msg.contains("Signing key not found"), "got: {}", err.msg);
        import_key_from_memory(STRANGER, Some(&home)).unwrap();
        check_signature(&by_stranger, &repomd(), Some(&home)).unwrap();

        crate::util::remove_dir(&home);
    }

    #[test]
    fn importing_something_else_than_a_key_fails() {
        let home = tmp_home();
        let err = import_key_from_memory(b"not a key", Some(&home)).unwrap_err();
        assert!(err.code == LrRc::GpgError || err.code == LrRc::Io);
        crate::util::remove_dir(&home);
    }

    #[test]
    fn lists_and_exports_keys() {
        let home = tmp_home();
        assert!(list_keys(false, Some(&home)).unwrap().is_empty());

        import_key_from_memory(SIGNER, Some(&home)).unwrap();
        let keys = list_keys(true, Some(&home)).unwrap();
        assert_eq!(keys.len(), 1);
        let key = &keys[0];
        assert_eq!(key.userids, ["librepo-rs test key, signer <signer@example.org>"]);

        let fingerprints: Vec<_> = SIGNER_FINGERPRINTS.lines().collect();
        assert_eq!(fingerprints.len(), 2);
        assert_eq!(key.subkeys.len(), 2);
        for (subkey, fingerprint) in key.subkeys.iter().zip(fingerprints) {
            assert_eq!(subkey.fingerprint, fingerprint);
            assert_eq!(subkey.id, fingerprint[24..]);
            assert_eq!(subkey.timestamp, KEY_TIME);
        }
        assert!(key.subkeys[0].can_sign);
        assert!(!key.subkeys[1].can_sign, "the subkey only encrypts");

        // The export is the same key
        let exported = key.raw_key.as_deref().unwrap();
        assert!(exported.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----"));
        let other_home = tmp_home();
        import_key_from_memory(exported.as_bytes(), Some(&other_home)).unwrap();
        check_signature(&signature(), &repomd(), Some(&other_home)).unwrap();

        crate::util::remove_dir(&home);
        crate::util::remove_dir(&other_home);
    }

    /// Run gpg as if a year or month had just begun or, with `None`, now.
    fn gpg(home: &str, date: Option<&str>, args: &[&str]) {
        let mut gpg = std::process::Command::new("gpg");
        gpg.args(["--homedir", home, "--batch", "--quiet", "--yes", "--passphrase", ""]);
        gpg.args(["--pinentry-mode", "loopback"]);
        if let Some(date) = date {
            let (year, month) = date.split_once('-').unwrap_or((date, "01"));
            gpg.args(["--faked-system-time", &format!("{year}{month}01T000000")]);
        }
        let out = gpg.args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Fingerprints of a key and its subkeys.
    fn list(home: &str, name: &str) -> Vec<String> {
        let out = std::process::Command::new("gpg")
            .args(["--homedir", home, "--batch", "--with-colons", "--list-keys", name])
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        let fingerprints = out.lines().filter(|line| line.starts_with("fpr:"));
        fingerprints.map(|line| line.split(':').nth(9).unwrap().to_string()).collect()
    }

    /// gpg reports these with VALIDSIG as well, and exits with 0 for some.
    #[test]
    fn expired_and_revoked_signatures_are_bad() {
        // The keys are made in one place and used in another
        let maker = tmp_home();
        let path = |name: &str| format!("{maker}/{name}");
        std::fs::write(path("data"), "data").unwrap();
        for (name, expire) in [("expired", "1y"), ("revoked", "never"), ("good", "never")] {
            gpg(&maker, Some("2020"), &["--quick-gen-key", name, "ed25519", "sign", expire]);
            let sig = path(name);
            gpg(&maker, Some("2020"), &["-u", name, "-o", &sig, "--detach-sign", &path("data")]);
        }
        let sig = path("expired-signature");
        let args = ["--default-sig-expire", "1y", "-u", "good", "-o", &sig, "--detach-sign"];
        gpg(&maker, Some("2020"), &[&args[..], &[&path("data")]].concat());

        for (name, expire) in [("expired-subkey", "1y"), ("revoked-subkey", "never")] {
            gpg(&maker, Some("2020"), &["--quick-gen-key", name, "ed25519", "cert", "never"]);
            let key = list(&maker, name).remove(0);
            gpg(&maker, Some("2020"), &["--quick-add-key", &key, "ed25519", "sign", expire]);
            let sig = path(name);
            gpg(&maker, Some("2020"), &["-u", name, "-o", &sig, "--detach-sign", &path("data")]);
        }
        let key = list(&maker, "revoked-subkey").remove(0);
        std::fs::write(path("commands"), "key 1\nrevkey\ny\n0\n\ny\nsave\n").unwrap();
        gpg(&maker, None, &["--command-file", &path("commands"), "--no-batch", "--no-tty", "--edit-key", &key]);

        let revocations = std::fs::read_dir(path("openpgp-revocs.d")).unwrap();
        for file in revocations.map(|f| f.unwrap().path()) {
            let text = std::fs::read_to_string(&file).unwrap();
            if text.contains("revoked") {
                let import = path("revocation");
                std::fs::write(&import, text.replace(":-----BEGIN", "-----BEGIN")).unwrap();
                gpg(&maker, None, &["--import", &import]);
            }
        }

        let home = tmp_home();
        gpg(&maker, None, &["-o", &path("keys"), "--export"]);
        import_key(&path("keys"), Some(&home)).unwrap();

        let check = |name: &str| check_signature(&path(name), &path("data"), Some(&home));
        check("good").unwrap();
        for (name, reason) in [
            ("expired", "key has expired"),
            ("expired-signature", "signature has expired"),
            ("revoked", "Bad PGP signature"),
            ("expired-subkey", "key has expired"),
            ("revoked-subkey", "Bad PGP signature"),
        ] {
            let err = check(name).expect_err(name);
            assert_eq!(err.code, LrRc::BadGpg, "{name}");
            assert!(err.msg.contains(reason), "{name}: {}", err.msg);

            // Next to a good signature it does no harm.  gpg stops at an
            // expired signature, so that one has to come last.
            let [bad, good] = [name, "good"].map(|name| std::fs::read(path(name)).unwrap());
            std::fs::write(path("both"), [&good[..], &bad].concat()).unwrap();
            check("both").unwrap_or_else(|e| panic!("good and {name}: {}", e.msg));
            if name != "expired-signature" {
                std::fs::write(path("both"), [&bad[..], &good].concat()).unwrap();
                check("both").unwrap_or_else(|e| panic!("{name} and good: {}", e.msg));
            }
        }
        crate::util::remove_dir(&maker);
        crate::util::remove_dir(&home);
    }

    /// The owner can renew a key, and nobody else can.
    #[test]
    fn renewed_keys_are_good() {
        let maker = tmp_home();
        let path = |name: &str| format!("{maker}/{name}");
        std::fs::write(path("data"), "data").unwrap();
        for name in ["renewed", "certified", "other"] {
            let expire = if name == "other" { "never" } else { "1y" };
            gpg(&maker, Some("2020"), &["--quick-gen-key", name, "ed25519", "default", expire]);
            let sig = path(name);
            gpg(&maker, Some("2020"), &["-u", name, "-o", &sig, "--detach-sign", &path("data")]);
        }
        let certified = list(&maker, "certified").remove(0);
        // Within its first year, but later than its own signatures
        gpg(&maker, Some("2020-06"), &["-u", "other", "--quick-sign-key", &certified]);
        gpg(&maker, None, &["--quick-set-expire", &list(&maker, "renewed")[0], "never"]);
        gpg(&maker, None, &["-o", &path("keys"), "--export"]);

        let home = tmp_home();
        import_key(&path("keys"), Some(&home)).unwrap();
        let check = |name: &str| check_signature(&path(name), &path("data"), Some(&home));
        check("other").unwrap();
        check("renewed").unwrap();
        let err = check("certified").unwrap_err();
        assert!(err.msg.contains("key has expired"), "{}", err.msg);
        crate::util::remove_dir(&maker);
        crate::util::remove_dir(&home);
    }

    #[test]
    fn a_key_that_only_certifies_cannot_sign() {
        let maker = tmp_home();
        let keys = format!("{maker}/keys");
        for (name, algorithm, usage) in [
            ("certifies", "rsa2048", "cert"),
            ("signs", "rsa2048", "sign"),
            ("both", "ed25519", "cert,sign"),
        ] {
            gpg(&maker, None, &["--quick-gen-key", name, algorithm, usage, "never"]);
        }
        gpg(&maker, None, &["--armor", "-o", &keys, "--export"]);
        let home = tmp_home();
        import_key(&keys, Some(&home)).unwrap();
        let mut found: Vec<_> = list_keys(false, Some(&home))
            .unwrap()
            .into_iter()
            .map(|key| (key.userids[0].clone(), key.subkeys[0].can_sign))
            .collect();
        found.sort();
        let expected = [("both", true), ("certifies", false), ("signs", true)];
        assert_eq!(found, expected.map(|(name, signs)| (name.to_string(), signs)));
        crate::util::remove_dir(&maker);
        crate::util::remove_dir(&home);
    }

    #[test]
    fn import_from_file() {
        let home = tmp_home();
        import_key(&format!("{DATA}/keys/signer.asc"), Some(&home)).unwrap();
        check_signature(&signature(), &repomd(), Some(&home)).unwrap();
        crate::util::remove_dir(&home);
    }
}
