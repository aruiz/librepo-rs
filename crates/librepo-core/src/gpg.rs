// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! GPG operations backed by the `gpg` binary.
//!
//! Drives the system `gpg` executable with machine-readable output
//! (`--with-colons`, `--status-fd`) for detached signature verification,
//! key import and key listing/export.

use std::io::Write;
use std::process::{Command, Stdio};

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

const GPG_BIN: &str = "gpg";

fn base_args(home_dir: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = vec!["--batch".into(), "--quiet".into(), "--no-tty".into()];
    if let Some(dir) = home_dir {
        args.push("--homedir".into());
        args.push(dir.to_string());
    }
    args
}

fn run_gpg(args: &[String], stdin_data: Option<&[u8]>) -> LrResult<(bool, String, String)> {
    let mut cmd = Command::new(GPG_BIN);
    cmd.args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| LrError::new(LrRc::GpgError, format!("Cannot run gpg: {}", e)))?;
    if let Some(data) = stdin_data {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(data)
            .map_err(|e| LrError::new(LrRc::GpgError, format!("gpg write failed: {}", e)))?;
        drop(child.stdin.take());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| LrError::new(LrRc::GpgError, format!("gpg wait failed: {}", e)))?;
    let ok = out.status.success();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((ok, stdout, stderr))
}

/// `lr_gpg_import_key_from_memory`.
pub fn import_key_from_memory(key: &[u8], home_dir: Option<&str>) -> LrResult<()> {
    let mut args = base_args(home_dir);
    args.push("--import".into());
    let (ok, _out, stderr) = run_gpg(&args, Some(key))?;
    if !ok {
        return Err(LrError::new(
            LrRc::GpgError,
            format!("Key import failed: {}", stderr.trim()),
        ));
    }
    Ok(())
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
    check_signature_impl(&sig, &data, home_dir)
}

/// `lr_gpg_check_signature_fd`.
pub fn check_signature_fd(
    signature_fd: std::fs::File,
    data_fd: std::fs::File,
    home_dir: Option<&str>,
) -> LrResult<()> {
    let sig = read_all_fd(signature_fd)?;
    let data = read_all_fd(data_fd)?;
    check_signature_impl(&sig, &data, home_dir)
}

fn read_all_fd(mut fd: std::fs::File) -> LrResult<Vec<u8>> {
    let mut data = Vec::new();
    use std::io::Read;
    fd.read_to_end(&mut data)
        .map_err(|e| LrError::new(LrRc::Io, format!("Cannot read fd: {}", e)))?;
    Ok(data)
}

/// Detached-signature verification.
///
/// Uses `gpg --status-fd` to classify the failure exactly like the gpgme
/// backend: missing key vs expired key/signature vs bad signature vs
/// operational error.
fn check_signature_impl(sig: &[u8], data: &[u8], home_dir: Option<&str>) -> LrResult<()> {
    let dir = crate::util::gettmpdir()
        .ok_or_else(|| LrError::new(LrRc::CannotCreateTmp, "Cannot create temp dir"))?;
    let result = check_signature_in(&dir, sig, data, home_dir);
    crate::util::remove_dir(dir.to_str().unwrap_or_default());
    result
}

fn check_signature_in(
    dir: &std::path::Path,
    sig: &[u8],
    data: &[u8],
    home_dir: Option<&str>,
) -> LrResult<()> {
    let sig_path = dir.join("sig");
    let data_path = dir.join("data");
    std::fs::write(&sig_path, sig)
        .map_err(|e| LrError::new(LrRc::Io, format!("write sig: {}", e)))?;
    std::fs::write(&data_path, data)
        .map_err(|e| LrError::new(LrRc::Io, format!("write data: {}", e)))?;

    let mut args = base_args(home_dir);
    args.push("--status-fd".into());
    args.push("1".into());
    args.push("--verify".into());
    args.push(sig_path.to_string_lossy().into_owned());
    args.push(data_path.to_string_lossy().into_owned());
    let (_ok, status, _stderr) = run_gpg(&args, None)?;

    let mut saw_signature_status = false;
    let mut goodsig = false;
    let mut no_pubkey = false;
    let mut key_expired = false;
    let mut sig_expired = false;

    for line in status.lines() {
        let payload = match line.strip_prefix("[GNUPG:] ") {
            Some(p) => p,
            None => continue,
        };
        let mut parts = payload.split_whitespace();
        match parts.next().unwrap_or("") {
            // One good signature is enough, whatever the others are.
            // VALIDSIG doesn't count: gpg also prints it after EXPSIG,
            // EXPKEYSIG and REVKEYSIG.
            "GOODSIG" => {
                saw_signature_status = true;
                goodsig = true;
            }
            "ERRSIG" => {
                saw_signature_status = true;
                // reason field 8: 9 = no public key
                let reason = parts.clone().skip(6).next();
                if reason == Some("9") {
                    no_pubkey = true;
                }
            }
            "NO_PUBKEY" => {
                no_pubkey = true;
            }
            "KEYEXPIRED" => {
                key_expired = true;
            }
            "SIGEXPIRED" | "EXPSIG" => {
                saw_signature_status = true;
                sig_expired = true;
            }
            "BADSIG" | "EXPKEYSIG" | "REVKEYSIG" => {
                saw_signature_status = true;
            }
            _ => {}
        }
    }

    if goodsig {
        return Ok(());
    }
    if !saw_signature_status {
        return Err(LrError::new(
            LrRc::BadGpg,
            "Signature verify error - no signatures",
        ));
    }
    if no_pubkey {
        return Err(LrError::new(LrRc::BadGpg, "Signing key not found"));
    }
    if key_expired {
        return Err(LrError::new(LrRc::BadGpg, "Bad PGP signature: key has expired"));
    }
    if sig_expired {
        return Err(LrError::new(
            LrRc::BadGpg,
            "Bad PGP signature: signature has expired",
        ));
    }
    Err(LrError::new(LrRc::BadGpg, "Bad PGP signature"))
}

/// `lr_gpg_list_keys`.
///
/// Returns keys with their subkeys (first subkey = primary key) and,
/// with `export_keys = true`, the ASCII-armored export of each key.
pub fn list_keys(export_keys: bool, home_dir: Option<&str>) -> LrResult<Vec<GpgKey>> {
    let mut args = base_args(home_dir);
    args.push("--with-colons".into());
    args.push("--list-keys".into());
    let (ok, out, stderr) = run_gpg(&args, None)?;

    if !ok {
        let err_str = stderr.trim();
        if err_str.contains("No public key") || err_str.contains("no public key") {
            // Empty keyring is not an error
            return Ok(Vec::new());
        }
        return Err(LrError::new(LrRc::GpgError, format!("Key listing failed: {}", err_str)));
    }

    // Parse colon records: pub/sub + fpr + uid lines
    #[derive(Default)]
    struct RawSub {
        keyid: String,
        fingerprint: String,
        timestamp: i64,
        capabilities: String,
    }
    let mut keys: Vec<(Vec<String>, Vec<RawSub>)> = Vec::new();
    let mut cur_uids: Vec<String> = Vec::new();
    let mut cur_subs: Vec<RawSub> = Vec::new();
    let mut in_pub = false;

    for line in out.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.first().copied().unwrap_or("") {
            "pub" => {
                if in_pub {
                    keys.push((std::mem::take(&mut cur_uids), std::mem::take(&mut cur_subs)));
                }
                in_pub = true;
                cur_subs.push(RawSub {
                    keyid: fields.get(4).unwrap_or(&"").to_string(),
                    fingerprint: String::new(),
                    timestamp: fields
                        .get(5)
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0),
                    capabilities: fields.get(11).unwrap_or(&"").to_string(),
                });
            }
            "sub" => {
                cur_subs.push(RawSub {
                    keyid: fields.get(4).unwrap_or(&"").to_string(),
                    fingerprint: String::new(),
                    timestamp: fields
                        .get(5)
                        .and_then(|s| s.parse::<i64>().ok())
                        .unwrap_or(0),
                    capabilities: fields.get(11).unwrap_or(&"").to_string(),
                });
            }
            "fpr" => {
                if let Some(sub) = cur_subs.last_mut() {
                    sub.fingerprint = fields.get(9).unwrap_or(&"").to_string();
                }
            }
            "uid" => {
                let uid = fields.get(9).unwrap_or(&"").to_string();
                if !uid.is_empty() {
                    cur_uids.push(uid);
                }
            }
            _ => {}
        }
    }
    if in_pub {
        keys.push((cur_uids, cur_subs));
    }

    let mut result = Vec::new();
    for (uids, subs) in keys {
        let subkeys: Vec<GpgSubkey> = subs
            .into_iter()
            .map(|s| GpgSubkey {
                id: s.keyid,
                fingerprint: s.fingerprint,
                timestamp: s.timestamp,
                can_sign: s.capabilities.contains('s'),
            })
            .collect();
        let raw_key = if export_keys {
            match subkeys.first() {
                Some(primary) if !primary.fingerprint.is_empty() => {
                    export_key(&primary.fingerprint, home_dir)?
                }
                _ => None,
            }
        } else {
            None
        };
        result.push(GpgKey {
            userids: uids,
            subkeys,
            raw_key,
        });
    }
    Ok(result)
}

fn export_key(fingerprint: &str, home_dir: Option<&str>) -> LrResult<Option<String>> {
    let mut args = base_args(home_dir);
    args.push("--armor".into());
    args.push("--export".into());
    args.push(fingerprint.to_string());
    let (ok, out, stderr) = run_gpg(&args, None)?;
    if !ok {
        return Err(LrError::new(
            LrRc::GpgError,
            format!("Key export failed: {}", stderr.trim()),
        ));
    }
    if out.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(out))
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

    /// Run gpg as if it were 2020 or, with `None`, now.
    fn gpg(home: &str, year: Option<&str>, args: &[&str]) {
        let mut gpg = std::process::Command::new("gpg");
        gpg.args(["--homedir", home, "--batch", "--quiet", "--yes", "--passphrase", ""]);
        gpg.args(["--pinentry-mode", "loopback"]);
        if let Some(year) = year {
            gpg.args(["--faked-system-time", &format!("{year}0101T000000")]);
        }
        let out = gpg.args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// gpg reports these with VALIDSIG as well, and exits with 0 for some.
    #[test]
    fn expired_and_revoked_signatures_are_bad() {
        let home = tmp_home();
        let path = |name: &str| format!("{home}/{name}");
        std::fs::write(path("data"), "data").unwrap();
        for (name, expire) in [("expired", "1y"), ("revoked", "never"), ("good", "never")] {
            gpg(&home, Some("2020"), &["--quick-gen-key", name, "ed25519", "sign", expire]);
            let sig = path(name);
            gpg(&home, Some("2020"), &["-u", name, "-o", &sig, "--detach-sign", &path("data")]);
        }
        let sig = path("expired-signature");
        let args = ["--default-sig-expire", "1y", "-u", "good", "-o", &sig, "--detach-sign"];
        gpg(&home, Some("2020"), &[&args[..], &[&path("data")]].concat());

        let revocations = std::fs::read_dir(path("openpgp-revocs.d")).unwrap();
        for file in revocations.map(|f| f.unwrap().path()) {
            let text = std::fs::read_to_string(&file).unwrap();
            if text.contains("revoked") {
                let import = path("revocation");
                std::fs::write(&import, text.replace(":-----BEGIN", "-----BEGIN")).unwrap();
                gpg(&home, None, &["--import", &import]);
            }
        }

        let check = |name: &str| check_signature(&path(name), &path("data"), Some(&home));
        check("good").unwrap();
        for (name, reason) in [
            ("expired", "key has expired"),
            ("expired-signature", "signature has expired"),
            ("revoked", "Bad PGP signature"),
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
