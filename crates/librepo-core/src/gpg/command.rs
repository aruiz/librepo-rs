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

//! Keys and signatures through the `gpg` program.
//!
//! Drives the system `gpg` executable with machine-readable output
//! (`--with-colons`, `--status-fd`) for detached signature verification,
//! key import and key listing/export.  Keys are in a GnuPG home.

use std::io::Write;
use std::process::{Command, Stdio};

use super::{GpgKey, GpgSubkey};
use crate::rcodes::{LrError, LrResult, LrRc};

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

/// Detached-signature verification.
///
/// Uses `gpg --status-fd` to classify the failure exactly like the gpgme
/// backend: missing key vs expired key/signature vs bad signature vs
/// operational error.
pub fn check_signature(sig: &[u8], data: &[u8], home_dir: Option<&str>) -> LrResult<()> {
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
