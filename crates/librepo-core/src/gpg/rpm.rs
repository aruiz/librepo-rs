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

//! Keys and signatures through rpm's library, in this process.
//!
//! A home directory has a file `<key ID>.pub` for every key.  DNF's
//! keyrings on Fedora are like that already, so it finds the keys it had.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::path::Path;
use std::ptr::{null_mut, NonNull};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::packets::{self, Certificate, KeyId, Signature};
use super::{GpgKey, GpgSubkey};
use crate::rcodes::{LrError, LrRc, LrResult};

/// The functions of rpmpgp.h and rpmcrypto.h used here.
mod ffi {
    use super::*;

    pub type Params = *mut c_void;
    pub type DigestCtx = *mut c_void;

    pub const TAG_SIGNATURE: c_uint = 2;
    pub const TAG_PUBLIC_KEY: c_uint = 6;
    pub const ARMOR_PUBKEY: c_int = 2;
    pub const RC_OK: c_int = 0;
    pub const RC_NOTTRUSTED: c_int = 3;

    unsafe extern "C" {
        pub fn pgpParsePkts(armor: *const c_char, pkt: *mut *mut u8, len: *mut usize) -> c_int;
        pub fn pgpArmorWrap(armor: c_int, data: *const u8, len: usize) -> *mut c_char;
        pub fn pgpPrtParams(pkts: *const u8, len: usize, tag: c_uint, ret: *mut Params) -> c_int;
        pub fn pgpPrtParamsSubkeys(
            pkts: *const u8,
            len: usize,
            main: Params,
            subkeys: *mut *mut Params,
            count: *mut c_int,
        ) -> c_int;
        pub fn pgpDigParamsSignID(params: Params) -> *const u8;
        pub fn pgpDigParamsFree(params: Params) -> Params;
        pub fn pgpPubkeyMerge(
            a: *const u8,
            a_len: usize,
            b: *const u8,
            b_len: usize,
            merged: *mut *mut u8,
            merged_len: *mut usize,
            flags: c_int,
        ) -> c_int;
        pub fn pgpVerifySignature2(
            key: Params,
            sig: Params,
            digest: DigestCtx,
            lints: *mut *mut c_char,
        ) -> c_int;
        pub fn rpmDigestInit(algorithm: c_int, flags: u32) -> DigestCtx;
        pub fn rpmDigestUpdate(ctx: DigestCtx, data: *const c_void, len: usize) -> c_int;
        pub fn rpmDigestFinal(
            ctx: DigestCtx,
            data: *mut *mut c_void,
            len: *mut usize,
            ascii: c_int,
        ) -> c_int;
    }
}

/// Memory that rpm allocated.
struct Allocated<T>(*mut T);

impl<T> Drop for Allocated<T> {
    fn drop(&mut self) {
        unsafe { libc::free(self.0.cast()) }
    }
}

impl Allocated<u8> {
    fn to_vec(&self, len: usize) -> Vec<u8> {
        if self.0.is_null() {
            return Vec::new();
        }
        unsafe { std::slice::from_raw_parts(self.0, len) }.to_vec()
    }
}

impl Allocated<c_char> {
    fn text(&self) -> Option<String> {
        let text = NonNull::new(self.0)?;
        Some(unsafe { CStr::from_ptr(text.as_ptr()) }.to_string_lossy().into_owned())
    }
}

/// A key or signature as rpm understands it.
struct Params(ffi::Params);

impl Drop for Params {
    fn drop(&mut self) {
        unsafe { ffi::pgpDigParamsFree(self.0) };
    }
}

impl Params {
    fn parse(packets: &[u8], tag: c_uint) -> Option<Params> {
        let mut params = null_mut();
        let rc = unsafe { ffi::pgpPrtParams(packets.as_ptr(), packets.len(), tag, &mut params) };
        let params = (!params.is_null()).then(|| Params(params))?;
        (rc == 0).then_some(params)
    }

    fn id(&self) -> KeyId {
        unsafe { *ffi::pgpDigParamsSignID(self.0).cast() }
    }

    /// The key with this ID: a certificate's primary key or a subkey.
    fn find_key(certificate: &[u8], id: KeyId) -> Option<Params> {
        let primary = Params::parse(certificate, ffi::TAG_PUBLIC_KEY)?;
        if primary.id() == id {
            return Some(primary);
        }
        let (mut subkeys, mut count) = (null_mut(), 0);
        let rc = unsafe {
            ffi::pgpPrtParamsSubkeys(
                certificate.as_ptr(),
                certificate.len(),
                primary.0,
                &mut subkeys,
                &mut count,
            )
        };
        let subkeys = Allocated(subkeys);
        if rc != 0 || subkeys.0.is_null() {
            return None;
        }
        // All of them are ours to free
        let subkeys: Vec<_> =
            (0..count as usize).map(|i| Params(unsafe { *subkeys.0.add(i) })).collect();
        subkeys.into_iter().find(|key| key.id() == id)
    }
}

struct Digest(ffi::DigestCtx);

impl Drop for Digest {
    fn drop(&mut self) {
        unsafe { ffi::rpmDigestFinal(self.0, null_mut(), null_mut(), 0) };
    }
}

impl Digest {
    fn new(algorithm: u8, data: &[u8]) -> Option<Digest> {
        let ctx = unsafe { ffi::rpmDigestInit(algorithm.into(), 0) };
        let digest = (!ctx.is_null()).then(|| Digest(ctx))?;
        let rc = unsafe { ffi::rpmDigestUpdate(digest.0, data.as_ptr().cast(), data.len()) };
        (rc == 0).then_some(digest)
    }
}

/// The packets of a file that may be armored, with text around the blocks.
fn dearmor(data: &[u8]) -> Option<Vec<u8>> {
    // Packets start with the high bit set, and text doesn't
    if data.first().is_some_and(|byte| byte & 0x80 != 0) {
        return Some(data.to_vec());
    }
    let text = String::from_utf8_lossy(data);
    let mut packets = Vec::new();
    for (start, _) in text.match_indices("-----BEGIN PGP ") {
        let block = &text[start..];
        let end = block.find("-----END PGP ")?;
        let end = block[end..].find('\n').map_or(block.len(), |newline| end + newline + 1);
        let block = CString::new(&block[..end]).ok()?;
        let (mut pkts, mut len) = (null_mut(), 0);
        let armor = unsafe { ffi::pgpParsePkts(block.as_ptr(), &mut pkts, &mut len) };
        let pkts = Allocated(pkts);
        if armor <= 0 {
            return None;
        }
        packets.extend(pkts.to_vec(len));
    }
    Some(packets)
}

fn armor(certificate: &[u8]) -> Option<String> {
    let text = unsafe {
        ffi::pgpArmorWrap(ffi::ARMOR_PUBKEY, certificate.as_ptr(), certificate.len())
    };
    Allocated(text).text()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn gpg_error(msg: impl Into<String>) -> LrError {
    LrError::new(LrRc::GpgError, msg)
}

pub fn import_key_from_memory(key: &[u8], home_dir: Option<&str>) -> LrResult<()> {
    let home = home_dir.ok_or_else(|| gpg_error("Key import failed: no home directory"))?;
    let no_key = || gpg_error("Key import failed: no valid OpenPGP key found");
    let data = dearmor(key).ok_or_else(no_key)?;
    let certificates = packets::certificates(&data).ok_or_else(no_key)?;
    // All or nothing
    for certificate in &certificates {
        let params = Params::parse(certificate.raw, ffi::TAG_PUBLIC_KEY).ok_or_else(no_key)?;
        if params.id() != certificate.id() {
            return Err(no_key());
        }
    }
    for certificate in &certificates {
        store(certificate, Path::new(home))
            .map_err(|e| gpg_error(format!("Key import failed: {e}")))?;
    }
    Ok(())
}

fn store(certificate: &Certificate, home: &Path) -> std::io::Result<()> {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let name = hex(&certificate.id());
    let path = home.join(format!("{name}.pub"));
    let merged;
    let content = match std::fs::read(&path) {
        // An older copy must not undo a revocation
        Ok(old) if old != certificate.raw => {
            merged = merge(&old, certificate.raw)
                .ok_or_else(|| std::io::Error::other(format!("cannot update {}", path.display())))?;
            &merged
        }
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => certificate.raw,
        Err(e) => return Err(e),
    };
    // Others may be reading it
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = home.join(format!(".{name}.{}.{n}", std::process::id()));
    std::fs::write(&tmp, content)
        .and_then(|()| std::fs::rename(&tmp, &path))
        .inspect_err(|_| drop(std::fs::remove_file(&tmp)))
}

fn merge(old: &[u8], new: &[u8]) -> Option<Vec<u8>> {
    let (mut merged, mut len) = (null_mut(), 0);
    let rc = unsafe {
        ffi::pgpPubkeyMerge(old.as_ptr(), old.len(), new.as_ptr(), new.len(), &mut merged, &mut len, 0)
    };
    let merged = Allocated(merged);
    (rc == ffi::RC_OK && !merged.0.is_null()).then(|| merged.to_vec(len))
}

/// The contents of the key files, by name.
fn stored_keys(home_dir: Option<&str>) -> LrResult<Vec<Vec<u8>>> {
    let Some(home) = home_dir else { return Ok(Vec::new()) };
    let failed = |e| gpg_error(format!("Cannot read the keys in {home}: {e}"));
    let entries = match std::fs::read_dir(home) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(failed(e)),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let name = entry.map_err(failed)?.file_name();
        let id = name.to_str().and_then(|name| name.strip_suffix(".pub"));
        if id.is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_hexdigit())) {
            paths.push(Path::new(home).join(name));
        }
    }
    paths.sort();
    paths.iter().map(|path| std::fs::read(path).map_err(failed)).collect()
}

/// Why a signature isn't good.
enum Problem {
    NoKey,
    KeyExpired,
    SignatureExpired,
    Bad(Option<String>),
}

fn check_one(sig: &Signature, data: &[u8], keys: &[Vec<u8>], now: u64) -> Result<(), Problem> {
    let bad = || Problem::Bad(None);
    // Not one that certifies a key, for example
    if sig.kind != packets::BINARY_SIGNATURE {
        return Err(bad());
    }
    let params = Params::parse(sig.raw, ffi::TAG_SIGNATURE).ok_or_else(bad)?;
    let issuer = sig.issuer.filter(|&id| id == params.id()).ok_or(Problem::NoKey)?;
    let mut problem = Problem::NoKey;
    for raw in keys {
        let certificates = packets::certificates(raw).unwrap_or_default();
        let Some(certificate) = certificates.first() else { continue };
        let Some(info) = certificate.keys.iter().find(|key| key.id == issuer) else { continue };
        let Some(key) = Params::find_key(certificate.raw, issuer) else { continue };

        let digest = Digest::new(sig.hash_algorithm, data).ok_or_else(bad)?;
        let mut lints = null_mut();
        let rc = unsafe { ffi::pgpVerifySignature2(key.0, params.0, digest.0, &mut lints) };
        let lints = Allocated(lints);
        problem = match rc {
            // rpm accepts what an expired key signed before it expired
            ffi::RC_OK if info.expired(now) || certificate.keys[0].expired(now) => Problem::KeyExpired,
            ffi::RC_OK if sig.expired(now) => Problem::SignatureExpired,
            ffi::RC_OK => return Ok(()),
            _ if sig.expired(now) => Problem::SignatureExpired,
            // Revoked keys and weak algorithms; rpm tells which
            ffi::RC_NOTTRUSTED => Problem::Bad(lints.text()),
            _ => bad(),
        };
    }
    Err(problem)
}

/// One good signature is enough, whatever the others are.
pub fn check_signature(sig: &[u8], data: &[u8], home_dir: Option<&str>) -> LrResult<()> {
    let sig = dearmor(sig).unwrap_or_default();
    let signatures = packets::signatures(&sig);
    let keys = stored_keys(home_dir)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs());
    let mut problems = Vec::new();
    for sig in &signatures {
        match check_one(sig, data, &keys, now) {
            Ok(()) => return Ok(()),
            Err(problem) => problems.push(problem),
        }
    }
    let rank = |problem: &Problem| match problem {
        Problem::NoKey => 0,
        Problem::KeyExpired => 1,
        Problem::SignatureExpired => 2,
        Problem::Bad(_) => 3,
    };
    let msg = match problems.into_iter().min_by_key(rank) {
        None => "Signature verify error - no signatures".to_string(),
        Some(Problem::NoKey) => "Signing key not found".to_string(),
        Some(Problem::KeyExpired) => "Bad PGP signature: key has expired".to_string(),
        Some(Problem::SignatureExpired) => "Bad PGP signature: signature has expired".to_string(),
        Some(Problem::Bad(None)) => "Bad PGP signature".to_string(),
        Some(Problem::Bad(Some(reason))) => format!("Bad PGP signature: {reason}"),
    };
    Err(LrError::new(LrRc::BadGpg, msg))
}

pub fn list_keys(export_keys: bool, home_dir: Option<&str>) -> LrResult<Vec<GpgKey>> {
    let mut result = Vec::new();
    for raw in stored_keys(home_dir)? {
        for certificate in packets::certificates(&raw).unwrap_or_default() {
            let subkeys = certificate.keys.iter().map(|key| GpgSubkey {
                id: hex(&key.id),
                fingerprint: hex(&key.fingerprint),
                timestamp: key.created.into(),
                can_sign: key.can_sign,
            });
            result.push(GpgKey {
                subkeys: subkeys.collect(),
                raw_key: if export_keys { armor(certificate.raw) } else { None },
                userids: certificate.user_ids,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNER: &[u8] = include_bytes!("../../../../test-data/keys/signer.asc");
    const REPOMD: &[u8] = include_bytes!("../../../../test-data/basic/repodata/repomd.xml");
    const SIGNATURE: &[u8] = include_bytes!("../../../../test-data/basic/repodata/repomd.xml.asc");

    fn gpg(home: &str, args: &[&str]) {
        let out = std::process::Command::new("gpg")
            .args(["--homedir", home, "--batch", "--quiet", "--passphrase", ""])
            .args(["--pinentry-mode", "loopback"])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn a_file_for_each_key() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().to_str().unwrap();
        for _ in 0..2 {
            import_key_from_memory(SIGNER, Some(path)).unwrap();
            let id = &list_keys(false, Some(path)).unwrap()[0].subkeys[0].id;
            let names: Vec<_> =
                std::fs::read_dir(path).unwrap().map(|f| f.unwrap().file_name()).collect();
            assert_eq!(names, [format!("{id}.pub").as_str()]);
        }
        let stored = &stored_keys(Some(path)).unwrap()[0];
        assert_eq!(*stored, dearmor(SIGNER).unwrap());
        check_signature(SIGNATURE, REPOMD, Some(path)).unwrap();

        let err = check_signature(SIGNATURE, REPOMD, None).unwrap_err();
        assert_eq!(err.msg, "Signing key not found");
        assert!(import_key_from_memory(SIGNER, None).is_err());
    }

    #[test]
    fn an_older_copy_does_not_undo_a_revocation() {
        let dir = tempfile::Builder::new().prefix("g").tempdir_in("/tmp").unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        let gpg = |args: &[&str]| gpg(&path(""), args);
        gpg(&["--quick-gen-key", "someone", "ed25519", "sign", "never"]);
        std::fs::write(path("data"), "data").unwrap();
        gpg(&["-o", &path("sig"), "--detach-sign", &path("data")]);
        gpg(&["-o", &path("before"), "--export"]);
        let revocation = std::fs::read_dir(path("openpgp-revocs.d")).unwrap().next().unwrap();
        let text = std::fs::read_to_string(revocation.unwrap().path()).unwrap();
        std::fs::write(path("revocation"), text.replace(":-----BEGIN", "-----BEGIN")).unwrap();
        gpg(&["--import", &path("revocation")]);
        gpg(&["-o", &path("after"), "--export"]);

        let [before, after, sig] =
            ["before", "after", "sig"].map(|name| std::fs::read(path(name)).unwrap());
        for order in [[&before, &after], [&after, &before]] {
            let home = tempfile::tempdir().unwrap();
            let home = home.path().to_str().unwrap();
            for key in order {
                import_key_from_memory(key, Some(home)).unwrap();
            }
            let err = check_signature(&sig, b"data", Some(home)).unwrap_err();
            assert!(err.msg.contains("revoked"), "{}", err.msg);
        }
    }

    /// rpm's verdict stands, and the error has its reason.
    #[test]
    fn sha1_signatures_are_bad() {
        let dir = tempfile::Builder::new().prefix("g").tempdir_in("/tmp").unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
        gpg(&path(""), &["--quick-gen-key", "someone", "rsa2048", "sign", "never"]);
        gpg(&path(""), &["-o", &path("key"), "--export"]);
        std::fs::write(path("data"), "data").unwrap();
        let home = tempfile::tempdir().unwrap();
        let home = home.path().to_str().unwrap();
        import_key_from_memory(&std::fs::read(path("key")).unwrap(), Some(home)).unwrap();
        for algorithm in ["SHA1", "SHA256", "SHA512"] {
            let sig = path(algorithm);
            gpg(&path(""), &["--digest-algo", algorithm, "-o", &sig, "--detach-sign", &path("data")]);
            let result = check_signature(&std::fs::read(sig).unwrap(), b"data", Some(home));
            match algorithm {
                "SHA1" => assert!(result.unwrap_err().msg.contains("SHA1")),
                _ => result.unwrap(),
            }
        }
    }

    /// Damaged keys and signatures are errors, not crashes.
    #[test]
    fn damaged_input() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().to_str().unwrap();
        import_key_from_memory(SIGNER, Some(path)).unwrap();
        let (key, sig) = (dearmor(SIGNER).unwrap(), dearmor(SIGNATURE).unwrap());
        for len in 0..sig.len() {
            check_signature(&sig[..len], REPOMD, Some(path)).unwrap_err();
        }
        for i in 0..key.len() {
            for value in [0, 0xff, key[i] ^ 1, key[i] ^ 0x80] {
                let mut damaged = key.clone();
                damaged[i] = value;
                packets::certificates(&damaged);
                packets::certificates(&damaged[i..]);
                packets::certificates(&key[..i]);
            }
        }
        for i in 0..sig.len() {
            let mut damaged = sig.clone();
            damaged[i] ^= 0x41;
            // Some bytes aren't covered by the signature
            let _ = check_signature(&damaged, REPOMD, Some(path));
        }
        let mut other = REPOMD.to_vec();
        other[0] ^= 1;
        check_signature(&sig, &other, Some(path)).unwrap_err();
    }
}
