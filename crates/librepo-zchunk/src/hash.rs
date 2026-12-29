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

//! Zchunk hash types.

use std::fmt;

use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};

/// Hash identifiers as stored in zchunk files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashType {
    Sha1 = 0,
    Sha256 = 1,
    Sha512 = 2,
    /// The first 128 bits of SHA-512 (not FIPS SHA-512/t).
    Sha512_128 = 3,
}

impl HashType {
    pub fn from_id(id: u64) -> Option<HashType> {
        Some(match id {
            0 => HashType::Sha1,
            1 => HashType::Sha256,
            2 => HashType::Sha512,
            3 => HashType::Sha512_128,
            _ => return None,
        })
    }

    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn digest_size(self) -> usize {
        match self {
            HashType::Sha1 => 20,
            HashType::Sha256 => 32,
            HashType::Sha512 => 64,
            HashType::Sha512_128 => 16,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            HashType::Sha1 => "SHA-1",
            HashType::Sha256 => "SHA-256",
            HashType::Sha512 => "SHA-512",
            HashType::Sha512_128 => "SHA-512/128",
        }
    }

    pub fn hasher(self) -> Hasher {
        match self {
            HashType::Sha1 => Hasher::Sha1(Sha1::new()),
            HashType::Sha256 => Hasher::Sha256(Sha256::new()),
            HashType::Sha512 => Hasher::Sha512(Sha512::new(), 64),
            HashType::Sha512_128 => Hasher::Sha512(Sha512::new(), 16),
        }
    }

    /// Digest of `data` in one call.
    pub fn digest(self, data: &[u8]) -> Digest {
        let mut hasher = self.hasher();
        hasher.update(data);
        hasher.finish()
    }
}

/// A running hash.
#[derive(Clone)]
pub enum Hasher {
    Sha1(Sha1),
    Sha256(Sha256),
    /// SHA-512 truncated to the given number of bytes.
    Sha512(Sha512, usize),
}

impl Hasher {
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
            Hasher::Sha512(h, _) => h.update(data),
        }
    }

    pub fn finish(self) -> Digest {
        match self {
            Hasher::Sha1(h) => Digest::new(&h.finalize()),
            Hasher::Sha256(h) => Digest::new(&h.finalize()),
            Hasher::Sha512(h, len) => Digest::new(&h.finalize()[..len]),
        }
    }
}

/// A finished digest, stored inline: 64 bytes cover every zchunk hash.
#[derive(Clone, Copy)]
pub struct Digest {
    bytes: [u8; 64],
    len: u8,
}

impl Digest {
    fn new(bytes: &[u8]) -> Digest {
        let mut out = Digest {
            bytes: [0; 64],
            len: bytes.len() as u8,
        };
        out.bytes[..bytes.len()].copy_from_slice(bytes);
        out
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

impl std::ops::Deref for Digest {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl PartialEq<[u8]> for Digest {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_bytes() == other
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_hex(self))
    }
}

/// Lowercase hex encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0xf)] as char);
    }
    out
}

/// Decode a hex string (either case); `None` on odd length or a non-hex digit.
pub fn from_hex(hex: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let bytes = hex.as_bytes();
    let (pairs, odd) = bytes.as_chunks::<2>();
    if !odd.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[hi, lo]| Some(nibble(*hi)? << 4 | nibble(*lo)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_match_reference_values() {
        assert_eq!(
            to_hex(&HashType::Sha1.digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            to_hex(&HashType::Sha256.digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let sha512 = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                      2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
        assert_eq!(to_hex(&HashType::Sha512.digest(b"abc")), sha512);
        assert_eq!(
            to_hex(&HashType::Sha512_128.digest(b"abc")),
            &sha512[..32],
            "SHA-512/128 is truncated SHA-512"
        );
    }

    #[test]
    fn streaming_equals_one_shot() {
        for kind in [HashType::Sha1, HashType::Sha256, HashType::Sha512, HashType::Sha512_128] {
            let mut h = kind.hasher();
            h.update(b"a");
            h.update(b"bc");
            assert_eq!(h.finish().as_bytes(), kind.digest(b"abc").as_bytes());
            assert_eq!(kind.digest(b"").len(), kind.digest_size());
            assert_eq!(HashType::from_id(u64::from(kind.id())), Some(kind));
        }
        assert_eq!(HashType::from_id(4), None);
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(from_hex("00ff7A"), Some(vec![0, 255, 0x7a]));
        assert_eq!(to_hex(&[0, 255, 0x7a]), "00ff7a");
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
    }
}
