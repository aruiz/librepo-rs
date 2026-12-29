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

//! What rpm's library doesn't tell about OpenPGP keys (RFC 9580): all the
//! user IDs, which keys can sign, and when keys expire.
//!
//! This only reads; nothing here is checked cryptographically.  Whoever
//! could forge the expiry of a key would still need its secret part to
//! sign anything with it, and rpm checks the signatures.

use sha1::{Digest, Sha1};
use sha2::Sha256;

const SIGNATURE: u8 = 2;
const PUBLIC_KEY: u8 = 6;
const USER_ID: u8 = 13;
const PUBLIC_SUBKEY: u8 = 14;

/// A detached signature of a file's bytes.
pub const BINARY_SIGNATURE: u8 = 0x00;
const SUBKEY_BINDING: u8 = 0x18;
const DIRECT_KEY: u8 = 0x1f;

pub type KeyId = [u8; 8];

struct Packet<'a> {
    tag: u8,
    body: &'a [u8],
    /// With its header.
    raw: &'a [u8],
}

fn number(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b))
}

/// Take `n` bytes off the front.
fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = data.split_at_checked(n)?;
    *data = tail;
    Some(head)
}

/// A length in the format that packets and subpackets share.
fn length(data: &mut &[u8], two_octets_until: u8) -> Option<usize> {
    let first = take(data, 1)?[0];
    match first {
        0..192 => Some(first.into()),
        255 => take(data, 4).map(number),
        _ if first < two_octets_until => {
            Some((usize::from(first) - 192) * 256 + number(take(data, 1)?) + 192)
        }
        // Partial lengths are only for data, not for keys and signatures
        _ => None,
    }
}

/// The packets, or `None` if something else is among them.
fn packets(mut data: &[u8]) -> Option<Vec<Packet<'_>>> {
    let mut result = Vec::new();
    while !data.is_empty() {
        let start = data;
        let header = take(&mut data, 1)?[0];
        let (tag, len) = match header >> 6 {
            0b11 => (header & 0x3f, length(&mut data, 224)?),
            0b10 if header & 3 != 3 => {
                (header >> 2 & 0xf, number(take(&mut data, 1 << (header & 3))?))
            }
            _ => return None,
        };
        let body = take(&mut data, len)?;
        result.push(Packet { tag, body, raw: &start[..start.len() - data.len()] });
    }
    Some(result)
}

#[derive(Default)]
pub struct Signature<'a> {
    pub kind: u8,
    pub hash_algorithm: u8,
    pub issuer: Option<KeyId>,
    created: u32,
    /// Seconds from its creation.
    expires: Option<u32>,
    /// Seconds from the creation of the key it is about.
    key_expires: Option<u32>,
    key_flags: Option<u8>,
    pub raw: &'a [u8],
}

impl<'a> Signature<'a> {
    fn parse(packet: &Packet<'a>) -> Option<Signature<'a>> {
        let mut body = packet.body;
        let head = take(&mut body, 4)?;
        let width = match head[0] {
            4 => 2,
            6 => 4,
            _ => return None,
        };
        let mut sig = Signature { kind: head[1], hash_algorithm: head[3], raw: packet.raw, ..Default::default() };
        for hashed in [true, false] {
            let len = number(take(&mut body, width)?);
            let mut area = take(&mut body, len)?;
            while !area.is_empty() {
                let len = length(&mut area, 255)?;
                let (&kind, value) = take(&mut area, len)?.split_first()?;
                let seconds = || value.try_into().ok().map(u32::from_be_bytes);
                match kind & 0x7f {
                    16 => sig.issuer = sig.issuer.or(value.try_into().ok()),
                    33 => sig.issuer = value.split_first().and_then(|(&v, fpr)| key_id(v, fpr)).or(sig.issuer),
                    // The signature doesn't cover the rest of the other area
                    _ if !hashed => {}
                    2 => sig.created = seconds()?,
                    3 => sig.expires = seconds(),
                    9 => sig.key_expires = seconds(),
                    27 => sig.key_flags = Some(value.first().copied().unwrap_or(0)),
                    _ => {}
                }
            }
        }
        Some(sig)
    }

    pub fn expired(&self, now: u64) -> bool {
        expired(self.created, self.expires, now)
    }
}

/// The signatures, without those of unknown versions.
pub fn signatures(data: &[u8]) -> Vec<Signature<'_>> {
    let packets = packets(data).unwrap_or_default();
    packets.iter().filter(|p| p.tag == SIGNATURE).filter_map(Signature::parse).collect()
}

fn expired(created: u32, after: Option<u32>, now: u64) -> bool {
    after.is_some_and(|after| after != 0 && u64::from(created) + u64::from(after) <= now)
}

fn key_id(version: u8, fingerprint: &[u8]) -> Option<KeyId> {
    match version {
        4 => fingerprint.last_chunk().copied(),
        _ => fingerprint.first_chunk().copied(),
    }
}

/// A primary key or subkey.
pub struct Key {
    pub id: KeyId,
    pub fingerprint: Vec<u8>,
    pub created: u32,
    expires: Option<u32>,
    pub can_sign: bool,
}

impl Key {
    fn parse(body: &[u8]) -> Option<Key> {
        let version = *body.first()?;
        let fingerprint = match version {
            4 => {
                let len = u16::try_from(body.len()).ok()?.to_be_bytes();
                Sha1::new().chain_update([0x99]).chain_update(len).chain_update(body).finalize().to_vec()
            }
            6 => {
                let len = u32::try_from(body.len()).ok()?.to_be_bytes();
                Sha256::new().chain_update([0x9b]).chain_update(len).chain_update(body).finalize().to_vec()
            }
            _ => return None,
        };
        Some(Key {
            id: key_id(version, &fingerprint)?,
            fingerprint,
            created: number(body.get(1..5)?) as u32,
            expires: None,
            // Unless the key says otherwise: RSA, DSA, ECDSA and EdDSA
            can_sign: matches!(body.get(5)?, 1 | 3 | 17 | 19 | 22 | 27 | 28),
        })
    }

    fn apply(&mut self, expires: Option<u32>, flags: Option<u8>) {
        self.expires = expires;
        if let Some(flags) = flags {
            self.can_sign = flags & 2 != 0;
        }
    }

    pub fn expired(&self, now: u64) -> bool {
        expired(self.created, self.expires, now)
    }
}

/// A primary key with its user IDs and subkeys.
pub struct Certificate<'a> {
    /// The primary key comes first.
    pub keys: Vec<Key>,
    pub user_ids: Vec<String>,
    pub raw: &'a [u8],
}

impl<'a> Certificate<'a> {
    pub fn id(&self) -> KeyId {
        self.keys[0].id
    }

    /// From packets that start with the primary key.
    fn parse(packets: &[Packet<'_>], raw: &'a [u8]) -> Option<Certificate<'a>> {
        let mut primary = Key::parse(packets[0].body)?;
        // The newest signature counts, and those of user IDs before those
        // of the key itself.
        let (mut of_user, mut of_key): (Option<Signature>, Option<Signature>) = (None, None);
        let mut user_ids = Vec::new();
        let mut subkeys = Vec::new();
        let mut rest = &packets[1..];
        let mut subject = &packets[0];
        loop {
            let signatures = rest.iter().take_while(|p| p.tag == SIGNATURE).count();
            let by_owner = rest[..signatures]
                .iter()
                .filter_map(Signature::parse)
                .filter(|sig| sig.issuer == Some(primary.id));
            let newest = |kinds: std::ops::RangeInclusive<u8>| {
                by_owner.filter(|sig| kinds.contains(&sig.kind)).max_by_key(|sig| sig.created)
            };
            match subject.tag {
                PUBLIC_KEY => of_key = newest(DIRECT_KEY..=DIRECT_KEY),
                USER_ID => {
                    if let Some(sig) = newest(0x10..=0x13) {
                        user_ids.push(String::from_utf8_lossy(subject.body).into_owned());
                        if of_user.as_ref().is_none_or(|other| sig.created >= other.created) {
                            of_user = Some(sig);
                        }
                    }
                }
                PUBLIC_SUBKEY => {
                    let binding = newest(SUBKEY_BINDING..=SUBKEY_BINDING);
                    if let (Some(sig), Some(mut key)) = (binding, Key::parse(subject.body)) {
                        key.apply(sig.key_expires, sig.key_flags);
                        subkeys.push(key);
                    }
                }
                _ => {}
            }
            rest = &rest[signatures..];
            match rest.split_first() {
                Some((next, tail)) => (subject, rest) = (next, tail),
                None => break,
            }
        }
        let field = |get: fn(&Signature) -> Option<u32>| {
            of_user.as_ref().and_then(get).or(of_key.as_ref().and_then(get))
        };
        let flags = field(|sig| sig.key_flags.map(u32::from)).map(|flags| flags as u8);
        primary.apply(field(|sig| sig.key_expires), flags);
        subkeys.insert(0, primary);
        Some(Certificate { keys: subkeys, user_ids, raw })
    }
}

/// The certificates in `data`; `None` if it isn't all certificates.
pub fn certificates(data: &[u8]) -> Option<Vec<Certificate<'_>>> {
    let packets = packets(data)?;
    if packets.first()?.tag != PUBLIC_KEY {
        return None;
    }
    let mut rest = data;
    packets
        .chunk_by(|_, next| next.tag != PUBLIC_KEY)
        .map(|chunk| {
            let raw = take(&mut rest, chunk.iter().map(|p| p.raw.len()).sum())?;
            Certificate::parse(chunk, raw)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of RFC 9580, section 4.2.1.4.
    #[test]
    fn lengths() {
        for (mut bytes, expected) in [
            (&[0x64][..], Some(100)),
            (&[0xc5, 0xfb], Some(1723)),
            (&[0xff, 0x00, 0x01, 0x86, 0xa0], Some(100000)),
            // A partial one, and some that end early
            (&[0xef], None),
            (&[0xc5], None),
            (&[0xff, 0x00], None),
            (&[], None),
        ] {
            assert_eq!(length(&mut bytes, 224), expected);
            assert!(expected.is_none() || bytes.is_empty());
        }
        // Subpackets have no partial lengths
        assert_eq!(length(&mut &[0xef, 0x01][..], 255), Some((0xef - 192) * 256 + 1 + 192));
    }

    #[test]
    fn old_and_new_headers() {
        let data = [
            &[0x88, 2, 1, 2][..],    // old, one octet
            &[0x89, 0, 1, 3],        // old, two octets
            &[0xc2, 3, 4, 5, 6],     // new
        ]
        .concat();
        let found: Vec<_> = packets(&data).unwrap().iter().map(|p| (p.tag, p.body.to_vec())).collect();
        assert_eq!(found, [(2, vec![1, 2]), (2, vec![3]), (2, vec![4, 5, 6])]);
        // No length, too short, and not a packet
        for bad in [&[0x8b, 1][..], &[0xc2, 3, 4], &[0x41]] {
            assert!(packets(bad).is_none());
        }
    }

    #[test]
    fn expiry() {
        assert!(!expired(1000, None, u64::MAX));
        assert!(!expired(1000, Some(0), u64::MAX));
        assert!(!expired(1000, Some(10), 1009));
        assert!(expired(1000, Some(10), 1010));
        assert!(!expired(u32::MAX, Some(u32::MAX), u32::MAX.into()));
    }

    #[test]
    fn only_certificates() {
        for data in [&b""[..], b"text", &[0x88, 0]] {
            assert!(certificates(data).is_none());
            assert!(signatures(data).is_empty());
        }
    }
}
