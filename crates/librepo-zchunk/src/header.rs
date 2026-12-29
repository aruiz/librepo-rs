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

//! Lead and header parsing and verification.
//!
//! A zchunk header is the lead (magic, header hash type, header length and
//! header digest) followed by the preface, the index and the signatures.
//! The header digest covers every header byte except the digest itself;
//! repomd.xml publishes it as `header-checksum` and the whole header length
//! as `header-size`.

use std::fmt;
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

use crate::compint;
use crate::hash::{from_hex, to_hex, HashType};

pub const MAGIC: &[u8; 5] = b"\0ZCK1";
const DETACHED_MAGIC: &[u8; 5] = b"\0ZHR1";
/// Longest possible lead: magic, two integers and the largest digest.
const MAX_LEAD: usize = 5 + 2 * compint::MAX_LEN + 64;
/// Larger chunks could not be decompressed into memory.
const MAX_CHUNK_LENGTH: u64 = i32::MAX as u64;

pub const FLAG_STREAMS: u64 = 1;
pub const FLAG_OPTIONAL_ELEMENTS: u64 = 2;
pub const FLAG_UNCOMPRESSED_SOURCE: u64 = 4;

const COMP_NONE: u64 = 0;
const COMP_ZSTD: u64 = 2;

#[derive(Debug)]
pub enum Error {
    /// The buffer or file ends before the structure does.
    Truncated,
    /// Not a zchunk file.
    NotZchunk,
    /// A valid zchunk feature we do not support.
    Unsupported(String),
    /// Structurally invalid or failing its own digest.
    Corrupt(String),
    /// Valid, but not the header the caller asked for.
    Mismatch(String),
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => f.write_str("Unexpected end of zchunk header"),
            Error::NotZchunk => f.write_str("Invalid lead, perhaps this is not a zck file?"),
            Error::Unsupported(msg) | Error::Corrupt(msg) | Error::Mismatch(msg) => {
                f.write_str(msg)
            }
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::Truncated
        } else {
            Error::Io(e)
        }
    }
}

/// Read up to `buf.len()` bytes at `offset`; returns the count (short at EOF).
pub(crate) fn read_at_most(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read_at(&mut buf[filled..], offset + filled as u64) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// The lead: everything needed to validate the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lead {
    /// Hash of the header digest and of the data digest.
    pub hash_type: HashType,
    /// Header bytes after the lead.
    pub header_length: u64,
    pub digest: Vec<u8>,
    digest_offset: usize,
    /// Length of the lead itself.
    pub size: usize,
}

impl Lead {
    pub fn parse(buf: &[u8]) -> Result<Lead, Error> {
        let magic = buf.get(..MAGIC.len()).ok_or(Error::Truncated)?;
        if magic == DETACHED_MAGIC {
            return Err(Error::Unsupported("Detached zchunk headers are not supported".into()));
        }
        if magic != MAGIC {
            return Err(Error::NotZchunk);
        }
        let mut pos = MAGIC.len();
        let id = compint::read(buf, &mut pos).map_err(lead_int_error)?;
        let hash_type = HashType::from_id(id)
            .ok_or_else(|| Error::Unsupported(format!("Unsupported hash type: {id}")))?;
        let header_length = compint::read(buf, &mut pos).map_err(lead_int_error)?;
        let size = pos + hash_type.digest_size();
        let digest = buf.get(pos..size).ok_or(Error::Truncated)?.to_vec();
        Ok(Lead {
            hash_type,
            header_length,
            digest,
            digest_offset: pos,
            size,
        })
    }

    pub fn read_from(file: &File) -> Result<Lead, Error> {
        let mut buf = [0u8; MAX_LEAD];
        let n = read_at_most(file, &mut buf, 0)?;
        Lead::parse(&buf[..n])
    }

    /// Size of the whole header, lead included (repomd's `header-size`).
    pub fn header_size(&self) -> u64 {
        self.size as u64 + self.header_length
    }

    /// Whether this lead announces the expected header.  This does not read
    /// or verify the header itself.
    pub fn matches(&self, expected: &Expected) -> bool {
        self.check(expected).is_ok()
    }

    fn check(&self, expected: &Expected) -> Result<(), Error> {
        if self.hash_type != expected.hash_type {
            return Err(Error::Mismatch(format!(
                "Hash type ({}) doesn't match requested hash type ({})",
                self.hash_type.id(),
                expected.hash_type.id()
            )));
        }
        if self.digest != expected.digest {
            return Err(Error::Mismatch(format!(
                "Header digest doesn't match requested header digest. Expected: {} Actual: {}",
                to_hex(&expected.digest),
                to_hex(&self.digest)
            )));
        }
        if self.header_size() != expected.header_size {
            return Err(Error::Mismatch(format!(
                "Header length ({}) doesn't match requested header length ({})",
                self.header_size(),
                expected.header_size
            )));
        }
        Ok(())
    }
}

fn lead_int_error(e: compint::Error) -> Error {
    match e {
        compint::Error::Truncated => Error::Truncated,
        compint::Error::Overflow => Error::Corrupt("Number too large".into()),
    }
}

/// The header a download expects, as published in repomd.xml.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub hash_type: HashType,
    pub digest: Vec<u8>,
    pub header_size: u64,
}

impl Expected {
    pub fn new(hash_type: HashType, hex_digest: &str, header_size: u64) -> Result<Expected, Error> {
        if hex_digest.len() != hash_type.digest_size() * 2 {
            return Err(Error::Mismatch(format!(
                "Hash digest size mismatch for header validation. Expected: {} Provided: {}",
                hash_type.digest_size() * 2,
                hex_digest.len()
            )));
        }
        let digest = from_hex(hex_digest).ok_or_else(|| {
            Error::Mismatch("Non-hex character found in supplied digest".into())
        })?;
        Ok(Expected {
            hash_type,
            digest,
            header_size,
        })
    }
}

/// One index entry.  `start` is relative to the data section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub start: u64,
    pub comp_length: u64,
    pub length: u64,
}

/// A parsed header whose digest has been verified against its lead.
#[derive(Debug, Clone)]
pub struct Header {
    pub lead: Lead,
    pub data_digest: Vec<u8>,
    pub flags: u64,
    pub comp_type: u64,
    pub chunk_hash: HashType,
    chunks: Vec<Chunk>,
    digests: Vec<u8>,
    data_length: u64,
}

impl Header {
    /// Parse a complete header (`buf` may extend past it).
    pub fn parse(buf: &[u8]) -> Result<Header, Error> {
        let lead = Lead::parse(buf)?;
        let total = usize::try_from(lead.header_size())
            .map_err(|_| Error::Corrupt("Header size is too large".into()))?;
        let header = buf.get(..total).ok_or(Error::Truncated)?;

        // The digest covers the header with the digest field left out; the
        // magic is hashed as "\0ZCK1" (also for detached headers).
        let mut hasher = lead.hash_type.hasher();
        hasher.update(MAGIC);
        hasher.update(&header[MAGIC.len()..lead.digest_offset]);
        hasher.update(&header[lead.size..]);
        if hasher.finish() != *lead.digest.as_slice() {
            return Err(Error::Corrupt("Header checksum failed verification".into()));
        }

        let body = &header[lead.size..];
        let mut pos = 0;
        let data_digest = take(body, &mut pos, lead.hash_type.digest_size())?.to_vec();
        let flags = int(body, &mut pos)?;
        if flags & FLAG_STREAMS != 0 {
            return Err(Error::Unsupported(
                "This version of zchunk doesn't support streams".into(),
            ));
        }
        let unknown = flags & !(FLAG_OPTIONAL_ELEMENTS | FLAG_UNCOMPRESSED_SOURCE);
        if unknown != 0 {
            return Err(Error::Unsupported(format!("Unknown flags(s) set: {unknown}")));
        }
        let comp_type = int(body, &mut pos)?;
        if comp_type != COMP_NONE && comp_type != COMP_ZSTD {
            return Err(Error::Unsupported(format!("Unsupported compression type: {comp_type}")));
        }
        if flags & FLAG_OPTIONAL_ELEMENTS != 0 {
            let count = int(body, &mut pos)?;
            for _ in 0..count {
                let _id = int(body, &mut pos)?;
                let size = int(body, &mut pos)?;
                take(body, &mut pos, to_usize(size)?)?;
            }
        }
        let index_size = to_usize(int_i32(body, &mut pos)?)?;
        let index = take(body, &mut pos, index_size)?;
        let uncompressed = flags & FLAG_UNCOMPRESSED_SOURCE != 0;
        let (chunk_hash, chunks, digests, data_length) = parse_index(index, uncompressed)?;

        let signatures = int_i32(body, &mut pos)?;
        if signatures > 0 {
            return Err(Error::Unsupported("Signatures aren't supported yet".into()));
        }

        Ok(Header {
            lead,
            data_digest,
            flags,
            comp_type,
            chunk_hash,
            chunks,
            digests,
            data_length,
        })
    }

    /// Read and verify the header at the start of `file`.  With `expected`,
    /// the lead must announce that header first.
    pub fn read_from(file: &File, expected: Option<&Expected>) -> Result<Header, Error> {
        let lead = Lead::read_from(file)?;
        if let Some(expected) = expected {
            lead.check(expected)?;
        }
        let size = lead.header_size();
        if size > file.metadata()?.len() {
            return Err(Error::Truncated);
        }
        let mut buf = vec![0u8; to_usize(size)?];
        file.read_exact_at(&mut buf, 0)?;
        Header::parse(&buf)
    }

    pub fn chunks(&self) -> &[Chunk] {
        &self.chunks
    }

    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    pub fn digest(&self, index: usize) -> &[u8] {
        let size = self.chunk_hash.digest_size();
        &self.digests[index * size..(index + 1) * size]
    }

    /// Size of the whole header, lead included.
    pub fn header_size(&self) -> u64 {
        self.lead.header_size()
    }

    /// File offset of the data section.
    pub fn data_offset(&self) -> u64 {
        self.header_size()
    }

    pub fn data_length(&self) -> u64 {
        self.data_length
    }

    /// Size of a complete file with this header.
    pub fn file_size(&self) -> u64 {
        self.data_offset() + self.data_length
    }

    /// File offset of a chunk.
    pub fn chunk_offset(&self, index: usize) -> u64 {
        self.data_offset() + self.chunks[index].start
    }

    /// The file may be applied against an uncompressed source; such files
    /// carry no meaningful data digest.
    pub fn uncompressed_source(&self) -> bool {
        self.flags & FLAG_UNCOMPRESSED_SOURCE != 0
    }

    /// The chunk holding data-relative offset `rel`.
    pub fn chunk_at(&self, rel: u64) -> Option<usize> {
        if rel >= self.data_length {
            return None;
        }
        // The last chunk starting at or before `rel`; zero-length chunks
        // share their start with the next one, which then wins.
        Some(self.chunks.partition_point(|c| c.start <= rel) - 1)
    }

    /// A chunk that is valid without any data: an empty dictionary, and an
    /// empty chunk whose digest is all zeros.
    pub fn chunk_is_empty_valid(&self, index: usize) -> bool {
        let chunk = &self.chunks[index];
        chunk.comp_length == 0
            && ((index == 0 && chunk.length == 0) || self.digest(index).iter().all(|&b| b == 0))
    }
}

type Index = (HashType, Vec<Chunk>, Vec<u8>, u64);

fn parse_index(index: &[u8], uncompressed: bool) -> Result<Index, Error> {
    let mut pos = 0;
    let id = int_i32(index, &mut pos)?;
    let chunk_hash = HashType::from_id(id)
        .ok_or_else(|| Error::Unsupported(format!("Unsupported chunk hash type: {id}")))?;
    let count = int(index, &mut pos)?;
    let digest_size = chunk_hash.digest_size();
    let stride = digest_size * if uncompressed { 2 } else { 1 };
    // Entries take at least the digests plus two one-byte integers; do not
    // trust the announced count for the allocation.
    let capacity = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(index.len() / (stride + 2));
    let mut chunks = Vec::with_capacity(capacity);
    let mut digests = Vec::with_capacity(capacity * digest_size);
    let mut start: u64 = 0;
    while pos < index.len() {
        let entry = take(index, &mut pos, stride)?;
        digests.extend_from_slice(&entry[..digest_size]);
        let comp_length = int(index, &mut pos)?;
        let length = int(index, &mut pos)?;
        if length > MAX_CHUNK_LENGTH {
            return Err(Error::Corrupt(format!(
                "Chunk {} is larger than maximum chunk size ({length} > {MAX_CHUNK_LENGTH})",
                chunks.len()
            )));
        }
        chunks.push(Chunk {
            start,
            comp_length,
            length,
        });
        start = start
            .checked_add(comp_length)
            .ok_or_else(|| Error::Corrupt("Chunk lengths overflow".into()))?;
    }
    if chunks.is_empty() || chunks.len() as u64 != count {
        return Err(Error::Corrupt("Index entry count does not match index data".into()));
    }
    Ok((chunk_hash, chunks, digests, start))
}

#[inline]
fn take<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], Error> {
    let end = pos
        .checked_add(len)
        .filter(|&end| end <= buf.len())
        .ok_or_else(past_end)?;
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

#[inline]
fn int(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    compint::read(buf, pos).map_err(|e| match e {
        compint::Error::Truncated => past_end(),
        compint::Error::Overflow => Error::Corrupt("Number too large".into()),
    })
}

/// Readers keep these fields in an `int`.
fn int_i32(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let v = int(buf, pos)?;
    if v > i32::MAX as u64 {
        return Err(Error::Corrupt("Overflow error: compressed int is too large".into()));
    }
    Ok(v)
}

fn to_usize(v: u64) -> Result<usize, Error> {
    usize::try_from(v).map_err(|_| Error::Corrupt("Number too large".into()))
}

fn past_end() -> Error {
    Error::Corrupt("Read past end of header".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{assemble, build, chunk_data, Options};

    const ALL_HASHES: [HashType; 4] = [
        HashType::Sha1,
        HashType::Sha256,
        HashType::Sha512,
        HashType::Sha512_128,
    ];

    fn data(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| chunk_data(1, i, 300)).collect()
    }

    /// Preface, index and signatures with one dictionary-less data chunk.
    fn rest(flags: u64, signatures: u64, extra_index_entry: bool) -> Vec<u8> {
        let mut index = Vec::new();
        compint::write(HashType::Sha256.id().into(), &mut index);
        compint::write(2, &mut index);
        for chunk in [&b""[..], b"abc"] {
            let digest = if chunk.is_empty() {
                vec![0; 32]
            } else {
                HashType::Sha256.digest(chunk).to_vec()
            };
            index.extend_from_slice(&digest);
            compint::write(chunk.len() as u64, &mut index);
            compint::write(chunk.len() as u64, &mut index);
        }
        if extra_index_entry {
            index.extend_from_slice(&[0; 32]);
            compint::write(0, &mut index);
            compint::write(0, &mut index);
        }
        let mut out = HashType::Sha256.digest(b"abc").to_vec();
        compint::write(flags, &mut out);
        compint::write(0, &mut out);
        compint::write(index.len() as u64, &mut out);
        out.extend_from_slice(&index);
        compint::write(signatures, &mut out);
        if signatures > 0 {
            compint::write(1, &mut out);
            compint::write(1, &mut out);
            out.push(0);
        }
        out
    }

    #[test]
    fn parses_every_hash_combination() {
        for hash in ALL_HASHES {
            for chunk_hash in ALL_HASHES {
                let chunks = data(20);
                let opts = Options {
                    hash,
                    chunk_hash,
                    dict: b"a dictionary".to_vec(),
                    ..Default::default()
                };
                let built = build(&chunks, &opts);
                let h = Header::parse(&built.bytes).unwrap();
                assert_eq!(h.header_size(), built.header_size);
                assert_eq!(h.lead.digest, built.header_digest);
                assert_eq!(h.chunk_hash, chunk_hash);
                assert_eq!(h.chunk_count(), 21);
                assert_eq!(h.file_size(), built.bytes.len() as u64);
                let all = std::iter::once(opts.dict.clone()).chain(chunks);
                let mut offset = built.header_size;
                for (i, chunk) in all.enumerate() {
                    assert_eq!(h.chunk_offset(i), offset);
                    assert_eq!(h.chunks()[i].comp_length, chunk.len() as u64);
                    assert_eq!(h.digest(i), chunk_hash.digest(&chunk).as_bytes());
                    offset += chunk.len() as u64;
                }
                assert!(!h.uncompressed_source());
            }
        }
    }

    #[test]
    fn accepts_optional_elements_and_uncompressed_source() {
        let opts = Options {
            chunk_hash: HashType::Sha256,
            optional_elements: vec![(7, b"ignored".to_vec())],
            uncompressed_source: true,
            ..Default::default()
        };
        let built = build(&data(3), &opts);
        let h = Header::parse(&built.bytes).unwrap();
        assert!(h.uncompressed_source());
        assert_eq!(h.chunk_count(), 4);
        assert!(h.chunk_is_empty_valid(0), "an empty dictionary needs no data");
        assert!(!h.chunk_is_empty_valid(1));
    }

    #[test]
    fn rejects_damage_and_unsupported_features() {
        let built = build(&data(5), &Options::default());
        let mut damaged = built.bytes.clone();
        damaged[built.header_size as usize - 3] ^= 1;
        assert!(matches!(Header::parse(&damaged), Err(Error::Corrupt(m)) if m.contains("checksum")));
        let short = &built.bytes[..built.header_size as usize - 1];
        assert!(matches!(Header::parse(short), Err(Error::Truncated)));
        assert!(matches!(Lead::parse(&built.bytes[..3]), Err(Error::Truncated)));
        assert!(matches!(Header::parse(b"\0ZCK2rest"), Err(Error::NotZchunk)));
        assert!(matches!(Header::parse(b"\0ZHR1rest"), Err(Error::Unsupported(_))));

        let ok = assemble(HashType::Sha256, &rest(0, 0, false));
        assert_eq!(Header::parse(&ok.bytes).unwrap().chunk_count(), 2);
        for (rest, needle) in [
            (rest(FLAG_STREAMS, 0, false), "streams"),
            (rest(8, 0, false), "Unknown flag"),
            (rest(0, 1, false), "Signatures"),
        ] {
            let bytes = assemble(HashType::Sha256, &rest).bytes;
            assert!(
                matches!(Header::parse(&bytes), Err(Error::Unsupported(m)) if m.contains(needle)),
                "{needle}"
            );
        }
        let bytes = assemble(HashType::Sha256, &rest(0, 0, true)).bytes;
        assert!(matches!(Header::parse(&bytes), Err(Error::Corrupt(m)) if m.contains("count")));
    }

    #[test]
    fn expected_header_checks() {
        let built = build(&data(5), &Options::default());
        let expected = built.expected();
        let lead = Lead::parse(&built.bytes).unwrap();
        assert!(lead.matches(&expected));
        let mut other = expected.clone();
        other.header_size += 1;
        assert!(!lead.matches(&other));
        other = expected.clone();
        other.digest[0] ^= 1;
        assert!(!lead.matches(&other));
        other = Expected::new(HashType::Sha1, &"0".repeat(40), expected.header_size).unwrap();
        assert!(!lead.matches(&other));

        assert!(Expected::new(HashType::Sha256, "abcd", 1).is_err());
        assert!(Expected::new(HashType::Sha256, &"g".repeat(64), 1).is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.zck");
        std::fs::write(&path, &built.bytes).unwrap();
        let file = File::open(&path).unwrap();
        assert!(Header::read_from(&file, Some(&expected)).is_ok());
        let mut wrong = expected.clone();
        wrong.digest[3] ^= 1;
        assert!(matches!(Header::read_from(&file, Some(&wrong)), Err(Error::Mismatch(_))));
        std::fs::write(&path, &built.bytes[..built.header_size as usize - 1]).unwrap();
        let file = File::open(&path).unwrap();
        assert!(matches!(Header::read_from(&file, None), Err(Error::Truncated)));
    }

    #[test]
    fn locates_chunks_by_offset() {
        let built = build(&[&b"aaaa"[..], b"", b"bb", b"c"], &Options::default());
        let h = Header::parse(&built.bytes).unwrap();
        // chunk 0 is the empty dictionary, chunk 2 an empty data chunk
        assert_eq!(h.chunk_at(0), Some(1));
        assert_eq!(h.chunk_at(3), Some(1));
        assert_eq!(h.chunk_at(4), Some(3));
        assert_eq!(h.chunk_at(6), Some(4));
        assert_eq!(h.chunk_at(7), None);
        assert!(h.chunk_is_empty_valid(0));
        assert!(!h.chunk_is_empty_valid(2), "an empty chunk with a real digest");
    }
}
