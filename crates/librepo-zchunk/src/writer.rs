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

//! A minimal zchunk file builder for test fixtures.
//!
//! Chunks are stored exactly as given and announced with compression type
//! "none" by default, so any byte strings make a valid file.

use crate::compint;
use crate::hash::{to_hex, HashType};
use crate::header::{FLAG_OPTIONAL_ELEMENTS, FLAG_UNCOMPRESSED_SOURCE, MAGIC};

#[derive(Debug, Clone)]
pub struct Options {
    /// Header and data digest hash.
    pub hash: HashType,
    pub chunk_hash: HashType,
    pub comp_type: u64,
    /// Dictionary chunk contents (empty: no dictionary).
    pub dict: Vec<u8>,
    pub uncompressed_source: bool,
    pub optional_elements: Vec<(u64, Vec<u8>)>,
    /// Publish this data digest instead of the real one.
    pub data_digest_override: Option<Vec<u8>>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            hash: HashType::Sha256,
            chunk_hash: HashType::Sha512_128,
            comp_type: 0,
            dict: Vec::new(),
            uncompressed_source: false,
            optional_elements: Vec::new(),
            data_digest_override: None,
        }
    }
}

/// A built file and the values repomd.xml would publish for it.
#[derive(Debug, Clone)]
pub struct Built {
    pub bytes: Vec<u8>,
    pub header_size: u64,
    pub header_digest: Vec<u8>,
    pub hash: HashType,
}

impl Built {
    pub fn header_hex(&self) -> String {
        to_hex(&self.header_digest)
    }

    pub fn expected(&self) -> crate::Expected {
        crate::Expected::new(self.hash, &self.header_hex(), self.header_size).unwrap()
    }
}

/// Build a file from data chunks (the dictionary comes from `opts`).
pub fn build<C: AsRef<[u8]>>(chunks: &[C], opts: &Options) -> Built {
    let mut all: Vec<&[u8]> = vec![&opts.dict];
    all.extend(chunks.iter().map(|c| c.as_ref()));

    let digest_size = opts.chunk_hash.digest_size();
    let mut index = Vec::new();
    compint::write(u64::from(opts.chunk_hash.id()), &mut index);
    compint::write(all.len() as u64, &mut index);
    let mut data_hasher = opts.hash.hasher();
    for (i, chunk) in all.iter().enumerate() {
        data_hasher.update(chunk);
        let digest = if i == 0 && chunk.is_empty() {
            vec![0; digest_size]
        } else {
            opts.chunk_hash.digest(chunk).to_vec()
        };
        index.extend_from_slice(&digest);
        if opts.uncompressed_source {
            index.extend_from_slice(&digest);
        }
        compint::write(chunk.len() as u64, &mut index);
        compint::write(chunk.len() as u64, &mut index);
    }

    let mut flags = 0;
    if !opts.optional_elements.is_empty() {
        flags |= FLAG_OPTIONAL_ELEMENTS;
    }
    if opts.uncompressed_source {
        flags |= FLAG_UNCOMPRESSED_SOURCE;
    }
    let mut rest = match &opts.data_digest_override {
        Some(digest) => digest.clone(),
        None => data_hasher.finish().to_vec(),
    };
    compint::write(flags, &mut rest);
    compint::write(opts.comp_type, &mut rest);
    if !opts.optional_elements.is_empty() {
        compint::write(opts.optional_elements.len() as u64, &mut rest);
        for (id, data) in &opts.optional_elements {
            compint::write(*id, &mut rest);
            compint::write(data.len() as u64, &mut rest);
            rest.extend_from_slice(data);
        }
    }
    compint::write(index.len() as u64, &mut rest);
    rest.extend_from_slice(&index);
    compint::write(0, &mut rest); // no signatures

    let mut built = assemble(opts.hash, &rest);
    for chunk in &all {
        built.bytes.extend_from_slice(chunk);
    }
    built
}

/// A signed header made of the lead and `rest` (preface, index and
/// signatures), for tests that need headers `build` would not write.
pub fn assemble(hash: HashType, rest: &[u8]) -> Built {
    let mut lead = MAGIC.to_vec();
    compint::write(u64::from(hash.id()), &mut lead);
    compint::write(rest.len() as u64, &mut lead);
    let mut header_hasher = hash.hasher();
    header_hasher.update(&lead);
    header_hasher.update(rest);
    let header_digest = header_hasher.finish().to_vec();

    let mut bytes = lead;
    bytes.extend_from_slice(&header_digest);
    bytes.extend_from_slice(rest);
    Built {
        header_size: bytes.len() as u64,
        bytes,
        header_digest,
        hash,
    }
}

/// Deterministic pseudo-random chunk contents: `count` chunks whose sizes
/// vary around `avg` bytes.  The same `seed` and index give the same chunk.
pub fn chunk_data(seed: u64, index: usize, avg: usize) -> Vec<u8> {
    let mut state = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(index as u64 + 1);
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let len = avg / 2 + (next() as usize % avg.max(1));
    (0..len).map(|_| next() as u8).collect()
}
