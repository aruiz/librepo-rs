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

//! Chunk and data digest validation of files on disk.

use std::fs::File;
use std::io;

use crate::hash::Hasher;
use crate::header::{read_at_most, Header};

const BUF_SIZE: usize = 256 * 1024;

/// Per-chunk state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i8)]
pub enum Validity {
    Failed = -1,
    Missing = 0,
    Valid = 1,
}

/// The state of a file that holds only its header: every chunk missing
/// except those that need no data.
pub fn initial(header: &Header) -> Vec<Validity> {
    (0..header.chunk_count())
        .map(|i| {
            if header.chunk_is_empty_valid(i) {
                Validity::Valid
            } else {
                Validity::Missing
            }
        })
        .collect()
}

pub fn count(validity: &[Validity], state: Validity) -> usize {
    validity.iter().filter(|&&v| v == state).count()
}

/// Failed chunks become missing again.
pub fn reset_failed(validity: &mut [Validity]) {
    for v in validity.iter_mut().filter(|v| **v == Validity::Failed) {
        *v = Validity::Missing;
    }
}

/// Receives file bytes in order.
pub type Observer<'a> = &'a mut dyn FnMut(&[u8]);

#[derive(Default)]
pub struct ScanOptions<'a> {
    /// Check every chunk digest and record the verdicts in the validity.
    pub chunks: bool,
    /// Check the data digest (never for uncompressed-source files, which
    /// have none).
    pub data: bool,
    /// Sees every byte of the file, from offset 0, in order.
    pub observer: Option<Observer<'a>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanResult {
    /// Every chunk is valid (only meaningful when chunks were checked).
    pub chunks_valid: bool,
    /// Data digest verdict; `None` when it was not checked.  A file too
    /// short to hold all the data fails.
    pub data_valid: Option<bool>,
}

/// Read `file` once, checking what `opts` asks for.  With `opts.chunks`,
/// every chunk ends up valid or failed in `validity` (chunks past the end
/// of the file fail).
pub fn scan(
    file: &File,
    header: &Header,
    validity: &mut [Validity],
    mut opts: ScanOptions<'_>,
) -> io::Result<ScanResult> {
    assert_eq!(validity.len(), header.chunk_count());
    let file_len = file.metadata()?.len();
    let data_start = header.data_offset();
    let data_end = header.file_size();
    let (mut pos, end) = if opts.observer.is_some() {
        (0, file_len)
    } else {
        (data_start, file_len.min(data_end))
    };
    let mut data_hasher = (opts.data && !header.uncompressed_source())
        .then(|| header.lead.hash_type.hasher());
    let mut cursor = opts.chunks.then(Cursor::new);

    let mut buf = vec![0u8; BUF_SIZE.min(end.saturating_sub(pos) as usize).max(1)];
    while pos < end {
        let want = buf.len().min((end - pos) as usize);
        let n = read_at_most(file, &mut buf[..want], pos)?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        if let Some(observer) = opts.observer.as_mut() {
            observer(slice);
        }
        let lo = pos.max(data_start);
        let hi = (pos + n as u64).min(data_end);
        if lo < hi {
            let data = &slice[(lo - pos) as usize..(hi - pos) as usize];
            if let Some(h) = data_hasher.as_mut() {
                h.update(data);
            }
            if let Some(c) = cursor.as_mut() {
                c.feed(header, validity, data);
            }
        }
        pos += n as u64;
    }

    let chunks_valid = match cursor {
        Some(c) => {
            c.finish(header, validity);
            validity.iter().all(|&v| v == Validity::Valid)
        }
        None => false,
    };
    let data_valid = data_hasher.map(|h| pos >= data_end && h.finish() == *header.data_digest);
    Ok(ScanResult {
        chunks_valid,
        data_valid,
    })
}

/// Check every chunk, then the data digest if they all pass; a failing data
/// digest fails every chunk.  Returns whether the file is complete and
/// valid.
pub fn find_valid_chunks(
    file: &File,
    header: &Header,
    validity: &mut [Validity],
) -> io::Result<bool> {
    let result = scan(
        file,
        header,
        validity,
        ScanOptions {
            chunks: true,
            data: true,
            observer: None,
        },
    )?;
    if !result.chunks_valid {
        return Ok(false);
    }
    if result.data_valid == Some(false) {
        validity.fill(Validity::Failed);
        return Ok(false);
    }
    Ok(true)
}

/// Data digest of a complete file.
pub fn validate_data(file: &File, header: &Header) -> io::Result<bool> {
    let mut validity = vec![Validity::Missing; header.chunk_count()];
    let result = scan(
        file,
        header,
        &mut validity,
        ScanOptions {
            chunks: false,
            data: true,
            observer: None,
        },
    )?;
    // Uncompressed-source files have no data digest; check their chunks
    // instead.
    match result.data_valid {
        Some(valid) => Ok(valid),
        None => find_valid_chunks(file, header, &mut validity),
    }
}

/// Walks the chunks of a sequential read of the data section.
struct Cursor {
    index: usize,
    remaining: u64,
    hasher: Option<Hasher>,
}

impl Cursor {
    fn new() -> Cursor {
        Cursor {
            index: 0,
            remaining: 0,
            hasher: None,
        }
    }

    /// Settle the empty chunks at the cursor.
    fn skip_empty(&mut self, header: &Header, validity: &mut [Validity]) {
        let chunks = header.chunks();
        while self.index < chunks.len() && chunks[self.index].comp_length == 0 {
            validity[self.index] = if header.chunk_is_empty_valid(self.index) {
                Validity::Valid
            } else {
                Validity::Failed
            };
            self.index += 1;
        }
    }

    fn feed(&mut self, header: &Header, validity: &mut [Validity], mut data: &[u8]) {
        let chunks = header.chunks();
        while !data.is_empty() {
            if self.hasher.is_none() {
                self.skip_empty(header, validity);
                if self.index >= chunks.len() {
                    return;
                }
                self.hasher = Some(header.chunk_hash.hasher());
                self.remaining = chunks[self.index].comp_length;
            }
            let take = self.remaining.min(data.len() as u64) as usize;
            let hasher = self.hasher.as_mut().unwrap();
            hasher.update(&data[..take]);
            self.remaining -= take as u64;
            data = &data[take..];
            if self.remaining == 0 {
                let digest = self.hasher.take().unwrap().finish();
                validity[self.index] = if digest == *header.digest(self.index) {
                    Validity::Valid
                } else {
                    Validity::Failed
                };
                self.index += 1;
            }
        }
    }

    fn finish(mut self, header: &Header, validity: &mut [Validity]) {
        if self.hasher.take().is_some() {
            validity[self.index] = Validity::Failed;
            self.index += 1;
        }
        loop {
            self.skip_empty(header, validity);
            if self.index >= header.chunk_count() {
                break;
            }
            validity[self.index] = Validity::Failed;
            self.index += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer::{build, chunk_data, Built, Options};
    use crate::HashType;
    use Validity::*;

    fn fixture(opts: &Options) -> (Built, Header) {
        let chunks: Vec<_> = (0..12).map(|i| chunk_data(7, i, 2000)).collect();
        let built = build(&chunks, opts);
        let header = Header::parse(&built.bytes).unwrap();
        (built, header)
    }

    fn file_with(bytes: &[u8]) -> (tempfile::TempDir, File) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f.zck");
        std::fs::write(&path, bytes).unwrap();
        let file = File::open(&path).unwrap();
        (dir, file)
    }

    #[test]
    fn complete_file_is_valid() {
        let (built, header) = fixture(&Options::default());
        let (_dir, file) = file_with(&built.bytes);
        let mut v = initial(&header);
        assert_eq!(v[0], Valid, "empty dictionary");
        assert_eq!(count(&v, Missing), 12);
        assert!(find_valid_chunks(&file, &header, &mut v).unwrap());
        assert!(v.iter().all(|&x| x == Valid));
        assert!(validate_data(&file, &header).unwrap());
    }

    #[test]
    fn damaged_and_missing_chunks_fail_individually() {
        let (built, header) = fixture(&Options::default());
        let mut bytes = built.bytes.clone();
        bytes[header.chunk_offset(4) as usize + 10] ^= 0xff;
        let (_dir, file) = file_with(&bytes);
        let mut v = initial(&header);
        assert!(!find_valid_chunks(&file, &header, &mut v).unwrap());
        assert_eq!(v[4], Failed);
        assert_eq!(count(&v, Failed), 1);
        assert!(!validate_data(&file, &header).unwrap());

        // cut in the middle of chunk 7
        let cut = header.chunk_offset(7) as usize + 5;
        let (_dir, file) = file_with(&built.bytes[..cut]);
        let mut v = initial(&header);
        assert!(!find_valid_chunks(&file, &header, &mut v).unwrap());
        assert!(v[..7].iter().all(|&x| x == Valid));
        assert!(v[7..].iter().all(|&x| x == Failed));
        reset_failed(&mut v);
        assert_eq!(count(&v, Missing), 6);

        // a header-only file
        let (_dir, file) = file_with(&built.bytes[..built.header_size as usize]);
        let mut v = initial(&header);
        assert!(!find_valid_chunks(&file, &header, &mut v).unwrap());
        assert_eq!(v[0], Valid);
        assert_eq!(count(&v, Failed), 12);
    }

    #[test]
    fn bad_data_digest_fails_every_chunk() {
        let opts = Options {
            data_digest_override: Some(vec![0; 32]),
            ..Default::default()
        };
        let (built, header) = fixture(&opts);
        let (_dir, file) = file_with(&built.bytes);
        let mut v = initial(&header);
        assert!(!find_valid_chunks(&file, &header, &mut v).unwrap());
        assert!(v.iter().all(|&x| x == Failed));
        assert!(!validate_data(&file, &header).unwrap());

        // Without a data digest (uncompressed source) only the chunks count.
        let opts = Options {
            chunk_hash: HashType::Sha256,
            uncompressed_source: true,
            ..opts
        };
        let (built, header) = fixture(&opts);
        let (_dir, file) = file_with(&built.bytes);
        let mut v = initial(&header);
        assert!(find_valid_chunks(&file, &header, &mut v).unwrap());
        assert!(validate_data(&file, &header).unwrap());
    }

    #[test]
    fn observer_sees_the_whole_file_in_one_pass() {
        let (built, header) = fixture(&Options::default());
        let mut bytes = built.bytes.clone();
        bytes.extend_from_slice(b"trailing");
        let (_dir, file) = file_with(&bytes);
        let mut seen = Vec::new();
        let mut v = initial(&header);
        let mut observer = |data: &[u8]| seen.extend_from_slice(data);
        let result = scan(
            &file,
            &header,
            &mut v,
            ScanOptions {
                chunks: true,
                data: true,
                observer: Some(&mut observer),
            },
        )
        .unwrap();
        assert_eq!(seen, bytes);
        assert!(result.chunks_valid);
        assert_eq!(result.data_valid, Some(true));
    }
}
