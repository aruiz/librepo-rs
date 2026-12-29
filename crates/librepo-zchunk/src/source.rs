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

//! Local chunk sources: the zchunk files under a cache directory.
//!
//! `SourceIndex` walks the directory once, reads each lead and header at
//! most once, and keeps one sorted table of every chunk digest for O(log n)
//! lookups across all files.

use std::fs::{File, Metadata};
use std::io;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::os::unix::io::AsRawFd as _;
use std::path::{Path, PathBuf};

use crate::header::{Expected, Header, Lead};
use crate::validate::Validity;

/// Symlinked directories are followed, so bound the depth against loops.
const MAX_DEPTH: usize = 32;
/// Largest single read when copying a run of adjacent chunks.
const MAX_RUN: u64 = 4 << 20;

/// A file's identity, to recognize it under any path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    pub fn of(file: &File) -> io::Result<FileId> {
        Ok(FileId::from_metadata(&file.metadata()?))
    }

    fn from_metadata(meta: &Metadata) -> FileId {
        FileId {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

struct Source {
    path: PathBuf,
    id: FileId,
    /// Read on first use; `None` inside when unreadable.
    lead: Option<Option<Lead>>,
}

impl Source {
    fn lead(&mut self) -> Option<&Lead> {
        let path = &self.path;
        self.lead
            .get_or_insert_with(|| File::open(path).ok().and_then(|f| Lead::read_from(&f).ok()))
            .as_ref()
    }
}

/// One chunk of one source, keyed by digest.
#[derive(Clone, Copy)]
struct Entry {
    /// The first 128 bits of the digest; candidates are verified by
    /// hashing the copied bytes, so a prefix collision only costs a retry.
    /// Halved, as a `u128` would align every entry to 16 bytes.
    key: (u64, u64),
    hash: u8,
    source: u32,
    offset: u64,
    comp_length: u64,
    length: u64,
}

impl Entry {
    fn sort_key(&self) -> (u8, (u64, u64)) {
        (self.hash, self.key)
    }
}

/// What a copy achieved.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CopyStats {
    /// Chunks copied and verified.
    pub chunks: usize,
    pub bytes: u64,
    /// Candidate copies that did not verify.
    pub rejected: usize,
}

pub struct SourceIndex {
    root: PathBuf,
    excluded: Vec<PathBuf>,
    excluded_ids: Vec<FileId>,
    sources: Option<Vec<Source>>,
    entries: Option<Vec<Entry>>,
}

impl SourceIndex {
    pub fn new(root: impl Into<PathBuf>) -> SourceIndex {
        SourceIndex {
            root: root.into(),
            excluded: Vec::new(),
            excluded_ids: Vec::new(),
            sources: None,
            entries: None,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Never use this file as a source (for files being written).  Takes
    /// effect at the first lookup, which walks the directory.
    pub fn exclude(&mut self, path: impl Into<PathBuf>) {
        self.excluded.push(path.into());
    }

    /// `exclude` for a file known by its descriptor only.
    pub fn exclude_id(&mut self, id: FileId) {
        self.excluded_ids.push(id);
    }

    /// Whether there is any zchunk file, going by the leads: cheap, and the
    /// chunks of all headers may never be needed.
    pub fn has_zchunk(&mut self) -> bool {
        self.sources().iter_mut().any(|source| source.lead().is_some())
    }

    /// Number of zchunk files found.
    pub fn len(&mut self) -> usize {
        self.sources().len()
    }

    pub fn is_empty(&mut self) -> bool {
        self.len() == 0
    }

    fn sources(&mut self) -> &mut Vec<Source> {
        if self.sources.is_none() {
            let excluded: Vec<FileId> = self
                .excluded
                .iter()
                .filter_map(|p| std::fs::metadata(p).ok())
                .map(|m| FileId::from_metadata(&m))
                .chain(self.excluded_ids.iter().copied())
                .collect();
            let mut found = Vec::new();
            walk(&self.root, 0, &mut found);
            found.retain(|s| !excluded.contains(&s.id));
            self.sources = Some(found);
        }
        self.sources.as_mut().unwrap()
    }

    /// A file other than `target` whose lead announces exactly the expected
    /// header (the header itself is verified by whoever reads it next).
    pub fn find_identical(&mut self, expected: &Expected, target: FileId) -> Option<PathBuf> {
        self.identical(expected, Some(target))
    }

    /// `find_identical` before there is a target: any file announcing the
    /// expected header.
    pub fn find_any_identical(&mut self, expected: &Expected) -> Option<PathBuf> {
        self.identical(expected, None)
    }

    fn identical(&mut self, expected: &Expected, except: Option<FileId>) -> Option<PathBuf> {
        for source in self.sources().iter_mut() {
            if Some(source.id) == except {
                continue;
            }
            if source.lead().is_some_and(|l| l.matches(expected)) {
                return Some(source.path.clone());
            }
        }
        None
    }

    fn build_entries(&mut self) {
        if self.entries.is_none() {
            let mut entries = Vec::new();
            for (n, source) in self.sources().iter().enumerate() {
                let Some(header) = File::open(&source.path)
                    .ok()
                    .and_then(|f| Header::read_from(&f, None).ok())
                else {
                    continue;
                };
                let hash = header.chunk_hash.id();
                entries.reserve_exact(header.chunk_count());
                for (i, chunk) in header.chunks().iter().enumerate() {
                    if chunk.comp_length > 0 {
                        entries.push(Entry {
                            key: key(header.digest(i)),
                            hash,
                            source: n as u32,
                            offset: header.chunk_offset(i),
                            comp_length: chunk.comp_length,
                            length: chunk.length,
                        });
                    }
                }
            }
            entries.sort_unstable_by_key(Entry::sort_key);
            self.entries = Some(entries);
        }
    }

    /// Fill the missing chunks of `target` from any other file holding the
    /// same chunk, verifying each copy against the target's digest (a
    /// damaged copy falls back to the next candidate).
    pub fn copy_chunks(
        &mut self,
        target: &File,
        header: &Header,
        validity: &mut [Validity],
    ) -> io::Result<CopyStats> {
        self.copy(target, header, validity, true)
    }

    /// `copy_chunks` without hashing: copied chunks are marked valid
    /// unverified, for callers that verify the finished file as a whole.
    pub fn copy_chunks_unverified(
        &mut self,
        target: &File,
        header: &Header,
        validity: &mut [Validity],
    ) -> io::Result<CopyStats> {
        self.copy(target, header, validity, false)
    }

    fn copy(
        &mut self,
        target: &File,
        header: &Header,
        validity: &mut [Validity],
        verify: bool,
    ) -> io::Result<CopyStats> {
        let target_id = FileId::of(target)?;
        self.build_entries();
        let entries = self.entries.as_deref().unwrap();
        let sources = self.sources.as_deref().unwrap();
        let hash = header.chunk_hash.id();

        // Candidate entries for every missing chunk, in target order.
        let mut jobs: Vec<(usize, &[Entry])> = Vec::new();
        for (i, chunk) in header.chunks().iter().enumerate() {
            if validity[i] != Validity::Missing || chunk.comp_length == 0 {
                continue;
            }
            let wanted = (hash, key(header.digest(i)));
            let lo = entries.partition_point(|e| e.sort_key() < wanted);
            let hi = lo + entries[lo..].partition_point(|e| e.sort_key() == wanted);
            if lo < hi {
                jobs.push((i, &entries[lo..hi]));
            }
        }
        let usable = |e: &Entry, i: usize| {
            let chunk = &header.chunks()[i];
            e.comp_length == chunk.comp_length
                && e.length == chunk.length
                && sources[e.source as usize].id != target_id
        };

        let mut files: Vec<Option<File>> = (0..sources.len()).map(|_| None).collect();
        let mut stats = CopyStats::default();
        let mut buf = Vec::new();
        let mut k = 0;
        while k < jobs.len() {
            let (first, candidates) = jobs[k];
            let Some(entry) = candidates.iter().find(|e| usable(e, first)) else {
                k += 1;
                continue;
            };
            // Extend the run while the next missing target chunk follows on
            // in both files.
            let mut run = vec![(first, *entry)];
            let mut size = entry.comp_length;
            while let Some(&(next, candidates)) = jobs.get(k + run.len()) {
                let (last, prev) = *run.last().unwrap();
                let follows = candidates.iter().find(|e| {
                    usable(e, next)
                        && e.source == prev.source
                        && e.offset == prev.offset + prev.comp_length
                });
                match follows {
                    Some(e) if next == last + 1 && size + e.comp_length <= MAX_RUN => {
                        size += e.comp_length;
                        run.push((next, *e));
                    }
                    _ => break,
                }
            }
            let source = &sources[entry.source as usize];
            let copied = copy_run(&mut files, source, entry.source, &run, target, header, &mut buf, verify)?;
            for (pos, &(i, _)) in run.iter().enumerate() {
                if copied[pos] {
                    validity[i] = Validity::Valid;
                    stats.chunks += 1;
                    stats.bytes += header.chunks()[i].comp_length;
                } else {
                    stats.rejected += 1;
                    // Try the other candidates one by one.
                    for e in jobs[k + pos].1.iter().filter(|e| usable(e, i)) {
                        if e.source == run[pos].1.source && e.offset == run[pos].1.offset {
                            continue;
                        }
                        let source = &sources[e.source as usize];
                        if copy_run(&mut files, source, e.source, &[(i, *e)], target, header, &mut buf, verify)?[0] {
                            validity[i] = Validity::Valid;
                            stats.chunks += 1;
                            stats.bytes += e.comp_length;
                            break;
                        }
                        stats.rejected += 1;
                    }
                }
            }
            k += run.len();
        }
        Ok(stats)
    }
}

/// Copy `run` (adjacent in both files) from one source, verifying every
/// chunk unless told not to; returns which chunks verified.  Only verified
/// chunks are written.
#[allow(clippy::too_many_arguments)]
fn copy_run(
    files: &mut [Option<File>],
    source: &Source,
    n: u32,
    run: &[(usize, Entry)],
    target: &File,
    header: &Header,
    buf: &mut Vec<u8>,
    verify: bool,
) -> io::Result<Vec<bool>> {
    let mut verified = vec![false; run.len()];
    let file = match &mut files[n as usize] {
        Some(f) => f,
        slot => match File::open(&source.path) {
            Ok(f) => slot.insert(f),
            Err(_) => return Ok(verified),
        },
    };
    let start = run[0].1.offset;
    let len: u64 = run.iter().map(|(_, e)| e.comp_length).sum();
    // Only ever grown: zeroing it for every run would cost more than some runs.
    if buf.len() < len as usize {
        buf.resize(len as usize, 0);
    }
    if file.read_exact_at(&mut buf[..len as usize], start).is_err() {
        return Ok(verified);
    }
    let mut at = 0usize;
    for (pos, (i, e)) in run.iter().enumerate() {
        let bytes = &buf[at..at + e.comp_length as usize];
        verified[pos] = !verify || header.chunk_hash.digest(bytes) == *header.digest(*i);
        at += e.comp_length as usize;
    }
    // Write each stretch of verified chunks at once.
    let mut pos = 0;
    let mut at = 0usize;
    while pos < run.len() {
        let len = run[pos].1.comp_length as usize;
        if !verified[pos] {
            pos += 1;
            at += len;
            continue;
        }
        let (stretch_start, offset) = (at, header.chunk_offset(run[pos].0));
        while pos < run.len() && verified[pos] {
            at += run[pos].1.comp_length as usize;
            pos += 1;
        }
        target.write_all_at(&buf[stretch_start..at], offset)?;
    }
    Ok(verified)
}

fn key(digest: &[u8]) -> (u64, u64) {
    let half = |at: usize| u64::from_le_bytes(std::array::from_fn(|i| digest[at + i]));
    (half(0), half(8))
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<Source>) {
    if depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(mut kind) = entry.file_type() else {
            continue;
        };
        let mut meta = None;
        if kind.is_symlink() {
            // Follow links.
            let Ok(m) = std::fs::metadata(&path) else {
                continue;
            };
            kind = m.file_type();
            meta = Some(m);
        }
        if kind.is_dir() {
            walk(&path, depth + 1, out);
        } else if kind.is_file() && path.as_os_str().as_encoded_bytes().ends_with(b".zck") {
            let Some(meta) = meta.or_else(|| entry.metadata().ok()) else {
                continue;
            };
            out.push(Source {
                path,
                id: FileId::from_metadata(&meta),
                lead: None,
            });
        }
    }
}

/// Replace `dst`'s contents with `src`'s: a reflink where the filesystem
/// shares extents, an in-kernel copy otherwise, a read/write loop last.
pub fn clone_file(src: &File, dst: &File) -> io::Result<u64> {
    let len = src.metadata()?.len();
    dst.set_len(0)?;
    if unsafe { libc::ioctl(dst.as_raw_fd(), libc::FICLONE, src.as_raw_fd()) } == 0 {
        return Ok(len);
    }
    let mut off_in: libc::loff_t = 0;
    let mut off_out: libc::loff_t = 0;
    while (off_in as u64) < len {
        let left = (len - off_in as u64).min(1 << 30) as usize;
        let n = unsafe {
            libc::copy_file_range(
                src.as_raw_fd(),
                &mut off_in,
                dst.as_raw_fd(),
                &mut off_out,
                left,
                0,
            )
        };
        if n > 0 {
            continue;
        }
        if n == 0 {
            break;
        }
        let err = io::Error::last_os_error();
        let unsupported = matches!(
            err.raw_os_error(),
            Some(libc::EXDEV | libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        );
        if !unsupported || off_in != 0 {
            return Err(err);
        }
        return copy_by_hand(src, dst, len);
    }
    if (off_in as u64) < len {
        dst.set_len(off_out as u64)?;
    }
    Ok(off_out as u64)
}

fn copy_by_hand(src: &File, dst: &File, len: u64) -> io::Result<u64> {
    let mut buf = vec![0u8; (1 << 20).min(len as usize).max(1)];
    let mut at = 0;
    while at < len {
        let n = src.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        dst.write_all_at(&buf[..n], at)?;
        at += n as u64;
    }
    Ok(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::{count, find_valid_chunks, initial};
    use crate::writer::{build, chunk_data, Built, Options};
    use crate::HashType;

    /// Two generations of a 100-chunk file: the second drops five chunks,
    /// rewrites two and inserts three.  Returns (old, new, new chunk count
    /// shared with old).
    fn generations(opts: &Options) -> (Built, Built, usize) {
        let old: Vec<_> = (0..100).map(|i| chunk_data(1, i, 600)).collect();
        let fresh = |i| chunk_data(2, i, 600);
        let mut new: Vec<Vec<u8>> = old[..10].to_vec();
        new.extend_from_slice(&old[15..40]);
        new.extend([fresh(0), fresh(1)]);
        new.extend_from_slice(&old[42..70]);
        new.extend([fresh(2), fresh(3), fresh(4)]);
        new.extend_from_slice(&old[70..]);
        (build(&old, opts), build(&new, opts), 93)
    }

    struct Dirs {
        _tmp: tempfile::TempDir,
        cache: PathBuf,
        dl: PathBuf,
    }

    fn dirs() -> Dirs {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("cache");
        let dl = tmp.path().join("dl");
        std::fs::create_dir_all(cache.join("repo/repodata")).unwrap();
        std::fs::create_dir_all(&dl).unwrap();
        Dirs { _tmp: tmp, cache, dl }
    }

    /// A target holding only the header of `built`.
    fn target(path: &Path, built: &Built) -> (File, Header) {
        std::fs::write(path, &built.bytes[..built.header_size as usize]).unwrap();
        let file = std::fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        (file, Header::parse(&built.bytes).unwrap())
    }

    #[test]
    fn copies_shared_chunks_from_older_generations() {
        let d = dirs();
        let (old, new, shared) = generations(&Options::default());
        std::fs::write(d.cache.join("repo/repodata/old-primary.xml.zck"), &old.bytes).unwrap();
        std::fs::write(d.cache.join("repo/repodata/notes.txt"), b"not a source").unwrap();
        std::fs::write(d.cache.join("garbage.zck"), b"\0ZCK1 but nothing valid").unwrap();
        std::fs::write(d.cache.join("short.zck"), &new.bytes[..20]).unwrap();
        let (file, header) = target(&d.dl.join("new.zck"), &new);

        let mut index = SourceIndex::new(&d.cache);
        assert_eq!(index.len(), 3, "the .zck files, broken ones included");
        let mut v = initial(&header);
        let stats = index.copy_chunks(&file, &header, &mut v).unwrap();
        assert_eq!(stats.chunks, shared);
        assert_eq!(stats.rejected, 0);
        assert_eq!(count(&v, Validity::Missing), 5);

        // What is on disk agrees with the bookkeeping.
        let mut on_disk = initial(&header);
        assert!(!find_valid_chunks(&file, &header, &mut on_disk).unwrap());
        for (i, (&a, &b)) in v.iter().zip(&on_disk).enumerate() {
            let expected = if a == Validity::Missing { Validity::Failed } else { a };
            assert_eq!(b, expected, "chunk {i}");
        }
    }

    #[test]
    fn a_damaged_source_falls_back_to_another_copy() {
        let d = dirs();
        let (old, new, shared) = generations(&Options::default());
        let header_old = Header::parse(&old.bytes).unwrap();
        let mut damaged = old.bytes.clone();
        damaged[header_old.chunk_offset(30) as usize] ^= 1;
        std::fs::write(d.cache.join("damaged.zck"), &damaged).unwrap();

        // Alone, the damaged copy is rejected and the chunk stays missing.
        let (file, header) = target(&d.dl.join("a.zck"), &new);
        let mut v = initial(&header);
        let stats = SourceIndex::new(&d.cache).copy_chunks(&file, &header, &mut v).unwrap();
        assert_eq!((stats.chunks, stats.rejected), (shared - 1, 1));

        // With an intact copy around, every shared chunk arrives.
        std::fs::write(d.cache.join("repo/intact.zck"), &old.bytes).unwrap();
        let (file, header) = target(&d.dl.join("b.zck"), &new);
        let mut v = initial(&header);
        let stats = SourceIndex::new(&d.cache).copy_chunks(&file, &header, &mut v).unwrap();
        assert_eq!(stats.chunks, shared);
        let mut on_disk = initial(&header);
        find_valid_chunks(&file, &header, &mut on_disk).unwrap();
        assert_eq!(count(&on_disk, Validity::Valid), shared + 1);
    }

    #[test]
    fn unverified_copies_trust_the_sources() {
        let d = dirs();
        let (old, new, shared) = generations(&Options::default());
        let header_old = Header::parse(&old.bytes).unwrap();
        let mut damaged = old.bytes.clone();
        damaged[header_old.chunk_offset(30) as usize] ^= 1;
        std::fs::write(d.cache.join("damaged.zck"), &damaged).unwrap();
        let (file, header) = target(&d.dl.join("t.zck"), &new);
        let mut v = initial(&header);
        let stats = SourceIndex::new(&d.cache)
            .copy_chunks_unverified(&file, &header, &mut v)
            .unwrap();
        assert_eq!((stats.chunks, stats.rejected), (shared, 0));
        // Only a scan tells the damaged copy apart: one chunk short, plus
        // the empty dictionary.
        let mut on_disk = initial(&header);
        find_valid_chunks(&file, &header, &mut on_disk).unwrap();
        assert_eq!(count(&on_disk, Validity::Valid), shared - 1 + 1);
    }

    #[test]
    fn targets_and_excluded_files_are_never_sources() {
        let d = dirs();
        let (_, new, _) = generations(&Options::default());
        // A complete copy that is being written by someone else...
        let busy = d.cache.join("repo/tmpdir/busy.zck");
        std::fs::create_dir_all(busy.parent().unwrap()).unwrap();
        std::fs::write(&busy, &new.bytes).unwrap();
        // ...and the target itself, inside the cache directory.
        let (file, header) = target(&d.cache.join("repo/target.zck"), &new);
        let mut index = SourceIndex::new(&d.cache);
        index.exclude(&busy);
        let mut v = initial(&header);
        assert_eq!(index.copy_chunks(&file, &header, &mut v).unwrap().chunks, 0);
        let id = FileId::of(&file).unwrap();
        assert_eq!(index.find_identical(&new.expected(), id), None);
    }

    #[test]
    fn finds_files_with_the_same_header() {
        let d = dirs();
        let (old, new, _) = generations(&Options::default());
        let old_path = d.cache.join("repo/repodata/old.zck");
        let new_path = d.cache.join("repo/repodata/new.zck");
        std::fs::write(&old_path, &old.bytes).unwrap();
        std::fs::write(&new_path, &new.bytes).unwrap();
        // A symlinked directory is followed.
        std::os::unix::fs::symlink(d.cache.join("repo/repodata"), d.cache.join("link")).unwrap();
        let (file, _) = target(&d.dl.join("t.zck"), &new);
        let id = FileId::of(&file).unwrap();
        let mut index = SourceIndex::new(&d.cache);
        let found = index.find_identical(&new.expected(), id).unwrap();
        assert_eq!(std::fs::read(found).unwrap(), new.bytes);
        assert!(index.find_identical(&old.expected(), id).is_some());
        let mut wrong = new.expected();
        wrong.header_size += 1;
        assert_eq!(index.find_identical(&wrong, id), None);
        assert_eq!(index.len(), 4);

        // Before there is a target, any file with the header counts.
        assert!(index.find_any_identical(&new.expected()).is_some());
        assert_eq!(index.find_any_identical(&wrong), None);
        let target_only = SourceIndex::new(&d.dl).find_any_identical(&new.expected());
        assert_eq!(target_only, Some(d.dl.join("t.zck")), "header-only files announce it too");
    }

    #[test]
    fn chunks_hashed_differently_do_not_match() {
        let d = dirs();
        let (old, _, _) = generations(&Options {
            chunk_hash: HashType::Sha256,
            ..Default::default()
        });
        let (_, new, _) = generations(&Options::default());
        std::fs::write(d.cache.join("old.zck"), &old.bytes).unwrap();
        let (file, header) = target(&d.dl.join("t.zck"), &new);
        let mut v = initial(&header);
        let stats = SourceIndex::new(&d.cache).copy_chunks(&file, &header, &mut v).unwrap();
        assert_eq!(stats.chunks, 0);
    }

    #[test]
    fn clone_file_replaces_contents() {
        let d = dirs();
        let src_path = d.dl.join("src");
        let dst_path = d.dl.join("dst");
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        std::fs::write(&src_path, &data).unwrap();
        std::fs::write(&dst_path, vec![9u8; 500_000]).unwrap();
        let src = File::open(&src_path).unwrap();
        let dst = std::fs::OpenOptions::new().read(true).write(true).open(&dst_path).unwrap();
        assert_eq!(clone_file(&src, &dst).unwrap(), data.len() as u64);
        assert_eq!(std::fs::read(&dst_path).unwrap(), data);
        assert_eq!(copy_by_hand(&src, &dst, data.len() as u64).unwrap(), data.len() as u64);
        assert_eq!(std::fs::read(&dst_path).unwrap(), data);
    }
}
