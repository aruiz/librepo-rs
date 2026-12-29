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

//! Behavior checks against cached Fedora metadata and against libzck.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::compint;
use crate::header::FLAG_OPTIONAL_ELEMENTS;
use crate::oracle::Libzck;
use crate::validate::{find_valid_chunks, initial};
use crate::writer::{assemble, build, chunk_data, Options};
use crate::{HashType, Header, Validity};

/// Real Fedora metadata cached by dnf, when present and readable.  Kept
/// small so the debug-build tests stay fast.
fn cached_fedora_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(repos) = std::fs::read_dir("/var/cache/libdnf5") else {
        return out;
    };
    let mut budget: u64 = 24 << 20;
    for repo in repos.flatten() {
        let Ok(files) = std::fs::read_dir(repo.path().join("repodata")) else {
            continue;
        };
        for f in files.flatten() {
            let path = f.path();
            let Ok(meta) = f.metadata() else { continue };
            if path.extension().is_some_and(|e| e == "zck")
                && meta.len() <= budget
                && File::open(&path).is_ok()
            {
                budget -= meta.len();
                out.push(path);
            }
        }
    }
    out
}

fn same_as_libzck(lib: &Libzck, path: &Path, header: &Header, validity: &[Validity]) {
    let file = File::open(path).unwrap();
    let reader = lib.read(&file).expect("libzck reads the file");
    assert_eq!(reader.header_length(), header.header_size(), "{path:?}");
    let ok = reader.find_valid_chunks();
    let theirs = reader.chunks();
    assert_eq!(theirs.len(), header.chunk_count(), "{path:?}");
    for (i, (comp, len, valid)) in theirs.into_iter().enumerate() {
        let chunk = header.chunks()[i];
        assert_eq!((comp, len), (chunk.comp_length, chunk.length), "{path:?} chunk {i}");
        assert_eq!(valid, validity[i] as i8, "{path:?} chunk {i} validity");
    }
    let all_valid = validity.iter().all(|&v| v == Validity::Valid);
    assert_eq!(ok == 1, all_valid, "{path:?}");
}

/// A lead can match what repomd.xml publishes while the preface has a flag
/// the format doesn't define.  libzck rejects such files, and so must we.
#[test]
fn unknown_preface_flags_are_rejected() {
    let lib = Libzck::load();
    let dir = tempfile::tempdir().unwrap();
    let chunks: Vec<_> = (0..12).map(|i| chunk_data(2, i, 600)).collect();
    let built = build(&chunks, &Options::default());
    let (header, data) = built.bytes.split_at(built.header_size as usize);
    let lead = crate::Lead::parse(header).unwrap();
    let rest = &header[lead.size..];
    // The preface: the data digest, then the flags (0, in one byte).
    let (data_digest, rest) = rest.split_at(built.hash.digest_size());

    for flags in [0, 8, 8 | FLAG_OPTIONAL_ELEMENTS, 0x40, 0x400] {
        let mut changed = data_digest.to_vec();
        compint::write(flags, &mut changed);
        changed.extend_from_slice(&rest[1..]);
        // This also makes the lead right for the changed header.
        let mut changed = assemble(built.hash, &changed);
        changed.bytes.extend_from_slice(data);
        let path = dir.path().join(format!("{flags}.zck"));
        std::fs::write(&path, &changed.bytes).unwrap();

        let file = File::open(&path).unwrap();
        let expected = changed.expected();
        assert!(crate::Lead::read_from(&file).unwrap().matches(&expected));
        let header = Header::read_from(&file, Some(&expected));
        if flags == 0 {
            // Nothing but the flags is wrong with the other files.
            assert_eq!(changed.bytes, built.bytes);
            assert_eq!(header.unwrap().chunk_count(), 13);
        } else {
            let err = header.unwrap_err();
            assert!(matches!(&err, crate::Error::Unsupported(m) if m.contains("Unknown flag")), "{err}");
        }
        if let Some(lib) = &lib {
            assert_eq!(lib.read(&file).is_some(), flags == 0, "libzck, flags {flags:#x}");
        }
    }
}

#[test]
fn cached_fedora_metadata() {
    let files = cached_fedora_files();
    if files.is_empty() {
        eprintln!("no cached Fedora zchunk metadata: skipped");
        return;
    }
    let lib = Libzck::load();
    for path in files {
        let file = File::open(&path).unwrap();
        let header = Header::read_from(&file, None).unwrap();
        let mut v = initial(&header);
        let complete = find_valid_chunks(&file, &header, &mut v).unwrap();
        // dnf may still be writing a file; only finished ones must pass.
        if header.file_size() == file.metadata().unwrap().len() {
            assert!(complete, "{path:?}");
        }
        if let Some(lib) = &lib {
            same_as_libzck(lib, &path, &header, &v);
        }
    }
}

#[test]
fn validity_matches_libzck_on_damaged_files() {
    let Some(lib) = Libzck::load() else { return };
    let dir = tempfile::tempdir().unwrap();
    let chunks: Vec<_> = (0..40).map(|i| chunk_data(3, i, 700)).collect();
    type Damage = Box<dyn Fn(&mut Vec<u8>, &Header)>;
    let cases: Vec<(Options, Damage)> = vec![
        (Options::default(), Box::new(|_, _| {})),
        (
            Options::default(),
            Box::new(|b, h| {
                for i in [1, 2, 17, 40] {
                    b[h.chunk_offset(i) as usize] ^= 0x55;
                }
            }),
        ),
        (
            Options::default(),
            Box::new(|b, h| b.truncate(h.chunk_offset(25) as usize + 3)),
        ),
        (Options::default(), Box::new(|b, h| b.truncate(h.header_size() as usize))),
        (
            Options {
                data_digest_override: Some(vec![1; 32]),
                ..Default::default()
            },
            Box::new(|_, _| {}),
        ),
        (
            Options {
                hash: HashType::Sha1,
                chunk_hash: HashType::Sha256,
                dict: b"dictionary bytes".to_vec(),
                ..Default::default()
            },
            Box::new(|b, h| b[h.chunk_offset(0) as usize] ^= 1),
        ),
    ];
    for (n, (opts, damage)) in cases.into_iter().enumerate() {
        let built = build(&chunks, &opts);
        let header = Header::parse(&built.bytes).unwrap();
        let mut bytes = built.bytes.clone();
        damage(&mut bytes, &header);
        let path = dir.path().join(format!("{n}.zck"));
        std::fs::write(&path, &bytes).unwrap();
        let file = File::open(&path).unwrap();
        let mut v = initial(&header);
        find_valid_chunks(&file, &header, &mut v).unwrap();
        same_as_libzck(&lib, &path, &header, &v);
    }
}

#[test]
fn range_plans_match_libzck() {
    let Some(lib) = Libzck::load() else { return };
    let dir = tempfile::tempdir().unwrap();
    let chunks: Vec<_> = (0..60).map(|i| chunk_data(5, i, 400)).collect();
    let built = build(&chunks, &Options::default());
    let header = Header::parse(&built.bytes).unwrap();
    // Which chunks the local file lacks, as damage patterns.
    let patterns: [&[usize]; 5] = [
        &[],
        &[1],
        &[1, 2, 3, 10, 11, 30, 59, 60],
        &[5, 7, 9, 11, 13, 15, 17, 19, 21, 23, 25],
        &[60],
    ];
    for (n, damaged) in patterns.iter().enumerate() {
        let mut bytes = built.bytes.clone();
        for &i in damaged.iter() {
            bytes[header.chunk_offset(i) as usize] ^= 0xff;
        }
        let path = dir.path().join(format!("{n}.zck"));
        std::fs::write(&path, &bytes).unwrap();
        let file = File::open(&path).unwrap();
        let mut v = initial(&header);
        find_valid_chunks(&file, &header, &mut v).unwrap();
        crate::validate::reset_failed(&mut v);
        let reader = lib.read(&file).unwrap();
        reader.find_valid_chunks();
        reader.reset_failed_chunks();
        for max in [256, 5, 2, 1, -1] {
            let plan = crate::RangePlan::missing(&header, &v, max);
            let (value, count) = reader.missing_range(max);
            assert_eq!(plan.header_value(), value, "pattern {n}, max {max}");
            assert_eq!(plan.ranges.len() as i32, count, "pattern {n}, max {max}");
        }
    }
    // A header-only file: the whole data section in one range.
    let path = dir.path().join("header-only.zck");
    std::fs::write(&path, &built.bytes[..built.header_size as usize]).unwrap();
    let file = File::open(&path).unwrap();
    let mut v = initial(&header);
    find_valid_chunks(&file, &header, &mut v).unwrap();
    crate::validate::reset_failed(&mut v);
    let reader = lib.read(&file).unwrap();
    reader.find_valid_chunks();
    reader.reset_failed_chunks();
    assert_eq!(crate::RangePlan::missing(&header, &v, 256).header_value(), reader.missing_range(256).0);
}

#[test]
fn chunk_reuse_matches_libzck() {
    let Some(lib) = Libzck::load() else { return };
    let dir = tempfile::tempdir().unwrap();
    let old: Vec<_> = (0..80).map(|i| chunk_data(8, i, 500)).collect();
    let mut new = old.clone();
    new.drain(20..26);
    new.insert(40, chunk_data(9, 0, 500));
    new[60] = chunk_data(9, 1, 500);
    new.push(old[3].clone()); // a duplicate of an earlier chunk
    let old = build(&old, &Options::default());
    let new = build(&new, &Options::default());
    let cache = dir.path().join("cache");
    std::fs::create_dir(&cache).unwrap();
    let source = cache.join("old.zck");
    std::fs::write(&source, &old.bytes).unwrap();
    let header = Header::parse(&new.bytes).unwrap();

    let ours_path = dir.path().join("ours.zck");
    let theirs_path = dir.path().join("theirs.zck");
    for path in [&ours_path, &theirs_path] {
        std::fs::write(path, &new.bytes[..new.header_size as usize]).unwrap();
    }
    let rw = |p: &Path| std::fs::OpenOptions::new().read(true).write(true).open(p).unwrap();
    let ours = rw(&ours_path);
    let mut v = initial(&header);
    crate::SourceIndex::new(&cache).copy_chunks(&ours, &header, &mut v).unwrap();

    let theirs = rw(&theirs_path);
    let src = File::open(&source).unwrap();
    let target = lib.read(&theirs).unwrap();
    assert!(target.copy_chunks_from(&lib.read(&src).unwrap()));
    // libzck marks an empty dictionary failed after a copy (it hashes the
    // empty chunk against the all-zero digest); compare the data chunks.
    let their_validity: Vec<i8> = target.chunks().iter().map(|c| c.2).collect();
    let our_validity: Vec<i8> = v.iter().map(|&x| x as i8).collect();
    assert_eq!(&our_validity[1..], &their_validity[1..]);
    assert_eq!(std::fs::read(&ours_path).unwrap(), std::fs::read(&theirs_path).unwrap());
}
