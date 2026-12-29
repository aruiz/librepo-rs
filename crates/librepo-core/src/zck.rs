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

//! Zchunk downloads: what one target has, what it still needs, and whether
//! the result can be trusted.
//!
//! `Download` lives as long as its target's batch.  The engine asks it what
//! to request (`begin`), feeds it the response (`header_line`, `write`,
//! `end`) and lets it work out where that leaves the target (`advance`).
//! Mirrors, retries and callbacks stay with the engine.
//!
//! With nothing local to reuse, the whole file is requested at once and its
//! header is read off the stream.  Otherwise the header is requested alone,
//! local chunks are put in place, and ranges bring the rest.
//!
//! When the whole-file checksum is known, chunks are placed without hashing
//! them: that checksum proves the file in one pass, or none for bytes that
//! came in file order.  Chunk digests are only computed when it fails, to
//! find the damage.  Without it, every chunk is hashed as it is placed.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::os::unix::io::{AsRawFd as _, RawFd};
use std::sync::Arc;

use librepo_zchunk::validate::{self, initial};
use librepo_zchunk::{
    clone_file, to_hex, BodySink, Error, Expected, FileId, HashType, Hasher, Header, Lead, RangePlan,
    ScanOptions, ScanResult, Severity, SourceIndex, Validity,
};

use crate::checksum::{
    cached_digest_matches, clear_file_cache, compare_file_digest, ChecksumCtx, ChecksumType,
};
use crate::downloader::TargetSpec;
use crate::rcodes::{LrError, LrRc, LrResult};

/// Ranges per request until a server is known to want fewer: Apache's
/// default limit.
const MAX_RANGES: usize = 200;

/// The least that halving `MAX_RANGES` finds to be a round number.  From here
/// on what was accepted is likely the very limit.
const LIKELY_LIMIT: usize = MAX_RANGES / 8;

/// Servers taking one range per request cost a round trip for each.  Closing
/// a gap of this many bytes is about as fast as another round trip.
const ROUND_TRIP_BYTES: u64 = 512 * 1024;

/// What saving one request to a server taking few ranges may cost: about
/// what a refused request wastes.
const SPARE_BYTES: u64 = 32 * 1024;

const READ_SIZE: usize = 256 * 1024;

/// How many ranges a server takes, as far as its answers tell.
#[derive(Debug, Clone, Copy, Default)]
pub struct RangeLimits {
    accepted: Option<usize>,
    refused: Option<usize>,
    refusals: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeAnswer {
    Accepted(usize),
    Refused(usize),
    /// Asked for several, sent one.
    OneOnly,
}

impl RangeLimits {
    pub fn learn(&mut self, answer: RangeAnswer) {
        match answer {
            RangeAnswer::Accepted(n) => self.accepted = self.accepted.max(Some(n)),
            RangeAnswer::OneOnly => {
                self.accepted = Some(1);
                self.refused = Some(2);
            }
            RangeAnswer::Refused(n) => {
                // Requests sent side by side teach the same thing.
                if self.refused.is_none_or(|refused| n < refused) {
                    self.refused = Some(n);
                    self.refusals += 1;
                }
            }
        }
        if let (Some(accepted), Some(refused)) = (self.accepted, self.refused) {
            if accepted >= refused {
                self.accepted = None; // it changed its mind
            }
        }
    }

    fn takes_none(&self) -> bool {
        self.refused == Some(1)
    }

    /// One, or two at best: not worth another refusal to find out.
    fn takes_one(&self) -> bool {
        matches!(self.refused, Some(2 | 3))
    }

    /// How many of `left` ranges to ask for.  A refusal costs a request and
    /// the connection, too few ranges cost requests later.
    fn ask(&self, left: usize) -> usize {
        let count = match (self.refused, self.accepted) {
            (None, _) => MAX_RANGES,
            (Some(1), None) => 0,
            (Some(refused), None) => {
                // With many requests to go the exact limit matters, and
                // halving meets the round numbers people configure.  With
                // few, a refusal is the greater cost.
                let divisor = match self.refusals {
                    _ if left > MAX_RANGES => 2,
                    1 => 3,
                    _ => 4,
                };
                (refused / divisor).max(1)
            }
            (Some(_), Some(accepted)) if accepted >= LIKELY_LIMIT => accepted,
            (Some(refused), Some(accepted)) => {
                // Trying more may be refused: it has to promise something.
                let more = (accepted * refused).isqrt().max(accepted + 1);
                let requests = left.div_ceil(accepted);
                let saved = requests - left.div_ceil(more);
                if more < refused && saved >= 3.max(requests.div_ceil(10)) {
                    more
                } else {
                    accepted
                }
            }
        };
        count.min(left)
    }
}

/// Why a target cannot go on, or a response was no good.
#[derive(Debug, Clone)]
pub struct Failure {
    pub error: LrError,
    /// No mirror can help.
    pub fatal: bool,
}

impl Failure {
    fn new(code: LrRc, msg: impl Into<String>) -> Failure {
        Failure {
            error: LrError::new(code, msg),
            fatal: false,
        }
    }

    fn io(e: io::Error) -> Failure {
        Failure {
            error: LrError::new(LrRc::Io, format!("Zchunk target file: {e}")),
            fatal: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The file is complete and proven.
    Done,
    /// Something has to be downloaded.
    Fetch,
}

#[derive(Clone)]
enum Hash {
    File(ChecksumCtx),
    Data(Hasher),
}

impl Hash {
    fn update(&mut self, data: &[u8]) {
        match self {
            Hash::File(h) => h.update(data),
            Hash::Data(h) => h.update(data),
        }
    }

    fn final_hex(self) -> String {
        match self {
            Hash::File(h) => h.final_hex(),
            Hash::Data(h) => to_hex(&h.finish()),
        }
    }
}

/// The digest that proves the file, computed along with writes that extend
/// what it covers.  `finish` reads whatever they left out.
struct Running {
    hash: Hash,
    pos: u64,
    /// The state at the last chunk boundary, where the next request starts
    /// if this one is cut.
    saved: (Hash, u64),
}

impl Running {
    fn new(hash: Hash, pos: u64) -> Running {
        Running {
            saved: (hash.clone(), pos),
            hash,
            pos,
        }
    }

    fn feed(&mut self, header: Option<&Header>, offset: u64, data: &[u8]) {
        if offset != self.pos {
            return;
        }
        self.pos = offset + data.len() as u64;
        let boundary = header.and_then(|h| {
            let rel = self.pos.checked_sub(h.data_offset())?;
            let at = h.chunk_at(rel).map_or(h.file_size(), |i| h.chunk_offset(i));
            (at > offset && at <= self.pos).then_some(at)
        });
        let mut rest = data;
        if let Some(boundary) = boundary {
            let (whole, partial) = data.split_at((boundary - offset) as usize);
            self.hash.update(whole);
            self.saved = (self.hash.clone(), boundary);
            rest = partial;
        }
        self.hash.update(rest);
    }

    fn rewind(&mut self) {
        (self.hash, self.pos) = self.saved.clone();
    }

    fn finish(mut self, file: &File, end: u64) -> io::Result<Hash> {
        let mut buf = vec![0u8; READ_SIZE.min(end.saturating_sub(self.pos) as usize)];
        while self.pos < end {
            let want = buf.len().min((end - self.pos) as usize);
            match file.read_at(&mut buf[..want], self.pos) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    self.hash.update(&buf[..n]);
                    self.pos += n as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(self.hash)
    }
}

/// Where response bytes go.
enum Sink {
    /// The header is still arriving.
    Header(Vec<u8>),
    Chunks(BodySink),
    /// All that follows is wanted and only the whole-file checksum matters:
    /// store the bytes from `start` as they come, up to `at` so far.  Either
    /// the header came first in the same response, or it is of no use.
    Plain { start: u64, at: u64 },
    Discard,
}

/// One request and its response.
struct Transfer {
    sink: Sink,
    /// Ranges asked for; 0 for the whole file.
    ranges: usize,
    served_by: u32,
    status: Option<u16>,
    answered: bool,
    /// Ranges were asked for and the whole file came.
    refused: bool,
    /// It brought the header.
    got_header: bool,
    /// The rest of the response is not wanted.
    stopped: bool,
    failure: Option<Failure>,
}

/// What a completed transfer brought.
struct Outcome {
    served_by: u32,
    useful: bool,
    damaged: usize,
}

pub struct Download {
    file: File,
    /// The file belongs to the caller, who gave a descriptor.
    borrowed: bool,
    /// A caller's descriptor may be write-only: then nothing is reused.
    readable: bool,
    /// Acceptable headers.
    expected: Vec<Expected>,
    header_size: u64,
    file_checksum: Option<(ChecksumType, String)>,
    /// File size according to the caller, 0 when unknown.
    size_hint: u64,

    header: Option<Arc<Header>>,
    validity: Vec<Validity>,
    /// Who served each chunk; `None` for local data.
    origin: Vec<Option<u32>>,
    running: Option<Running>,
    /// Place chunks without hashing them.
    trusting: bool,
    /// The file has data that no header described yet.
    leftovers: bool,
    /// Ask for the header alone: there may be chunks to reuse.
    header_first: bool,
    /// Not this time: the last header was wrong, the file may still be right.
    ignore_header: bool,
    /// Local chunks were looked for.
    reused: bool,
    proven_by_file: bool,

    /// Bytes the network brought that are part of the file.
    downloaded: u64,
    /// Bytes of the missing chunks.
    missing: u64,
    transfer: Option<Transfer>,
    outcome: Option<Outcome>,
    /// What the last answer told about the server.
    pub range_answer: Option<RangeAnswer>,
}

impl Download {
    /// `file` is the open destination.
    pub fn new(spec: &TargetSpec, file: File) -> Result<Download, Failure> {
        let header_size = u64::try_from(spec.zck_header_size).unwrap_or(0);
        let expected: Vec<Expected> = spec
            .checksums
            .iter()
            .filter(|_| header_size > 0)
            .filter_map(|(kind, digest)| {
                let kind = match kind {
                    ChecksumType::Sha1 => HashType::Sha1,
                    ChecksumType::Sha256 => HashType::Sha256,
                    _ => return None,
                };
                Expected::new(kind, digest, header_size).ok()
            })
            .collect();
        let file_checksum = spec
            .zck_file_checksum
            .as_ref()
            .filter(|(kind, digest)| *kind != ChecksumType::Unknown && !digest.is_empty())
            .map(|(kind, digest)| (*kind, digest.to_ascii_lowercase()));
        if expected.is_empty() && file_checksum.is_none() {
            return Err(Failure {
                error: LrError::new(
                    LrRc::Zck,
                    "No usable checksum and size for the zchunk header",
                ),
                fatal: true,
            });
        }
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        let readable = flags & libc::O_ACCMODE != libc::O_WRONLY;
        let mut download = Download {
            file,
            borrowed: spec.fd >= 0,
            readable,
            expected,
            header_size,
            trusting: file_checksum.is_some(),
            file_checksum,
            size_hint: u64::try_from(spec.expectedsize).unwrap_or(0),
            header: None,
            validity: Vec::new(),
            origin: Vec::new(),
            running: None,
            leftovers: false,
            header_first: false,
            ignore_header: false,
            reused: !readable,
            proven_by_file: false,
            downloaded: 0,
            missing: 0,
            transfer: None,
            outcome: None,
            range_answer: None,
        };
        download.restart_digest();
        Ok(download)
    }

    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    /// Whether any request was made.
    pub fn used_network(&self) -> bool {
        self.downloaded > 0
    }

    /// `(total, now)`: `total` is what the network has to supply, as far as
    /// known, `now` what it did.  `announced` is the size of the response.
    pub fn progress(&self, announced: f64) -> (f64, f64) {
        let mut now = self.downloaded;
        let mut total = self.downloaded + self.missing;
        if let Some(t) = &self.transfer {
            match &t.sink {
                Sink::Chunks(body) => now += body.arrived(),
                Sink::Header(buf) => now += buf.len() as u64,
                Sink::Plain { start, at } => now += at - start,
                Sink::Discard => {}
            }
            if self.header.is_none() {
                total = if t.ranges > 0 && !t.refused {
                    self.header_size
                } else if announced > 0.0 {
                    announced as u64
                } else {
                    self.size_hint
                };
                if total > 0 {
                    total = total.max(now);
                }
            }
        }
        (total as f64, now as f64)
    }

    // -- local data ---------------------------------------------------------

    /// Look at the destination and for an identical file in the cache.
    pub fn prepare(&mut self, mut sources: Option<&mut SourceIndex>) -> Result<Step, Failure> {
        if !self.readable {
            return Ok(Step::Fetch);
        }
        if self.inspect()? {
            return Ok(Step::Done);
        }
        clear_file_cache(&self.file);
        if self.header.is_none() {
            if let Some(index) = sources.as_deref_mut() {
                if self.clone_identical(index)? {
                    return Ok(Step::Done);
                }
            }
        }
        self.header_first = !self.expected.is_empty()
            && (self.leftovers || sources.is_some_and(|index| index.has_zchunk()));
        Ok(Step::Fetch)
    }

    /// Take stock of the destination; true when it is complete and proven.
    fn inspect(&mut self) -> Result<bool, Failure> {
        let len = self.len()?;
        if len == 0 {
            return Ok(false);
        }
        if self.vouched_for(&self.file) {
            self.proven_by_file = true;
            return Ok(true);
        }
        let header = self
            .expected
            .iter()
            .find_map(|expected| Header::read_from(&self.file, Some(expected)).ok());
        let Some(header) = header else {
            self.leftovers = true;
            // Its header is not the announced one, but the checksum of the
            // whole file outranks that.
            return self.check_file(len);
        };
        self.leftovers = false;
        let header = self.adopt(header)?;
        if len >= header.file_size() && self.check_file(header.file_size())? {
            return Ok(true);
        }
        let mut validity = self.validity.clone();
        let result = self.scan(&header, &mut validity, len >= header.file_size())?;
        if result.chunks_valid && result.data_valid == Some(false) {
            // Damage no chunk digest can locate: nothing here is credible.
            self.discard_chunks();
            return Ok(false);
        }
        validate::reset_failed(&mut validity);
        self.validity = validity;
        self.recount();
        Ok(result.chunks_valid)
    }

    /// Fill the destination from a cached file with the same header; true
    /// when that completes it.
    fn clone_identical(&mut self, index: &mut SourceIndex) -> Result<bool, Failure> {
        let id = FileId::of(&self.file).map_err(Failure::io)?;
        let path = self.expected.iter().find_map(|expected| index.find_identical(expected, id));
        let Some(source) = path.and_then(|path| File::open(path).ok()) else {
            return Ok(false);
        };
        if clone_file(&source, &self.file).is_err() {
            // The cached chunks may still be copied one by one.
            self.file.set_len(0).map_err(Failure::io)?;
            self.leftovers = false;
            return Ok(false);
        }
        // Asked after copying, so that a write in between is noticed.
        let source_len = source.metadata().map_err(Failure::io)?.len();
        if self.vouched_for(&source) && self.len()? == source_len {
            self.proven_by_file = true;
            return Ok(true);
        }
        self.inspect()
    }

    /// Fill in missing chunks from the file itself and from the cache.
    fn reuse(&mut self, sources: Option<&mut SourceIndex>) -> Result<(), Failure> {
        self.reused = true;
        let header = Arc::clone(self.header.as_ref().expect("reuse needs a header"));
        if std::mem::take(&mut self.leftovers) {
            // The file had data but not this header: chunks may be in place.
            let mut found = self.validity.clone();
            self.scan(&header, &mut found, false)?;
            for (have, found) in self.validity.iter_mut().zip(found) {
                if found == Validity::Valid {
                    *have = Validity::Valid;
                }
            }
        }
        if let Some(index) = sources {
            let copied = if self.trusting {
                index.copy_chunks_unverified(&self.file, &header, &mut self.validity)
            } else {
                index.copy_chunks(&self.file, &header, &mut self.validity)
            };
            copied.map_err(Failure::io)?;
        }
        self.recount();
        Ok(())
    }

    // -- one request --------------------------------------------------------

    /// Start a request to `served_by`; without `limits` it does not know
    /// ranges.  Returns the ranges; `None` asks for the whole file.
    pub fn begin(&mut self, served_by: u32, limits: Option<RangeLimits>) -> Option<String> {
        let limits = limits.filter(|limits| !limits.takes_none());
        let mut range = None;
        let mut ranges = 0;
        let sink = match &self.header {
            None => {
                if self.header_first && !self.ignore_header && limits.is_some() {
                    ranges = 1;
                    range = Some(librepo_zchunk::range::single(0, self.header_size - 1));
                }
                Sink::Header(Vec::new())
            }
            Some(header) => {
                let plan = limits.map(|limits| self.plan(header, &limits)).unwrap_or_default();
                if plan.is_empty() {
                    Sink::Chunks(self.chunk_sink(header, 0))
                } else {
                    ranges = plan.ranges.len();
                    range = Some(plan.header_value());
                    Sink::Chunks(self.with_trust(BodySink::new(
                        Arc::clone(header),
                        self.validity.clone(),
                        &plan,
                    )))
                }
            }
        };
        self.outcome = None;
        self.transfer = Some(Transfer {
            sink,
            ranges,
            served_by,
            status: None,
            answered: false,
            refused: false,
            got_header: false,
            stopped: false,
            failure: None,
        });
        range
    }

    fn plan(&self, header: &Header, limits: &RangeLimits) -> RangePlan {
        if limits.takes_one() {
            return RangePlan::covering(header, &self.validity, 1, ROUND_TRIP_BYTES);
        }
        let mut plan = RangePlan::covering(header, &self.validity, usize::MAX, 0);
        let count = limits.ask(plan.ranges.len());
        if limits.refused.is_some() && count > 0 {
            plan.round_down(count, SPARE_BYTES);
        }
        plan.truncate(header, count);
        plan
    }

    /// A sink for all missing chunks, in a body starting at `offset`.
    fn chunk_sink(&self, header: &Arc<Header>, offset: u64) -> BodySink {
        let plan = RangePlan::covering(header, &self.validity, usize::MAX, 0);
        let mut body = BodySink::new(Arc::clone(header), self.validity.clone(), &plan);
        body.start_at(offset);
        self.with_trust(body)
    }

    fn with_trust(&self, body: BodySink) -> BodySink {
        if self.trusting {
            body.without_verification()
        } else {
            body
        }
    }

    /// Take a response header line; false ends the transfer (see `stopped`).
    pub fn header_line(&mut self, line: &[u8]) -> bool {
        let Some(mut t) = self.transfer.take() else {
            return false;
        };
        if line.starts_with(b"HTTP/") {
            t.status = std::str::from_utf8(line)
                .ok()
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok());
        }
        if let Sink::Chunks(body) = &mut t.sink {
            body.header_line(line);
        }
        // Give up on an unwanted body before any of it is read.
        let last = line == b"\r\n" && t.status.is_some_and(|status| status / 100 == 2);
        t.stopped = last && !self.answered(&mut t);
        let more = !t.stopped;
        self.transfer = Some(t);
        more
    }

    /// The response is about to bring its body; false when it is unwanted.
    fn answered(&mut self, t: &mut Transfer) -> bool {
        if t.answered {
            return true;
        }
        t.answered = true;
        t.refused = t.ranges > 0 && t.status != Some(206);
        if t.refused {
            if t.ranges > 1 && !self.whole_file_is_worth_it() {
                return false;
            }
            if let (Sink::Chunks(body), Some(header)) = (&mut t.sink, &self.header) {
                // All of them may come now, not only those asked for.
                *body = self.chunk_sink(header, 0);
            }
        }
        true
    }

    /// Take body bytes; false ends the transfer (see `failure`, `stopped`).
    pub fn write(&mut self, data: &[u8]) -> bool {
        let Some(mut t) = self.transfer.take() else {
            return false;
        };
        let more = self.receive(&mut t, data).unwrap_or_else(|failure| {
            t.failure = Some(failure);
            false
        });
        t.stopped = !more && t.failure.is_none();
        self.transfer = Some(t);
        more
    }

    fn receive(&mut self, t: &mut Transfer, data: &[u8]) -> Result<bool, Failure> {
        if t.status.is_some_and(|status| status / 100 != 2) {
            return Ok(true); // an error page
        }
        if !self.answered(t) {
            return Ok(false);
        }
        self.store(t, data)
    }

    /// Whether to keep the whole file after a server refused several ranges
    /// rather than ask again: when at least half of it up to the last
    /// missing chunk is needed.
    fn whole_file_is_worth_it(&self) -> bool {
        let Some(header) = &self.header else {
            return true;
        };
        let last = (0..header.chunk_count()).rev().find(|&i| self.lacks(header, i));
        last.is_none_or(|i| {
            let end = header.chunk_offset(i) + header.chunks()[i].comp_length;
            self.missing >= end / 2
        })
    }

    fn store(&mut self, t: &mut Transfer, data: &[u8]) -> Result<bool, Failure> {
        let whole = t.ranges == 0 || t.refused;
        match &mut t.sink {
            Sink::Discard => Ok(true),
            Sink::Plain { at, .. } => {
                let header = self.header.as_deref();
                let left = header.map_or(u64::MAX, |h| h.file_size() - *at);
                if left == 0 {
                    return Ok(false); // longer than it should be
                }
                let data = &data[..left.min(data.len() as u64) as usize];
                self.file.write_all_at(data, *at).map_err(Failure::io)?;
                feed(&mut self.running, header, *at, data);
                *at += data.len() as u64;
                Ok(true)
            }
            Sink::Chunks(body) => {
                if whole && body.outstanding() == 0 {
                    return Ok(false); // nothing left to want
                }
                let running = &mut self.running;
                let header = self.header.as_deref();
                let mut written = |offset, data: &[u8]| feed(running, header, offset, data);
                if body.write_observed(&self.file, data, &mut written) {
                    return Ok(true);
                }
                let (message, fatal) = body
                    .error()
                    .map_or(("", false), |e| (&*e.message, e.severity == Severity::Fatal));
                Err(Failure {
                    error: LrError::new(if fatal { LrRc::Io } else { LrRc::Zck }, message),
                    fatal,
                })
            }
            Sink::Header(buf) => {
                let take = (self.header_size as usize).saturating_sub(buf.len()).min(data.len());
                buf.extend_from_slice(&data[..take]);
                let rest = &data[take..];
                match read_header(buf, &self.expected, self.header_size) {
                    Ok(None) => return Ok(true),
                    Ok(Some(header)) => {
                        let bytes = std::mem::take(buf);
                        let header = self.adopt(header)?;
                        self.file.write_all_at(&bytes, 0).map_err(Failure::io)?;
                        feed(&mut self.running, Some(&header), 0, &bytes);
                        t.got_header = true;
                        self.downloaded = bytes.len() as u64;
                        let start = bytes.len() as u64;
                        t.sink = if !whole {
                            Sink::Discard // that was all of it
                        } else if self.trusting {
                            Sink::Plain { start, at: start }
                        } else {
                            Sink::Chunks(self.chunk_sink(&header, start))
                        };
                    }
                    Err(e) if self.file_checksum.is_none() => {
                        return Err(Failure::new(LrRc::Zck, format!("Bad zchunk header: {e}")));
                    }
                    Err(_) if whole => {
                        let bytes = std::mem::take(buf);
                        self.file.write_all_at(&bytes, 0).map_err(Failure::io)?;
                        feed(&mut self.running, None, 0, &bytes);
                        t.sink = Sink::Plain {
                            start: 0,
                            at: bytes.len() as u64,
                        };
                    }
                    Err(_) => {
                        // The whole file may still match its checksum.
                        self.ignore_header = true;
                        t.sink = Sink::Discard;
                    }
                }
                if rest.is_empty() {
                    Ok(true)
                } else {
                    self.store(t, rest)
                }
            }
        }
    }

    /// What was wrong with the response, if anything.
    pub fn failure(&self) -> Option<&Failure> {
        self.transfer.as_ref()?.failure.as_ref()
    }

    /// Whether `write` ended the transfer on purpose.
    pub fn stopped(&self) -> bool {
        self.transfer.as_ref().is_some_and(|t| t.stopped)
    }

    /// The transfer is over, `completed` or broken off: keep what is good.
    pub fn end(&mut self, completed: bool) {
        let Some(t) = self.transfer.take() else {
            return;
        };
        if t.refused {
            self.range_answer = Some(RangeAnswer::Refused(t.ranges));
        }
        // A refusal is not useful but must not count as a failure: asking
        // again with fewer ranges is.
        let mut useful = t.refused || t.got_header;
        let mut damaged = 0;
        match t.sink {
            Sink::Header(_) => {}
            Sink::Discard => useful = true,
            Sink::Plain { at, .. } => {
                if let Some(header) = &self.header {
                    let mut came = self.validity.clone();
                    for (i, chunk) in header.chunks().iter().enumerate() {
                        if chunk.comp_length > 0 && header.chunk_offset(i) + chunk.comp_length <= at {
                            came[i] = Validity::Valid;
                        }
                    }
                    self.keep_chunks(came, t.served_by);
                } else if completed {
                    useful = true;
                    self.downloaded = at;
                }
            }
            Sink::Chunks(body) => {
                useful |= body.validated() > 0;
                damaged = body.failed();
                if completed && t.ranges > 0 && !t.refused {
                    let one = t.ranges > 1 && !body.is_multipart() && body.outstanding() > 0;
                    self.range_answer = Some(if one {
                        RangeAnswer::OneOnly
                    } else {
                        RangeAnswer::Accepted(t.ranges)
                    });
                }
                self.keep_chunks(body.into_validity(), t.served_by);
            }
        }
        if let Some(running) = &mut self.running {
            running.rewind();
        }
        self.outcome = completed.then_some(Outcome {
            served_by: t.served_by,
            useful,
            damaged,
        });
    }

    fn keep_chunks(&mut self, validity: Vec<Validity>, served_by: u32) {
        let header = Arc::clone(self.header.as_ref().expect("chunks need a header"));
        for (i, state) in validity.into_iter().enumerate() {
            if state == self.validity[i] {
                continue;
            }
            if state == Validity::Valid {
                self.validity[i] = state;
                self.origin[i] = Some(served_by);
                self.downloaded += header.chunks()[i].comp_length;
            } else {
                self.forget_digest_past(header.chunk_offset(i));
            }
        }
        self.recount();
    }

    // -- verdicts -----------------------------------------------------------

    /// Work out what the last transfer and local data amount to.  An error
    /// is the fault of the server of that transfer, unless fatal.
    pub fn advance(&mut self, mut sources: Option<&mut SourceIndex>) -> Result<Step, Failure> {
        let outcome = self.outcome.take();
        if let Some(o) = &outcome {
            if o.damaged > 0 {
                return Err(Failure::new(
                    LrRc::Zck,
                    format!("{} downloaded zchunk chunks are damaged", o.damaged),
                ));
            }
            if !o.useful {
                return Err(Failure::new(
                    LrRc::Zck,
                    "The response had none of the requested zchunk data",
                ));
            }
        }
        let served_by = outcome.map(|o| o.served_by);
        loop {
            if self.header.is_none() {
                // Only a plain download gets here with data.
                if self.downloaded == 0 {
                    return Ok(Step::Fetch);
                }
                return self.prove_plain().map(|()| Step::Done);
            }
            if self.missing > 0 {
                if self.reused {
                    return Ok(Step::Fetch);
                }
                self.reuse(sources.as_deref_mut())?;
            } else if self.prove(served_by)? {
                return Ok(Step::Done);
            }
        }
    }

    fn prove_plain(&mut self) -> Result<(), Failure> {
        let len = std::mem::take(&mut self.downloaded);
        self.file.set_len(len).map_err(Failure::io)?;
        if self.check_file(len)? {
            self.downloaded = len;
            return Ok(());
        }
        self.file.set_len(0).map_err(Failure::io)?;
        self.leftovers = false;
        self.ignore_header = false;
        Err(Failure::new(
            LrRc::BadChecksum,
            "Downloading successful, but neither the zchunk header nor the file checksum matches",
        ))
    }

    /// Verify a file with no chunk missing.  False when damaged local data
    /// has to be replaced first.
    fn prove(&mut self, served_by: Option<u32>) -> Result<bool, Failure> {
        let header = Arc::clone(self.header.as_ref().expect("prove needs a header"));
        let mismatch = || {
            Failure::new(
                LrRc::BadChecksum,
                "Downloading successful, but the zchunk file does not match its checksums",
            )
        };
        if self.file_checksum.is_some() {
            if self.check_file(header.file_size())? {
                return Ok(true);
            }
            if !self.readable {
                self.discard_chunks();
                return Err(mismatch());
            }
            let mut found = self.validity.clone();
            let result = self.scan(&header, &mut found, true)?;
            if result.chunks_valid && result.data_valid != Some(false) {
                return Ok(true);
            }
            if !result.chunks_valid {
                let to_blame = self.drop_failed(&header, &found, served_by);
                if self.missing > 0 {
                    // Look once more for local copies, hashing them.
                    self.reused &= !std::mem::take(&mut self.trusting);
                    return if to_blame { Err(mismatch()) } else { Ok(false) };
                }
            }
        } else if self.validity.iter().all(|&v| v == Validity::Valid) {
            // Every chunk was hashed; the data digest is left.
            let Some(running) = self.running.take() else {
                return Ok(true); // there is none
            };
            self.restart_digest();
            if self.readable || running.pos == header.file_size() {
                let hash = running.finish(&self.file, header.file_size()).map_err(Failure::io)?;
                if hash.final_hex() == to_hex(&header.data_digest) {
                    return Ok(true);
                }
            }
        }
        // Nothing tells which chunk is wrong: start over.
        self.discard_chunks();
        if self.missing == 0 {
            return Err(Failure {
                fatal: true,
                ..mismatch()
            });
        }
        if served_by.is_some() {
            Err(mismatch())
        } else {
            Ok(false)
        }
    }

    /// Check every chunk in the file, and the data digest with `data`.
    fn scan(
        &self,
        header: &Header,
        validity: &mut [Validity],
        data: bool,
    ) -> Result<ScanResult, Failure> {
        // Past a failed whole-file checksum a damaged chunk is likely, and
        // then the data digest has nothing to add: it can wait.
        let suspect = self.file_checksum.is_some();
        let mut pass = |chunks, data| {
            let options = ScanOptions {
                chunks,
                data,
                observer: None,
            };
            validate::scan(&self.file, header, validity, options).map_err(Failure::io)
        };
        let mut result = pass(true, data && !suspect)?;
        if data && suspect && result.chunks_valid {
            result.data_valid = pass(false, true)?.data_valid;
        }
        Ok(result)
    }

    /// Mark chunks that failed a scan as missing.  Returns whether
    /// `served_by` sent any of them.
    fn drop_failed(&mut self, header: &Header, found: &[Validity], served_by: Option<u32>) -> bool {
        let mut to_blame = false;
        for (i, &state) in found.iter().enumerate() {
            if state == Validity::Valid || header.chunks()[i].comp_length == 0 {
                continue;
            }
            self.validity[i] = Validity::Missing;
            if let Some(origin) = self.origin[i].take() {
                to_blame |= Some(origin) == served_by;
                self.downloaded -= header.chunks()[i].comp_length;
            }
        }
        self.recount();
        to_blame
    }

    /// Whether the file, `size` bytes long, has the known whole-file checksum.
    fn check_file(&mut self, size: u64) -> Result<bool, Failure> {
        let Some((_, expected)) = &self.file_checksum else {
            return Ok(false);
        };
        let Some(running) = self.running.take() else {
            return Ok(false);
        };
        let covered = running.pos == size;
        let matches = self.len()? == size
            && (self.readable || covered)
            && running.finish(&self.file, size).map_err(Failure::io)?.final_hex() == *expected;
        self.restart_digest();
        self.proven_by_file = matches;
        Ok(matches)
    }

    /// The file is `Done` and its times are final: publish what is known
    /// and hand it over.
    pub fn finish(&mut self, persist_checksum_cache: bool) -> LrResult<()> {
        if let (true, Some((kind, digest))) = (self.proven_by_file, &self.file_checksum) {
            compare_file_digest(*kind, &self.file, digest, Some(digest), persist_checksum_cache)?;
        }
        if self.borrowed {
            // Where a plain download leaves the caller's descriptor.
            unsafe { libc::lseek(self.file.as_raw_fd(), 0, libc::SEEK_END) };
        }
        Ok(())
    }

    // -- bookkeeping --------------------------------------------------------

    fn len(&self) -> Result<u64, Failure> {
        Ok(self.file.metadata().map_err(Failure::io)?.len())
    }

    fn vouched_for(&self, file: &File) -> bool {
        self.file_checksum
            .as_ref()
            .is_some_and(|(kind, digest)| cached_digest_matches(*kind, file, digest))
    }

    /// Go by this header from now on.
    fn adopt(&mut self, header: Header) -> Result<Arc<Header>, Failure> {
        if self.len()? > header.file_size() {
            clear_file_cache(&self.file);
            self.file.set_len(header.file_size()).map_err(Failure::io)?;
        }
        let header = Arc::new(header);
        self.header = Some(Arc::clone(&header));
        self.discard_chunks();
        self.reused = !self.readable;
        Ok(header)
    }

    /// Every chunk is missing, and not to be had locally.
    fn discard_chunks(&mut self) {
        let Some(header) = &self.header else { return };
        for (i, origin) in self.origin.iter().enumerate() {
            if origin.is_some() {
                self.downloaded -= header.chunks()[i].comp_length;
            }
        }
        self.validity = initial(header);
        self.origin = vec![None; header.chunk_count()];
        self.reused = true;
        self.restart_digest();
        self.recount();
    }

    fn lacks(&self, header: &Header, i: usize) -> bool {
        self.validity[i] == Validity::Missing && header.chunks()[i].comp_length > 0
    }

    fn recount(&mut self) {
        let Some(header) = &self.header else { return };
        let missing = (0..header.chunk_count()).filter(|&i| self.lacks(header, i));
        self.missing = missing.map(|i| header.chunks()[i].comp_length).sum();
    }

    fn restart_digest(&mut self) {
        self.running = match (&self.file_checksum, &self.header) {
            (Some((kind, _)), _) => {
                ChecksumCtx::new(*kind).ok().map(|ctx| Running::new(Hash::File(ctx), 0))
            }
            (None, Some(header)) if !header.uncompressed_source() => {
                let hasher = header.lead.hash_type.hasher();
                Some(Running::new(Hash::Data(hasher), header.data_offset()))
            }
            _ => None,
        };
    }

    /// The data at `offset` will change.
    fn forget_digest_past(&mut self, offset: u64) {
        if self.running.as_ref().is_some_and(|r| r.saved.1 > offset) {
            self.restart_digest();
        }
    }
}

fn feed(running: &mut Option<Running>, header: Option<&Header>, offset: u64, data: &[u8]) {
    if let Some(running) = running {
        running.feed(header, offset, data);
    }
}

/// The header in `buf`, once it is all there.  A wrong one is recognized by
/// its first bytes, before the rest is waited for.
fn read_header(buf: &[u8], expected: &[Expected], size: u64) -> Result<Option<Header>, Error> {
    match Lead::parse(buf) {
        Err(Error::Truncated) if (buf.len() as u64) < size => return Ok(None),
        Err(e) => return Err(e),
        Ok(lead) if !expected.iter().any(|e| lead.matches(e)) => {
            return Err(Error::Mismatch("not the announced header".into()));
        }
        Ok(_) => {}
    }
    if (buf.len() as u64) < size {
        return Ok(None);
    }
    Header::parse(buf).map(Some)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

    use librepo_zchunk::writer::{build, chunk_data, Built, Options};

    use crate::checksum::ChecksumType;
    use crate::downloader::{download, Target, TargetSpec, TransferStatus};
    use crate::handle::{CbReturn, Handle};
    use crate::lrmirrorlist::{detect_protocol, InternalMirror};
    use crate::rcodes::LrRc;
    use crate::testhttp::{MultiRange, Server};

    use super::{RangeAnswer, RangeLimits, MAX_RANGES};

    /// Two generations of a 120-chunk file sharing all but a handful of
    /// chunks, scattered so a delta needs several ranges.
    fn generations() -> (Built, Built) {
        let old: Vec<_> = (0..120).map(|i| chunk_data(21, i, 800)).collect();
        let mut new = old.clone();
        for (n, i) in [3usize, 17, 18, 40, 77, 101].into_iter().enumerate() {
            new[i] = chunk_data(22, n, 800);
        }
        new.insert(60, chunk_data(22, 99, 800));
        new.remove(90);
        (build(&old, &Options::default()), build(&new, &Options::default()))
    }

    fn handle(mirrors: &[&str], cachedir: Option<&Path>) -> Rc<RefCell<Handle>> {
        let mut h = Handle::new().unwrap();
        h.setopt(
            crate::handle::lro::PROXY,
            crate::handle::OptValue::Str(Some(String::new())),
        )
        .unwrap();
        h.cachedir = cachedir.map(|p| p.to_str().unwrap().to_string());
        h.adaptivemirrorsorting = 0;
        for url in mirrors {
            h.internal_mirrorlist.push(InternalMirror {
                url: url.to_string(),
                preference: 0,
                protocol: detect_protocol(url),
            });
        }
        Rc::new(RefCell::new(h))
    }

    fn target(built: &Built, path: &str, dest: &Path, h: Option<&Rc<RefCell<Handle>>>) -> Target<'static> {
        Target::new(
            TargetSpec {
                path: path.to_string(),
                fn_: Some(dest.to_str().unwrap().to_string()),
                checksums: vec![(ChecksumType::Sha256, built.header_hex())],
                is_zchunk: true,
                zck_header_size: built.header_size as i64,
                ..Default::default()
            },
            h.cloned(),
        )
    }

    fn sha256(bytes: &[u8]) -> String {
        librepo_zchunk::to_hex(&librepo_zchunk::HashType::Sha256.digest(bytes))
    }

    #[test]
    fn fresh_download_transfers_each_byte_once() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/repodata/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let progress = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&progress);
        let mut t = target(&new, &format!("{}/repodata/new.zck", server.url()), &dest, None);
        t.spec.progresscb = Some(Box::new(move |total, now| {
            seen.borrow_mut().push((total, now));
            CbReturn::Ok
        }));
        let mut targets = vec![t];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);

        // At most a header request and a body request, nothing sent twice.
        assert!(server.requests().len() <= 2, "{:?}", server.requests());
        assert!(server.sent() <= new.bytes.len());

        // Progress never exceeds its total and ends exactly on it.
        let progress = progress.borrow();
        assert!(progress.iter().all(|&(total, now)| total <= 0.0 || now <= total));
        let last = *progress.last().unwrap();
        assert_eq!(last.0, last.1);
        assert_eq!(last.1, new.bytes.len() as f64);
    }

    #[test]
    fn delta_download_copies_shared_chunks_from_the_cache() {
        let (old, new) = generations();
        let server = Server::start();
        server.put("/repo/repodata/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(cache.join("repo/repodata")).unwrap();
        std::fs::write(cache.join("repo/repodata/old.zck"), &old.bytes).unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[&format!("{}/repo", server.url())], Some(&cache));
        let mut targets = vec![target(&new, "repodata/new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].range_count() >= 4, "{requests:?}");
        // Only the header and the changed chunks crossed the wire.
        let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
        let changed: usize = [3usize, 17, 18, 40, 60, 78, 102]
            .iter()
            .map(|&i| header.chunks()[i + 1].comp_length as usize)
            .sum();
        assert!(server.sent() < new.header_size as usize + changed + 2000, "{}", server.sent());
    }

    #[test]
    fn identical_file_in_the_cache_is_reused_without_a_transfer() {
        let (_, new) = generations();
        let server = Server::start();
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("same.zck"), &new.bytes).unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let ended = Rc::new(RefCell::new(None));
        let end = Rc::clone(&ended);
        let mut t = target(&new, "new.zck", &dest, Some(&h));
        t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(&new.bytes)));
        t.spec.endcb = Some(Box::new(move |status, msg| {
            *end.borrow_mut() = Some((status, msg.map(str::to_string)));
            CbReturn::Ok
        }));
        let mut targets = vec![t];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert!(server.requests().is_empty());
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(
            *ended.borrow(),
            Some((TransferStatus::Successful, Some("Already downloaded".to_string())))
        );
        // The whole-file checksum was cached on the way.
        let file = std::fs::File::open(&dest).unwrap();
        assert!(crate::checksum::cached_digest_matches(
            ChecksumType::Sha256,
            &file,
            &sha256(&new.bytes)
        ));
    }

    #[test]
    fn partial_target_downloads_only_what_it_lacks() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let half = header.chunk_offset(60) as usize;
        std::fs::write(&dest, &new.bytes[..half]).unwrap();
        let h = handle(&[server.url()], None);
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "the header was already there: {requests:?}");
        assert_eq!(requests[0].range.as_deref(), Some(&*format!("{half}-{}", new.bytes.len() - 1)));

        // A complete target needs nothing at all.
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn complete_files_are_proven_by_the_whole_file_checksum() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], None);
        let run = || {
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(&new.bytes)));
            let mut targets = vec![t];
            download(&mut targets, true, true).unwrap();
            assert_eq!(targets[0].rcode, LrRc::Ok);
        };

        // A complete file from an earlier run: no transfer, cache seeded.
        std::fs::write(&dest, &new.bytes).unwrap();
        run();
        assert!(server.requests().is_empty());
        let cached = || {
            let file = std::fs::File::open(&dest).unwrap();
            crate::checksum::cached_digest_matches(ChecksumType::Sha256, &file, &sha256(&new.bytes))
        };
        assert!(cached());

        // A damaged one fails the whole-file checksum; the chunk scan then
        // finds the one chunk to fetch.
        let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
        let mut damaged = new.bytes.clone();
        damaged[header.chunk_offset(50) as usize + 3] ^= 1;
        std::fs::write(&dest, &damaged).unwrap();
        run();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        let (start, len) = (header.chunk_offset(50), header.chunks()[50].comp_length);
        assert_eq!(requests[0].range.as_deref(), Some(&*format!("{start}-{}", start + len - 1)));
        assert!(cached());
    }

    #[test]
    fn a_source_vouched_for_by_its_cache_vouches_for_the_copy() {
        let (_, new) = generations();
        let server = Server::start();
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let source = cache.join("same.zck");
        std::fs::write(&source, &new.bytes).unwrap();
        let digest = sha256(&new.bytes);
        let file = std::fs::File::open(&source).unwrap();
        assert!(crate::checksum::checksum_fd_compare(ChecksumType::Sha256, file, &digest, true).unwrap().0);

        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let mut t = target(&new, "new.zck", &dest, Some(&h));
        t.spec.zck_file_checksum = Some((ChecksumType::Sha256, digest.clone()));
        let mut targets = vec![t];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert!(server.requests().is_empty());
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let file = std::fs::File::open(&dest).unwrap();
        assert!(crate::checksum::cached_digest_matches(ChecksumType::Sha256, &file, &digest));
    }

    #[test]
    fn a_damaged_local_copy_is_fetched_again() {
        // Copies are trusted until the whole-file check; the damaged one is
        // then found by a scan and fetched, without blaming the mirror.
        let (old, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let header_old = librepo_zchunk::Header::parse(&old.bytes).unwrap();
        let mut damaged = old.bytes.clone();
        damaged[header_old.chunk_offset(10) as usize + 1] ^= 1;
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("old.zck"), &damaged).unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let failures = Rc::new(RefCell::new(0));
        let seen = Rc::clone(&failures);
        let mut t = target(&new, "new.zck", &dest, Some(&h));
        t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(&new.bytes)));
        t.spec.mirrorfailurecb = Some(Box::new(move |_, _| {
            *seen.borrow_mut() += 1;
            CbReturn::Ok
        }));
        let mut targets = vec![t];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(*failures.borrow(), 0);
        let requests = server.requests();
        assert_eq!(requests.len(), 3, "header, delta, the damaged copy: {requests:?}");
        let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
        let (start, len) = (header.chunk_offset(10), header.chunks()[10].comp_length);
        assert_eq!(requests[2].range.as_deref(), Some(&*format!("{start}-{}", start + len - 1)));
    }

    #[test]
    fn mirror_ignoring_ranges_falls_back_to_a_full_download() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        server.set_max_ranges(Some(0));
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], None);
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let requests = server.requests();
        assert!(requests.len() <= 2, "{requests:?}");
    }

    #[test]
    fn mirror_refusing_many_ranges_gets_fewer() {
        let (old, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        server.set_max_ranges(Some(3));
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("old.zck"), &old.bytes).unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let counts: Vec<usize> = server.requests().iter().skip(1).map(|r| r.range_count()).collect();
        // Refused at first, then fewer ranges until the server accepts.
        assert!(counts.len() >= 3, "{counts:?}");
        assert!(counts[0] > 3);
        assert!(counts.iter().rev().take(2).all(|&c| c <= 3), "{counts:?}");
    }

    #[test]
    fn apache_mirrors_accept_the_first_range_request() {
        // A delta of 300 scattered chunks against Apache's default limit.
        let old: Vec<_> = (0..600).map(|i| chunk_data(31, i, 300)).collect();
        let mut new = old.clone();
        for i in (0..600).step_by(2) {
            new[i] = chunk_data(32, i, 300);
        }
        let (old, new) = (build(&old, &Options::default()), build(&new, &Options::default()));
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        server.set_max_ranges(Some(200));
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("old.zck"), &old.bytes).unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        let requests = server.requests();
        assert!(requests.iter().all(|r| r.status == 206), "{requests:?}");
        let counts: Vec<_> = requests.iter().skip(1).map(|r| r.range_count()).collect();
        assert_eq!(counts, [200, 100], "header, then two rounds");
    }

    /// With per-chunk verification (no whole-file checksum) and with the
    /// whole-file check plus a scan on failure.
    #[test]
    fn mirror_serving_bad_chunks_is_abandoned() {
        for whole_file in [false, true] {
            let (old, new) = generations();
            let bad = Server::start();
            let good = Server::start();
            bad.put("/new.zck", &new.bytes);
            good.put("/new.zck", &new.bytes);
            let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
            bad.corrupt("/new.zck", header.chunk_offset(41) as usize + 2);
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            std::fs::create_dir_all(&cache).unwrap();
            std::fs::write(cache.join("old.zck"), &old.bytes).unwrap();
            let dest = dir.path().join("new.zck");
            let h = handle(&[bad.url(), good.url()], Some(&cache));
            let failures = Rc::new(RefCell::new(Vec::new()));
            let seen = Rc::clone(&failures);
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            if whole_file {
                t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(&new.bytes)));
            }
            t.spec.mirrorfailurecb = Some(Box::new(move |msg, _| {
                seen.borrow_mut().push(msg.to_string());
                CbReturn::Ok
            }));
            let mut targets = vec![t];
            download(&mut targets, true, true).unwrap();
            assert_eq!(targets[0].rcode, LrRc::Ok);
            assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
            assert_eq!(failures.borrow().len(), 1, "{:?}", failures.borrow());
            assert_eq!(good.requests().len(), 1, "only the damaged chunk");
            let bodies = bad.requests().iter().filter(|r| r.range_count() > 0).count();
            assert!(bodies <= 3, "gave up on the bad mirror after {bodies} requests");
        }
    }

    #[test]
    fn local_mirror_downloads_the_whole_file() {
        let (_, new) = generations();
        let dir = tempfile::tempdir().unwrap();
        let mirror = dir.path().join("mirror");
        std::fs::create_dir_all(&mirror).unwrap();
        std::fs::write(mirror.join("new.zck"), &new.bytes).unwrap();
        let dest = dir.path().join("new.zck");
        std::fs::write(&dest, vec![7u8; new.bytes.len() + 100]).unwrap();
        let h = handle(&[&format!("file://{}", mirror.display())], None);
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::Ok);
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes, "no stale tail");
    }

    #[test]
    fn a_file_failing_its_data_digest_never_succeeds() {
        let chunks: Vec<_> = (0..20).map(|i| chunk_data(5, i, 500)).collect();
        let lying = build(
            &chunks,
            &Options {
                data_digest_override: Some(vec![0; 32]),
                ..Default::default()
            },
        );
        let server = Server::start();
        server.put("/f.zck", &lying.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("f.zck");
        let h = handle(&[server.url()], None);
        let failures = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&failures);
        let mut t = target(&lying, "f.zck", &dest, Some(&h));
        t.spec.mirrorfailurecb = Some(Box::new(move |msg, _| {
            seen.borrow_mut().push(msg.to_string());
            CbReturn::Ok
        }));
        let mut targets = vec![t];
        let err = download(&mut targets, true, true).unwrap_err();
        assert_eq!(err.code, LrRc::NoUrl, "{}", err.msg);
        assert_eq!(targets[0].rcode, LrRc::NoUrl);
        assert!(!failures.borrow().is_empty());
        assert!(!dest.exists(), "the failed file is removed");
    }

    #[test]
    fn the_record_checksum_outranks_an_inconsistent_data_digest() {
        // repomd.xml vouches for these exact bytes; their own data digest
        // is wrong.  It is still what the signed metadata
        // describes, so it is accepted.
        let chunks: Vec<_> = (0..20).map(|i| chunk_data(5, i, 500)).collect();
        let lying = build(
            &chunks,
            &Options {
                data_digest_override: Some(vec![0; 32]),
                ..Default::default()
            },
        );
        let server = Server::start();
        server.put("/f.zck", &lying.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("f.zck");
        let h = handle(&[server.url()], None);
        let mut t = target(&lying, "f.zck", &dest, Some(&h));
        t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(&lying.bytes)));
        let mut targets = vec![t];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), lying.bytes);
    }

    #[test]
    fn wrong_header_checksum_fails() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], None);
        let failures = Rc::new(RefCell::new(Vec::new()));
        let seen = Rc::clone(&failures);
        let mut t = target(&new, "new.zck", &dest, Some(&h));
        t.spec.checksums = vec![(ChecksumType::Sha256, "00".repeat(32))];
        t.spec.mirrorfailurecb = Some(Box::new(move |msg, _| {
            seen.borrow_mut().push(msg.to_string());
            CbReturn::Ok
        }));
        let mut targets = vec![t];
        // The mirror is retried until it runs out of chances.
        let err = download(&mut targets, true, true).unwrap_err();
        assert_eq!(err.code, LrRc::NoUrl, "{}", err.msg);
        assert!(!failures.borrow().is_empty());
    }

    /// A cache directory holding `files`.
    fn cache_with(dir: &Path, files: &[(&str, &[u8])]) -> std::path::PathBuf {
        let cache = dir.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        for (name, bytes) in files {
            std::fs::write(cache.join(name), bytes).unwrap();
        }
        cache
    }

    fn with_file_checksum(mut t: Target<'static>, built: &Built) -> Target<'static> {
        t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(&built.bytes)));
        t
    }

    fn is_cached(path: &Path, bytes: &[u8]) -> bool {
        let file = std::fs::File::open(path).unwrap();
        crate::checksum::cached_digest_matches(ChecksumType::Sha256, &file, &sha256(bytes))
    }

    /// Counts mirror failures and checks progress while the target runs.
    #[derive(Clone, Default)]
    struct Watch {
        progress: Rc<RefCell<Vec<(f64, f64)>>>,
        failures: Rc<RefCell<Vec<String>>>,
        ends: Rc<RefCell<Vec<Option<String>>>>,
    }

    impl Watch {
        fn on(&self, mut t: Target<'static>) -> Target<'static> {
            let progress = Rc::clone(&self.progress);
            t.spec.progresscb = Some(Box::new(move |total, now| {
                assert!(total <= 0.0 || now <= total, "{now} of {total}");
                progress.borrow_mut().push((total, now));
                CbReturn::Ok
            }));
            let failures = Rc::clone(&self.failures);
            t.spec.mirrorfailurecb = Some(Box::new(move |msg, _| {
                failures.borrow_mut().push(msg.to_string());
                CbReturn::Ok
            }));
            let ends = Rc::clone(&self.ends);
            t.spec.endcb = Some(Box::new(move |_, msg| {
                ends.borrow_mut().push(msg.map(str::to_string));
                CbReturn::Ok
            }));
            t
        }

        fn failures(&self) -> usize {
            self.failures.borrow().len()
        }
    }

    #[test]
    fn cold_download_is_one_request_and_reads_nothing_back() {
        let (_, new) = generations();
        for whole_file in [false, true] {
            let server = Server::start();
            server.put("/new.zck", &new.bytes);
            let dir = tempfile::tempdir().unwrap();
            // A cache directory without zchunk files changes nothing.
            let cache = cache_with(dir.path(), &[("junk.zck", b"junk"), ("x.gz", b"x")]);
            let dest = dir.path().join("new.zck");
            // Write-only: reading the destination would fail.
            let file = std::fs::File::create(&dest).unwrap();
            let h = handle(&[server.url()], Some(&cache));
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            t.spec.fn_ = None;
            t.spec.fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
            if whole_file {
                t = with_file_checksum(t, &new);
            }
            let watch = Watch::default();
            let mut targets = vec![watch.on(t)];
            download(&mut targets, true, true).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
            let requests = server.requests();
            assert_eq!(requests.len(), 1, "{requests:?}");
            assert_eq!(requests[0].range, None);
            assert_eq!(server.sent(), new.bytes.len());
            let size = new.bytes.len() as f64;
            assert_eq!(watch.progress.borrow().last(), Some(&(size, size)));
            assert_eq!(targets[0].zck_progress(), Some((size, size)));
            assert_eq!(*watch.ends.borrow(), [None]);
            assert_eq!(is_cached(&dest, &new.bytes), whole_file);
        }
    }

    #[test]
    fn an_interrupted_connection_costs_only_the_chunk_it_cut() {
        let (_, new) = generations();
        let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
        for whole_file in [false, true] {
            let (cut, good) = (Server::start(), Server::start());
            cut.put("/new.zck", &new.bytes);
            good.put("/new.zck", &new.bytes);
            let resume = header.chunk_offset(70);
            cut.cut("/new.zck", resume as usize + 5);
            let dir = tempfile::tempdir().unwrap();
            let dest = dir.path().join("new.zck");
            let file = std::fs::File::create(&dest).unwrap();
            let h = handle(&[cut.url(), good.url()], None);
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            // Write-only again: the digest carries on where it left off.
            t.spec.fn_ = None;
            t.spec.fd = std::os::unix::io::AsRawFd::as_raw_fd(&file);
            if whole_file {
                t = with_file_checksum(t, &new);
            }
            let watch = Watch::default();
            let mut targets = vec![watch.on(t)];
            download(&mut targets, true, true).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
            assert_eq!(watch.failures(), 1);
            let requests = good.requests();
            assert_eq!(requests.len(), 1);
            let rest = format!("{resume}-{}", new.bytes.len() - 1);
            assert_eq!(requests[0].range.as_deref(), Some(&*rest));
            let size = new.bytes.len() as f64;
            assert_eq!(watch.progress.borrow().last(), Some(&(size, size)));
        }
    }

    #[test]
    fn a_connection_cut_within_the_header_starts_over() {
        let (_, new) = generations();
        let (cut, good) = (Server::start(), Server::start());
        cut.put("/new.zck", &new.bytes);
        good.put("/new.zck", &new.bytes);
        cut.cut("/new.zck", 100);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[cut.url(), good.url()], None);
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(good.requests().len(), 1);
    }

    #[test]
    fn single_part_answers_to_several_ranges() {
        let (old, new) = generations();
        for how in [MultiRange::First, MultiRange::Span] {
            let server = Server::start();
            server.put("/new.zck", &new.bytes);
            server.answer_multi_range(how);
            let dir = tempfile::tempdir().unwrap();
            let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
            let dest = dir.path().join("new.zck");
            let h = handle(&[server.url()], Some(&cache));
            let watch = Watch::default();
            let mut targets = vec![watch.on(target(&new, "new.zck", &dest, Some(&h)))];
            download(&mut targets, true, true).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
            assert_eq!(watch.failures(), 0);
            let counts: Vec<_> = server.requests().iter().map(|r| r.range_count()).collect();
            if how == MultiRange::Span {
                assert_eq!(counts, [1, 6], "the span had everything");
            } else {
                // One range at a time from now on, so one spanning the gaps.
                assert_eq!(counts, [1, 6, 1]);
            }
        }
    }

    /// Requests and refusals it takes to get `left` ranges.
    fn cost(limit: usize, mut left: usize) -> (usize, usize) {
        let mut limits = RangeLimits::default();
        let (mut requests, mut refusals) = (0, 0);
        while left > 0 {
            let asked = if limits.takes_one() { 1 } else { limits.ask(left) };
            assert!((1..=left).contains(&asked), "limit {limit}: asked for {asked} of {left}");
            requests += 1;
            if asked > limit {
                refusals += 1;
                limits.learn(RangeAnswer::Refused(asked));
            } else {
                left -= asked;
                limits.learn(RangeAnswer::Accepted(asked));
            }
        }
        (requests, refusals)
    }

    #[test]
    fn any_range_limit_is_found_soon() {
        for left in [1, 2, 7, 60, 129, 300, 500, 869, 3000] {
            let (mut total, mut total_halving) = (0, 0);
            for limit in 1..=200 {
                let (requests, refusals) = cost(limit, left);
                assert!(refusals <= 7, "limit {limit}, {left} ranges: {refusals} refusals");
                let mut halving = 0;
                let mut count = left.min(MAX_RANGES);
                while count > limit {
                    count /= 2;
                    halving += 1;
                }
                halving += left.div_ceil(count);
                if [25, 50, 100, 150, 200].contains(&limit) {
                    // Small deltas risk one more for fewer refusals.
                    let bound = halving + usize::from(left <= MAX_RANGES);
                    assert!(requests <= bound, "limit {limit}, {left} ranges: {requests}");
                }
                total += requests;
                total_halving += halving;
            }
            assert!(total <= total_halving, "{left} ranges: {total}, {total_halving} by halving");
        }
    }

    #[test]
    fn a_server_that_changes_its_mind_is_followed() {
        let mut limits = RangeLimits::default();
        limits.learn(RangeAnswer::Accepted(100));
        limits.learn(RangeAnswer::Refused(50));
        assert!(limits.ask(1000) < 50);
        limits.learn(RangeAnswer::OneOnly);
        assert_eq!(limits.ask(1000), 1);
        limits.learn(RangeAnswer::Refused(1));
        assert!(limits.takes_none());
    }

    #[test]
    fn what_a_server_accepts_is_remembered_for_other_targets() {
        let (old, new) = generations();
        let server = Server::start();
        server.put("/a.zck", &new.bytes);
        server.put("/b.zck", &new.bytes);
        server.set_max_ranges(Some(1));
        let dir = tempfile::tempdir().unwrap();
        let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
        let h = handle(&[server.url()], Some(&cache));
        h.borrow_mut().maxparalleldownloads = 1;
        let dests = [dir.path().join("a.zck"), dir.path().join("b.zck")];
        let mut targets = vec![
            target(&new, "a.zck", &dests[0], Some(&h)),
            target(&new, "b.zck", &dests[1], Some(&h)),
        ];
        download(&mut targets, true, true).unwrap();
        for dest in &dests {
            assert_eq!(std::fs::read(dest).unwrap(), new.bytes);
        }
        let counts = |path: &str| -> Vec<usize> {
            let requests = server.requests();
            requests.iter().filter(|r| r.path == path).map(|r| r.range_count()).collect()
        };
        assert_eq!(counts("/a.zck"), [1, 6, 2, 1]);
        assert_eq!(counts("/b.zck"), [1, 1]);
    }

    #[test]
    fn a_whole_file_answer_is_kept_when_most_of_it_is_needed() {
        // Three chunks in four are missing, and the server refuses ranges once
        // there is more than one of them.
        let old: Vec<_> = (0..60).map(|i| chunk_data(41, i, 500)).collect();
        let mut new = old.clone();
        for (i, chunk) in new.iter_mut().enumerate().filter(|(i, _)| i % 4 != 0) {
            *chunk = chunk_data(42, i, 500);
        }
        let (old, new) = (build(&old, &Options::default()), build(&new, &Options::default()));
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        server.set_max_ranges(Some(1));
        let dir = tempfile::tempdir().unwrap();
        let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(server.requests().len(), 2, "{:?}", server.requests());
    }

    #[test]
    fn a_server_without_ranges_answers_the_header_request_with_everything() {
        let (old, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        server.set_max_ranges(Some(0));
        let dir = tempfile::tempdir().unwrap();
        let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let watch = Watch::default();
        let mut targets = vec![watch.on(target(&new, "new.zck", &dest, Some(&h)))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(server.requests().len(), 1);
        assert_eq!(watch.failures(), 0);
    }

    #[test]
    fn damaged_cache_chunks_are_fetched_with_the_delta() {
        // Without a whole-file checksum every copy is hashed, so the damage
        // is known before the ranges are requested.
        let (old, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let mut damaged = old.bytes.clone();
        let header_old = librepo_zchunk::Header::parse(&old.bytes).unwrap();
        damaged[header_old.chunk_offset(10) as usize + 1] ^= 1;
        let dir = tempfile::tempdir().unwrap();
        let cache = cache_with(dir.path(), &[("old.zck", &damaged)]);
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], Some(&cache));
        let watch = Watch::default();
        let mut targets = vec![watch.on(target(&new, "new.zck", &dest, Some(&h)))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(watch.failures(), 0);
        let counts: Vec<_> = server.requests().iter().map(|r| r.range_count()).collect();
        assert_eq!(counts, [1, 7]);
        // Progress covers what the network supplied, header included.
        let (total, now) = *watch.progress.borrow().last().unwrap();
        assert_eq!(total, now);
        assert!(total > new.header_size as f64 && total < new.bytes.len() as f64 / 5.0);
        assert_eq!(targets[0].zck_progress(), Some((total, now)));
    }

    #[test]
    fn a_damaged_identical_file_gives_all_its_good_chunks() {
        let (_, new) = generations();
        let header = librepo_zchunk::Header::parse(&new.bytes).unwrap();
        let mut damaged = new.bytes.clone();
        damaged[header.chunk_offset(33) as usize] ^= 1;
        for whole_file in [false, true] {
            let server = Server::start();
            server.put("/new.zck", &new.bytes);
            let dir = tempfile::tempdir().unwrap();
            let cache = cache_with(dir.path(), &[("same.zck", &damaged)]);
            let dest = dir.path().join("new.zck");
            let h = handle(&[server.url()], Some(&cache));
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            if whole_file {
                t = with_file_checksum(t, &new);
            }
            let mut targets = vec![t];
            download(&mut targets, true, true).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
            assert_eq!(server.sent(), header.chunks()[33].comp_length as usize);
            assert_eq!(server.requests().len(), 1);
        }
    }

    #[test]
    fn data_behind_a_damaged_header_is_kept() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let mut damaged = new.bytes.clone();
        damaged[80] ^= 1;
        std::fs::write(&dest, &damaged).unwrap();
        let h = handle(&[server.url()], None);
        let mut targets = vec![target(&new, "new.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(server.sent(), new.header_size as usize);
        assert_eq!(targets[0].zck_progress(), Some((new.header_size as f64, new.header_size as f64)));
    }

    #[test]
    fn a_caller_descriptor_gets_the_file_and_stays_usable() {
        use std::io::{Read as _, Seek as _, Write as _};
        use std::os::unix::io::AsRawFd as _;
        let (old, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        // The destination is in the cache directory, with stale contents.
        let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
        let dest = cache.join("new.zck");
        std::fs::write(&dest, vec![7; new.bytes.len() + 500]).unwrap();
        let mut file = std::fs::OpenOptions::new().read(true).write(true).open(&dest).unwrap();
        let h = handle(&[server.url()], Some(&cache));
        for requests in [2, 2] {
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            t.spec.fn_ = None;
            t.spec.fd = file.as_raw_fd();
            let mut targets = vec![t];
            download(&mut targets, true, true).unwrap();
            // The second time it is complete already.
            assert_eq!(server.requests().len(), requests);
            assert_eq!(file.stream_position().unwrap(), new.bytes.len() as u64);
            let mut content = Vec::new();
            file.rewind().unwrap();
            file.read_to_end(&mut content).unwrap();
            assert_eq!(content, new.bytes);
        }
        file.write_all(b"still open").unwrap();
    }

    #[test]
    fn targets_share_a_cache_directory_but_never_read_each_other() {
        // Both destinations are inside the cache.  One holds, half written,
        // chunks the other lacks: they must come from the server.
        let (old, new) = generations();
        let other = build(
            &(0..50).map(|i| chunk_data(22, i, 800)).collect::<Vec<_>>(),
            &Options::default(),
        );
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        server.put("/other.zck", &other.bytes);
        let dir = tempfile::tempdir().unwrap();
        let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
        let (dest, dest_other) = (cache.join("new.zck"), cache.join("other.zck"));
        std::fs::write(&dest_other, &other.bytes).unwrap();
        let h = handle(&[server.url()], Some(&cache));
        let mut targets = vec![
            with_file_checksum(target(&new, "new.zck", &dest, Some(&h)), &new),
            with_file_checksum(target(&other, "other.zck", &dest_other, Some(&h)), &other),
        ];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(std::fs::read(&dest_other).unwrap(), other.bytes);
        let requests = server.requests();
        assert!(requests.iter().all(|r| r.path == "/new.zck"), "{requests:?}");
        // Chunks 0 to 5 of `other` are in `new` too.
        assert_eq!(requests[1].range_count(), 6);
    }

    #[test]
    fn the_file_checksum_outranks_the_announced_header() {
        // Also with something in the cache, where the header goes first.
        let (old, new) = generations();
        for with_cache in [false, true] {
            let server = Server::start();
            server.put("/new.zck", &new.bytes);
            let dir = tempfile::tempdir().unwrap();
            let cache = cache_with(dir.path(), &[("old.zck", &old.bytes)]);
            let dest = dir.path().join("new.zck");
            std::fs::write(&dest, vec![7; if with_cache { new.bytes.len() + 9 } else { 0 }]).unwrap();
            let h = handle(&[server.url()], with_cache.then_some(&*cache));
            let watch = Watch::default();
            let mut t = with_file_checksum(target(&new, "new.zck", &dest, Some(&h)), &new);
            t.spec.checksums = vec![(ChecksumType::Sha256, "00".repeat(32))];
            let mut targets = vec![watch.on(t)];
            download(&mut targets, true, true).unwrap();
            assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
            assert_eq!(server.requests().len(), 1 + usize::from(with_cache));
            assert_eq!(watch.failures(), 0);
            assert!(is_cached(&dest, &new.bytes));
            let size = new.bytes.len() as f64;
            assert_eq!(watch.progress.borrow().last(), Some(&(size, size)));
        }
    }

    #[test]
    fn a_wrong_file_checksum_does_not_reject_a_consistent_file() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let h = handle(&[server.url()], None);
        let mut t = target(&new, "new.zck", &dest, Some(&h));
        t.spec.zck_file_checksum = Some((ChecksumType::Sha256, sha256(b"something else")));
        let mut targets = vec![t];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert_eq!(server.requests().len(), 1);
        assert!(!is_cached(&dest, &new.bytes), "nothing vouches for it");
    }

    #[test]
    fn uncompressed_source_files_are_proven_by_their_chunks() {
        let chunks: Vec<_> = (0..20).map(|i| chunk_data(5, i, 500)).collect();
        let options = Options {
            uncompressed_source: true,
            data_digest_override: Some(vec![0; 32]),
            ..Default::default()
        };
        let built = build(&chunks, &options);
        let header = librepo_zchunk::Header::parse(&built.bytes).unwrap();
        let (bad, good) = (Server::start(), Server::start());
        bad.put("/f.zck", &built.bytes);
        good.put("/f.zck", &built.bytes);
        bad.corrupt("/f.zck", header.chunk_offset(7) as usize);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("f.zck");
        let h = handle(&[bad.url(), good.url()], None);
        let mut targets = vec![target(&built, "f.zck", &dest, Some(&h))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), built.bytes);
        assert_eq!(good.sent(), header.chunks()[7].comp_length as usize);
    }

    #[test]
    fn error_pages_and_unusable_targets_fail_without_touching_the_data() {
        let (_, new) = generations();
        let (missing, good) = (Server::start(), Server::start());
        good.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("new.zck");
        let half = new.bytes.len() / 2;
        std::fs::write(&dest, &new.bytes[..half]).unwrap();
        let h = handle(&[missing.url(), good.url()], None);
        let watch = Watch::default();
        let mut targets = vec![watch.on(target(&new, "new.zck", &dest, Some(&h)))];
        download(&mut targets, true, true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), new.bytes);
        assert!(good.sent() < half + 1300, "{}", good.sent());
        assert_eq!(watch.failures(), 1);

        // No checksum that could verify anything: no request either.
        let mut t = target(&new, "new.zck", &dest, Some(&h));
        t.spec.checksums = vec![(ChecksumType::Md5, "00".repeat(16))];
        let before = good.requests().len() + missing.requests().len();
        let mut targets = vec![t];
        let err = download(&mut targets, true, true).unwrap_err();
        assert_eq!(err.code, LrRc::Zck);
        assert_eq!(targets[0].rcode, LrRc::Zck);
        assert_eq!(good.requests().len() + missing.requests().len(), before);
    }

    #[test]
    fn a_failed_target_leaves_others_alone_without_failfast() {
        let (_, new) = generations();
        let server = Server::start();
        server.put("/new.zck", &new.bytes);
        let dir = tempfile::tempdir().unwrap();
        let h = handle(&[server.url()], None);
        let dests = [dir.path().join("bad.zck"), dir.path().join("new.zck")];
        let mut targets = vec![
            target(&new, "absent.zck", &dests[0], Some(&h)),
            target(&new, "new.zck", &dests[1], Some(&h)),
        ];
        download(&mut targets, false, true).unwrap();
        assert_eq!(targets[0].rcode, LrRc::NoUrl);
        assert_eq!(targets[1].rcode, LrRc::Ok);
        assert!(!dests[0].exists());
        assert_eq!(std::fs::read(&dests[1]).unwrap(), new.bytes);
    }

    /// Any mix of damage, leftovers and server quirks ends with the right
    /// file, as long as the last mirror is sound.
    #[test]
    fn any_combination_of_trouble_ends_with_the_right_file() {
        let (old, new) = generations();
        for seed in 0..120u64 {
            let noise = chunk_data(1000 + seed, 0, 64);
            let mut noise = noise.iter().cycle().map(|&b| b as usize).enumerate();
            let mut pick = |n: usize| {
                let (i, b) = noise.next().unwrap();
                (b + 7 * i) % n
            };
            let (first, last) = (Server::start(), Server::start());
            for server in [&first, &last] {
                server.put("/new.zck", &new.bytes);
                server.set_max_ranges([None, Some(0), Some(1), Some(3)][pick(4)]);
                let how = [MultiRange::Parts, MultiRange::First, MultiRange::Span][pick(3)];
                server.answer_multi_range(how);
            }
            for _ in 0..pick(3) {
                first.corrupt("/new.zck", pick(256) * new.bytes.len() / 256);
            }
            if pick(2) == 0 {
                first.cut("/new.zck", pick(256) * new.bytes.len() / 256);
            }
            let dir = tempfile::tempdir().unwrap();
            let damage = |bytes: &[u8], at: usize, len: usize| {
                let mut bytes = bytes.to_vec();
                let at = at * bytes.len() / 256;
                bytes[at] ^= 1;
                bytes.truncate(len * bytes.len() / 256);
                bytes
            };
            let mut files = Vec::new();
            if pick(2) == 0 {
                files.push(("old.zck", damage(&old.bytes, pick(256), 128 + pick(129))));
            }
            if pick(4) == 0 {
                files.push(("same.zck", damage(&new.bytes, pick(256), 128 + pick(129))));
            }
            let files: Vec<_> = files.iter().map(|(n, b)| (*n, &b[..])).collect();
            let cache = cache_with(dir.path(), &files);
            let dest = cache.join("new.zck");
            match pick(4) {
                0 => std::fs::write(&dest, damage(&new.bytes, pick(256), pick(257))).unwrap(),
                1 => std::fs::write(&dest, &old.bytes).unwrap(),
                _ => {}
            }
            let h = handle(&[first.url(), last.url()], Some(&cache));
            let mut t = target(&new, "new.zck", &dest, Some(&h));
            if pick(2) == 0 {
                t = with_file_checksum(t, &new);
            }
            let watch = Watch::default();
            let mut targets = vec![watch.on(t)];
            download(&mut targets, true, true).unwrap_or_else(|e| panic!("seed {seed}: {e:?}"));
            assert!(std::fs::read(&dest).unwrap() == new.bytes, "seed {seed}");
            let requests = first.requests().len() + last.requests().len();
            assert!(requests <= 12, "seed {seed}: {requests} requests");
            let last = watch.progress.borrow().last().copied().unwrap_or_default();
            assert_eq!(last.0, last.1, "seed {seed}");
        }
    }
}
