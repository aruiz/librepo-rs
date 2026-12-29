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

//! Writing the body of a range response into place.
//!
//! A response carries the requested chunks either as one `206` body (one
//! range) or as `multipart/byteranges` parts.  Bytes are written at their
//! file offset -- the Content-Range of the response or part, falling back
//! to the first planned range -- and every requested chunk is hashed as it
//! completes.  Only requested, still missing chunks are written; anything
//! else a server sends is skipped, so valid data is never overwritten.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;

use crate::hash::Hasher;
use crate::header::Header;
use crate::range::RangePlan;
use crate::validate::Validity;

/// Limit for one multipart part header.
const MAX_PART_HEADER: usize = 65536;

/// How bad a sink error is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// The response was unusable; another attempt may work.
    Serious = 1,
    /// Writing the file failed.
    Fatal = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkError {
    pub severity: Severity,
    pub message: String,
}

impl SinkError {
    fn serious(message: &str) -> SinkError {
        SinkError {
            severity: Severity::Serious,
            message: message.to_string(),
        }
    }
}

enum Part {
    Header,
    Data { offset: u64, remaining: u64 },
    Done,
}

/// A chunk being received.
struct Progress {
    index: usize,
    next: u64,
    remaining: u64,
    /// `None` when the sink does not verify.
    hasher: Option<Hasher>,
}

pub struct BodySink {
    header: Arc<Header>,
    validity: Vec<Validity>,
    requested: Vec<bool>,
    first_start: u64,
    /// `--` and the multipart boundary, lowercase.
    delimiter: Option<Arc<[u8]>>,
    content_range_start: Option<u64>,
    next: Option<u64>,
    part: Part,
    pending: Vec<u8>,
    current: Option<Progress>,
    /// The chunk after the last one received, probably next.
    upcoming: Option<usize>,
    error: Option<SinkError>,
    received: u64,
    validated: usize,
    failed: usize,
    /// Requested chunks still to come.
    outstanding: usize,
    /// Bytes of the requested chunks that came whole.
    arrived: u64,
    verify: bool,
}

/// Sees the bytes written to the file and their offset, after each write.
pub type Written<'a> = &'a mut dyn FnMut(u64, &[u8]);

impl BodySink {
    pub fn new(header: Arc<Header>, validity: Vec<Validity>, plan: &RangePlan) -> BodySink {
        let mut requested = vec![false; header.chunk_count()];
        for &i in &plan.chunks {
            requested[i] = true;
        }
        let outstanding = plan.chunks.iter().filter(|&&i| validity[i] == Validity::Missing).count();
        BodySink {
            first_start: plan.ranges.first().map_or(header.data_offset(), |r| r.0),
            header,
            validity,
            requested,
            delimiter: None,
            content_range_start: None,
            next: None,
            part: Part::Header,
            pending: Vec::new(),
            current: None,
            upcoming: None,
            error: None,
            received: 0,
            validated: 0,
            failed: 0,
            outstanding,
            arrived: 0,
            verify: true,
        }
    }

    /// Place chunks without hashing them: every chunk that arrives whole is
    /// marked valid unverified.  For callers that verify the finished file
    /// as a whole (and scan the chunks only if that fails) -- hashing every
    /// chunk on the way costs more than the download on fast links.
    pub fn without_verification(mut self) -> BodySink {
        self.verify = false;
        self
    }

    /// The body starts at this file offset unless a Content-Range says
    /// otherwise, not at the first planned range: for whole-file answers.
    pub fn start_at(&mut self, offset: u64) {
        self.first_start = offset;
    }

    /// Feed one response header line (as curl's header callback gets it).
    pub fn header_line(&mut self, line: &[u8]) {
        if starts_with_ci(line, b"HTTP/") {
            // A new response (after a redirect): forget the previous one.
            self.delimiter = None;
            self.content_range_start = None;
        }
        if let Some(boundary) = parse_boundary(line) {
            let mut delimiter = b"--".to_vec();
            delimiter.extend(boundary.iter().map(u8::to_ascii_lowercase));
            self.delimiter = Some(delimiter.into());
        }
        if starts_with_ci(line, b"content-range:") {
            self.content_range_start = parse_content_range(&line[14..]).map(|(start, _)| start);
        }
    }

    /// Feed body bytes; false (with `error()` set) aborts the transfer.
    pub fn write(&mut self, file: &File, data: &[u8]) -> bool {
        self.write_observed(file, data, &mut |_, _| {})
    }

    /// `write`, telling `written` what reached the file.
    pub fn write_observed(&mut self, file: &File, data: &[u8], written: Written<'_>) -> bool {
        self.received += data.len() as u64;
        if self.error.is_some() {
            return false;
        }
        let result = if self.delimiter.is_some() {
            self.feed_multipart(file, data, written)
        } else {
            let offset = *self
                .next
                .get_or_insert(self.content_range_start.unwrap_or(self.first_start));
            self.next = Some(offset + data.len() as u64);
            self.place(file, offset, data, written)
        };
        match result {
            Ok(()) => true,
            Err(e) => {
                self.error = Some(e);
                false
            }
        }
    }

    pub fn error(&self) -> Option<&SinkError> {
        self.error.as_ref()
    }

    /// Body bytes received, multipart framing included.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Chunks that arrived intact (that arrived whole, without verification).
    pub fn validated(&self) -> usize {
        self.validated
    }

    /// Chunks that arrived damaged.
    pub fn failed(&self) -> usize {
        self.failed
    }

    /// Requested chunks that did not come yet, whole or damaged.
    pub fn outstanding(&self) -> usize {
        self.outstanding
    }

    /// Bytes of requested chunks received so far.
    pub fn arrived(&self) -> u64 {
        let partial = self.current.as_ref().map_or(0, |p| {
            self.header.chunks()[p.index].comp_length - p.remaining
        });
        self.arrived + partial
    }

    /// Whether the response came in parts.
    pub fn is_multipart(&self) -> bool {
        self.delimiter.is_some()
    }

    pub fn validity(&self) -> &[Validity] {
        &self.validity
    }

    pub fn into_validity(self) -> Vec<Validity> {
        self.validity
    }

    fn feed_multipart(
        &mut self,
        file: &File,
        mut input: &[u8],
        written: Written<'_>,
    ) -> Result<(), SinkError> {
        while !input.is_empty() {
            match self.part {
                Part::Done => return Ok(()),
                Part::Data { offset, remaining } => {
                    let take = remaining.min(input.len() as u64) as usize;
                    self.place(file, offset, &input[..take], written)?;
                    let remaining = remaining - take as u64;
                    self.part = if remaining == 0 {
                        Part::Header
                    } else {
                        Part::Data {
                            offset: offset + take as u64,
                            remaining,
                        }
                    };
                    input = &input[take..];
                }
                Part::Header => {
                    let delimiter = self.delimiter.clone().unwrap_or_default();
                    let stashed = self.pending.len();
                    let parsed = if stashed == 0 {
                        part_header(input, &delimiter)?
                    } else {
                        // A header split across writes: complete it from the
                        // stash.  It cannot outgrow the limit, so neither
                        // does the copy.
                        let take = input.len().min(MAX_PART_HEADER + 4);
                        self.pending.extend_from_slice(&input[..take]);
                        part_header(&self.pending, &delimiter)?
                    };
                    match parsed {
                        Parsed::Part { start, end, consumed } => {
                            input = &input[consumed.saturating_sub(stashed)..];
                            self.pending.clear();
                            self.part = Part::Data {
                                offset: start,
                                remaining: end - start + 1,
                            };
                        }
                        Parsed::End => {
                            self.pending.clear();
                            self.part = Part::Done;
                        }
                        Parsed::NeedMore => {
                            if stashed == 0 {
                                self.pending.extend_from_slice(input);
                            }
                            if self.pending.len() > MAX_PART_HEADER {
                                return Err(SinkError::serious("Multipart part header too large"));
                            }
                            return Ok(());
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Write `data`, which belongs at file offset `offset`.
    fn place(
        &mut self,
        file: &File,
        offset: u64,
        data: &[u8],
        written: Written<'_>,
    ) -> Result<(), SinkError> {
        let header = Arc::clone(&self.header);
        let data_start = header.data_offset();
        let mut i = 0;
        // Start of the bytes accepted but not yet written.
        let mut run: Option<usize> = None;
        while i < data.len() {
            let at = offset + i as u64;
            if let Some(p) = self.current.as_mut().filter(|p| p.next == at) {
                let take = p.remaining.min((data.len() - i) as u64) as usize;
                if let Some(h) = p.hasher.as_mut() {
                    h.update(&data[i..i + take]);
                }
                p.remaining -= take as u64;
                p.next += take as u64;
                run.get_or_insert(i);
                i += take;
                if p.remaining == 0 {
                    let p = self.current.take().unwrap();
                    self.settle(&header, p);
                }
                continue;
            }
            // Not the continuation of a chunk being received.
            self.current = None;
            let left = (data.len() - i) as u64;
            let index = if at < data_start {
                None
            } else if self.upcoming.is_some_and(|n| header.chunk_offset(n) == at) {
                self.upcoming
            } else {
                header.chunk_at(at - data_start)
            };
            let (start, length) = match index {
                Some(n) => (header.chunk_offset(n), header.chunks()[n].comp_length),
                None if at < data_start => (at, data_start - at),
                None => break, // past the data section
            };
            let wanted = index.filter(|&n| {
                start == at && self.requested[n] && self.validity[n] == Validity::Missing
            });
            if let Some(index) = wanted {
                // Joins the run of the chunk before it, if there is one.
                self.current = Some(Progress {
                    index,
                    next: at,
                    remaining: length,
                    hasher: self.verify.then(|| header.chunk_hash.hasher()),
                });
            } else {
                if let Some(start) = run.take() {
                    write_at(file, &data[start..i], offset + start as u64)?;
                    written(offset + start as u64, &data[start..i]);
                }
                i += (start + length - at).min(left) as usize;
            }
        }
        if let Some(start) = run {
            let run = &data[start..i.min(data.len())];
            write_at(file, run, offset + start as u64)?;
            written(offset + start as u64, run);
        }
        Ok(())
    }

    fn settle(&mut self, header: &Header, p: Progress) {
        self.upcoming = (p.index + 1..header.chunk_count())
            .find(|&n| header.chunks()[n].comp_length > 0);
        self.outstanding -= 1;
        self.arrived += header.chunks()[p.index].comp_length;
        if p.hasher.is_none_or(|h| h.finish() == *header.digest(p.index)) {
            self.validity[p.index] = Validity::Valid;
            self.validated += 1;
        } else {
            self.validity[p.index] = Validity::Failed;
            self.failed += 1;
        }
    }
}

fn write_at(file: &File, data: &[u8], offset: u64) -> Result<(), SinkError> {
    file.write_all_at(data, offset).map_err(|e: io::Error| SinkError {
        severity: Severity::Fatal,
        message: format!("Error writing data: {e}"),
    })
}

enum Parsed {
    Part { start: u64, end: u64, consumed: usize },
    End,
    NeedMore,
}

/// Parse the part header at the start of `bytes`: the delimiter line and
/// the part's own headers, up to the empty line.
fn part_header(bytes: &[u8], delimiter: &[u8]) -> Result<Parsed, SinkError> {
    let newlines = bytes.iter().take_while(|&&b| b == b'\r' || b == b'\n').count();
    let rest = &bytes[newlines..];
    let mut close = delimiter.to_vec();
    close.extend_from_slice(b"--");
    if starts_with_ci(rest, &close) {
        return Ok(Parsed::End);
    }
    if rest.len() < close.len() && starts_with_ci(&close, rest) {
        return Ok(Parsed::NeedMore);
    }
    let Some(blank) = find(bytes, b"\r\n\r\n") else {
        return Ok(Parsed::NeedMore);
    };
    let block = bytes[..blank + 2].to_ascii_lowercase();
    let mut opening = delimiter.to_vec();
    opening.extend_from_slice(b"\r\n");
    let headers = find(&block, &opening)
        .map(|at| &block[at + opening.len()..])
        .ok_or_else(|| SinkError::serious("Unable to find multipart download range"))?;
    let value = find(headers, b"content-range:")
        .map(|at| &headers[at + 14..])
        .ok_or_else(|| SinkError::serious("Unable to find multipart download range"))?;
    let (start, end) = parse_content_range(value)
        .ok_or_else(|| SinkError::serious("Invalid multipart download range"))?;
    Ok(Parsed::Part {
        start,
        end,
        consumed: blank + 4,
    })
}

/// The value of a `boundary=` parameter anywhere in a header line, unquoted.
fn parse_boundary(line: &[u8]) -> Option<&[u8]> {
    let lower = line.to_ascii_lowercase();
    let at = find(&lower, b"boundary")?;
    let mut rest = &line[at + 8..];
    rest = trim_start(rest);
    rest = trim_start(rest.strip_prefix(b"=")?);
    let end = rest
        .iter()
        .position(|&b| matches!(b, b'\r' | b'\n' | b';'))
        .unwrap_or(rest.len());
    let mut value = &rest[..end];
    while let [head @ .., b' ' | b'\t'] = value {
        value = head;
    }
    if value.len() > 2 && value.first() == Some(&b'"') && value.last() == Some(&b'"') {
        value = &value[1..value.len() - 1];
    }
    (!value.is_empty()).then_some(value)
}

/// `bytes FIRST-LAST/TOTAL` (TOTAL may be `*`), after the header name.
fn parse_content_range(value: &[u8]) -> Option<(u64, u64)> {
    let lower = value.to_ascii_lowercase();
    let rest = trim_start(&lower).strip_prefix(b"bytes")?;
    let (start, rest) = number(trim_start(rest))?;
    let rest = trim_start(trim_start(rest).strip_prefix(b"-")?);
    let (end, rest) = number(rest)?;
    trim_start(rest).strip_prefix(b"/")?;
    (end >= start).then_some((start, end))
}

fn number(s: &[u8]) -> Option<(u64, &[u8])> {
    let digits = s.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let mut value: u64 = 0;
    for &d in &s[..digits] {
        value = value.checked_mul(10)?.checked_add(u64::from(d - b'0'))?;
    }
    Some((value, &s[digits..]))
}

/// The first `needle` in `haystack`.  Every search here ends within a part
/// header or a header line, a few hundred bytes: a plain scan is as fast
/// there as memchr's memmem, and 9 KB of code smaller.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn trim_start(s: &[u8]) -> &[u8] {
    let n = s.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    &s[n..]
}

fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::initial;
    use crate::writer::{build, chunk_data, Built, Options};
    use std::io::Write as _;

    struct Fixture {
        built: Built,
        header: Arc<Header>,
        _dir: tempfile::TempDir,
        path: std::path::PathBuf,
        file: File,
    }

    /// A target file holding only the header of a 30-chunk file.
    fn fixture() -> Fixture {
        let chunks: Vec<_> = (0..30).map(|i| chunk_data(11, i, 500)).collect();
        let built = build(&chunks, &Options::default());
        let header = Arc::new(Header::parse(&built.bytes).unwrap());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target.zck");
        std::fs::write(&path, &built.bytes[..built.header_size as usize]).unwrap();
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        Fixture {
            built,
            header,
            _dir: dir,
            path,
            file,
        }
    }

    impl Fixture {
        /// Mark chunks valid and put their bytes in place, as a local copy would.
        fn preload(&self, chunks: &[usize]) -> Vec<Validity> {
            let mut v = initial(&self.header);
            for &i in chunks {
                let (s, len) = (self.header.chunk_offset(i), self.header.chunks()[i].comp_length);
                let bytes = &self.built.bytes[s as usize..(s + len) as usize];
                self.file.write_all_at(bytes, s).unwrap();
                v[i] = Validity::Valid;
            }
            v
        }

        fn bytes(&self, range: (u64, u64)) -> &[u8] {
            &self.built.bytes[range.0 as usize..=range.1 as usize]
        }

        fn multipart(&self, plan: &RangePlan, boundary: &str) -> Vec<u8> {
            let total = self.built.bytes.len();
            let mut out = Vec::new();
            for &(s, e) in &plan.ranges {
                write!(
                    out,
                    "\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\
                     Content-Range: bytes {s}-{e}/{total}\r\n\r\n"
                )
                .unwrap();
                out.extend_from_slice(self.bytes((s, e)));
            }
            write!(out, "\r\n--{boundary}--\r\n").unwrap();
            out
        }

        fn complete(&self) -> bool {
            std::fs::read(&self.path).unwrap() == self.built.bytes
        }
    }

    fn feed(sink: &mut BodySink, file: &File, body: &[u8], piece: usize) -> bool {
        body.chunks(piece).all(|c| sink.write(file, c))
    }

    fn headers(sink: &mut BodySink, lines: &[&str]) {
        for line in lines {
            sink.header_line(format!("{line}\r\n").as_bytes());
        }
    }

    #[test]
    fn multipart_body_in_any_piece_size() {
        for piece in [1, 3, 64, 1000, usize::MAX] {
            let f = fixture();
            let v = f.preload(&[2, 3, 7, 12, 13, 14, 29]);
            let plan = RangePlan::missing(&f.header, &v, 256);
            assert!(plan.ranges.len() > 1);
            let mut sink = BodySink::new(Arc::clone(&f.header), v, &plan);
            headers(
                &mut sink,
                &[
                    "HTTP/1.1 206 Partial Content",
                    "Content-Type: multipart/byteranges; boundary=THIS_STRING_SEPARATES",
                ],
            );
            let body = f.multipart(&plan, "THIS_STRING_SEPARATES");
            assert!(feed(&mut sink, &f.file, &body, piece), "piece {piece}");
            assert_eq!(sink.validated(), plan.chunks.len());
            assert_eq!(sink.failed(), 0);
            assert_eq!(sink.received(), body.len() as u64);
            assert!(sink.into_validity().iter().all(|&x| x == Validity::Valid));
            assert!(f.complete(), "piece {piece}");
        }
    }

    #[test]
    fn single_range_body_with_and_without_content_range() {
        for with_header in [true, false] {
            let f = fixture();
            let plan = RangePlan::missing(&f.header, &initial(&f.header), 256);
            assert_eq!(plan.ranges.len(), 1);
            let (s, e) = plan.ranges[0];
            let mut sink = BodySink::new(Arc::clone(&f.header), initial(&f.header), &plan);
            sink.header_line(b"HTTP/2 206\r\n");
            if with_header {
                let line = format!("content-range: bytes {s}-{e}/{}\r\n", f.built.bytes.len());
                sink.header_line(line.as_bytes());
            }
            assert!(feed(&mut sink, &f.file, f.bytes((s, e)), 777));
            assert_eq!(sink.validated(), 30);
            assert!(f.complete());
        }
    }

    #[test]
    fn a_damaged_chunk_fails_alone() {
        let f = fixture();
        let plan = RangePlan::missing(&f.header, &initial(&f.header), 256);
        let mut sink = BodySink::new(Arc::clone(&f.header), initial(&f.header), &plan);
        let (s, e) = plan.ranges[0];
        let mut body = f.bytes((s, e)).to_vec();
        body[(f.header.chunk_offset(9) - s) as usize + 4] ^= 0xff;
        assert!(feed(&mut sink, &f.file, &body, 4096));
        assert_eq!((sink.validated(), sink.failed()), (29, 1));
        assert_eq!(sink.validity()[9], Validity::Failed);
        assert!(sink.error().is_none());
    }

    #[test]
    fn unverified_sinks_place_chunks_without_judging_them() {
        let f = fixture();
        let plan = RangePlan::missing(&f.header, &initial(&f.header), 256);
        let mut sink = BodySink::new(Arc::clone(&f.header), initial(&f.header), &plan)
            .without_verification();
        let (s, e) = plan.ranges[0];
        let mut body = f.bytes((s, e)).to_vec();
        body[(f.header.chunk_offset(9) - s) as usize + 4] ^= 0xff;
        assert!(feed(&mut sink, &f.file, &body, 4096));
        assert_eq!((sink.validated(), sink.failed()), (30, 0));
        assert!(sink.validity().iter().all(|&v| v == Validity::Valid));
        let on_disk = std::fs::read(&f.path).unwrap();
        assert_eq!(on_disk[s as usize..], body[..], "placed as received");
    }

    #[test]
    fn bytes_for_valid_chunks_are_never_written() {
        // A server may answer several ranges with one range covering them.
        let f = fixture();
        let v = f.preload(&[5]);
        let plan = RangePlan::missing(&f.header, &v, 256);
        assert_eq!(plan.ranges.len(), 2);
        let span = (plan.ranges[0].0, plan.ranges[1].1);
        let mut body = f.bytes(span).to_vec();
        let five = (f.header.chunk_offset(5) - span.0) as usize;
        body[five..five + 10].fill(0);
        let mut sink = BodySink::new(Arc::clone(&f.header), v, &plan);
        let line = format!("Content-Range: bytes {}-{}/{}\r\n", span.0, span.1, f.built.bytes.len());
        headers(&mut sink, &["HTTP/1.1 206 Partial Content", line.trim_end()]);
        assert!(feed(&mut sink, &f.file, &body, 1500));
        assert_eq!(sink.validated(), 29);
        assert!(f.complete(), "chunk 5 kept its data");
    }

    #[test]
    fn boundary_forms_and_redirects() {
        assert_eq!(parse_boundary(b"Content-Type: multipart/byteranges; boundary=abc\r\n"), Some(&b"abc"[..]));
        assert_eq!(parse_boundary(b"content-type: x; BOUNDARY = \"a b\" \r\n"), Some(&b"a b"[..]));
        assert_eq!(parse_boundary(b"Content-Type: x; boundary=abc; charset=y\r\n"), Some(&b"abc"[..]));
        assert_eq!(parse_boundary(b"Content-Type: text/plain\r\n"), None);
        assert_eq!(parse_boundary(b"X-Boundary-Note: none\r\n"), None);
        assert_eq!(parse_content_range(b" bytes 10-20/*"), Some((10, 20)));
        assert_eq!(parse_content_range(b"bytes 20-10/30"), None);

        // The boundary of a redirect response must not frame the final one.
        let f = fixture();
        let plan = RangePlan::missing(&f.header, &initial(&f.header), 256);
        let (s, e) = plan.ranges[0];
        let mut sink = BodySink::new(Arc::clone(&f.header), initial(&f.header), &plan);
        headers(
            &mut sink,
            &[
                "HTTP/1.1 302 Found",
                "Content-Type: multipart/byteranges; boundary=stale",
                "HTTP/1.1 206 Partial Content",
            ],
        );
        assert!(feed(&mut sink, &f.file, f.bytes((s, e)), 999));
        assert!(f.complete());

        // A quoted, mixed-case boundary.
        let f = fixture();
        let v = f.preload(&[4]);
        let plan = RangePlan::missing(&f.header, &v, 256);
        let mut sink = BodySink::new(Arc::clone(&f.header), v, &plan);
        headers(&mut sink, &["HTTP/1.1 206", "CONTENT-TYPE: multipart/byteranges; boundary=\"Sep_1\""]);
        assert!(feed(&mut sink, &f.file, &f.multipart(&plan, "Sep_1"), 100));
        assert!(f.complete());
    }

    #[test]
    fn malformed_responses_are_serious_and_write_failures_fatal() {
        let f = fixture();
        let plan = RangePlan::missing(&f.header, &f.preload(&[3]), 256);
        let new_sink = || {
            let mut sink = BodySink::new(Arc::clone(&f.header), f.preload(&[3]), &plan);
            sink.header_line(b"Content-Type: multipart/byteranges; boundary=B\r\n");
            sink
        };
        for body in [
            &b"\r\n--B\r\nContent-Type: text/plain\r\n\r\nxxxx"[..],
            b"garbage\r\n\r\n",
            b"\r\n--B\r\nContent-Range: bytes 9-3/100\r\n\r\n",
        ] {
            let mut sink = new_sink();
            assert!(!sink.write(&f.file, body));
            assert_eq!(sink.error().unwrap().severity, Severity::Serious);
            assert!(!sink.write(&f.file, b"more"), "stays failed");
        }
        let mut sink = new_sink();
        let mut endless = b"\r\n--B\r\nX-Filler: ".to_vec();
        endless.resize(MAX_PART_HEADER + 10, b'x');
        assert!(!feed(&mut sink, &f.file, &endless, 4096));
        assert!(sink.error().unwrap().message.contains("too large"));

        let read_only = File::open(&f.path).unwrap();
        let plan = RangePlan::missing(&f.header, &initial(&f.header), 256);
        let mut sink = BodySink::new(Arc::clone(&f.header), initial(&f.header), &plan);
        assert!(!sink.write(&read_only, f.bytes(plan.ranges[0])));
        assert_eq!(sink.error().unwrap().severity, Severity::Fatal);
    }

    #[test]
    fn closing_delimiter_ends_the_body() {
        let f = fixture();
        let v = f.preload(&[8]);
        let plan = RangePlan::missing(&f.header, &v, 256);
        let mut sink = BodySink::new(Arc::clone(&f.header), v, &plan);
        sink.header_line(b"Content-Type: multipart/byteranges; boundary=END\r\n");
        let mut body = f.multipart(&plan, "END");
        body.extend_from_slice(b"epilogue that is not a part\r\n\r\n");
        assert!(feed(&mut sink, &f.file, &body, 5));
        assert!(sink.error().is_none());
        assert!(f.complete());
    }
}
