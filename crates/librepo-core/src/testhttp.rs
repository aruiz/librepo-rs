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

//! A loopback HTTP/1.1 server with byte-range support, for tests.
//!
//! Serves registered files; answers one range with a 206 body, several
//! with multipart/byteranges, and can be told to ignore ranges or to
//! refuse more than N of them with a full 200 answer, as real servers do.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub path: String,
    /// The `Range` header value, without `bytes=`.
    pub range: Option<String>,
    pub status: u16,
    /// Body bytes sent.
    pub sent: usize,
}

impl Request {
    pub fn range_count(&self) -> usize {
        self.range.as_ref().map_or(0, |r| r.split(',').count())
    }
}

/// How to answer a request for several ranges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MultiRange {
    /// All of them, as multipart/byteranges.
    #[default]
    Parts,
    /// The first one only, as a single-part answer.
    First,
    /// Everything from the first to the last, as a single-part answer.
    Span,
}

#[derive(Default)]
struct State {
    files: HashMap<String, Vec<u8>>,
    /// More ranges than this get the whole file (Apache's MaxRanges).
    max_ranges: Option<usize>,
    multi_range: MultiRange,
    /// Bytes to flip in served data: (path, file offset).
    corrupt: Vec<(String, usize)>,
    /// Close the connection after this many body bytes: (path, bytes).
    cut: Vec<(String, usize)>,
    requests: Vec<Request>,
}

pub struct Server {
    url: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Server {
    pub fn start() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (shared, stopping) = (state.clone(), stop.clone());
        let worker = thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => serve(stream, &shared),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(e) => panic!("loopback accept: {e}"),
                }
            }
        });
        Server {
            url,
            state,
            stop,
            worker: Some(worker),
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn put(&self, path: &str, bytes: &[u8]) {
        self.state.lock().unwrap().files.insert(path.to_string(), bytes.to_vec());
    }

    /// `Some(0)`: ignore ranges altogether.
    pub fn set_max_ranges(&self, max: Option<usize>) {
        self.state.lock().unwrap().max_ranges = max;
    }

    pub fn answer_multi_range(&self, how: MultiRange) {
        self.state.lock().unwrap().multi_range = how;
    }

    pub fn corrupt(&self, path: &str, offset: usize) {
        self.state.lock().unwrap().corrupt.push((path.to_string(), offset));
    }

    /// Announce the whole body but close the connection after `bytes`.
    pub fn cut(&self, path: &str, bytes: usize) {
        self.state.lock().unwrap().cut.push((path.to_string(), bytes));
    }

    pub fn requests(&self) -> Vec<Request> {
        self.state.lock().unwrap().requests.clone()
    }

    pub fn sent(&self) -> usize {
        self.requests().iter().map(|r| r.sent).sum()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.worker.take().unwrap().join().unwrap();
    }
}

fn serve(stream: TcpStream, state: &Mutex<State>) {
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
    let mut range = None;
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(value) = lower.strip_prefix("range:") {
            range = value.trim().strip_prefix("bytes=").map(str::to_string);
        }
    }
    let mut stream = reader.into_inner();

    let mut st = state.lock().unwrap();
    let Some(mut data) = st.files.get(&path).cloned() else {
        let _ = write!(stream, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found");
        st.requests.push(Request { path, range, status: 404, sent: 0 });
        return;
    };
    for (p, offset) in &st.corrupt {
        if *p == path && *offset < data.len() {
            data[*offset] ^= 0xff;
        }
    }
    let ranges: Vec<(usize, usize)> = range
        .as_deref()
        .map(|r| {
            r.split(',')
                .filter_map(|part| {
                    let (a, b) = part.split_once('-')?;
                    let a: usize = a.trim().parse().ok()?;
                    // "N-" (a resume) runs to the end
                    let b: usize = match b.trim() {
                        "" => data.len() - 1,
                        b => b.parse().ok()?,
                    };
                    Some((a, b.min(data.len() - 1)))
                })
                .collect()
        })
        .unwrap_or_default();
    let allowed = st.max_ranges.is_none_or(|max| ranges.len() <= max);
    let ranges = match (st.multi_range, &ranges[..]) {
        (MultiRange::First, [first, _, ..]) if allowed => vec![*first],
        (MultiRange::Span, [first, .., last]) if allowed => vec![(first.0, last.1)],
        _ => ranges,
    };
    let mut head = String::new();
    let (status, body) = if ranges.is_empty() || !allowed {
        head.push_str("HTTP/1.1 200 OK\r\n");
        (200, data)
    } else if ranges.len() == 1 {
        let (a, b) = ranges[0];
        head.push_str(&format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {a}-{b}/{}\r\n",
            data.len()
        ));
        (206, data[a..=b].to_vec())
    } else {
        let boundary = "3d6b6a416f9b5";
        head.push_str(&format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: multipart/byteranges; boundary={boundary}\r\n"
        ));
        let mut out = Vec::new();
        for (a, b) in ranges {
            out.extend_from_slice(
                format!(
                    "\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\
                     Content-Range: bytes {a}-{b}/{}\r\n\r\n",
                    data.len()
                )
                .as_bytes(),
            );
            out.extend_from_slice(&data[a..=b]);
        }
        out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        (206, out)
    };
    head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
    let sent = st
        .cut
        .iter()
        .find(|(p, _)| *p == path)
        .map_or(body.len(), |(_, bytes)| (*bytes).min(body.len()));
    st.requests.push(Request {
        path,
        range,
        status,
        sent,
    });
    drop(st);
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body[..sent]);
}
