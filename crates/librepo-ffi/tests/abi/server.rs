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

//! A small HTTP server on the loopback interface.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

#[derive(Clone)]
pub struct Reply {
    status: &'static str,
    length_header: Option<String>,
    body: Vec<u8>,
}

impl Reply {
    pub fn ok(body: impl Into<Vec<u8>>) -> Reply {
        Reply { status: "200 OK", length_header: None, body: body.into() }
    }

    pub fn error(status: &'static str) -> Reply {
        Reply { status, length_header: None, body: status.into() }
    }

    /// Replaces the `Content-Length` header line.
    pub fn length_header(mut self, line: String) -> Reply {
        self.length_header = Some(line);
        self
    }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub target: String,
    headers: HashMap<String, String>,
}

impl Request {
    /// The value of a header, whose name is given in lower case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }
}

struct Shared {
    replies: HashMap<String, Reply>,
    requests: Mutex<Vec<Request>>,
    connections: AtomicUsize,
    closing: AtomicBool,
}

/// Answers a path that has no reply with 404.
pub struct Server {
    address: SocketAddr,
    shared: Arc<Shared>,
    acceptor: Option<JoinHandle<()>>,
}

impl Server {
    pub fn start(replies: &[(&str, Reply)]) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Arc::new(Shared {
            replies: replies.iter().map(|(path, reply)| (path.to_string(), reply.clone())).collect(),
            requests: Mutex::default(),
            connections: AtomicUsize::new(0),
            closing: AtomicBool::new(false),
        });
        let accepting = shared.clone();
        let acceptor = std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if accepting.closing.load(Ordering::SeqCst) {
                    break;
                }
                accepting.connections.fetch_add(1, Ordering::SeqCst);
                let shared = accepting.clone();
                std::thread::spawn(move || serve(stream, &shared));
            }
        });
        Server { address, shared, acceptor: Some(acceptor) }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    pub fn port(&self) -> u16 {
        self.address.port()
    }

    pub fn requests(&self) -> Vec<Request> {
        self.shared.requests.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.shared.closing.store(true, Ordering::SeqCst);
        // Wakes the acceptor up.
        let _ = TcpStream::connect(self.address);
        let _ = self.acceptor.take().unwrap().join();
    }
}

/// Serves one connection until the client closes it.
fn serve(stream: TcpStream, shared: &Shared) {
    stream.set_nodelay(true).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut lines = BufReader::new(stream).lines().map_while(Result::ok);
    while let Some(first) = lines.next() {
        let target = first.split(' ').nth(1).unwrap_or_default().to_string();
        let headers = lines
            .by_ref()
            .take_while(|line| !line.is_empty())
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                Some((name.to_ascii_lowercase(), value.trim().to_string()))
            })
            .collect();
        let request = Request { target, headers };
        let reply = answer(&request, shared);
        shared.requests.lock().unwrap().push(request);
        if writer.write_all(&reply).is_err() {
            break;
        }
    }
}

fn answer(request: &Request, shared: &Shared) -> Vec<u8> {
    // A proxy gets the whole URL.
    let path = match request.target.strip_prefix("http://") {
        Some(rest) => &rest[rest.find('/').unwrap_or(rest.len())..],
        None => &request.target,
    };
    let missing = Reply::error("404 Not Found");
    let reply = shared.replies.get(path).unwrap_or(&missing);
    let (mut status, mut body, mut range) = (reply.status, &reply.body[..], String::new());
    let start = request
        .header("range")
        .and_then(|value| value.strip_prefix("bytes=")?.strip_suffix('-')?.parse::<usize>().ok());
    if let Some(start) = start.filter(|&start| start < body.len() && status == "200 OK") {
        status = "206 Partial Content";
        range = format!("Content-Range: bytes {start}-{}/{}\r\n", body.len() - 1, body.len());
        body = &body[start..];
    }
    let length = match &reply.length_header {
        Some(line) => line.clone(),
        None => format!("Content-Length: {}", body.len()),
    };
    let mut bytes = format!("HTTP/1.1 {status}\r\n{length}\r\n{range}\r\n").into_bytes();
    bytes.extend_from_slice(body);
    bytes
}
