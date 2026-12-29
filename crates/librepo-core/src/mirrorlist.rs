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

//! Mirrorlist parser.

use std::io::{BufRead, BufReader};

use crate::rcodes::{LrError, LrResult, LrRc};

/// Rust side of `LrMirrorlist`.
#[derive(Debug, Default, Clone)]
pub struct Mirrorlist {
    pub urls: Vec<String>,
}

/// Implements `lr_mirrorlist_parse_file`.
///
/// Acceptance rule: a non-comment, non-empty line is a URL only if it
/// contains "://" or starts with '/'.  Other non-empty lines are silently
/// dropped.  Content never causes failure; only I/O errors do.
pub fn parse_file(fd: std::fs::File) -> LrResult<Mirrorlist> {
    let mut urls = Vec::new();
    let mut reader = BufReader::new(fd);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| LrError::new(LrRc::Io, format!("read() failed: {}", e)))?;
        if n == 0 {
            break;
        }
        let trimmed_start = line.trim_start_matches([' ', '\t']);
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let trimmed = trimmed_start
            .trim_end_matches([' ', '\n', '\t', '\r'])
            .to_string();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("://") || trimmed.starts_with('/') {
            urls.push(trimmed);
        }
    }
    Ok(Mirrorlist { urls })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(content: &str) -> Mirrorlist {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        parse_file(f).unwrap()
    }

    #[test]
    fn parses_urls() {
        let ml = parse(
            "# comment\n\
             http://foo/bar\n\
             \n\
             \tftp://baz/qux  \n\
             not a url line\n\
             /local/path\n\
             ; semicolon is not a comment\n",
        );
        assert_eq!(ml.urls, vec!["http://foo/bar", "ftp://baz/qux", "/local/path"]);
    }
}
