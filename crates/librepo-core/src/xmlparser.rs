// Copyright (C) 2026 Alberto Ruiz <aruiz@redhat.com>
// Copyright (C) 2026 Red Hat, LLC
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared XML machinery used by the metalink and repomd parsers.
//!
//! Parsing is warning-driven and non-fatal by default: unknown tags and bad
//! values emit warnings (optionally delivered to a user callback which may
//! abort the parse) instead of failing; only structural errors (malformed
//! XML, missing mandatory elements) are fatal.

use std::io::Read;

use crate::checksum::{LrError, LrResult};
use crate::rcodes::LrRc;

/// `LrXmlParserWarningType`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarningType {
    UnknownTag,
    MissingAttr,
    UnknownVal,
    BadAttrVal,
    MissingVal,
}

/// A warning callback.  Returning `Err` aborts parsing with that error
/// (matching a user callback returning `LR_CB_RET_ERR`).
pub type WarningCb<'a> = dyn FnMut(WarningType, String) -> LrResult<()> + 'a;

/// Parse an integer with base auto-detection (base 0: `0x` hex, leading `0`
/// octal, else decimal), clamping on overflow.
///
/// Returns (value, fully_parsed).  Mirrors g_ascii_strtoll semantics
/// closely enough for repo metadata: a string with no digits at all
/// yields 0/unparsed.
pub fn strtoll_base0(s: &str) -> (i64, bool) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    let mut radix = 10;
    if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] | 0x20) == b'x' {
        radix = 16;
        i += 2;
    } else if i < bytes.len() && bytes[i] == b'0' {
        radix = 8;
    }
    let start = i;
    let mut val: i64 = 0;
    let mut overflow = false;
    while i < bytes.len() {
        let d = match bytes[i] {
            b'0'..=b'9' => (bytes[i] - b'0') as i64,
            b'a'..=b'f' if radix == 16 => (bytes[i] - b'a' + 10) as i64,
            b'A'..=b'F' if radix == 16 => (bytes[i] - b'A' + 10) as i64,
            _ => break,
        };
        if d as u64 >= radix as u64 {
            break;
        }
        val = match val
            .checked_mul(radix)
            .and_then(|v| v.checked_add(d))
        {
            Some(v) => v,
            None => {
                overflow = true;
                i += 1;
                continue;
            }
        };
        i += 1;
    }
    let consumed_any = i > start;
    if overflow {
        val = if neg { i64::MIN } else { i64::MAX };
    } else if neg {
        val = -val;
    }
    // Fully parsed = at least one digit and only trailing whitespace after.
    let rest = &s[i..];
    let fully = consumed_any && rest.trim().is_empty();
    (val, fully)
}

/// Buffered XML reading.
pub struct XmlReader<R: Read> {
    reader: R,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
}

impl<R: Read> XmlReader<R> {
    pub fn new(reader: R) -> Self {
        XmlReader {
            reader,
            buf: Vec::new(),
            pos: 0,
            eof: false,
        }
    }

    /// Read the whole remaining input (metalink/repomd files are small).
    pub fn read_all(&mut self) -> LrResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match self.reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(LrError::new(
                        LrRc::Io,
                        format!("Error while reading xml: {}", e),
                    ))
                }
            }
        }
        Ok(out)
    }

    pub fn into_inner(self) -> R {
        self.reader
    }
}

/// Emit a warning through the optional callback; propagate abort errors.
pub fn warn(
    cb: &mut Option<&mut WarningCb>,
    type_: WarningType,
    msg: String,
) -> LrResult<()> {
    if let Some(cb) = cb {
        cb(type_, msg)?;
    }
    Ok(())
}

/// Helper: human tag path for warning messages, e.g. "metalink/files".
pub fn tag_context(stack: &[String]) -> String {
    stack.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strtoll_base0_semantics() {
        assert_eq!(strtoll_base0("123"), (123, true));
        assert_eq!(strtoll_base0(" 42 "), (42, true));
        assert_eq!(strtoll_base0("-5"), (-5, true));
        assert_eq!(strtoll_base0("0x10"), (16, true));
        assert_eq!(strtoll_base0("010"), (8, true));
        assert_eq!(strtoll_base0("foo"), (0, false));
        assert_eq!(strtoll_base0("10foo"), (10, false));
        assert_eq!(strtoll_base0(""), (0, false));
        assert_eq!(
            strtoll_base0("99999999999999999999999"),
            (i64::MAX, true)
        );
    }
}
