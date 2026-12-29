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

//! The zchunk subset librepo needs, in pure Rust.
//!
//! librepo never decompresses zchunk files: it verifies headers, validates
//! chunks by their digests, reuses chunks from local files and downloads
//! the missing ones with HTTP range requests.  All of that works on the
//! compressed chunk bytes, so this crate needs no zstd.
//!
//! Format: <https://github.com/zchunk/zchunk/blob/main/zchunk_format.txt>

pub mod compint;
mod hash;
pub mod header;
pub mod range;
pub mod sink;
pub mod source;
pub mod validate;
#[cfg(any(test, feature = "test-util"))]
pub mod writer;

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod oracle;

pub use hash::{from_hex, to_hex, Digest, HashType, Hasher};
pub use header::{Chunk, Error, Expected, Header, Lead};
pub use range::RangePlan;
pub use sink::{BodySink, Severity, SinkError, Written};
pub use source::{clone_file, CopyStats, FileId, SourceIndex};
pub use validate::{find_valid_chunks, scan, validate_data, ScanOptions, ScanResult, Validity};
