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

//! HTTP range planning for the missing chunks.

use std::fmt::Write as _;

use crate::header::Header;
use crate::validate::Validity;

/// The byte ranges of one request and the chunks they carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RangePlan {
    /// Inclusive absolute file ranges, ascending, merged when adjacent.
    pub ranges: Vec<(u64, u64)>,
    /// The chunks requested, in file order.
    pub chunks: Vec<usize>,
}

impl RangePlan {
    /// The missing chunks in file order, adjacent ones merged, stopping
    /// once `max_ranges` ranges are planned (a negative limit plans
    /// everything).  The chunk that opens the last allowed range is
    /// included but no chunk after it.
    pub fn missing(header: &Header, validity: &[Validity], max_ranges: i32) -> RangePlan {
        let mut plan = RangePlan::default();
        for (i, chunk) in header.chunks().iter().enumerate() {
            if validity[i] != Validity::Missing || chunk.comp_length == 0 {
                continue;
            }
            let start = header.chunk_offset(i);
            let end = start + chunk.comp_length - 1;
            match plan.ranges.last_mut() {
                Some(last) if last.1 + 1 >= start => last.1 = last.1.max(end),
                _ => plan.ranges.push((start, end)),
            }
            plan.chunks.push(i);
            if max_ranges >= 0 && plan.ranges.len() >= max_ranges as usize {
                break;
            }
        }
        plan
    }

    /// The missing chunks in at most `max_ranges` ranges, every range as long
    /// as possible.  Chunks no more than `max_gap` bytes apart share one: it
    /// then covers bytes the file already has, which a sink skips.
    pub fn covering(
        header: &Header,
        validity: &[Validity],
        max_ranges: usize,
        max_gap: u64,
    ) -> RangePlan {
        let mut plan = RangePlan::default();
        for (i, chunk) in header.chunks().iter().enumerate() {
            if validity[i] != Validity::Missing || chunk.comp_length == 0 {
                continue;
            }
            let start = header.chunk_offset(i);
            let end = start + chunk.comp_length - 1;
            let full = plan.ranges.len() >= max_ranges;
            match plan.ranges.last_mut() {
                Some(last) if start - last.1 - 1 <= max_gap => last.1 = end,
                _ if full => break,
                _ => plan.ranges.push((start, end)),
            }
            plan.chunks.push(i);
        }
        plan
    }

    /// Make the number of ranges a multiple of `count` by spanning the
    /// smallest gaps, so that no request goes out for a few left over ranges.
    /// Does nothing when the gaps add up to more than `max_bytes`.
    pub fn round_down(&mut self, count: usize, max_bytes: u64) {
        let extra = self.ranges.len() % count;
        if extra == 0 || self.ranges.len() < count {
            return;
        }
        let gap = |pair: &[(u64, u64)]| pair[1].0 - pair[0].1 - 1;
        let mut gaps: Vec<_> =
            self.ranges.windows(2).enumerate().map(|(i, pair)| (gap(pair), i)).collect();
        gaps.select_nth_unstable(extra - 1);
        gaps.truncate(extra);
        if gaps.iter().map(|(size, _)| size).sum::<u64>() > max_bytes {
            return;
        }
        // From the end, so that the positions still to come stay right.
        gaps.sort_unstable_by_key(|&(_, i)| std::cmp::Reverse(i));
        for (_, i) in gaps {
            self.ranges[i].1 = self.ranges[i + 1].1;
            self.ranges.remove(i + 1);
        }
    }

    /// Keep the first `count` ranges only.
    pub fn truncate(&mut self, header: &Header, count: usize) {
        self.ranges.truncate(count);
        let end = self.ranges.last().map_or(0, |r| r.1);
        let kept = self.chunks.partition_point(|&i| header.chunk_offset(i) <= end);
        self.chunks.truncate(kept);
    }

    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Bytes the ranges cover.
    pub fn bytes(&self) -> u64 {
        self.ranges.iter().map(|(s, e)| e - s + 1).sum()
    }

    /// The `Range` header value, without the `bytes=` unit (curl's
    /// `CURLOPT_RANGE` form).
    pub fn header_value(&self) -> String {
        let mut out = String::new();
        for (i, (start, end)) in self.ranges.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{start}-{end}");
        }
        out
    }
}

/// A single inclusive range.
pub fn single(start: u64, end: u64) -> String {
    format!("{start}-{end}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validate::initial;
    use crate::writer::{build, Options};
    use Validity::*;

    /// Five 10-byte data chunks after the empty dictionary.
    fn header() -> Header {
        let chunks: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 10]).collect();
        Header::parse(&build(&chunks, &Options::default()).bytes).unwrap()
    }

    #[test]
    fn merges_adjacent_missing_chunks() {
        let h = header();
        let base = h.data_offset();
        let mut v = initial(&h);
        let all = RangePlan::missing(&h, &v, 256);
        assert_eq!(all.ranges, [(base, base + 49)]);
        assert_eq!(all.chunks, [1, 2, 3, 4, 5]);
        assert_eq!(all.bytes(), 50);

        v[2] = Valid;
        v[4] = Failed; // failed chunks wait for a reset
        let gaps = RangePlan::missing(&h, &v, -1);
        assert_eq!(gaps.ranges, [(base, base + 9), (base + 20, base + 29), (base + 40, base + 49)]);
        assert_eq!(gaps.chunks, [1, 3, 5]);
        assert_eq!(
            gaps.header_value(),
            format!("{}-{},{}-{},{}-{}", base, base + 9, base + 20, base + 29, base + 40, base + 49)
        );
    }

    #[test]
    fn covering_ranges_are_whole_and_may_span_small_gaps() {
        let h = header();
        let base = h.data_offset();
        let mut v = initial(&h);
        // One range is enough for adjacent chunks.
        let all = RangePlan::covering(&h, &v, 1, 0);
        assert_eq!((&all.ranges[..], &all.chunks[..]), (&[(base, base + 49)][..], &[1, 2, 3, 4, 5][..]));

        v[2] = Valid;
        v[4] = Valid;
        let first = RangePlan::covering(&h, &v, 1, 9);
        assert_eq!((&first.ranges[..], &first.chunks[..]), (&[(base, base + 9)][..], &[1][..]));
        let spanned = RangePlan::covering(&h, &v, 1, 10);
        assert_eq!(spanned.ranges, [(base, base + 49)]);
        assert_eq!(spanned.chunks, [1, 3, 5], "the gaps are not asked for");
        assert_eq!(RangePlan::covering(&h, &v, 200, 0).ranges.len(), 3);
        assert!(RangePlan::covering(&h, &v, 0, 0).is_empty());
    }

    #[test]
    fn left_over_ranges_are_joined_when_that_is_cheap() {
        // Gaps of 10, 20 and 10 bytes between four ranges.
        let chunks: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 10]).collect();
        let h = Header::parse(&build(&chunks, &Options::default()).bytes).unwrap();
        let base = h.data_offset();
        let mut v = initial(&h);
        for i in [2, 4, 5, 7] {
            v[i] = Valid;
        }
        let plan = RangePlan::covering(&h, &v, usize::MAX, 0);
        let rounded = |count, max_bytes| {
            let mut plan = plan.clone();
            plan.round_down(count, max_bytes);
            assert_eq!(plan.chunks, [1, 3, 6, 8]);
            plan.ranges
        };
        assert_eq!(rounded(3, 9), plan.ranges, "too dear");
        assert_eq!(rounded(4, 100), plan.ranges, "nothing left over");
        assert_eq!(rounded(5, 100), plan.ranges, "one request as it is");
        let three = rounded(3, 10);
        assert_eq!(three.len(), 3);
        assert!(three.contains(&(base, base + 29)) || three.contains(&(base + 50, base + 79)));

        let mut first = plan.clone();
        first.truncate(&h, 2);
        assert_eq!(first.ranges, [(base, base + 9), (base + 20, base + 29)]);
        assert_eq!(first.chunks, [1, 3]);
    }

    #[test]
    fn stops_at_the_range_limit() {
        let h = header();
        let base = h.data_offset();
        let mut v = initial(&h);
        // one range: only the chunk that opened it, even though the next
        // chunk is adjacent
        let one = RangePlan::missing(&h, &v, 1);
        assert_eq!(one.ranges, [(base, base + 9)]);
        assert_eq!(one.chunks, [1]);

        v[2] = Valid;
        let two = RangePlan::missing(&h, &v, 2);
        assert_eq!(two.ranges, [(base, base + 9), (base + 20, base + 29)]);
        assert_eq!(two.chunks, [1, 3]);

        v.fill(Valid);
        assert!(RangePlan::missing(&h, &v, 256).is_empty());
        assert_eq!(single(0, 416), "0-416");
    }
}
