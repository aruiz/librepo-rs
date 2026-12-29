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

//! Zchunk compressed integers: little-endian groups of seven bits, with the
//! top bit set only on the final byte.

/// Longest encoding of a `u64`.
pub const MAX_LEN: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer ended before the final byte.
    Truncated,
    /// The value does not fit in 64 bits.
    Overflow,
}

/// Decode the integer at `buf[*pos..]` and advance `pos` past it.
#[inline]
pub fn read(buf: &[u8], pos: &mut usize) -> Result<u64, Error> {
    let bytes = buf.get(*pos..).ok_or(Error::Truncated)?;
    let mut value: u64 = 0;
    for (count, &byte) in bytes.iter().take(MAX_LEN).enumerate() {
        let bits = u64::from(byte & 0x7f);
        // Only the last group can carry bits past the 64th.
        if count == MAX_LEN - 1 && bits > 1 {
            return Err(Error::Overflow);
        }
        value |= bits << (7 * count);
        if byte & 0x80 != 0 {
            *pos += count + 1;
            return Ok(value);
        }
    }
    Err(if bytes.len() < MAX_LEN {
        Error::Truncated
    } else {
        Error::Overflow
    })
}

/// Append the encoding of `value` to `out`.
pub fn write(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte | 0x80);
            return;
        }
        out.push(byte);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        write(value, &mut out);
        out
    }

    #[test]
    fn known_encodings() {
        assert_eq!(encode(0), [0x80]);
        assert_eq!(encode(127), [0xff]);
        assert_eq!(encode(128), [0x00, 0x81]);
        assert_eq!(encode(157_710), [0x0e, 0x50, 0x89]);
    }

    #[test]
    fn round_trips_and_advances() {
        let values = [0, 1, 127, 128, 16_383, 16_384, u32::MAX as u64, u64::MAX];
        let mut buf = Vec::new();
        for v in values {
            write(v, &mut buf);
        }
        let mut pos = 0;
        for v in values {
            assert_eq!(read(&buf, &mut pos), Ok(v));
        }
        assert_eq!(pos, buf.len());
        assert_eq!(encode(u64::MAX).len(), MAX_LEN);
    }

    #[test]
    fn rejects_truncated_and_oversized() {
        let mut pos = 0;
        assert_eq!(read(&[0x01, 0x02], &mut pos), Err(Error::Truncated));
        assert_eq!(pos, 0, "a failed read leaves the position alone");
        // Ten bytes whose last one carries more than the single bit left.
        let mut too_big = vec![0x7f; 9];
        too_big.push(0x82);
        assert_eq!(read(&too_big, &mut pos), Err(Error::Overflow));
        // Eleven bytes without a terminator.
        assert_eq!(read(&[0x00; 11], &mut pos), Err(Error::Overflow));
    }
}
