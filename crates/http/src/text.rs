// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Byte-level predicates and the one small ASCII buffer this crate stores strings in.
//!
//! Responsible for: the control-character and CRLF predicates every acceptance rule shares, and
//! [`AsciiBuf`], a stack-inline buffer that keeps a normalised host off the heap for the sizes
//! that actually occur.
//! NOT responsible for: any protocol meaning. Nothing here knows what a host, a header or a query
//! parameter is; it only knows bytes.
//! Upstream: `smallvec`. Downstream: `host`, `header_view`, `query_view`, `metadata`.

use smallvec::SmallVec;

/// How many bytes an [`AsciiBuf`] holds before it reaches for the heap.
///
/// A hostname that exceeds this is legal but rare; the inline size is chosen so the common case
/// costs no allocation at all rather than so the worst case fits.
const INLINE_BYTES: usize = 64;

/// A short, ASCII-only, owned string.
///
/// Every constructor validates that the bytes are ASCII, which is what makes [`AsciiBuf::as_str`]
/// infallible without a panicking conversion. The type is private to the crate: it exists to
/// avoid an allocation, not to be a general string type.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct AsciiBuf(SmallVec<[u8; INLINE_BYTES]>);

impl AsciiBuf {
    /// Copies two ASCII slices, reserving once if their combined length exceeds inline storage.
    #[inline]
    pub(crate) fn from_ascii_parts(first: &[u8], second: &[u8]) -> Option<Self> {
        if !first.is_ascii() || !second.is_ascii() {
            return None;
        }
        if second.is_empty() {
            return Some(Self(SmallVec::from_slice(first)));
        }
        let mut bytes = SmallVec::with_capacity(first.len().checked_add(second.len())?);
        bytes.extend_from_slice(first);
        bytes.extend_from_slice(second);
        Some(Self(bytes))
    }

    pub(crate) fn make_ascii_lowercase(&mut self) {
        self.0.make_ascii_lowercase();
    }

    /// The buffer as a string slice.
    ///
    /// Every byte was checked ASCII on the way in, so the conversion cannot fail; the fallback
    /// exists only to keep this function total and non-panicking.
    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("") // unreachable: constructors admit ASCII only
    }

    /// Whether the bytes are still inline, meaning no heap allocation was made for them.
    pub(crate) fn is_inline(&self) -> bool {
        !self.0.spilled()
    }
}

const SWAR_LO_SPACE: u64 = 0x2020_2020_2020_2020;
const SWAR_LO_GRAPHIC: u64 = 0x2121_2121_2121_2121;
const SWAR_HI_DEL: u64 = 0x0101_0101_0101_0101;
const SWAR_MSB: u64 = 0x8080_8080_8080_8080;

/// 128-bit mask for RFC 9110 §5.6.2 `tchar` (every valid `tchar` is ASCII `< 128`).
const TCHAR_MASK: u128 = {
    let mut mask = 0_u128;
    let mut b = 0_u8;
    while b < 128 {
        if b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            )
        {
            mask |= 1_u128.wrapping_shl(b as u32);
        }
        b = b.wrapping_add(1);
    }
    mask
};

/// Whether the slice contains a byte HTTP forbids inside a field value.
///
/// CR and LF are the header-injection primitives; NUL and the remaining C0 controls (horizontal
/// tab excepted, which RFC 9110 permits in a field value) are what smuggle a terminator past a
/// downstream parser that trims differently.
pub(crate) fn contains_forbidden_control(bytes: &[u8]) -> bool {
    let (chunks, tail) = bytes.as_chunks::<8>();
    for &chunk in chunks {
        let word = u64::from_ne_bytes(chunk);
        let outside = (word | word.wrapping_sub(SWAR_LO_SPACE) | word.wrapping_add(SWAR_HI_DEL)) & SWAR_MSB;
        if outside != 0 && chunk.iter().any(|&b| is_forbidden_control(b)) {
            return true;
        }
    }
    tail.iter().any(|&b| is_forbidden_control(b))
}

/// Whether one byte is forbidden inside a field value.
pub(crate) const fn is_forbidden_control(byte: u8) -> bool {
    matches!(byte, 0x00..=0x08 | 0x0A..=0x1F | 0x7F)
}

/// A printable field value is valid UTF-8 and contains no controls.
pub(crate) fn is_printable_ascii(bytes: &[u8]) -> bool {
    bytes.iter().fold(true, |plain, byte| plain & (b' '..=b'~').contains(byte))
}

/// Whether every byte is a visible ASCII character, with no space and no control.
pub(crate) fn is_all_ascii_graphic(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let (chunks, tail) = bytes.as_chunks::<8>();
    let mut any_outside = 0_u64;
    for &chunk in chunks {
        let word = u64::from_ne_bytes(chunk);
        any_outside |= (word | word.wrapping_sub(SWAR_LO_GRAPHIC) | word.wrapping_add(SWAR_HI_DEL)) & SWAR_MSB;
    }
    any_outside == 0 && tail.iter().all(u8::is_ascii_graphic)
}

/// Trims optional whitespace (RFC 9110 `OWS`: spaces and horizontal tabs, nothing else) from both
/// ends.
pub(crate) fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let Some(rest) = value.strip_prefix(b" ").or_else(|| value.strip_prefix(b"\t")) {
        value = rest;
    }
    while let Some(rest) = value.strip_suffix(b" ").or_else(|| value.strip_suffix(b"\t")) {
        value = rest;
    }
    value
}

/// Whether the byte is a valid HTTP token character (RFC 9110 §5.6.2 `tchar`).
pub(crate) const fn is_tchar(byte: u8) -> bool {
    byte < 128 && (TCHAR_MASK.wrapping_shr(byte as u32) & 1) != 0
}

/// Whether the slice is a non-empty HTTP token.
pub(crate) fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&byte| is_tchar(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_buffer_rejects_non_ascii_in_either_slice() {
        for byte in 128..=255 {
            assert!(AsciiBuf::from_ascii_parts(&[b'a', byte], b":80").is_none());
            assert!(AsciiBuf::from_ascii_parts(b"host", &[b':', byte]).is_none());
        }
    }

    #[test]
    fn n_printable_ascii_includes_spaces_but_excludes_tabs_and_non_ascii_bytes() {
        assert!(is_printable_ascii(b""));
        assert!(is_printable_ascii(b" monthly report "));
        for byte in 0_u8..=255 {
            for pos in 0..35 {
                let mut value = [b'a'; 35];
                if let Some(slot) = value.get_mut(pos) {
                    *slot = byte;
                }
                assert_eq!(is_printable_ascii(&value), byte.is_ascii_graphic() || byte == b' ');
            }
        }
    }

    /// Negative — SWAR byte scanners must agree with scalar byte predicates for all 256 octet
    /// values across every lane `0..=7`, the unaligned tail, and adjacent carry/borrow sentinels.
    #[test]
    fn n_swar_control_and_graphic_checks_catch_every_lane_and_boundary() {
        for fill in [0x00_u8, 0x01, 0x1F, 0x20, 0x21, b'a', 0x7E, 0x7F, b'\t', 0x80, 0xFF] {
            let fill_has_ctrl = is_forbidden_control(fill);
            let fill_is_graphic = fill.is_ascii_graphic();
            for byte in 0_u8..=255 {
                let expected_ctrl = fill_has_ctrl || is_forbidden_control(byte);
                let expected_graphic = fill_is_graphic && byte.is_ascii_graphic();
                for pos in 0..19 {
                    let mut buf = [fill; 19];
                    if let Some(slot) = buf.get_mut(pos) {
                        *slot = byte;
                    }
                    assert_eq!(
                        contains_forbidden_control(&buf),
                        expected_ctrl,
                        "control mismatch for fill={fill:#x} byte={byte:#x} pos={pos}"
                    );
                    assert_eq!(
                        is_all_ascii_graphic(&buf),
                        expected_graphic,
                        "graphic mismatch for fill={fill:#x} byte={byte:#x} pos={pos}"
                    );
                }
            }
        }
        assert!(!contains_forbidden_control(
            b"AWS4-HMAC-SHA256 Credential=AKIA/20260102/us-east-1/s3/aws4_request"
        ));
        assert!(is_all_ascii_graphic(b"AKIAIOSFODNN7EXAMPLE-0123456789~"));
        assert!(!is_all_ascii_graphic(b""));
        for byte in 0_u8..=255 {
            let expected = byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                );
            assert_eq!(is_tchar(byte), expected, "TCHAR_MASK mismatch for {byte:#x}");
        }
    }
}
