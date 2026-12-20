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

//! Responsible for: validating UTF-8 in the percent-decoded RustFS request path.
//! NOT responsible for: splitting the path or constructing bucket names and keys.
//! Upstream: the raw path from `legacy_path`. Downstream: pre-routing checks
//! receive only a verdict, never the decoded text.

use super::{CodecError, ErrorCode};

pub(super) fn escaped_span(path: &str) -> Option<&str> {
    // Literal text on either side is already UTF-8. A '%' starts on a character
    // boundary, and the last escape consumes at most three bytes. Keep the tail
    // if a malformed escape would leave the cut inside a literal character.
    let rest = &path[path.find('%')?..];
    let end = rest.rfind('%')? + 3;
    Some(rest.get(..end).unwrap_or(rest))
}

// Literal runs are already UTF-8. An escape starting with 0..7 either
// contributes one ASCII byte or stays literal. Check overlapping pairs so
// that the second '%' in "%0%FF" is still inspected.
fn only_ascii_escapes(span: &str) -> bool {
    let [b'%', b'0'..=b'7', rest @ ..] = span.as_bytes() else {
        return false;
    };
    // A non-short-circuiting reduction lets the compiler vectorize the scan.
    rest.iter()
        .zip(rest.iter().skip(1))
        .fold(true, |ok, (&byte, &next)| ok & ((byte != b'%') | matches!(next, b'0'..=b'7')))
}

// Check runs of escapes together. Leave malformed escapes and spans that
// exceed the scratch space to the streaming decoder.
fn valid_escaped_runs(span: &str) -> Option<bool> {
    const HEX: [u8; 256] = {
        let mut digits = [u8::MAX; 256];
        let mut rest = digits.as_mut_slice();
        while let Some((slot, tail)) = rest.split_first_mut() {
            let i = 255 - tail.len();
            if let Some(value) = (i as u8 as char).to_digit(16) {
                *slot = value as u8;
            }
            rest = tail;
        }
        digits
    };
    let mut buf = [0; 1024];
    let mut len = 0;
    let mut rest = span.as_bytes();
    loop {
        let start = len;
        let (triplets, _) = rest.as_chunks::<3>();
        for (slot, &[marker, a, b]) in buf.get_mut(len..)?.iter_mut().zip(triplets) {
            let hi = *HEX.get(a as usize)?;
            let lo = *HEX.get(b as usize)?;
            if marker != b'%' || (hi | lo) == u8::MAX {
                break;
            }
            *slot = (hi << 4) | lo;
            len += 1;
        }
        rest = rest.get(3 * (len - start)..)?;
        if rest.is_empty() {
            break;
        }
        let gap = rest.iter().position(|&b| b == b'%')?;
        if gap == 0 {
            return None;
        }
        // A literal run is valid UTF-8. Keep one ASCII separator so partial
        // characters on opposite sides cannot join, as in "%C3x%A9".
        *buf.get_mut(len)? = 0;
        len += 1;
        rest = rest.get(gap..)?;
    }
    Some(simdutf8::basic::from_utf8(buf.get(..len)?).is_ok())
}

pub(super) fn invalid() -> CodecError {
    CodecError::new(ErrorCode::INVALID_URI, "Couldn't parse the specified URI.")
}

pub(super) fn decodable(path: &str) -> Result<(), CodecError> {
    let Some(span) = escaped_span(path) else {
        return Ok(());
    };
    // Leave short spans on the streaming path below one 64-byte SIMD block.
    if (3 * 64..=3 * 1024).contains(&span.len()) {
        if only_ascii_escapes(span) {
            return Ok(());
        }
        if let Some(valid) = valid_escaped_runs(span) {
            return valid.then_some(()).ok_or_else(invalid);
        }
    }
    let mut bytes = percent_encoding::percent_decode_str(span);
    let Some(first) = bytes.find(|byte| !byte.is_ascii()) else {
        return Ok(());
    };

    // Validate without materializing the key. Only an incomplete final code point
    // (at most three bytes) can carry over to the next buffer.
    let mut buf = [0; 128];
    let mut len = 0;
    for byte in std::iter::once(first).chain(bytes) {
        if len == buf.len() {
            match std::str::from_utf8(&buf) {
                Ok(_) => len = 0,
                Err(err) if err.error_len().is_none() => {
                    buf.copy_within(err.valid_up_to().., 0);
                    len -= err.valid_up_to();
                }
                Err(_) => return Err(invalid()),
            }
        }
        *buf.get_mut(len).ok_or_else(invalid)? = byte;
        len += 1;
    }
    std::str::from_utf8(buf.get(..len).ok_or_else(invalid)?)
        .map(drop)
        .map_err(|_| invalid())
}
