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

//! Byte helpers for the bounded key buffer in the naming module.
//! The caller handles percent signs and UTF-8 validation. These helpers only
//! read hex pairs and copy literal bytes into the caller's scratch space.

#[inline]
pub(super) fn hex_pair(input: &[u8]) -> Option<(u8, &[u8])> {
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
    let [a, b, rest @ ..] = input else { return None };
    let hi = *HEX.get(*a as usize)?;
    let lo = *HEX.get(*b as usize)?;
    ((hi | lo) != u8::MAX).then_some(((hi << 4) | lo, rest))
}

#[inline]
pub(super) fn copy_literals(mut input: &[u8], out: &mut [u8]) -> Option<usize> {
    if input.starts_with(b"%") {
        return Some(0);
    }
    // For short gaps the search and slice copy cost more than the bytes saved.
    const SHORT: usize = 16;
    for n in 0..SHORT {
        let Some((&byte, tail)) = input.split_first() else { return Some(n) };
        if byte == b'%' {
            return Some(n);
        }
        *out.get_mut(n)? = byte;
        input = tail;
    }
    let len = memchr::memchr(b'%', input).unwrap_or(input.len());
    out.get_mut(SHORT..SHORT + len)?.copy_from_slice(input.get(..len)?);
    Some(SHORT + len)
}
