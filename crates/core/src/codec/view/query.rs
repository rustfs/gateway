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

//! Responsible for: decoding a query value once, `+` as a space, and checking the resulting UTF-8.
//! The signature reads `+` the same way (`rustfs-gateway-sig`'s `query`); the two must not differ.
//! NOT responsible for: query names, duplicate checks or page size limits.
//! Upstream: the HTTP query index. Downstream: `MetaView::query`.

use std::borrow::Cow;

use crate::codec::error::CodecError;

pub(super) fn decode_component(raw: &str) -> Result<Cow<'_, str>, CodecError> {
    // Two single-byte searches: one search for either character is many times slower on a long value.
    let first = match (raw.find('%'), raw.find('+')) {
        (Some(escape), Some(plus)) => escape.min(plus),
        (Some(only), None) | (None, Some(only)) => only,
        (None, None) => return Ok(Cow::Borrowed(raw)),
    };
    let (prefix, tail) = raw.as_bytes().split_at(first);
    // A malformed percent sign is literal. Keep borrowing if there is nothing to decode.
    if !tail.contains(&b'+') && !matches!(tail, [_, a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()) {
        return percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| invalid_utf8());
    }

    // Decoding can only shrink the value. Copy the unchanged prefix once, with room for the rest.
    let mut decoded = Vec::with_capacity(raw.len());
    decoded.extend_from_slice(prefix);
    // An escape cannot span a `+`, so each piece between them decodes on its own.
    for (index, piece) in tail.split(|&byte| byte == b'+').enumerate() {
        if index > 0 {
            decoded.push(b' ');
        }
        decoded.extend(percent_encoding::percent_decode(piece));
    }
    String::from_utf8(decoded).map(Cow::Owned).map_err(|_| invalid_utf8())
}

fn invalid_utf8() -> CodecError {
    CodecError::invalid_argument("the request carries a query value that is not valid UTF-8")
}
