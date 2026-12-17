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

pub(super) fn decodable(path: &str) -> Result<(), CodecError> {
    // The prefix is already UTF-8, and an ASCII '%' cannot split a code point.
    let Some(at) = path.find('%') else {
        return Ok(());
    };
    let mut bytes = percent_encoding::percent_decode_str(&path[at..]);
    let Some(first) = bytes.find(|byte| !byte.is_ascii()) else {
        return Ok(());
    };

    // Validate without materializing the key. Only an incomplete final code point
    // (at most three bytes) can carry over to the next buffer.
    let invalid = || CodecError::new(ErrorCode::INVALID_URI, "Couldn't parse the specified URI.");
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
