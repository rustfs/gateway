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

//! User-metadata header rules, including the one that survives decoding.
//!
//! Responsible for: validating `x-amz-meta-*` names as HTTP tokens, decoding RFC 2047 values for
//! storage, and encoding stored Unicode values for a response.
//! NOT responsible for: storing metadata or size accounting across the whole metadata set.
//! Upstream: this crate's `text`. Downstream: `header_view`, `wire`.
//!
//! # The rule worth stating twice
//!
//! A value is checked for control characters, then decoded, then checked **again**. An encoded
//! word such as `=?utf-8?B?...?=` is inert bytes on the way in and becomes something else
//! entirely on the way out; validating only the encoded form means a `\r\n` that no inbound check
//! ever saw is present in the decoded value, ready to be written into a response header, a log
//! line or a metadata file. The second check is the whole point of this module — the first one is
//! what the `http` crate already does.

use std::borrow::Cow;

use crate::text::is_token;

/// The prefix every user-metadata header carries.
pub const METADATA_PREFIX: &str = "x-amz-meta-";

/// Why a metadata name or value was refused.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetadataReject {
    /// The name is not `x-amz-meta-` followed by a non-empty HTTP token.
    ///
    /// A name containing `:`, a space or a CRLF is the header-injection primitive: written back
    /// out unchanged it terminates the field early and starts one the peer chose.
    MalformedKey,
    /// The value carried a control character as received.
    ControlCharacterInValue,
    /// The value carried an RFC 2047 encoded-word this layer cannot parse.
    MalformedEncodedWord,
    /// The value decoded to bytes containing CR, LF or another control character.
    ControlCharacterAfterDecoding,
}

impl MetadataReject {
    /// A short, stable label for logs and tests.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MalformedKey => "malformed-key",
            Self::ControlCharacterInValue => "control-character-in-value",
            Self::MalformedEncodedWord => "malformed-encoded-word",
            Self::ControlCharacterAfterDecoding => "control-character-after-decoding",
        }
    }
}

/// Validates a user-metadata header name.
///
/// The full name — prefix included — must be a non-empty HTTP token, and the part after the
/// prefix must be non-empty.
///
/// # Errors
///
/// [`MetadataReject::MalformedKey`].
pub fn validate_metadata_key(name: &str) -> Result<(), MetadataReject> {
    let bytes = name.as_bytes();
    if !is_token(bytes) {
        return Err(MetadataReject::MalformedKey);
    }
    let Some(suffix) = name.strip_prefix(METADATA_PREFIX) else {
        return Err(MetadataReject::MalformedKey);
    };
    if suffix.is_empty() {
        return Err(MetadataReject::MalformedKey);
    }
    Ok(())
}

/// Validates a user-metadata header value, before and after RFC 2047 decoding.
///
/// The value must be free of control characters as received; then every RFC 2047 encoded-word it
/// contains is decoded and the decoded bytes are checked again. Nothing is returned: this
/// function answers "may this value exist", not "what does it decode to". Decoding for storage
/// happens exactly once, later, and belongs to whoever stores it.
///
/// # Errors
///
/// * [`MetadataReject::ControlCharacterInValue`] — a control character in the value as received.
/// * [`MetadataReject::MalformedEncodedWord`] — an encoded-word whose charset, encoding or
///   payload does not parse. It is refused rather than treated as literal text, because a
///   downstream decoder that is more forgiving would produce bytes this one never inspected.
/// * [`MetadataReject::ControlCharacterAfterDecoding`] — the decoded bytes contain CR, LF or
///   another control character.
pub fn validate_metadata_value(value: &[u8]) -> Result<(), MetadataReject> {
    if is_plain_metadata(value) {
        return Ok(());
    }
    if contains_metadata_control(value) {
        return Err(MetadataReject::ControlCharacterInValue);
    }
    let value = core::str::from_utf8(value).map_err(|_| MetadataReject::MalformedEncodedWord)?;
    let _ = decode_metadata_words(value)?;
    Ok(())
}

/// Decodes every RFC 2047 encoded-word in one accepted user-metadata value.
///
/// Linear whitespace between adjacent encoded-words is not part of the decoded value. Ordinary
/// ASCII text around encoded-words is retained. A value without an encoded-word is borrowed.
///
/// # Errors
///
/// [`MetadataReject`] when an encoded-word is malformed, uses an unsupported charset, is not
/// valid text in its declared charset, or the value contains a control character before or after
/// decoding.
pub fn decode_metadata_value(value: &str) -> Result<Cow<'_, str>, MetadataReject> {
    if is_plain_metadata(value.as_bytes()) {
        return Ok(Cow::Borrowed(value));
    }
    decode_metadata_words(value)
}

fn decode_metadata_words(value: &str) -> Result<Cow<'_, str>, MetadataReject> {
    if value.chars().any(char::is_control) {
        return Err(MetadataReject::ControlCharacterInValue);
    }

    let bytes = value.as_bytes();
    let mut cursor = 0usize;
    let mut output: Option<String> = None;
    while let Some(rest) = bytes.get(cursor..) {
        let Some(relative) = find(rest, b"=?") else { break };
        let start = cursor.saturating_add(relative);
        let (consumed, decoded) = decode_encoded_word(bytes.get(start..).ok_or(MetadataReject::MalformedEncodedWord)?)?;
        let target = output.get_or_insert_with(|| String::with_capacity(value.len()));
        target.push_str(value.get(cursor..start).ok_or(MetadataReject::MalformedEncodedWord)?);
        target.push_str(&decoded);
        cursor = start.saturating_add(consumed);

        let whitespace_end = bytes
            .get(cursor..)
            .map(|tail| {
                tail.iter()
                    .take_while(|byte| matches!(byte, b' ' | b'\t'))
                    .count()
                    .saturating_add(cursor)
            })
            .unwrap_or(cursor);
        if whitespace_end > cursor && bytes.get(whitespace_end..).is_some_and(|tail| tail.starts_with(b"=?")) {
            cursor = whitespace_end;
        }
    }

    let Some(mut output) = output else {
        return Ok(Cow::Borrowed(value));
    };
    output.push_str(value.get(cursor..).ok_or(MetadataReject::MalformedEncodedWord)?);
    if output.chars().any(char::is_control) {
        return Err(MetadataReject::ControlCharacterAfterDecoding);
    }
    Ok(Cow::Owned(output))
}

/// Encodes a stored user-metadata value for a response header.
///
/// A value that is not ASCII, that holds a control character, or that holds encoded-word syntax a
/// client could decode a second time is written as RFC 2047 UTF-8 base64 encoded-words; any other
/// value is returned unchanged. Each word is at most 75 bytes and contains an integral number of
/// UTF-8 characters.
///
/// A control character is encoded, not refused: the base64 form is printable ASCII, so no control
/// byte reaches the header, and a client decodes the value that was stored. Refusing it left the
/// header out of the answer with nothing to say so (rustfs/gateway#996), where the s3s build
/// RustFS runs today writes the encoded word. What may be stored is decided on the way in
/// ([`validate_metadata_value`]), not here.
///
/// # Errors
///
/// Retains the fallible codec interface. Every UTF-8 character fits within the word budget.
pub fn encode_metadata_value(value: &str) -> Result<Cow<'_, str>, MetadataReject> {
    if is_plain_metadata(value.as_bytes()) {
        return Ok(Cow::Borrowed(value));
    }

    const PREFIX: &str = "=?UTF-8?B?";
    const SUFFIX: &str = "?=";
    // A full String buffer can become a header value without separate storage
    // for spare capacity. Count the separators and per-word padding too.
    let size = metadata_words(value).fold(0_usize, |total, word| {
        let encoded = word.len().div_ceil(3).saturating_mul(4);
        total
            .saturating_add(PREFIX.len())
            .saturating_add(SUFFIX.len())
            .saturating_add(encoded)
            .saturating_add(usize::from(total != 0))
    });
    let mut output = String::with_capacity(size);
    for word in metadata_words(value) {
        if !output.is_empty() {
            output.push(' ');
        }
        output.push_str(PREFIX);
        encode_base64(word.as_bytes(), &mut output);
        output.push_str(SUFFIX);
    }
    Ok(Cow::Owned(output))
}

// Each encoded word carries at most 45 bytes of complete UTF-8 characters.
fn metadata_words(mut rest: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (word, tail) = rest.split_at(rest.floor_char_boundary(45));
        rest = tail;
        Some(word)
    })
}

/// Decodes one encoded-word starting at `input[0..2] == "=?"`.
///
/// Returns the occupied byte count and decoded Unicode text.
fn decode_encoded_word(input: &[u8]) -> Result<(usize, String), MetadataReject> {
    let after_prefix = 2usize;
    let rest = input.get(after_prefix..).ok_or(MetadataReject::MalformedEncodedWord)?;
    let charset_len = find(rest, b"?").ok_or(MetadataReject::MalformedEncodedWord)?;
    if charset_len == 0 {
        return Err(MetadataReject::MalformedEncodedWord);
    }
    let after_charset = after_prefix.saturating_add(charset_len).saturating_add(1);

    let encoding = input
        .get(after_charset)
        .copied()
        .ok_or(MetadataReject::MalformedEncodedWord)?;
    if input.get(after_charset.saturating_add(1)) != Some(&b'?') {
        return Err(MetadataReject::MalformedEncodedWord);
    }
    let text_start = after_charset.saturating_add(2);
    let text_all = input.get(text_start..).ok_or(MetadataReject::MalformedEncodedWord)?;
    let text_len = find(text_all, b"?=").ok_or(MetadataReject::MalformedEncodedWord)?;
    let text = text_all.get(..text_len).ok_or(MetadataReject::MalformedEncodedWord)?;
    let consumed = text_start.saturating_add(text_len).saturating_add(2);
    let charset = input
        .get(after_prefix..after_prefix.saturating_add(charset_len))
        .ok_or(MetadataReject::MalformedEncodedWord)?;
    // Older S3 clients and RustFS 1.0.x wrote a single UTF-8 Base64 word
    // for long names. Bound that form by the 2 KiB user metadata budget.
    // The response encoder still folds every word at 75 bytes.
    let limit = if matches!(encoding, b'b' | b'B') && charset.eq_ignore_ascii_case(b"utf-8") {
        2 * 1024
    } else {
        75
    };
    if consumed > limit || text.is_empty() {
        return Err(MetadataReject::MalformedEncodedWord);
    }

    let decoded = match encoding {
        b'b' | b'B' => decode_base64(text)?,
        b'q' | b'Q' => decode_quoted(text)?,
        _ => return Err(MetadataReject::MalformedEncodedWord),
    };
    let decoded = decode_charset(charset, decoded)?;
    if decoded.chars().any(char::is_control) {
        return Err(MetadataReject::ControlCharacterAfterDecoding);
    }

    Ok((consumed, decoded))
}

/// Decodes strict standard base64.
fn decode_base64(text: &[u8]) -> Result<Vec<u8>, MetadataReject> {
    if text.is_empty() || !text.len().is_multiple_of(4) {
        return Err(MetadataReject::MalformedEncodedWord);
    }
    let mut output = Vec::with_capacity(text.len().saturating_div(4).saturating_mul(3));
    let chunk_count = text.len().saturating_div(4);
    for (index, chunk) in text.chunks_exact(4).enumerate() {
        let [first, second, third, fourth] = chunk else {
            return Err(MetadataReject::MalformedEncodedWord);
        };
        let a = base64_value(*first).ok_or(MetadataReject::MalformedEncodedWord)?;
        let b = base64_value(*second).ok_or(MetadataReject::MalformedEncodedWord)?;
        let is_last = index.saturating_add(1) == chunk_count;
        output.push((a << 2) | (b >> 4));
        match (*third, *fourth) {
            (b'=', b'=') if is_last && b & 0x0F == 0 => {}
            (third, b'=') if is_last => {
                let c = base64_value(third).ok_or(MetadataReject::MalformedEncodedWord)?;
                if c & 0x03 != 0 {
                    return Err(MetadataReject::MalformedEncodedWord);
                }
                output.push((b << 4) | (c >> 2));
            }
            (b'=', _) | (_, b'=') => return Err(MetadataReject::MalformedEncodedWord),
            (third, fourth) => {
                let c = base64_value(third).ok_or(MetadataReject::MalformedEncodedWord)?;
                let d = base64_value(fourth).ok_or(MetadataReject::MalformedEncodedWord)?;
                output.push((b << 4) | (c >> 2));
                output.push((c << 6) | d);
            }
        }
    }
    Ok(output)
}

/// The 6-bit value of one standard base64 alphabet character.
fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte.wrapping_sub(b'A')),
        b'a'..=b'z' => Some(byte.wrapping_sub(b'a').wrapping_add(26)),
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0').wrapping_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes RFC 2047 "Q" encoded text.
fn decode_quoted(text: &[u8]) -> Result<Vec<u8>, MetadataReject> {
    if text.is_empty() {
        return Err(MetadataReject::MalformedEncodedWord);
    }
    let mut output = Vec::with_capacity(text.len());
    let mut index = 0usize;
    while let Some(byte) = text.get(index).copied() {
        match byte {
            b'_' => {
                output.push(b' ');
                index = index.saturating_add(1);
            }
            b'=' => {
                let high = text
                    .get(index.saturating_add(1))
                    .copied()
                    .ok_or(MetadataReject::MalformedEncodedWord)?;
                let low = text
                    .get(index.saturating_add(2))
                    .copied()
                    .ok_or(MetadataReject::MalformedEncodedWord)?;
                let high = hex_nibble(high).ok_or(MetadataReject::MalformedEncodedWord)?;
                let low = hex_nibble(low).ok_or(MetadataReject::MalformedEncodedWord)?;
                let decoded = high.checked_shl(4).unwrap_or(0) | low;
                output.push(decoded);
                index = index.saturating_add(3);
            }
            other if other.is_ascii_graphic() && other != b'?' => {
                output.push(other);
                index = index.saturating_add(1);
            }
            _ => return Err(MetadataReject::MalformedEncodedWord),
        }
    }
    Ok(output)
}

/// The numeric value of one hexadecimal digit.
fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Converts the charsets S3 metadata clients use into Unicode.
fn decode_charset(charset: &[u8], bytes: Vec<u8>) -> Result<String, MetadataReject> {
    if charset.eq_ignore_ascii_case(b"utf-8") || (charset.eq_ignore_ascii_case(b"us-ascii") && bytes.is_ascii()) {
        return String::from_utf8(bytes).map_err(|_| MetadataReject::MalformedEncodedWord);
    }
    if charset.eq_ignore_ascii_case(b"iso-8859-1") {
        return Ok(bytes.into_iter().map(char::from).collect());
    }
    Err(MetadataReject::MalformedEncodedWord)
}

/// Appends standard padded base64.
fn encode_base64(bytes: &[u8], output: &mut String) {
    for chunk in bytes.chunks(3) {
        let Some(a) = chunk.first().copied() else {
            continue;
        };
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(base64_char(a >> 2));
        output.push(base64_char(((a & 0x03) << 4) | (b >> 4)));
        if chunk.len() > 1 {
            output.push(base64_char(((b & 0x0F) << 2) | (c >> 6)));
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(base64_char(c & 0x3F));
        } else {
            output.push('=');
        }
    }
}

/// Resolves a six-bit base64 digit without a potentially panicking index operation.
fn base64_char(value: u8) -> char {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    ALPHABET.get(usize::from(value)).copied().map(char::from).unwrap_or('=')
}

// Printable ASCII is already valid UTF-8 and contains no control characters.
// Only a value containing '=' can include the encoded-word introducer.
fn is_plain_metadata(bytes: &[u8]) -> bool {
    crate::text::is_printable_ascii(bytes) && (!bytes.contains(&b'=') || find(bytes, b"=?").is_none())
}

/// Metadata values must be printable before they are stored or encoded.
fn contains_metadata_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| matches!(byte, 0x00..=0x1F | 0x7F))
}

/// The offset of the first occurrence of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::{MetadataReject, decode_metadata_value, encode_metadata_value};
    use std::borrow::Cow;

    #[test]
    fn plain_input_excludes_every_control_high_byte_and_word_marker() {
        for byte in 0..=u8::MAX {
            assert_eq!(super::is_plain_metadata(&[b'a', byte, b'z']), (32..=126).contains(&byte));
        }
        for prefix in ["", "x", "123456789012345", "1234567890123456789012345678901"] {
            assert!(super::is_plain_metadata(format!("{prefix}=a?b=").as_bytes()));
            assert!(!super::is_plain_metadata(format!("{prefix}=?").as_bytes()));
            assert!(!super::is_plain_metadata(format!("{prefix}=?UTF-8?Q?x?=").as_bytes()));
        }
    }

    #[test]
    fn charset_conversion_reuses_decoded_text_without_changing_the_alphabet() -> Result<(), MetadataReject> {
        for (name, text) in [("UtF-8", "price \u{20ac}"), ("US-ASCII", "part-03")] {
            let bytes = text.as_bytes().to_vec();
            let original = bytes.as_ptr();
            let value = super::decode_charset(name.as_bytes(), bytes)?;
            assert_eq!(value, text);
            assert_eq!(value.as_ptr(), original);
        }
        Ok(())
    }

    #[test]
    fn character_sets_keep_distinct_byte_rules() -> Result<(), MetadataReject> {
        for name in ["utf-8", "us-ascii", "unknown"] {
            assert_eq!(
                super::decode_charset(name.as_bytes(), vec![0xe9]),
                Err(MetadataReject::MalformedEncodedWord)
            );
        }
        assert_eq!(super::decode_charset(b"ISO-8859-1", vec![0xe9])?, "\u{e9}");
        Ok(())
    }

    #[test]
    fn legacy_utf8_base64_words_are_accepted_and_refolded() -> Result<(), MetadataReject> {
        for size in [45, 46, 57, 1527] {
            let value = "a".repeat(size);
            let mut word = String::from("=?UTF-8?B?");
            super::encode_base64(value.as_bytes(), &mut word);
            word.push_str("?=");
            super::validate_metadata_value(word.as_bytes())?;
            assert_eq!(decode_metadata_value(&word)?, value);
        }
        let name = "Überprüfung der Qualitätsdokumentation für 2026.pdf";
        let mut word = String::from("=?utf-8?b?");
        super::encode_base64(name.as_bytes(), &mut word);
        word.push_str("?=");
        let decoded = decode_metadata_value(&word)?;
        assert_eq!(decoded, name);
        let encoded = encode_metadata_value(&decoded)?;
        assert!(encoded.split(' ').all(|word| word.len() <= 75));
        assert_eq!(decode_metadata_value(&encoded)?, name);
        Ok(())
    }

    #[test]
    fn legacy_word_compatibility_keeps_validation_and_limits() {
        use MetadataReject::{ControlCharacterAfterDecoding, MalformedEncodedWord};
        let valid = "QUFB".repeat(16);
        for (input, expected) in [
            (format!("=?UTF-8?B?{valid}AA==?="), ControlCharacterAfterDecoding),
            (format!("=?UTF-8?B?{valid}/w==?="), MalformedEncodedWord),
            (format!("=?UTF-8?B?{valid}!?="), MalformedEncodedWord),
            (format!("=?UTF-8?B?{}?=", "QUFB".repeat(510)), MalformedEncodedWord),
            (format!("=?UTF-8?Q?{valid}?="), MalformedEncodedWord),
            (format!("=?US-ASCII?B?{valid}?="), MalformedEncodedWord),
            (format!("=?UTF-8?B?{valid}"), MalformedEncodedWord),
        ] {
            assert_eq!(super::validate_metadata_value(input.as_bytes()), Err(expected));
            assert_eq!(decode_metadata_value(&input), Err(expected));
        }
    }

    #[test]
    fn input_checks_keep_the_same_errors_around_encoded_words() {
        use MetadataReject::{ControlCharacterAfterDecoding, ControlCharacterInValue, MalformedEncodedWord};
        for (input, expected) in [
            ("prefix=?", MalformedEncodedWord),
            ("=?bad?B?QQ==?=", MalformedEncodedWord),
            ("=?UTF-8?Q?=00?=", ControlCharacterAfterDecoding),
            ("=?UTF-8?Q?=C2=85?=", ControlCharacterAfterDecoding),
            ("bad=?\u{1f}", ControlCharacterInValue),
            ("\u{85}tag", ControlCharacterInValue),
        ] {
            assert_eq!(super::validate_metadata_value(input.as_bytes()), Err(expected));
            assert_eq!(decode_metadata_value(input), Err(expected));
        }
        assert_eq!(super::validate_metadata_value(b"\xff"), Err(MalformedEncodedWord));
        assert_eq!(super::validate_metadata_value(b"\xff\x7f"), Err(ControlCharacterInValue));
        assert!(matches!(decode_metadata_value("key=plain?value"), Ok(Cow::Borrowed("key=plain?value"))));
        assert_eq!(decode_metadata_value("=?UTF-8?Q?x?= =?UTF-8?B?eQ==?=").as_deref(), Ok("xy"));
    }

    #[test]
    fn encoded_words_fill_the_header_allocation_at_utf8_boundaries() -> Result<(), MetadataReject> {
        for pad in [0, 1, 40, 41, 42, 43, 44, 45, 46, 87, 88, 89, 90, 91] {
            for token in ["=?", "\u{e9}", "\u{20ac}", "\u{1f600}"] {
                let value = format!("{}{token}tail", "a".repeat(pad));
                let rendered = encode_metadata_value(&value)?;
                assert!(matches!(rendered, Cow::Owned(_)));
                let encoded = rendered.into_owned();
                assert_eq!(encoded.capacity(), encoded.len(), "pad={pad}, token={token}");
                assert_eq!(decode_metadata_value(&encoded)?, value);
            }
        }
        Ok(())
    }

    #[test]
    fn only_printable_ascii_without_a_word_marker_can_be_borrowed() -> Result<(), MetadataReject> {
        for byte in 0..=127_u8 {
            let value = format!("a{}z", char::from(byte));
            let rendered = encode_metadata_value(&value)?;
            assert_eq!(matches!(rendered, Cow::Borrowed(_)), (32..=126).contains(&byte));
        }
        assert!(matches!(encode_metadata_value("a=b?c="), Ok(Cow::Borrowed(_))));
        assert!(matches!(encode_metadata_value("a=b=?"), Ok(Cow::Owned(_))));
        Ok(())
    }
}
