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

//! Listing `encoding-type=url` decisions and the single encoding pass per response.
//!
//! Responsible for: the per-response URL-encoding decision and rendering one listing member.
//! NOT responsible for: which members an operation declares (`xml.url_encoded_fields` in the IR)
//! or the RustFS profile's legacy table (`crate::codec::rustfs_listing`).
//! Upstream: the generated listing encoders. Downstream: the wire writer.

use std::borrow::Cow;

use rustfs_gateway_types::{ObjectKey, OpaqueString, is_xml_representable};

use crate::codec::rustfs_listing::RustFsListing;
use crate::codec::view::MetaView;

/// The query parameter a listing uses to ask for percent-encoded key-shaped members.
pub(crate) const ENCODING_TYPE: &str = "encoding-type";

/// The one value AWS defines for it.
pub(crate) const ENCODING_TYPE_URL: &str = "url";

/// Whether this response percent-encodes the members its operation declares as key-shaped.
///
/// One decision per response rather than one per member: a listing that encoded some of its keys
/// and not others would be undecodable, because the echo a client reads —
/// `<EncodingType>url</EncodingType>` — is a single flag covering the whole document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlEncoding {
    /// The request asked for it: every declared member is encoded.
    Requested,
    /// It did not. A member is still encoded when its value has no XML spelling at all, because
    /// the alternative is a body the client's parser rejects in full.
    Absent,
    /// The RustFS profile's decision for a listing (legacy RustFS's rule,
    /// `crate::codec::rustfs_listing`), before a member is named: whether `encoding-type` was
    /// exactly `url`, and the listing's table. [`UrlEncoding::member`] turns it into a per-member
    /// decision; written directly, it encodes nothing.
    RustFs {
        /// `encoding-type` was exactly `url`.
        requested: bool,
        /// The listing's legacy rule.
        listing: RustFsListing,
    },
    /// One member legacy RustFS percent-encodes, with `/` kept literal.
    RustFsMember,
}

/// Reads the encoding the request asked for.
///
/// Generated into the `encode` of every operation whose IR declares `xml.url_encoded_fields`, and
/// nowhere else. Any value other than `url` is `Absent`: AWS defines exactly one, and treating an
/// unknown spelling as "encode anyway" would percent-encode a listing whose echo says it did not.
#[must_use]
pub fn url_encoding(request: &MetaView<'_>) -> UrlEncoding {
    match request.query(ENCODING_TYPE).ok().flatten() {
        Some(value) if value.eq_ignore_ascii_case(ENCODING_TYPE_URL) => UrlEncoding::Requested,
        _ => UrlEncoding::Absent,
    }
}

pub(crate) fn url_encoding_for_response(request: &MetaView<'_>, forced: bool) -> UrlEncoding {
    if forced {
        UrlEncoding::Requested
    } else if let Some(decision) = crate::codec::rustfs_listing::rustfs_decision(request) {
        decision
    } else {
        url_encoding(request)
    }
}

/// Whether one listing member forces `encoding-type=url`, including C0 controls and DEL.
#[must_use]
pub fn needs_url_encoding(value: &str) -> bool {
    !is_xml_representable(value) || value.chars().any(|ch| ch <= '\u{1f}' || ch == '\u{7f}')
}

pub(crate) trait UrlEncodingValue {
    fn encoding_value(&self) -> Option<&str>;
}

impl UrlEncodingValue for String {
    fn encoding_value(&self) -> Option<&str> {
        Some(self)
    }
}

impl UrlEncodingValue for OpaqueString {
    fn encoding_value(&self) -> Option<&str> {
        Some(self.as_str())
    }
}

impl UrlEncodingValue for ObjectKey {
    fn encoding_value(&self) -> Option<&str> {
        Some(self.as_str())
    }
}

impl<T: UrlEncodingValue> UrlEncodingValue for Option<T> {
    fn encoding_value(&self) -> Option<&str> {
        self.as_ref().and_then(UrlEncodingValue::encoding_value)
    }
}

/// The RFC 3986 percent pass, used when the request did not ask for `encoding-type=url` and a
/// value still has to be encoded so the document stays well formed.
fn percent_encoded(value: &str) -> Cow<'_, str> {
    Cow::Owned(rustfs_gateway_sig::percent_encode(value.as_bytes()))
}

// Keep the punctuation comparisons independent so the block scan can check all lanes at once.
const fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() | (byte == b'-') | (byte == b'.') | (byte == b'_') | (byte == b'~')
}

/// Bytes outside the RFC 3986 unreserved set need a %XX escape, with one exception
/// per layout: RustFS keeps a slash, while the model writes a space as a plus.
const fn listing_escapes(exception: u8) -> [bool; 256] {
    let mut table = [true; 256];
    let (mut ascii, _) = table.split_at_mut(128);
    let mut byte = 0u8;
    while let Some((slot, rest)) = ascii.split_first_mut() {
        *slot = !(unreserved(byte) || byte == exception);
        ascii = rest;
        byte += 1;
    }
    table
}

fn plain_block<const FORM: bool>(block: &[u8]) -> bool {
    block.iter().fold(true, |ok, &b| ok & (unreserved(b) | (!FORM & (b == b'/'))))
}

// Only ASCII bytes pass, so a block never ends inside a UTF-8 character. A space must
// stop the scan even in form mode, where it changes to '+' without increasing the size.
fn plain_prefix<const FORM: bool, const WIDTH: usize>(value: &str) -> usize {
    let (blocks, _) = value.as_bytes().as_chunks::<WIDTH>();
    blocks.iter().take_while(|block| plain_block::<FORM>(*block)).count() * WIDTH
}

/// Specialize the loop for the requested form spelling or the RustFS slash-preserving spelling.
/// Each percent escape adds two bytes. A space becoming `+` changes the text but not its size.
fn encoded_member<const FORM: bool>(value: &str) -> Cow<'_, str> {
    const MODEL: [bool; 256] = listing_escapes(b' ');
    const RUSTFS: [bool; 256] = listing_escapes(b'/');
    let table = if FORM { &MODEL } else { &RUSTFS };
    let escape = |byte: u8| table.get(usize::from(byte)).copied().unwrap_or(true);
    let plain = if value.len() < 16 {
        plain_prefix::<FORM, 8>(value)
    } else {
        plain_prefix::<FORM, 16>(value)
    };
    let (prefix, rest) = value.split_at(plain);
    // An escaped directory can precede a long plain filename. With at least
    // two blocks left, keep plain trailing blocks out of both scalar passes.
    let (rest, suffix) = if rest.len() >= 32 {
        let (_, blocks) = rest.as_bytes().as_rchunks::<16>();
        let plain = blocks.iter().rev().take_while(|block| plain_block::<FORM>(*block)).count() * 16;
        rest.split_at(rest.len() - plain)
    } else {
        (rest, "")
    };
    let count = rest.bytes().filter(|&byte| escape(byte)).count();
    if count == 0 && !(FORM && rest.as_bytes().contains(&b' ')) {
        return Cow::Borrowed(value);
    }
    let mut out = String::with_capacity(value.len() + 2 * count);
    if !prefix.is_empty() {
        out.push_str(prefix);
    }
    for byte in rest.bytes() {
        if escape(byte) {
            out.push_str(percent_encoding::percent_encode_byte(byte));
        } else if FORM && byte == b' ' {
            out.push('+');
        } else {
            out.push(char::from(byte));
        }
    }
    if !suffix.is_empty() {
        out.push_str(suffix);
    }
    Cow::Owned(out)
}

/// Renders a string member the operation declares as url-encodable.
///
/// Encoded when the request asked, and otherwise only when the value carries a character XML
/// cannot represent. The second half is not an optimisation: `<Prefix>` echoes a value the caller
/// chose, so a caller can put a byte in it that has no XML spelling.
#[must_use]
pub fn url_encoded(value: &str, encoding: UrlEncoding) -> Cow<'_, str> {
    if encoding == UrlEncoding::RustFsMember {
        return encoded_member::<false>(value);
    }
    if matches!(encoding, UrlEncoding::RustFs { .. }) && is_xml_representable(value) {
        return Cow::Borrowed(value);
    }
    if encoding == UrlEncoding::Requested {
        return encoded_member::<true>(value);
    }
    if needs_url_encoding(value) {
        return percent_encoded(value);
    }
    Cow::Borrowed(value)
}

/// The [`ObjectKey`] twin of [`url_encoded`].
///
/// The forced half asks the key itself — [`ObjectKey::needs_url_encoding`] — so that "which keys
/// cannot be written into a body" is answered by the key type rather than by whichever encoder
/// happens to be running.
#[must_use]
pub fn url_encoded_key(value: &ObjectKey, encoding: UrlEncoding) -> Cow<'_, str> {
    if encoding == UrlEncoding::RustFsMember {
        return encoded_member::<false>(value.as_str());
    }
    if matches!(encoding, UrlEncoding::RustFs { .. }) && is_xml_representable(value.as_str()) {
        return Cow::Borrowed(value.as_str());
    }
    if encoding == UrlEncoding::Requested {
        return encoded_member::<true>(value.as_str());
    }
    if value.needs_url_encoding() {
        return percent_encoded(value.as_str());
    }
    Cow::Borrowed(value.as_str())
}
