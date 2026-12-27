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

//! The strict URI codec, and the canonical query string built with it.
//!
//! Responsible for: [`RawQuery`] (the query string exactly as it arrived), the canonical query
//! rebuild, [`QueryExclusion`] (the one parameter a presigned request is allowed to drop), and the
//! percent codec the canonical URI path also uses.
//! NOT responsible for: interpreting any parameter's meaning, presigned expiry, POST policy, or
//! routing. Nothing here knows what `?uploads` does — a canonical query is a byte string, and a
//! module that understood the parameters would eventually be tempted to skip one.
//! Upstream: [`crate::AuthError`]. Downstream: [`crate::canonical`], and P2-05's presigned rules.
//!
//! # Two rules that are not stylistic
//!
//! **`+` in a query is a space.** Amazon S3 reads it so: the `CanonicalRequest` in its own refusal
//! spells a received `+` as `%20` (rustfs/gateway#2008). Every method of [`RawQuery`] decodes it
//! alike, and so does the core's query view, because a signature over one value must not admit an
//! operation on another. `%2B` is a plus, and in a path, which [`percent_decode`] serves, so is `+`.
//! One value keeps its `+`: a host's own bearer token, read by [`RawQuery::literal_plus_value`].
//!
//! **Every parameter is rebuilt, and there is no allow-list.** The canonical query is
//! reconstructed from every parameter that arrived, minus [`QueryExclusion`]'s single documented
//! exception. Skipping a parameter the server does not recognise — a "harmless" one such as
//! `response-content-disposition`, or a `versionId` — is the most common real signature bypass,
//! because it lets an attacker append meaning to a request somebody else signed.

use core::fmt;
use std::borrow::Cow;

use http::Method;
use smallvec::SmallVec;
use zeroize::Zeroizing;

use crate::scheme::SigService;
use crate::secret::SessionToken;
use crate::signature::ct_bytes_equal;
use crate::verdict::AuthError;

/// Decodes one query name or value, borrowing the wire bytes when there is nothing to decode.
fn decoded_bytes(raw: &str) -> Result<Cow<'_, [u8]>, AuthError> {
    if raw.contains('%') || raw.contains('+') {
        decode(raw, b' ').map(Cow::Owned)
    } else {
        Ok(Cow::Borrowed(raw.as_bytes()))
    }
}

/// Matches a query name using the strict query decoder, retaining raw comparison on invalid input.
pub(crate) fn query_name_matches(raw: &str, name: &str) -> bool {
    decoded_bytes(raw).map_or_else(|_| raw == name, |key| key.as_ref() == name.as_bytes())
}

/// Bytes that pass through single-pass S3 path canonicalisation unchanged: RFC 3986 unreserved
/// ASCII (`A-Z a-z 0-9 - _ . ~`) plus `/`.
const CANONICAL_PATH_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        lut[i] = is_unreserved(b) || b == b'/';
        i += 1;
    }
    lut
};

/// Whether every byte in `path` is already canonical under S3's single-pass path encoding, so
/// percent-decoding and re-encoding would produce the exact same bytes.
pub(crate) fn is_already_canonical_path(path: &str) -> bool {
    path.bytes().all(|b| CANONICAL_PATH_LUT[usize::from(b)])
}

/// The unreserved set of RFC 3986, which SigV4 leaves unencoded: `A-Z a-z 0-9 - _ . ~`.
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes a path strictly: a `%` must introduce exactly two hex digits, and `+` is a plus.
///
/// # Errors
///
/// [`AuthError::AuthorizationHeaderMalformed`] for a truncated or non-hex escape. Passing `%zz`
/// through unchanged — what the `percent-encoding` crate does — would give one byte string two
/// spellings, and a signature input may not have two spellings.
pub fn percent_decode(input: &str) -> Result<Vec<u8>, AuthError> {
    decode(input, b'+')
}

/// Percent-decodes strictly, reading an unescaped `+` as `plus`.
fn decode(input: &str, plus: u8) -> Result<Vec<u8>, AuthError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte != b'%' {
            out.push(if byte == b'+' { plus } else { byte });
            index += 1;
            continue;
        }
        let hi = bytes
            .get(index + 1)
            .copied()
            .and_then(hex_value)
            .ok_or(AuthError::AuthorizationHeaderMalformed)?;
        let lo = bytes
            .get(index + 2)
            .copied()
            .and_then(hex_value)
            .ok_or(AuthError::AuthorizationHeaderMalformed)?;
        out.push((hi << 4) | lo);
        index += 3;
    }
    Ok(out)
}

/// Percent-encodes every byte outside the unreserved set, with uppercase hex digits.
///
/// This is the *single* encoding pass. S3 — alone among AWS services — does not encode the URI
/// path twice, and applying the pass twice turns `arn%3Aaws` into `arn%253Aaws`, which no S3
/// client ever signs. The two `double-*-encode` cases in the AWS signing test suite are what a
/// non-S3 service expects and are therefore negative controls here, not targets.
#[must_use]
pub fn percent_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_UPPER[usize::from(byte >> 4)]));
            out.push(char::from(HEX_UPPER[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn canonical_component(raw: &str) -> Result<Cow<'_, str>, AuthError> {
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.find(|&byte| !is_unreserved(byte)) {
        if byte == b'%' {
            let (Some(hi), Some(lo)) = (bytes.next(), bytes.next()) else {
                return Err(AuthError::AuthorizationHeaderMalformed);
            };
            let (Some(high), Some(low)) = (hex_value(hi), hex_value(lo)) else {
                return Err(AuthError::AuthorizationHeaderMalformed);
            };
            // Only borrow escapes that decoding and re-encoding would reproduce byte for byte.
            if !hi.is_ascii_lowercase() && !lo.is_ascii_lowercase() && !is_unreserved((high << 4) | low) {
                continue;
            }
        }
        return Ok(Cow::Owned(percent_encode(&decoded_bytes(raw)?)));
    }
    Ok(Cow::Borrowed(raw))
}

/// The query parameter a canonical query may leave out.
///
/// There are exactly two members and there will never be a third that names a business parameter.
/// The type exists so that "which parameters are skipped" is a closed enum in the signature path
/// rather than a predicate somebody can widen.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QueryExclusion {
    /// Nothing is excluded — the header-signed form.
    None,
    /// `X-Amz-Signature` is excluded, because it is the value being verified.
    ///
    /// The match is byte-exact and case-sensitive. A differently-cased `x-amz-signature` is a
    /// different parameter, stays in the canonical query, and therefore invalidates the signature —
    /// which is correct, because a case-insensitive exclusion would let a request carry two
    /// "signature" parameters and have both dropped.
    PresignedSignature,
}

/// The name a presigned request carries its signature under.
pub const X_AMZ_SIGNATURE: &str = "X-Amz-Signature";

impl QueryExclusion {
    fn excludes(self, key: &str) -> bool {
        match self {
            Self::None => false,
            Self::PresignedSignature => key == X_AMZ_SIGNATURE,
        }
    }
}

/// The query string exactly as it arrived, before any interpretation.
///
/// Borrowed rather than owned: the wire layer already holds the request, and copying the query
/// into the signature path is one more buffer that can drift from the one the router reads.
/// `Debug` reports the byte count without formatting parameter names or values.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RawQuery<'q> {
    raw: &'q str,
    signed_event_list: bool,
}

impl fmt::Debug for RawQuery<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawQuery").field("query_bytes", &self.raw.len()).finish()
    }
}

impl<'q> RawQuery<'q> {
    /// Whether any parameter's percent-decoded name satisfies `is`. A name whose escape does not
    /// decode is no name and satisfies nothing.
    pub(crate) fn any_name(&self, is: impl Fn(&[u8]) -> bool) -> bool {
        self.as_str().split('&').any(|component| {
            let raw_key = component.split_once('=').map_or(component, |(key, _)| key);
            decoded_bytes(raw_key).is_ok_and(|name| is(&name))
        })
    }

    /// Wraps a raw query string. Pass the value without the leading `?`; `None` becomes empty.
    #[must_use]
    pub const fn new(raw: &'q str) -> Self {
        Self {
            raw,
            signed_event_list: false,
        }
    }

    pub(crate) const fn with_signed_event_list(mut self, enabled: bool) -> Self {
        self.signed_event_list = enabled;
        self
    }

    /// The raw text.
    #[must_use]
    pub const fn as_str(&self) -> &'q str {
        self.raw
    }

    /// Whether the request carried no query at all.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    /// Rebuilds the canonical query string.
    ///
    /// Each parameter is percent-decoded and re-encoded once, so that the value the client signed
    /// and the value a proxy re-spelled canonicalise to the same bytes. Parameters are then sorted
    /// by encoded name and joined with `&`. A notification subscription preserves wire order
    /// among its event values, matching its client and the filters the handler receives. A parameter that
    /// arrived without a value is written `name=`, which is what a signer emits for `?acl`.
    ///
    /// # Errors
    ///
    /// * [`AuthError::AuthorizationHeaderMalformed`] for a malformed percent escape, an empty
    ///   parameter name, or an empty component (`a=1&&b=2`, or a trailing `&`). An empty component
    ///   has no canonical spelling — dropping it and keeping it are both defensible, which is
    ///   exactly why neither may be chosen silently.
    /// * [`AuthError::AuthorizationHeaderMalformed`] for the same parameter name twice. AWS's
    ///   canonical form sorts duplicates by value, but a server that accepts them has to decide
    ///   which one the operation reads, and "the signature covered both, the handler read one" is
    ///   the shape of a parameter-smuggling bypass (s3s#176). A notification subscription explicitly
    ///   signs every value of its multi-valued `events` filter; the subscriber reads them all.
    pub fn canonical(&self, exclusion: QueryExclusion) -> Result<String, AuthError> {
        self.canonical_with_lists(exclusion, None)
    }

    /// Canonicalises every encoded name and value, including duplicates in a route's list.
    /// The two `UntagResource` routes admit repeated `tagKeys`. Header-signed S3 GETs for the
    /// v5 cluster snapshot and bucket settings admit repeated `sections`. These lists sort by
    /// encoded value. An enabled notification subscription keeps its `events` in wire order.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::canonical`], except for the admitted list names.
    pub fn canonical_for_request(
        &self,
        exclusion: QueryExclusion,
        service: SigService,
        method: &Method,
        raw_path: &str,
    ) -> Result<String, AuthError> {
        let tags_resource_path = |prefix: &str| {
            raw_path
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.trim_matches('/').is_empty())
        };
        let section_path = raw_path == "/rustfs/admin/v5/clusterSnapshot"
            || raw_path
                .strip_prefix("/rustfs/admin/v5/buckets/")
                .and_then(|path| path.strip_suffix("/settings"))
                .is_some_and(|b| !matches!(b, "" | "." | "..") && !b.contains(['/', '%', '\\']));
        let sorted_list = match service {
            SigService::S3Vectors if *method == Method::DELETE && tags_resource_path("/tags/") => Some("tagKeys"),
            SigService::S3Tables if *method == Method::DELETE && tags_resource_path("/tag/") => Some("tagKeys"),
            SigService::S3 if *method == Method::GET && exclusion == QueryExclusion::None && section_path => Some("sections"),
            _ => None,
        };
        self.canonical_with_lists(exclusion, sorted_list)
    }

    fn canonical_with_lists(&self, exclusion: QueryExclusion, sorted_list: Option<&str>) -> Result<String, AuthError> {
        if self.raw.is_empty() {
            return Ok(String::new());
        }

        let allows_list = |key: &str| (self.signed_event_list && key == "events") || sorted_list == Some(key);
        let mut pairs = SmallVec::<[(Cow<'_, str>, Cow<'_, str>); 4]>::new();
        for component in self.raw.split('&') {
            if component.is_empty() {
                return Err(AuthError::AuthorizationHeaderMalformed);
            }
            let (raw_key, raw_value) = component.split_once('=').unwrap_or((component, ""));
            if raw_key.is_empty() {
                return Err(AuthError::AuthorizationHeaderMalformed);
            }
            // The exclusion and list names contain only unreserved bytes, so their canonical
            // spelling matches the decoded name exactly, even when sent with escapes.
            let key = canonical_component(raw_key)?;
            if exclusion.excludes(&key) {
                continue;
            }
            let value = canonical_component(raw_value)?;
            // Reject duplicates early while the query fits inline.
            if !pairs.spilled() && pairs.iter().any(|(existing, _)| *existing == key) && !allows_list(&key) {
                return Err(AuthError::AuthorizationHeaderMalformed);
            }
            pairs.push((key, value));
        }

        if self.signed_event_list {
            // Event filters retain wire order; other admitted lists keep encoded value order.
            pairs.sort_by(|left, right| {
                if left.0 == "events" && right.0 == "events" {
                    std::cmp::Ordering::Equal
                } else {
                    left.cmp(right)
                }
            });
        } else {
            pairs.sort_unstable();
        }

        // Larger queries already group equal names in the sort, including stable event lists.
        if pairs.spilled() && pairs.windows(2).any(|w| w[0].0 == w[1].0 && !allows_list(&w[0].0)) {
            return Err(AuthError::AuthorizationHeaderMalformed);
        }

        let mut out = String::with_capacity(self.raw.len() + pairs.len());
        for (index, (key, value)) in pairs.iter().enumerate() {
            if index > 0 {
                out.push('&');
            }
            out.push_str(key);
            out.push('=');
            out.push_str(value);
        }
        Ok(out)
    }

    /// The raw, still-encoded value of one parameter, by exact name.
    ///
    /// Used by the presigned parser, which needs `X-Amz-Signature` and friends before a canonical
    /// query exists. The name comparison is byte-exact against the *decoded* parameter name.
    ///
    /// # Errors
    ///
    /// [`AuthError::AuthorizationHeaderMalformed`] on a malformed escape, or if the parameter
    /// appears more than once.
    pub fn decoded_value(&self, name: &str) -> Result<Option<String>, AuthError> {
        self.value(name, b' ')
    }

    /// [`Self::decoded_value`], but an unescaped `+` in the value stays a plus.
    pub(crate) fn literal_plus_value(&self, name: &str) -> Result<Option<String>, AuthError> {
        self.value(name, b'+')
    }

    fn value(&self, name: &str, plus: u8) -> Result<Option<String>, AuthError> {
        let mut found: Option<String> = None;
        for component in self.raw.split('&').filter(|component| !component.is_empty()) {
            let (raw_key, raw_value) = component.split_once('=').unwrap_or((component, ""));
            if decoded_bytes(raw_key)?.as_ref() != name.as_bytes() {
                continue;
            }
            if found.is_some() {
                return Err(AuthError::AuthorizationHeaderMalformed);
            }
            let decoded = String::from_utf8(decode(raw_value, plus)?);
            found = Some(decoded.map_err(|_| AuthError::AuthorizationHeaderMalformed)?);
        }
        Ok(found)
    }

    pub(crate) fn decoded_pairs(&self) -> Result<Vec<(String, Option<String>)>, AuthError> {
        let mut pairs = Vec::new();
        for component in self.raw.split('&').filter(|component| !component.is_empty()) {
            let (raw_name, raw_value) = component
                .split_once('=')
                .map_or((component, None), |(name, value)| (name, Some(value)));
            let text =
                |raw| String::from_utf8(decoded_bytes(raw)?.into_owned()).map_err(|_| AuthError::AuthorizationHeaderMalformed);
            pairs.push((text(raw_name)?, raw_value.map(text).transpose()?));
        }
        Ok(pairs)
    }

    /// Compares one decoded query value with an issued session token without materialising the
    /// token in a `String` or a reallocating buffer.
    ///
    /// The outer `Option` says whether the parameter exists. A repeated parameter or malformed
    /// percent escape is rejected before comparison.
    pub fn session_token_matches(&self, name: &str, expected: &SessionToken) -> Result<Option<bool>, AuthError> {
        let mut found = None;
        for component in self.raw.split('&') {
            if component.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = component.split_once('=').map_or((component, ""), |pair| pair);
            if decoded_bytes(raw_key)?.as_ref() != name.as_bytes() {
                continue;
            }
            if found.is_some() {
                return Err(AuthError::AuthorizationHeaderMalformed);
            }
            let decoded = percent_decode_secret(raw_value)?;
            found = Some(ct_bytes_equal(expected.expose(), &decoded));
        }
        Ok(found)
    }
}

/// Decodes a secret query value into one exact-sized allocation and wipes it on drop.
fn percent_decode_secret(input: &str) -> Result<Zeroizing<Box<[u8]>>, AuthError> {
    let bytes = input.as_bytes();
    let mut decoded_len = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            bytes
                .get(index + 1)
                .copied()
                .and_then(hex_value)
                .ok_or(AuthError::AuthorizationHeaderMalformed)?;
            bytes
                .get(index + 2)
                .copied()
                .and_then(hex_value)
                .ok_or(AuthError::AuthorizationHeaderMalformed)?;
            index += 3;
        } else {
            index += 1;
        }
        decoded_len += 1;
    }

    let mut out = Zeroizing::new(vec![0u8; decoded_len].into_boxed_slice());
    let mut read = 0usize;
    let mut written = 0usize;
    while read < bytes.len() {
        if bytes[read] == b'%' {
            let hi = hex_value(bytes[read + 1]).ok_or(AuthError::AuthorizationHeaderMalformed)?;
            let lo = hex_value(bytes[read + 2]).ok_or(AuthError::AuthorizationHeaderMalformed)?;
            out[written] = (hi << 4) | lo;
            read += 3;
        } else {
            out[written] = if bytes[read] == b'+' { b' ' } else { bytes[read] };
            read += 1;
        }
        written += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreserved_query_components_borrow_the_input() {
        for raw in ["", "list-type", "A_z-0.~", "1000"] {
            assert!(matches!(canonical_component(raw), Ok(Cow::Borrowed(value)) if core::ptr::eq(raw, value)));
        }
    }

    #[test]
    fn canonical_escapes_borrow_only_the_exact_wire_spelling() -> Result<(), AuthError> {
        for octet in 0..=u8::MAX {
            let raw = format!("dir%2F%{octet:02X}~");
            let expected = format!("dir%2F{}~", percent_encode(&[octet]));
            let value = canonical_component(&raw)?;
            assert_eq!(value, expected);
            assert_eq!(matches!(value, Cow::Borrowed(_)), raw == expected, "{raw}");
        }
        Ok(())
    }

    #[test]
    fn a_canonical_escape_does_not_hide_a_noncanonical_suffix() -> Result<(), AuthError> {
        for suffix in ["%", "%0", "%G0", "%0G", "%:0", "%0:"] {
            assert_eq!(
                canonical_component(&format!("a%2Fb{suffix}")),
                Err(AuthError::AuthorizationHeaderMalformed)
            );
        }
        for (suffix, expected) in [("%2f", "%2F"), ("%fF", "%FF"), ("%41", "A"), ("+", "%20")] {
            assert_eq!(canonical_component(&format!("a%2Fb{suffix}"))?, format!("a%2Fb{expected}"));
        }
        Ok(())
    }

    #[test]
    fn reserved_and_escaped_components_keep_their_canonical_spelling() {
        for (raw, expected) in [
            ("a+b", "a%20b"),
            ("a/b", "a%2Fb"),
            ("%2f", "%2F"),
            ("%252F", "%252F"),
            ("%7E", "~"),
            ("é", "%C3%A9"),
            ("%ff", "%FF"),
        ] {
            assert_eq!(canonical_component(raw).as_deref(), Ok(expected), "{raw}");
        }
    }

    #[test]
    fn encoded_names_cannot_change_exclusions_or_hide_duplicates() {
        let raw = "%58-Amz-Signature=ignored&x-amz-signature=keep";
        assert_eq!(
            RawQuery::new(raw).canonical(QueryExclusion::PresignedSignature).as_deref(),
            Ok("x-amz-signature=keep")
        );
        for raw in ["a=1&%61=2", "a+b=1&a%20b=2", "%=1", "key=%", "key=%7", "key=%7G"] {
            assert_eq!(
                RawQuery::new(raw).canonical(QueryExclusion::None),
                Err(AuthError::AuthorizationHeaderMalformed)
            );
        }
    }

    #[test]
    fn unescaped_query_names_reuse_the_wire_bytes() {
        let raw = "prefix-name=photos%2F";
        let name = &raw.as_bytes()[..11];
        assert!(RawQuery::new(raw).any_name(|key| core::ptr::eq(key, name)));
    }

    #[test]
    fn n_escaped_names_are_decoded_once_and_do_not_match_a_second_decoding() {
        let query = RawQuery::new("part%254Eumber=2");
        assert!(query.any_name(|name| name == b"part%4Eumber"));
        assert!(!query.any_name(|name| name == b"partNumber"));
    }

    #[test]
    fn n_invalid_names_keep_the_lookup_fallback_but_fail_strict_decoding() {
        for name in ["prefix%", "prefix%2", "prefix%2z"] {
            assert!(query_name_matches(name, name));
            assert!(!RawQuery::new(name).any_name(|_| true));
            assert!(RawQuery::new(name).decoded_value("prefix").is_err());
        }
    }

    #[test]
    fn raw_query_debug_omits_every_parameter_name_and_value() {
        let raw = concat!(
            "X-Amz-Credential=QUERY_CREDENTIAL_SENTINEL&",
            "X-Amz-Signature=QUERY_SIGNATURE_SENTINEL&",
            "X-Amz-Security-Token=QUERY_TOKEN_SENTINEL&",
            "CUSTOM_QUERY_NAME_SENTINEL=CUSTOM_QUERY_VALUE_SENTINEL"
        );
        let query = RawQuery::new(raw);
        for rendered in [format!("{query:?}"), format!("{query:#?}")] {
            let compact: String = rendered.chars().filter(|character| !character.is_whitespace()).collect();
            for marker in [
                "QUERY_CREDENTIAL_SENTINEL",
                "QUERY_SIGNATURE_SENTINEL",
                "QUERY_TOKEN_SENTINEL",
                "CUSTOM_QUERY_NAME_SENTINEL",
                "CUSTOM_QUERY_VALUE_SENTINEL",
            ] {
                assert!(!rendered.contains(marker), "Debug must omit every raw query name and value");
                let numeric = format!("{:?}", marker.as_bytes()).replace(' ', "");
                let numeric = numeric.trim_start_matches('[').trim_end_matches(']');
                assert!(!compact.contains(numeric), "Debug must omit byte representations of query values");
            }
            assert!(rendered.contains("RawQuery"));
            assert!(rendered.contains(&format!("query_bytes: {}", raw.len())));
        }
    }

    #[test]
    fn raw_query_debug_preserves_the_empty_query_shape() {
        assert!(format!("{:?}", RawQuery::new("")).contains("query_bytes: 0"));
    }

    #[test]
    fn every_reader_takes_a_plus_as_a_space_and_an_escaped_plus_as_a_plus() {
        let query = RawQuery::new("a+b=c+d&a%2Bb=c%2Bd");
        assert_eq!(query.canonical(QueryExclusion::None).as_deref(), Ok("a%20b=c%20d&a%2Bb=c%2Bd"));
        assert_eq!(query.decoded_value("a b"), Ok(Some("c d".into())));
        assert_eq!(query.decoded_value("a+b"), Ok(Some("c+d".into())));
        let pairs = [("a b", "c d"), ("a+b", "c+d")].map(|(name, value)| (name.into(), Some(value.into())));
        assert_eq!(query.decoded_pairs(), Ok(pairs.to_vec()));
        assert!(query_name_matches("a+b", "a b") && !query_name_matches("a+b", "a+b"));
    }

    #[test]
    fn parameters_sort_by_encoded_name() {
        let canonical = RawQuery::new("Param-3=Value3&Param=Value2&%E1%88%B4=Value1")
            .canonical(QueryExclusion::None)
            .expect("valid");
        assert_eq!(canonical, "%E1%88%B4=Value1&Param=Value2&Param-3=Value3");
    }

    /// Negative — a query token must match after one strict percent-decoding pass.
    #[test]
    fn a_session_token_is_compared_without_losing_its_query_spelling() {
        let expected = SessionToken::new("a/+ token").expect("non-empty");
        assert_eq!(
            RawQuery::new("X-Amz-Security-Token=a%2F%2B%20token")
                .session_token_matches("X-Amz-Security-Token", &expected)
                .expect("valid"),
            Some(true)
        );
        for (raw, matches) in [("a%2F%2B+token", true), ("a%2F+%20token", false), ("other", false)] {
            let raw = format!("X-Amz-Security-Token={raw}");
            let found = RawQuery::new(&raw).session_token_matches("X-Amz-Security-Token", &expected);
            assert_eq!(found, Ok(Some(matches)), "{raw}");
        }
    }

    #[test]
    fn a_valueless_parameter_is_written_with_a_trailing_equals() {
        assert_eq!(RawQuery::new("acl").canonical(QueryExclusion::None).expect("valid"), "acl=");
    }

    #[test]
    fn only_the_presigned_signature_may_be_excluded() {
        let query = RawQuery::new("X-Amz-Signature=deadbeef&versionId=7");
        assert_eq!(query.canonical(QueryExclusion::PresignedSignature).expect("valid"), "versionId=7");
        assert_eq!(
            query.canonical(QueryExclusion::None).expect("valid"),
            "X-Amz-Signature=deadbeef&versionId=7"
        );
    }

    #[test]
    fn malformed_and_ambiguous_queries_are_rejected() {
        for bad in ["prefix=%zz", "prefix=%2", "a=1&&b=2", "a=1&", "=novalue", "a=1&a=2"] {
            assert_eq!(
                RawQuery::new(bad).canonical(QueryExclusion::None),
                Err(AuthError::AuthorizationHeaderMalformed),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn percent_encoding_is_a_single_pass() {
        assert_eq!(percent_encode(b"arn:aws:lambda"), "arn%3Aaws%3Alambda");
        let once = percent_encode(&percent_decode("arn%3Aaws").expect("valid"));
        assert_eq!(once, "arn%3Aaws");
    }

    #[test]
    fn service_lists_keep_their_independent_value_ordering() {
        let query = "tagKeys=z&events=created&tagKeys=a&events=accessed&tagKeys=a";
        assert_eq!(
            RawQuery::new(query).with_signed_event_list(true).canonical_for_request(
                QueryExclusion::None,
                SigService::S3Vectors,
                &Method::DELETE,
                "/tags/resource"
            ),
            Ok("events=created&events=accessed&tagKeys=a&tagKeys=a&tagKeys=z".into())
        );
        assert_eq!(
            RawQuery::new("events=created&events=accessed")
                .with_signed_event_list(true)
                .canonical(QueryExclusion::None),
            Ok("events=created&events=accessed".into())
        );
        assert_eq!(
            RawQuery::new("tagKeys=z&tagKeys=a&tagKeys=a").canonical_for_request(
                QueryExclusion::None,
                SigService::S3Vectors,
                &Method::DELETE,
                "/tags/resource"
            ),
            Ok("tagKeys=a&tagKeys=a&tagKeys=z".into())
        );
    }

    #[test]
    fn s3tables_untag_route_admits_repeated_tag_keys() {
        assert_eq!(
            RawQuery::new("tagKeys=z&tagKeys=a&tagKeys=a").canonical_for_request(
                QueryExclusion::None,
                SigService::S3Tables,
                &Method::DELETE,
                "/tag/resource"
            ),
            Ok("tagKeys=a&tagKeys=a&tagKeys=z".into())
        );
        for (method, path) in [
            (Method::DELETE, "/tags/resource"),
            (Method::DELETE, "/tag"),
            (Method::DELETE, "/tag/"),
            (Method::POST, "/tag/resource"),
            (Method::GET, "/tag/resource"),
        ] {
            assert_eq!(
                RawQuery::new("tagKeys=a&tagKeys=b").canonical_for_request(
                    QueryExclusion::None,
                    SigService::S3Tables,
                    &method,
                    path
                ),
                Err(AuthError::AuthorizationHeaderMalformed),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn list_contexts_reject_unrelated_duplicate_names() {
        for (query, event_list, service, method, path) in [
            ("z=9&events=d&a=1&events=b&k&%7A=8", true, SigService::S3, Method::GET, "/"),
            (
                "a&tagKeys=z&d&x&tagKeys=a&%61=1",
                false,
                SigService::S3Vectors,
                Method::DELETE,
                "/tags/resource",
            ),
            ("b&c&d&e&f&g&%66=7", false, SigService::S3, Method::GET, "/"),
            ("events=a&events=b", false, SigService::S3Vectors, Method::DELETE, "/tags/resource"),
            ("events=a&events=b", false, SigService::S3, Method::DELETE, "/tags/resource"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3, Method::DELETE, "/tags/resource"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Vectors, Method::POST, "/PutVectors"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Vectors, Method::GET, "/tags/resource"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Vectors, Method::POST, "/tags/resource"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Vectors, Method::DELETE, "/tags"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Vectors, Method::DELETE, "/tags/"),
            ("prefix=a&prefix=b", true, SigService::S3, Method::DELETE, "/tags/resource"),
            ("prefix=a&prefix=b", true, SigService::S3Vectors, Method::DELETE, "/tags/resource"),
            ("X-Amz-Date=a&X-Amz-Date=b", true, SigService::S3Vectors, Method::DELETE, "/tags/resource"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Vectors, Method::DELETE, "/tag/resource"),
            ("tagKeys=a&tagKeys=b", true, SigService::S3Tables, Method::DELETE, "/tags/resource"),
        ] {
            assert_eq!(
                RawQuery::new(query).with_signed_event_list(event_list).canonical_for_request(
                    QueryExclusion::None,
                    service,
                    &method,
                    path
                ),
                Err(AuthError::AuthorizationHeaderMalformed),
                "unexpected duplicate permission for {query} on {method} {path}"
            );
        }
    }

    #[test]
    fn event_list_canonicalization_distinguishes_changed_values_and_order() {
        let original = RawQuery::new("events=created&events=accessed")
            .with_signed_event_list(true)
            .canonical_for_request(QueryExclusion::None, SigService::S3Vectors, &Method::DELETE, "/tags/resource")
            .expect("the enabled event list");
        for changed in ["events=created&events=removed", "events=accessed&events=created"] {
            let changed = RawQuery::new(changed)
                .with_signed_event_list(true)
                .canonical_for_request(QueryExclusion::None, SigService::S3Vectors, &Method::DELETE, "/tags/resource")
                .expect("the changed event list");
            assert_ne!(original, changed);
        }
    }
}
