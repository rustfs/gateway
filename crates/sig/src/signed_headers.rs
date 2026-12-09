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

//! The client's `SignedHeaders` allow-list, and the completeness rules it must satisfy.
//!
//! Responsible for: [`SignedHeaderSet`] — parsing the semicolon-separated list, and enforcing the
//! six rules that turn it from "a hint about what to hash" into "a promise about what the client
//! actually covered"; the RustFS profile's verbatim reading of a list AWS would call malformed
//! ([`SignedHeaderSet::parse_and_enforce_as_legacy_rustfs`], canonicalised by
//! `crate::signed_headers_legacy`); plus [`UNSIGNED_HEADER_EXEMPTIONS`], the closed list of
//! headers AWS lets a client leave unsigned.
//! NOT responsible for: computing anything. This module never hashes, never compares a signature
//! and never sees a secret; it decides which header names the canonical request is allowed to
//! contain, and in which order.
//! Upstream: [`crate::AuthError`], `http`'s `HeaderMap`. Downstream: [`crate::canonical`], which
//! will not build a canonical request without one of these.
//!
//! # The rule this whole module exists for
//!
//! **Every semantic `x-amz-*` header that arrived must appear in the list.** Header authentication
//! may omit `x-amz-content-sha256`: its value is already signed as HashedPayload. The header-auth
//! constructors make that exception explicit; the strict constructors retain query coverage.
//! Without the remaining coverage rule, a header the
//! client never signed still reaches the operation, and the operation trusts it. The reachable set
//! is not obscure: `x-amz-copy-source` redirects a copy at its source,
//! `x-amz-server-side-encryption-customer-key` substitutes the encryption key,
//! `x-amz-metadata-directive` decides whether metadata is replaced, `x-amz-object-lock-*` weakens
//! retention, `x-amz-acl` and `x-amz-tagging` change who may read the object afterwards, and
//! `x-amz-security-token` changes which identity the request runs as. Any intermediary — or
//! anything that can inject one header into a request in flight — turns an unsigned `x-amz-*` into
//! an unsigned instruction.
//!
//! The complement of the rule matters too: the canonical request is built from **this list**, never
//! from "every header except a deny-list". `aws-sigv4` 1.5.1 walks the whole `HeaderMap` and
//! subtracts an excluded set, which means an unanticipated header from a reverse proxy silently
//! joins the hash and every such request fails with `SignatureDoesNotMatch`. Worse, the complement
//! is attacker-reachable: what the deny-list forgets, the attacker supplies.

use http::HeaderMap;
use http::header::{CONTENT_LENGTH, DATE, HOST, HeaderName};
use smallvec::SmallVec;

use crate::verdict::AuthError;

/// The SigV4 timestamp header; when it is absent, `Date` supplies the timestamp and must be signed.
const X_AMZ_DATE: HeaderName = HeaderName::from_static("x-amz-date");

/// The one header [`SignedHeaderRules::unsigned_cloudfront_id`] lets a request leave unsigned.
const CLOUDFRONT_ID: HeaderName = HeaderName::from_static("x-amz-cf-id");

/// The header-name prefix whose semantic members must be signed.
pub const AMZ_HEADER_PREFIX: &str = "x-amz-";

/// The headers a client may leave out of `SignedHeaders`.
///
/// Hop-by-hop metadata that a proxy is entitled to rewrite, plus `user-agent`, which some SDKs
/// sign and some do not. The list is fixed, written out here, and asserted in the test suite to
/// contain nothing beginning with `x-amz-` — a single `x-amz-*` entry would reopen the whole
/// injection surface this module exists to close.
///
/// Note where the exemption applies: these headers may be *absent* from the list. Nothing here
/// lets a header that the client *did* declare be missing from the request, and nothing here
/// exempts anything from being hashed once it is declared.
pub const UNSIGNED_HEADER_EXEMPTIONS: [&str; 6] = [
    "connection",
    "expect",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "user-agent",
];

/// The variations of the completeness rules a caller may ask for, all off by default: the plain
/// [`SignedHeaderSet::parse_and_enforce`] is `SignedHeaderRules::default()`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignedHeaderRules {
    /// Header authentication: `x-amz-content-sha256` is covered by HashedPayload and may be left
    /// out of the list ([`SignedHeaderSet::parse_and_enforce_header`]).
    pub header_auth: bool,
    /// A list AWS would call malformed is read verbatim, as legacy RustFS reads it
    /// ([`SignedHeaderSet::parse_and_enforce_as_legacy_rustfs`]).
    pub legacy_list: bool,
    /// `x-amz-cf-id`, and no other header, need not be in the list.
    ///
    /// Legacy-compat (rustfs/backlog#2684): CloudFront stamps that header on every origin request
    /// after the client has signed, and legacy RustFS serves such a request, header-signed or
    /// presigned. Kept: the one name, matched exactly; a client that does name it still has it
    /// canonicalised and verified. The intended future behaviour is AWS's: refuse it unsigned.
    pub unsigned_cloudfront_id: bool,
}

/// The client's `SignedHeaders` allow-list, with every completeness rule already enforced.
///
/// The fields are private; every constructor checks the six completeness rules, with only the
/// explicit header-auth constructors allowing HashedPayload coverage of the payload declaration. A
/// public `Vec<HeaderName>` would let a caller assemble precisely the states the rules exist to
/// reject.
///
/// The original list is retained for allocation-free canonical writing. Up to eight parsed names
/// stay inline, so the usual request still pays one heap allocation rather than adding a second
/// one for the borrowed HTTP writer's input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeaderSet {
    raw: crate::inline_str::InlineStr<[u8; 64]>,
    names: SmallVec<[HeaderName; 8]>,
    reading: ListReading,
}

/// How the canonical request reads the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListReading {
    /// Lowercase and strictly ascending, as AWS emits it: the list is canonical as it stands.
    Aws,
    /// Verbatim, as legacy RustFS reads a list AWS would call malformed (rustfs/gateway#1130):
    /// every name in the order and the case the client wrote it (`crate::signed_headers_legacy`).
    LegacyRustfs,
}

impl SignedHeaderSet {
    /// Parses the list and enforces every rule, or refuses.
    ///
    /// The rules, in the order they are checked:
    ///
    /// 1. **Syntax.** Names are non-empty lowercase HTTP tokens separated by `;`. Uppercase is
    ///    rejected rather than folded: the list is a signed string, so two casings are two strings.
    /// 2. **Non-empty.** An empty list covers nothing at all.
    /// 3. **Strictly ascending.** Byte order, no repeats. This is what AWS emits, and it removes
    ///    the question of what a repeated or out-of-order name would mean.
    /// 4. **`host` is present.** The host is the request's destination; a signature that does not
    ///    cover it is valid for every host the gateway answers on.
    /// 5. **Everything declared was sent.** Except `host`: an HTTP/2 request legitimately carries
    ///    its host in `:authority` and no `host` header, so `host` is supplied by
    ///    [`crate::effective_host`] rather than by the header map.
    /// 6. **Everything `x-amz-*` that was sent is declared**, and, when `content-length` is
    ///    declared, its header value matches the length the wire layer actually decided on.
    ///
    /// `wire_content_length` is the length the wire layer settled on, which is not always the
    /// header: under aws-chunked framing the header covers the encoded body. Pass `None` when the
    /// request has no body length; declaring `content-length` then is a rejection.
    ///
    /// # Errors
    ///
    /// * [`AuthError::AuthorizationHeaderMalformed`] for rules 1 and 3 — the list itself is
    ///   ill-formed, which is a `400`-shaped fault in the client.
    /// * [`AuthError::SignatureDoesNotMatch`] for rules 2, 4, 5 and 6 — the list is well-formed but
    ///   does not cover what it must, which is indistinguishable, to the client, from having signed
    ///   the wrong thing.
    pub fn parse_and_enforce(raw: &str, headers: &HeaderMap, wire_content_length: Option<u64>) -> Result<Self, AuthError> {
        Self::parse_and_enforce_with(raw, headers, wire_content_length, SignedHeaderRules::default())
    }

    /// Parses a header-auth list, allowing `x-amz-content-sha256` outside `SignedHeaders`.
    ///
    /// AWS signs that declaration in the canonical request's HashedPayload line, so signing it
    /// again as a header is optional. The caller must use the authenticated payload declaration
    /// as that line. Every other completeness rule remains enforced. Do not use this constructor
    /// for query authentication; [`Self::parse_and_enforce`] retains its full header coverage.
    ///
    /// # Errors
    ///
    /// As [`Self::parse_and_enforce`], except for the header-auth payload-declaration exception.
    pub fn parse_and_enforce_header(raw: &str, headers: &HeaderMap, wire_content_length: Option<u64>) -> Result<Self, AuthError> {
        let rules = SignedHeaderRules {
            header_auth: true,
            ..SignedHeaderRules::default()
        };
        Self::parse_and_enforce_with(raw, headers, wire_content_length, rules)
    }

    /// The list read and held to the completeness rules under `rules`: the one entry the other
    /// constructors are, each, a fixed choice of.
    ///
    /// # Errors
    ///
    /// As [`Self::parse_and_enforce`], or as [`Self::parse_and_enforce_as_legacy_rustfs`] when
    /// `rules.legacy_list` is set.
    pub fn parse_and_enforce_with(
        raw: &str,
        headers: &HeaderMap,
        wire_content_length: Option<u64>,
        rules: SignedHeaderRules,
    ) -> Result<Self, AuthError> {
        if rules.legacy_list {
            Self::parse_legacy(raw, headers, wire_content_length, rules)
        } else {
            Self::parse(raw, headers, wire_content_length, rules)
        }
    }

    fn parse(
        raw: &str,
        headers: &HeaderMap,
        wire_content_length: Option<u64>,
        rules: SignedHeaderRules,
    ) -> Result<Self, AuthError> {
        if raw.is_empty() {
            return Err(AuthError::SignatureDoesNotMatch);
        }

        let mut names: SmallVec<[HeaderName; 8]> = SmallVec::new();
        for token in raw.split(';') {
            if !is_lowercase_token(token) {
                return Err(AuthError::AuthorizationHeaderMalformed);
            }
            if let Some(previous) = names.last() {
                // Strictly ascending: equality is a duplicate, and a duplicate is an ambiguity.
                if previous.as_str().as_bytes() >= token.as_bytes() {
                    return Err(AuthError::AuthorizationHeaderMalformed);
                }
            }
            let name = match static_signed_header_name(token) {
                Some(name) => name,
                None => HeaderName::from_bytes(token.as_bytes()).map_err(|_| AuthError::AuthorizationHeaderMalformed)?,
            };
            names.push(name);
        }

        let set = Self {
            raw: crate::inline_str::InlineStr::from_str(raw),
            names,
            reading: ListReading::Aws,
        };
        set.enforce(headers, wire_content_length, rules)?;
        Ok(set)
    }

    /// [`Self::parse_and_enforce`], except that a list AWS would call malformed — a name in
    /// uppercase, out of order, repeated or empty — is read as legacy RustFS reads it, for the
    /// RustFS profile (rustfs/gateway#1130): each name as written, in the order written, looked up
    /// case-insensitively, and written into the canonical request that way
    /// (`crate::signed_headers_legacy`). A list AWS emits is read exactly as
    /// [`Self::parse_and_enforce`] reads it.
    ///
    /// The completeness rules hold for both readings, case-insensitively: `host` must be named,
    /// every name must have been sent, every `x-amz-*` header sent must be named, a `Date` that
    /// supplies the timestamp must be named, and a named `content-length` must be the wire's.
    /// What changes is only how the covered headers are spelled in the string the client signed.
    ///
    /// # Errors
    ///
    /// As [`Self::parse_and_enforce`]; a name that is not a header name is a header the request
    /// did not send, [`AuthError::SignatureDoesNotMatch`], as legacy RustFS answers it.
    pub fn parse_and_enforce_as_legacy_rustfs(
        raw: &str,
        headers: &HeaderMap,
        wire_content_length: Option<u64>,
    ) -> Result<Self, AuthError> {
        let rules = SignedHeaderRules {
            legacy_list: true,
            ..SignedHeaderRules::default()
        };
        Self::parse_and_enforce_with(raw, headers, wire_content_length, rules)
    }

    /// [`Self::parse_and_enforce_header`] with the legacy RustFS list spelling.
    ///
    /// Only header authentication may use HashedPayload coverage instead of naming
    /// `x-amz-content-sha256`. Host, all other `x-amz-*` headers and every named header remain
    /// covered, even for uppercase, repeated or unsorted legacy lists.
    ///
    /// # Errors
    ///
    /// As [`Self::parse_and_enforce_as_legacy_rustfs`], except for that payload declaration.
    pub fn parse_and_enforce_header_as_legacy_rustfs(
        raw: &str,
        headers: &HeaderMap,
        wire_content_length: Option<u64>,
    ) -> Result<Self, AuthError> {
        let rules = SignedHeaderRules {
            header_auth: true,
            legacy_list: true,
            ..SignedHeaderRules::default()
        };
        Self::parse_and_enforce_with(raw, headers, wire_content_length, rules)
    }

    fn parse_legacy(
        raw: &str,
        headers: &HeaderMap,
        wire_content_length: Option<u64>,
        rules: SignedHeaderRules,
    ) -> Result<Self, AuthError> {
        match Self::parse(raw, headers, wire_content_length, rules) {
            Err(AuthError::AuthorizationHeaderMalformed) => {}
            read => return read,
        }
        // Legacy-compat (rustfs/backlog#2684): legacy RustFS reads a list AWS would call
        // malformed (a name in uppercase, out of order, repeated) and canonicalises it as
        // written, normalising values by Unicode whitespace; two signers of one request can
        // disagree on that string, and a repeated name is hashed twice. Kept: the reading, only
        // for such a list. The intended future behaviour is AWS's: lowercase, ascending, once
        // each, refused otherwise.
        let mut names: SmallVec<[HeaderName; 8]> = SmallVec::new();
        for token in raw.split(';') {
            let name = HeaderName::from_bytes(token.as_bytes()).map_err(|_| AuthError::SignatureDoesNotMatch)?;
            // Rule 5 here rather than after the loop: a name the request did not send ends the
            // reading at once, so the distinct names kept are never more than the headers sent.
            if name != HOST && !headers.contains_key(&name) {
                return Err(AuthError::SignatureDoesNotMatch);
            }
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let set = Self {
            raw: crate::inline_str::InlineStr::from_str(raw),
            names,
            reading: ListReading::LegacyRustfs,
        };
        set.enforce(headers, wire_content_length, rules)?;
        Ok(set)
    }

    /// Rules 4 to 6, and the `Date` and `content-length` rules, over the parsed names.
    fn enforce(&self, headers: &HeaderMap, wire_content_length: Option<u64>, rules: SignedHeaderRules) -> Result<(), AuthError> {
        let set = self;
        if !set.contains(&HOST) {
            return Err(AuthError::SignatureDoesNotMatch);
        }

        for name in &set.names {
            // `host` is exempt: RFC 9113 §8.3.1 lets an h2 request carry `:authority` and no
            // `host` header, and `effective_host` is what supplies the value in that case.
            if name == HOST {
                continue;
            }
            if !headers.contains_key(name) {
                return Err(AuthError::SignatureDoesNotMatch);
            }
        }

        for name in headers.keys() {
            let covered_as_payload = rules.header_auth && name.as_str() == "x-amz-content-sha256";
            let left_by_cloudfront = rules.unsigned_cloudfront_id && *name == CLOUDFRONT_ID;
            if name.as_str().starts_with(AMZ_HEADER_PREFIX) && !covered_as_payload && !left_by_cloudfront && !set.contains(name) {
                return Err(AuthError::SignatureDoesNotMatch);
            }
        }

        // A request with no `x-amz-date` is dated by its `Date` header (rustfs/gateway#809), so
        // that header is the timestamp the skew check judged, and it must be covered: left
        // unsigned, a captured request could be replayed forever under a fresh `Date`. With
        // `x-amz-date` present, `Date` is an ordinary header and may be left unsigned.
        if !headers.contains_key(X_AMZ_DATE) && headers.contains_key(DATE) && !set.contains(&DATE) {
            return Err(AuthError::SignatureDoesNotMatch);
        }

        if set.contains(&CONTENT_LENGTH) {
            set.check_content_length(headers, wire_content_length)?;
        }

        Ok(())
    }

    /// Whether the canonical request writes the list verbatim, as legacy RustFS does.
    pub(crate) fn reads_verbatim(&self) -> bool {
        self.reading == ListReading::LegacyRustfs
    }

    fn check_content_length(&self, headers: &HeaderMap, wire_content_length: Option<u64>) -> Result<(), AuthError> {
        let mut values = headers.get_all(CONTENT_LENGTH).iter();
        let declared = values.next().ok_or(AuthError::SignatureDoesNotMatch)?;
        if values.next().is_some() {
            // Two lengths is the classic smuggling shape; it is not this module's job to pick one.
            return Err(AuthError::SignatureDoesNotMatch);
        }
        let declared: u64 = declared
            .to_str()
            .map_err(|_| AuthError::SignatureDoesNotMatch)?
            .parse()
            .map_err(|_| AuthError::SignatureDoesNotMatch)?;
        if wire_content_length != Some(declared) {
            return Err(AuthError::SignatureDoesNotMatch);
        }
        Ok(())
    }

    /// Whether a header name is covered.
    #[must_use]
    pub fn contains(&self, name: &HeaderName) -> bool {
        self.names.iter().any(|candidate| candidate == name)
    }

    /// The covered names, lowercase: ascending, the order the canonical request uses, for a list
    /// AWS emits; in the order first written, each once, for one read verbatim.
    #[must_use]
    pub fn names(&self) -> &[HeaderName] {
        &self.names
    }

    /// How many headers are covered. Never zero.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Always `false`: the empty list is rejected at construction.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The validated `SignedHeaders` line exactly as supplied.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.raw.as_str()
    }

    /// An owned `SignedHeaders` line for callers that need to retain it independently.
    #[must_use]
    pub fn canonical_list(&self) -> String {
        self.as_str().to_owned()
    }

    /// Whether a header may be left unsigned. See [`UNSIGNED_HEADER_EXEMPTIONS`].
    #[must_use]
    pub fn is_exempt_from_signing(name: &str) -> bool {
        !name.starts_with(AMZ_HEADER_PREFIX) && UNSIGNED_HEADER_EXEMPTIONS.contains(&name)
    }
}

const LOWER_TCHAR_LUT: [bool; 256] = {
    let mut lut = [false; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        lut[i] = b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'^' | b'`' | b'|' | b'~'
            );
        i += 1;
    }
    lut
};

fn is_lowercase_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| LOWER_TCHAR_LUT[usize::from(byte)])
}

fn static_signed_header_name(token: &str) -> Option<HeaderName> {
    use http::header;
    Some(match token {
        "host" => header::HOST,
        "content-length" => header::CONTENT_LENGTH,
        "content-type" => header::CONTENT_TYPE,
        "content-encoding" => header::CONTENT_ENCODING,
        "date" => header::DATE,
        "expect" => header::EXPECT,
        "range" => header::RANGE,
        "content-md5" => HeaderName::from_static("content-md5"),
        "x-amz-date" => HeaderName::from_static("x-amz-date"),
        "x-amz-content-sha256" => HeaderName::from_static("x-amz-content-sha256"),
        "x-amz-security-token" => HeaderName::from_static("x-amz-security-token"),
        "x-amz-decoded-content-length" => HeaderName::from_static("x-amz-decoded-content-length"),
        "x-amz-trailer" => HeaderName::from_static("x-amz-trailer"),
        "x-amz-user-agent" => HeaderName::from_static("x-amz-user-agent"),
        "x-amz-sdk-checksum-algorithm" => HeaderName::from_static("x-amz-sdk-checksum-algorithm"),
        "x-amz-checksum-crc32" => HeaderName::from_static("x-amz-checksum-crc32"),
        "x-amz-checksum-crc32c" => HeaderName::from_static("x-amz-checksum-crc32c"),
        "x-amz-checksum-crc64nvme" => HeaderName::from_static("x-amz-checksum-crc64nvme"),
        "x-amz-checksum-sha1" => HeaderName::from_static("x-amz-checksum-sha1"),
        "x-amz-checksum-sha256" => HeaderName::from_static("x-amz-checksum-sha256"),
        "x-amz-copy-source" => HeaderName::from_static("x-amz-copy-source"),
        "x-amz-metadata-directive" => HeaderName::from_static("x-amz-metadata-directive"),
        "x-amz-tagging" => HeaderName::from_static("x-amz-tagging"),
        "x-amz-acl" => HeaderName::from_static("x-amz-acl"),
        "x-amz-storage-class" => HeaderName::from_static("x-amz-storage-class"),
        "x-amz-server-side-encryption" => HeaderName::from_static("x-amz-server-side-encryption"),
        "x-amz-server-side-encryption-customer-algorithm" => {
            HeaderName::from_static("x-amz-server-side-encryption-customer-algorithm")
        }
        "x-amz-server-side-encryption-customer-key" => HeaderName::from_static("x-amz-server-side-encryption-customer-key"),
        "x-amz-server-side-encryption-customer-key-md5" => {
            HeaderName::from_static("x-amz-server-side-encryption-customer-key-md5")
        }
        "amz-sdk-invocation-id" => HeaderName::from_static("amz-sdk-invocation-id"),
        "amz-sdk-request" => HeaderName::from_static("amz-sdk-request"),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            let name = HeaderName::from_bytes(name.as_bytes()).expect("test header name");
            map.append(name, value.parse().expect("test header value"));
        }
        map
    }

    #[test]
    fn static_signed_header_table_matches_from_bytes_verbatim() {
        for raw in [
            "host",
            "content-length",
            "content-type",
            "content-encoding",
            "date",
            "expect",
            "range",
            "content-md5",
            "x-amz-date",
            "x-amz-content-sha256",
            "x-amz-security-token",
            "x-amz-decoded-content-length",
            "x-amz-trailer",
            "x-amz-user-agent",
            "x-amz-sdk-checksum-algorithm",
            "x-amz-checksum-crc32",
            "x-amz-checksum-crc32c",
            "x-amz-checksum-crc64nvme",
            "x-amz-checksum-sha1",
            "x-amz-checksum-sha256",
            "x-amz-copy-source",
            "x-amz-metadata-directive",
            "x-amz-tagging",
            "x-amz-acl",
            "x-amz-storage-class",
            "x-amz-server-side-encryption",
            "x-amz-server-side-encryption-customer-algorithm",
            "x-amz-server-side-encryption-customer-key",
            "x-amz-server-side-encryption-customer-key-md5",
            "amz-sdk-invocation-id",
            "amz-sdk-request",
        ] {
            let expected = HeaderName::from_bytes(raw.as_bytes()).expect("valid header name");
            assert_eq!(static_signed_header_name(raw), Some(expected), "drift on {raw}");
        }
        assert_eq!(static_signed_header_name("x-amz-custom-unlisted"), None);
    }

    #[test]
    fn a_minimal_well_formed_list_is_accepted() {
        let map = headers(&[("x-amz-date", "20150830T123600Z")]);
        let set = SignedHeaderSet::parse_and_enforce("host;x-amz-date", &map, None).expect("valid");
        let canonical: &str = set.as_str();
        assert_eq!(canonical, "host;x-amz-date");
        assert_eq!(set.canonical_list(), "host;x-amz-date");
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
    }

    #[test]
    fn host_need_not_be_in_the_header_map() {
        // An h2 request that carried `:authority` and no `host` header.
        let map = headers(&[("x-amz-date", "20150830T123600Z")]);
        assert!(SignedHeaderSet::parse_and_enforce("host;x-amz-date", &map, None).is_ok());
    }

    #[test]
    fn an_unsigned_amz_header_is_refused() {
        let map = headers(&[("x-amz-date", "20150830T123600Z"), ("x-amz-copy-source", "/other/key")]);
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("host;x-amz-date", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
    }

    #[test]
    fn the_exemption_list_never_covers_an_amz_header() {
        for exempt in UNSIGNED_HEADER_EXEMPTIONS {
            assert!(!exempt.starts_with(AMZ_HEADER_PREFIX), "{exempt} must not be exempt");
            assert!(SignedHeaderSet::is_exempt_from_signing(exempt));
        }
        assert!(!SignedHeaderSet::is_exempt_from_signing("x-amz-copy-source"));
    }

    #[test]
    fn ill_formed_lists_are_refused() {
        let map = headers(&[("x-amz-date", "d"), ("content-type", "text/plain")]);
        // Out of order, duplicated, uppercase, empty token, empty list.
        for bad in [
            "x-amz-date;host",
            "host;host;x-amz-date",
            "Host;x-amz-date",
            "host;;x-amz-date",
            "",
        ] {
            assert!(SignedHeaderSet::parse_and_enforce(bad, &map, None).is_err(), "must reject {bad:?}");
        }
        // No host at all.
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("content-type;x-amz-date", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
        // Declared but never sent.
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("host;x-amz-date;x-amz-nonexistent", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
    }

    #[test]
    fn a_signed_content_length_must_match_the_wire_length() {
        let map = headers(&[("content-length", "13"), ("x-amz-date", "d")]);
        assert!(SignedHeaderSet::parse_and_enforce("content-length;host;x-amz-date", &map, Some(13)).is_ok());
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("content-length;host;x-amz-date", &map, Some(14)),
            Err(AuthError::SignatureDoesNotMatch)
        );
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("content-length;host;x-amz-date", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
    }

    /// Negative — with no `x-amz-date`, the `Date` header supplies the timestamp and must be signed
    /// (rustfs/gateway#809); left out of the list it is a `SignatureDoesNotMatch`, like an unsigned
    /// `x-amz-*` header.
    #[test]
    fn n_a_date_that_supplies_the_timestamp_must_be_signed() {
        let map = headers(&[("date", "Mon, 14 Sep 2026 03:16:56 GMT")]);
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("host", &map, None).err(),
            Some(AuthError::SignatureDoesNotMatch)
        );
        assert!(SignedHeaderSet::parse_and_enforce("date;host", &map, None).is_ok());
    }

    /// Positive — the legacy RustFS reading reads a list AWS emits exactly as the AWS reading does,
    /// and reads verbatim a list AWS would call malformed: uppercase, out of order, repeated.
    #[test]
    fn the_legacy_reading_reads_what_legacy_rustfs_reads() {
        let map = headers(&[("x-amz-date", "d"), ("x-amz-content-sha256", "UNSIGNED-PAYLOAD")]);
        let aws = "host;x-amz-content-sha256;x-amz-date";
        assert_eq!(
            SignedHeaderSet::parse_and_enforce_as_legacy_rustfs(aws, &map, None),
            SignedHeaderSet::parse_and_enforce(aws, &map, None)
        );
        assert!(
            !SignedHeaderSet::parse_and_enforce_as_legacy_rustfs(aws, &map, None)
                .expect("valid")
                .reads_verbatim()
        );
        for verbatim in [
            "HOST;X-AMZ-CONTENT-SHA256;X-AMZ-DATE",
            "x-amz-date;host;x-amz-content-sha256",
            "host;host;x-amz-content-sha256;x-amz-date",
            "Host;host;x-amz-content-sha256;x-amz-date",
        ] {
            let set = SignedHeaderSet::parse_and_enforce_as_legacy_rustfs(verbatim, &map, None).expect(verbatim);
            assert!(set.reads_verbatim(), "{verbatim}");
            assert_eq!(set.as_str(), verbatim);
            assert_eq!(set.len(), 3, "{verbatim}: each header once");
        }
    }

    /// Negative — the legacy RustFS reading keeps every completeness rule, case-insensitively:
    /// `host` named, every name sent (a name that is not a header name included), every `x-amz-*`
    /// sent named, and a named `content-length` the wire's.
    #[test]
    fn n_the_legacy_reading_keeps_every_completeness_rule() {
        let map = headers(&[("x-amz-date", "d"), ("content-length", "3")]);
        for list in [
            "X-AMZ-DATE",
            "HOST;X-AMZ-DATE;X-AMZ-META-GONE",
            "x-amz-date;host;x-amz-meta-gone",
            "HOST",
            "host;;x-amz-date",
            "x-amz-date;host; x-amz-date",
            "CONTENT-LENGTH;HOST;X-AMZ-DATE",
        ] {
            assert_eq!(
                SignedHeaderSet::parse_and_enforce_as_legacy_rustfs(list, &map, Some(4)),
                Err(AuthError::SignatureDoesNotMatch),
                "{list}"
            );
        }
        assert!(SignedHeaderSet::parse_and_enforce_as_legacy_rustfs("CONTENT-LENGTH;HOST;X-AMZ-DATE", &map, Some(3)).is_ok());
    }

    /// Positive — with `x-amz-date` present, `Date` is an ordinary header: it may be signed or
    /// left unsigned, because the timestamp is read from `x-amz-date` either way.
    #[test]
    fn a_date_beside_x_amz_date_may_stay_unsigned() {
        let map = headers(&[("x-amz-date", "20260914T031656Z"), ("date", "Mon, 14 Sep 2026 03:16:56 GMT")]);
        assert!(SignedHeaderSet::parse_and_enforce("host;x-amz-date", &map, None).is_ok());
        assert!(SignedHeaderSet::parse_and_enforce("date;host;x-amz-date", &map, None).is_ok());
    }

    fn cloudfront_rules(header_auth: bool, legacy_list: bool) -> SignedHeaderRules {
        SignedHeaderRules {
            header_auth,
            legacy_list,
            unsigned_cloudfront_id: true,
        }
    }

    /// Positive — under the rule, an unsigned `x-amz-cf-id` is let through in every reading, and a
    /// request that signs it is still held to it being sent.
    #[test]
    fn the_cloudfront_rule_lets_x_amz_cf_id_stay_unsigned() {
        let map = headers(&[("x-amz-date", "d"), ("x-amz-cf-id", "abc")]);
        for (header_auth, legacy_list) in [(false, false), (true, false), (false, true), (true, true)] {
            let rules = cloudfront_rules(header_auth, legacy_list);
            assert!(SignedHeaderSet::parse_and_enforce_with("host;x-amz-date", &map, None, rules).is_ok());
            let signed = SignedHeaderSet::parse_and_enforce_with("host;x-amz-cf-id;x-amz-date", &map, None, rules);
            assert!(signed.expect("named").contains(&CLOUDFRONT_ID));
        }
    }

    /// Negative — without the rule, in every reading, the same request is refused as before.
    #[test]
    fn n_without_the_rule_an_unsigned_x_amz_cf_id_is_refused() {
        let map = headers(&[("x-amz-date", "d"), ("x-amz-cf-id", "abc")]);
        for (header_auth, legacy_list) in [(false, false), (true, false), (false, true), (true, true)] {
            let rules = SignedHeaderRules {
                header_auth,
                legacy_list,
                ..SignedHeaderRules::default()
            };
            assert_eq!(
                SignedHeaderSet::parse_and_enforce_with("host;x-amz-date", &map, None, rules),
                Err(AuthError::SignatureDoesNotMatch)
            );
        }
        assert_eq!(
            SignedHeaderSet::parse_and_enforce("host;x-amz-date", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
        assert_eq!(
            SignedHeaderSet::parse_and_enforce_header("host;x-amz-date", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
        assert_eq!(
            SignedHeaderSet::parse_and_enforce_as_legacy_rustfs("host;x-amz-date", &map, None),
            Err(AuthError::SignatureDoesNotMatch)
        );
    }

    /// Negative — the rule covers exactly one name: lookalikes and neighbours stay refused.
    #[test]
    fn n_the_cloudfront_rule_covers_no_other_header() {
        for other in [
            "x-amz-tagging",
            "x-amz-cf-idx",
            "x-amz-cf",
            "x-amz-cf-id-2",
            "x-amz-copy-source",
        ] {
            let map = headers(&[("x-amz-date", "d"), (other, "v")]);
            for (header_auth, legacy_list) in [(false, false), (true, true)] {
                assert_eq!(
                    SignedHeaderSet::parse_and_enforce_with(
                        "host;x-amz-date",
                        &map,
                        None,
                        cloudfront_rules(header_auth, legacy_list)
                    ),
                    Err(AuthError::SignatureDoesNotMatch),
                    "{other}"
                );
            }
        }
        // Beside an allowed `x-amz-cf-id`, another unsigned header still refuses the request.
        let map = headers(&[("x-amz-date", "d"), ("x-amz-cf-id", "a"), ("x-amz-tagging", "k=v")]);
        assert_eq!(
            SignedHeaderSet::parse_and_enforce_with("host;x-amz-date", &map, None, cloudfront_rules(false, false)),
            Err(AuthError::SignatureDoesNotMatch)
        );
    }

    /// Negative — the rule relaxes only coverage of what was sent: a named header must be sent,
    /// and `x-amz-content-sha256` still needs header authentication to stay unlisted.
    #[test]
    fn n_the_cloudfront_rule_relaxes_nothing_else() {
        let map = headers(&[("x-amz-date", "d")]);
        assert_eq!(
            SignedHeaderSet::parse_and_enforce_with("host;x-amz-cf-id;x-amz-date", &map, None, cloudfront_rules(false, false)),
            Err(AuthError::SignatureDoesNotMatch)
        );
        let map = headers(&[("x-amz-date", "d"), ("x-amz-content-sha256", "UNSIGNED-PAYLOAD")]);
        assert_eq!(
            SignedHeaderSet::parse_and_enforce_with("host;x-amz-date", &map, None, cloudfront_rules(false, false)),
            Err(AuthError::SignatureDoesNotMatch)
        );
        assert!(SignedHeaderSet::parse_and_enforce_with("host;x-amz-date", &map, None, cloudfront_rules(true, false)).is_ok());
    }
}
