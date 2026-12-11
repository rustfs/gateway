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

//! The canonical request and the string-to-sign, built byte-exactly and twice when necessary.
//!
//! Responsible for: [`UriPathCandidates`] and the two-path fallback ([`RawPathFallback`] says when
//! the second path is tried), [`CanonicalRequestSpec`] and
//! the [`CanonicalCandidates`] iterator it produces, [`CanonicalRequest`], [`StringToSign`], and
//! [`SignatureMismatchDetail`] — the intermediate results AWS echoes in a `SignatureDoesNotMatch`
//! body and that no other implementation makes visible.
//! NOT responsible for: key derivation and the HMAC itself ([`crate::derive`]), clock skew,
//! expiry and the scope cross-check (P2-04), presigned-only rules (P2-05), SigV2 (P2-06). It is a
//! pure function of the request bytes: no I/O, no clock, no store handle, nothing `async`.
//! Upstream: [`crate::host`], [`crate::query`], [`crate::signed_headers`], [`crate::parse`],
//! [`crate::mode`]. Downstream: [`crate::derive`] and P2-04's authentication stage.
//!
//! # The eight construction rules, and the defect each one answers
//!
//! | Rule | What it says | Why |
//! |---|---|---|
//! | R1 | The URI path is encoded **once**. | S3, alone among AWS services, does not double-encode it. A double pass turns `arn%3A` into `arn%253A` and no S3 client signs that (s3s#13). |
//! | R2 | Two path candidates: the decoded-then-re-encoded spelling first, the raw spelling second. | A reverse proxy or a tunnel rewrites the encoding form in flight, so the bytes the client signed are not always the bytes that arrive (s3s#589). |
//! | R3 | Header values are trimmed, and runs of whitespace collapse to one space. | Metadata containing two consecutive spaces otherwise fails verification (s3s#393). |
//! | R4 | Repeated headers join with `,`, in arrival order. | A header sent more than once has one canonical line, not several (s3s#408). |
//! | R5 | The query is rebuilt from the raw bytes; `+` is a plus. | See [`crate::query`] — the alternative produces one signature for two different URIs. |
//! | R6 | Every parameter that arrived is in the canonical query, minus `X-Amz-Signature`. | An ignored parameter is an unsigned instruction. |
//! | R7 | Headers come from the client's `SignedHeaders` allow-list, never from a deny-list. | See [`crate::signed_headers`]. |
//! | R8 | The payload line is the client's own token, reproduced verbatim. | `Base64Sha256` and `ExactSha256` carry the same digest and sign different strings (s3s#631). |
//!
//! # Why the intermediate results are types rather than locals
//!
//! Real S3 returns the canonical request and the string-to-sign inside a `SignatureDoesNotMatch`
//! body, and every SDK author has debugged against that. An implementation whose intermediates are
//! private locals cannot reproduce the behaviour and cannot be debugged from the outside at all —
//! measured on `aws-sigv4` 1.5.1, where both types are `pub(crate)`. They are public here, and
//! [`SignatureMismatchDetail`] gates whether they reach a response body, because a canonical
//! request contains header values and one of those may be an SSE-C key.

use core::fmt;

use http::Method;
use http::header::HeaderMap;
use rustfs_gateway_http::{CanonicalHeadersError, HeaderView, RawHost};

#[cfg(test)]
use http::header::HeaderName;

use crate::contracts::{SIGNATURE_CANONICAL_HOST_RAW, SIGNATURE_RAW_PATH_FALLBACK};
use rustfs_gateway_http::crypto;
use smallvec::SmallVec;

use crate::codec::{encode_hex_lower, encode_hex_lower_32};
use crate::mode::CanonicalPayloadToken;
use crate::parse::{AmzDate, CredentialScope, SCOPE_TERMINATOR};
use crate::query::{QueryExclusion, RawQuery, is_already_canonical_path, percent_decode, percent_encode};
use crate::scheme::{ALGORITHM_SIGV4, ALGORITHM_SIGV4A, SigService};
use crate::signed_headers::SignedHeaderSet;
use crate::signed_headers_legacy;
use crate::sigv4a::SigV4aCredentialScope;
use crate::verdict::AuthError;

/// Which spelling of the URI path a canonical request was built from.
///
/// Reported alongside every [`CanonicalRequest`] so that an operator can tell "the client and the
/// gateway agree" from "they agree only after undoing a proxy's re-encoding" — the second is a
/// working request and a deployment problem, and the two should not look identical in a log.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathCandidate {
    /// The path percent-decoded and re-encoded once, per segment. Tried first.
    Decoded,
    /// The path exactly as it arrived on the wire. Tried only if the first candidate failed.
    Raw,
}

/// When the wire spelling of a URI path is tried, after the decoded spelling failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RawPathFallback {
    /// Whenever the wire spelling differs from the decoded one, so a proxy that re-spells a
    /// percent-escape in transit keeps working (R2).
    #[default]
    WhenRespelled,
    /// Only when the wire path carries a byte an escape would have encoded — anything but
    /// `A-Z a-z 0-9 - _ . ~ / %` — as legacy RustFS tries it (rustfs/rustfs#2593): a path whose
    /// wire spelling differs from the decoded one only in how its escapes are spelled (`%7E` for
    /// `~`, `%3d` for `%3D`) is verified in the decoded spelling alone.
    WithUnencodedBytes,
}

impl RawPathFallback {
    /// Whether `raw`, a path's wire spelling, is tried after its decoded spelling failed.
    const fn tries(self, raw: &str) -> bool {
        match self {
            Self::WhenRespelled => true,
            Self::WithUnencodedBytes => {
                let bytes = raw.as_bytes();
                let mut index = 0;
                while index < bytes.len() {
                    if !matches!(bytes[index], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b'%')
                    {
                        return true;
                    }
                    index += 1;
                }
                false
            }
        }
    }
}

impl fmt::Display for PathCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Decoded => "decoded",
            Self::Raw => "raw",
        })
    }
}

/// The one or two URI-path spellings a request has to be verified against.
///
/// The fallback is not a workaround for a defect in this crate. Between the client and the gateway
/// there may be a reverse proxy, an ingress controller or a tunnel, and several of them re-spell
/// percent-escapes in transit — the same object key arrives encoded differently from the way it was
/// signed. Verifying only one spelling makes those deployments fail every request; verifying an
/// unbounded set of spellings would be a bypass. Two, named, in a fixed order, is the whole
/// permitted set.
///
/// When the two spellings are identical — the common case — only one candidate exists, so a
/// request never gets two chances at the same string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UriPathCandidates {
    decoded: String,
    /// Kept only when different from `decoded`; `None` means both spellings are identical.
    raw: Option<String>,
    /// When the wire spelling is tried; never when `None` ([`UriPathCandidates::double_encoded`]).
    fallback: Option<RawPathFallback>,
}

impl UriPathCandidates {
    /// Builds both spellings from the path exactly as it arrived.
    ///
    /// Pass the path component only, without query. An empty path becomes `/`, which is what a
    /// signer emits for a request against the service root.
    ///
    /// The first candidate is built per segment: the path is split on `/`, each segment is
    /// percent-decoded and re-encoded once, and the segments are rejoined. Splitting first is what
    /// keeps an encoded slash inside a key (`%2F`) from decoding into a path separator and
    /// silently restructuring the request.
    ///
    /// No normalisation happens: `/./` stays `/./` and `/a/b/../..` keeps its dot segments. S3
    /// signs the path it was given, and collapsing dot segments here would make two different
    /// requests canonicalise to one.
    ///
    /// # Errors
    ///
    /// [`AuthError::AuthorizationHeaderMalformed`] for a malformed percent escape, or for a
    /// control character in the path — a byte that could otherwise end the canonical request's
    /// line early and let a client dictate the rest of the string being signed.
    pub fn new(raw_path: &str) -> Result<Self, AuthError> {
        let raw = if raw_path.is_empty() { "/" } else { raw_path };
        if is_already_canonical_path(raw) {
            return Ok(Self {
                decoded: raw.to_owned(),
                raw: None,
                fallback: Some(RawPathFallback::default()),
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(AuthError::AuthorizationHeaderMalformed);
        }

        let mut decoded = String::with_capacity(raw.len());
        for (index, segment) in raw.split('/').enumerate() {
            if index > 0 {
                decoded.push('/');
            }
            if is_already_canonical_path(segment) {
                decoded.push_str(segment);
            } else {
                decoded.push_str(&percent_encode(&percent_decode(segment)?));
            }
        }

        let raw = (decoded != raw).then(|| raw.to_owned());
        Ok(Self {
            decoded,
            raw,
            fallback: Some(RawPathFallback::default()),
        })
    }

    /// Builds the path candidates observed in legacy RustFS (rustfs/gateway#1314, #1315).
    ///
    /// Malformed percent escapes remain literal data. Valid escapes decode once, including
    /// encoded slashes; neither dot segments nor repeated slashes are normalized. The raw
    /// fallback uses [`RawPathFallback::WithUnencodedBytes`]. This never changes the wire path,
    /// default constructor, query decoder or public signer.
    ///
    /// # Errors
    ///
    /// [`AuthError::AuthorizationHeaderMalformed`] for a literal control character.
    pub fn for_legacy_rustfs(raw_path: &str) -> Result<Self, AuthError> {
        let raw = if raw_path.is_empty() { "/" } else { raw_path };
        if is_already_canonical_path(raw) {
            return Ok(Self {
                decoded: raw.to_owned(),
                raw: None,
                fallback: Some(RawPathFallback::WithUnencodedBytes),
            });
        }
        // Allocate only if a literal percent needs escaping for the strict decoder. Keep
        // the original wire spelling separately; this must never rewrite a routed target.
        let mut escaped: Option<String> = None;
        if raw_path.as_bytes().contains(&b'%') {
            for (index, character) in raw_path.char_indices() {
                if character == '%'
                    && !raw_path
                        .as_bytes()
                        .get(index + 1..index + 3)
                        .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
                {
                    escaped.get_or_insert_with(|| raw_path[..index].to_owned()).push_str("%25");
                } else if let Some(path) = &mut escaped {
                    path.push(character);
                }
            }
        }
        let mut candidates = Self::new(escaped.as_deref().unwrap_or(raw_path))?;
        if candidates.decoded.contains("%2F") {
            candidates.decoded = candidates.decoded.replace("%2F", "/");
        }
        let original_raw = if raw_path.is_empty() { "/" } else { raw_path };
        candidates.raw = (candidates.decoded != original_raw).then(|| original_raw.to_owned());
        Ok(candidates.with_raw_fallback(RawPathFallback::WithUnencodedBytes))
    }

    /// The one canonical path generic AWS SigV4 signers compute for a service other than S3: the
    /// wire spelling encoded once more, segment by segment, so `%1F` signs as `%251F`; no second
    /// candidate is tried (rustfs/gateway#1232).
    ///
    /// Legacy RustFS verifies its Iceberg table catalog this way (rustfs/rustfs#8291), because
    /// Iceberg clients sign with botocore's generic signer. Here [`UriPathCandidates::decoded`]
    /// returns that doubly encoded spelling. Slashes stay separators and nothing is decoded or
    /// normalised; a malformed escape is data like any other byte.
    ///
    /// # Errors
    ///
    /// [`AuthError::AuthorizationHeaderMalformed`] for a control character in the path.
    pub fn double_encoded(raw_path: &str) -> Result<Self, AuthError> {
        let raw = if raw_path.is_empty() { "/" } else { raw_path };
        if is_already_canonical_path(raw) {
            return Ok(Self {
                decoded: raw.to_owned(),
                raw: None,
                fallback: None,
            });
        }
        if raw.chars().any(char::is_control) {
            return Err(AuthError::AuthorizationHeaderMalformed);
        }
        let mut encoded = String::with_capacity(raw.len().saturating_add(raw.len() / 2));
        for (index, segment) in raw.split('/').enumerate() {
            if index > 0 {
                encoded.push('/');
            }
            encoded.push_str(&percent_encode(segment.as_bytes()));
        }
        let raw = (encoded != raw).then(|| raw.to_owned());
        Ok(Self {
            decoded: encoded,
            raw,
            fallback: None,
        })
    }

    /// The canonical path candidates for `service`.
    ///
    /// [`SigService::S3Vectors`] and [`SigService::S3Tables`] follow AWS's non-S3 SigV4
    /// double-encoding rule segment by segment without a second raw candidate. S3-family services
    /// keep single-pass path canonicalisation.
    ///
    /// # Errors
    ///
    /// [`AuthError::AuthorizationHeaderMalformed`] if `raw_path` cannot be canonicalised.
    pub fn for_service(raw_path: &str, service: SigService) -> Result<Self, AuthError> {
        if matches!(service, SigService::S3Vectors | SigService::S3Tables) {
            Self::double_encoded(raw_path)
        } else {
            Self::new(raw_path)
        }
    }

    /// These candidates, with the wire spelling tried only as `fallback` says. A
    /// [`UriPathCandidates::double_encoded`] value keeps its single candidate.
    #[must_use]
    pub fn with_raw_fallback(mut self, fallback: RawPathFallback) -> Self {
        if self.fallback.is_some() {
            self.fallback = Some(fallback);
        }
        self
    }

    /// The decoded-then-re-encoded spelling, or the doubly encoded one of
    /// [`UriPathCandidates::double_encoded`]. Tried first.
    #[must_use]
    pub fn decoded(&self) -> &str {
        &self.decoded
    }

    /// The wire spelling. Tried second, and only when it differs from the first.
    #[must_use]
    pub fn raw(&self) -> &str {
        self.raw.as_deref().unwrap_or(&self.decoded)
    }

    /// Whether both spellings are the same string. Only one candidate exists then, and also
    /// whatever the spellings for a [`UriPathCandidates::double_encoded`] value.
    #[must_use]
    pub fn is_single(&self) -> bool {
        self.raw.is_none()
    }

    fn order(&self) -> SmallVec<[PathCandidate; 2]> {
        if self.is_single() || !SIGNATURE_RAW_PATH_FALLBACK || !self.fallback.is_some_and(|fallback| fallback.tries(self.raw())) {
            SmallVec::from_slice(&[PathCandidate::Decoded])
        } else {
            SmallVec::from_slice(&[PathCandidate::Decoded, PathCandidate::Raw])
        }
    }

    fn path_for(&self, candidate: PathCandidate) -> &str {
        match candidate {
            PathCandidate::Decoded => &self.decoded,
            PathCandidate::Raw => self.raw(),
        }
    }
}

/// Everything a canonical request is built from, gathered so it can be built more than once.
///
/// The host parameter is a [`RawHost`] and nothing else will do. A resolver's normalised value —
/// lowercased, default port stripped, trailing dot removed — is a different type living in a
/// different crate, so the many-to-one mistake cannot be made by passing the wrong variable; and
/// the value comes from [`crate::effective_host`], the one function that decides which host a
/// request addressed.
///
/// A plain string is not accepted either, which is what makes the constraint hold against the
/// obvious workaround:
///
/// ```compile_fail,E0308
/// use rustfs_gateway_sig::{CanonicalRequestSpec, PayloadMode, RawQuery, SignedHeaderSet, UriPathCandidates};
/// # use http::{HeaderMap, Method};
/// # let headers = HeaderMap::new();
/// # let signed = SignedHeaderSet::parse_and_enforce("host", &headers, None).expect("valid");
/// # let path = UriPathCandidates::new("/").expect("valid");
/// # let query = RawQuery::new("");
/// let _ = CanonicalRequestSpec::new(
///     &Method::GET,
///     &path,
///     &query,
///     &headers,
///     &signed,
///     "example.com", // a normalised host string: does not compile, only `&RawHost` is accepted
///     PayloadMode::Empty.canonical_payload_token(),
/// );
/// ```
pub struct CanonicalRequestSpec<'r> {
    method: &'r Method,
    paths: &'r UriPathCandidates,
    query: &'r RawQuery<'r>,
    headers: &'r HeaderMap,
    signed: &'r SignedHeaderSet,
    host: &'r RawHost,
    payload_token: CanonicalPayloadToken,
    exclusion: QueryExclusion,
    service: SigService,
}

struct CanonicalHost<'a>(&'a str);

impl fmt::Display for CanonicalHost<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if SIGNATURE_CANONICAL_HOST_RAW {
            return f.write_str(self.0);
        }
        for character in self.0.trim_end_matches('.').chars() {
            fmt::Write::write_char(f, character.to_ascii_lowercase())?;
        }
        Ok(())
    }
}

impl<'r> CanonicalRequestSpec<'r> {
    /// Gathers the inputs. Nothing is computed yet; [`CanonicalRequestSpec::candidates`] does that.
    #[must_use]
    pub fn new(
        method: &'r Method,
        paths: &'r UriPathCandidates,
        query: &'r RawQuery<'r>,
        headers: &'r HeaderMap,
        signed: &'r SignedHeaderSet,
        host: &'r RawHost,
        payload_token: CanonicalPayloadToken,
    ) -> Self {
        Self {
            method,
            paths,
            query,
            headers,
            signed,
            host,
            payload_token,
            exclusion: QueryExclusion::None,
            service: SigService::S3,
        }
    }

    /// Switches to the presigned form, in which `X-Amz-Signature` leaves the canonical query.
    ///
    /// That single parameter is the whole difference. Everything else the client put in the query
    /// stays in, which is why appending `&versionId=…` to somebody else's presigned URL fails.
    #[must_use]
    pub fn presigned(mut self) -> Self {
        self.exclusion = QueryExclusion::PresignedSignature;
        self
    }

    /// Uses the signing service's query-list policy.
    ///
    /// Only [`SigService::S3Vectors`] on its `UntagResource` route (`DELETE /tags/{+resourceArn}`)
    /// and [`SigService::S3Tables`] on its own (`DELETE /tag/{+resourceArn}`) admit repeated
    /// decoded `tagKeys` names. All their values remain signed, including
    /// duplicates; other retained query names and every other route remain unique. The default is
    /// [`RawQuery::canonical`]'s duplicate refusal. A verifier supplies the routed service after
    /// scope validation; a signer supplies its own signing scope's service. URI path candidates
    /// and signature-parameter exclusion are unchanged.
    #[must_use]
    pub const fn for_service(mut self, service: SigService) -> Self {
        self.service = service;
        self
    }

    fn write_tail(&self, canonical_query: &str, buf: &mut String) -> Result<(), AuthError> {
        buf.push('\n');
        buf.push_str(canonical_query);
        buf.push('\n');
        if self.signed.reads_verbatim() {
            // A list AWS would call malformed, read as legacy RustFS reads it (rustfs/gateway#1130).
            signed_headers_legacy::write_canonical_headers(self.signed.as_str(), self.headers, self.host.as_str(), buf)?;
            buf.push('\n');
            signed_headers_legacy::write_signed_line(self.signed.as_str(), buf);
        } else {
            HeaderView::new(self.headers)
                .write_canonical_headers_for_names(self.signed.names(), &CanonicalHost(self.host.as_str()), buf)
                .map_err(canonical_headers_error)?;
            buf.push('\n');
            buf.push_str(self.signed.as_str());
        }
        buf.push('\n');
        buf.push_str(self.payload_token.as_str());
        Ok(())
    }

    /// Visits each canonical request candidate in order, avoiding intermediate candidate storage on
    /// the common single-candidate path.
    ///
    /// # Errors
    ///
    /// The same [`AuthError`] conditions as [`Self::candidates`].
    pub fn for_each_candidate(&self, mut visit: impl FnMut(&CanonicalRequest)) -> Result<(), AuthError> {
        let order = self.paths.order();
        if let [only] = order.as_slice() {
            let canonical_query =
                self.query
                    .canonical_for_request(self.exclusion, self.service, self.method, self.paths.raw())?;
            let path = self.paths.path_for(*only);
            let mut text = String::with_capacity(
                self.method.as_str().len() + 1 + path.len() + canonical_query.len() + self.payload_token.as_str().len() + 192,
            );
            text.push_str(self.method.as_str());
            text.push('\n');
            text.push_str(path);
            self.write_tail(&canonical_query, &mut text)?;
            visit(&CanonicalRequest { text, candidate: *only });
            return Ok(());
        }
        for candidate in self.candidates()? {
            visit(&candidate);
        }
        Ok(())
    }

    /// Builds the canonical requests to try, in order.
    ///
    /// Everything except the URI-path line is computed once here, so the second candidate costs one
    /// string concatenation rather than a second full canonicalisation.
    ///
    /// # Errors
    ///
    /// [`AuthError::AuthorizationHeaderMalformed`] if the query cannot be canonicalised, or if a
    /// signed header holds bytes that are not valid UTF-8. [`AuthError::SignatureDoesNotMatch`] if
    /// a header named in the allow-list has vanished from the map between enforcement and here.
    pub fn candidates(&self) -> Result<CanonicalCandidates, AuthError> {
        let canonical_query = self
            .query
            .canonical_for_request(self.exclusion, self.service, self.method, self.paths.raw())?;
        let order = self.paths.order();
        let first_candidate = order[0];
        let first_path = self.paths.path_for(first_candidate);
        let mut first_and_tail =
            String::with_capacity(first_path.len() + canonical_query.len() + self.payload_token.as_str().len() + 192);
        first_and_tail.push_str(first_path);
        self.write_tail(&canonical_query, &mut first_and_tail)?;
        let second = order
            .get(1)
            .copied()
            .map(|candidate| (candidate, self.paths.path_for(candidate).to_owned()));

        Ok(CanonicalCandidates {
            method: self.method.clone(),
            first_candidate,
            first_path_len: first_path.len(),
            first_and_tail,
            second,
            next: 0,
        })
    }
}

fn canonical_headers_error(error: CanonicalHeadersError) -> AuthError {
    match error {
        CanonicalHeadersError::MissingSignedHeader => AuthError::SignatureDoesNotMatch,
        _ => AuthError::AuthorizationHeaderMalformed,
    }
}

/// The canonical requests to verify against, in order: decoded spelling, then raw spelling.
///
/// Iterating yields one to two [`CanonicalRequest`] values. A verifier runs the full derivation and
/// the constant-time comparison for each, and rejects only after every candidate has failed —
/// which is also why the iterator is short and closed: "try spellings until one matches" is a
/// bypass as soon as the set is open-ended.
///
/// No `Debug`, for the same reason [`CanonicalRequest`] has none: it holds the canonicalised
/// header block, and one of those header values may be an SSE-C key.
#[derive(Clone)]
pub struct CanonicalCandidates {
    method: Method,
    first_candidate: PathCandidate,
    first_path_len: usize,
    first_and_tail: String,
    second: Option<(PathCandidate, String)>,
    next: usize,
}

impl CanonicalCandidates {
    /// How many spellings will be tried. One or two.
    #[must_use]
    pub fn len(&self) -> usize {
        1 + usize::from(self.second.is_some())
    }

    /// Always `false`: there is always at least the decoded candidate.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }
}

impl Iterator for CanonicalCandidates {
    type Item = CanonicalRequest;

    fn next(&mut self) -> Option<Self::Item> {
        let (candidate, path, tail) = match self.next {
            0 => {
                self.next = 1;
                (self.first_candidate, "", self.first_and_tail.as_str())
            }
            1 => {
                let (candidate, path) = self.second.as_ref()?;
                self.next = 2;
                (*candidate, path.as_str(), &self.first_and_tail[self.first_path_len..])
            }
            _ => return None,
        };
        let mut text = String::with_capacity(self.method.as_str().len() + 1 + path.len() + tail.len());
        text.push_str(self.method.as_str());
        text.push('\n');
        text.push_str(path);
        text.push_str(tail);
        Some(CanonicalRequest { text, candidate })
    }
}

/// One canonical request, as a byte-exact string.
///
/// It has **no `Debug`, no `Display` and no `PartialEq`**, and that is not symmetry with the
/// signature types — it is the same reason. A canonical request contains the values of every
/// signed header, and one of those headers may be
/// `x-amz-server-side-encryption-customer-key`. A derived `Debug` would put a customer's
/// encryption key into any log line that formats a verification failure. Reach for
/// [`CanonicalRequest::text`] deliberately, or hand the value to [`SignatureMismatchDetail`],
/// which knows when it may be rendered.
pub struct CanonicalRequest {
    text: String,
    candidate: PathCandidate,
}

impl CanonicalRequest {
    /// The canonical request text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Which path spelling produced it.
    #[must_use]
    pub const fn path_candidate(&self) -> PathCandidate {
        self.candidate
    }

    /// Lowercase hex SHA-256 of the canonical request — the last line of the string-to-sign.
    #[must_use]
    pub fn hash_hex(&self) -> String {
        let digest: [u8; 32] = crypto::sha256(self.text.as_bytes());
        encode_hex_lower(&digest)
    }

    /// Builds the string-to-sign.
    ///
    /// The scope line comes from the **client's** [`CredentialScope`], because the client signed
    /// its own scope string and the canonical form has to reproduce it. The scope that derives the
    /// *key* is a different value and a different type — see [`crate::VerifiedScope`]. Conflating
    /// the two is what makes a signature minted for another region or another service replay here.
    #[must_use]
    pub fn string_to_sign(&self, date: &AmzDate, scope: &CredentialScope) -> StringToSign {
        self.build_string_to_sign(ALGORITHM_SIGV4, date, scope.date(), Some(scope.region()), scope.service_name())
    }

    /// Builds the four-line SigV4a string-to-sign (`AWS4-ECDSA-P256-SHA256`).
    ///
    /// Line three carries `<date>/<service>/aws4_request` without a single region; regions travel
    /// in the signed `x-amz-region-set` header or `X-Amz-Region-Set` query parameter.
    #[must_use]
    pub fn string_to_sign_v4a(&self, date: &AmzDate, scope: &SigV4aCredentialScope) -> StringToSign {
        self.build_string_to_sign(ALGORITHM_SIGV4A, date, scope.date(), None, scope.service_name())
    }

    fn build_string_to_sign(
        &self,
        algorithm: &str,
        date: &AmzDate,
        scope_date: crate::parse::ScopeDate,
        region: Option<&str>,
        service_name: &str,
    ) -> StringToSign {
        let digest: [u8; 32] = crypto::sha256(self.text.as_bytes());
        let hex = encode_hex_lower_32(&digest);
        let region_len = region.map_or(0, |r| r.len() + 1);
        let exact_len = algorithm.len()
            + date.as_str().len()
            + scope_date.as_str().len()
            + region_len
            + service_name.len()
            + SCOPE_TERMINATOR.len()
            + hex.len()
            + 5;
        let mut text = SmallVec::<[u8; 256]>::with_capacity(exact_len);
        text.extend_from_slice(algorithm.as_bytes());
        text.push(b'\n');
        text.extend_from_slice(date.as_str().as_bytes());
        text.push(b'\n');
        text.extend_from_slice(scope_date.as_str().as_bytes());
        if let Some(region) = region {
            text.push(b'/');
            text.extend_from_slice(region.as_bytes());
        }
        text.push(b'/');
        text.extend_from_slice(service_name.as_bytes());
        text.push(b'/');
        text.extend_from_slice(SCOPE_TERMINATOR.as_bytes());
        text.push(b'\n');
        text.extend_from_slice(&hex);
        StringToSign { text }
    }
}

/// The string that is actually HMAC'd.
///
/// Unlike [`CanonicalRequest`] this carries no header values — only the algorithm, the timestamp,
/// the scope and a digest — so it has a `Debug` and is safe in a diagnostic.
#[derive(Clone, PartialEq, Eq)]
pub struct StringToSign {
    text: SmallVec<[u8; 256]>,
}

impl fmt::Debug for StringToSign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StringToSign").field("text", &self.text()).finish()
    }
}

impl StringToSign {
    /// Wraps text that is already a string-to-sign.
    ///
    /// `#[cfg(test)]` and `pub(crate)`: the only legitimate producer is
    /// [`CanonicalRequest::string_to_sign`], and the one place that needs another is the crate's
    /// own fixture replaying published vectors whose scope names a service this gateway does not
    /// serve. Nothing compiled into a released binary can reach it.
    #[cfg(test)]
    pub(crate) fn from_text(text: String) -> Self {
        Self {
            text: SmallVec::from_slice(text.as_bytes()),
        }
    }

    /// The string-to-sign text.
    #[must_use]
    pub fn text(&self) -> &str {
        core::str::from_utf8(&self.text).unwrap_or("")
    }

    /// The bytes fed to the final HMAC.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.text
    }
}

/// The intermediate results of a failed verification, and the gate on showing them.
///
/// Real S3 puts `CanonicalRequest` and `StringToSign` into a `SignatureDoesNotMatch` body, and SDK
/// authors rely on it. Reproducing that is a compatibility feature, but it is also an information
/// leak — the canonical request contains signed header values, SSE-C keys among them — so it is
/// off unless a deployment turns it on.
///
/// What is *never* in here, on or off: the expected signature. "Expected versus actual" in an
/// authentication error is a signing oracle, which is why [`crate::AuthError`] has no detail
/// fields at all and why this type is handed to the response layer separately rather than being
/// carried inside the error.
///
/// It has no `Debug` and no `Display`, so the only way to render it is to ask, and asking means
/// passing the deployment's answer.
pub struct SignatureMismatchDetail {
    canonical_request: zeroize::Zeroizing<Box<[u8]>>,
    string_to_sign: zeroize::Zeroizing<Box<[u8]>>,
}

impl zeroize::ZeroizeOnDrop for SignatureMismatchDetail {}

impl SignatureMismatchDetail {
    /// Captures the two intermediates of one failed candidate into fixed, zeroized-on-drop buffers.
    #[must_use]
    pub fn new(canonical_request: &CanonicalRequest, string_to_sign: &StringToSign) -> Self {
        Self {
            canonical_request: zeroize::Zeroizing::new(Box::<[u8]>::from(canonical_request.text().as_bytes())),
            string_to_sign: zeroize::Zeroizing::new(Box::<[u8]>::from(string_to_sign.text().as_bytes())),
        }
    }

    /// The canonical request. Available for structured `debug` logging regardless of the gate.
    #[must_use]
    pub fn canonical_request(&self) -> &str {
        // Constructed exclusively from `CanonicalRequest::text()`, which is valid UTF-8.
        core::str::from_utf8(&self.canonical_request).unwrap_or("")
    }

    /// The string-to-sign. Available for structured `debug` logging regardless of the gate.
    #[must_use]
    pub fn string_to_sign(&self) -> &str {
        // Constructed exclusively from `StringToSign::text()`, which is valid UTF-8.
        core::str::from_utf8(&self.string_to_sign).unwrap_or("")
    }

    /// What may go into the HTTP response body.
    ///
    /// `None` unless `verbose` — the `verbose-signature-errors` configuration flag, which defaults
    /// to off. There is deliberately no `Default` route to the `true` case.
    #[must_use]
    pub fn for_response(&self, verbose: bool) -> Option<(&str, &str)> {
        verbose.then_some((self.canonical_request(), self.string_to_sign()))
    }
}

#[cfg(test)]
#[path = "canonical_tests.rs"]
mod tests;
