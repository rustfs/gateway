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

//! What an encoder produces, and the two rules every encoder is held to afterwards.
//!
//! Responsible for: [`EncodedResponse`] and [`ResponseBody`], the RFC 9110 body invariants, and
//! the `response-*` override table.
//! NOT responsible for: writing any header an operation declares — that is the generated encoder,
//! from IR data.
//! Upstream: `http`, `rustfs-gateway-stream`. Downstream: every generated codec, and the facade
//! that puts the result on a socket.
//!
//! # Why the two rules live here and not in the generated code
//!
//! "A `HEAD` response has no body" and "a `304` has no body" are properties of HTTP, not of any
//! operation. Generating them per operation would produce seventy-three copies of one rule and
//! seventy-three chances to write it once as `!=`. [`EncodedResponse::enforce_http_invariants`] is
//! the single copy, applied to every encoder's output by the same generated line.
//!
//! # Why the decision is a function and the enforcement is not
//!
//! [`EncodedResponse`] is what an *encoder* produced, and a refusal never reaches an encoder — it
//! is rendered straight into an `http::Response` by the facade. So this type cannot be the only
//! place the rule runs, and a second copy of the rule written against the facade's response type
//! is exactly the drift the paragraph above is about. [`body_allowance`] is therefore the decision
//! on its own, over a method and a status and nothing else; both call sites enforce the same
//! answer over their own response type, and neither can disagree about what the answer is.

use std::borrow::Cow;

use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use rustfs_gateway_http::encode_metadata_value;
use rustfs_gateway_stream::ByteStream;

use crate::codec::error::CodecError;
use crate::codec::view::MetaView;

// HeaderName copies dynamic names. Assemble short names on the stack so that
// assembling the prefix and suffix does not allocate a second copy.
fn prefixed_name<'a>(prefix: &str, suffix: &str, scratch: &'a mut [u8]) -> Cow<'a, [u8]> {
    let Some(name) = scratch.get_mut(..prefix.len().saturating_add(suffix.len())) else {
        return Cow::Owned([prefix.as_bytes(), suffix.as_bytes()].concat());
    };
    let (head, tail) = name.split_at_mut(prefix.len());
    head.copy_from_slice(prefix.as_bytes());
    tail.copy_from_slice(suffix.as_bytes());
    Cow::Borrowed(name)
}

/// What an encoder produced, before it reaches a transport.
#[derive(Debug)]
pub struct EncodedResponse {
    /// The status line.
    pub status: StatusCode,
    /// The response headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: ResponseBody,
}

/// The three shapes a response body can take.
#[derive(Debug, Default)]
pub enum ResponseBody {
    /// No body at all.
    #[default]
    Empty,
    /// A complete document, already serialised.
    Complete(Vec<u8>),
    /// The operation's own streaming payload.
    Stream(ByteStream),
}

impl ResponseBody {
    /// Whether the body carries no bytes at all.
    ///
    /// A stream is never "empty" here even when it will produce nothing: its length is not a fact
    /// this layer has.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Complete(bytes) => bytes.is_empty(),
            Self::Stream(_) => false,
        }
    }
}

impl EncodedResponse {
    /// An empty response with a status.
    #[must_use]
    pub fn of(status: u16) -> Self {
        Self {
            status: StatusCode::from_u16(status).unwrap_or(StatusCode::OK),
            headers: HeaderMap::new(),
            body: ResponseBody::Empty,
        }
    }

    /// Sets a header, ignoring a value the HTTP grammar cannot carry.
    ///
    /// Ignoring rather than failing: a value that will not fit in a header field is a value the
    /// storage layer accepted and this layer cannot express, and dropping the header is what AWS
    /// does. The one class this must never silently drop is user metadata, which
    /// `rustfs-gateway-http`'s acceptance rules have already constrained on the way in.
    pub fn set_header(&mut self, name: &'static str, value: &str) {
        let Some(name) = static_header_name(name).or_else(|| HeaderName::from_bytes(name.as_bytes()).ok()) else {
            return;
        };
        let Some(value) = static_header_value(value).or_else(|| HeaderValue::from_str(value).ok()) else {
            return;
        };
        // Object reads can start with Last-Modified when Accept-Ranges is absent.
        // Leave room for the other object headers, Date, Server and request IDs.
        if self.headers.capacity() == 0
            && (name == http::header::ACCEPT_RANGES
                || (name == http::header::LAST_MODIFIED && matches!(self.status, StatusCode::OK | StatusCode::PARTIAL_CONTENT)))
        {
            self.headers.reserve(10);
        }
        self.headers.insert(name, value);
    }

    /// Appends a header value without replacing existing values under `name`, ignoring a value
    /// the HTTP grammar cannot carry.
    ///
    /// Used for multi-valued response headers such as `Set-Cookie`, where overwriting via
    /// [`Self::set_header`] would drop earlier values.
    pub fn append_header(&mut self, name: &'static str, value: &str) {
        let Some(name) = static_header_name(name).or_else(|| HeaderName::from_bytes(name.as_bytes()).ok()) else {
            return;
        };
        let Some(value) = static_header_value(value).or_else(|| HeaderValue::from_str(value).ok()) else {
            return;
        };
        self.headers.append(name, value);
    }

    /// Sets a header whose name is only known at run time — the `x-amz-meta-*` family.
    pub fn set_prefixed_header(&mut self, prefix: &str, suffix: &str, value: &str) {
        let mut scratch = [0_u8; 256];
        let name = prefixed_name(prefix, suffix, &mut scratch);
        let Ok(name) = HeaderName::from_bytes(&name) else {
            return;
        };
        let rendered = if prefix == rustfs_gateway_http::METADATA_PREFIX {
            let Ok(rendered) = encode_metadata_value(value) else {
                return;
            };
            rendered
        } else {
            Cow::Borrowed(value)
        };
        let value = match rendered {
            Cow::Borrowed(text) => HeaderValue::from_str(text),
            Cow::Owned(text) => HeaderValue::try_from(text),
        };
        let Ok(value) = value else {
            return;
        };
        self.headers.insert(name, value);
    }

    /// Applies the operation's `response-*` overrides to successful responses after header encoding.
    ///
    /// Non-success responses retain their own headers, including stored cache facts on a `304`.
    /// The table is IR data the generated encoder passes in, not a list written here: an operation
    /// that has no override parameters passes an empty table and this is a no-op. Applying it as a
    /// final pass rather than inside each field's binding is what makes "the override wins"
    /// true by construction instead of true by field ordering.
    /// The value it writes is the one [`override_header_value`] accepts, and a request carrying any
    /// other value was refused by [`crate::codec::value::verify_response_overrides`] before a
    /// handler ran — so the skip below is unreachable through a decoded request rather than a
    /// second, quieter policy about the same bytes.
    pub fn apply_response_overrides(&mut self, request: &MetaView<'_>, table: &[ResponseOverride]) {
        if !self.status.is_success() {
            return;
        }
        for entry in table {
            let Some(value) = request.query(entry.query).ok().flatten() else {
                continue;
            };
            let Ok(name) = HeaderName::from_bytes(entry.header.as_bytes()) else {
                continue;
            };
            let Some(value) = override_header_value(value.as_ref()) else {
                continue;
            };
            self.headers.insert(name, value);
        }
    }

    /// Applies the RFC 9110 body invariants, and is the last thing every encoder does.
    ///
    /// The decisions are [`response_body_allowed`] and [`response_framing_allowed`]; this method is
    /// the half that knows how to drop a body and a header off *this* type. The facade applies the
    /// same decisions to a refusal, which never reaches an encoder and therefore never reaches here.
    pub fn enforce_http_invariants(&mut self, method: &Method) {
        if !response_body_allowed(method, self.status) {
            self.body = ResponseBody::Empty;
        }
        if self.status == StatusCode::RESET_CONTENT {
            self.headers.remove(http::header::TRANSFER_ENCODING);
            self.headers
                .insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        } else if !response_framing_allowed(method, self.status) {
            self.headers.remove(http::header::CONTENT_LENGTH);
            self.headers.remove(http::header::TRANSFER_ENCODING);
        }
    }
}

/// What RFC 9110 lets a response carry, given the method it answers and the status it goes out with.
///
/// Four answers: full content, `HEAD` metadata without bytes, zero-length framing (`205`), and
/// framing-free bodyless statuses (`1xx`, `204`, `304`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BodyAllowance {
    /// Content, and the framing headers that describe it.
    Content,
    /// No content — and `Content-Length` still reporting the length a `GET` would have sent.
    ///
    /// RFC 9110 §9.3.2. The number is not a lie and must not be rewritten to `0`: it is the answer
    /// a `HEAD` was asking for, and a client that reads `0` concludes the object is empty. Dropping
    /// the *bytes* is the rule; reporting zero of them is a different bug.
    HeadOfContent,
    /// No content, `Content-Length: 0`, and no `Transfer-Encoding` — `205 Reset Content`
    /// (RFC 9110 §15.3.6).
    ZeroLength,
    /// No content, and no framing header describing one — `1xx`, `204`, `304`.
    Bodyless,
}

fn static_header_name(name: &'static str) -> Option<HeaderName> {
    use http::header;
    Some(match name {
        "accept-ranges" => header::ACCEPT_RANGES,
        "cache-control" => header::CACHE_CONTROL,
        "content-disposition" => header::CONTENT_DISPOSITION,
        "content-encoding" => header::CONTENT_ENCODING,
        "content-language" => header::CONTENT_LANGUAGE,
        "content-length" => header::CONTENT_LENGTH,
        "content-range" => header::CONTENT_RANGE,
        "content-type" => header::CONTENT_TYPE,
        "etag" => header::ETAG,
        "expires" => header::EXPIRES,
        "last-modified" => header::LAST_MODIFIED,
        "location" => header::LOCATION,
        "set-cookie" => header::SET_COOKIE,
        "vary" => header::VARY,
        "x-amz-version-id" => HeaderName::from_static("x-amz-version-id"),
        "x-amz-delete-marker" => HeaderName::from_static("x-amz-delete-marker"),
        "x-amz-expiration" => HeaderName::from_static("x-amz-expiration"),
        "x-amz-restore" => HeaderName::from_static("x-amz-restore"),
        "x-amz-server-side-encryption" => HeaderName::from_static("x-amz-server-side-encryption"),
        "x-amz-server-side-encryption-aws-kms-key-id" => HeaderName::from_static("x-amz-server-side-encryption-aws-kms-key-id"),
        "x-amz-server-side-encryption-bucket-key-enabled" => {
            HeaderName::from_static("x-amz-server-side-encryption-bucket-key-enabled")
        }
        "x-amz-server-side-encryption-customer-algorithm" => {
            HeaderName::from_static("x-amz-server-side-encryption-customer-algorithm")
        }
        "x-amz-server-side-encryption-customer-key-md5" => {
            HeaderName::from_static("x-amz-server-side-encryption-customer-key-md5")
        }
        "x-amz-request-charged" => HeaderName::from_static("x-amz-request-charged"),
        "x-amz-replication-status" => HeaderName::from_static("x-amz-replication-status"),
        "x-amz-storage-class" => HeaderName::from_static("x-amz-storage-class"),
        "x-amz-tagging-count" => HeaderName::from_static("x-amz-tagging-count"),
        "x-amz-mp-parts-count" => HeaderName::from_static("x-amz-mp-parts-count"),
        "x-amz-object-lock-mode" => HeaderName::from_static("x-amz-object-lock-mode"),
        "x-amz-object-lock-retain-until-date" => HeaderName::from_static("x-amz-object-lock-retain-until-date"),
        "x-amz-object-lock-legal-hold" => HeaderName::from_static("x-amz-object-lock-legal-hold"),
        "x-amz-website-redirect-location" => HeaderName::from_static("x-amz-website-redirect-location"),
        "x-amz-checksum-crc32" => HeaderName::from_static("x-amz-checksum-crc32"),
        "x-amz-checksum-crc32c" => HeaderName::from_static("x-amz-checksum-crc32c"),
        "x-amz-checksum-crc64nvme" => HeaderName::from_static("x-amz-checksum-crc64nvme"),
        "x-amz-checksum-sha1" => HeaderName::from_static("x-amz-checksum-sha1"),
        "x-amz-checksum-sha256" => HeaderName::from_static("x-amz-checksum-sha256"),
        "x-amz-checksum-type" => HeaderName::from_static("x-amz-checksum-type"),
        "x-amz-missing-meta" => HeaderName::from_static("x-amz-missing-meta"),
        _ => return None,
    })
}

fn static_header_value(value: &str) -> Option<HeaderValue> {
    Some(match value {
        "binary/octet-stream" => HeaderValue::from_static("binary/octet-stream"),
        "application/octet-stream" => HeaderValue::from_static("application/octet-stream"),
        "application/xml" => HeaderValue::from_static("application/xml"),
        "application/json" => HeaderValue::from_static("application/json"),
        "bytes" => HeaderValue::from_static("bytes"),
        "AES256" => HeaderValue::from_static("AES256"),
        "aws:kms" => HeaderValue::from_static("aws:kms"),
        "true" => HeaderValue::from_static("true"),
        "false" => HeaderValue::from_static("false"),
        "0" => HeaderValue::from_static("0"),
        _ => return None,
    })
}

/// The one decision behind both body invariants.
///
/// A function of the method and the status alone, so that the success path and the refusal path can
/// each enforce it over their own response type without either holding a second copy of the rule.
/// The status is checked first: RFC 9110 §9.3.2 states the `HEAD` rule with no status exception, so
/// the two overlap on a `304` answered to a `HEAD` and the stricter answer is the right one there.
#[must_use]
pub fn body_allowance(method: &Method, status: StatusCode) -> BodyAllowance {
    if status == StatusCode::RESET_CONTENT {
        return BodyAllowance::ZeroLength;
    }
    match (response_body_allowed(method, status), response_framing_allowed(method, status)) {
        (true, _) => BodyAllowance::Content,
        (false, true) => BodyAllowance::HeadOfContent,
        (false, false) => BodyAllowance::Bodyless,
    }
}

/// Whether a response may carry content bytes after the final invariant pass.
#[must_use]
pub fn response_body_allowed(method: &Method, status: StatusCode) -> bool {
    let code = status.as_u16();
    if code == 304 {
        return matches!(
            crate::contracts::NOT_MODIFIED_BODY_POLICY,
            crate::contracts::NotModifiedBodyPolicy::Preserve
        );
    }
    if status.is_informational() || code == 204 || code == 205 {
        return false;
    }
    method != Method::HEAD || !crate::contracts::suppress_head_body()
}

/// Whether a response may carry `Content-Length` or `Transfer-Encoding` after the final invariant pass.
#[must_use]
pub fn response_framing_allowed(_method: &Method, status: StatusCode) -> bool {
    let code = status.as_u16();
    if code == 304 {
        return matches!(
            crate::contracts::NOT_MODIFIED_FRAMING_POLICY,
            crate::contracts::NotModifiedFramingPolicy::Preserve
        );
    }
    !(status.is_informational() || code == 204)
}

/// One `response-<x>` query parameter and the response header it overwrites.
///
/// The triple is IR data: the query key is the input field's wire name, the header is that name
/// with the `response-` prefix removed, and the member is the model member the field binds.
/// Nothing here decides which parameters exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseOverride {
    /// The query parameter, as it appears on the wire.
    pub query: &'static str,
    /// The response header it overwrites, lowercase.
    pub header: &'static str,
    /// The model member the parameter binds, for the refusal to name.
    pub member: &'static str,
}

impl ResponseOverride {
    /// One entry of the table.
    #[must_use]
    pub const fn new(query: &'static str, header: &'static str, member: &'static str) -> Self {
        Self { query, header, member }
    }
}

/// The one reading of "this value fits in a response header", shared by the refusal and the write.
///
/// The value comes from the request — a `response-*` parameter is client input that ends up in the
/// response head — so a CR or an LF in it is an attempt to terminate the header block early and
/// append headers, or a whole second response, of the caller's choosing. What the grammar excludes
/// is wider than that pair (`HeaderValue` refuses every C0 control except tab, and DEL) and the
/// whole class is refused, because a decoder that forwarded a NUL would only have moved the
/// question to whatever parses the response next.
///
/// Returning the parsed value rather than a `bool` is what keeps the two halves from drifting:
/// the decoder refuses a request exactly when this answers `None`, and the encoder writes exactly
/// what it answers, so there is no second predicate that could disagree with this one.
///
/// Not a `HeaderName` question: the name is a compile-time constant from the IR and never a value
/// the request chose.
#[must_use]
pub fn override_header_value(value: &str) -> Option<HeaderValue> {
    // Preserve UTF-8 as opaque header bytes while still validating the field value.
    HeaderValue::from_bytes(value.as_bytes()).ok()
}

/// Turns a status the IR carries into an [`http::StatusCode`].
///
/// # Errors
///
/// [`CodecError::internal`] for a number outside the status range. The IR cannot express one, so
/// reaching this is a generator defect rather than anything a caller did.
pub fn status_code(status: u16) -> Result<StatusCode, CodecError> {
    StatusCode::from_u16(status).map_err(|_| CodecError::internal("the operation declares a status that is not an HTTP status"))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn prefixed_header_names_use_scratch_through_the_last_byte() {
        let mut scratch = [0_u8; 12];
        for suffix in ["", "abcd", "123456789", "1234567890"] {
            let name = prefixed_name("x-a", suffix, &mut scratch);
            assert_eq!(name.as_ref(), format!("x-a{suffix}").as_bytes());
            assert_eq!(matches!(name, Cow::Borrowed(_)), suffix.len() <= 9);
        }
    }

    #[test]
    fn prefixed_headers_keep_the_original_name_and_value_rules() {
        let prefix = rustfs_gateway_http::METADATA_PREFIX;
        let mut response = EncodedResponse::of(200);
        response.set_prefixed_header(prefix, "Batch", "original");
        response.set_prefixed_header(prefix, "batch", "price \u{20ac}");
        let suffix = "Long".repeat(80);
        response.set_prefixed_header(prefix, &suffix, "plain");
        response.set_prefixed_header("x-extra-", "tag", "=?literal");
        response.set_prefixed_header("x-extra-", "Bad Key", "invalid");
        response.set_prefixed_header("x-extra-", "tag", "invalid\r\n");
        let encoded = encode_metadata_value("price \u{20ac}").expect("valid metadata");
        assert_eq!(response.headers.len(), 3);
        assert_eq!(response.headers.get("x-amz-meta-batch").expect("folded key"), encoded.as_ref());
        assert_eq!(response.headers.get(format!("{prefix}{suffix}")).expect("long name"), "plain");
        assert_eq!(response.headers.get("x-extra-tag").expect("other prefix"), "=?literal");
    }

    #[test]
    fn n_reset_content_enforces_zero_content_length_and_no_body_or_transfer_encoding() {
        for method in [Method::GET, Method::HEAD, Method::PUT] {
            let mut response = EncodedResponse::of(205);
            response.body = ResponseBody::Complete(b"hello".to_vec());
            response.set_header("content-length", "5");
            response.set_header("transfer-encoding", "chunked");
            response.enforce_http_invariants(&method);
            assert!(response.body.is_empty(), "205 under {method} kept its body");
            assert_eq!(
                response
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok()),
                Some("0"),
                "205 under {method} must declare Content-Length: 0"
            );
            assert!(response.headers.get(http::header::TRANSFER_ENCODING).is_none());
            assert_eq!(body_allowance(&method, StatusCode::RESET_CONTENT), BodyAllowance::ZeroLength);
            assert!(!response_body_allowed(&method, StatusCode::RESET_CONTENT));
            assert!(response_framing_allowed(&method, StatusCode::RESET_CONTENT));
        }

        // Control: 204, 100, and 304 still strip framing headers.
        for status in [StatusCode::CONTINUE, StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
            let mut response = EncodedResponse::of(status.as_u16());
            response.body = ResponseBody::Complete(b"hello".to_vec());
            response.set_header("content-length", "5");
            response.enforce_http_invariants(&Method::GET);
            assert!(response.body.is_empty());
            assert!(response.headers.get(http::header::CONTENT_LENGTH).is_none());
            assert_eq!(body_allowance(&Method::GET, status), BodyAllowance::Bodyless);
        }
    }

    #[test]
    fn static_response_header_tables_match_dynamic_parsers_verbatim() {
        for name in [
            "accept-ranges",
            "cache-control",
            "content-disposition",
            "content-encoding",
            "content-language",
            "content-length",
            "content-range",
            "content-type",
            "etag",
            "expires",
            "last-modified",
            "location",
            "set-cookie",
            "vary",
            "x-amz-version-id",
            "x-amz-delete-marker",
            "x-amz-expiration",
            "x-amz-restore",
            "x-amz-server-side-encryption",
            "x-amz-server-side-encryption-aws-kms-key-id",
            "x-amz-server-side-encryption-bucket-key-enabled",
            "x-amz-server-side-encryption-customer-algorithm",
            "x-amz-server-side-encryption-customer-key-md5",
            "x-amz-request-charged",
            "x-amz-replication-status",
            "x-amz-storage-class",
            "x-amz-tagging-count",
            "x-amz-mp-parts-count",
            "x-amz-object-lock-mode",
            "x-amz-object-lock-retain-until-date",
            "x-amz-object-lock-legal-hold",
            "x-amz-website-redirect-location",
            "x-amz-checksum-crc32",
            "x-amz-checksum-crc32c",
            "x-amz-checksum-crc64nvme",
            "x-amz-checksum-sha1",
            "x-amz-checksum-sha256",
            "x-amz-checksum-type",
            "x-amz-missing-meta",
        ] {
            let expected = HeaderName::from_bytes(name.as_bytes()).expect("valid header name");
            assert_eq!(static_header_name(name), Some(expected), "drift on {name}");
        }
        assert_eq!(static_header_name("x-amz-unlisted"), None);

        for value in [
            "binary/octet-stream",
            "application/octet-stream",
            "application/xml",
            "application/json",
            "bytes",
            "AES256",
            "aws:kms",
            "true",
            "false",
            "0",
        ] {
            let expected = HeaderValue::from_str(value).expect("valid header value");
            assert_eq!(static_header_value(value), Some(expected), "drift on {value}");
        }
        assert_eq!(static_header_value("custom-value"), None);
    }

    #[test]
    fn object_read_headers_fit_the_first_allocation() {
        let mut response = EncodedResponse::of(200);
        response.set_header("accept-ranges", "bytes");
        let first = response.headers.capacity();
        for (name, value) in [
            ("content-length", "4096"),
            ("content-type", "application/octet-stream"),
            ("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT"),
            ("etag", "\"example\""),
            ("server", "RustFS"),
            ("date", "Wed, 01 Jan 2025 00:00:00 GMT"),
            ("x-amz-request-id", "id"),
            ("x-amz-id-2", "extended"),
            ("x-request-id", "id"),
        ] {
            response.set_header(name, value);
        }
        assert_eq!(response.headers.len(), 10);
        assert_eq!(response.headers.capacity(), first);
    }

    #[test]
    fn object_headers_fit_the_first_allocation_without_accept_ranges() {
        use crate::codec::tests::accepted;
        use crate::codec::{MetaView, OperationCodec};
        use crate::route::TargetKind;
        use rustfs_gateway_types::{ETag, Timestamp, dto};

        for (method, status) in [("GET", 200), ("HEAD", 200), ("GET", 206), ("HEAD", 206)] {
            let request = accepted(method, "/photos/key", &[]);
            let view = MetaView::of(&request, TargetKind::Object).expect("view");
            let tag = ETag::new("d41d8cd98f00b204e9800998ecf8427e").expect("tag");
            let mut response = if method == "GET" {
                dto::GetObject::encode(
                    dto::GetObjectOutput {
                        content_length: Some(65_536),
                        content_type: Some("application/octet-stream".to_owned()),
                        e_tag: Some(tag),
                        last_modified: Some(Timestamp::from_secs(1_767_225_600)),
                        ..Default::default()
                    },
                    &view,
                    status,
                )
            } else {
                dto::HeadObject::encode(
                    dto::HeadObjectOutput {
                        content_length: Some(65_536),
                        content_type: Some("application/octet-stream".to_owned()),
                        e_tag: Some(tag),
                        last_modified: Some(Timestamp::from_secs(1_767_225_600)),
                        ..Default::default()
                    },
                    &view,
                    status,
                )
            }
            .expect("object");
            assert_eq!(response.status.as_u16(), status, "{method}");
            let first = response.headers.capacity();
            assert_eq!(response.headers.len(), 4);
            for (name, value) in [
                ("server", "RustFS"),
                ("date", "Wed, 01 Jan 2025 00:00:00 GMT"),
                ("x-amz-request-id", "id"),
                ("x-amz-id-2", "extended"),
            ] {
                response.set_header(name, value);
            }
            assert_eq!(response.headers.capacity(), first, "{method} {status}");
        }
    }

    #[test]
    fn empty_and_small_responses_keep_the_default_capacity() {
        let mut response = EncodedResponse::of(200);
        let mut ordinary = http::HeaderMap::new();
        assert_eq!(response.headers.capacity(), ordinary.capacity());
        response.set_header("content-type", "application/xml");
        ordinary.insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/xml"));
        assert_eq!(response.headers.capacity(), ordinary.capacity());

        let mut not_modified = EncodedResponse::of(304);
        not_modified.set_header("last-modified", "Wed, 01 Jan 2025 00:00:00 GMT");
        assert_eq!(not_modified.headers.capacity(), ordinary.capacity());
    }

    #[test]
    fn append_header_preserves_multiple_values_in_order() {
        let mut response = EncodedResponse::of(200);
        response.append_header("set-cookie", "a=1");
        response.append_header("set-cookie", "b=2");
        let values: Vec<_> = response
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(values, vec!["a=1", "b=2"]);
    }
}
