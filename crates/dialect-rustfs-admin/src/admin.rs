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

//! The shapes every RustFS admin operation shares.
//!
//! Responsible for: [`AdminResponse`], what every handler answers; [`spec`] and [`floor`], which
//! every operation is built from, and the narrower floors a ruling picks instead ([`listing_floor`]
//! for the metadata listings); the body decoders and the one response encoder the generated
//! codecs call; [`AdminOperation`] with [`OperationFold`], which let a deployment walk every
//! claimed operation without naming each one; and [`ExtensionOperation`] with [`ExtensionFold`],
//! the same for the S3-shaped extension operations (rustfs/backlog#2753).
//! NOT responsible for: any one route (the generated [`crate::ops`]), the claims and the overlay
//! ([`crate::dialect`]), or what RustFS does in a handler.
//! Upstream: `rustfs-gateway-core`'s operation, codec and dialect types. Downstream: every
//! generated operation, [`crate::dialect`], and a deployment's handlers.
//!
//! # Why one response type
//!
//! RustFS's admin handlers answer JSON, a binary download or a live stream, and the gateway
//! interprets none of it: an admin body is opaque to the protocol. One type with a content type,
//! further headers and a complete or streamed body covers every route, and lets one generic
//! handler serve all of them.

use core::fmt;

use bytes::Bytes;
use rustfs_gateway_core::codec::{CodecError, EncodedResponse, OperationCodec, RequestBody, ResponseBody};
use rustfs_gateway_core::dialect::{BucketParam, ClaimedRow, DialectRoute};
use rustfs_gateway_core::op::{AuthRequirement, Operation};
use rustfs_gateway_core::registry::{HandlerDeadlineClass, OperationSpec};
use rustfs_gateway_core::route::ShadowingDecl;
use rustfs_gateway_sig::{OperationFloor, QueryBearerClaim, SigService};
use rustfs_gateway_stream::ByteStream;

/// The content type of a JSON answer.
pub const JSON: &str = "application/json";

/// Headers an [`AdminResponse`] may not set: the server frames the message, and the content type
/// has its own field.
const RESERVED_HEADERS: &[&str] = &["connection", "content-length", "content-type", "transfer-encoding"];

/// An admin answer's body.
pub enum AdminBody {
    /// The whole body, already produced.
    Complete(Vec<u8>),
    /// A live producer, for the routes RustFS streams (`log`, `trace`, `metrics`, `inspect/archive`).
    Stream(ByteStream),
}

/// What an admin handler answers: a content type, any further headers, and the body.
///
/// The status is the operation's success status. A handler that must refuse returns a
/// `HandlerError` instead, which the facade renders like every other error.
pub struct AdminResponse {
    content_type: &'static str,
    headers: Vec<(&'static str, String)>,
    body: AdminBody,
}

impl AdminResponse {
    /// A JSON document.
    #[must_use]
    pub fn json(bytes: impl Into<Vec<u8>>) -> Self {
        Self::bytes(JSON, bytes)
    }

    /// A complete body of `content_type`.
    #[must_use]
    pub fn bytes(content_type: &'static str, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            content_type,
            headers: Vec::new(),
            body: AdminBody::Complete(bytes.into()),
        }
    }

    /// A streamed body of `content_type`.
    #[must_use]
    pub fn stream(content_type: &'static str, stream: ByteStream) -> Self {
        Self {
            content_type,
            headers: Vec::new(),
            body: AdminBody::Stream(stream),
        }
    }

    /// No body and no content type.
    #[must_use]
    pub fn empty() -> Self {
        Self::bytes("", Vec::new())
    }

    /// Adds a header, such as `content-disposition` on a download. A framing header or the
    /// content type is ignored when the response is encoded, and so is a value HTTP cannot carry.
    #[must_use]
    pub fn with_header(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// The content type, empty for none.
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        self.content_type
    }

    /// The further headers, in the order they were added.
    #[must_use]
    pub fn headers(&self) -> &[(&'static str, String)] {
        &self.headers
    }

    /// The body.
    #[must_use]
    pub const fn body(&self) -> &AdminBody {
        &self.body
    }
}

impl fmt::Debug for AdminResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let body = match &self.body {
            AdminBody::Complete(bytes) => format!("{} bytes", bytes.len()),
            AdminBody::Stream(_) => "a stream".to_owned(),
        };
        f.debug_struct("AdminResponse")
            .field("content_type", &self.content_type)
            .field("headers", &self.headers.iter().map(|(name, _)| *name).collect::<Vec<_>>())
            .field("body", &body)
            .finish()
    }
}

/// Encodes an [`AdminResponse`] at `status`. Every generated codec's `encode` is this.
///
/// # Errors
///
/// None today; the signature is the codec's.
pub fn encode(output: AdminResponse, status: u16) -> Result<EncodedResponse, CodecError> {
    let mut encoded = EncodedResponse::of(status);
    if !output.content_type.is_empty() {
        encoded.set_header("content-type", output.content_type);
    }
    for (name, value) in output.headers {
        if !RESERVED_HEADERS.iter().any(|reserved| reserved.eq_ignore_ascii_case(name)) {
            encoded.append_header(name, &value);
        }
    }
    encoded.body = match output.body {
        AdminBody::Complete(bytes) if bytes.is_empty() => ResponseBody::Empty,
        AdminBody::Complete(bytes) => ResponseBody::Complete(bytes),
        AdminBody::Stream(stream) => ResponseBody::Stream(stream),
    };
    Ok(encoded)
}

/// The body RustFS buffers, as it arrived: an opaque JSON or binary document the handler parses.
///
/// # Errors
///
/// [`CodecError`] when the pipeline handed over something other than a buffered body.
pub fn buffered(body: RequestBody) -> Result<Bytes, CodecError> {
    body.into_buffered()
}

/// Reject a request document on a bodyless operation before calling the handler.
///
/// # Errors
///
/// Reject any bytes, including whitespace, or a body the pipeline did not buffer.
pub fn require_empty(body: RequestBody) -> Result<(), CodecError> {
    if buffered(body)?.is_empty() {
        Ok(())
    } else {
        Err(CodecError::invalid_request("This operation accepts no request body"))
    }
}

/// The body RustFS streams, as a live producer; an absent body is an empty stream.
///
/// # Errors
///
/// [`CodecError`] for a browser form, which no admin route accepts.
pub fn streamed(body: RequestBody) -> Result<ByteStream, CodecError> {
    match body {
        RequestBody::Stream(stream) => Ok(stream),
        RequestBody::None => Ok(ByteStream::from_bytes(Bytes::new())),
        RequestBody::Buffered(bytes) => Ok(ByteStream::from_bytes(bytes)),
        _ => Err(CodecError::internal("an admin operation was handed a browser form")),
    }
}

/// The default admin operation specification: success `200`, no required parameter, the
/// `Standard` handler deadline, `auth`, and the caller's secret only when `caller_secret` is set
/// (ADR-0024), which a claimed row's generator sets when RustFS seals a body with it.
#[must_use]
pub const fn spec(name: &'static str, auth: AuthRequirement, caller_secret: bool) -> OperationSpec {
    spec_with_status(name, auth, caller_secret, 200)
}

pub(crate) const fn spec_with_status(
    name: &'static str,
    auth: AuthRequirement,
    caller_secret: bool,
    status: u16,
) -> OperationSpec {
    let builder = OperationSpec::builder(name, status, None)
        .handler_deadline_class(HandlerDeadlineClass::Standard)
        .required_params(&[])
        .auth(auth);
    if caller_secret {
        builder.hand_caller_secret_to_handler().build()
    } else {
        builder.build()
    }
}

/// [`spec`] handing the caller's secret over only for a request whose signature covers its body,
/// as the generator's form ruling decides for the STS form operation (rustfs/gateway#1587): the
/// form body carries every parameter the secret's comparison authorises. The chain is written out
/// whole, as `scripts/check_handler_deadline_class.sh` inventories every specification builder.
#[must_use]
pub const fn spec_over_a_signed_body(name: &'static str, auth: AuthRequirement) -> OperationSpec {
    OperationSpec::builder(name, 200, None)
        .handler_deadline_class(HandlerDeadlineClass::Standard)
        .required_params(&[])
        .auth(auth)
        .hand_caller_secret_to_handler_over_a_signed_body()
        .build()
}

/// The floor every admin operation has: privileged and header-signed only, so it is never reached
/// anonymously and never through a presigned URL (MinIO #5411 was a presigned URL edited to reach
/// an admin operation). It requires SigV4 under every policy, so a SigV2 header signature is
/// refused as RustFS refuses it on every authenticated custom route: SigV2 binds neither the
/// route's query arguments nor its payload (rustfs/gateway#1582). The same requirement refuses a
/// request admitted by a registered custom scheme (`SecurityFloor::with_custom_schemes`) on
/// every operation with this floor, whatever the deployment registered.
#[must_use]
pub const fn floor(name: &'static str) -> OperationFloor {
    OperationFloor::custom(name, SigService::S3).require_sigv4_under_every_policy()
}

/// The floor of an S3-shaped extension operation a RustFS client is shown to presign (ADR-0024
/// (f), rustfs/gateway#1576): SigV4 header-signed or presigned, never anonymous and never SigV2,
/// under every policy a deployment chooses, as RustFS's router requires. It is not privileged — a
/// privileged floor refuses every presigned URL — so the start-up
/// `SECURITY_POSTURE presigned_allowed_ops=[…]` line names it, every rule of the presigned path
/// still runs, and the authorizer still decides the request. It carries no bearer claim.
#[must_use]
pub const fn presigned_floor(name: &'static str) -> OperationFloor {
    OperationFloor::builtin_presigned(name, SigService::S3).require_sigv4_under_every_policy()
}

/// The floor of a metadata listing operation (rustfs/gateway#1588, ADR-0050): exactly the floor of
/// the standard listing operations it stands in front of, `ListObjectsV2` and
/// `ListObjectVersions` — not privileged, header-signed — so a deployment's floor admits an
/// anonymous or presigned listing here exactly where it admits one there, and the authorizer
/// decides it. RustFS's metadata route resolves a signed caller or keeps an unsigned one
/// anonymous before its bucket listing check, as its S3 listing does. It carries no bearer claim.
///
/// One difference from the standard listings' floor: SigV2 is refused under every policy, before
/// any credential lookup (ADR-0052, rustfs/gateway#1592). SigV2 does not sign `metadata`, so a
/// SigV2-presigned or captured SigV2 header-signed listing with `metadata=true` appended would
/// otherwise be served as this listing, disclosing user metadata the signer never asked for.
/// RustFS serves the SigV2 form; this is a deliberate difference. SigV4 and unsigned requests are
/// decided exactly as on the standard listings.
#[must_use]
pub const fn listing_floor(name: &'static str) -> OperationFloor {
    OperationFloor::builtin(name, SigService::S3).refuse_sigv2_under_every_policy()
}

/// The `token` query bearer claim of RustFS's minted zip-download URL (ADR-0042): one literal
/// `token` parameter, bound to the path's last raw segment less its literal `.zip`.
pub const ZIP_DOWNLOAD_TOKEN: QueryBearerClaim = QueryBearerClaim::new("token", ".zip");

/// The zip download's floor: a privileged, header-signed-only floor plus the
/// [`ZIP_DOWNLOAD_TOKEN`] claim, which admits the minted URL only through the host's installed
/// bearer verifier and never anonymously (ADR-0026 (g), ADR-0042). Unlike [`floor`] it does not
/// require SigV4 under every policy: that requirement refuses every bearer token, and the registry
/// refuses the combination. RustFS answers the minted URL before it reads any credential.
///
/// It refuses SigV2 under every policy instead, at the floor and before any credential lookup,
/// with or without a token (ADR-0052, rustfs/gateway#1592): RustFS's access check refuses SigV2
/// on this route once credentials are presented, and the bearer path reads no AWS credential.
#[must_use]
pub(crate) const fn zip_token_floor(name: &'static str) -> OperationFloor {
    rustfs_gateway_sig::__facade_internal::with_query_bearer_claim(
        rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
        OperationFloor::custom(name, SigService::S3).refuse_sigv2_under_every_policy(),
        ZIP_DOWNLOAD_TOKEN,
    )
}

/// The floor of an anonymous bootstrap operation (ADR-0026 (f), ADR-0032): SigV4 header-signed or
/// anonymous, never presigned and never SigV2. The opt-in is per operation, so the start-up
/// `SECURITY_POSTURE anonymous_reachable_ops=[…]` line names it, and the authorizer is still asked.
#[must_use]
pub const fn anonymous_floor(name: &'static str) -> OperationFloor {
    OperationFloor::custom(name, SigService::S3)
        .allow_anonymous_after_listing_in_the_posture_report()
        .refuse_sigv2_under_every_policy()
}

/// A generated admin operation: its codec answers an [`AdminResponse`], and it knows its rows.
pub trait AdminOperation: OperationCodec + Operation<Output = AdminResponse> {
    /// Its place among the dialect's claimed rows.
    const PRECEDENCE: u16;
    /// Its ADR-0024 registration group.
    const GROUP: &'static str;
    /// The bucket it is authorised on, when it has one: its `{bucket}` template parameter or a
    /// query parameter (ADR-0025 (c), ADR-0026 (e), ADR-0030). `None` for a service-level
    /// operation, which is almost every operation.
    const BUCKET: Option<BucketParam> = None;

    /// Its canonical row, then the MinIO alias RustFS serves it under, when there is one.
    fn rows() -> &'static [ClaimedRow];

    /// The later operations it stands in front of, where a literal segment of its path meets
    /// their parameter (ADR-0027). None for almost every operation.
    fn shadows() -> &'static [ShadowingDecl] {
        &[]
    }
}

/// A step over every admin operation in turn, carrying a value from one to the next: a dialect
/// builder that declares each, or a service builder that registers a handler for each.
pub trait OperationFold {
    /// What is carried from one operation to the next.
    type Carry;

    /// Takes one operation's step.
    fn step<O: AdminOperation>(&mut self, carry: Self::Carry) -> Self::Carry;
}

/// A generated S3-shaped extension operation (rustfs/backlog#2753): one of RustFS's
/// query-discriminated routes outside its path table, served as an S3-table row ahead of every
/// standard row of its method and target rather than inside a claim. Its codec answers an
/// [`AdminResponse`], and it knows its row.
pub trait ExtensionOperation: OperationCodec + Operation<Output = AdminResponse> {
    /// Its row in the S3 table: precedence, selector, path shape, and every overlap it declares.
    const ROUTE: DialectRoute;
}

/// A step over every extension operation in turn, carrying a value from one to the next, as
/// [`OperationFold`] does over the claimed operations.
pub trait ExtensionFold {
    /// What is carried from one operation to the next.
    type Carry;

    /// Takes one operation's step.
    fn step<O: ExtensionOperation>(&mut self, carry: Self::Carry) -> Self::Carry;
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn n_anonymous_floor_refuses_sigv2_while_preserving_anonymous_access() {
        let oidc = anonymous_floor("rustfs:GetV3OidcProviders");
        assert!(oidc.allows_anonymous(), "OIDC bootstrap routes must still admit anonymous requests");
        assert!(
            !oidc.requires_sigv4_under_every_policy(),
            "OIDC bootstrap routes must not require SigV4 (would block anonymous)"
        );
        assert!(
            oidc.refuses_sigv2_under_every_policy(),
            "OIDC bootstrap routes must refuse SigV2 under every policy"
        );
    }

    #[test]
    fn n_encode_preserves_multi_valued_headers_such_as_set_cookie() {
        let response = AdminResponse::empty()
            .with_header("set-cookie", "session=abc; Path=/; HttpOnly")
            .with_header("set-cookie", "csrf=xyz; Path=/; SameSite=Lax")
            .with_header("content-length", "999")
            .with_header("transfer-encoding", "chunked");
        let encoded = encode(response, 200).expect("encode succeeds");
        let cookies: Vec<&str> = encoded
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["session=abc; Path=/; HttpOnly", "csrf=xyz; Path=/; SameSite=Lax"]);
        assert!(encoded.headers.get("content-length").is_none());
        assert!(encoded.headers.get("transfer-encoding").is_none());
    }

    #[test]
    fn n_require_empty_accepts_empty_and_rejects_nonempty_with_generic_message() {
        assert!(require_empty(RequestBody::Buffered(Bytes::new())).is_ok());
        let error = require_empty(RequestBody::Buffered(Bytes::from_static(b"{}"))).expect_err("non-empty body rejected");
        assert_eq!(error.message(), "This operation accepts no request body");
    }
}
