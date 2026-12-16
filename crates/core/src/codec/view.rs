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

//! What a decoder is allowed to read, and the one place a path is decoded.
//!
//! Responsible for: [`MetaView`] — the head of an accepted request, with the URI labels already
//! split and percent-decoded exactly once — and [`RequestBody`], the four shapes a body can
//! arrive in.
//! NOT responsible for: reading a body byte, accepting a request (`rustfs-gateway-http`), or
//! deciding which operation a request names (`crate::route`).
//! Upstream: `rustfs-gateway-http`'s [`WireRequest`]. Downstream: every generated codec.
//!
//! # Why the path is decoded here and nowhere else
//!
//! `RawPath` is deliberately undecoded and offers no `decode` method: a path that can be decoded
//! anywhere can be decoded twice, and a doubly decoded `%252e%252e` is a traversal no single-decode
//! check would have seen. This is the one place the single decode happens, on the way to a
//! [`rustfs_gateway_types::ObjectKey`], and the result is what every decoder reads.
//!
//! # Where the naming policy enters, and where it must not
//!
//! [`MetaView::of_with`] takes the deployment's [`NamePolicy`] and hands it to
//! `ObjectKey::materialize`, which is the workspace's single normalisation. Everything after this
//! point — governance, authorization, auditing, the codec, the backend — reads the value that came
//! out of it and is never given the path to re-parse.
//!
//! Signature canonicalisation is the one stage that must **not** see it. `rustfs-gateway-sig`
//! builds its canonical request from `WireRequest::raw_path`, the undecoded bytes, and there is no
//! conversion from an [`rustfs_gateway_types::ObjectKey`] back into one. Two different raw paths
//! that normalise to the same key must not share a signature.

use std::borrow::Cow;

use bytes::Bytes;
use http::Method;
use rustfs_gateway_http::{HeaderView, QueryView, WireRequest};
use rustfs_gateway_stream::ByteStream;
use rustfs_gateway_types::dto::PostObjectInput;
use rustfs_gateway_types::{BucketName, NamePolicy, NameRejection, ObjectKey, PathSplit};

use crate::codec::document::DocumentReading;
use crate::codec::error::CodecError;
use crate::route::TargetKind;

mod derived;
mod header_name;
mod legacy_checksums;
mod lifecycle_dates;
mod page_size;
mod retention_date;
pub use self::lifecycle_dates::LifecycleRequestDates;
pub use self::page_size::PageSizeCeiling;

/// The head of an accepted request, as a decoder sees it.
///
/// Borrows the [`WireRequest`] and owns the decoded URI labels.
#[derive(Debug)]
pub struct MetaView<'a> {
    method: &'a Method,
    headers: HeaderView<'a>,
    header_lengths: header_name::Lengths,
    query: QueryView<'a>,
    bucket: Option<BucketName>,
    key: Option<ObjectKey>,
    names: NamePolicy,
    /// Whether the assembly refuses ARN copy sources before resource derivation.
    copy_source_arns_unsupported: bool,
    /// The object length `content-length` answers with, for an `aws-chunked` body.
    framed_content_length: Option<u64>,
    /// Whether the deployment waived this operation's modelled integrity requirement.
    integrity_optional: bool,
    /// Whether the deployment answers a request-checksum failure with `BadDigest`.
    checksum_failures_as_bad_digest: bool,
    /// How `x-amz-checksum-*` headers are read: an unknown algorithm ignored, or legacy RustFS's reading.
    checksum_reading: legacy_checksums::ChecksumReading,
    /// A page-size query parameter the deployment clamps to a ceiling instead of refusing.
    page_size_ceiling: Option<PageSizeCeiling>,
    /// Whether an absent `content-length` reads as `0`, because the transport already ended the
    /// body with nothing in it.
    ended_empty: bool,
    /// Legacy RustFS's `encoding-type=url` rule for this listing, under the RustFS profile.
    rustfs_listing: Option<crate::codec::value::RustFsListing>,
    /// Whether the deployment reads an HTTP-date condition in legacy RustFS's one spelling.
    strict_date_conditions: bool,
    /// Whether the deployment reads MinIO's bare body literal as the document it stands for.
    body_literals: bool,
    /// Whether a header whose one line is empty reads as absent, as legacy RustFS reads it.
    empty_headers_absent: bool,
    /// How this deployment reads an XML request document.
    document_reading: DocumentReading,
    pub(super) strict_document_root: bool,
    lifecycle_date_capture: lifecycle_dates::LifecycleDateCapture,
    retention_date_capture: Option<std::sync::Mutex<Option<i32>>>,
    /// Whether response documents are written in legacy RustFS's layout.
    rustfs_response_layout: bool,
    /// The most bytes an XML request document may hold, when the deployment sets its own.
    document_body_ceiling: Option<usize>,
    /// The original AWS credential location, published only from an accepted matching verdict.
    authenticated_aws_location: Option<rustfs_gateway_sig::SigLocation>,
}

impl<'a> MetaView<'a> {
    /// Selects an assembly that does not support ARN Copy sources.
    ///
    /// The caller must arrange authentication and destination-policy ordering separately.
    /// This setting does not defer or perform route authorization.
    #[must_use]
    pub fn with_copy_source_arns_unsupported(mut self) -> Self {
        self.copy_source_arns_unsupported = true;
        self
    }

    pub(crate) const fn copy_source_arns_unsupported(&self) -> bool {
        self.copy_source_arns_unsupported
    }

    /// Splits an accepted request's path under the default naming policy.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the path does not have the shape the target kind requires, or when a
    /// label is not a valid bucket name or object key. Both are `400`: routing has already decided
    /// which operation this is, so an unusable label is the caller's mistake and not a `501`.
    pub fn of<B>(request: &'a WireRequest<B>, target: TargetKind) -> Result<Self, CodecError> {
        Self::addressed_with(request, target, None, &NamePolicy::default())
    }

    /// Splits an accepted request's path, with the bucket a virtual host already named.
    ///
    /// `host_bucket` is `None` for a path-style request, which is [`MetaView::of`]. When it is
    /// `Some`, the host has named the bucket and the **whole** path is the object key: `GET /b2/key`
    /// on `bucket.example.com` is the object `b2/key` in `bucket`, and never the bucket `b2`. That
    /// is the single-source rule — the resolver decides once where the bucket came from, and this
    /// is the one place the decision is applied. Two readings of the same path, one for routing and
    /// one for authorization, is exactly how a request gets authorized against a bucket it was not
    /// served from.
    ///
    /// # Errors
    ///
    /// As [`MetaView::of`]. A virtual-hosted request whose path does not decode as a key is still
    /// a `400`; the host being right does not make the path readable.
    pub fn addressed<B>(
        request: &'a WireRequest<B>,
        target: TargetKind,
        host_bucket: Option<BucketName>,
    ) -> Result<Self, CodecError> {
        Self::addressed_with(request, target, host_bucket, &NamePolicy::default())
    }

    /// Splits an accepted request's path under the deployment's naming policy.
    ///
    /// The policy is threaded rather than read from a global, because a global would be a second
    /// place the answer could come from and the whole point of this stage is that there is one.
    ///
    /// # Errors
    ///
    /// [`CodecError`], as [`MetaView::of`].
    pub fn of_with<B>(request: &'a WireRequest<B>, target: TargetKind, names: &NamePolicy) -> Result<Self, CodecError> {
        Self::addressed_with(request, target, None, names)
    }

    /// **The one constructor.** Both addressing styles and both policy sources end here.
    ///
    /// The other three are named shorthands for it, so that a virtual-hosted key and a path-style
    /// key cannot be materialised by two different pieces of code. That is not tidiness: if the
    /// host-addressed path went through its own decode, `a//b` would be one key when the client
    /// addressed the bucket by host and another when it addressed it by path, and a policy written
    /// against one spelling would not cover the other.
    ///
    /// # Errors
    ///
    /// [`CodecError`], as [`MetaView::of`].
    pub fn addressed_with<B>(
        request: &'a WireRequest<B>,
        target: TargetKind,
        host_bucket: Option<BucketName>,
        names: &NamePolicy,
    ) -> Result<Self, CodecError> {
        let path = request.raw_path().as_str();
        let (bucket, key) = match host_bucket {
            Some(bucket) => (Some(bucket), vhost_key(path, target, names)?),
            None => split_labels(path, target, names)?,
        };
        Ok(Self {
            method: request.method(),
            headers: request.headers(),
            header_lengths: header_name::Lengths::of(request.headers()),
            query: request.query(),
            bucket,
            key,
            names: names.clone(),
            copy_source_arns_unsupported: false,
            framed_content_length: None,
            integrity_optional: false,
            checksum_failures_as_bad_digest: false,
            checksum_reading: legacy_checksums::ChecksumReading::Model,
            page_size_ceiling: None,
            ended_empty: false,
            rustfs_listing: None,
            strict_date_conditions: false,
            body_literals: false,
            empty_headers_absent: false,
            document_reading: DocumentReading::Tree,
            strict_document_root: false,
            lifecycle_date_capture: None,
            retention_date_capture: None,
            rustfs_response_layout: false,
            document_body_ceiling: None,
            authenticated_aws_location: None,
        })
    }

    /// This view, with the operation's modelled integrity requirement waived.
    ///
    /// The assembly calls this only for an operation its deployment listed in a reviewed client
    /// waiver (rustfs/gateway#916: MinIO SDKs write bucket policies without `Content-MD5`), so
    /// [`crate::codec::value::require_integrity`] admits a body with no integrity claim. A claim
    /// the request does make is still verified: the waiver drops the demand, never the check.
    #[must_use]
    pub fn with_integrity_optional(mut self) -> Self {
        self.integrity_optional = true;
        self
    }

    /// Whether this operation's modelled integrity requirement was waived for this deployment.
    #[must_use]
    pub const fn integrity_optional(&self) -> bool {
        self.integrity_optional
    }

    /// This view, for a deployment that answers a request-checksum failure — an unreadable value, a
    /// missing trailer checksum, a digest that does not match — with `BadDigest`, as legacy RustFS
    /// does (rustfs/gateway#1057). The failure is refused where it always is; only its code
    /// changes, and `Content-MD5` keeps its own codes.
    #[must_use]
    pub const fn with_checksum_failures_as_bad_digest(mut self) -> Self {
        self.checksum_failures_as_bad_digest = true;
        self
    }

    /// Whether this deployment answers a request-checksum failure with `BadDigest`.
    #[must_use]
    pub const fn checksum_failures_as_bad_digest(&self) -> bool {
        self.checksum_failures_as_bad_digest
    }

    /// This view, reading an HTTP-date condition in the one spelling legacy RustFS reads.
    ///
    /// The assembly calls this only for an operation its deployment reads date conditions strictly
    /// on (the RustFS profile, rustfs/backlog#1677 R14), having refused an unreadable one first, so
    /// [`crate::codec::value::date_condition_in`] hands on the instant legacy RustFS would have read
    /// rather than the RFC 9110 reading of the same bytes. Every other member reads as before.
    #[must_use]
    pub const fn with_strict_date_conditions(mut self) -> Self {
        self.strict_date_conditions = true;
        self
    }

    /// Whether this deployment reads an HTTP-date condition in legacy RustFS's one spelling.
    #[must_use]
    pub const fn strict_date_conditions(&self) -> bool {
        self.strict_date_conditions
    }

    /// This view, reading MinIO's bare body literal as the document it stands for.
    ///
    /// The assembly calls this only for an operation its deployment accepts the literal on (the
    /// RustFS profile, rustfs/backlog#1677 R6), and only a decoder whose IR says `xml.body_literal`
    /// consults it ([`crate::codec::value::body_literal`]). Every other body reads as before.
    #[must_use]
    pub const fn with_body_literals(mut self) -> Self {
        self.body_literals = true;
        self
    }

    /// Whether this deployment reads MinIO's bare body literal as the document it stands for.
    #[must_use]
    pub const fn body_literals_accepted(&self) -> bool {
        self.body_literals
    }

    /// This view, reading a header whose one field line is empty as absent, as legacy RustFS reads
    /// every optional header (rustfs/gateway#1087) — for every decoder, the SSE headers and the
    /// expected bucket owner alike. A value, a repeated line and the metadata prefix read as before.
    #[must_use]
    pub const fn with_empty_headers_absent(mut self) -> Self {
        self.empty_headers_absent = true;
        self
    }

    /// Whether this view reads a header whose one line is empty as absent.
    #[must_use]
    pub const fn empty_headers_absent(&self) -> bool {
        self.empty_headers_absent
    }

    /// Whether `name` is on the wire, excluding a single empty line when this view treats it as absent.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        self.header_lengths.lookup(name).is_some_and(|n| {
            self.headers
                .get_bytes(&n)
                .is_some_and(|v| !self.empty_headers_absent || !v.is_empty() || self.headers.is_multi(&n))
        })
    }

    pub(crate) const fn headers(&self) -> HeaderView<'a> {
        self.headers
    }

    /// This view, for a deployment that ignores an `x-amz-checksum-*` header naming an algorithm
    /// this build does not implement, as legacy RustFS does, instead of refusing it: the decoder
    /// binds no checksum from it, and every other checksum header is read as before.
    #[must_use]
    pub const fn with_unknown_checksum_algorithms_ignored(mut self) -> Self {
        self.checksum_reading = self.checksum_reading.ignoring_unknown();
        self
    }

    /// Whether this deployment ignores a checksum header naming an unknown algorithm.
    #[must_use]
    pub const fn unknown_checksum_algorithms_ignored(&self) -> bool {
        !matches!(self.checksum_reading, legacy_checksums::ChecksumReading::Model)
    }

    /// This view, for a deployment that writes its response documents in legacy RustFS's layout
    /// (rustfs/gateway#1078): the XML declaration without a line end after it, and each element's
    /// children in the order the legacy stack declares its members in
    /// (`rustfs_gateway_xml::XmlWriter::legacy_layout`). Every other view writes the model's order.
    #[must_use]
    pub const fn with_rustfs_response_layout(mut self) -> Self {
        self.rustfs_response_layout = true;
        self
    }

    /// Whether this view's response documents are written in legacy RustFS's layout.
    #[must_use]
    pub const fn rustfs_response_layout(&self) -> bool {
        self.rustfs_response_layout
    }

    /// This view, with one page-size query parameter clamped to its ceiling.
    ///
    /// The assembly calls this only for a listing its deployment clamps (the RustFS profile's
    /// `max-keys`), so every decoder reading the parameter — and so the handler and the
    /// `<MaxKeys>` echo — sees the page size the listing will really serve. Absent, unparseable,
    /// negative and in-range values read exactly as the wire carries them.
    #[must_use]
    pub const fn with_page_size_ceiling(mut self, ceiling: PageSizeCeiling) -> Self {
        self.page_size_ceiling = Some(ceiling);
        self
    }

    /// This view, with an absent `content-length` read as `0`.
    ///
    /// The assembly calls this only for an upload whose transport has already ended the body with
    /// nothing in it — an HTTP/1.1 request with neither `Content-Length` nor `Transfer-Encoding`,
    /// which RFC 9112 §6.3 gives a zero-length body, or an HTTP/2 request whose headers ended the
    /// stream — and only under a deployment that accepts such an upload (the RustFS profile). A
    /// `content-length` the request does carry is read exactly as sent.
    #[must_use]
    pub const fn with_transport_ended_empty_body(mut self) -> Self {
        self.ended_empty = true;
        self
    }

    /// This view, with a listing rendered under legacy RustFS's `encoding-type=url` rule.
    ///
    /// The assembly calls this only for a listing its deployment renders the way legacy RustFS
    /// does (the RustFS profile, rustfs/gateway#1059); every encoder then encodes exactly the
    /// members `listing` names, with `/` kept literal, and echoes `encoding-type` as legacy RustFS
    /// does. See `crate::codec::rustfs_listing`.
    #[must_use]
    pub const fn with_rustfs_listing_encoding(mut self, listing: crate::codec::value::RustFsListing) -> Self {
        self.rustfs_listing = Some(listing);
        self
    }

    /// Legacy RustFS's `encoding-type=url` rule for this listing, when the deployment applies it.
    #[must_use]
    pub const fn rustfs_listing_encoding(&self) -> Option<crate::codec::value::RustFsListing> {
        self.rustfs_listing
    }

    /// Selects the XML reader and restores its default root member policy.
    #[must_use]
    pub const fn with_document_reading(mut self, reading: DocumentReading) -> Self {
        self.document_reading = reading;
        self.strict_document_root = false;
        self
    }

    /// How this view's XML request document is read.
    #[must_use]
    pub const fn document_reading(&self) -> DocumentReading {
        self.document_reading
    }

    /// This view, reading its XML request document under a `bytes` ceiling instead of
    /// [`rustfs_gateway_xml::XmlLimits::S3`]'s, as legacy RustFS reads one (rustfs/gateway#1173).
    #[must_use]
    pub const fn with_document_body_ceiling(mut self, bytes: usize) -> Self {
        self.document_body_ceiling = Some(bytes);
        self
    }

    /// The limits this view's XML request document is read under: the S3 limits, with the
    /// deployment's document ceiling when it set one.
    #[must_use]
    pub fn document_limits(&self) -> rustfs_gateway_xml::XmlLimits {
        let s3 = rustfs_gateway_xml::XmlLimits::S3;
        self.document_body_ceiling
            .and_then(|bytes| s3.with_max_body_bytes(bytes))
            .unwrap_or(s3)
    }

    /// The naming policy this view was built under.
    ///
    /// Read by the decoders that have a second name to materialise — `x-amz-copy-source` is the
    /// one — so that the source of a copy is judged by the same rules as its destination. A copy
    /// whose source went through different rules than its destination is the shape of
    /// `GHSA-f4vq-9ffr-m8m3`.
    #[must_use]
    pub fn names(&self) -> &NamePolicy {
        &self.names
    }

    /// The request method. Needed by encoders, because a `HEAD` response never carries a body.
    #[must_use]
    pub fn method(&self) -> &'a Method {
        self.method
    }

    /// The value of a header, with repeated field lines joined the way RFC 9110 §5.3 defines them.
    ///
    /// Borrows when the field appears once, which is every request in practice; the owned form is
    /// built only for the repeated case.
    ///
    /// # Why the repeats are joined rather than reduced to the first
    ///
    /// Because "one field whose value is the members joined by commas" is what the message
    /// *means*, and taking the first line is a decoder answering a request the client did not
    /// send. The family where that difference is a security property rather than a nicety is the
    /// conditional headers: two `If-Match` lines joined produce a value no entity-tag parser
    /// accepts, so the request is refused instead of being evaluated against whichever of the
    /// client's two conditions happened to arrive first — a compare-and-swap defeated by a
    /// header-parsing shortcut.
    ///
    /// That outcome is not written here. It falls out of the joined value reaching the type the
    /// binding declares, which is the only place a wire refusal belongs.
    ///
    /// The headers acceptance already treats as single-valued — `authorization`, `content-length`,
    /// `content-md5`, `content-type`, `range` and the rest of
    /// `rustfs_gateway_http::SINGLE_VALUED_HEADERS` — never reach here repeated at all: a request
    /// carrying two of them is refused before a codec runs. So this rule governs everything else,
    /// which is where the conditional headers live.
    ///
    /// A field line whose bytes are not UTF-8 is skipped, exactly as `HeaderView::get_str` skips
    /// an unreadable single value: acceptance has already refused that case for every header this
    /// gateway treats as significant.
    ///
    /// For a framed body two headers read as the *object's* rather than the wire's: `content-length`
    /// is the decoded length (rustfs/gateway#750), and `content-encoding` is the client's value
    /// with the `aws-chunked` token removed — absent when that token was the whole value
    /// (rustfs/gateway#813). `aws-chunked` names the framing the ingest layer has already decoded,
    /// and a backend that stored it would tell a later reader to un-chunk a body that is not.
    ///
    /// Under [`MetaView::with_transport_ended_empty_body`] an absent `content-length` reads as `0`,
    /// and under [`MetaView::with_empty_headers_absent`] one empty line reads as absent.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<Cow<'a, str>> {
        let name = self.header_lengths.lookup(name)?;
        if let Some(length) = self.framed_content_length
            && name == http::header::CONTENT_LENGTH
        {
            return Some(Cow::Owned(length.to_string()));
        }
        if self.framed_content_length.is_some() && name == http::header::CONTENT_ENCODING {
            return without_aws_chunked(&self.header_text(&name, false)?);
        }
        if self.ended_empty && name == http::header::CONTENT_LENGTH {
            return self.header_text(&name, false).or(Some(Cow::Borrowed("0")));
        }
        self.header_text(&name, self.empty_headers_absent)
    }

    /// One header as the wire carries it, multi-line values joined with `, `.
    fn header_text(&self, name: &http::HeaderName, empty_absent: bool) -> Option<Cow<'a, str>> {
        let mut lines = self.headers.iter_values(name);
        let first = lines.next()?;
        let Some(second) = lines.next() else {
            let value = core::str::from_utf8(first).ok()?;
            return (!empty_absent || !value.is_empty()).then_some(Cow::Borrowed(value));
        };
        let capacity = first.len() + 2 + second.len() + lines.map(|v| v.len() + 2).sum::<usize>();
        let mut text = self.headers.iter_values(name).filter_map(|v| core::str::from_utf8(v).ok());
        let first = text.next()?;
        let mut joined = String::with_capacity(capacity);
        joined.push_str(first);
        for value in text {
            joined.push_str(", ");
            joined.push_str(value);
        }
        Some(Cow::Owned(joined))
    }

    /// Every header under a prefix, as `(suffix, value)` pairs with the prefix stripped.
    ///
    /// The suffix is lowercased by the transport already; user metadata keys are returned in that
    /// form, which is the form AWS returns them in too.
    pub fn headers_with_prefix(&self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.headers
            .iter_text()
            .filter_map(move |(name, value)| name.as_str().strip_prefix(prefix).map(|suffix| (suffix, value)))
    }

    /// A query parameter, percent-decoded once as strict UTF-8.
    ///
    /// `Ok(None)` covers "absent"; `Ok(Some(""))` is a present empty value. A parameter clamped by
    /// [`MetaView::with_page_size_ceiling`] reads as its ceiling when the request asked for more.
    ///
    /// # Errors
    ///
    /// [`CodecError::invalid_argument`] when the percent-decoded bytes are not valid UTF-8.
    pub fn query(&self, key: &str) -> Result<Option<Cow<'a, str>>, CodecError> {
        let Some(raw) = self.query.get(key) else {
            return Ok(None);
        };
        let value = decode_component(raw)?;
        if let Some(ceiling) = self.page_size_ceiling
            && ceiling.parameter() == key
            && let Some(clamped) = ceiling.clamp(&value)
        {
            return Ok(Some(Cow::Owned(clamped.to_string())));
        }
        Ok(Some(value))
    }

    /// Whether a query parameter is present, whatever its value.
    #[must_use]
    pub fn has_query(&self, key: &str) -> bool {
        self.query.contains(key)
    }

    /// The bucket the path addressed, when it addressed one.
    #[must_use]
    pub fn bucket(&self) -> Option<&BucketName> {
        self.bucket.as_ref()
    }

    /// The object key the path addressed, when it addressed one.
    #[must_use]
    pub fn key(&self) -> Option<&ObjectKey> {
        self.key.as_ref()
    }

    /// The bucket, or the error a decoder raises when the route promised one and the path had none.
    ///
    /// # Errors
    ///
    /// [`CodecError::invalid_argument`] naming the member.
    pub fn require_bucket(&self) -> Result<BucketName, CodecError> {
        self.bucket
            .clone()
            .ok_or_else(|| CodecError::invalid_argument("the request path names no bucket").about("Bucket"))
    }

    /// The object key, or the error a decoder raises when the route promised one and the path had
    /// none.
    ///
    /// # Errors
    ///
    /// [`CodecError::invalid_argument`] naming the member.
    pub fn require_key(&self) -> Result<ObjectKey, CodecError> {
        self.key
            .clone()
            .ok_or_else(|| CodecError::invalid_argument("the request path names no object key").about("Key"))
    }
}

/// The object key of a virtual-hosted request: the whole path, decoded once.
///
/// No bucket is taken here, because the host already supplied it. A `Service` target cannot occur
/// on a virtual host — the host names a bucket, so there is no service-root request to be had —
/// and is treated as the bucket root rather than being given a key it does not have.
fn vhost_key(path: &str, target: TargetKind, names: &NamePolicy) -> Result<Option<ObjectKey>, CodecError> {
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    match target {
        TargetKind::Service | TargetKind::Bucket => Ok(None),
        // `materialize` under the *same* policy `split_labels` uses, not merely the same function.
        // A virtual-hosted key that went through the default policy while a path-style one went
        // through the deployment's would make `a//b` two different objects depending on how the
        // client spelled the bucket — the drift this module exists to prevent, arriving through
        // the addressing style rather than through a second decoder.
        TargetKind::Object => ObjectKey::materialize(trimmed, names).map(Some).map_err(key_rejected),
    }
}

/// Splits a request path into the labels the target kind declares.
fn split_labels(
    path: &str,
    target: TargetKind,
    names: &NamePolicy,
) -> Result<(Option<BucketName>, Option<ObjectKey>), CodecError> {
    if names.path_split() == PathSplit::RustfsLegacy {
        return super::legacy_path::legacy_labels(path, target, names);
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    match target {
        TargetKind::Service => Ok((None, None)),
        TargetKind::Bucket => {
            let name = trimmed.strip_suffix('/').unwrap_or(trimmed);
            Ok((Some(bucket_of(name, names)?), None))
        }
        TargetKind::Object => {
            let (name, key) = trimmed
                .split_once('/')
                .ok_or_else(|| CodecError::invalid_argument("the request path names no object key").about("Key"))?;
            // `materialize` is the single normalisation: one decode, the slash policy, the safety
            // floor, then the deployment's validator. Nothing downstream re-reads the path.
            let key = ObjectKey::materialize(key, names).map_err(key_rejected)?;
            Ok((Some(bucket_of(name, names)?), Some(key)))
        }
    }
}

/// Turns a refused key into the error the caller sees.
///
/// The rejection's own reason is used, and the value never is: a message that echoed the key back
/// would put whatever the caller sent into a log line and an error body.
pub(crate) fn key_rejected(rejection: NameRejection) -> CodecError {
    CodecError::rejected_key(rejection)
}

/// A raw bucket label under exactly the rules a path-style S3 request's first segment meets.
///
/// For a claimed row that binds a template parameter as its authorisation bucket (ADR-0025): the
/// raw segment goes through this, never the decoded parameter value, so an escaped spelling is
/// refused here exactly as it is for `/{bucket}`.
///
/// # Errors
///
/// `InvalidBucketName`, about `Bucket`, never echoing the value.
pub fn bucket_label(raw: &str, names: &NamePolicy) -> Result<BucketName, CodecError> {
    bucket_of(raw, names)
}

fn bucket_of(raw: &str, names: &NamePolicy) -> Result<BucketName, CodecError> {
    // A bucket label is never percent-encoded on the wire: the naming rules admit only characters
    // that need no escaping, so a `%` here is a spelling no client produces — and the floor
    // refuses one that carries a `%` rather than decoding it.
    //
    // `InvalidBucketName`, not the generic `InvalidArgument`: AWS answers a name that breaks the
    // bucket naming rules with its own code on every operation, and an SDK branching on it —
    // `CreateBucket` is the one that has to — cannot tell a bad name from any other bad parameter
    // when both arrive as `InvalidArgument`.
    BucketName::materialize(raw, names)
        .map_err(|rejection| CodecError::new(rejection.bucket_error_code(), "The specified bucket is not valid").about("Bucket"))
}

/// Percent-decodes one query component as strict UTF-8, borrowing when unchanged.
fn decode_component(raw: &str) -> Result<Cow<'_, str>, CodecError> {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| CodecError::invalid_argument("the request carries a query value that is not valid UTF-8"))
}

/// The four shapes a request body reaches a decoder in.
///
/// Which one an operation gets is the IR's `payload.request.buffering`, not a decoder's choice: an
/// operation whose body is `Streaming` never sees `Buffered`, so no generated decoder can
/// accidentally aggregate an unbounded upload into memory — the shape it is handed cannot express
/// that.
#[derive(Debug, Default)]
pub enum RequestBody {
    /// The operation takes no body.
    #[default]
    None,
    /// A complete body, already bounded by the operation's declared cap.
    Buffered(Bytes),
    /// A live producer, handed straight to the handler.
    Stream(ByteStream),
    /// An authenticated browser form whose live file part is ready for the POST Object handler.
    PostObject(Box<PostObjectInput>),
}

/// How much of a request body must exist before its decoder runs.
///
/// Generated codecs publish this from the lowered protocol IR so an assembly can choose the body
/// shape before moving the sole live producer into the decoder. Third-party codecs default to
/// [`Self::Full`], the conservative mode that preserves the complete-body handoff.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RequestBodyMode {
    /// The operation has no request payload.
    None,
    /// The complete bounded body is available before decoding.
    #[default]
    Full,
    /// The decoder receives a live producer before the body is complete.
    Streaming,
    /// A multipart form whose bounded text prelude is authenticated before its file is opened.
    PostObject,
    /// The response head is committed before the request-side outcome is known.
    Deferred,
}

impl RequestBody {
    /// The buffered bytes, or the error a decoder raises when the body was not buffered.
    ///
    /// # Errors
    ///
    /// [`CodecError::internal`]: an operation whose IR says `Full` was handed something else, which
    /// is a pipeline defect and not a caller mistake.
    pub fn into_buffered(self) -> Result<Bytes, CodecError> {
        match self {
            Self::Buffered(bytes) => Ok(bytes),
            Self::None => Ok(Bytes::new()),
            Self::Stream(_) | Self::PostObject(_) => Err(CodecError::internal(
                "this operation declares a buffered request body and was handed a stream",
            )),
        }
    }

    /// The streaming body, when there is one.
    #[must_use]
    pub fn into_stream(self) -> Option<ByteStream> {
        match self {
            Self::Stream(stream) => Some(stream),
            _ => None,
        }
    }

    /// The live producer for a required streaming member.
    ///
    /// # Errors
    ///
    /// [`CodecError::internal`] when the pipeline hands a required-streaming codec no stream. The
    /// mismatch is a gateway defect, not an omitted optional value, so this path fails closed.
    pub fn into_required_stream(self) -> Result<ByteStream, CodecError> {
        match self {
            Self::Stream(stream) => Ok(stream),
            Self::None => Err(CodecError::internal(
                "this operation requires a streaming request body and was handed none",
            )),
            Self::Buffered(_) => Err(CodecError::internal(
                "this operation requires a streaming request body and was handed buffered bytes",
            )),
            Self::PostObject(_) => Err(CodecError::internal(
                "this operation requires a streaming request body and was handed a POST form",
            )),
        }
    }

    /// The prepared POST Object input, or an internal error when the assembly handed this codec
    /// another body shape.
    pub fn into_post_object(self) -> Result<PostObjectInput, CodecError> {
        match self {
            Self::PostObject(input) => Ok(*input),
            _ => Err(CodecError::internal("PostObject requires an authenticated multipart form body")),
        }
    }
}

/// `value` with every `aws-chunked` coding removed; `None` when nothing else was named.
///
/// Codings are compared case-insensitively as RFC 9110 §8.4 says, and the survivors keep their
/// spelling and order: `gzip, aws-chunked` is `gzip`, `aws-chunked` alone is absent.
fn without_aws_chunked(value: &str) -> Option<Cow<'static, str>> {
    let kept: Vec<&str> = value
        .split(',')
        .map(str::trim)
        .filter(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case("aws-chunked"))
        .collect();
    (!kept.is_empty()).then(|| Cow::Owned(kept.join(", ")))
}

#[cfg(test)]
#[path = "tests/view_content_encoding.rs"]
mod content_encoding_tests;

#[cfg(test)]
#[path = "tests/view_request_body.rs"]
mod request_body_tests;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)] // Fixture panics are test failure reports, not request-path behavior.
#[path = "tests/view_authenticated_location.rs"]
mod authenticated_location_tests;
