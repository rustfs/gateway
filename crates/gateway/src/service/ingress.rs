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

//! Pre-authentication ingress helpers for the request pipeline.
//!
//! Responsible for: pre-acceptance wire-head preparation and `on_wire` filtering, and post-routing
//! addressing and `on_routed` filtering.
//! NOT responsible for: CORS preflight (`super::cors`), authentication, authorization, routing
//! table dispatch, or stage transitions on `RequestConfig` (all owned by `super::S3Service::run`).
//! Upstream: `super::S3Service::run`. Downstream: `rustfs_gateway_http::WireRequest`,
//! `rustfs_gateway_core::MetaView`, and `super::extension_guards`.

use std::sync::Arc;

use http::{HeaderMap, Request, Response};
use rustfs_gateway_core::{CodecError, MetaView, TargetKind};
use rustfs_gateway_http::WireRequest;
use rustfs_gateway_sig::SigService;
use rustfs_gateway_stream::Body;
use rustfs_gateway_types::{BucketName, ErrorCode, validate_bucket_name};

use super::extension_guards;
use super::outcome::Outcome;
use super::{ClientFacts, RoutedView, RuntimeAssembly, S3Service};
use crate::ext::{ResolvedHost, StageFilter};

/// In literal mode the operation is already resolved from the route table. An SDK hint
/// may confirm it but must never redirect a request.
fn check_literal_target(wire: &WireRequest<()>, operation: &str, meta: &MetaView<'_>) -> Result<(), CodecError> {
    if wire.query().count("x-id") > 1 || meta.query("x-id")?.is_some_and(|declared| declared != operation) {
        return Err(CodecError::new(ErrorCode::INVALID_REQUEST, "x-id does not identify this operation."));
    }
    if operation == "CreateBucket"
        && meta
            .bucket()
            .is_some_and(|bucket| validate_bucket_name(bucket.as_str()).is_err())
    {
        return Err(CodecError::new(ErrorCode::INVALID_BUCKET_NAME, "The specified bucket is not valid."));
    }
    Ok(())
}

/// A request head prepared for [`WireRequest::accept`], with its frozen pre-filter headers.
pub(super) struct PreparedWire<B> {
    pub(super) request: Request<B>,
    pub(super) headers: HeaderMap,
    pub(super) headers_mutated: bool,
    pub(super) external_bound: bool,
    pub(super) reject_external: bool,
}

/// Routed targeting inputs for [`S3Service::address_meta`].
pub(super) struct AddressTarget<'a> {
    pub(super) operation: &'static str,
    pub(super) target: TargetKind,
    pub(super) bound_bucket: Option<&'a BucketName>,
    pub(super) service_level: bool,
}

impl S3Service {
    /// Applies pre-acceptance rewrites and `on_wire` filters before [`WireRequest::accept`].
    pub(super) fn prepare_wire_head<B>(
        &self,
        request: Request<B>,
        signing_service: Option<SigService>,
        outcome: &mut Outcome<'_>,
        filters: &[Arc<dyn StageFilter>],
    ) -> Result<PreparedWire<B>, Box<Response<Body>>>
    where
        B: http_body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if let Some(error) = crate::external_marker::rejection(request.extensions()) {
            return Err(Box::new(outcome.refuse_handler(error)));
        }
        // `WireRequest` publishes no way back to the header map — that is the boundary it exists to
        // draw — while `SecurityFloor` and the canonical request are defined over the raw map. The
        // copy is taken before acceptance and used only after it has succeeded, so what is held is
        // an accepted map. It is also the whole of "a stage filter cannot touch a signature": every
        // verifier downstream reads the head as the caller sent it.
        let (mut parts, body) = request.into_parts();
        let external_entry = crate::external_marker::explicit_entry(&parts.extensions);
        let external_bound = crate::external_marker::bound_entry(&parts.extensions);
        crate::legacy_addressing::rewrite_double_slash_root(&self.inner.names, signing_service, &mut parts);
        let headers = parts.headers.clone();
        let mut headers_mutated = cfg!(feature = "external-payload") || !filters.is_empty();
        #[cfg(feature = "external-payload")]
        crate::external_payload::apply_logical_head(&mut parts);
        // The client facts, installed where the wire seam below can correct them and acceptance
        // then freezes them for both authorization stages and the handler (rustfs/backlog#2752).
        ClientFacts::install(&mut parts.extensions);

        if let Err(error) = extension_guards::run_wire_filters(filters, &mut parts, Some(outcome.trace)) {
            return Err(Box::new(outcome.refuse_handler(error)));
        }

        if self.withhold_header_token(&mut parts.headers) {
            // ADR-0054: nothing accepted holds a claimed header token
            headers_mutated = true;
        }
        let external_headers = crate::external_marker::present(&headers) || crate::external_marker::present(&parts.headers);
        let reject_external = external_entry || (external_headers && !external_bound);
        Ok(PreparedWire {
            request: Request::from_parts(parts, body),
            headers,
            headers_mutated,
            external_bound,
            reject_external,
        })
    }

    /// Resolves the single normalised [`MetaView`] for a routed request and applies view policy.
    pub(super) fn address_meta<'a, B>(
        &self,
        wire: &'a WireRequest<()>,
        address: AddressTarget<'_>,
        resolved: &ResolvedHost,
        pending: Option<&B>,
        outcome: &mut Outcome<'_>,
    ) -> Result<MetaView<'a>, Box<Response<Body>>>
    where
        B: http_body::Body,
    {
        // A claimed row's bound bucket, already validated as a path-style bucket is (ADR-0025),
        // takes the host's place; `vhost_key` then reads no key for a bucket target.
        let host_bucket = match address.bound_bucket {
            Some(bucket) => Some(bucket.clone()),
            None if address.service_level => None,
            None => resolved.bucket().cloned(),
        };
        let addressed = MetaView::addressed_with(wire, address.target, host_bucket, &self.inner.names).and_then(|meta| {
            if self.inner.view_policy.literal_paths && !address.service_level {
                check_literal_target(wire, address.operation, &meta)?;
            }
            Ok(meta)
        });
        match addressed {
            Ok(meta) => Ok(self.inner.view_policy.apply(address.operation, meta, pending)),
            Err(error) => Err(Box::new(
                outcome.refuse_addressing(error, self.inner.view_policy.nul_torrent_keys_as_missing),
            )),
        }
    }

    /// Runs the read-only `on_routed` filter seam once operation, bucket, and key are decided.
    #[allow(clippy::too_many_arguments)] // Borrowed routing facts from `S3Service::run`.
    pub(super) fn run_routed_filters(
        runtime: &RuntimeAssembly,
        operation: &'static str,
        spec: &rustfs_gateway_core::OperationSpec,
        wire: &WireRequest<()>,
        target: TargetKind,
        meta: &MetaView<'_>,
        declared_length: Option<u64>,
        outcome: &mut Outcome<'_>,
    ) -> Option<Response<Body>> {
        if runtime.filters.is_empty() {
            return None;
        }
        let view = RoutedView {
            operation,
            spec,
            method: wire.method(),
            path: wire.raw_path().as_str(),
            target,
            bucket: meta.bucket(),
            key: meta.key(),
            declared_body_bytes: declared_length,
        };
        if let Err(error) = extension_guards::run_routed_filters(&runtime.filters, &view, outcome.trace) {
            return Some(outcome.refuse_handler(error));
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)] // Test fixtures fail loudly on invalid setup.
mod tests {
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
    use rustfs_gateway_core::{Handler, HandlerResult, Req, Resp};
    use rustfs_gateway_sig::{AmzDate, PayloadMode, RegionSet, SigV4Signer, SigningCredentials, SigningRequest, SigningScope};
    use rustfs_gateway_types::dto;

    use super::*;
    use crate::ext::{Credentials, SigV4Authenticator, StaticCredentials, allow_when};
    use crate::{ClockSkewAck, FixedClock, ServiceBuilder, StageFilter, WireHead};

    const SIGNED_AT_SECONDS: i64 = 1_767_323_045;
    const SIGNED_AT_STAMP: &str = "20260102T030405Z";

    struct CaptureHeaders(Arc<Mutex<Option<HeaderMap>>>);

    impl Handler<dto::ListBuckets> for CaptureHeaders {
        async fn call(&self, request: Req<dto::ListBuckets>) -> HandlerResult<dto::ListBuckets> {
            let mut captured = HeaderMap::new();
            for (name, value) in request.context().headers().iter_raw() {
                captured.append(name.clone(), value.clone());
            }
            *self.0.lock().expect("lock") = Some(captured);
            Ok(Resp::new(dto::ListBucketsOutput::default()))
        }
    }

    struct AddHeaderFilter;

    impl StageFilter for AddHeaderFilter {
        fn on_wire(&self, head: &mut WireHead<'_>) -> Result<(), rustfs_gateway_core::HandlerError> {
            head.set_header(HeaderName::from_static("x-wire-added"), HeaderValue::from_static("from-filter"))?;
            Ok(())
        }
    }

    fn base_builder(captured: Arc<Mutex<Option<HeaderMap>>>) -> ServiceBuilder {
        let credentials =
            Arc::new(StaticCredentials::new().with(Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials")));
        ServiceBuilder::new()
            .authenticator(SigV4Authenticator::new(credentials, RegionSet::new(["us-east-1"]).expect("non-empty")))
            .authorizer(allow_when(|_| true))
            .clock_with_skew_ack(
                FixedClock::at_unix_seconds(SIGNED_AT_SECONDS),
                ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
            )
            .register::<dto::ListBuckets, _>(Arc::new(CaptureHeaders(captured)))
    }

    fn signed_list_request(extra: &[(&'static str, &'static str)]) -> Request<Bytes> {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, HeaderValue::from_static("s3.example.com"));
        for &(name, value) in extra {
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static(value));
        }
        let stamp = AmzDate::parse(SIGNED_AT_STAMP).expect("valid stamp");
        let scope = SigningScope::new(stamp.day(), "us-east-1", SigService::S3).expect("valid scope");
        let mut signer = SigV4Signer::new(SigningCredentials::new("AKIDEXAMPLE", b"secret").expect("valid creds"), scope);
        let host = rustfs_gateway_http::RawHost::from_host_header(b"s3.example.com").expect("valid host");
        let signing = SigningRequest::new(&Method::GET, "/", "", &headers, &host, PayloadMode::Empty, stamp);
        let signed = signer.sign_headers(&signing).expect("request signs");
        let mut builder = Request::builder().method(Method::GET).uri("/");
        for (name, value) in signed.headers() {
            builder = builder.header(name, value);
        }
        builder.body(Bytes::new()).expect("request")
    }

    #[tokio::test]
    async fn header_map_reuse_preserves_unmodified_headers_and_flips_on_mutation() {
        let captured = Arc::new(Mutex::new(None));
        let service = base_builder(Arc::clone(&captured)).build().expect("service");
        let trace = service.inner.traces.mint();
        let method = Method::GET;
        let mut outcome = Outcome::new(
            &trace,
            &method,
            service.inner.view_policy.credential_sentences(),
            crate::render::json::ErrorFormat::for_service(Some(SigService::S3)),
        );

        // 1. Unmodified request: headers_mutated stays false (outside external-payload) and handler sees exact headers.
        let req = signed_list_request(&[("x-custom-echo", "untouched")]).map(http_body_util::Full::new);
        let prepared = service
            .prepare_wire_head(req, Some(SigService::S3), &mut outcome, &[])
            .expect("prepared");
        #[cfg(not(feature = "external-payload"))]
        assert!(!prepared.headers_mutated, "unmodified request must reuse prepared headers");
        assert_eq!(prepared.headers.get("x-custom-echo").and_then(|v| v.to_str().ok()), Some("untouched"));

        let resp = service
            .call_bytes(signed_list_request(&[("x-custom-echo", "untouched")]))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let seen = captured.lock().expect("lock").take().expect("handler ran");
        assert_eq!(seen.get("x-custom-echo").and_then(|v| v.to_str().ok()), Some("untouched"));

        // 2. Wire filter flips headers_mutated and handler observes post-filter accepted headers.
        let filtered_captured = Arc::new(Mutex::new(None));
        let filtered = base_builder(Arc::clone(&filtered_captured))
            .stage_filter(AddHeaderFilter)
            .build()
            .expect("filtered service");
        let filters: Vec<Arc<dyn StageFilter>> = vec![Arc::new(AddHeaderFilter)];
        let req = signed_list_request(&[]).map(http_body_util::Full::new);
        let prepared = filtered
            .prepare_wire_head(req, Some(SigService::S3), &mut outcome, &filters)
            .expect("prepared");
        assert!(prepared.headers_mutated, "installed wire filter must disable pre-filter header reuse");

        let resp = filtered.call_bytes(signed_list_request(&[])).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let seen = filtered_captured.lock().expect("lock").take().expect("handler ran");
        assert_eq!(seen.get("x-wire-added").and_then(|v| v.to_str().ok()), Some("from-filter"));
    }
}
