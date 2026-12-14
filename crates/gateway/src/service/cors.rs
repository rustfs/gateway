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

//! The pipeline's CORS stage: the preflight branch and the decoration an ordinary response gets.
//!
//! Responsible for: answering a preflight from the bucket's stored document through the mandatory
//! cache (`serve_preflight`), the one refusal it can give, which bucket a preflight addresses, and
//! the headers an ordinary response carries once authorisation was granted (`actual_cors`).
//! NOT responsible for: matching or rendering a rule (`rustfs_gateway_core::cors`), reading a
//! document from anywhere (the deployment's `CorsSource`), or deciding where in the pipeline these
//! run (`super`, which calls them).
//! Upstream: `super::S3Service`'s pipeline. Downstream: `rustfs_gateway_core::cors`,
//! `crate::ext::CachedCorsSource`.

use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use rustfs_gateway_core::TargetKind;
use rustfs_gateway_core::cors::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CorsHeaders, PreflightClass, PreflightOutcome, PreflightRefusalCause, PreflightRequest, VARY,
    VARY_ORIGIN, answer_actual, answer_preflight, classify, headers_apply_to_post_auth_errors, invalid_target_is_uniform_refusal,
    preflight_bypasses_pipeline, preflight_uses_resolved_target,
};
use rustfs_gateway_http::HeaderView;
use rustfs_gateway_sig::RequestNow;
use rustfs_gateway_stream::Body;
use rustfs_gateway_types::BucketName;

use crate::clock::MonotonicNow;
use crate::cors_legacy::{ActualPlan, CapturedHeaders, LegacyHeaders, PreflightPlan, bucket_headers};
use crate::ext::{CORS_PREFLIGHT, ClassKind, ClientAddr, GovernorRequest, ResolvedHost};
use crate::logging::Refused;
use crate::render::from_pre_auth;
use crate::request_deadline::hold_failure_floor;

use super::{Outcome, S3Service};

impl Outcome<'_> {
    pub(super) fn decorate_response_cors(&self, response: &mut Response<Body>) {
        // The CORS decoration for an ordinary request, applied here because it belongs on
        // **every** answer the pipeline produced once authorisation was granted — the `404` and
        // the `500` included. A browser cannot read a response it was not granted access to, so
        // an error without these headers reaches the page as an opaque network failure and the
        // status the operator is looking at is invisible to the client. Nothing is applied when
        // `run` never got as far as authorising: see `Outcome::cors`.
        if let Some(cors) = self
            .cors
            .as_ref()
            .filter(|_| headers_apply_to_post_auth_errors() || response.status().is_success())
        {
            let headers = response.headers_mut();
            if let Some(cors_headers) = &cors.headers {
                for (name, value) in cors_headers.iter() {
                    if *name == VARY {
                        merge_vary(headers, value);
                    } else {
                        headers.insert(name, value.clone());
                    }
                }
            }
            if cors.vary_origin {
                merge_vary(headers, &VARY_ORIGIN);
            }
        }
    }
}

impl S3Service {
    /// Answers an S3 CORS preflight (or legacy RustFS `OPTIONS`) before routing, or returns `None`
    /// when the request is not a CORS preflight.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn maybe_serve_preflight(
        &self,
        method: &Method,
        path: &str,
        wire_headers: HeaderView<'_>,
        headers: &HeaderMap,
        resolved: &ResolvedHost,
        outcome: &mut Outcome<'_>,
        now: RequestNow,
        client_addr: Option<ClientAddr>,
    ) -> Option<Response<Body>> {
        if let Some(legacy) = self.inner.legacy_cors.as_ref()
            && *method == Method::OPTIONS
        {
            return Some(
                self.serve_legacy_preflight(legacy, path, headers, outcome, now, client_addr)
                    .await,
            );
        }
        match classify(method, &wire_headers) {
            PreflightClass::NotPreflight => None,
            PreflightClass::HeaderlessOptions => {
                let started = self.inner.authz_clock.monotonic();
                hold_failure_floor(self.inner.floor.failure_floor(), self.inner.authz_clock.as_ref(), started).await;
                let refusal = rustfs_gateway_core::error::PreAuthError::bad_request(
                    "An Origin header is required for this OPTIONS request",
                );
                Some(outcome.refuse_at(Refused::Wire, from_pre_auth(refusal, outcome.response_kind)))
            }
            PreflightClass::Malformed => {
                let started = self.inner.authz_clock.monotonic();
                Some(
                    self.refuse_preflight(outcome, PreflightRefusalCause::Malformed, started)
                        .await,
                )
            }
            PreflightClass::Preflight(preflight) => {
                let valid_target = preflight_bucket(path, resolved).is_some();
                if preflight_bypasses_pipeline() && (invalid_target_is_uniform_refusal() || valid_target) {
                    Some(
                        self.serve_preflight(path, resolved.clone(), &preflight, outcome, now, client_addr)
                            .await,
                    )
                } else {
                    None
                }
            }
        }
    }

    /// Answers one preflight, and never anything else.
    ///
    /// The order below is the mitigation, in three steps that may not be reordered:
    ///
    /// 1. **The governor, first and unconditionally**, including for a bucket name that is not a
    ///    legal one. A limit applied after the read is a limit on nothing, and skipping it for
    ///    the illegal-name case would make that case cheaper than the others — a difference an
    ///    attacker can measure.
    /// 2. **The document, through the mandatory cache.** Every negative answer — no document, no
    ///    bucket, no legal name, source failure — is the same `None` by the time it gets here.
    /// 3. **One answer or one refusal.** The refusal has a single constructor with no arguments,
    ///    so the four ways to reach it produce identical bytes.
    pub(super) async fn serve_preflight(
        &self,
        path: &str,
        resolved: ResolvedHost,
        preflight: &PreflightRequest<'_>,
        outcome: &mut Outcome<'_>,
        now: RequestNow,
        client_addr: Option<ClientAddr>,
    ) -> Response<Body> {
        let started = self.inner.authz_clock.monotonic();
        let bucket = preflight_bucket(path, &resolved);
        if self
            .inner
            .governor
            .try_acquire(&GovernorRequest::new(
                CORS_PREFLIGHT,
                bucket.as_ref(),
                None,
                client_addr,
                ClassKind::CorsPreflight,
            ))
            .await
            .is_err()
        {
            return outcome.refuse_for_load();
        }
        let document = match bucket.as_ref() {
            Some(name) => self.inner.cors.get(name, now).await,
            // An illegal bucket name, or a path that names no bucket at all. Answered exactly as
            // a bucket that does not exist is, and without a read.
            None => {
                return self
                    .refuse_preflight(outcome, PreflightRefusalCause::InvalidTarget, started)
                    .await;
            }
        };
        let Some(document) = document else {
            return self
                .refuse_preflight(outcome, PreflightRefusalCause::MissingDocument, started)
                .await;
        };
        match answer_preflight(&self.inner.cors_policy, Some(document.as_ref()), preflight) {
            PreflightOutcome::Allowed(headers) => preflight_response(&headers),
            PreflightOutcome::Refused => {
                self.refuse_preflight(outcome, PreflightRefusalCause::RuleMismatch, started)
                    .await
            }
        }
    }

    pub(super) async fn refuse_preflight(
        &self,
        outcome: &mut Outcome<'_>,
        cause: PreflightRefusalCause,
        started: MonotonicNow,
    ) -> Response<Body> {
        hold_failure_floor(self.inner.floor.failure_floor(), self.inner.authz_clock.as_ref(), started).await;
        outcome.refuse_preflight(cause)
    }

    /// The CORS decoration an ordinary response should carry, if any.
    ///
    /// Called once, after authorisation. `None` for a request with no usable `Origin`, for a path
    /// that names no bucket, and for a bucket with no CORS document. An origin no rule admits gets
    /// only `Vary: Origin`: the request is served and the browser withholds the answer from the
    /// page, while shared caches still keep origin-dependent answers separate.
    pub(super) async fn actual_cors(
        &self,
        headers: &http::HeaderMap,
        bucket: Option<&rustfs_gateway_types::BucketName>,
        method: &http::Method,
        now: RequestNow,
    ) -> Option<CorsDecoration> {
        // Legacy RustFS decorates every answer itself, after the pipeline (`decorate_legacy_cors`).
        if self.inner.legacy_cors.is_some() {
            return None;
        }
        let view = rustfs_gateway_http::HeaderView::new(headers);
        // Exactly one line, and one this runtime would be willing to echo. Two `Origin` lines are
        // refused here as they are on a preflight, and for the same cache-poisoning reason.
        let origin = (view.count(&rustfs_gateway_core::cors::ORIGIN) == 1)
            .then(|| view.get_str(&rustfs_gateway_core::cors::ORIGIN))
            .flatten()
            .filter(|origin| rustfs_gateway_core::cors::is_plausible_origin(origin))?;
        let document = self.inner.cors.get(bucket?, now).await?;
        Some(CorsDecoration {
            headers: answer_actual(&self.inner.cors_policy, Some(&document), origin, method.as_str()),
            vary_origin: true,
        })
    }

    /// What an ordinary request needs kept for its legacy RustFS CORS decoration: `None` without the
    /// setting, for an `OPTIONS` (answered by [`Self::serve_legacy_preflight`]), and for a request
    /// carrying no `Origin`.
    pub(super) fn legacy_cors_request<B>(&self, request: &Request<B>) -> Option<LegacyCorsRequest> {
        // Legacy-compat (rustfs/backlog#2684): legacy RustFS decorates every answer to a request
        // carrying `Origin`, a refusal before authentication included, so an anonymous caller makes
        // it read the bucket's document (through the cache here) and learns the bucket's rules from
        // any refusal. A preflight discloses the same rules, so nothing new is exposed, but the
        // read is a cost the gateway's own runtime only pays once a request is authorized. Kept so
        // browsers can read the refusals they read today; the intended future behaviour is the
        // gateway's decoration after authorization.
        let legacy = self.inner.legacy_cors.as_ref()?;
        if *request.method() == Method::OPTIONS {
            return None;
        }
        let bucket = match legacy.actual_plan(request.uri().path(), request.headers())? {
            ActualPlan::Bucket(name) => BucketName::materialize(name, &self.inner.names).ok(),
            ActualPlan::Fallback => None,
        };
        Some(LegacyCorsRequest {
            bucket,
            method: request.method().clone(),
            headers: CapturedHeaders::capture(request.headers()),
        })
    }

    /// Decorates `response` as legacy RustFS decorates an answer to a request carrying `Origin`:
    /// when the first path segment names a bucket with a document, the bucket's rules, replacing
    /// every `Access-Control-*` header already there; otherwise, unless the answer already allows an
    /// origin, the fallback headers.
    ///
    /// Legacy RustFS leaves an answer whose handler already allowed an origin alone. Its object
    /// handlers write the same bucket answer this computes, credentials included. Replacing their
    /// bucket headers here makes the operator's exact-origin credential policy authoritative,
    /// including over credentials a bridged handler hands over among its extra headers.
    pub(super) async fn decorate_legacy_cors(&self, request: &LegacyCorsRequest, response: &mut Response<Body>, now: RequestNow) {
        let Some(legacy) = self.inner.legacy_cors.as_ref() else {
            return;
        };
        let from_bucket = self
            .legacy_bucket_headers(request.bucket.as_ref(), &request.method, &request.headers, now)
            .await;
        let headers = response.headers_mut();
        match from_bucket {
            Some(pairs) => {
                // Legacy RustFS clears every `Access-Control-*` answer header before it writes the
                // bucket's, so a document with no matching rule leaves none.
                let cleared: Vec<HeaderName> = headers
                    .keys()
                    .filter(|name| name.as_str().starts_with("access-control-"))
                    .cloned()
                    .collect();
                for name in cleared {
                    headers.remove(name);
                }
                insert_all(headers, pairs);
            }
            None if headers.contains_key(ACCESS_CONTROL_ALLOW_ORIGIN) => {}
            None => {
                insert_all(headers, legacy.fallback_headers(&self.inner.cors_policy, &request.headers));
            }
        }
    }

    /// Answers an `OPTIONS` as legacy RustFS answers it, before routing and authentication.
    pub(super) async fn serve_legacy_preflight(
        &self,
        legacy: &crate::LegacyRustfsCors,
        path: &str,
        headers: &HeaderMap,
        outcome: &mut Outcome<'_>,
        now: RequestNow,
        client_addr: Option<ClientAddr>,
    ) -> Response<Body> {
        let started = self.inner.authz_clock.monotonic();
        let plan = legacy.preflight_plan(path, headers);
        let bucket = match plan {
            PreflightPlan::Bucket(name) => BucketName::materialize(name, &self.inner.names).ok(),
            PreflightPlan::BadRequest | PreflightPlan::Fallback => None,
        };
        if self
            .inner
            .governor
            .try_acquire(&GovernorRequest::new(
                CORS_PREFLIGHT,
                bucket.as_ref(),
                None,
                client_addr,
                ClassKind::CorsPreflight,
            ))
            .await
            .is_err()
        {
            return outcome.refuse_for_load();
        }
        let answer = match plan {
            PreflightPlan::BadRequest => None,
            PreflightPlan::Fallback => Some(legacy.fallback_headers(&self.inner.cors_policy, headers)),
            PreflightPlan::Bucket(_) => match self
                .legacy_bucket_headers(bucket.as_ref(), &Method::OPTIONS, headers, now)
                .await
            {
                Some(pairs) if pairs.iter().any(|(name, _)| *name == ACCESS_CONTROL_ALLOW_ORIGIN) => Some(pairs),
                Some(_) => {
                    hold_failure_floor(self.inner.floor.failure_floor(), self.inner.authz_clock.as_ref(), started).await;
                    return empty_answer(StatusCode::FORBIDDEN, Vec::new());
                }
                None => Some(legacy.fallback_headers(&self.inner.cors_policy, headers)),
            },
        };
        match answer {
            Some(pairs) => empty_answer(StatusCode::OK, pairs),
            None => {
                hold_failure_floor(self.inner.floor.failure_floor(), self.inner.authz_clock.as_ref(), started).await;
                empty_answer(StatusCode::BAD_REQUEST, Vec::new())
            }
        }
    }

    /// The headers a bucket's stored document gives the request, through the mandatory cache;
    /// `None` for a name the deployment's policy refuses, a bucket without a document, and an
    /// unreadable `Origin`, all of which legacy RustFS answers with its fallback headers.
    async fn legacy_bucket_headers(
        &self,
        bucket: Option<&BucketName>,
        method: &Method,
        headers: &impl LegacyHeaders,
        now: RequestNow,
    ) -> Option<Vec<(HeaderName, HeaderValue)>> {
        let document = self.inner.cors.get(bucket?, now).await?;
        bucket_headers(&self.inner.cors_policy, &document, method, headers)
    }
}

/// The bucket a preflight addresses, from the host when the host named one and from the path
/// otherwise.
///
/// **The host wins, and it has to.** On a virtual-hosted request the whole path is the object key,
/// so reading the first path segment would answer a preflight for a bucket called `key.txt` —
/// present, absent or somebody else's, at the caller's choice. `OPTIONS https://b.s3.example.com/`
/// would be worse: the path names nothing, the derivation returns `None`, and every browser
/// preflight against a virtual-hosted bucket is refused while the same request path-style is
/// served. Both are the same one-line mistake, and [`ResolvedHost::bucket`] is the answer to it —
/// the resolver already read the host, and this is not a second place that decides.
///
/// The path branch is reached only when the resolver reports [`Addressing::Path`], and it agrees
/// with `MetaView`'s split by construction: the first segment, and the resolver's own
/// [`TargetKind`] deciding whether there is a segment to take.
///
/// A name the bucket grammar refuses answers `None`, which the caller turns into the same refusal
/// a non-existent bucket gets. Telling a caller that a name is *illegal* rather than *absent* is
/// two probes away from an enumeration oracle.
///
/// [`Addressing::Path`]: crate::Addressing::Path
pub(crate) fn preflight_bucket(path: &str, resolved: &ResolvedHost) -> Option<rustfs_gateway_types::BucketName> {
    if preflight_uses_resolved_target() {
        if let Some(bucket) = resolved.bucket() {
            return Some(bucket.clone());
        }
        if !matches!(resolved.target, TargetKind::Bucket | TargetKind::Object) {
            return None;
        }
    }
    let trimmed = path.strip_prefix('/').unwrap_or(path);
    let first = trimmed.split('/').next().unwrap_or(trimmed);
    rustfs_gateway_types::BucketName::new(first).ok()
}

/// The response an allowed preflight goes out with: `200`, the headers, and no body.
fn preflight_response(headers: &CorsHeaders) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::OK;
    let map = response.headers_mut();
    for (name, value) in headers.iter() {
        map.insert(name, value.clone());
    }
    map.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from_static("0"));
    response
}

/// The CORS headers an ordinary response is decorated with, decided once authorisation was granted.
pub(super) struct CorsDecoration {
    pub(super) headers: Option<CorsHeaders>,
    pub(super) vary_origin: bool,
}

/// What [`S3Service::decorate_legacy_cors`] needs of a request the pipeline has consumed.
pub(super) struct LegacyCorsRequest {
    bucket: Option<BucketName>,
    method: Method,
    headers: CapturedHeaders,
}

/// Appends every comma-separated `Vary` token in `addition` that is not already present on
/// `headers` (matched ASCII case-insensitively), preserving existing cache dimensions.
fn merge_vary(headers: &mut HeaderMap, addition: &HeaderValue) {
    if !headers.contains_key(VARY) {
        headers.insert(VARY, addition.clone());
        return;
    }
    let Ok(added_text) = addition.to_str() else {
        headers.append(VARY, addition.clone());
        return;
    };
    let mut tokens: Vec<String> = Vec::new();
    for existing in headers.get_all(VARY) {
        let Ok(text) = existing.to_str() else {
            headers.append(VARY, addition.clone());
            return;
        };
        for raw in text.split(',') {
            let token = raw.trim();
            if !token.is_empty() && !tokens.iter().any(|seen| seen.eq_ignore_ascii_case(token)) {
                tokens.push(token.to_owned());
            }
        }
    }
    let mut changed = false;
    for raw in added_text.split(',') {
        let token = raw.trim();
        if !token.is_empty() && !tokens.iter().any(|seen| seen.eq_ignore_ascii_case(token)) {
            tokens.push(token.to_owned());
            changed = true;
        }
    }
    if !changed {
        return;
    }
    if let Ok(merged) = HeaderValue::from_str(&tokens.join(", ")) {
        headers.insert(VARY, merged);
    } else {
        headers.append(VARY, addition.clone());
    }
}

fn insert_all(headers: &mut HeaderMap, pairs: Vec<(HeaderName, HeaderValue)>) {
    for (name, value) in pairs {
        if name == VARY {
            merge_vary(headers, &value);
        } else {
            headers.insert(name, value);
        }
    }
}

/// A legacy RustFS preflight answer: `status`, `pairs`, and no content.
fn empty_answer(status: StatusCode, pairs: Vec<(HeaderName, HeaderValue)>) -> Response<Body> {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    insert_all(headers, pairs);
    headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
}
