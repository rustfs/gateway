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

//! The host's token verifiers on the request path: ADR-0042's query bearer verifier and
//! ADR-0054's header token verifier.
//!
//! Responsible for: turning a bearer or header-token admission into its verdict through the
//! installed host verifier, behind the panic boundary — a missing verifier, a refusal and a panic
//! are each a rejection, and a panic is also one `gateway_extension_panicked` event; removing the
//! claimed header from a request head before acceptance, so nothing accepted holds the token; accepting a token verdict only from the request's own admission; and
//! keeping the answer to a request served by its token out of a shared cache.
//! NOT responsible for: admitting a request, which is the security floor's, or anything a verdict
//! decides afterwards.
//! Upstream: `S3Service::run` and `S3Service::classify`. Downstream: the host's verifiers.

use std::sync::Arc;

use http::header::{CACHE_CONTROL, VARY};
use http::{HeaderMap, HeaderValue};
use rustfs_gateway_http::TransportExtensions;
use rustfs_gateway_sig::{AuthError, BearerAdmission, HeaderTokenAdmission, Identity, IdentityOrigin, Verdict};

use super::S3Service;
use crate::logging::{Extension, extension_panicked};
use crate::panic_boundary::contain_decision;
use crate::trace::RequestTrace;

/// The installed header token verifier with its type erased: the verdict of one admission, read
/// from one request's own transport values via the sealed facade bridge (ADR-0056).
pub(crate) type HeaderTokenVerify = Arc<dyn Fn(HeaderTokenAdmission, &TransportExtensions) -> Verdict + Send + Sync>;

impl S3Service {
    /// Removes the floor's claimed header from a head about to be accepted (ADR-0054), returning
    /// `true` when a header was actually removed. A refused alias stays: a request that carries
    /// one is refused before any context exists.
    ///
    /// The floor reads the token from the copy of the head taken before the wire seam. Removing
    /// the header here, after the seam and before acceptance, means the accepted request never
    /// holds it: not the authorization contexts, the handler context, the codec's header view or
    /// the committed-response context. Without a claim nothing is removed.
    pub(crate) fn withhold_header_token(&self, headers: &mut HeaderMap) -> bool {
        self.inner
            .floor
            .header_token_claim()
            .is_some_and(|claim| headers.remove(claim.header()).is_some())
    }

    /// Whether pre-acceptance processing may have diverged `parts.headers` from the pre-filter
    /// wire snapshot (`external-payload` logical-head rewrites, wire stage filters, or ADR-0054
    /// claimed header-token removal).
    #[inline]
    pub(crate) fn pre_accept_headers_mutated(has_filters: bool, withheld_header_token: bool) -> bool {
        cfg!(feature = "external-payload") || has_filters || withheld_header_token
    }

    /// Marks the answer to a request served by its header token as one caller's (ADR-0054).
    ///
    /// A shared cache keeps a response to a request that carried `Authorization` private unless
    /// the response says `public`, `s-maxage` or `must-revalidate` (RFC 9111 section 3.5), and
    /// gives a claimed extension header no such treatment. `Vary` names the claimed header
    /// beside whatever the response already varies on, and `private` is added to the response's
    /// `Cache-Control` unless one of those three, `private` or `no-store` is already there.
    pub(super) fn keep_out_of_shared_caches(&self, response: &mut HeaderMap, served_as: Option<&Identity>) {
        if let Some(claim) = self.inner.floor.header_token_claim()
            && served_as.is_some_and(|identity| identity.origin() == IdentityOrigin::HostToken)
        {
            mark_private(response, claim.header());
        }
    }

    /// Whether the caller's own head carries the floor's claimed header or a refused alias:
    /// credential work, like any other presented credential, and the one thing such a request is
    /// decided by. The floor answers it `403` or admits it, so nothing that answers a malformed
    /// AWS credential in its own words runs first, and an unrouted object-path form beside it
    /// keeps the head-only refusal with its form unread.
    pub(crate) fn header_token_presented(&self, headers: &HeaderMap) -> bool {
        self.inner
            .floor
            .header_token_claim()
            .is_some_and(|claim| claim.presented(headers))
    }

    /// The verdict of a bearer admission on this request's own raw path (ADR-0042).
    pub(super) fn bearer_verdict(
        &self,
        admission: BearerAdmission,
        raw_path: &str,
        trace: &RequestTrace,
        operation: &'static str,
    ) -> Verdict {
        let Some(verifier) = &self.inner.bearer_token_verifier else {
            return Verdict::reject(AuthError::AccessDenied);
        };
        contain_decision(|| {
            rustfs_gateway_sig::__facade_internal::verify_bearer(
                rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
                admission,
                verifier.as_ref(),
                raw_path,
            )
        })
        .unwrap_or_else(|()| {
            extension_panicked(Extension::BearerVerifier, trace.request_id(), operation);
            Verdict::reject(AuthError::AccessDenied)
        })
    }

    /// The verdict of a header-token admission, from what the host established in this request's
    /// own state (ADR-0054). Never anonymous: every path but an accepted identity is a rejection.
    pub(super) fn header_token_verdict(
        &self,
        admission: HeaderTokenAdmission,
        server_state: &TransportExtensions,
        trace: &RequestTrace,
        operation: &'static str,
    ) -> Verdict {
        let Some(verifier) = &self.inner.header_token_verifier else {
            return Verdict::reject(AuthError::AccessDenied);
        };
        contain_decision(|| verifier(admission, server_state)).unwrap_or_else(|()| {
            extension_panicked(Extension::HeaderTokenVerifier, trace.request_id(), operation);
            Verdict::reject(AuthError::AccessDenied)
        })
    }
}

/// The `Cache-Control` directives that already decide whether a shared cache may keep a
/// response: the three by which RFC 9111 section 3.5 lets one store an answer to an authenticated
/// request, and the two that forbid it.
const DECIDES_SHARING: [&str; 5] = ["public", "s-maxage", "must-revalidate", "private", "no-store"];

/// `Vary` on `claimed`, appended beside what `response` already varies on, and
/// `Cache-Control: private` appended unless a `Cache-Control` of the response already decides
/// sharing. Directive names are read from every `Cache-Control` line, ignoring ASCII case and
/// any argument. A lifetime alone does not decide sharing, so it gains `private`.
fn mark_private(response: &mut HeaderMap, claimed: &'static str) {
    response.append(VARY, HeaderValue::from_static(claimed));
    let decided = response.get_all(CACHE_CONTROL).iter().any(|line| {
        line.as_bytes().split(|byte| *byte == b',').any(|directive| {
            let name = directive.split(|byte| *byte == b'=').next().unwrap_or_default().trim_ascii();
            DECIDES_SHARING
                .iter()
                .any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
        })
    });
    if !decided {
        response.append(CACHE_CONTROL, HeaderValue::from_static("private"));
    }
}

/// `verdict`, unless it is a token verdict this request's own floor admission did not lead to.
///
/// Host code can mint a bearer or header-token verdict from an admission of its own making and
/// hand it back through an extension point. Such a verdict was earned by another request, or by
/// none, and is refused: a token verdict is accepted only on the arm that admitted its token.
pub(super) fn from_own_admission(verdict: Verdict, bearer_admitted: bool, header_token_admitted: bool) -> Verdict {
    let foreign = (verdict.bearer_receipt().is_some() && !bearer_admitted)
        || (verdict.header_token_receipt().is_some() && !header_token_admitted);
    if foreign {
        Verdict::reject(AuthError::AccessDenied)
    } else {
        verdict
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(headers: &HeaderMap, name: http::header::HeaderName) -> Vec<&[u8]> {
        headers.get_all(name).iter().map(HeaderValue::as_bytes).collect()
    }

    fn marked(chosen: &[&'static str]) -> HeaderMap {
        let mut response = HeaderMap::new();
        for value in chosen {
            response.append(CACHE_CONTROL, HeaderValue::from_static(value));
        }
        mark_private(&mut response, "x-auth-token");
        response
    }

    /// Positive — a bare response gains both headers, and one that already varies keeps what it
    /// varied on beside the claimed header.
    #[test]
    fn a_marked_response_varies_on_the_claimed_header_and_is_private() {
        let bare = marked(&[]);
        assert_eq!(values(&bare, VARY), [b"x-auth-token"]);
        assert_eq!(values(&bare, CACHE_CONTROL), [b"private"]);

        let mut varying = HeaderMap::new();
        varying.insert(VARY, HeaderValue::from_static("Origin"));
        mark_private(&mut varying, "x-auth-token");
        assert_eq!(values(&varying, VARY), [&b"Origin"[..], b"x-auth-token"]);
        assert_eq!(values(&varying, CACHE_CONTROL), [b"private"]);
    }

    /// Negative — a `Cache-Control` that names none of the directives RFC 9111 section 3.5 lets
    /// a shared cache store an authenticated response by, and neither `private` nor `no-store`,
    /// gains `private` beside what the handler chose: a lifetime alone must not make one
    /// caller's answer a shared cache's to replay. On one line, on two, and in any case.
    #[test]
    fn n_a_cache_control_that_does_not_allow_sharing_gains_private() {
        let lifetimes: [&[&'static str]; 6] = [
            &["max-age=3600"],
            &["MAX-AGE=3600"],
            &["max-age=3600, immutable"],
            &["no-cache"],
            &["max-age=60", "stale-while-revalidate=30"],
            &["no-transform", "max-age=60, immutable"],
        ];
        for chosen in lifetimes {
            let response = marked(chosen);
            let mut expected: Vec<&[u8]> = chosen.iter().map(|value| value.as_bytes()).collect();
            expected.push(b"private");
            assert_eq!(values(&response, CACHE_CONTROL), expected, "{chosen:?}");
            assert_eq!(values(&response, VARY), [b"x-auth-token"], "{chosen:?}");
        }
        // A directive that merely contains one of the names is not that directive.
        for lookalike in ["x-public-ish=1, max-age=60", "max-age=60, privateer", "community=\"public\""] {
            let response = marked(&[lookalike]);
            assert_eq!(values(&response, CACHE_CONTROL), [lookalike.as_bytes(), b"private"], "{lookalike}");
        }
    }

    /// Positive — a `Cache-Control` that names `public`, `s-maxage` or `must-revalidate` (what
    /// section 3.5 lets a shared cache store by), or `private` or `no-store`, is left exactly as
    /// the handler chose it, in any letter case, with or without an argument, on whichever of
    /// several lines it stands; the response still varies on the claimed header.
    #[test]
    fn a_cache_control_that_already_decides_sharing_is_kept_as_the_handler_chose_it() {
        let decided: [&[&'static str]; 11] = [
            &["public, max-age=60"],
            &["PUBLIC"],
            &["max-age=60, Public"],
            &["s-maxage=120"],
            &["max-age=1, S-MaxAge=2"],
            &["must-revalidate, max-age=60"],
            &["no-store"],
            &["private, max-age=5"],
            &["Private=\"set-cookie\""],
            &["max-age=60", "public"],
            &["max-age=60 , \tmust-revalidate"],
        ];
        for chosen in decided {
            let response = marked(chosen);
            let expected: Vec<&[u8]> = chosen.iter().map(|value| value.as_bytes()).collect();
            assert_eq!(values(&response, CACHE_CONTROL), expected, "{chosen:?}");
            assert_eq!(values(&response, VARY), [b"x-auth-token"], "{chosen:?}");
        }
    }

    #[tokio::test]
    #[allow(clippy::expect_used, clippy::unwrap_used)] // Test fixtures fail loudly on invalid setup.
    async fn header_map_reuse_preserves_unmodified_headers_and_flips_on_mutation() {
        use std::sync::{Arc, Mutex};

        use bytes::Bytes;
        use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
        use rustfs_gateway_core::{Handler, HandlerResult, Req, Resp};
        use rustfs_gateway_sig::{
            AmzDate, PayloadMode, RegionSet, SigService, SigV4Signer, SigningCredentials, SigningRequest, SigningScope,
        };
        use rustfs_gateway_types::dto;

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

        // 1. Bidirectional flag & token-removal checks: false on untouched input (outside external-payload),
        // true when either a wire filter is installed or a claimed header token is removed.
        #[cfg(not(feature = "external-payload"))]
        assert!(
            !S3Service::pre_accept_headers_mutated(false, false),
            "untouched headers must reuse the pre-filter HeaderMap"
        );
        #[cfg(feature = "external-payload")]
        assert!(
            S3Service::pre_accept_headers_mutated(false, false),
            "external-payload logical-head rewrites must disable pre-filter HeaderMap reuse"
        );
        assert!(S3Service::pre_accept_headers_mutated(true, false));
        assert!(S3Service::pre_accept_headers_mutated(false, true));

        let captured = Arc::new(Mutex::new(None));
        let service = base_builder(Arc::clone(&captured)).build().expect("service");
        let mut raw_headers = HeaderMap::new();
        raw_headers.insert(HeaderName::from_static("x-custom-echo"), HeaderValue::from_static("untouched"));
        assert!(!service.withhold_header_token(&mut raw_headers));

        struct PrivateToken;
        struct RejectTokenVerifier;
        impl rustfs_gateway_sig::HeaderTokenVerifier for RejectTokenVerifier {
            type Established = PrivateToken;
            fn identity(
                &self,
                _established: &Self::Established,
                _now: rustfs_gateway_sig::RequestNow,
            ) -> Result<Identity, rustfs_gateway_sig::HeaderTokenRefused> {
                Err(rustfs_gateway_sig::HeaderTokenRefused)
            }
        }
        let claim = rustfs_gateway_sig::HeaderTokenClaim::new("x-auth-token").expect("valid claim");
        let token_service = base_builder(Arc::new(Mutex::new(None)))
            .host_verified_header_token(claim, RejectTokenVerifier)
            .build()
            .expect("token service");
        assert!(
            !token_service.withhold_header_token(&mut raw_headers),
            "claimed service must report false when the claimed header is absent"
        );
        raw_headers.insert(HeaderName::from_static("x-auth-token"), HeaderValue::from_static("secret-tok"));
        assert!(
            token_service.withhold_header_token(&mut raw_headers),
            "claimed service must remove the claimed header and report true"
        );
        assert!(!raw_headers.contains_key("x-auth-token"));
        let resp = service
            .call_bytes(signed_list_request(&[("x-custom-echo", "untouched")]))
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let seen = captured.lock().expect("lock").take().expect("handler ran");
        assert_eq!(seen.get("x-custom-echo").and_then(|v| v.to_str().ok()), Some("untouched"));

        // 2. Wire filter disables pre-filter header reuse so handler observes post-filter accepted headers.
        let filtered_captured = Arc::new(Mutex::new(None));
        let filtered = base_builder(Arc::clone(&filtered_captured))
            .stage_filter(AddHeaderFilter)
            .build()
            .expect("filtered service");
        let resp = filtered.call_bytes(signed_list_request(&[])).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let seen = filtered_captured.lock().expect("lock").take().expect("handler ran");
        assert_eq!(seen.get("x-wire-added").and_then(|v| v.to_str().ok()), Some("from-filter"));
    }
}
