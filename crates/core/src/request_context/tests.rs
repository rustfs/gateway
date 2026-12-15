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

//! Unit tests for the handler request context (ADR-0022).
//!
//! Responsible for: what `RequestContextView::from_pipeline` builds from a verdict and an accepted
//! request — no context for a rejected verdict; no principal, scope or secret for an anonymous
//! one; every accepted line byte for byte — and that `Debug` prints no header value or query.
//! NOT responsible for: the pipeline that builds one context per request (the facade's
//! `request_context_runtime` test) or the compile-time guarantees (the doctests on the types).
//! Upstream: `super`. Downstream: nothing.

use bytes::Bytes;
use rustfs_gateway_http::Limits;
use rustfs_gateway_sig::{
    Admission, AuthError, OperationFloor, RawQuery, RequestNow, SecurityFloor, SigService, Verdict, WireView,
};

use super::*;

/// Routing and dispatch should move a handle even before the handler owns its request.
#[test]
fn the_request_view_is_one_word_before_dispatch() {
    assert_eq!(size_of::<RequestContextView>(), size_of::<usize>());
}

fn wire(target: &str, headers: &[(&str, &[u8])]) -> WireRequest<Bytes> {
    let mut builder = http::Request::builder()
        .method(Method::HEAD)
        .uri(target)
        .header("host", "s3.example.com");
    for (name, value) in headers {
        builder = builder.header(*name, http::HeaderValue::from_bytes(value).expect("a fixture value"));
    }
    let request = builder.body(Bytes::new()).expect("a fixture request");
    WireRequest::accept(request, &Limits::default()).expect("an accepted fixture")
}

/// An anonymous verdict, obtained the only way one can be: a floor that admits a request which
/// presented nothing.
fn anonymous_verdict(wire: &WireRequest<Bytes>) -> Verdict {
    let headers = {
        let mut map = HeaderMap::new();
        for (name, value) in wire.headers().iter_raw() {
            map.append(name.clone(), value.clone());
        }
        map
    };
    let floor = SecurityFloor::new().delegate_anonymous_to_authorizer_after_listing_in_the_posture_report();
    let view = WireView::new(&headers, RawQuery::new(wire.query().as_str()));
    match floor.admit(
        view,
        &OperationFloor::builtin("HeadObject", SigService::S3),
        RequestNow::from_unix_seconds(0),
    ) {
        Ok(Admission::Anonymous(evidence)) => Verdict::anonymous(evidence),
        _ => panic!("the fixture presents no credentials"),
    }
}

fn path_style() -> Addressed {
    Addressed {
        style: AddressingStyle::Path,
        bucket: None,
        key: None,
    }
}

/// Negative — a rejected verdict builds no context, so a handler is never handed one.
#[test]
fn a_rejected_verdict_builds_no_context() {
    let wire = wire("/photos/a.jpg", &[]);
    let verdict = Verdict::reject(AuthError::SignatureDoesNotMatch);
    assert!(RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).is_none());
}

/// Negative — a secret handed to an anonymous request is dropped: there is no principal to
/// carry it, and no scope either.
#[test]
fn an_anonymous_context_has_no_principal_scope_or_secret_even_when_handed_one() {
    let wire = wire("/photos/a.jpg", &[]);
    let verdict = anonymous_verdict(&wire);
    let context = RequestContextView::from_pipeline(
        "HeadObject",
        &wire,
        path_style(),
        &verdict,
        Some(SecretBytes::new(b"handed-to-nobody")),
    )
    .expect("an anonymous request has a context");
    assert!(context.is_anonymous());
    assert!(context.principal().is_none());
    assert!(context.verified_scope().is_none());
    assert!(!format!("{context:?}").contains("handed-to-nobody"));
}

/// Negative — a detached context is anonymous and carries no line, no bucket and no key.
#[test]
fn a_detached_context_is_anonymous_and_carries_nothing() {
    let context = RequestContextView::detached("HeadObject");
    assert_eq!(context.operation(), "HeadObject");
    assert!(context.is_anonymous() && context.verified_scope().is_none());
    assert_eq!(context.headers().iter_raw().count(), 0);
    assert!(context.bucket().is_none() && context.key().is_none());
}

/// Negative — `Debug` prints header names and the query's length, never a value: a query value
/// and an SSE-C key header stay out of the rendering.
#[test]
fn debug_prints_no_header_value_and_no_query() {
    let wire = wire(
        "/photos/a.jpg?uploadId=querysignaturevalue",
        &[("x-amz-server-side-encryption-customer-key", b"customerkeyvalue")],
    );
    let verdict = anonymous_verdict(&wire);
    let context = RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).expect("a context");
    let rendering = format!("{context:?}");
    assert!(!rendering.contains("querysignaturevalue"), "{rendering}");
    assert!(!rendering.contains("customerkeyvalue"), "{rendering}");
    assert!(rendering.contains("x-amz-server-side-encryption-customer-key"), "{rendering}");
}

/// Positive — every accepted line is copied byte for byte, an unreadable unrelated value and
/// both lines of a repeated name included.
#[test]
fn every_accepted_line_is_copied_byte_for_byte() {
    let wire = wire("/photos/a.jpg", &[("x-proxy-note", b"caf\xe9"), ("x-list", b"one"), ("x-list", b"two")]);
    let verdict = anonymous_verdict(&wire);
    let context = RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).expect("a context");
    let lines: Vec<(&str, &[u8])> = context
        .headers()
        .iter_raw()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect();
    let expected: Vec<(&str, &[u8])> = wire
        .headers()
        .iter_raw()
        .map(|(name, value)| (name.as_str(), value.as_bytes()))
        .collect();
    assert_eq!(lines, expected);
    assert!(lines.contains(&("x-proxy-note", b"caf\xe9".as_slice())));
}

#[derive(Clone, Debug)]
struct TransportNote(&'static str);

fn transport_wire() -> WireRequest<Bytes> {
    let request = http::Request::builder()
        .method(Method::HEAD)
        .uri("/photos/a.jpg")
        .header("host", "s3.example.com")
        .extension(TransportNote("transport-secret-sentinel"))
        .body(Bytes::new())
        .expect("fixture request");
    WireRequest::accept(request, &Limits::default()).expect("accepted transport request")
}

#[test]
fn transport_values_keep_their_identity_across_body_mapping_and_handler_context() {
    let wire = transport_wire();
    let view = wire.transport_extensions().clone();
    let original = view.get::<TransportNote>().expect("transport marker");
    let wire = wire.map_body(|body| body);
    let verdict = anonymous_verdict(&wire);
    let context =
        RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).expect("an accepted context");
    let received = context.transport_extensions().get::<TransportNote>().expect("handler marker");
    assert!(core::ptr::eq(original, received));
    assert_eq!(received.0, "transport-secret-sentinel");
}

#[test]
fn absent_transport_types_are_not_invented() {
    let wire = transport_wire();
    let verdict = anonymous_verdict(&wire);
    let context =
        RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).expect("an accepted context");
    assert!(context.transport_extensions().get::<usize>().is_none());
    assert!(
        RequestContextView::detached("HeadObject")
            .transport_extensions()
            .get::<TransportNote>()
            .is_none()
    );
}

#[test]
fn transport_values_do_not_leak_through_debug() {
    let wire = transport_wire();
    let verdict = anonymous_verdict(&wire);
    let context =
        RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).expect("an accepted context");
    for rendered in [format!("{:?}", wire.transport_extensions()), format!("{context:?}")] {
        assert!(!rendered.contains("transport-secret-sentinel"));
    }
}

#[test]
fn rejected_transport_requests_cannot_construct_a_handler_context() {
    let wire = transport_wire();
    let verdict = Verdict::reject(AuthError::SignatureDoesNotMatch);
    assert!(RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).is_none());
}

/// The request target a handler must rebuild what it was sent from (rustfs/gateway#1148): an
/// origin-form HTTP/1.1 target names no scheme and no authority, an absolute-form one names both,
/// and an HTTP/2 request names both and its version.
#[test]
fn the_context_holds_the_target_as_the_transport_handed_it_over() {
    let origin = wire("/photos/a.jpg", &[]);
    let context = RequestContextView::from_pipeline("HeadObject", &origin, path_style(), &anonymous_verdict(&origin), None)
        .expect("an anonymous context");
    assert_eq!(
        (context.version(), context.target_scheme(), context.target_authority()),
        (Version::HTTP_11, None, None)
    );

    let absolute = wire("http://s3.example.com/photos/a.jpg", &[]);
    let context = RequestContextView::from_pipeline("HeadObject", &absolute, path_style(), &anonymous_verdict(&absolute), None)
        .expect("an anonymous context");
    assert_eq!(
        (context.target_scheme(), context.target_authority()),
        (Some("http"), Some("s3.example.com"))
    );

    let request = http::Request::builder()
        .method(Method::HEAD)
        .version(Version::HTTP_2)
        .uri("https://s3.example.com:9000/photos/a.jpg")
        .body(Bytes::new())
        .expect("a fixture request");
    let h2 = WireRequest::accept(request, &Limits::default()).expect("an accepted fixture");
    let context = RequestContextView::from_pipeline("HeadObject", &h2, path_style(), &anonymous_verdict(&h2), None)
        .expect("an anonymous context");
    assert_eq!(
        (context.version(), context.target_scheme(), context.target_authority()),
        (Version::HTTP_2, Some("https"), Some("s3.example.com:9000"))
    );
}

#[test]
fn n_cloning_a_context_keeps_raw_authority_distinct_from_the_normalized_host() {
    let request = http::Request::builder()
        .method(Method::HEAD)
        .version(Version::HTTP_2)
        .uri("https://S3.Example.COM:9000/photos/a%2Fb.jpg?partNumber=2")
        .body(Bytes::new())
        .expect("a fixture request");
    let wire = WireRequest::accept(request, &Limits::default()).expect("an accepted fixture");
    let context = RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &anonymous_verdict(&wire), None)
        .expect("an anonymous context");
    let copy = context.clone_without_caller_secret();
    drop(context);
    drop(wire);
    assert_eq!(copy.raw_path(), "/photos/a%2Fb.jpg");
    assert_eq!(copy.raw_query(), "partNumber=2");
    assert_eq!(copy.host(), "s3.example.com:9000");
    assert_eq!(copy.target_scheme(), Some("https"));
    assert_eq!(copy.target_authority(), Some("S3.Example.COM:9000"));
}

#[test]
fn n_a_path_cannot_run_into_the_host_when_the_target_has_no_authority() {
    let wire = wire("/s3.example.com//?x=y", &[]);
    let context = RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &anonymous_verdict(&wire), None)
        .expect("an anonymous context");
    assert_eq!(context.raw_path(), "/s3.example.com//");
    assert_eq!(context.host(), "s3.example.com");
    assert_eq!((context.target_scheme(), context.target_authority()), (None, None));
}

/// Negative — a detached context names no target, and `Debug` states whether a target authority
/// was carried rather than printing a second copy of the host.
#[test]
fn n_a_detached_context_names_no_target_and_debug_prints_only_the_authoritys_presence() {
    let detached = RequestContextView::detached("HeadObject");
    assert_eq!(
        (detached.version(), detached.target_scheme(), detached.target_authority()),
        (Version::HTTP_11, None, None)
    );
    let absolute = wire("http://s3.example.com/photos/a.jpg", &[]);
    let context = RequestContextView::from_pipeline("HeadObject", &absolute, path_style(), &anonymous_verdict(&absolute), None)
        .expect("an anonymous context");
    let printed = format!("{context:?}");
    assert!(printed.contains("target_authority: true"), "{printed}");
    assert!(printed.contains("target_scheme: Some(\"http\")"), "{printed}");
    let origin = wire("/photos/a.jpg", &[]);
    let context = RequestContextView::from_pipeline("HeadObject", &origin, path_style(), &anonymous_verdict(&origin), None)
        .expect("an anonymous context");
    assert!(format!("{context:?}").contains("target_authority: false"));
}

#[test]
fn external_context_copy_preserves_verified_bearer_state() {
    use rustfs_gateway_sig::{BearerGrant, BearerRefused, BearerTokenRequest, BearerTokenVerifier};
    use std::sync::Arc;

    struct VerifiedDownload;

    impl BearerTokenVerifier for VerifiedDownload {
        fn verify(&self, request: &BearerTokenRequest<'_>) -> Result<BearerGrant, BearerRefused> {
            let identity = Identity::new("zip-downloader").expect("valid fixture identity");
            Ok(BearerGrant::new(identity, request.resource(), i64::MAX, Arc::new(42u16)))
        }
    }

    let headers = http::HeaderMap::new();
    let operation = rustfs_gateway_sig::__facade_internal::with_query_bearer_claim(
        rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
        OperationFloor::custom("fixture:Download", SigService::S3),
        rustfs_gateway_sig::QueryBearerClaim::new("token", ".zip"),
    );
    let wire_view = WireView::new(&headers, RawQuery::new("token=fixture"));
    let admission = SecurityFloor::new().admit(wire_view, &operation, RequestNow::from_unix_seconds(1));
    let Ok(Admission::Bearer(admission)) = admission else { panic!("expected bearer admission") };
    let verdict = rustfs_gateway_sig::__facade_internal::verify_bearer(
        rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
        admission,
        &VerifiedDownload,
        "/downloads/fixture.zip",
    );
    let req_wire = wire("/downloads/fixture.zip?note=1&token=fixture", &[]);
    let context = RequestContextView::from_pipeline("fixture:Download", &req_wire, path_style(), &verdict, None)
        .expect("verified bearer context");
    let copy = context.clone_without_caller_secret();
    let verified = copy
        .bearer()
        .and_then(|bearer| bearer.state::<u16>().map(|state| (bearer.identity().access_key_id(), *state)));
    assert_eq!(verified, Some(("zip-downloader", 42)));
    assert_eq!(copy.raw_query(), "note=1");
}

#[test]
fn external_context_copy_preserves_request_facts_without_copying_the_caller_secret() {
    let wire = transport_wire();
    let verdict = anonymous_verdict(&wire);
    let mut context =
        RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None).expect("valid context fixture");
    context.0.principal = Some(RequestPrincipal {
        identity: Identity::new("fixture-access-key").expect("valid context fixture"),
        scheme: AuthenticatedScheme {
            family: SigFamily::V4,
            location: SigLocation::Header,
            service: SigService::S3,
            temporary: false,
        },
        scope: None,
        secret: Some(CallerSecretKey(SecretBytes::new(b"private-caller-key"))),
        verified_form_session_token: None,
    });
    let copy = context.clone_without_caller_secret();
    assert_eq!(copy.operation(), context.operation());
    assert_eq!(copy.raw_path(), context.raw_path());
    assert_eq!(copy.principal().expect("valid context fixture").access_key_id(), "fixture-access-key");
    assert!(
        copy.principal()
            .expect("valid context fixture")
            .secret_key_from_authenticator_lookup()
            .is_none()
    );
    assert!(
        context
            .principal()
            .expect("valid context fixture")
            .secret_key_from_authenticator_lookup()
            .is_some()
    );
    assert!(core::ptr::eq(
        copy.transport_extensions()
            .get::<TransportNote>()
            .expect("valid context fixture"),
        context
            .transport_extensions()
            .get::<TransportNote>()
            .expect("valid context fixture")
    ));
}

/// A header-token verdict naming `principal`, obtained the only way one can be: the floor admits
/// a request by its claim, and a host verifier reports the identity (ADR-0054).
fn header_token_verdict(principal: &'static str) -> Verdict {
    use rustfs_gateway_sig::{HeaderTokenClaim, HeaderTokenRefused, HeaderTokenVerifier};

    /// What a host's outer layer leaves in the request it authenticated.
    #[derive(Clone)]
    struct Established(&'static str);
    struct Names;

    impl HeaderTokenVerifier for Names {
        type Established = Established;

        fn identity(&self, established: &Established, _now: RequestNow) -> Result<Identity, HeaderTokenRefused> {
            Identity::new(established.0).map_err(|_| HeaderTokenRefused)
        }
    }

    let mut headers = HeaderMap::new();
    headers.insert("x-auth-token", http::HeaderValue::from_static("header-token-sentinel"));
    let floor = SecurityFloor::new().with_header_token_claim(HeaderTokenClaim::new("x-auth-token").expect("a legal claim"));
    let view = WireView::new(&headers, RawQuery::new(""));
    let operation = OperationFloor::builtin("HeadObject", SigService::S3);
    let Ok(Admission::HeaderToken(admission)) = floor.admit(view, &operation, RequestNow::from_unix_seconds(1)) else {
        panic!("the fixture presents only the claimed header");
    };
    let mut carrier = http::Request::builder()
        .uri("/")
        .header("host", "s3.example.com")
        .body(())
        .expect("a fixture request");
    carrier.extensions_mut().insert(Established(principal));
    let accepted = WireRequest::accept(carrier, &Limits::default()).expect("an accepted fixture");
    rustfs_gateway_sig::__facade_internal::verify_header_token(
        rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
        admission,
        &Names,
        accepted.transport_extensions(),
    )
}

/// Positive — a header-token verdict builds a context that names the host-established principal
/// through its own accessor: it is not anonymous, and it is not a signed principal.
#[test]
fn a_header_token_verdict_names_its_principal_and_no_signed_one() {
    let wire = wire("/photos/a.jpg", &[]);
    let verdict = header_token_verdict("KEYSTONEUSER");
    let context = RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &verdict, None)
        .expect("a verified request has a context");
    assert_eq!(context.header_token_principal().map(Identity::access_key_id), Some("KEYSTONEUSER"));
    assert!(!context.is_anonymous());
    assert!(context.principal().is_none() && context.bearer().is_none() && context.verified_scope().is_none());
    let copy = context.clone_without_caller_secret();
    assert_eq!(copy.header_token_principal().map(Identity::access_key_id), Some("KEYSTONEUSER"));
    assert!(!copy.is_anonymous());
    assert!(format!("{context:?}").contains("KEYSTONEUSER"));
}

/// Negative — no other verdict yields a header-token principal: an anonymous request, a detached
/// context and a refused verification have none, and a caller secret handed beside a header-token
/// verdict is dropped, because there is no signed principal to carry it.
#[test]
fn n_only_a_header_token_verdict_yields_a_header_token_principal() {
    let wire = wire("/photos/a.jpg", &[]);
    let anonymous = RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &anonymous_verdict(&wire), None)
        .expect("an anonymous request has a context");
    assert!(anonymous.header_token_principal().is_none() && anonymous.is_anonymous());
    assert!(RequestContextView::detached("HeadObject").header_token_principal().is_none());

    // An identity that cannot enter an audit record is refused by the verifier: no context at all.
    let refused = header_token_verdict("line\r\nbreak");
    assert_eq!(refused.rejection(), Some(AuthError::AccessDenied));
    assert!(RequestContextView::from_pipeline("HeadObject", &wire, path_style(), &refused, None).is_none());

    let verdict = header_token_verdict("KEYSTONEUSER");
    let context = RequestContextView::from_pipeline(
        "HeadObject",
        &wire,
        path_style(),
        &verdict,
        Some(SecretBytes::new(b"handed-to-nobody")),
    )
    .expect("a verified request has a context");
    assert!(context.principal().is_none());
    assert!(!format!("{context:?}").contains("handed-to-nobody"));
}

#[test]
fn only_aws_post_form_session_verdicts_project_the_verified_token() {
    use rustfs_gateway_sig::{AuthScheme, CtBytes, Signature};

    const TOKEN: &str = "fixture-issued-form-token";
    let wire = wire(
        "/example-bucket?X-Amz-Security-Token=query-token",
        &[("x-amz-security-token", b"header-token")],
    );
    for (operation, family, location, temporary, expected) in [
        ("PostObject", SigFamily::V4, SigLocation::FormField, true, true),
        ("PostObject", SigFamily::V2, SigLocation::FormField, true, true),
        ("PostObject", SigFamily::V4, SigLocation::Header, true, false),
        ("PostObject", SigFamily::V4, SigLocation::Query, true, false),
        ("PostObject", SigFamily::V4a, SigLocation::FormField, true, false),
        ("GetObject", SigFamily::V4, SigLocation::FormField, true, false),
        ("PostObject", SigFamily::V4, SigLocation::FormField, false, false),
    ] {
        let signature = match family {
            SigFamily::V2 => Signature::HmacSha1(CtBytes::from_array([7; 20])),
            SigFamily::V4a => Signature::EcdsaP256(CtBytes::from_array([7; 64])),
            _ => Signature::HmacSha256(CtBytes::from_array([7; 32])),
        };
        let proof = signature.ct_verify(&signature).expect("fixture match");
        let sig_identity = if temporary {
            SigIdentity::Session {
                token: SessionToken::new(TOKEN).expect("fixture token"),
            }
        } else {
            SigIdentity::LongTerm
        };
        let verdict = Verdict::authenticated(
            Identity::new("AKIDEXAMPLE").expect("fixture identity"),
            AuthScheme::new(family, location, sig_identity, SigService::S3),
            proof,
        );
        let context = RequestContextView::from_pipeline(operation, &wire, path_style(), &verdict, None).expect("context");
        let token = context.principal().expect("verified principal").verified_form_session_token();
        if expected {
            assert!(token.is_some_and(|token| token.ct_verify(TOKEN.as_bytes()).is_ok()));
        } else {
            assert!(token.is_none(), "{operation} {family:?} {location:?}");
        }
        assert!(!format!("{context:?}").contains(TOKEN));
        assert!(
            context
                .clone_without_caller_secret()
                .principal()
                .expect("copied principal")
                .verified_form_session_token()
                .is_none()
        );
    }
}

fn signed_fixture_verdict(principal: &str) -> Verdict {
    use rustfs_gateway_sig::{AuthScheme, CtBytes, Signature};

    let signature = Signature::HmacSha256(CtBytes::from_array([9; 32]));
    let proof = signature.ct_verify(&signature).expect("fixture match");
    Verdict::authenticated(
        Identity::new(principal).expect("fixture identity"),
        AuthScheme::sigv4_header(SigIdentity::LongTerm, SigService::S3),
        proof,
    )
}

fn bearer_fixture_verdict(operation_name: &'static str, principal: &'static str, state: u16) -> Verdict {
    use rustfs_gateway_sig::{BearerGrant, BearerRefused, BearerTokenRequest, BearerTokenVerifier};

    struct FixtureHost {
        principal: &'static str,
        state: u16,
    }
    impl BearerTokenVerifier for FixtureHost {
        fn verify(&self, request: &BearerTokenRequest<'_>) -> Result<BearerGrant, BearerRefused> {
            let identity = Identity::new(self.principal).map_err(|_| BearerRefused)?;
            Ok(BearerGrant::new(identity, request.resource(), i64::MAX, Arc::new(self.state)))
        }
    }

    let headers = HeaderMap::new();
    let operation = rustfs_gateway_sig::__facade_internal::with_query_bearer_claim(
        rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
        OperationFloor::custom(operation_name, SigService::S3),
        rustfs_gateway_sig::QueryBearerClaim::new("token", ".zip"),
    );
    let view = WireView::new(&headers, RawQuery::new("token=secret-sentinel"));
    let Ok(Admission::Bearer(admission)) = SecurityFloor::new().admit(view, &operation, RequestNow::from_unix_seconds(1)) else {
        panic!("expected bearer admission");
    };
    rustfs_gateway_sig::__facade_internal::verify_bearer(
        rustfs_gateway_sig::__facade_internal::FacadeSeal::new(),
        admission,
        &FixtureHost { principal, state },
        "/downloads/archive.zip",
    )
}

#[test]
fn n_from_pipeline_strips_bearer_token_from_raw_query() {
    let verdict = bearer_fixture_verdict("fixture:ZipDownload", "ALICE", 11);
    for (target, expected_query) in [
        ("/downloads/archive.zip?note=1&token=secret-sentinel&z=2", "note=1&z=2"),
        ("/downloads/archive.zip?token=secret-sentinel&other=kept", "other=kept"),
        ("/downloads/archive.zip?token=secret-sentinel", ""),
    ] {
        let req_wire = wire(target, &[]);
        let context = RequestContextView::from_pipeline("fixture:ZipDownload", &req_wire, path_style(), &verdict, None)
            .expect("bearer context");
        assert_eq!(context.raw_query(), expected_query, "{target}");
        assert!(!context.raw_query().contains("secret-sentinel"), "{target}");
        assert_eq!(context.bearer().and_then(|b| b.state::<u16>()), Some(&11));
    }
}

#[test]
fn n_attach_signed_bearer_receipt_refuses_detached_anonymous_wrong_op_wrong_principal_and_duplicate() {
    let receipt_verdict = bearer_fixture_verdict("fixture:ZipDownload", "ALICE", 55);
    let receipt = receipt_verdict.bearer_receipt().expect("fixture receipt");

    // 1. Detached context (no signed principal).
    let detached = crate::__facade_internal::attach_signed_bearer_receipt(
        crate::__facade_internal::FacadeSeal::new(),
        RequestContextView::detached("fixture:ZipDownload"),
        receipt,
    );
    assert!(detached.bearer().is_none());

    // 2. Anonymous context.
    let req_wire = wire("/downloads/archive.zip?token=secret-sentinel&note=1", &[]);
    let anonymous =
        RequestContextView::from_pipeline("fixture:ZipDownload", &req_wire, path_style(), &anonymous_verdict(&req_wire), None)
            .expect("anonymous context");
    let anonymous =
        crate::__facade_internal::attach_signed_bearer_receipt(crate::__facade_internal::FacadeSeal::new(), anonymous, receipt);
    assert!(anonymous.bearer().is_none());

    // 3. Wrong operation on a signed context.
    let wrong_op =
        RequestContextView::from_pipeline("GetObject", &req_wire, path_style(), &signed_fixture_verdict("ALICE"), None)
            .expect("signed context");
    let wrong_op =
        crate::__facade_internal::attach_signed_bearer_receipt(crate::__facade_internal::FacadeSeal::new(), wrong_op, receipt);
    assert!(wrong_op.bearer().is_none());

    // 4. Wrong signed principal.
    let wrong_principal =
        RequestContextView::from_pipeline("fixture:ZipDownload", &req_wire, path_style(), &signed_fixture_verdict("BOB"), None)
            .expect("signed context");
    let wrong_principal = crate::__facade_internal::attach_signed_bearer_receipt(
        crate::__facade_internal::FacadeSeal::new(),
        wrong_principal,
        receipt,
    );
    assert!(wrong_principal.bearer().is_none());

    // 5. Duplicate attachment cannot overwrite an already-attached bearer context.
    let signed =
        RequestContextView::from_pipeline("fixture:ZipDownload", &req_wire, path_style(), &signed_fixture_verdict("ALICE"), None)
            .expect("signed context");
    let first =
        crate::__facade_internal::attach_signed_bearer_receipt(crate::__facade_internal::FacadeSeal::new(), signed, receipt);
    let second_verdict = bearer_fixture_verdict("fixture:ZipDownload", "ALICE", 99);
    let second_receipt = second_verdict.bearer_receipt().expect("second receipt");
    let after_second = crate::__facade_internal::attach_signed_bearer_receipt(
        crate::__facade_internal::FacadeSeal::new(),
        first,
        second_receipt,
    );
    assert_eq!(after_second.bearer().and_then(|b| b.state::<u16>()), Some(&55));
}

#[test]
fn attach_signed_bearer_receipt_attaches_and_strips_on_matching_signed_context() {
    let receipt_verdict = bearer_fixture_verdict("fixture:ZipDownload", "ALICE", 77);
    let receipt = receipt_verdict.bearer_receipt().expect("fixture receipt");
    let req_wire = wire("/downloads/archive.zip?note=keep&token=secret-sentinel", &[]);
    let signed =
        RequestContextView::from_pipeline("fixture:ZipDownload", &req_wire, path_style(), &signed_fixture_verdict("ALICE"), None)
            .expect("signed context");
    assert!(signed.raw_query().contains("secret-sentinel"));

    let attached =
        crate::__facade_internal::attach_signed_bearer_receipt(crate::__facade_internal::FacadeSeal::new(), signed, receipt);
    assert_eq!(attached.principal().map(RequestPrincipal::access_key_id), Some("ALICE"));
    assert_eq!(attached.bearer().and_then(|b| b.state::<u16>()), Some(&77));
    assert_eq!(attached.raw_query(), "note=keep");
    assert!(!attached.raw_query().contains("secret-sentinel"));
}
