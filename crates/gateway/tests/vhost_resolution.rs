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

//! Which byte of the `Host` header may become a bucket name, and which may not.
//!
//! Responsible for: the label-boundary rule that separates `bucket.s3.example.com` from
//! `evils3.example.com`, the unconditional path-style fallback for every host the deployment did
//! not configure, the prefix-shape table that decides bucket and region, the base-domain
//! configuration refusals, and the two properties the diagnostic must have — it fires only when a
//! request really looks virtual-hosted, and it never changes the resolution.
//! NOT responsible for: how the effective host is determined (`rustfs-gateway-http` did that once
//! at acceptance), what the canonical request signs (`rustfs-gateway-sig`, over
//! `EffectiveHost::raw_for_signing`), or whether the named bucket exists.
//! Upstream: the facade's `VirtualHostStyle`, `PathStyleOnly` and `MetaView`, and — for the one
//! end-to-end test at the bottom — the assembled service. Downstream: nothing; this is a leaf test.
//! The fuzz property over arbitrary hosts is `tests/host_resolve_replay.rs`.
//!
//! # Why a resolution test rather than a response test
//!
//! A conformance case sees a status and a body. `conformance/cases/host/**` uses that to pin the
//! outcomes an attacker cares about, and it can: a bucket resolved from the wrong host answers
//! with the wrong object. What no response can show is the *shape* of the answer — that a host was
//! read as path-style rather than as a virtual host whose bucket happens to coincide, that the
//! region label was carried rather than dropped, that a diagnostic was raised and then not acted
//! on. Those are asserted here, on the value the resolver returns.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::BodyExt as _;
use rustfs_gateway::{
    Addressing, AuthzAuditEvent, AuthzAuditSink, DomainError, Handler, HandlerError, HandlerResult, HostQuery, HostResolver,
    Limits, MetaView, PathStyleOnly, Req, ResolvedHost, Resp, TargetKind, TargetOrigin, VhostHint, VirtualHostStyle, WireRequest,
    dto,
};

use crate::support;

/// The two base domains most cases below are configured with.
fn two_domains() -> VirtualHostStyle {
    VirtualHostStyle::new(["s3.example.com", "mys3.com"]).expect("both base domains are well formed")
}

/// Accepts a request and asks a resolver about it.
fn resolve(resolver: &dyn HostResolver, host: &str, method: &str, path: &str) -> ResolvedHost {
    let request = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", host)
        .body(())
        .expect("the fixture request is well formed");
    let accepted = WireRequest::accept(request, &Limits::default()).expect("the fixture request is acceptable");
    resolver.resolve(&HostQuery {
        host: accepted.host(),
        path: accepted.raw_path().as_str(),
        method: accepted.method(),
    })
}

/// The bucket a host named, or `None` when the request is path-style.
fn bucket_of(resolved: &ResolvedHost) -> Option<String> {
    resolved.bucket().map(|bucket| bucket.as_str().to_owned())
}

// ---------------------------------------------------------------------------------------------
// Positive — the shapes that must resolve.
// ---------------------------------------------------------------------------------------------

/// A single label in front of a configured base domain is the bucket, and the path is all key.
#[test]
fn a_single_label_in_front_of_the_base_domain_is_the_bucket() {
    let resolved = resolve(&two_domains(), "conf-host.s3.example.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
    assert_eq!(resolved.region(), None);
    assert_eq!(resolved.origin(), TargetOrigin::Host);
    assert_eq!(resolved.target, TargetKind::Object);
    assert_eq!(resolved.diagnostic, None);
}

/// `<bucket>.s3.<region>.<base>` carries the region out; dropping it is s3s#481/#503.
#[test]
fn the_region_label_is_carried_out_of_the_host() {
    let resolved = resolve(&two_domains(), "conf-host.s3.us-west-2.mys3.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
    assert_eq!(resolved.region(), Some("us-west-2"));
}

/// `<bucket>.s3.<base>` is the same bucket with no region, not a two-label prefix nobody reads.
#[test]
fn the_s3_infix_form_resolves_without_a_region() {
    let resolved = resolve(&two_domains(), "conf-host.s3.mys3.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
    assert_eq!(resolved.region(), None);
}

/// Every configured domain matches, not only the first one.
#[test]
fn the_second_configured_domain_matches_too() {
    let resolved = resolve(&two_domains(), "conf-host.mys3.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
}

/// A port, a trailing root dot and an upper-case spelling are one host, and the raw bytes the
/// signature was computed over keep all three.
#[test]
fn a_port_an_upper_case_spelling_and_a_root_dot_still_match() {
    for host in [
        "conf-host.s3.example.com:9000",
        "CONF-HOST.S3.EXAMPLE.COM",
        "conf-host.s3.example.com.",
    ] {
        let resolved = resolve(&two_domains(), host, "GET", "/key");
        assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"), "host {host}");
    }

    // The other half of the same rule: normalisation is for matching only. A signer handed the
    // normalised value would make one signature valid for all three spellings above.
    let request = http::Request::builder()
        .method("GET")
        .uri("/key")
        .header("host", "CONF-HOST.S3.EXAMPLE.COM.:9000")
        .body(())
        .expect("the fixture request is well formed");
    let accepted = WireRequest::accept(request, &Limits::default()).expect("the fixture request is acceptable");
    assert_eq!(
        accepted.host().raw_for_signing().as_str(),
        "CONF-HOST.S3.EXAMPLE.COM.:9000",
        "the canonical request must see the bytes the client sent, not the resolver's copy"
    );
}

/// A configured base domain spelled in mixed case matches a lower-case host.
#[test]
fn a_base_domain_configured_in_mixed_case_still_matches() {
    let resolver = VirtualHostStyle::new(["S3.Example.COM"]).expect("case is not a configuration error");
    let resolved = resolve(&resolver, "conf-host.s3.example.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
}

/// `/` on a virtual host addresses the bucket the host named, not the service root.
#[test]
fn the_root_path_on_a_virtual_host_addresses_the_bucket() {
    let resolved = resolve(&two_domains(), "conf-host.s3.example.com", "PUT", "/");
    assert_eq!(resolved.target, TargetKind::Bucket);
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
}

/// A single-label base domain is legal, because `bucket.localhost` is how a developer runs this.
#[test]
fn a_single_label_base_domain_is_accepted() {
    let resolver = VirtualHostStyle::new(["localhost"]).expect("a single-label base domain is a development setup");
    let resolved = resolve(&resolver, "conf-host.localhost:9000", "GET", "/key");
    assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
}

// ---------------------------------------------------------------------------------------------
// Negative — the shapes that must not resolve.
// ---------------------------------------------------------------------------------------------

/// s3s#648. A host that merely *ends with* the base domain is a different domain, and reading a
/// bucket out of it hands an attacker a bucket the client never named.
#[test]
fn n_a_host_that_merely_ends_with_the_base_domain_is_not_a_subdomain() {
    for host in [
        "evils3.example.com",
        "notmys3.com",
        "xmys3.com",
        "amys3.com",
        "evil-notmys3.com",
        "attacker.evils3.example.com",
    ] {
        let resolved = resolve(&two_domains(), host, "GET", "/key");
        assert_eq!(
            bucket_of(&resolved),
            None,
            "`{host}` is not a subdomain of any configured base domain and must name no bucket"
        );
        assert_eq!(resolved.origin(), TargetOrigin::Path, "host {host}");
    }
}

/// The base domain appearing as a *prefix* of the host is the same bug read the other way round.
#[test]
fn n_the_base_domain_as_a_prefix_is_not_a_match() {
    for host in [
        // Each of these carries a configured domain as a whole label sequence, and the first three
        // put a legal bucket name in front of it: a resolver matching on containment rather than on
        // a suffix boundary reads `victim-bucket` out of them, under a domain the attacker owns.
        "victim-bucket.s3.example.com.attacker.net",
        "victim-bucket.mys3.com.evil.io",
        "victim-bucket.s3.example.com.mys3.com.evil.net",
        "s3.example.com.attacker.net",
        "mys3.com.evil.io",
        "s3.example.commercial.net",
    ] {
        let resolved = resolve(&two_domains(), host, "GET", "/key");
        assert_eq!(bucket_of(&resolved), None, "host {host}");
    }
}

/// The bare base domain names no bucket: `GET /bucket/key` on it is an ordinary path-style request.
#[test]
fn n_the_bare_base_domain_is_path_style() {
    let resolved = resolve(&two_domains(), "s3.example.com", "GET", "/conf-host/key");
    assert_eq!(bucket_of(&resolved), None);
    assert_eq!(resolved.target, TargetKind::Object);
    assert_eq!(resolved.origin(), TargetOrigin::Path);
}

/// s3s#643. Configuring domains must not break the hosts that were never configured — an IP
/// address, a reverse proxy's name, anything. Path-style has to keep working there.
#[test]
fn n_an_unconfigured_host_falls_back_to_a_working_path_style() {
    for (host, method, path, expected) in [
        ("192.168.1.1:8014", "GET", "/conf-host/key", TargetKind::Object),
        ("some-other-domain.io", "PUT", "/conf-host/key", TargetKind::Object),
        ("localhost:9000", "GET", "/conf-host", TargetKind::Bucket),
        ("some-other-domain.io", "GET", "/", TargetKind::Service),
    ] {
        let resolved = resolve(&two_domains(), host, method, path);
        assert_eq!(bucket_of(&resolved), None, "host {host}");
        assert_eq!(resolved.target, expected, "host {host}");
    }
}

/// An IPv4 literal is an address, never a virtual host — even when a configured base domain
/// happens to be a suffix of it on a label boundary. s3s#147/#150.
#[test]
fn n_an_ipv4_literal_host_is_never_virtual_hosted() {
    // `168.1.1` is a legal base domain: it is not an address, and an operator may configure it.
    // `192.168.1.1` ends with `.168.1.1`, so the boundary rule alone would read `192` as a bucket.
    let resolver = VirtualHostStyle::new(["168.1.1"]).expect("a numeric label is not an address");
    let resolved = resolve(&resolver, "192.168.1.1:8014", "GET", "/conf-host/key");
    assert_eq!(
        bucket_of(&resolved),
        None,
        "an address that happens to end with a configured domain is still an address"
    );
}

/// A bracketed IPv6 literal is an address too, and the brackets and port are not bucket material.
#[test]
fn n_an_ipv6_literal_host_is_path_style() {
    for host in ["[2001:db8::1]:9000", "[::1]:9000", "[2001:db8::1]"] {
        let resolved = resolve(&two_domains(), host, "GET", "/conf-host/key");
        assert_eq!(bucket_of(&resolved), None, "host {host}");
        assert_eq!(resolved.target, TargetKind::Object, "host {host}");
    }
}

/// A prefix that is not a legal bucket name is not repaired and not guessed at.
#[test]
fn n_a_prefix_that_is_not_a_legal_bucket_name_is_not_guessed() {
    for host in [
        "_bad_.s3.example.com",
        "ab.s3.example.com",
        "-lead.s3.example.com",
        "trail-.s3.example.com",
        "UPPER.s3.example.com.evil.net",
    ] {
        let resolved = resolve(&two_domains(), host, "GET", "/key");
        assert_eq!(bucket_of(&resolved), None, "host {host}");
    }
}

/// A dotted bucket name is not virtual-hosted: the wildcard certificate does not cover the extra
/// label, so AWS itself falls back to path style for those buckets.
#[test]
fn n_a_dotted_bucket_name_is_not_virtual_hosted() {
    let resolved = resolve(&two_domains(), "mine.dotted.bucket.mys3.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved), None);
}

/// A multi-label prefix matching none of the known shapes is path-style; the resolver does not
/// pick a label and hope.
#[test]
fn n_an_unrecognised_multi_label_prefix_is_not_guessed() {
    for host in [
        "a.b.c.mys3.com",
        "conf-host.s4.mys3.com",
        "conf-host.s3.us-west-2.extra.mys3.com",
        "conf-host.s3.bad_region.mys3.com",
    ] {
        let resolved = resolve(&two_domains(), host, "GET", "/key");
        assert_eq!(bucket_of(&resolved), None, "host {host}");
    }
}

/// No IDN mapping. An A-label is not decoded, and `xn--` is a reserved bucket prefix anyway;
/// mapping here would be a second spelling for one bucket and the signature covers only one.
#[test]
fn n_a_punycode_label_is_not_mapped_to_a_bucket() {
    let resolved = resolve(&two_domains(), "xn--80ak6aa92e.s3.example.com", "GET", "/key");
    assert_eq!(bucket_of(&resolved), None);
}

/// `X-Forwarded-Host` is not an input. The resolver is handed the effective host and a path, so
/// there is no header for a hop in front of the gateway to redirect a bucket with.
#[test]
fn n_a_forwarded_host_header_cannot_reach_the_resolver() {
    let request = http::Request::builder()
        .method("GET")
        .uri("/conf-host/key")
        .header("host", "s3.example.com")
        .header("x-forwarded-host", "victim.s3.example.com")
        .header("forwarded", "host=victim.s3.example.com")
        .body(())
        .expect("the fixture request is well formed");
    let accepted = WireRequest::accept(request, &Limits::default()).expect("the fixture request is acceptable");
    let resolved = two_domains().resolve(&HostQuery {
        host: accepted.host(),
        path: accepted.raw_path().as_str(),
        method: accepted.method(),
    });
    assert_eq!(bucket_of(&resolved), None, "a forwarded header must not name a bucket");
    assert_eq!(resolved.origin(), TargetOrigin::Path);
}

/// A base domain that cannot mean one thing is refused at assembly, not ignored at request time.
#[test]
fn n_an_unusable_base_domain_is_refused_when_the_resolver_is_built() {
    for domain in [
        "",
        ".s3.example.com",
        "s3.example.com.",
        "s3..example.com",
        "192.168.1.1",
        "[2001:db8::1]",
        "s3.example.com:9000",
        "s3.example.com/path",
        "s3.exa mple.com",
        "s3.ex\u{e4}mple.com",
        "s3.example.com\u{7f}",
    ] {
        assert!(
            VirtualHostStyle::new([domain]).is_err(),
            "`{domain}` is not a usable base domain and must not be accepted silently"
        );
    }
    // And the reason is a value, not a string a caller has to parse.
    assert_eq!(VirtualHostStyle::new([""]).unwrap_err(), DomainError::Empty);
    assert_eq!(VirtualHostStyle::new(["192.168.1.1"]).unwrap_err(), DomainError::AddressLiteral);
}

/// Overlapping base domains resolve by the longest match, and the answer does not depend on the
/// order the operator listed them in.
#[test]
fn n_overlapping_base_domains_resolve_by_the_longest_match() {
    let forwards = VirtualHostStyle::new(["example.com", "foo.example.com"]).expect("both are well formed");
    let backwards = VirtualHostStyle::new(["foo.example.com", "example.com"]).expect("both are well formed");
    for resolver in [&forwards, &backwards] {
        let resolved = resolve(resolver, "conf-host.s3.foo.example.com", "GET", "/key");
        assert_eq!(bucket_of(&resolved).as_deref(), Some("conf-host"));
        assert_eq!(
            resolved.region(),
            None,
            "the shorter domain would have read `foo` as a region; the longest match must win"
        );
    }
}

/// The hint fires on a request that looks virtual-hosted and reaches a deployment that serves no
/// such domain — and it does not touch the resolution. s3s#259.
#[test]
fn n_the_diagnostic_never_changes_the_resolution() {
    let resolved = resolve(&two_domains(), "conf-host.other.example.com", "PUT", "/");
    assert_eq!(resolved.diagnostic, Some(VhostHint::LooksLikeVhostButNotConfigured));
    assert_eq!(bucket_of(&resolved), None, "a hint is a message, not a resolution");
    assert_eq!(resolved.origin(), TargetOrigin::Path);
    assert_eq!(resolved.target, TargetKind::Service);

    // The default resolver is the "no domain configured at all" case, which is the deployment
    // s3s#259 is about, and it raises the same hint.
    let by_default = resolve(&PathStyleOnly, "conf-host.other.example.com", "PUT", "/");
    assert_eq!(by_default.diagnostic, Some(VhostHint::LooksLikeVhostButNotConfigured));
    assert_eq!(by_default.target, TargetKind::Service);
}

/// The hint is a fixed sentence. Anything interpolated into it would be attacker-controlled bytes
/// in a message rendered before the request has been authenticated.
#[test]
fn n_the_diagnostic_message_repeats_nothing_from_the_request() {
    let message = VhostHint::LooksLikeVhostButNotConfigured.message();
    for fragment in ["conf-host", "other.example.com", "example", "PUT"] {
        assert!(
            !message.contains(fragment),
            "the hint must not repeat `{fragment}`: it is rendered before authentication"
        );
    }
    // Two different requests produce the identical sentence, which is what "fixed" means.
    let one = resolve(&PathStyleOnly, "conf-host.other.example.com", "PUT", "/");
    let two = resolve(&PathStyleOnly, "second-bucket.elsewhere.test", "DELETE", "/");
    assert_eq!(one.diagnostic, two.diagnostic);
}

/// The hint stays silent when it would be wrong: a host that resolved, a path that already names
/// a bucket, a first label no bucket could be called, and a method that is not a bucket write.
#[test]
fn n_the_diagnostic_stays_silent_when_it_would_be_noise() {
    for (host, method, path) in [
        // Resolved as a virtual host: nothing is misconfigured.
        ("conf-host.s3.example.com", "PUT", "/"),
        // The path already names a bucket, so this is a deliberate path-style request.
        ("conf-host.other.example.com", "PUT", "/conf-host"),
        // `s3` is two characters; no bucket can be called that, so the host is not vhost-shaped.
        ("s3.other.example.com", "PUT", "/"),
        // One label: there is no bucket position in front of anything.
        ("localhost", "PUT", "/"),
        // A method that never addresses a bucket root.
        ("conf-host.other.example.com", "POST", "/"),
    ] {
        let resolved = resolve(&two_domains(), host, method, path);
        assert_eq!(resolved.diagnostic, None, "host {host} {method} {path}");
    }
}

/// The bucket comes from the host and the whole path is the key. A path-style reading of the same
/// request would take `bb2` as the bucket, which is the two-sources-of-truth defect the resolver
/// exists to close.
#[test]
fn n_a_virtual_hosted_bucket_is_not_taken_from_the_path() {
    let request = http::Request::builder()
        .method("GET")
        .uri("/bb2/key")
        .header("host", "conf-host.s3.example.com")
        .body(())
        .expect("the fixture request is well formed");
    let accepted = WireRequest::accept(request, &Limits::default()).expect("the fixture request is acceptable");
    let resolved = two_domains().resolve(&HostQuery {
        host: accepted.host(),
        path: accepted.raw_path().as_str(),
        method: accepted.method(),
    });
    let view =
        MetaView::addressed(&accepted, resolved.target, resolved.bucket().cloned()).expect("the request addresses an object");
    assert_eq!(view.bucket().map(rustfs_gateway_types::BucketName::as_str), Some("conf-host"));
    assert_eq!(view.key().map(rustfs_gateway_types::ObjectKey::as_str), Some("bb2/key"));

    // The control: the identical path read path-style names a different bucket and a shorter key.
    let path_style = MetaView::addressed(&accepted, TargetKind::Object, None).expect("the path names an object");
    assert_eq!(path_style.bucket().map(rustfs_gateway_types::BucketName::as_str), Some("bb2"));
    assert_eq!(path_style.key().map(rustfs_gateway_types::ObjectKey::as_str), Some("key"));
}

/// `Addressing` is the one place the answer lives: `origin` is read off it rather than stored
/// beside it, so an audit record cannot say `Path` about a bucket that came from the host.
#[test]
fn n_the_origin_cannot_disagree_with_the_addressing() {
    let vhost = resolve(&two_domains(), "conf-host.s3.example.com", "GET", "/key");
    let path = resolve(&two_domains(), "s3.example.com", "GET", "/conf-host/key");
    assert!(matches!(vhost.addressing, Addressing::VirtualHosted { .. }));
    assert_eq!(vhost.origin(), TargetOrigin::Host);
    assert_eq!(path.addressing, Addressing::Path);
    assert_eq!(path.origin(), TargetOrigin::Path);
}

// ---------------------------------------------------------------------------------------------
// The single source, through the assembled service.
// ---------------------------------------------------------------------------------------------

/// One audited question: the stage, its bucket, its key, and where the bucket came from.
type Audited = (String, Option<String>, Option<String>, TargetOrigin);

/// Every `(bucket, key)` the service handed to authorisation and to the handler.
#[derive(Default)]
struct Seen {
    authorised: Mutex<Vec<Audited>>,
    handled: Mutex<Vec<(String, String)>>,
}

impl AuthzAuditSink for Seen {
    fn on_decision(&self, event: &AuthzAuditEvent<'_>) {
        let owned = |bucket: Option<&rustfs_gateway::BucketName>, key: Option<&rustfs_gateway::ObjectKey>| {
            (
                format!("{:?}", event.stage),
                bucket.map(|bucket| bucket.as_str().to_owned()),
                key.map(|key| key.as_str().to_owned()),
                event.target_origin,
            )
        };
        let mut authorised = self.authorised.lock().expect("not poisoned");
        authorised.push(owned(event.bucket, event.key));
        for resource in event.resources {
            authorised.push(owned(resource.bucket, resource.key));
            authorised.push(owned(resource.route_bucket, resource.route_key));
        }
    }
}

impl Handler<dto::PutObject> for Seen {
    fn call(&self, request: Req<dto::PutObject>) -> impl core::future::Future<Output = HandlerResult<dto::PutObject>> + Send {
        let input = request.into_input();
        self.handled
            .lock()
            .expect("not poisoned")
            .push((input.bucket.as_str().to_owned(), input.key.as_str().to_owned()));
        let body = input.body;
        async move {
            if let Some(body) = body {
                let mut body = body.into_body();
                while let Some(frame) = body.frame().await {
                    frame.map_err(|_| HandlerError::internal_error("the request body stream failed"))?;
                }
            }
            Ok(Resp::new(dto::PutObjectOutput::default()))
        }
    }
}

/// `PUT /victim-bucket/key`, header-signed over the raw bytes of `host`.
fn signed_put(host: &str) -> http::Request<Bytes> {
    use rustfs_gateway::sig::{AmzDate, PayloadMode, SigService, SigV4Signer, SigningCredentials, SigningRequest, SigningScope};
    use sha2::{Digest as _, Sha256};

    let body = Bytes::from_static(b"x");
    let payload = PayloadMode::ExactSha256(Sha256::digest(&body).into());
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::HOST, http::HeaderValue::from_str(host).expect("a host header"));
    headers.insert(
        http::HeaderName::from_static("x-amz-content-sha256"),
        http::HeaderValue::from_str(payload.canonical_payload_token().as_str()).expect("a payload declaration"),
    );
    let raw = rustfs_gateway_http::RawHost::from_host_header(host.as_bytes()).expect("an acceptable host");
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("a SigV4 stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", SigService::S3).expect("a well-formed scope");
    let mut signer = SigV4Signer::new(SigningCredentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials"), scope);
    let signing = SigningRequest::new(&http::Method::PUT, "/victim-bucket/key", "", &headers, &raw, payload, stamp)
        .with_wire_content_length(body.len() as u64);
    let signed = signer.sign_headers(&signing).expect("a signable request");
    let mut builder = http::Request::builder()
        .method(http::Method::PUT)
        .uri("/victim-bucket/key")
        .header(http::header::CONTENT_LENGTH, body.len());
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder.body(body).expect("the fixture request is well formed")
}

/// Sends a signed `PUT /victim-bucket/key` to `host` and returns what every stage acted on.
async fn put_through_the_service(host: &str) -> (http::StatusCode, String, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let service = support::wired_at_signed_time()
        .host_resolver(two_domains())
        .authz_audit(Arc::clone(&seen))
        .register::<dto::PutObject, _>(Arc::clone(&seen))
        .build()
        .expect("a complete PutObject assembly");
    let response = support::exchange_wire(&service, signed_put(host)).await;
    let body = String::from_utf8_lossy(response.body()).into_owned();
    (response.status(), body, seen)
}

/// The P6-04 lesson, end to end: a host can name a bucket, so a stage that still took the bucket
/// from the first path segment would authorise one tenant's bucket and write another's. On
/// `owner-bucket`'s host, `PUT /victim-bucket/key` is `victim-bucket/key` in `owner-bucket` at
/// the route stage, the input stage and the handler alike.
#[tokio::test]
async fn n_no_stage_of_the_service_reads_a_bucket_out_of_a_virtual_hosted_path() {
    let (status, body, seen) = put_through_the_service("owner-bucket.s3.example.com").await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    assert_eq!(
        seen.handled.lock().expect("not poisoned").as_slice(),
        [("owner-bucket".to_owned(), "victim-bucket/key".to_owned())]
    );
    let authorised = seen.authorised.lock().expect("not poisoned").clone();
    let stages: std::collections::BTreeSet<&str> = authorised.iter().map(|(stage, ..)| stage.as_str()).collect();
    assert_eq!(stages.len(), 2, "both authorisation stages must have been audited: {authorised:?}");
    for (stage, bucket, key, origin) in &authorised {
        assert_eq!(bucket.as_deref(), Some("owner-bucket"), "{stage} was asked about another bucket");
        assert_eq!(key.as_deref(), Some("victim-bucket/key"), "{stage} was asked about another key");
        assert_eq!(*origin, TargetOrigin::Host, "{stage}");
    }

    // The control: the same request on the bare endpoint is path style, so every stage acts on
    // `victim-bucket` and `key`. Without it, a service that ignored the path entirely would pass.
    let (status, body, seen) = put_through_the_service("s3.example.com").await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    assert_eq!(
        seen.handled.lock().expect("not poisoned").as_slice(),
        [("victim-bucket".to_owned(), "key".to_owned())]
    );
    let authorised = seen.authorised.lock().expect("not poisoned").clone();
    assert!(!authorised.is_empty());
    for (stage, bucket, key, origin) in &authorised {
        assert_eq!(bucket.as_deref(), Some("victim-bucket"), "{stage}");
        assert_eq!(key.as_deref(), Some("key"), "{stage}");
        assert_eq!(*origin, TargetOrigin::Path, "{stage}");
    }
}

/// Positive & negative — `s3express-control.s3.<domain>` resolves as the ordinary virtual-hosted
/// bucket `s3express-control` (never hijacked as `RegionalControl`), while malformed S3 Express
/// hosts fail closed with `HostRefusal::UnusableHost` and `400 InvalidRequest` through the service.
#[tokio::test]
async fn express_vhost_preserves_control_bucket_and_refuses_malformed_express_hosts() {
    let resolver = VirtualHostStyle::new(["example.com", "s3.example.com", "amazonaws.com"]).expect("valid domains");

    // Ordinary `s3express-control` bucket under `<bucket>.s3.<domain>` and `<bucket>.<domain>`.
    for (host, expected_region) in [
        ("s3express-control.example.com", None),
        ("s3express-control.s3.example.com", None),
        ("s3express-control.s3.us-east-1.example.com", Some("us-east-1")),
    ] {
        let request = http::Request::builder()
            .method("GET")
            .uri("/key")
            .header("host", host)
            .body(())
            .expect("valid request");
        let accepted = WireRequest::accept(request, &Limits::default()).expect("acceptable request");
        let query = HostQuery {
            host: accepted.host(),
            path: accepted.raw_path().as_str(),
            method: accepted.method(),
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.host_class, rustfs_gateway::HostClass::Standard, "{host}");
        assert_eq!(resolved.express_endpoint, None, "{host}");
        assert_eq!(bucket_of(&resolved).as_deref(), Some("s3express-control"), "{host}");
        assert_eq!(resolved.region(), expected_region, "{host}");
        assert_eq!(resolver.refusal(&query), None, "{host}");
    }

    // Malformed Express hosts must fail closed with UnusableHost and never resolve a bucket.
    for host in [
        "mybucket--use1-az4--x-s3.s3express-control.us-east-1.s3.example.com",
        "b.s3express-control.us-east-1.amazonaws.com",
        "s3express-use1-az1.us-east-1.amazonaws.com",
        "a--z--x-s3.s3express-bad--zone.us-east-1.amazonaws.com",
    ] {
        let request = http::Request::builder()
            .method("GET")
            .uri("/bucket/key")
            .header("host", host)
            .body(())
            .expect("valid request");
        let accepted = WireRequest::accept(request, &Limits::default()).expect("acceptable request");
        let query = HostQuery {
            host: accepted.host(),
            path: accepted.raw_path().as_str(),
            method: accepted.method(),
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.host_class, rustfs_gateway::HostClass::Standard, "{host}");
        assert_eq!(resolved.express_endpoint, None, "{host}");
        assert_eq!(bucket_of(&resolved), None, "{host}");
        assert_eq!(resolver.refusal(&query), Some(rustfs_gateway::HostRefusal::UnusableHost), "{host}");
    }

    // End-to-end through the assembled service (non-legacy default VirtualHostStyle):
    // a malformed Express host is refused 400 InvalidRequest before reaching any handler.
    let (status, body, seen) =
        put_through_the_service("mybucket--use1-az4--x-s3.s3express-control.us-east-1.s3.example.com").await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("<Code>InvalidRequest</Code>"), "{body}");
    assert!(
        seen.handled.lock().expect("not poisoned").is_empty(),
        "malformed Express host must not reach handler"
    );

    // Malformed Express hosts must ALSO fail closed with 400 InvalidRequest on `OPTIONS` CORS
    // preflight, never falling back to path-style CORS lookup on `/victim-bucket/key`.
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct CountingAllowCors(AtomicUsize);
    impl rustfs_gateway::CorsSource for CountingAllowCors {
        fn load<'a>(
            &'a self,
            _bucket: &'a rustfs_gateway::BucketName,
        ) -> rustfs_gateway::BoxFuture<'a, Result<Option<dto::CorsConfiguration>, rustfs_gateway::CorsSourceError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let config = dto::CorsConfiguration {
                cors_rules: vec![dto::CorsRule {
                    allowed_headers: vec!["*".to_owned()],
                    allowed_methods: vec!["GET".to_owned(), "PUT".to_owned()],
                    allowed_origins: vec!["https://app.example.com".to_owned()],
                    expose_headers: vec![],
                    id: None,
                    max_age_seconds: None,
                }],
            };
            Box::pin(async move { Ok(Some(config)) })
        }
    }

    let cors_source = Arc::new(CountingAllowCors(AtomicUsize::new(0)));
    let cors_service = support::wired_at_signed_time()
        .host_resolver(two_domains())
        .cors_source(Arc::clone(&cors_source))
        .register::<dto::PutObject, _>(Arc::new(Seen::default()))
        .build()
        .expect("CORS service assembly");

    let send_preflight = |host: &str| {
        let req = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("/victim-bucket/key")
            .header(http::header::HOST, host)
            .header(http::header::ORIGIN, "https://app.example.com")
            .header(http::header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
            .body(Bytes::new())
            .expect("valid OPTIONS request");
        support::exchange_wire(&cors_service, req)
    };

    for bad_host in [
        "mybucket--use1-az4--x-s3.s3express-control.us-east-1.s3.example.com",
        "b--use1-az1--x-s3.s3express-use1-az2.us-east-1.s3.example.com",
        "s3express-use1-az1.us-east-1.s3.example.com",
    ] {
        let resp = send_preflight(bad_host).await;
        let body = String::from_utf8_lossy(resp.body()).into_owned();
        assert_eq!(resp.status(), http::StatusCode::BAD_REQUEST, "{bad_host}: {body}");
        assert!(body.contains("<Code>InvalidRequest</Code>"), "{bad_host}: {body}");
    }
    assert_eq!(
        cors_source.0.load(Ordering::SeqCst),
        0,
        "malformed Express OPTIONS preflight must fail closed before consulting CorsSource"
    );

    // Control: valid bare path-style host still serves the victim-bucket CORS preflight 200 OK.
    let ok_resp = send_preflight("s3.example.com").await;
    assert_eq!(ok_resp.status(), http::StatusCode::OK);
    assert_eq!(cors_source.0.load(Ordering::SeqCst), 1);
}
