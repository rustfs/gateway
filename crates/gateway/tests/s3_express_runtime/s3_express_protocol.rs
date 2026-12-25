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

//! End-to-end protocol tests for S3 Express One Zone host routing, dual signing-service floors,
//! and contextual credential lookup (`CredentialProvider::lookup_with_context`).
//!
//! Responsible for: verifying `VirtualHostStyle` and `LegacyRustfsVirtualHosts` Express host
//! classification (regional control, zonal data, access point, and legacy `--x-s3` preservation),
//! `ListDirectoryBuckets` vs `ListBuckets` dispatch, `CredentialLookupContext` delivery and debug
//! redaction, `GuardedCredentialProvider` Express negative-cache bypass, and dual `S3`/`S3Express`
//! scope admission on shared vs strict operations.
//! NOT responsible for: storage semantics or server transport framing.
//! Upstream: `rustfs-gateway` public API. Downstream: Cargo's integration test harness.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use crate::support;

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use rustfs_gateway::{
    Addressing, BoxFuture, ClockSkewAck, CredentialGuardConfig, CredentialLookup, CredentialLookupContext, CredentialProvider,
    Credentials, ExpressEndpointKind, GuardedCredentialProvider, Handler, HandlerContext, HandlerResult, HostClass, HostQuery,
    HostResolver, LegacyRustfsVirtualHosts, ProviderError, RegionSet, Req, Resp, S3Service, ServiceBuilder, SessionBinding,
    SessionSurface, SessionToken, SigService, SigV4Authenticator, StaticCredentials, TargetKind, VirtualHostStyle, allow_when,
    dto,
};
use rustfs_gateway_sig::{AmzDate, PayloadMode, RawHost, SigV4Signer, SigningCredentials, SigningRequest, SigningScope};
use tower::ServiceExt as _;

const BASE_DOMAIN: &str = "s3.example.com";
const CONTROL_HOST: &str = "s3express-control.us-east-1.s3.example.com";
const DIR_BUCKET: &str = "mybucket--use1-az4--x-s3";
const ZONAL_HOST: &str = "mybucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.s3.example.com";
const AP_ALIAS: &str = "myap--use1-az4--xa-s3";
const AP_HOST: &str = "myap--use1-az4--xa-s3.s3express-use1-az4.us-east-1.s3.example.com";
const LONG_TERM_KEY: &str = "AKIAEXPRESSLONGTERM";
const EPHEMERAL_KEY: &str = "ASIAEXPRESSSTATELESS";
const SECRET: &[u8] = b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXPRESS";
const EXPRESS_TOKEN: &str = "sealed-aes-gcm-express-token-v1";

fn resolve_with(resolver: &dyn HostResolver, method: Method, host: &str, path: &str) -> rustfs_gateway::ResolvedHost {
    let request = Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", host)
        .body(())
        .expect("valid request");
    let effective = rustfs_gateway_http::effective_host(&request).expect("valid host");
    resolver.resolve(&HostQuery {
        host: &effective,
        path,
        method: &method,
    })
}

fn sign_header_host(
    method: Method,
    host_str: &str,
    path: &str,
    query: &str,
    extra_headers: &[(&str, &str)],
    creds: SigningCredentials,
    service: SigService,
) -> Request<rustfs_gateway::Body> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("valid stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", service).expect("valid scope");
    let mut signer = SigV4Signer::new(creds, scope);
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::HOST, host_str.parse().expect("valid host header"));
    for (name, value) in extra_headers {
        headers.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid name"),
            http::header::HeaderValue::from_str(value).expect("valid value"),
        );
    }
    let raw_host = RawHost::from_authority(host_str).expect("valid raw host");
    let signing_req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.sign_headers(&signing_req).expect("signing succeeds");
    let uri = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder
        .body(rustfs_gateway::Body::from_bytes(Bytes::new()))
        .expect("valid request")
}

fn sign_presigned_host(
    method: Method,
    host_str: &str,
    path: &str,
    query: &str,
    creds: SigningCredentials,
    service: SigService,
) -> Request<rustfs_gateway::Body> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("valid stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", service).expect("valid scope");
    let mut signer = SigV4Signer::new(creds, scope);
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::HOST, host_str.parse().expect("valid host header"));
    let raw_host = RawHost::from_authority(host_str).expect("valid raw host");
    let signing_req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.presign(&signing_req, 60).expect("presign succeeds");
    let uri = format!("{path}?{}", signed.query());
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder
        .body(rustfs_gateway::Body::from_bytes(Bytes::new()))
        .expect("valid request")
}

async fn exchange(service: &S3Service, request: Request<rustfs_gateway::Body>) -> (StatusCode, String) {
    let response = service.clone().oneshot(request).await.expect("service is infallible");
    let status = response.status();
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .expect("body collects")
        .to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedLookup {
    access_key_id: String,
    session_token: Option<String>,
    session_surface: Option<SessionSurface>,
    sig_service: SigService,
    bucket: Option<String>,
    host_class: HostClass,
}

#[derive(Default)]
struct ContextRecordingProvider {
    recorded: Mutex<Vec<RecordedLookup>>,
}

impl CredentialProvider for ContextRecordingProvider {
    fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        panic!("SigV4Authenticator must invoke lookup_with_context, not bare lookup");
    }

    fn lookup_with_context<'a>(
        &'a self,
        ctx: &'a CredentialLookupContext<'a>,
    ) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        // Verify Debug redacts the session token on every lookup.
        let debug = format!("{ctx:?}");
        if let Some(tok) = ctx.session_token {
            assert!(!debug.contains(tok), "CredentialLookupContext Debug leaked token: {debug}");
            assert!(debug.contains("<redacted>"), "{debug}");
        }
        self.recorded.lock().expect("lock").push(RecordedLookup {
            access_key_id: ctx.access_key_id.to_owned(),
            session_token: ctx.session_token.map(str::to_owned),
            session_surface: ctx.session_surface,
            sig_service: ctx.sig_service,
            bucket: ctx.bucket.map(str::to_owned),
            host_class: ctx.host_class,
        });

        let outcome = if ctx.access_key_id == LONG_TERM_KEY && ctx.session_token.is_none() {
            CredentialLookup::Found(Credentials::new(LONG_TERM_KEY, SECRET).expect("valid"))
        } else if ctx.access_key_id == EPHEMERAL_KEY
            && ctx.session_surface == Some(SessionSurface::S3Express)
            && ctx.session_token == Some(EXPRESS_TOKEN)
            && ctx.bucket == Some(DIR_BUCKET)
        {
            let binding = SessionBinding::new("s3express.example.com", support::SIGNED_AT_UNIX_SECONDS + 300).expect("binding");
            CredentialLookup::Found(
                Credentials::new(EPHEMERAL_KEY, SECRET)
                    .expect("valid")
                    .with_s3_express_session(EXPRESS_TOKEN, binding)
                    .expect("session"),
            )
        } else {
            CredentialLookup::NotFound
        };
        Box::pin(async move { Ok(outcome) })
    }
}

type ProtocolEvent = (String, HostClass, Option<ExpressEndpointKind>, Option<SigService>);

#[derive(Default)]
struct ProtocolBackend {
    events: Mutex<Vec<ProtocolEvent>>,
}

impl ProtocolBackend {
    fn record(&self, op: &str, ctx: &rustfs_gateway::RequestContextView) {
        self.events.lock().expect("lock").push((
            op.to_owned(),
            ctx.host_class(),
            ctx.express_endpoint().cloned(),
            ctx.principal().map(|p| p.scheme().service()),
        ));
    }
}

impl Handler<dto::ListBuckets> for ProtocolBackend {
    async fn call(&self, request: Req<dto::ListBuckets>) -> HandlerResult<dto::ListBuckets> {
        self.record("ListBuckets", request.context());
        Ok(Resp::new(dto::ListBucketsOutput::default()))
    }
    async fn call_with_context(&self, request: Req<dto::ListBuckets>, _ctx: HandlerContext) -> HandlerResult<dto::ListBuckets> {
        self.call(request).await
    }
}

impl Handler<dto::ListDirectoryBuckets> for ProtocolBackend {
    async fn call(&self, request: Req<dto::ListDirectoryBuckets>) -> HandlerResult<dto::ListDirectoryBuckets> {
        self.record("ListDirectoryBuckets", request.context());
        Ok(Resp::new(dto::ListDirectoryBucketsOutput::default()))
    }
    async fn call_with_context(
        &self,
        request: Req<dto::ListDirectoryBuckets>,
        _ctx: HandlerContext,
    ) -> HandlerResult<dto::ListDirectoryBuckets> {
        self.call(request).await
    }
}

impl Handler<dto::GetObject> for ProtocolBackend {
    async fn call(&self, request: Req<dto::GetObject>) -> HandlerResult<dto::GetObject> {
        self.record("GetObject", request.context());
        Ok(Resp::new(dto::GetObjectOutput::default()))
    }
    async fn call_with_context(&self, request: Req<dto::GetObject>, _ctx: HandlerContext) -> HandlerResult<dto::GetObject> {
        self.call(request).await
    }
}

impl Handler<dto::RenameObject> for ProtocolBackend {
    async fn call(&self, request: Req<dto::RenameObject>) -> HandlerResult<dto::RenameObject> {
        self.record("RenameObject", request.context());
        Ok(Resp::new(dto::RenameObjectOutput::default()))
    }
    async fn call_with_context(&self, request: Req<dto::RenameObject>, _ctx: HandlerContext) -> HandlerResult<dto::RenameObject> {
        self.call(request).await
    }
}

/// Positive & negative — both `VirtualHostStyle` and `LegacyRustfsVirtualHosts` classify the
/// three S3 Express endpoint shapes accurately while preserving legacy `--x-s3` routing on
/// non-Express hosts.
#[test]
fn express_host_routing_classifies_control_zonal_access_point_and_preserves_legacy() {
    let vhost = VirtualHostStyle::new([BASE_DOMAIN]).expect("valid domain");
    let legacy = LegacyRustfsVirtualHosts::new([BASE_DOMAIN]).expect("valid domain");

    for resolver in [&vhost as &dyn HostResolver, &legacy as &dyn HostResolver] {
        // 1. Regional control host -> S3Express, RegionalControl, path-style.
        let root = resolve_with(resolver, Method::GET, CONTROL_HOST, "/");
        assert_eq!(root.host_class, HostClass::S3Express);
        assert_eq!(root.target, TargetKind::Service);
        assert_eq!(root.addressing, Addressing::Path);
        assert_eq!(root.express_endpoint, Some(ExpressEndpointKind::RegionalControl));

        let create = resolve_with(resolver, Method::PUT, CONTROL_HOST, &format!("/{DIR_BUCKET}"));
        assert_eq!(create.host_class, HostClass::S3Express);
        assert_eq!(create.target, TargetKind::Bucket);
        assert_eq!(create.addressing, Addressing::Path);
        assert_eq!(create.express_endpoint, Some(ExpressEndpointKind::RegionalControl));

        // 2. Zonal data host -> S3Express, ZonalData { zone_id }, virtual-hosted bucket.
        let zonal = resolve_with(resolver, Method::GET, ZONAL_HOST, "/dir/obj.txt");
        assert_eq!(zonal.host_class, HostClass::S3Express);
        assert_eq!(zonal.target, TargetKind::Object);
        assert_eq!(zonal.bucket().map(|b| b.as_str()), Some(DIR_BUCKET));
        assert_eq!(zonal.region(), Some("us-east-1"));
        assert_eq!(
            zonal.express_endpoint,
            Some(ExpressEndpointKind::ZonalData {
                zone_id: "use1-az4".to_owned(),
            })
        );

        // 3. Access point host -> S3Express, AccessPoint { alias, zone_id }.
        let ap = resolve_with(resolver, Method::GET, AP_HOST, "/dir/obj.txt");
        assert_eq!(ap.host_class, HostClass::S3Express);
        assert_eq!(ap.target, TargetKind::Object);
        assert_eq!(ap.bucket().map(|b| b.as_str()), Some(AP_ALIAS));
        assert_eq!(ap.region(), Some("us-east-1"));
        assert_eq!(
            ap.express_endpoint,
            Some(ExpressEndpointKind::AccessPoint {
                alias: AP_ALIAS.to_owned(),
                zone_id: "use1-az4".to_owned(),
            })
        );

        // 4. Negative: zone-mismatched or malformed `--xa-s3` / `--x-s3` / non-directory labels
        // never resolve as AccessPoint or ZonalData.
        for bad_express in [
            "myap--use1-az5--xa-s3.s3express-use1-az4.us-east-1.s3.example.com",
            "bad--xa-s3.s3express-use1-az4.us-east-1.s3.example.com",
            "mybucket--use1-az5--x-s3.s3express-use1-az4.us-east-1.s3.example.com",
            "bad--x-s3.s3express-use1-az4.us-east-1.s3.example.com",
            "plain-bucket.s3express-use1-az4.us-east-1.s3.example.com",
            "sthree-foo.s3express-use1-az4.us-east-1.s3.example.com",
            "bad_label.s3express-use1-az4.us-east-1.s3.example.com",
        ] {
            let resolved = resolve_with(resolver, Method::GET, bad_express, "/k");
            assert_eq!(resolved.host_class, HostClass::Standard, "{bad_express}");
            assert_eq!(resolved.express_endpoint, None, "{bad_express}");
        }

        // 5. Negative: `<bucket>.s3express-control.<region>.<domain>` is never ZonalData.
        let bad_ctrl = resolve_with(
            resolver,
            Method::GET,
            "mybucket--use1-az4--x-s3.s3express-control.us-east-1.s3.example.com",
            "/k",
        );
        assert_ne!(bad_ctrl.host_class, HostClass::S3Express);
        assert_eq!(bad_ctrl.express_endpoint, None);

        // 6. Legacy preservation: `--x-s3` on a non-Express host stays HostClass::Standard.
        let plain_vhost = resolve_with(resolver, Method::GET, &format!("{DIR_BUCKET}.{BASE_DOMAIN}"), "/k");
        assert_eq!(plain_vhost.host_class, HostClass::Standard);
        assert_eq!(plain_vhost.express_endpoint, None);
        assert_eq!(plain_vhost.bucket().map(|b| b.as_str()), Some(DIR_BUCKET));

        let plain_path = resolve_with(resolver, Method::GET, BASE_DOMAIN, &format!("/{DIR_BUCKET}/k"));
        assert_eq!(plain_path.host_class, HostClass::Standard);
        assert_eq!(plain_path.express_endpoint, None);

        // 7. Mixed-case Express Host headers classify identically without altering raw_for_signing.
        let mixed_ctrl = resolve_with(resolver, Method::GET, "S3EXPRESS-CONTROL.US-EAST-1.S3.EXAMPLE.COM", "/");
        assert_eq!(mixed_ctrl.host_class, HostClass::S3Express);
        assert_eq!(mixed_ctrl.express_endpoint, Some(ExpressEndpointKind::RegionalControl));

        let mixed_zonal = resolve_with(
            resolver,
            Method::GET,
            "MyBucket--USE1-AZ4--x-s3.S3EXPRESS-USE1-AZ4.US-EAST-1.S3.EXAMPLE.COM",
            "/dir/obj.txt",
        );
        assert_eq!(mixed_zonal.host_class, HostClass::S3Express);
        assert_eq!(mixed_zonal.bucket().map(|b| b.as_str()), Some(DIR_BUCKET));
        assert_eq!(
            mixed_zonal.express_endpoint,
            Some(ExpressEndpointKind::ZonalData {
                zone_id: "use1-az4".to_owned(),
            })
        );
    }
}

/// Positive & negative — regional control `GET /` routes to `ListDirectoryBuckets` (not
/// `ListBuckets`), zonal data dispatches `RenameObject` and `GetObject`, `lookup_with_context`
/// receives exact context for header/presigned/non-session requests, and shared ops admit both
/// `S3` and `S3Express` while strict ops enforce their exact service.
#[tokio::test]
async fn end_to_end_express_routing_contextual_lookup_and_dual_signing_services() {
    let provider = Arc::new(ContextRecordingProvider::default());
    let backend = Arc::new(ProtocolBackend::default());
    let service = ServiceBuilder::new()
        .host_resolver(VirtualHostStyle::new([BASE_DOMAIN]).expect("valid domain"))
        .authenticator(SigV4Authenticator::new(
            Arc::clone(&provider) as Arc<dyn CredentialProvider>,
            RegionSet::new(["us-east-1"]).expect("valid region"),
        ))
        .authorizer(allow_when(|_| true))
        .clock_with_skew_ack(
            support::fixed_clock(),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<dto::ListBuckets, _>(Arc::clone(&backend))
        .register::<dto::ListDirectoryBuckets, _>(Arc::clone(&backend))
        .register::<dto::GetObject, _>(Arc::clone(&backend))
        .register::<dto::RenameObject, _>(Arc::clone(&backend))
        .build()
        .expect("service builds");

    // 1. Regional control `GET /` with `s3express` -> dispatches ListDirectoryBuckets.
    let list_dir = sign_header_host(
        Method::GET,
        CONTROL_HOST,
        "/",
        "",
        &[],
        SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
        SigService::S3Express,
    );
    let (status, body) = exchange(&service, list_dir).await;
    assert_eq!(status, StatusCode::OK, "ListDirectoryBuckets: {body}");

    // 2. Negative: Regional control `GET /` signed with `s3` is rejected (strict S3Express).
    let list_dir_s3 = sign_header_host(
        Method::GET,
        CONTROL_HOST,
        "/",
        "",
        &[],
        SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
        SigService::S3,
    );
    let (status, body) = exchange(&service, list_dir_s3).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "ListDirectoryBuckets must reject s3 scope: {body}");

    // 2b. Negative: Regional control `GET /` refuses S3 Express session-token auth (`403 AccessDenied`).
    let list_dir_session_creds = SigningCredentials::new(EPHEMERAL_KEY, SECRET)
        .expect("creds")
        .with_s3_express_session_token(SessionToken::new(EXPRESS_TOKEN).expect("token"));
    let list_dir_session =
        sign_header_host(Method::GET, CONTROL_HOST, "/", "", &[], list_dir_session_creds, SigService::S3Express);
    let (status, body) = exchange(&service, list_dir_session).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "ListDirectoryBuckets must refuse x-amz-s3session-token: {body}"
    );
    assert!(body.contains("<Code>AccessDenied</Code>"), "{body}");

    // 3. Negative: Standard host `GET /` (ListBuckets, non-shared) rejects `s3express`.
    let list_plain_express = sign_header_host(
        Method::GET,
        BASE_DOMAIN,
        "/",
        "",
        &[],
        SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
        SigService::S3Express,
    );
    let (status, body) = exchange(&service, list_plain_express).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "ListBuckets must reject s3express scope: {body}");

    // 4. Positive: Stateless S3 Express session token via header on zonal host unseals via lookup_with_context.
    let express_creds = SigningCredentials::new(EPHEMERAL_KEY, SECRET)
        .expect("creds")
        .with_s3_express_session_token(SessionToken::new(EXPRESS_TOKEN).expect("token"));
    let get_session_hdr = sign_header_host(Method::GET, ZONAL_HOST, "/obj", "", &[], express_creds, SigService::S3Express);
    let (status, body) = exchange(&service, get_session_hdr).await;
    assert_eq!(status, StatusCode::OK, "stateless Express header session: {body}");

    // 5. Positive: Stateless S3 Express session token via presigned query on zonal host.
    let express_creds_q = SigningCredentials::new(EPHEMERAL_KEY, SECRET)
        .expect("creds")
        .with_s3_express_session_token(SessionToken::new(EXPRESS_TOKEN).expect("token"));
    let get_session_q = sign_presigned_host(Method::GET, ZONAL_HOST, "/obj", "", express_creds_q, SigService::S3Express);
    let (status, body) = exchange(&service, get_session_q).await;
    assert_eq!(status, StatusCode::OK, "stateless Express presigned session: {body}");

    // 6. Positive: Non-session `s3express`-signed shared op (GetObject) succeeds without rustfs_profile.
    let get_no_session_express = sign_header_host(
        Method::GET,
        ZONAL_HOST,
        "/obj",
        "",
        &[],
        SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
        SigService::S3Express,
    );
    let (status, body) = exchange(&service, get_no_session_express).await;
    assert_eq!(status, StatusCode::OK, "non-session s3express GetObject: {body}");

    // 7. Positive: Standard `s3`-signed GetObject still works on standard host.
    let get_standard_s3 = sign_header_host(
        Method::GET,
        BASE_DOMAIN,
        &format!("/{DIR_BUCKET}/obj"),
        "",
        &[],
        SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
        SigService::S3,
    );
    let (status, body) = exchange(&service, get_standard_s3).await;
    assert_eq!(status, StatusCode::OK, "standard s3 GetObject: {body}");

    // 8. Positive: RenameObject on zonal host with stateless session token succeeds.
    let rename_creds = SigningCredentials::new(EPHEMERAL_KEY, SECRET)
        .expect("creds")
        .with_s3_express_session_token(SessionToken::new(EXPRESS_TOKEN).expect("token"));
    let rename_req = sign_header_host(
        Method::PUT,
        ZONAL_HOST,
        "/dst",
        "renameObject",
        &[("x-amz-rename-source", "src")],
        rename_creds,
        SigService::S3Express,
    );
    let (status, body) = exchange(&service, rename_req).await;
    assert_eq!(status, StatusCode::OK, "RenameObject on zonal host: {body}");

    // Verify handler observed exact host_class, express_endpoint, and verified signing service.
    let events = backend.events.lock().expect("lock").clone();
    assert_eq!(events.len(), 6);
    assert_eq!(
        events[0],
        (
            "ListDirectoryBuckets".to_owned(),
            HostClass::S3Express,
            Some(ExpressEndpointKind::RegionalControl),
            Some(SigService::S3Express),
        )
    );
    assert_eq!(
        events[3],
        (
            "GetObject".to_owned(),
            HostClass::S3Express,
            Some(ExpressEndpointKind::ZonalData {
                zone_id: "use1-az4".to_owned(),
            }),
            Some(SigService::S3Express),
        )
    );
    assert_eq!(events[4], ("GetObject".to_owned(), HostClass::Standard, None, Some(SigService::S3)));

    // Verify provider received accurate CredentialLookupContext on every call.
    let recorded = provider.recorded.lock().expect("lock").clone();
    assert_eq!(recorded.len(), 6);
    assert_eq!(recorded[0].sig_service, SigService::S3Express);
    assert_eq!(recorded[0].host_class, HostClass::S3Express);
    assert_eq!(recorded[0].bucket, None);
    assert_eq!(recorded[1].session_surface, Some(SessionSurface::S3Express));
    assert_eq!(recorded[1].session_token.as_deref(), Some(EXPRESS_TOKEN));
    assert_eq!(recorded[1].bucket.as_deref(), Some(DIR_BUCKET));
    assert_eq!(recorded[2].session_surface, Some(SessionSurface::S3Express));
    assert_eq!(recorded[2].session_token.as_deref(), Some(EXPRESS_TOKEN));
    assert_eq!(recorded[3].session_surface, None);
    assert_eq!(recorded[3].sig_service, SigService::S3Express);
}

/// Negative — a wrong-bucket or tampered-token S3 Express miss through `GuardedCredentialProvider`
/// must NOT negatively cache the ephemeral `access_key_id` for subsequent valid requests.
#[tokio::test]
async fn guarded_provider_does_not_negative_cache_s3_express_context_misses() {
    let inner = Arc::new(ContextRecordingProvider::default());
    let guarded = GuardedCredentialProvider::with_config(
        Arc::clone(&inner) as Arc<dyn CredentialProvider>,
        CredentialGuardConfig::default(),
    );

    let wrong_bucket_ctx = CredentialLookupContext {
        access_key_id: EPHEMERAL_KEY,
        session_token: Some(EXPRESS_TOKEN),
        session_surface: Some(SessionSurface::S3Express),
        sig_service: SigService::S3Express,
        bucket: Some("other--use1-az4--x-s3"),
        host_class: HostClass::S3Express,
    };
    assert!(matches!(
        guarded.lookup_with_context(&wrong_bucket_ctx).await,
        Ok(CredentialLookup::NotFound)
    ));

    let valid_ctx = CredentialLookupContext {
        bucket: Some(DIR_BUCKET),
        ..wrong_bucket_ctx
    };
    assert!(matches!(guarded.lookup_with_context(&valid_ctx).await, Ok(CredentialLookup::Found(_))));
    assert_eq!(guarded.metrics().negative_cache_hits, 0);

    // Control: non-Express misses still populate the negative cache.
    let unknown_ctx = CredentialLookupContext {
        access_key_id: "AKIANOTPRESENT",
        session_token: None,
        session_surface: None,
        sig_service: SigService::S3,
        bucket: Some("plain-bucket"),
        host_class: HostClass::Standard,
    };
    assert!(matches!(guarded.lookup_with_context(&unknown_ctx).await, Ok(CredentialLookup::NotFound)));
    assert!(matches!(guarded.lookup_with_context(&unknown_ctx).await, Ok(CredentialLookup::NotFound)));
    assert_eq!(guarded.metrics().negative_cache_hits, 1);
}

/// Positive — `CredentialProvider::lookup_with_context` default implementation delegates to `lookup`.
#[tokio::test]
async fn default_lookup_with_context_delegates_to_lookup() {
    let store = StaticCredentials::new().with(Credentials::new(LONG_TERM_KEY, SECRET).expect("valid"));
    let ctx = CredentialLookupContext {
        access_key_id: LONG_TERM_KEY,
        session_token: None,
        session_surface: None,
        sig_service: SigService::S3Express,
        bucket: Some(DIR_BUCKET),
        host_class: HostClass::S3Express,
    };
    assert!(matches!(store.lookup_with_context(&ctx).await, Ok(CredentialLookup::Found(_))));
}

/// Positive — mixed-case Express `Host` headers work end-to-end under `rustfs_profile()` with
/// `LegacyRustfsVirtualHosts` (empty domain list): routing classifies Express case-insensitively
/// while SigV4 verifies the exact wire-case `Host` header.
#[tokio::test]
async fn mixed_case_express_host_verifies_sigv4_and_routes_under_legacy_vhost() {
    let provider = Arc::new(ContextRecordingProvider::default());
    let backend = Arc::new(ProtocolBackend::default());
    let service = ServiceBuilder::new()
        .rustfs_profile()
        .host_resolver(LegacyRustfsVirtualHosts::new([] as [&str; 0]).expect("empty domains"))
        .authenticator(
            SigV4Authenticator::new(
                Arc::clone(&provider) as Arc<dyn CredentialProvider>,
                RegionSet::new(["us-east-1"]).expect("valid region"),
            )
            .rustfs_profile(),
        )
        .authorizer(allow_when(|_| true))
        .clock_with_skew_ack(
            support::fixed_clock(),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<dto::ListDirectoryBuckets, _>(Arc::clone(&backend))
        .register::<dto::GetObject, _>(Arc::clone(&backend))
        .build()
        .expect("service builds");

    let ctrl_req = sign_header_host(
        Method::GET,
        "S3EXPRESS-CONTROL.US-EAST-1.AMAZONAWS.COM",
        "/",
        "",
        &[],
        SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
        SigService::S3Express,
    );
    let (status, body) = exchange(&service, ctrl_req).await;
    assert_eq!(status, StatusCode::OK, "mixed-case control host: {body}");

    let zonal_creds = SigningCredentials::new(EPHEMERAL_KEY, SECRET)
        .expect("creds")
        .with_s3_express_session_token(SessionToken::new(EXPRESS_TOKEN).expect("token"));
    let zonal_req = sign_header_host(
        Method::GET,
        "MyBucket--USE1-AZ4--x-s3.S3EXPRESS-USE1-AZ4.US-EAST-1.AMAZONAWS.COM",
        "/obj",
        "",
        &[],
        zonal_creds,
        SigService::S3Express,
    );
    let (status, body) = exchange(&service, zonal_req).await;
    assert_eq!(status, StatusCode::OK, "mixed-case zonal host: {body}");

    // Negative: wrong-AZ Express zonal host fails closed with 400 InvalidRequest on both `HEAD /`
    // and path-style `GET /other-bucket/key`, never falling through to path-style serving.
    let wrong_az_host = "mybucket--use1-az4--x-s3.s3express-use1-az5.us-east-1.amazonaws.com";
    for (method, path) in [(Method::HEAD, "/"), (Method::GET, "/other-bucket/key")] {
        let bad_req = sign_header_host(
            method.clone(),
            wrong_az_host,
            path,
            "",
            &[],
            SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds"),
            SigService::S3Express,
        );
        let (status, body) = exchange(&service, bad_req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "wrong-AZ {method} {path}: {body}");
        if method != Method::HEAD {
            assert!(body.contains("<Code>InvalidRequest</Code>"), "{body}");
        }
    }

    let events = backend.events.lock().expect("lock").clone();
    assert_eq!(
        events,
        vec![
            (
                "ListDirectoryBuckets".to_owned(),
                HostClass::S3Express,
                Some(ExpressEndpointKind::RegionalControl),
                Some(SigService::S3Express),
            ),
            (
                "GetObject".to_owned(),
                HostClass::S3Express,
                Some(ExpressEndpointKind::ZonalData {
                    zone_id: "use1-az4".to_owned(),
                }),
                Some(SigService::S3Express),
            ),
        ]
    );
}
