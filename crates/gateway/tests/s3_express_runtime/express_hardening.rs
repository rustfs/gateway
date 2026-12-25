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

//! End-to-end negative runtime tests for S3 Express Round-6 security hardening:
//! 1. Unconditional `is_express_signing_target` enforcement on `x-amz-s3session-token`,
//!    `CreateSession`, and bucketless standard requests across SigV4 and SigV4a (header & query).
//! 2. `RenameObject` requires `HostClass::S3Express` on both `?renameObject` and
//!    `?x-id=RenameObject` under `rustfs_profile()`, never falling through to `PutObject`/`CopyObject`.
//! 3. `OPTIONS /<gp-bucket>` on `RegionalControl` fails closed (`400 InvalidBucketName`) before
//!    CORS preflight without consulting `CorsSource`.
//! 4. Unrouted multipart `POST` with SigV2 fields fails closed on `HostClass::S3Express` with zero
//!    credential lookups.
//! 5. `legacy_addressing::classify` never downgrades `HostClass::S3Express` onto dialect path claims.
//!
//! Responsible for: proving each hardening fix end-to-end through assembled `S3Service` instances.
//! NOT responsible for: general SigV2/CORS/dialect mechanics covered in their dedicated suites.
//! Upstream: `rustfs-gateway`, `rustfs-gateway-core`, `rustfs-gateway-sig`, `support`.
//! Downstream: nothing.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST, HeaderMap, HeaderValue, ORIGIN};
use http::{Method, Request, StatusCode};
use rustfs_gateway::dto::{CorsConfiguration, CorsRule};
use rustfs_gateway::{
    AuthRequirement, BoxFuture, BucketName, ClockSkewAck, CodecError, CorsOrigins, CorsPolicy, CorsSource, CorsSourceError,
    CredentialLookup, CredentialLookupContext, CredentialProvider, Credentials, EncodedResponse, Handler, HandlerResult,
    HostClass, LegacyRustfsVirtualHosts, MetaView, Operation, OperationCodec, OperationFloor, OperationSpec, Predicate,
    ProviderError, RegionSet, Req, RequestBody, RequestBodyMode, ResourceShape, Resp, S3Service, ServiceBuilder, SessionBinding,
    SigService, SigV4Authenticator, VirtualHostStyle, allow_when, dto,
};
use rustfs_gateway_core::{ClaimedRoute, ClaimedRow, Dialect, DialectOverlay, HandlerDeadlineClass, OverlayRow, PathClaim};
use rustfs_gateway_sig::{
    AmzDate, PayloadMode, RawHost, SessionToken, SigV4Signer, SigV4aSigner, SigningCredentials, SigningRequest, SigningScope,
};

use crate::support;

const BASE_DOMAIN: &str = "s3.example.com";
const CONTROL_HOST: &str = "s3express-control.us-east-1.s3.example.com";
const AWS_CONTROL_HOST: &str = "s3express-control.us-east-1.amazonaws.com";
const DIR_BUCKET: &str = "mybucket--use1-az4--x-s3";
const ZONAL_HOST: &str = "mybucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.s3.example.com";
const LONG_TERM_KEY: &str = "AKIAHARDENINGLONG01";
const EXPRESS_KEY: &str = "ASIAHARDENINGEXPR01";
const EXPRESS_TOKEN: &str = "AQoDYXdzS3EXPRESS_HARDENING_TOK";
const SECRET: &[u8] = b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYHARDENING01";
const DIALECT_OP: &str = "example:IcebergConfig";
const DIALECT_EVIDENCE: &[&str] = &["https://github.com/rustfs/gateway/pull/1766"];

struct CountingCredentials {
    lookups: AtomicUsize,
}

impl Default for CountingCredentials {
    fn default() -> Self {
        Self {
            lookups: AtomicUsize::new(0),
        }
    }
}

impl CredentialProvider for CountingCredentials {
    fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(CredentialLookup::NotFound) })
    }

    fn lookup_with_context<'a>(
        &'a self,
        ctx: &'a CredentialLookupContext<'a>,
    ) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let key = ctx.access_key_id.to_owned();
        Box::pin(async move {
            let live =
                SessionBinding::new("s3express.example.com", support::SIGNED_AT_UNIX_SECONDS + 300).expect("valid binding");
            match key.as_str() {
                LONG_TERM_KEY => Ok(CredentialLookup::Found(Credentials::new(LONG_TERM_KEY, SECRET).expect("valid"))),
                EXPRESS_KEY => Ok(CredentialLookup::Found(
                    Credentials::new(EXPRESS_KEY, SECRET)
                        .expect("valid")
                        .with_s3_express_session(EXPRESS_TOKEN, live)
                        .expect("valid express session"),
                )),
                _ => Ok(CredentialLookup::NotFound),
            }
        })
    }
}

#[derive(Default)]
struct HardeningBackend {
    create_session: AtomicUsize,
    get_object: AtomicUsize,
    list_buckets: AtomicUsize,
    list_directory_buckets: AtomicUsize,
    rename_object: AtomicUsize,
    put_object: AtomicUsize,
    copy_object: AtomicUsize,
    dialect_calls: AtomicUsize,
    last_get_target: std::sync::Mutex<Option<(String, String, HostClass)>>,
}

impl Handler<dto::CreateSession> for HardeningBackend {
    async fn call(&self, _request: Req<dto::CreateSession>) -> HandlerResult<dto::CreateSession> {
        self.create_session.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::CreateSessionOutput {
            server_side_encryption: None,
            ssekms_key_id: None,
            ssekms_encryption_context: None,
            bucket_key_enabled: None,
            credentials: dto::SessionCredentials {
                access_key_id: EXPRESS_KEY.to_owned(),
                secret_access_key: "minted".to_owned(),
                session_token: EXPRESS_TOKEN.to_owned(),
                expiration: rustfs_gateway::Timestamp::from_secs(support::SIGNED_AT_UNIX_SECONDS + 300),
            },
        }))
    }
}

impl Handler<dto::GetObject> for HardeningBackend {
    async fn call(&self, request: Req<dto::GetObject>) -> HandlerResult<dto::GetObject> {
        self.get_object.fetch_add(1, Ordering::SeqCst);
        let input = request.input();
        *self.last_get_target.lock().expect("lock") = Some((
            input.bucket.as_str().to_owned(),
            input.key.as_str().to_owned(),
            request.context().host_class(),
        ));
        Ok(Resp::new(dto::GetObjectOutput::default()))
    }
}

impl Handler<dto::ListBuckets> for HardeningBackend {
    async fn call(&self, _request: Req<dto::ListBuckets>) -> HandlerResult<dto::ListBuckets> {
        self.list_buckets.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::ListBucketsOutput::default()))
    }
}

impl Handler<dto::ListDirectoryBuckets> for HardeningBackend {
    async fn call(&self, _request: Req<dto::ListDirectoryBuckets>) -> HandlerResult<dto::ListDirectoryBuckets> {
        self.list_directory_buckets.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::ListDirectoryBucketsOutput::default()))
    }
}

impl Handler<dto::RenameObject> for HardeningBackend {
    async fn call(&self, _request: Req<dto::RenameObject>) -> HandlerResult<dto::RenameObject> {
        self.rename_object.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::RenameObjectOutput::default()))
    }
}

impl Handler<dto::PutObject> for HardeningBackend {
    async fn call(&self, _request: Req<dto::PutObject>) -> HandlerResult<dto::PutObject> {
        self.put_object.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::PutObjectOutput::default()))
    }
}

impl Handler<dto::CopyObject> for HardeningBackend {
    async fn call(&self, _request: Req<dto::CopyObject>) -> HandlerResult<dto::CopyObject> {
        self.copy_object.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::CopyObjectOutput::default()))
    }
}

// ── minimal path-claimed dialect operation (simulating `/_iceberg/v1`) ───────────────────────

struct IcebergConfig;

static ICEBERG_SPEC: OperationSpec = OperationSpec::builder(DIALECT_OP, 200, None)
    .handler_deadline_class(HandlerDeadlineClass::Standard)
    .required_params(&[])
    .auth(AuthRequirement::new("example:GetConfig", ResourceShape::Service))
    .build();

static ICEBERG_FLOOR: OperationFloor = OperationFloor::custom(DIALECT_OP, SigService::S3);
static GET_ONLY: &[Predicate] = &[Predicate::Method(Method::GET)];
static ICEBERG_ROWS: &[ClaimedRow] = &[ClaimedRow {
    template: "/_iceberg/v1/config",
    selector: GET_ONLY,
}];
static ICEBERG_OVERLAY: DialectOverlay = DialectOverlay {
    name: "iceberg-hardening",
    vendor: "example",
    operations: &[OverlayRow {
        name: DIALECT_OP,
        precedence: 10,
        selector: "PathTemplate(\"/_iceberg/v1/config\") ∧ Method(GET)",
        action: "example:GetConfig",
        resource: ResourceShape::Service,
        success_status: 200,
        anonymous: false,
        evidence: DIALECT_EVIDENCE,
    }],
    claims: &[PathClaim {
        prefix: "/_iceberg/v1",
        reason: "Fixture path-prefix claim for Express host isolation testing.",
        evidence: DIALECT_EVIDENCE,
    }],
};

impl Operation for IcebergConfig {
    const NAME: &'static str = DIALECT_OP;
    type Input = ();
    type Output = ();
    type DerivedResources = rustfs_gateway_core::NoDerived;

    fn derive_resources(_input: &Self::Input) -> Result<Self::DerivedResources, rustfs_gateway_core::DerivedResourceError> {
        Ok(rustfs_gateway_core::NoDerived)
    }

    fn seal_derived_input(_input: &mut Self::Input) {}

    fn spec() -> &'static OperationSpec {
        &ICEBERG_SPEC
    }

    fn floor() -> &'static OperationFloor {
        &ICEBERG_FLOOR
    }
}

impl OperationCodec for IcebergConfig {
    const REQUEST_BODY: RequestBodyMode = RequestBodyMode::None;

    fn decode(_request: &MetaView<'_>, _body: RequestBody) -> Result<(), CodecError> {
        Ok(())
    }

    fn encode(_output: (), _request: &MetaView<'_>, status: u16) -> Result<EncodedResponse, CodecError> {
        Ok(EncodedResponse::of(status))
    }
}

impl Handler<IcebergConfig> for HardeningBackend {
    async fn call(&self, _request: Req<IcebergConfig>) -> HandlerResult<IcebergConfig> {
        self.dialect_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(()))
    }
}

fn iceberg_dialect() -> Dialect {
    Dialect::assemble(&ICEBERG_OVERLAY)
        .declare_claimed::<IcebergConfig>(ClaimedRoute {
            precedence: 10,
            rows: ICEBERG_ROWS,
            shadows: &[],
            bucket_param: None,
        })
        .build()
        .expect("dialect builds")
}

struct CountingCors {
    reads: Arc<AtomicUsize>,
}

impl CorsSource for CountingCors {
    fn load<'a>(&'a self, bucket: &'a BucketName) -> BoxFuture<'a, Result<Option<CorsConfiguration>, CorsSourceError>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let found = (bucket.as_str() == "victim-bucket").then(|| CorsConfiguration {
            cors_rules: vec![CorsRule {
                allowed_methods: vec!["GET".to_owned(), "PUT".to_owned()],
                allowed_origins: vec!["https://app.example.com".to_owned()],
                ..CorsRule::default()
            }],
        });
        Box::pin(async move { Ok(found) })
    }
}

fn build_service(
    rustfs_profile: bool,
    with_cors: bool,
    with_dialect: bool,
) -> (S3Service, Arc<HardeningBackend>, Arc<CountingCredentials>, Arc<AtomicUsize>) {
    let backend = Arc::new(HardeningBackend::default());
    let creds = Arc::new(CountingCredentials::default());
    let cors_reads = Arc::new(AtomicUsize::new(0));
    let provider: Arc<dyn CredentialProvider> = Arc::clone(&creds) as Arc<dyn CredentialProvider>;
    let mut auth = SigV4Authenticator::new(provider, RegionSet::new(["us-east-1"]).expect("region"));
    let mut builder = if rustfs_profile {
        auth = auth.rustfs_profile();
        ServiceBuilder::new()
            .rustfs_profile()
            .host_resolver(LegacyRustfsVirtualHosts::new([BASE_DOMAIN]).expect("domain"))
    } else {
        ServiceBuilder::new().host_resolver(VirtualHostStyle::new([BASE_DOMAIN, "amazonaws.com"]).expect("domains"))
    };
    if with_cors {
        builder = builder
            .cors_source(CountingCors {
                reads: Arc::clone(&cors_reads),
            })
            .cors_policy(CorsPolicy::new(CorsOrigins::Any, false).expect("cors policy"));
    }
    if with_dialect {
        builder = builder
            .dialect(&iceberg_dialect())
            .register::<IcebergConfig, _>(Arc::clone(&backend));
    }
    let service = builder
        .authenticator(auth)
        .authorizer(allow_when(|_| true))
        .clock_with_skew_ack(
            support::fixed_clock(),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<dto::CreateSession, _>(Arc::clone(&backend))
        .register::<dto::GetObject, _>(Arc::clone(&backend))
        .register::<dto::ListBuckets, _>(Arc::clone(&backend))
        .register::<dto::ListDirectoryBuckets, _>(Arc::clone(&backend))
        .register::<dto::RenameObject, _>(Arc::clone(&backend))
        .register::<dto::PutObject, _>(Arc::clone(&backend))
        .register::<dto::CopyObject, _>(Arc::clone(&backend))
        .build()
        .expect("hardening service builds");
    (service, backend, creds, cors_reads)
}

fn sign_v4_header(
    method: Method,
    host: &str,
    path: &str,
    query: &str,
    extra: &[(&str, &str)],
    creds: SigningCredentials,
    service: SigService,
) -> Request<Bytes> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", service).expect("scope");
    let mut signer = SigV4Signer::new(creds, scope);
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_str(host).expect("host"));
    for (k, v) in extra {
        headers.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).expect("name"),
            HeaderValue::from_str(v).expect("val"),
        );
    }
    let raw_host = RawHost::from_authority(host).expect("raw host");
    let req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.sign_headers(&req).expect("signs");
    let uri = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in signed.headers() {
        builder = builder.header(k, v);
    }
    builder.body(Bytes::new()).expect("request")
}

fn sign_v4_presigned(
    method: Method,
    host: &str,
    path: &str,
    query: &str,
    creds: SigningCredentials,
    service: SigService,
) -> Request<Bytes> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", service).expect("scope");
    let mut signer = SigV4Signer::new(creds, scope);
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_str(host).expect("host"));
    let raw_host = RawHost::from_authority(host).expect("raw host");
    let req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.presign(&req, 60).expect("presigns");
    let mut builder = Request::builder().method(method).uri(format!("{path}?{}", signed.query()));
    for (k, v) in signed.headers() {
        builder = builder.header(k, v);
    }
    builder.body(Bytes::new()).expect("request")
}

fn sign_v4a_header(
    method: Method,
    host: &str,
    path: &str,
    query: &str,
    creds: SigningCredentials,
    service: SigService,
) -> Request<Bytes> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("stamp");
    let signer = SigV4aSigner::new(creds, stamp.day(), service, "us-east-1").expect("v4a signer");
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_str(host).expect("host"));
    let raw_host = RawHost::from_authority(host).expect("raw host");
    let req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.sign_headers(&req).expect("v4a signs");
    let uri = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in signed.headers() {
        builder = builder.header(k, v);
    }
    builder.body(Bytes::new()).expect("request")
}

fn express_creds() -> SigningCredentials {
    SigningCredentials::new(EXPRESS_KEY, SECRET)
        .expect("creds")
        .with_s3_express_session_token(SessionToken::new(EXPRESS_TOKEN).expect("token"))
}

fn long_term_creds() -> SigningCredentials {
    SigningCredentials::new(LONG_TERM_KEY, SECRET).expect("creds")
}

/// Negative — Fix 1: `x-amz-s3session-token` (header & presigned) and `CreateSession` enforce
/// `is_express_signing_target` unconditionally across SigV4 and SigV4a, rejecting GP buckets and
/// bucketless standard-host requests before credential lookup.
#[tokio::test]
async fn n_s3express_session_and_create_session_reject_gp_and_standard_targets() {
    for rustfs_profile in [false, true] {
        let (service, backend, creds, _) = build_service(rustfs_profile, false, false);

        let cases = [
            (
                "GetObject GP header SigV4",
                sign_v4_header(
                    Method::GET,
                    BASE_DOMAIN,
                    "/gp-bucket/obj",
                    "",
                    &[],
                    express_creds(),
                    SigService::S3Express,
                ),
                StatusCode::BAD_REQUEST,
                "AuthorizationHeaderMalformed",
            ),
            (
                "GetObject GP presigned SigV4",
                sign_v4_presigned(Method::GET, BASE_DOMAIN, "/gp-bucket/obj", "", express_creds(), SigService::S3Express),
                StatusCode::BAD_REQUEST,
                "AuthorizationQueryParametersError",
            ),
            (
                "GetObject GP header SigV4a",
                sign_v4a_header(Method::GET, BASE_DOMAIN, "/gp-bucket/obj", "", express_creds(), SigService::S3Express),
                StatusCode::BAD_REQUEST,
                "AuthorizationHeaderMalformed",
            ),
            (
                "CreateSession GP header SigV4",
                sign_v4_header(
                    Method::GET,
                    BASE_DOMAIN,
                    "/gp-bucket",
                    "session",
                    &[],
                    long_term_creds(),
                    SigService::S3Express,
                ),
                StatusCode::BAD_REQUEST,
                "AuthorizationHeaderMalformed",
            ),
            (
                "CreateSession GP header SigV4a",
                sign_v4a_header(
                    Method::GET,
                    BASE_DOMAIN,
                    "/gp-bucket",
                    "session",
                    long_term_creds(),
                    SigService::S3Express,
                ),
                StatusCode::BAD_REQUEST,
                "AuthorizationHeaderMalformed",
            ),
            (
                "ListBuckets standard root with s3session token SigV4",
                sign_v4_header(Method::GET, BASE_DOMAIN, "/", "", &[], express_creds(), SigService::S3Express),
                StatusCode::FORBIDDEN,
                "AccessDenied",
            ),
        ];

        for (label, req, status, code) in cases {
            let resp = support::exchange_wire(&service, req).await;
            let body = String::from_utf8_lossy(resp.body());
            assert_eq!(resp.status(), status, "{label} (rustfs_profile={rustfs_profile}): {body}");
            assert!(body.contains(&format!("<Code>{code}</Code>")), "{label}: {body}");
        }
        assert_eq!(creds.lookups.load(Ordering::SeqCst), 0, "must reject before credential lookup");
        assert_eq!(backend.get_object.load(Ordering::SeqCst), 0);
        assert_eq!(backend.create_session.load(Ordering::SeqCst), 0);
        assert_eq!(backend.list_buckets.load(Ordering::SeqCst), 0);
    }
}

/// Negative + Positive — Fix 2: Under `rustfs_profile()`, `RenameObject` requires
/// `HostClass::S3Express` on both `?renameObject` (`501`) and `?x-id=RenameObject`
/// (`400 InvalidRequest`) and never falls through to `PutObject` or `CopyObject`.
#[tokio::test]
async fn n_rename_object_requires_express_host_under_rustfs_profile() {
    let (service, backend, _, _) = build_service(true, false, false);

    // 1. Standard host `?renameObject` (even with `x-amz-copy-source` lure) -> 501, 0 handlers.
    for path in ["/gp-bucket/dst.txt", &format!("/{DIR_BUCKET}/dst.txt")] {
        let req = sign_v4_header(
            Method::PUT,
            BASE_DOMAIN,
            path,
            "renameObject",
            &[("x-amz-rename-source", "src.txt"), ("x-amz-copy-source", "gp-bucket/src.txt")],
            long_term_creds(),
            SigService::S3,
        );
        let resp = support::exchange_wire(&service, req).await;
        let body = String::from_utf8_lossy(resp.body());
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED, "PUT {path}?renameObject: {body}");

        let xid = sign_v4_header(
            Method::PUT,
            BASE_DOMAIN,
            path,
            "x-id=RenameObject",
            &[("x-amz-rename-source", "src.txt")],
            long_term_creds(),
            SigService::S3,
        );
        let resp = support::exchange_wire(&service, xid).await;
        let body = String::from_utf8_lossy(resp.body());
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "PUT {path}?x-id=RenameObject: {body}");
        assert!(body.contains("<Code>InvalidRequest</Code>"), "{body}");
    }
    assert_eq!(backend.rename_object.load(Ordering::SeqCst), 0);
    assert_eq!(backend.put_object.load(Ordering::SeqCst), 0);
    assert_eq!(backend.copy_object.load(Ordering::SeqCst), 0);

    // Positive control: zonal S3Express host succeeds with `s3express`.
    let zonal = sign_v4_header(
        Method::PUT,
        ZONAL_HOST,
        "/dst.txt",
        "renameObject",
        &[("x-amz-rename-source", "src.txt")],
        long_term_creds(),
        SigService::S3Express,
    );
    let resp = support::exchange_wire(&service, zonal).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "zonal RenameObject: {}",
        String::from_utf8_lossy(resp.body())
    );
    assert_eq!(backend.rename_object.load(Ordering::SeqCst), 1);
}

/// Negative + Positive — Fix 3: `OPTIONS /victim-bucket` on `RegionalControl` fails closed
/// (`400 InvalidBucketName`) before CORS preflight with zero `CorsSource::load` calls.
#[tokio::test]
async fn n_regional_control_refuses_gp_bucket_before_cors_preflight() {
    for rustfs_profile in [false, true] {
        let (service, _, _, cors_reads) = build_service(rustfs_profile, true, false);
        for host in [CONTROL_HOST, AWS_CONTROL_HOST] {
            let req = Request::builder()
                .method(Method::OPTIONS)
                .uri("/victim-bucket")
                .header(HOST, host)
                .header(ORIGIN, "https://app.example.com")
                .header("access-control-request-method", "GET")
                .body(Bytes::new())
                .expect("preflight");
            let resp = support::exchange_wire(&service, req).await;
            let body = String::from_utf8_lossy(resp.body());
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{host} (rustfs_profile={rustfs_profile}): {body}");
            assert!(body.contains("<Code>InvalidBucketName</Code>"), "{host}: {body}");
        }
        assert_eq!(cors_reads.load(Ordering::SeqCst), 0, "CorsSource must not be consulted for RefusedBucket");

        // Positive control: standard host CORS preflight consults CorsSource and answers 200 OK.
        let control = Request::builder()
            .method(Method::OPTIONS)
            .uri("/victim-bucket")
            .header(HOST, BASE_DOMAIN)
            .header(ORIGIN, "https://app.example.com")
            .header("access-control-request-method", "GET")
            .body(Bytes::new())
            .expect("control preflight");
        let resp = support::exchange_wire(&service, control).await;
        assert_eq!(resp.status(), StatusCode::OK, "control CORS: {}", String::from_utf8_lossy(resp.body()));
        assert_eq!(cors_reads.load(Ordering::SeqCst), 1);
    }
}

/// Negative — Fix 4: Unrouted multipart POST carrying SigV2 form fields on `HostClass::S3Express`
/// under `rustfs_profile()` fails closed (`403 AccessDenied`) with zero credential lookups.
#[tokio::test]
async fn n_unrouted_multipart_post_refuses_sigv2_on_s3_express_host() {
    let (service, _, creds, _) = build_service(true, false, false);
    // Base64 of `{"expiration":"2026-01-03T00:00:00Z","conditions":[]}`.
    let body = concat!(
        "--form\r\n",
        "Content-Disposition: form-data; name=\"AWSAccessKeyId\"\r\n\r\n",
        "AKIAHARDENINGLONG01\r\n",
        "--form\r\n",
        "Content-Disposition: form-data; name=\"policy\"\r\n\r\n",
        "eyJleHBpcmF0aW9uIjoiMjAyNi0wMS0wM1QwMDowMDowMFoiLCJjb25kaXRpb25zIjpbXX0=\r\n",
        "--form\r\n",
        "Content-Disposition: form-data; name=\"signature\"\r\n\r\n",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n",
        "--form\r\n",
        "Content-Disposition: form-data; name=\"key\"\r\n\r\n",
        "obj.txt\r\n",
        "--form\r\n",
        "Content-Disposition: form-data; name=\"file\"; filename=\"obj.txt\"\r\n\r\n",
        "hello\r\n",
        "--form--\r\n"
    );
    let express_req = Request::builder()
        .method(Method::POST)
        .uri("/obj.txt")
        .header(HOST, ZONAL_HOST)
        .header(CONTENT_TYPE, "multipart/form-data; boundary=form")
        .body(Bytes::from_static(body.as_bytes()))
        .expect("multipart post");
    let resp = support::exchange_wire(&service, express_req).await;
    let resp_body = String::from_utf8_lossy(resp.body());
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{resp_body}");
    assert!(resp_body.contains("<Code>AccessDenied</Code>"), "{resp_body}");
    assert_eq!(
        creds.lookups.load(Ordering::SeqCst),
        0,
        "SigV2 form on S3Express must not probe credentials"
    );

    // Positive control: the exact same unrouted multipart SigV2 form on the standard host reaches
    // SigV2 credential verification (proving the request shape exercises refused_post's SigV2 branch).
    let std_req = Request::builder()
        .method(Method::POST)
        .uri("/gp-bucket/obj.txt")
        .header(HOST, BASE_DOMAIN)
        .header(CONTENT_TYPE, "multipart/form-data; boundary=form")
        .body(Bytes::from_static(body.as_bytes()))
        .expect("control multipart post");
    let _ = support::exchange_wire(&service, std_req).await;
    assert_eq!(
        creds.lookups.load(Ordering::SeqCst),
        1,
        "control standard-host SigV2 form must reach verifier"
    );
}

/// Negative + Positive — Fix 5: Under `rustfs_profile()` with a mounted path-prefix dialect
/// (`/_iceberg/v1`), `GET /_iceberg/v1/config` on `ZONAL_HOST` stays `HostClass::S3Express` and
/// reaches `GetObject` on the directory bucket (0 dialect calls), while `BASE_DOMAIN` reaches the dialect.
#[tokio::test]
async fn n_dialect_path_claim_does_not_downgrade_s3_express_host() {
    let (service, backend, _, _) = build_service(true, false, true);

    let zonal = sign_v4_header(
        Method::GET,
        ZONAL_HOST,
        "/_iceberg/v1/config",
        "",
        &[],
        long_term_creds(),
        SigService::S3Express,
    );
    let resp = support::exchange_wire(&service, zonal).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "zonal object key: {}",
        String::from_utf8_lossy(resp.body())
    );
    assert_eq!(backend.dialect_calls.load(Ordering::SeqCst), 0);
    assert_eq!(backend.get_object.load(Ordering::SeqCst), 1);
    assert_eq!(
        *backend.last_get_target.lock().expect("lock"),
        Some((DIR_BUCKET.to_owned(), "_iceberg/v1/config".to_owned(), HostClass::S3Express))
    );

    // Positive control: standard base host still routes `/_iceberg/v1/config` to the dialect.
    let std = sign_v4_header(
        Method::GET,
        BASE_DOMAIN,
        "/_iceberg/v1/config",
        "",
        &[],
        long_term_creds(),
        SigService::S3,
    );
    let resp = support::exchange_wire(&service, std).await;
    assert_eq!(resp.status(), StatusCode::OK, "control dialect: {}", String::from_utf8_lossy(resp.body()));
    assert_eq!(backend.dialect_calls.load(Ordering::SeqCst), 1);
}

/// Positive + Negative: Under `rustfs_profile()`, `GET /?x-id=ListDirectoryBuckets` on a custom
/// (`HostClass::Standard`) endpoint preserves the existing `ListDirectoryBuckets` flow while
/// enforcing every S3 Express authentication check (`s3express` scope required, `s3` rejected,
/// `x-amz-s3session-token` rejected, SigV2 rejected, and plain `GET /` `ListBuckets` never accepts
/// `s3express`).
#[tokio::test]
async fn p_custom_endpoint_list_directory_buckets_preserves_flow_and_express_auth() {
    let (service, backend, creds, _) = build_service(true, false, false);

    // Negative controls (all must reject before credential lookup and never call a handler):
    let negative_cases = [
        (
            "custom endpoint ListDirectoryBuckets signed as s3",
            sign_v4_header(
                Method::GET,
                BASE_DOMAIN,
                "/",
                "x-id=ListDirectoryBuckets",
                &[],
                long_term_creds(),
                SigService::S3,
            ),
            StatusCode::BAD_REQUEST,
            "AuthorizationHeaderMalformed",
        ),
        (
            "custom endpoint ListDirectoryBuckets with Express session token",
            sign_v4_header(
                Method::GET,
                BASE_DOMAIN,
                "/",
                "x-id=ListDirectoryBuckets",
                &[],
                express_creds(),
                SigService::S3Express,
            ),
            StatusCode::FORBIDDEN,
            "AccessDenied",
        ),
        (
            "custom endpoint ListDirectoryBuckets with SigV2",
            Request::builder()
                .method(Method::GET)
                .uri("/?x-id=ListDirectoryBuckets")
                .header(HOST, BASE_DOMAIN)
                .header("authorization", format!("AWS {LONG_TERM_KEY}:AAAAAAAAAAAAAAAAAAAAAAAAAAA="))
                .header("date", "Fri, 02 Jan 2026 03:04:05 GMT")
                .body(Bytes::new())
                .expect("sigv2 request"),
            StatusCode::FORBIDDEN,
            "AccessDenied",
        ),
        (
            "custom endpoint plain ListBuckets signed as s3express",
            sign_v4_header(Method::GET, BASE_DOMAIN, "/", "", &[], long_term_creds(), SigService::S3Express),
            StatusCode::BAD_REQUEST,
            "AuthorizationHeaderMalformed",
        ),
    ];

    for (label, req, status, code) in negative_cases {
        let resp = support::exchange_wire(&service, req).await;
        let body = String::from_utf8_lossy(resp.body());
        assert_eq!(resp.status(), status, "{label}: {body}");
        assert!(body.contains(&format!("<Code>{code}</Code>")), "{label}: {body}");
    }
    assert_eq!(creds.lookups.load(Ordering::SeqCst), 0, "must reject before credential lookup");
    assert_eq!(backend.list_directory_buckets.load(Ordering::SeqCst), 0);
    assert_eq!(backend.list_buckets.load(Ordering::SeqCst), 0);

    // Positive controls: SigV4 and SigV4a with long-term credentials + `s3express` succeed.
    let v4 = sign_v4_header(
        Method::GET,
        BASE_DOMAIN,
        "/",
        "x-id=ListDirectoryBuckets",
        &[],
        long_term_creds(),
        SigService::S3Express,
    );
    let resp = support::exchange_wire(&service, v4).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "custom endpoint ListDirectoryBuckets SigV4: {}",
        String::from_utf8_lossy(resp.body())
    );
    assert_eq!(backend.list_directory_buckets.load(Ordering::SeqCst), 1);

    let v4a = sign_v4a_header(
        Method::GET,
        BASE_DOMAIN,
        "/",
        "x-id=ListDirectoryBuckets",
        long_term_creds(),
        SigService::S3Express,
    );
    let resp = support::exchange_wire(&service, v4a).await;
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "custom endpoint ListDirectoryBuckets SigV4a: {}",
        String::from_utf8_lossy(resp.body())
    );
    assert_eq!(backend.list_directory_buckets.load(Ordering::SeqCst), 2);
    assert_eq!(backend.list_buckets.load(Ordering::SeqCst), 0);

    // AWS table profile (`rustfs_profile = false`): `GET /?x-id=ListDirectoryBuckets` on a standard
    // host still selects `ListBuckets` and rejects `s3express` signing before credential lookup.
    let (aws_service, aws_backend, aws_creds, _) = build_service(false, false, false);
    let aws_req = sign_v4_header(
        Method::GET,
        BASE_DOMAIN,
        "/",
        "x-id=ListDirectoryBuckets",
        &[],
        long_term_creds(),
        SigService::S3Express,
    );
    let resp = support::exchange_wire(&aws_service, aws_req).await;
    let body = String::from_utf8_lossy(resp.body());
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "aws table profile: {body}");
    assert!(body.contains("<Code>AuthorizationHeaderMalformed</Code>"), "{body}");
    assert_eq!(aws_creds.lookups.load(Ordering::SeqCst), 0);
    assert_eq!(aws_backend.list_directory_buckets.load(Ordering::SeqCst), 0);
}
