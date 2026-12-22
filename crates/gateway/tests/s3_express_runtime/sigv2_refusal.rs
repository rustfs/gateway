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

//! End-to-end negative runtime tests proving S3 Express operations (`ListDirectoryBuckets` and
//! `RenameObject`) refuse non-session SigV2 header and presigned requests under both the default
//! `HeaderOnly` policy and `ServiceBuilder::rustfs_profile()` (`HeaderAndPresigned`).
//!
//! Responsible for: proving SigV2 cross-service replay onto `ListDirectoryBuckets` and `?renameObject`
//! SigV2 downgrade attempts are refused before reaching any handler.
//! NOT responsible for: general SigV2 header/presigned parsing (`sigv2_runtime.rs`).
//! Upstream: `rustfs-gateway`, `rustfs-gateway-sig`, `support`. Downstream: nothing.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::header::{HOST, HeaderMap, HeaderValue};
use http::{Method, Request, StatusCode};
use rustfs_gateway::{
    ClockSkewAck, Credentials, Handler, HandlerResult, LegacyRustfsVirtualHosts, RegionSet, Req, Resp, S3Service, ServiceBuilder,
    SigV4Authenticator, StaticCredentials, VirtualHostStyle, allow_when, dto,
};
use rustfs_gateway_sig::sig_v2::{SigV2Mode, SigV2Signer, SigV2StringToSignSpec};
use rustfs_gateway_sig::{
    AmzDate, PayloadMode, RawHost, RawQuery, SigService, SigV4Signer, SigV4aSigner, SigningCredentials, SigningRequest,
    SigningScope, percent_encode,
};

use crate::support;

const BASE_DOMAIN: &str = "s3.example.com";
const CONTROL_HOST: &str = "s3express-control.us-east-1.s3.example.com";
const AWS_CONTROL_HOST: &str = "s3express-control.us-east-1.amazonaws.com";
const DIR_BUCKET: &str = "mybucket--use1-az4--x-s3";
const ZONAL_HOST: &str = "mybucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.s3.example.com";
const AP_HOST: &str = "myap--use1-az4--xa-s3.s3express-use1-az4.us-east-1.s3.example.com";
const ACCESS_KEY_ID: &str = "AKIAEXPRESSSIGV2REF";
const SECRET: &[u8] = b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYSIGV2REFUSAL";
const SIGNED_AT_RFC1123: &str = "Fri, 02 Jan 2026 03:04:05 GMT";

#[derive(Default)]
struct CountingExpressOps {
    list_buckets: AtomicUsize,
    list_directory_buckets: AtomicUsize,
    rename_object: AtomicUsize,
    get_object: AtomicUsize,
    get_object_attributes: AtomicUsize,
    get_bucket_encryption: AtomicUsize,
    list_objects_v2: AtomicUsize,
}

impl Handler<dto::ListBuckets> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::ListBuckets>) -> HandlerResult<dto::ListBuckets> {
        self.list_buckets.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::ListBucketsOutput::default()))
    }
}

impl Handler<dto::ListDirectoryBuckets> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::ListDirectoryBuckets>) -> HandlerResult<dto::ListDirectoryBuckets> {
        self.list_directory_buckets.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::ListDirectoryBucketsOutput::default()))
    }
}

impl Handler<dto::RenameObject> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::RenameObject>) -> HandlerResult<dto::RenameObject> {
        self.rename_object.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::RenameObjectOutput::default()))
    }
}

impl Handler<dto::GetObject> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::GetObject>) -> HandlerResult<dto::GetObject> {
        self.get_object.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::GetObjectOutput::default()))
    }
}

impl Handler<dto::GetObjectAttributes> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::GetObjectAttributes>) -> HandlerResult<dto::GetObjectAttributes> {
        self.get_object_attributes.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::GetObjectAttributesOutput::default()))
    }
}

impl Handler<dto::GetBucketEncryption> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::GetBucketEncryption>) -> HandlerResult<dto::GetBucketEncryption> {
        self.get_bucket_encryption.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::GetBucketEncryptionOutput::default()))
    }
}

impl Handler<dto::ListObjectsV2> for CountingExpressOps {
    async fn call(&self, _request: Req<dto::ListObjectsV2>) -> HandlerResult<dto::ListObjectsV2> {
        self.list_objects_v2.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(dto::ListObjectsV2Output::default()))
    }
}

fn build_service_with_domains(rustfs_profile: bool, domains: &[&str]) -> (S3Service, Arc<CountingExpressOps>) {
    let backend = Arc::new(CountingExpressOps::default());
    let creds = Arc::new(StaticCredentials::new().with(Credentials::new(ACCESS_KEY_ID, SECRET).expect("valid creds")));
    let regions = RegionSet::new(["us-east-1"]).expect("valid region");
    let mut auth = SigV4Authenticator::new(creds, regions);
    let builder = if rustfs_profile {
        auth = auth.rustfs_profile();
        ServiceBuilder::new()
            .rustfs_profile()
            .host_resolver(LegacyRustfsVirtualHosts::new(domains.iter().copied()).expect("valid domain"))
    } else {
        ServiceBuilder::new().host_resolver(VirtualHostStyle::new(domains.iter().copied()).expect("valid domain"))
    };
    let service = builder
        .authenticator(auth)
        .authorizer(allow_when(|_| true))
        .clock_with_skew_ack(
            support::fixed_clock(),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<dto::ListBuckets, _>(Arc::clone(&backend))
        .register::<dto::ListDirectoryBuckets, _>(Arc::clone(&backend))
        .register::<dto::RenameObject, _>(Arc::clone(&backend))
        .register::<dto::GetObject, _>(Arc::clone(&backend))
        .register::<dto::GetObjectAttributes, _>(Arc::clone(&backend))
        .register::<dto::GetBucketEncryption, _>(Arc::clone(&backend))
        .register::<dto::ListObjectsV2, _>(Arc::clone(&backend))
        .build()
        .expect("service builds");
    (service, backend)
}

fn build_service(rustfs_profile: bool) -> (S3Service, Arc<CountingExpressOps>) {
    build_service_with_domains(rustfs_profile, &[BASE_DOMAIN])
}

fn sign_sigv2_header(
    method: Method,
    host: &str,
    path: &str,
    query: &str,
    vhost_bucket: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Request<Bytes> {
    let mut map = HeaderMap::new();
    map.insert(HOST, HeaderValue::from_str(host).expect("valid host"));
    map.insert(http::header::DATE, HeaderValue::from_static(SIGNED_AT_RFC1123));
    for (name, value) in extra_headers {
        map.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
            HeaderValue::from_str(value).expect("valid header value"),
        );
    }
    let raw_query = RawQuery::new(query);
    let spec = SigV2StringToSignSpec::new(SigV2Mode::HeaderAuth, &method, path, &raw_query, &map, vhost_bucket);
    let signer = SigV2Signer::new(ACCESS_KEY_ID, SECRET).expect("valid signer");
    let authorization = signer.authorization(&spec).expect("valid header signature");

    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder().method(method).uri(target);
    for (name, value) in &map {
        builder = builder.header(name, value);
    }
    builder
        .header(http::header::AUTHORIZATION, authorization)
        .body(Bytes::new())
        .expect("valid request")
}

fn sign_sigv2_presigned(
    method: Method,
    host: &str,
    path: &str,
    extra_query: &str,
    vhost_bucket: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Request<Bytes> {
    let expires_at = u64::try_from(support::SIGNED_AT_UNIX_SECONDS).expect("post-epoch") + 900;
    let mut map = HeaderMap::new();
    map.insert(HOST, HeaderValue::from_str(host).expect("valid host"));
    for (name, value) in extra_headers {
        map.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
            HeaderValue::from_str(value).expect("valid header value"),
        );
    }
    let raw = if extra_query.is_empty() {
        format!("AWSAccessKeyId={ACCESS_KEY_ID}&Expires={expires_at}")
    } else {
        format!("{extra_query}&AWSAccessKeyId={ACCESS_KEY_ID}&Expires={expires_at}")
    };
    let raw_query = RawQuery::new(&raw);
    let spec = SigV2StringToSignSpec::new(SigV2Mode::PresignedUrl, &method, path, &raw_query, &map, vhost_bucket);
    let signer = SigV2Signer::new(ACCESS_KEY_ID, SECRET).expect("valid signer");
    let rendered = signer.presigned_signature(&spec).expect("valid presigned signature");
    let escaped = percent_encode(rendered.as_bytes());

    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{path}?{raw}&Signature={escaped}"));
    for (name, value) in &map {
        builder = builder.header(name, value);
    }
    builder.body(Bytes::new()).expect("valid request")
}

/// Negative — `ListDirectoryBuckets` and `RenameObject` refuse non-session SigV2 header and
/// presigned requests under both default config (`HeaderOnly`) and `rustfs_profile()`
/// (`HeaderAndPresigned`), including cross-service replay of a valid `ListBuckets` SigV2 header.
#[tokio::test]
async fn n_list_directory_buckets_and_rename_object_refuse_sigv2_header_and_presigned() {
    for rustfs_profile in [false, true] {
        let (service, backend) = build_service(rustfs_profile);

        // Positive control: a standard SigV2 ListBuckets request still succeeds on the base domain,
        // proving SigV2 is active on the service while Express operations refuse it.
        let std_list = sign_sigv2_header(Method::GET, BASE_DOMAIN, "/", "", None, &[]);
        let std_auth = std_list
            .headers()
            .get(http::header::AUTHORIZATION)
            .expect("authorization")
            .clone();
        let control = support::exchange_wire(&service, std_list).await;
        assert_eq!(
            control.status(),
            StatusCode::OK,
            "control ListBuckets SigV2 must pass (rustfs_profile={rustfs_profile}): {}",
            String::from_utf8_lossy(control.body())
        );
        assert_eq!(backend.list_buckets.load(Ordering::SeqCst), 1);

        // 1. Cross-service replay of that exact valid ListBuckets SigV2 Authorization header onto
        //    the S3 Express regional control endpoint -> refused before handler.
        let replayed_list_dir = Request::builder()
            .method(Method::GET)
            .uri("/")
            .header(HOST, CONTROL_HOST)
            .header(http::header::DATE, SIGNED_AT_RFC1123)
            .header(http::header::AUTHORIZATION, std_auth)
            .body(Bytes::new())
            .expect("replayed request");
        let mut cases = vec![
            ("ListDirectoryBuckets SigV2 header replay", replayed_list_dir),
            (
                "ListDirectoryBuckets SigV2 header",
                sign_sigv2_header(Method::GET, CONTROL_HOST, "/", "", None, &[]),
            ),
            (
                "ListDirectoryBuckets SigV2 presigned",
                sign_sigv2_presigned(Method::GET, CONTROL_HOST, "/", "", None, &[]),
            ),
            (
                "RenameObject zonal SigV2 header",
                sign_sigv2_header(
                    Method::PUT,
                    ZONAL_HOST,
                    "/dst.txt",
                    "renameObject",
                    Some(DIR_BUCKET),
                    &[("x-amz-rename-source", "src.txt")],
                ),
            ),
            (
                "RenameObject zonal SigV2 presigned",
                sign_sigv2_presigned(
                    Method::PUT,
                    ZONAL_HOST,
                    "/dst.txt",
                    "renameObject",
                    Some(DIR_BUCKET),
                    &[("x-amz-rename-source", "src.txt")],
                ),
            ),
        ];
        if rustfs_profile {
            cases.push((
                "RenameObject path-style SigV2 header",
                sign_sigv2_header(
                    Method::PUT,
                    BASE_DOMAIN,
                    &format!("/{DIR_BUCKET}/dst.txt"),
                    "renameObject",
                    None,
                    &[("x-amz-rename-source", "src.txt")],
                ),
            ));
            cases.push((
                "RenameObject path-style SigV2 presigned",
                sign_sigv2_presigned(
                    Method::PUT,
                    BASE_DOMAIN,
                    &format!("/{DIR_BUCKET}/dst.txt"),
                    "renameObject",
                    None,
                    &[("x-amz-rename-source", "src.txt")],
                ),
            ));
        }

        for (label, req) in cases {
            let resp = support::exchange_wire(&service, req).await;
            let body = String::from_utf8_lossy(resp.body());
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{label} (rustfs_profile={rustfs_profile}): {body}");
            assert!(
                body.contains("<Code>AccessDenied</Code>"),
                "{label} (rustfs_profile={rustfs_profile}): {body}"
            );
        }

        assert_eq!(backend.list_directory_buckets.load(Ordering::SeqCst), 0);
        assert_eq!(backend.rename_object.load(Ordering::SeqCst), 0);
    }
}

fn sign_sigv4_header(
    method: Method,
    host: &str,
    path: &str,
    query: &str,
    extra_headers: &[(&str, &str)],
    service: SigService,
) -> Request<Bytes> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("valid stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", service).expect("valid scope");
    let mut signer = SigV4Signer::new(SigningCredentials::new(ACCESS_KEY_ID, SECRET).expect("creds"), scope);
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_str(host).expect("valid host"));
    for (name, value) in extra_headers {
        headers.insert(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("valid header name"),
            HeaderValue::from_str(value).expect("valid header value"),
        );
    }
    let raw_host = RawHost::from_authority(host).expect("valid raw host");
    let req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.sign_headers(&req).expect("sigv4 signs");
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder().method(method).uri(target);
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder.body(Bytes::new()).expect("valid request")
}

fn sign_sigv4a_header(method: Method, host: &str, path: &str, query: &str, service: SigService) -> Request<Bytes> {
    let stamp = AmzDate::parse(support::SIGNED_AT_STAMP).expect("valid stamp");
    let signer = SigV4aSigner::new(
        SigningCredentials::new(ACCESS_KEY_ID, SECRET).expect("creds"),
        stamp.day(),
        service,
        "us-east-1",
    )
    .expect("sigv4a signer");
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_str(host).expect("valid host"));
    let raw_host = RawHost::from_authority(host).expect("valid raw host");
    let req = SigningRequest::new(&method, path, query, &headers, &raw_host, PayloadMode::Unsigned, stamp);
    let signed = signer.sign_headers(&req).expect("sigv4a signs");
    let target = if query.is_empty() {
        path.to_owned()
    } else {
        format!("{path}?{query}")
    };
    let mut builder = Request::builder().method(method).uri(target);
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder.body(Bytes::new()).expect("valid request")
}

/// Negative — all shared S3 operations on `HostClass::S3Express` endpoints (`ZonalData`,
/// `AccessPoint`, and `RegionalControl`) fail closed with `403 AccessDenied` on every SigV2 header,
/// presigned, and cross-host replay request under both default and `rustfs_profile()` assemblies.
#[tokio::test]
async fn n_shared_ops_refuse_sigv2_on_all_s3_express_endpoints() {
    for rustfs_profile in [false, true] {
        let (service, backend) = build_service(rustfs_profile);

        // Positive controls: standard SigV2 header GetObject and GetBucketEncryption succeed on
        // the ordinary S3 base host, proving SigV2 is active there while refused on Express hosts.
        let std_get = sign_sigv2_header(Method::GET, BASE_DOMAIN, &format!("/{DIR_BUCKET}/obj"), "", None, &[]);
        let std_get_auth = std_get
            .headers()
            .get(http::header::AUTHORIZATION)
            .expect("authorization")
            .clone();
        let resp = support::exchange_wire(&service, std_get).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "control GetObject SigV2: {}",
            String::from_utf8_lossy(resp.body())
        );

        let std_enc = sign_sigv2_header(Method::GET, BASE_DOMAIN, &format!("/{DIR_BUCKET}"), "", None, &[]);
        let std_enc_auth = std_enc
            .headers()
            .get(http::header::AUTHORIZATION)
            .expect("authorization")
            .clone();

        let replay_zonal_get = Request::builder()
            .method(Method::GET)
            .uri("/obj")
            .header(HOST, ZONAL_HOST)
            .header(http::header::DATE, SIGNED_AT_RFC1123)
            .header(http::header::AUTHORIZATION, std_get_auth)
            .body(Bytes::new())
            .expect("replay zonal get");
        let replay_ctrl_enc = Request::builder()
            .method(Method::GET)
            .uri(format!("/{DIR_BUCKET}?encryption"))
            .header(HOST, CONTROL_HOST)
            .header(http::header::DATE, SIGNED_AT_RFC1123)
            .header(http::header::AUTHORIZATION, std_enc_auth)
            .body(Bytes::new())
            .expect("replay control encryption");

        let cases = [
            ("Zonal GetObject cross-host SigV2 replay", replay_zonal_get),
            (
                "Zonal GetObject SigV2 header",
                sign_sigv2_header(Method::GET, ZONAL_HOST, "/obj", "", Some(DIR_BUCKET), &[]),
            ),
            (
                "Zonal GetObject SigV2 presigned",
                sign_sigv2_presigned(Method::GET, ZONAL_HOST, "/obj", "", Some(DIR_BUCKET), &[]),
            ),
            (
                "Zonal GetObjectAttributes SigV2 header",
                sign_sigv2_header(
                    Method::GET,
                    ZONAL_HOST,
                    "/obj",
                    "attributes",
                    Some(DIR_BUCKET),
                    &[("x-amz-object-attributes", "ETag")],
                ),
            ),
            (
                "Zonal GetObjectAttributes SigV2 presigned",
                sign_sigv2_presigned(
                    Method::GET,
                    ZONAL_HOST,
                    "/obj",
                    "attributes",
                    Some(DIR_BUCKET),
                    &[("x-amz-object-attributes", "ETag")],
                ),
            ),
            (
                "Zonal ListObjectsV2 SigV2 header",
                sign_sigv2_header(Method::GET, ZONAL_HOST, "/", "list-type=2", Some(DIR_BUCKET), &[]),
            ),
            (
                "Zonal ListObjectsV2 SigV2 presigned",
                sign_sigv2_presigned(Method::GET, ZONAL_HOST, "/", "list-type=2", Some(DIR_BUCKET), &[]),
            ),
            (
                "Zonal GetBucketEncryption SigV2 header",
                sign_sigv2_header(Method::GET, ZONAL_HOST, "/", "encryption", Some(DIR_BUCKET), &[]),
            ),
            (
                "AccessPoint GetObject SigV2 header",
                sign_sigv2_header(Method::GET, AP_HOST, "/obj", "", None, &[]),
            ),
            (
                "AccessPoint GetObject SigV2 presigned",
                sign_sigv2_presigned(Method::GET, AP_HOST, "/obj", "", None, &[]),
            ),
            (
                "AccessPoint ListObjectsV2 SigV2 header",
                sign_sigv2_header(Method::GET, AP_HOST, "/", "list-type=2", None, &[]),
            ),
            ("RegionalControl GetBucketEncryption cross-host SigV2 replay", replay_ctrl_enc),
            (
                "RegionalControl GetBucketEncryption SigV2 header",
                sign_sigv2_header(Method::GET, CONTROL_HOST, &format!("/{DIR_BUCKET}"), "encryption", None, &[]),
            ),
            (
                "RegionalControl GetBucketEncryption SigV2 presigned",
                sign_sigv2_presigned(Method::GET, CONTROL_HOST, &format!("/{DIR_BUCKET}"), "encryption", None, &[]),
            ),
        ];

        for (label, req) in cases {
            let resp = support::exchange_wire(&service, req).await;
            let body = String::from_utf8_lossy(resp.body());
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{label} (rustfs_profile={rustfs_profile}): {body}");
            assert!(
                body.contains("<Code>AccessDenied</Code>"),
                "{label} (rustfs_profile={rustfs_profile}): {body}"
            );
        }

        // Only the single standard-host GetObject positive control ran.
        assert_eq!(backend.get_object.load(Ordering::SeqCst), 1);
        assert_eq!(backend.get_object_attributes.load(Ordering::SeqCst), 0);
        assert_eq!(backend.get_bucket_encryption.load(Ordering::SeqCst), 0);
        assert_eq!(backend.list_objects_v2.load(Ordering::SeqCst), 0);
    }
}

/// Negative — `RegionalControl` fails closed (`400 InvalidRequest`) on general-purpose buckets and
/// object paths (blocking `HostClass::S3Express` spoofing and `RenameObject` dispatch onto GP
/// buckets, including via `BUILTIN_EXPRESS_DOMAINS` with empty domains), and non-session
/// `s3express` SigV4/SigV4a scopes are rejected on GP buckets and malformed `--x-s3`/`--xa-s3`
/// names under both default and `rustfs_profile()` assemblies.
#[tokio::test]
async fn n_regional_control_spoofing_and_non_express_s3express_scopes_fail_closed() {
    for (rustfs_profile, domains) in [(false, &[BASE_DOMAIN, "amazonaws.com"][..]), (true, &[][..])] {
        let (service, backend) = build_service_with_domains(rustfs_profile, domains);

        // 1. RegionalControl spoofing onto GP buckets / malformed directory names (`400 InvalidBucketName`)
        //    and object paths (`400 InvalidRequest`).
        for (method, path, query, extra, expected_code) in [
            (Method::GET, "/gp-bucket", "encryption", &[][..], "InvalidBucketName"),
            (Method::GET, "/gp-bucket", "list-type=2", &[][..], "InvalidBucketName"),
            (Method::GET, "/bad--x-s3", "encryption", &[][..], "InvalidBucketName"),
            (Method::GET, "/gp-bucket/key", "", &[][..], "InvalidRequest"),
            (Method::GET, &format!("/{DIR_BUCKET}/key"), "", &[][..], "InvalidRequest"),
            (
                Method::PUT,
                "/gp-bucket/dst.txt",
                "renameObject",
                &[("x-amz-rename-source", "src.txt")][..],
                "InvalidRequest",
            ),
        ] {
            for svc in [SigService::S3Express, SigService::S3] {
                let req = sign_sigv4_header(method.clone(), AWS_CONTROL_HOST, path, query, extra, svc);
                let resp = support::exchange_wire(&service, req).await;
                let body = String::from_utf8_lossy(resp.body());
                assert_eq!(
                    resp.status(),
                    StatusCode::BAD_REQUEST,
                    "RegionalControl {method} {path}?{query} ({svc:?}, rustfs_profile={rustfs_profile}): {body}"
                );
                assert!(body.contains(&format!("<Code>{expected_code}</Code>")), "{body}");
            }
        }

        // Positive controls on RegionalControl: `/` (ListDirectoryBuckets) and `/{DIR_BUCKET}?encryption`.
        let list_dir = sign_sigv4_header(Method::GET, AWS_CONTROL_HOST, "/", "", &[], SigService::S3Express);
        let resp = support::exchange_wire(&service, list_dir).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "ListDirectoryBuckets: {}",
            String::from_utf8_lossy(resp.body())
        );

        let dir_enc = sign_sigv4_header(
            Method::GET,
            AWS_CONTROL_HOST,
            &format!("/{DIR_BUCKET}"),
            "encryption",
            &[],
            SigService::S3Express,
        );
        let resp = support::exchange_wire(&service, dir_enc).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "Directory bucket encryption: {}",
            String::from_utf8_lossy(resp.body())
        );

        // 2. Non-session `s3express` SigV4 and SigV4a scopes rejected on GP buckets and malformed `--x-s3`/`--xa-s3`.
        // Under default AWS naming, malformed `--x-s3`/`--xa-s3` names fail even earlier at `InvalidBucketName`;
        // under `rustfs_profile()` (`LegacyRustfsNameValidator`), they reach authentication and must be refused
        // with `AuthorizationHeaderMalformed`.
        for (path, default_code) in [
            ("/gp-bucket/obj", "AuthorizationHeaderMalformed"),
            ("/bad--x-s3/obj", "InvalidBucketName"),
            ("/bad--xa-s3/obj", "InvalidBucketName"),
        ] {
            let expected_code = if rustfs_profile {
                "AuthorizationHeaderMalformed"
            } else {
                default_code
            };
            let v4 = sign_sigv4_header(Method::GET, BASE_DOMAIN, path, "", &[], SigService::S3Express);
            let resp = support::exchange_wire(&service, v4).await;
            let body = String::from_utf8_lossy(resp.body());
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "SigV4 s3express on {path} (rustfs_profile={rustfs_profile}): {body}"
            );
            assert!(body.contains(&format!("<Code>{expected_code}</Code>")), "{body}");

            let v4a = sign_sigv4a_header(Method::GET, BASE_DOMAIN, path, "", SigService::S3Express);
            let resp = support::exchange_wire(&service, v4a).await;
            let body = String::from_utf8_lossy(resp.body());
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "SigV4a s3express on {path} (rustfs_profile={rustfs_profile}): {body}"
            );
            assert!(body.contains(&format!("<Code>{expected_code}</Code>")), "{body}");
        }

        // Positive control: valid directory bucket accepts non-session `s3express`, GP accepts `s3`.
        let dir_v4 = sign_sigv4_header(Method::GET, BASE_DOMAIN, &format!("/{DIR_BUCKET}/obj"), "", &[], SigService::S3Express);
        assert_eq!(support::exchange_wire(&service, dir_v4).await.status(), StatusCode::OK);
        let gp_s3 = sign_sigv4_header(Method::GET, BASE_DOMAIN, "/gp-bucket/obj", "", &[], SigService::S3);
        assert_eq!(support::exchange_wire(&service, gp_s3).await.status(), StatusCode::OK);

        assert_eq!(backend.list_directory_buckets.load(Ordering::SeqCst), 1);
        assert_eq!(backend.get_bucket_encryption.load(Ordering::SeqCst), 1);
        assert_eq!(backend.get_object.load(Ordering::SeqCst), 2);
        assert_eq!(backend.rename_object.load(Ordering::SeqCst), 0);
        assert_eq!(backend.list_objects_v2.load(Ordering::SeqCst), 0);
    }
}
