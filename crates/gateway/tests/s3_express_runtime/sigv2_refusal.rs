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
use rustfs_gateway_sig::{RawQuery, percent_encode};

use crate::support;

const BASE_DOMAIN: &str = "s3.example.com";
const CONTROL_HOST: &str = "s3express-control.us-east-1.s3.example.com";
const DIR_BUCKET: &str = "mybucket--use1-az4--x-s3";
const ZONAL_HOST: &str = "mybucket--use1-az4--x-s3.s3express-use1-az4.us-east-1.s3.example.com";
const ACCESS_KEY_ID: &str = "AKIAEXPRESSSIGV2REF";
const SECRET: &[u8] = b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYSIGV2REFUSAL";
const SIGNED_AT_RFC1123: &str = "Fri, 02 Jan 2026 03:04:05 GMT";

#[derive(Default)]
struct CountingExpressOps {
    list_buckets: AtomicUsize,
    list_directory_buckets: AtomicUsize,
    rename_object: AtomicUsize,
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

fn build_service(rustfs_profile: bool) -> (S3Service, Arc<CountingExpressOps>) {
    let backend = Arc::new(CountingExpressOps::default());
    let creds = Arc::new(StaticCredentials::new().with(Credentials::new(ACCESS_KEY_ID, SECRET).expect("valid creds")));
    let regions = RegionSet::new(["us-east-1"]).expect("valid region");
    let mut auth = SigV4Authenticator::new(creds, regions);
    let builder = if rustfs_profile {
        auth = auth.rustfs_profile();
        ServiceBuilder::new()
            .rustfs_profile()
            .host_resolver(LegacyRustfsVirtualHosts::new([BASE_DOMAIN]).expect("valid domain"))
    } else {
        ServiceBuilder::new().host_resolver(VirtualHostStyle::new([BASE_DOMAIN]).expect("valid domain"))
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
        .build()
        .expect("service builds");
    (service, backend)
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
