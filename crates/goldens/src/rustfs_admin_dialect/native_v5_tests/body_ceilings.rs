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

//! Completeness and `rustfs_profile()` integration proofs for Admin v5 body ceilings and media uploads.
//!
//! Responsible for: verifying that every `RequestBodyMode::Full` buffered-JSON Admin v5 operation
//! enforces a concrete header SHA-256 digest and its v5 `413` body ceiling under `rustfs_profile()`
//! with `with_signed_admin_json_body_ceiling`, that `PutMediaV5UploadsByUpload` streams bodies past
//! legacy RustFS's 1 MiB claimed-route cap while refusing anonymous requests at the floor, and that
//! legacy claimed routes remain bounded at 1 MiB.
//! NOT responsible for: JSON schema validation or handler business logic.
//! Upstream: `S3Service` with `ServiceBuilder::rustfs_profile()` and `native::dialect()`.
//! Downstream: the golden test runner.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, header};
use rustfs_gateway::{
    Credentials, GovernorRates, Handler, HandlerError, HandlerResult, Rate, Req, Resp, S3Service, ServiceBuilder, ServiceConfig,
    SigV4Authenticator, StaticCredentials,
};
use rustfs_gateway_core::codec::RequestBodyMode;
use rustfs_gateway_core::dialect::ClaimedRoute;
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_buckets_by_bucket_quota as patch_quota, patch_v5_buckets_by_bucket_settings as patch_settings,
    post_v5_access_keys_search as access_keys_search, post_v5_account_begin_mfa_challenge as begin_mfa,
    post_v5_buckets_by_bucket_backfill_cancel as backfill_cancel,
    post_v5_buckets_by_bucket_lifecycle_remove_rule as remove_lifecycle,
    post_v5_buckets_by_bucket_lifecycle_save_rule as save_lifecycle,
    post_v5_buckets_by_bucket_notifications_remove_rule as remove_notification,
    post_v5_buckets_by_bucket_notifications_save_rule as save_notification, post_v5_buckets_by_bucket_quota_clear as clear_quota,
    post_v5_buckets_by_bucket_replication_remove_rule as remove_replication,
    post_v5_buckets_by_bucket_replication_save_rule as save_replication,
    post_v5_buckets_by_bucket_settings_clear as clear_settings, post_v5_iam_exports as iam_exports,
    post_v5_operations_by_operation_cancel as cancel_operation, post_v5_uploads as create_upload,
    put_media_v5_uploads_by_upload as write_upload,
};
use rustfs_gateway_dialect_rustfs_admin::{AdminOperation, AdminResponse, BodyKind, RouteRecord, native};
use rustfs_gateway_http::RawHost;
use rustfs_gateway_sig::{
    AmzDate, PayloadMode, RegionSet, RequestNow, SigService, SigV4Signer, SigningCredentials, SigningRequest, SigningScope,
};
use rustfs_gateway_stream::{Body, ByteStream, PayloadCaps, PayloadRead, PayloadStream, StreamError, TrailingHeaders};
use sha2::{Digest, Sha256};

use super::super::{
    ACCESS_KEY, Admin, AdmitAll, Asked, Handed, REGION, REGIONS, RecordingAuthorizer, SECRET_KEY, amz_date, concrete,
};
use super::{RecordedJson, digest, signed_json_method};
use crate::operation_diff::s3s_0_17_0::harness::block_on;

const HOST: &str = "admin.example.org:9001";
const MIB: usize = 1024 * 1024;
const EIGHT_MIB: u64 = 8 * 1024 * 1024;
const LEGACY_CLAIMED_REFUSAL: &str = "Custom route request body exceeds the configured maximum size.";

struct RecordedUpload {
    admin: Arc<Admin>,
    uploads: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Handler<write_upload::PutMediaV5UploadsByUpload> for RecordedUpload {
    async fn call(
        &self,
        request: Req<write_upload::PutMediaV5UploadsByUpload>,
    ) -> HandlerResult<write_upload::PutMediaV5UploadsByUpload> {
        let handed = Handed::of(request.context());
        let mut stream = request.into_input();
        let mut received = Vec::new();
        loop {
            match core::future::poll_fn(|cx| Pin::new(&mut stream).poll_read(cx)).await {
                Ok(PayloadRead::Chunk(chunk)) => received.extend_from_slice(&chunk),
                Ok(PayloadRead::Eof { .. }) => break,
                Err(error) => return Err(HandlerError::internal_error(error.to_string())),
            }
        }
        self.uploads.lock().expect("recorded uploads").push(received);
        self.admin.record_handed(handed);
        Ok(Resp::new(AdminResponse::json(format!("{{\"operation\":\"{}\"}}", write_upload::NAME))))
    }
}

struct RegisterProfiled {
    admin: Arc<Admin>,
}

fn records_sixteen_json(operation: &str) -> bool {
    matches!(
        operation,
        patch_settings::NAME
            | clear_settings::NAME
            | patch_quota::NAME
            | clear_quota::NAME
            | save_lifecycle::NAME
            | remove_lifecycle::NAME
            | save_notification::NAME
            | remove_notification::NAME
            | save_replication::NAME
            | remove_replication::NAME
            | backfill_cancel::NAME
            | create_upload::NAME
            | cancel_operation::NAME
            | access_keys_search::NAME
            | iam_exports::NAME
            | begin_mfa::NAME
    )
}

impl native::OperationFold for RegisterProfiled {
    type Carry = ServiceBuilder;

    fn step<O: AdminOperation>(&mut self, builder: ServiceBuilder, _: ClaimedRoute) -> ServiceBuilder {
        if O::NAME == write_upload::NAME || records_sixteen_json(O::NAME) {
            builder
        } else {
            builder.register::<O, _>(Arc::clone(&self.admin))
        }
    }
}

struct ProfiledAssembly {
    service: S3Service,
    admin: Arc<Admin>,
    asked: Arc<Mutex<Vec<Asked>>>,
    uploads: Arc<Mutex<Vec<Vec<u8>>>>,
}

struct StreamExchange {
    status: u16,
    body: String,
    asked: Vec<Asked>,
    handed: Vec<Handed>,
    polled_bytes: u64,
}

impl ProfiledAssembly {
    fn new(allow: bool) -> Self {
        let admin = Arc::new(Admin::default());
        let asked = Arc::new(Mutex::new(Vec::new()));
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let credentials = Credentials::new(ACCESS_KEY, SECRET_KEY.as_bytes()).expect("fixture credentials");
        let authenticator = SigV4Authenticator::new(
            Arc::new(StaticCredentials::new().with(credentials)),
            RegionSet::new(REGIONS).expect("fixture regions"),
        )
        .hand_caller_secret_to_handlers()
        .rustfs_profile();
        let rates = GovernorRates {
            per_ip: Rate::new(32_768, 16_384),
            credential_lookup: Rate::new(32_768, 16_384),
            unauthenticated: Rate::new(32_768, 16_384),
            aggregate: Rate::new(65_536, 32_768),
            ..GovernorRates::default()
        };
        let (builder, _) =
            ServiceBuilder::new().config(ServiceConfig::new(MIB as u64).with_signed_admin_json_body_ceiling(EIGHT_MIB));
        let builder = builder
            .rustfs_profile()
            .framework_governor_rates(rates)
            .authenticator(authenticator)
            .authorizer(RecordingAuthorizer {
                policy: Box::new(move |_, _| allow),
                asked: Arc::clone(&asked),
            })
            .governor(AdmitAll)
            .dialect(&native::dialect().expect("native dialect"));
        let recorder = || Arc::new(RecordedJson(Arc::clone(&admin)));
        let service = native::fold_every_operation(
            &mut RegisterProfiled {
                admin: Arc::clone(&admin),
            },
            builder,
        )
        .register::<write_upload::PutMediaV5UploadsByUpload, _>(Arc::new(RecordedUpload {
            admin: Arc::clone(&admin),
            uploads: Arc::clone(&uploads),
        }))
        .register::<patch_settings::PatchV5BucketsByBucketSettings, _>(recorder())
        .register::<clear_settings::PostV5BucketsByBucketSettingsClear, _>(recorder())
        .register::<patch_quota::PatchV5BucketsByBucketQuota, _>(recorder())
        .register::<clear_quota::PostV5BucketsByBucketQuotaClear, _>(recorder())
        .register::<save_lifecycle::PostV5BucketsByBucketLifecycleSaveRule, _>(recorder())
        .register::<remove_lifecycle::PostV5BucketsByBucketLifecycleRemoveRule, _>(recorder())
        .register::<save_notification::PostV5BucketsByBucketNotificationsSaveRule, _>(recorder())
        .register::<remove_notification::PostV5BucketsByBucketNotificationsRemoveRule, _>(recorder())
        .register::<save_replication::PostV5BucketsByBucketReplicationSaveRule, _>(recorder())
        .register::<remove_replication::PostV5BucketsByBucketReplicationRemoveRule, _>(recorder())
        .register::<backfill_cancel::PostV5BucketsByBucketBackfillCancel, _>(recorder())
        .register::<create_upload::PostV5Uploads, _>(recorder())
        .register::<cancel_operation::PostV5OperationsByOperationCancel, _>(recorder())
        .register::<access_keys_search::PostV5AccessKeysSearch, _>(recorder())
        .register::<iam_exports::PostV5IamExports, _>(recorder())
        .register::<begin_mfa::PostV5AccountBeginMfaChallenge, _>(recorder())
        .build()
        .expect("rustfs_profile native service");
        Self {
            service,
            admin,
            asked,
            uploads,
        }
    }

    fn exchange_bytes(&self, request: Request<Bytes>) -> StreamExchange {
        let response = block_on(self.service.call_bytes(request));
        let collected = block_on(rustfs_gateway::collect(response)).expect("response body");
        StreamExchange {
            status: collected.status().as_u16(),
            body: String::from_utf8_lossy(collected.body()).into_owned(),
            asked: self.asked.lock().expect("asked").drain(..).collect(),
            handed: self.admin.handed.lock().expect("handed").drain(..).collect(),
            polled_bytes: 0,
        }
    }

    fn exchange_stream(&self, request: Request<Body>, polled: &Arc<AtomicU64>) -> StreamExchange {
        let response = block_on(self.service.call(request));
        let collected = block_on(rustfs_gateway::collect(response)).expect("response body");
        StreamExchange {
            status: collected.status().as_u16(),
            body: String::from_utf8_lossy(collected.body()).into_owned(),
            asked: self.asked.lock().expect("asked").drain(..).collect(),
            handed: self.admin.handed.lock().expect("handed").drain(..).collect(),
            polled_bytes: polled.load(Ordering::SeqCst),
        }
    }
}

struct CountingChunkSource {
    chunks: VecDeque<Bytes>,
    declared_length: u64,
    polled: Arc<AtomicU64>,
}

impl PayloadStream for CountingChunkSource {
    fn poll_read(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<PayloadRead, StreamError>> {
        match self.chunks.pop_front() {
            Some(chunk) => {
                self.polled.fetch_add(chunk.len() as u64, Ordering::SeqCst);
                Poll::Ready(Ok(PayloadRead::Chunk(chunk)))
            }
            None => Poll::Ready(Ok(PayloadRead::Eof {
                trailers: TrailingHeaders::empty(),
            })),
        }
    }

    fn caps(&self) -> PayloadCaps {
        PayloadCaps::KNOWN_LENGTH
    }

    fn len_hint(&self) -> Option<u64> {
        Some(self.declared_length)
    }
}

fn chunked_body(data: &[u8], chunk_size: usize) -> (Body, Arc<AtomicU64>) {
    let polled = Arc::new(AtomicU64::new(0));
    let chunks: VecDeque<Bytes> = data.chunks(chunk_size).map(Bytes::copy_from_slice).collect();
    let source = CountingChunkSource {
        chunks,
        declared_length: data.len() as u64,
        polled: Arc::clone(&polled),
    };
    let body = ByteStream::new(Box::pin(source)).expect("valid stream").into_body();
    (body, polled)
}

fn unpolled_declared_body(declared_length: u64) -> (Body, Arc<AtomicU64>) {
    let polled = Arc::new(AtomicU64::new(0));
    let source = CountingChunkSource {
        chunks: VecDeque::from([Bytes::from_static(b"x")]),
        declared_length,
        polled: Arc::clone(&polled),
    };
    let body = ByteStream::new(Box::pin(source)).expect("valid stream").into_body();
    (body, polled)
}

fn signed_stream_request(
    method: Method,
    path: &str,
    declared_length: u64,
    payload: PayloadMode,
    content_type: &'static str,
    body: Body,
) -> Request<Body> {
    let stamp = AmzDate::parse(&amz_date(RequestNow::capture().unix_seconds())).expect("a stamp");
    let scope = SigningScope::new(stamp.day(), REGION, SigService::S3).expect("a scope");
    let credentials = SigningCredentials::new(ACCESS_KEY, SECRET_KEY.as_bytes()).expect("credentials");
    let mut signer = SigV4Signer::new(credentials, scope);
    let raw_host = RawHost::from_host_header(HOST.as_bytes()).expect("a host");
    let mut headers = http::HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static(HOST));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(declared_length));
    let signing =
        SigningRequest::new(&method, path, "", &headers, &raw_host, payload, stamp).with_wire_content_length(declared_length);
    let signed = signer.sign_headers(&signing).expect("signed streaming request");
    let mut request = Request::builder().method(method).uri(path).body(body).expect("request");
    *request.headers_mut() = signed.headers().clone();
    request
}

struct CollectFullBufferedV5 {
    records: BTreeMap<&'static str, &'static RouteRecord>,
    buffered_full: Vec<&'static RouteRecord>,
}

impl native::OperationFold for CollectFullBufferedV5 {
    type Carry = ();

    fn step<O: AdminOperation>(&mut self, (): (), _: ClaimedRoute) {
        if O::GROUP == "admin_v5"
            && O::REQUEST_BODY == RequestBodyMode::Full
            && let Some(&record) = self.records.get(O::NAME)
            && record.request_body == BodyKind::Buffered
        {
            self.buffered_full.push(record);
        }
    }
}

fn all_v5_buffered_json_records() -> Vec<&'static RouteRecord> {
    let records = native::ROUTES.iter().map(|row| (row.operation, row)).collect();
    let mut collector = CollectFullBufferedV5 {
        records,
        buffered_full: Vec::new(),
    };
    native::fold_every_operation(&mut collector, ());
    collector.buffered_full
}

#[test]
fn every_v5_buffered_json_operation_enforces_signed_digest_and_v5_ceiling_under_rustfs_profile() {
    let rows = all_v5_buffered_json_records();
    assert_eq!(
        rows.len(),
        182,
        "expected all 182 RequestBodyMode::Full buffered-JSON Admin v5 operations"
    );

    let unsigned_service = ProfiledAssembly::new(true);
    let per_lane = rows.len().div_ceil(32).max(1);
    std::thread::scope(|scope| {
        let lanes: Vec<_> = rows
            .chunks(per_lane)
            .map(|lane| {
                let service = &unsigned_service.service;
                scope.spawn(move || {
                    for row in lane {
                        let method = Method::from_bytes(row.method.as_bytes()).expect("HTTP method");
                        let path = concrete(row.path);
                        let request = signed_json_method(method, &path, Bytes::from_static(b"{}"), PayloadMode::Unsigned, true);
                        let response = block_on(service.call_bytes(request));
                        let collected = block_on(rustfs_gateway::collect(response)).expect("refusal body");
                        let text = String::from_utf8_lossy(collected.body());
                        assert_eq!(
                            collected.status().as_u16(),
                            400,
                            "{} must reject UNSIGNED-PAYLOAD with 400 InvalidRequest: {text}",
                            row.operation
                        );
                        assert!(
                            text.contains("InvalidRequest"),
                            "{} must answer InvalidRequest for UNSIGNED-PAYLOAD: {text}",
                            row.operation
                        );
                    }
                })
            })
            .collect();
        for lane in lanes {
            lane.join().expect("unsigned-payload lane");
        }
    });
    assert!(unsigned_service.asked.lock().expect("asked").is_empty());
    assert!(unsigned_service.admin.handed.lock().expect("handed").is_empty());

    let ceiling_service = ProfiledAssembly::new(true);
    let oversized_length = EIGHT_MIB + 1;
    let fake_digest = PayloadMode::ExactSha256([0x11; 32]);
    for row in &rows {
        let method = Method::from_bytes(row.method.as_bytes()).expect("HTTP method");
        let path = concrete(row.path);
        let (body, polled) = unpolled_declared_body(oversized_length);
        let request = signed_stream_request(method, &path, oversized_length, fake_digest.clone(), "application/json", body);
        let exchange = ceiling_service.exchange_stream(request, &polled);
        assert_eq!(
            exchange.status, 413,
            "{} must answer v5 413 past its ceiling under rustfs_profile(): {}",
            row.operation, exchange.body
        );
        assert!(
            !exchange.asked.is_empty(),
            "{} must authorize before enforcing its v5 413 body ceiling",
            row.operation
        );
        assert!(exchange.handed.is_empty(), "{} must not reach the handler", row.operation);
        assert_eq!(exchange.polled_bytes, 0, "{} must not read an oversized declared body", row.operation);
    }
}

#[test]
fn the_sixteen_newly_bounded_v5_operations_enforce_exact_limits_after_authorization() {
    let allowed = ProfiledAssembly::new(true);
    let denied = ProfiledAssembly::new(false);
    let cases: [(&RouteRecord, usize, u16); 16] = [
        (&patch_settings::RECORD, 128 * 1024, 200),
        (&clear_settings::RECORD, 16 * 1024, 200),
        (&patch_quota::RECORD, 16 * 1024, 200),
        (&clear_quota::RECORD, 16 * 1024, 200),
        (&save_lifecycle::RECORD, 16 * 1024, 200),
        (&remove_lifecycle::RECORD, 16 * 1024, 200),
        (&save_notification::RECORD, 16 * 1024, 200),
        (&remove_notification::RECORD, 16 * 1024, 200),
        (&save_replication::RECORD, 16 * 1024, 202),
        (&remove_replication::RECORD, 16 * 1024, 200),
        (&backfill_cancel::RECORD, 16 * 1024, 200),
        (&create_upload::RECORD, 16 * 1024, 200),
        (&cancel_operation::RECORD, 16 * 1024, 200),
        (&access_keys_search::RECORD, 16 * 1024, 200),
        (&iam_exports::RECORD, 2 * 1024, 200),
        (&begin_mfa::RECORD, 1024, 200),
    ];

    for (row, limit, ok_status) in cases {
        let method = Method::from_bytes(row.method.as_bytes()).expect("HTTP method");
        let path = concrete(row.path);

        let mut at_limit = vec![b'{'];
        at_limit.resize(limit - 1, b' ');
        at_limit.push(b'}');
        let exact = Bytes::from(at_limit);
        let accepted = allowed.exchange_bytes(signed_json_method(method.clone(), &path, exact.clone(), digest(&exact), true));
        assert_eq!(accepted.status, ok_status, "{}: {}", row.operation, accepted.body);
        assert_eq!(accepted.handed.len(), 1, "{}", row.operation);
        assert_eq!(accepted.handed[0].operation, row.operation);
        assert_eq!(
            allowed.admin.stored_bodies.lock().expect("stored JSON").pop(),
            Some(exact),
            "{}",
            row.operation
        );

        let over_len = (limit + 1) as u64;
        let (body, polled) = unpolled_declared_body(over_len);
        let over_req = signed_stream_request(
            method.clone(),
            &path,
            over_len,
            PayloadMode::ExactSha256([0x22; 32]),
            "application/json",
            body,
        );
        let too_large = allowed.exchange_stream(over_req, &polled);
        assert_eq!(too_large.status, 413, "{}: {}", row.operation, too_large.body);
        assert!(!too_large.asked.is_empty(), "{} must authorize before 413", row.operation);
        assert!(too_large.handed.is_empty(), "{}", row.operation);
        assert_eq!(too_large.polled_bytes, 0, "{}", row.operation);

        let (body, polled) = unpolled_declared_body(over_len);
        let denied_over_req = signed_stream_request(
            method.clone(),
            &path,
            over_len,
            PayloadMode::ExactSha256([0x22; 32]),
            "application/json",
            body,
        );
        let forbidden = denied.exchange_stream(denied_over_req, &polled);
        assert_eq!(
            forbidden.status, 403,
            "{} unauthorized oversized must be 403: {}",
            row.operation, forbidden.body
        );
        assert!(!forbidden.asked.is_empty(), "{}", row.operation);
        assert!(forbidden.handed.is_empty(), "{}", row.operation);
        assert_eq!(forbidden.polled_bytes, 0, "{}", row.operation);

        let unsigned_rejected =
            allowed.exchange_bytes(signed_json_method(method, &path, Bytes::from_static(b"{}"), PayloadMode::Unsigned, true));
        assert_eq!(unsigned_rejected.status, 400, "{}: {}", row.operation, unsigned_rejected.body);
        assert!(unsigned_rejected.body.contains("InvalidRequest"), "{}", row.operation);
        assert!(unsigned_rejected.asked.is_empty() && unsigned_rejected.handed.is_empty());
    }

    // BeginMfaChallengeV5Handler enforces an empty body in RustFS; the gateway accepts empty
    // signed requests and passes small signed bodies through for RustFS to reject with 400.
    let mfa_path = begin_mfa::RECORD.path;
    for with_length in [true, false] {
        let empty = Bytes::new();
        let accepted =
            allowed.exchange_bytes(signed_json_method(Method::POST, mfa_path, empty.clone(), digest(&empty), with_length));
        assert_eq!(accepted.status, 200, "with_length={with_length}: {}", accepted.body);
        assert_eq!(accepted.handed[0].operation, begin_mfa::NAME);
        assert_eq!(allowed.admin.stored_bodies.lock().expect("stored JSON").pop(), Some(empty));
    }
    let small = Bytes::from_static(b"{}");
    let passed = allowed.exchange_bytes(signed_json_method(Method::POST, mfa_path, small.clone(), digest(&small), true));
    assert_eq!(passed.status, 200, "{}", passed.body);
    assert_eq!(allowed.admin.stored_bodies.lock().expect("stored JSON").pop(), Some(small));
}

#[test]
fn media_upload_streams_past_one_mib_while_refusing_anonymous_and_bounding_legacy_claimed_routes() {
    let allowed = ProfiledAssembly::new(true);
    let denied = ProfiledAssembly::new(false);
    let upload_path = "/rustfs/admin/media/v5/uploads/upload-42";
    let payload_len = MIB + 4 * 1024;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i.wrapping_mul(31).wrapping_add(7)) & 0xff) as u8)
        .collect();
    let payload_sha = PayloadMode::ExactSha256(Sha256::digest(&payload).into());

    // 1. Authenticated PUT > 1 MiB reaches the handler as a live ByteStream with all bytes intact.
    for mode in [payload_sha, PayloadMode::Unsigned] {
        let (body, polled) = chunked_body(&payload, 64 * 1024);
        let request = signed_stream_request(Method::PUT, upload_path, payload_len as u64, mode, "application/octet-stream", body);
        let exchange = allowed.exchange_stream(request, &polled);
        assert_eq!(exchange.status, 200, "{}", exchange.body);
        assert_eq!(exchange.handed.len(), 1);
        assert_eq!(exchange.handed[0].operation, write_upload::NAME);
        assert_eq!(exchange.handed[0].params, [("upload".to_owned(), "upload-42".to_owned())]);
        assert!(!exchange.asked.is_empty());
        assert_eq!(exchange.polled_bytes, payload_len as u64);
        let received = allowed
            .uploads
            .lock()
            .expect("recorded uploads")
            .pop()
            .expect("uploaded bytes");
        assert_eq!(received.len(), payload_len);
        assert_eq!(received, payload);
    }

    // Authenticated-but-denied PUT > 1 MiB is refused at authorization without polling the body.
    let (body, polled) = unpolled_declared_body(payload_len as u64);
    let denied_request = signed_stream_request(
        Method::PUT,
        upload_path,
        payload_len as u64,
        PayloadMode::Unsigned,
        "application/octet-stream",
        body,
    );
    let forbidden = denied.exchange_stream(denied_request, &polled);
    assert_eq!(forbidden.status, 403, "{}", forbidden.body);
    assert!(!forbidden.asked.is_empty());
    assert!(forbidden.handed.is_empty());
    assert_eq!(forbidden.polled_bytes, 0);

    // 2. Unauthenticated PUT > 1 MiB is refused at the auth floor (403) without polling or invoking the handler.
    let (body, polled) = unpolled_declared_body(payload_len as u64);
    let anonymous = Request::builder()
        .method(Method::PUT)
        .uri(upload_path)
        .header(header::HOST, HOST)
        .header(header::CONTENT_LENGTH, payload_len)
        .body(body)
        .expect("anonymous upload request");
    let refused = allowed.exchange_stream(anonymous, &polled);
    assert_eq!(refused.status, 403, "unauthenticated media upload must be 403: {}", refused.body);
    assert!(refused.asked.is_empty(), "anonymous media upload must be refused at the security floor");
    assert!(refused.handed.is_empty(), "handler must not be invoked");
    assert_eq!(refused.polled_bytes, 0, "no body bytes may be read for an anonymous refusal");

    // 3. Existing legacy claimed routes remain bounded at 1 MiB under the same rustfs_profile() assembly.
    let legacy_over = (MIB + 1) as u64;
    for (method, path) in [
        (Method::PUT, "/rustfs/admin/v3/config"),
        (Method::GET, "/rustfs/admin/v3/info"),
    ] {
        let (body, polled) = unpolled_declared_body(legacy_over);
        let signed = signed_stream_request(method.clone(), path, legacy_over, PayloadMode::Unsigned, "application/json", body);
        let exchange = allowed.exchange_stream(signed, &polled);
        assert_eq!(exchange.status, 400, "{path}: {}", exchange.body);
        assert!(exchange.body.contains("EntityTooLarge"), "{path}: {}", exchange.body);
        assert!(exchange.body.contains(LEGACY_CLAIMED_REFUSAL), "{path}: {}", exchange.body);
        assert!(exchange.asked.is_empty(), "{path} must be refused before authorization");
        assert!(exchange.handed.is_empty(), "{path}");
        assert_eq!(exchange.polled_bytes, 0, "{path}");
    }
    let (body, polled) = unpolled_declared_body(legacy_over);
    let anon_legacy = Request::builder()
        .method(Method::PUT)
        .uri("/rustfs/admin/v3/config")
        .header(header::HOST, HOST)
        .header(header::CONTENT_LENGTH, legacy_over)
        .body(body)
        .expect("anonymous legacy request");
    let anon_refused = allowed.exchange_stream(anon_legacy, &polled);
    assert_eq!(anon_refused.status, 400, "{}", anon_refused.body);
    assert!(anon_refused.body.contains("EntityTooLarge"), "{}", anon_refused.body);
    assert!(anon_refused.body.contains(LEGACY_CLAIMED_REFUSAL), "{}", anon_refused.body);
    assert!(anon_refused.asked.is_empty() && anon_refused.handed.is_empty());
    assert_eq!(anon_refused.polled_bytes, 0);

    let exact_legacy = vec![b'a'; MIB];
    let (body, polled) = chunked_body(&exact_legacy, 64 * 1024);
    let exact_req = signed_stream_request(
        Method::PUT,
        "/rustfs/admin/v3/config",
        MIB as u64,
        PayloadMode::Unsigned,
        "application/octet-stream",
        body,
    );
    let accepted = allowed.exchange_stream(exact_req, &polled);
    assert_eq!(accepted.status, 200, "{}", accepted.body);
    assert_eq!(accepted.handed.len(), 1);
    assert_eq!(accepted.handed[0].operation, "rustfs:PutV3Config");
}
