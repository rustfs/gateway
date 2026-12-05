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

//! End-to-end authentication parity and rejection suite across the `rustcrypto` and `aws-lc-fips`
//! backends (ADR-0057).
//!
//! Responsible for: proving that an assembled [`S3Service`] accepts valid requests and refuses
//! tampered ones identically across SigV4 header + multi-frame `wire_read` SHA-256, SigV4
//! presigned URLs, signed browser `POST` policies, SigV4 `aws-chunked` + signed trailers, SigV4a
//! (`AWS4-ECDSA-P256-SHA256`) header/presigned/`aws-chunked` + trailers, and legacy SigV2
//! (`HMAC-SHA1`) header/presigned requests — with SigV4 client signatures computed by an
//! independent `sha2` oracle so a `--features fips` build cross-checks RustCrypto against AWS-LC
//! FIPS. Negative cases outnumber positive ones.
//! NOT responsible for: primitive known-answer vectors (`crates/http/src/crypto_tests.rs`).
//! Upstream: `rustfs-gateway`, `rustfs-gateway-http::crypto`, `sha2` (test oracle).
//! Downstream: none (integration test module).

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt as _;
use rustfs_gateway::dto::{PostObject, PostObjectOutput, PutObject, PutObjectOutput};
use rustfs_gateway::sig::{AmzDate, PayloadMode, SigService, SigV4aSigner, SigningCredentials, SigningRequest, TrailerSet};
use rustfs_gateway::{ClockSkewAck, Handler, HandlerError, HandlerResult, Req, Resp, S3Service, SecurityFloor};
use rustfs_gateway_http::RawHost;
use rustfs_gateway_http::crypto as auth_crypto;
use rustfs_gateway_sig::codec::encode_base64_exact;
use rustfs_gateway_sig::sig_v2::{SigV2Mode, SigV2Signer, SigV2StringToSignSpec};
use rustfs_gateway_sig::{DeclaredTrailers, RawQuery, TrailerName, percent_encode};
use sha2::{Digest as _, Sha256 as OracleSha256};

use crate::support::{self, Ping};

const AKID: &str = "AKIDEXAMPLE";
const SECRET: &[u8] = b"secret";
const HOST: &str = "s3.example.com";
const STAMP: &str = support::SIGNED_AT_STAMP; // "20260102T030405Z"
const DAY: &str = "20260102";
const SCOPE: &str = "20260102/us-east-1/s3/aws4_request";
const RFC1123_STAMP: &str = "Fri, 02 Jan 2026 03:04:05 GMT";
const POST_BOUNDARY: &str = "fips-post-boundary";
const CHECKSUM_TRAILER: &str = "x-amz-checksum-sha256";
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// ── Independent RustCrypto oracle (never calls `rustfs_gateway_http::crypto`) ─────────────────

fn oracle_sha256(data: &[u8]) -> [u8; 32] {
    OracleSha256::digest(data).into()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn oracle_sha256_hex(data: &[u8]) -> String {
    hex_lower(&oracle_sha256(data))
}

fn oracle_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let hashed = oracle_sha256(key);
        block[..32].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = OracleSha256::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(data);
    let mut outer = OracleSha256::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn oracle_sigv4_signing_key() -> [u8; 32] {
    let mut secret_with_prefix = Vec::from(&b"AWS4"[..]);
    secret_with_prefix.extend_from_slice(SECRET);
    let k_date = oracle_hmac_sha256(&secret_with_prefix, DAY.as_bytes());
    let k_region = oracle_hmac_sha256(&k_date, b"us-east-1");
    let k_service = oracle_hmac_sha256(&k_region, b"s3");
    oracle_hmac_sha256(&k_service, b"aws4_request")
}

// ── Multi-frame HTTP body to exercise incremental `wire_read` SHA-256 ─────────────────────────

struct MultiChunkBody {
    chunks: VecDeque<Bytes>,
}

impl MultiChunkBody {
    fn from_slices(slices: &[&[u8]]) -> Self {
        Self {
            chunks: slices.iter().map(|slice| Bytes::copy_from_slice(slice)).collect(),
        }
    }
}

impl Body for MultiChunkBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.chunks.pop_front().map(|chunk| Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.chunks.is_empty()
    }
}

// ── Assembled service fixture ─────────────────────────────────────────────────────────────────

#[derive(Default)]
struct Recorder {
    put_entries: AtomicUsize,
    put_commits: AtomicUsize,
    put_bytes: Mutex<Vec<Vec<u8>>>,
    post_commits: AtomicUsize,
    ping_calls: Arc<AtomicUsize>,
}

struct Backend(Arc<Recorder>);

impl Handler<PutObject> for Backend {
    fn call(&self, request: Req<PutObject>) -> impl core::future::Future<Output = HandlerResult<PutObject>> + Send {
        self.0.put_entries.fetch_add(1, Ordering::SeqCst);
        let recorder = Arc::clone(&self.0);
        let body = request.into_input().body;
        async move {
            let mut stream = body
                .ok_or_else(|| HandlerError::internal_error("PutObject reached its handler without a body"))?
                .into_body();
            let mut collected = Vec::new();
            while let Some(frame) = stream.frame().await {
                let frame = frame.map_err(|_| HandlerError::internal_error("the upload stream failed"))?;
                if let Ok(data) = frame.into_data() {
                    collected.extend_from_slice(&data);
                }
            }
            recorder.put_bytes.lock().expect("unpoisoned").push(collected);
            recorder.put_commits.fetch_add(1, Ordering::SeqCst);
            Ok(Resp::new(PutObjectOutput::default()))
        }
    }
}

impl Handler<PostObject> for Backend {
    async fn call(&self, request: Req<PostObject>) -> HandlerResult<PostObject> {
        let input = request.into_input();
        let bytes = input
            .body
            .into_body()
            .collect()
            .await
            .map_err(|_| HandlerError::internal_error("the POST form stream failed"))?
            .to_bytes();
        self.0.put_bytes.lock().expect("unpoisoned").push(bytes.to_vec());
        self.0.post_commits.fetch_add(1, Ordering::SeqCst);
        Ok(Resp::new(PostObjectOutput {
            e_tag: None,
            version_id: None,
        }))
    }
}

fn assembled_service() -> (S3Service, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let backend = Arc::new(Backend(Arc::clone(&recorder)));
    let floor = SecurityFloor::new().enable_sigv2_presigned_compatibility();
    let service = support::wired()
        .security_floor(floor)
        .clock_with_skew_ack(
            support::fixed_clock(),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<PutObject, _>(Arc::clone(&backend))
        .register::<PostObject, _>(backend)
        .register::<Ping, _>(Arc::new(support::CountingBackend::new(&recorder.ping_calls)))
        .dialect(&support::ping_dialect())
        .build()
        .expect("a complete multi-scheme assembly");
    (service, recorder)
}

async fn call_multichunk(service: &S3Service, request: Request<MultiChunkBody>) -> (StatusCode, String) {
    use tower::ServiceExt as _;
    let response = service.clone().oneshot(request).await.expect("infallible S3Service");
    let status = response.status();
    let bytes = response.into_body().collect().await.expect("response body").to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn call_service(service: &S3Service, request: Request<Bytes>) -> (StatusCode, String) {
    support::exchange(service, request).await
}

// ── Oracle-signed SigV4 builders ──────────────────────────────────────────────────────────────

fn oracle_sigv4_header_put(signed_payload: &[u8], wire_slices: &[&[u8]], tamper_sig: bool) -> Request<MultiChunkBody> {
    let payload_hex = oracle_sha256_hex(signed_payload);
    let canonical = format!(
        "PUT\n/bucket/key\n\nhost:{HOST}\nx-amz-content-sha256:{payload_hex}\nx-amz-date:{STAMP}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload_hex}"
    );
    let sts = format!("AWS4-HMAC-SHA256\n{STAMP}\n{SCOPE}\n{}", oracle_sha256_hex(canonical.as_bytes()));
    let mut sig = oracle_hmac_sha256(&oracle_sigv4_signing_key(), sts.as_bytes());
    if tamper_sig {
        sig[0] ^= 0x01;
    }
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={AKID}/{SCOPE}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={}",
        hex_lower(&sig)
    );
    let total_len: usize = wire_slices.iter().map(|slice| slice.len()).sum();
    Request::builder()
        .method(Method::PUT)
        .uri("/bucket/key")
        .header("host", HOST)
        .header("x-amz-date", STAMP)
        .header("x-amz-content-sha256", payload_hex)
        .header("content-length", total_len.to_string())
        .header("authorization", auth)
        .body(MultiChunkBody::from_slices(wire_slices))
        .expect("valid PUT request")
}

fn oracle_sigv4_presigned_put(body: &'static [u8], tamper_sig: bool) -> Request<Bytes> {
    let query_without_sig = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={AKID}%2F20260102%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date={STAMP}&X-Amz-Expires=900&X-Amz-SignedHeaders=host"
    );
    let canonical = format!("PUT\n/bucket/presigned\n{query_without_sig}\nhost:{HOST}\n\nhost\nUNSIGNED-PAYLOAD");
    let sts = format!("AWS4-HMAC-SHA256\n{STAMP}\n{SCOPE}\n{}", oracle_sha256_hex(canonical.as_bytes()));
    let mut sig = oracle_hmac_sha256(&oracle_sigv4_signing_key(), sts.as_bytes());
    if tamper_sig {
        sig[31] ^= 0x80;
    }
    Request::builder()
        .method(Method::PUT)
        .uri(format!("/bucket/presigned?{query_without_sig}&X-Amz-Signature={}", hex_lower(&sig)))
        .header("host", HOST)
        .header("content-length", body.len().to_string())
        .body(Bytes::from_static(body))
        .expect("valid presigned PUT")
}

fn oracle_sigv4_post_form(file_bytes: &[u8], tamper_sig: bool) -> Request<Bytes> {
    let policy_b64 = encode_base64_exact(
        br#"{"expiration":"2026-01-02T04:04:05Z","conditions":[{"bucket":"bucket"},{"key":"uploads/item.bin"},{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#,
    );
    let mut sig = oracle_hmac_sha256(&oracle_sigv4_signing_key(), policy_b64.as_bytes());
    if tamper_sig {
        sig[15] ^= 0x04;
    }
    let fields = [
        ("key", "uploads/item.bin".to_owned()),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256".to_owned()),
        ("x-amz-credential", format!("{AKID}/{SCOPE}")),
        ("x-amz-date", STAMP.to_owned()),
        ("policy", policy_b64),
        ("x-amz-signature", hex_lower(&sig)),
    ];
    let mut form = Vec::new();
    for (name, value) in fields {
        form.extend_from_slice(
            format!("--{POST_BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes(),
        );
    }
    form.extend_from_slice(
        format!(
            "--{POST_BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"item.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    form.extend_from_slice(file_bytes);
    form.extend_from_slice(format!("\r\n--{POST_BOUNDARY}--\r\n").as_bytes());

    Request::builder()
        .method(Method::POST)
        .uri("/bucket")
        .header("host", HOST)
        .header("content-type", format!("multipart/form-data; boundary={POST_BOUNDARY}"))
        .header("content-length", form.len().to_string())
        .body(Bytes::from(form))
        .expect("valid POST Object request")
}

fn oracle_sigv4_chunked_trailer_put(chunks: &[&[u8]], tamper_chunk_byte: bool, tamper_trailer_sig: bool) -> Request<Bytes> {
    let decoded_len: usize = chunks.iter().map(|chunk| chunk.len()).sum();
    let payload_token = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
    let canonical = format!(
        "PUT\n/bucket/streamed\n\ncontent-encoding:aws-chunked\nhost:{HOST}\nx-amz-content-sha256:{payload_token}\nx-amz-date:{STAMP}\nx-amz-decoded-content-length:{decoded_len}\nx-amz-trailer:{CHECKSUM_TRAILER}\n\ncontent-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer\n{payload_token}"
    );
    let k_signing = oracle_sigv4_signing_key();
    let head_sts = format!("AWS4-HMAC-SHA256\n{STAMP}\n{SCOPE}\n{}", oracle_sha256_hex(canonical.as_bytes()));
    let mut prev_hex = hex_lower(&oracle_hmac_sha256(&k_signing, head_sts.as_bytes()));

    let mut full_payload = Vec::with_capacity(decoded_len);
    let mut wire = Vec::new();
    for (idx, &chunk) in chunks.iter().enumerate() {
        full_payload.extend_from_slice(chunk);
        let chunk_sts = format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{STAMP}\n{SCOPE}\n{prev_hex}\n{EMPTY_SHA256_HEX}\n{}",
            oracle_sha256_hex(chunk)
        );
        let sig_hex = hex_lower(&oracle_hmac_sha256(&k_signing, chunk_sts.as_bytes()));
        wire.extend_from_slice(format!("{:x};chunk-signature={sig_hex}\r\n", chunk.len()).as_bytes());
        let mut wire_chunk = chunk.to_vec();
        if tamper_chunk_byte && idx == 0 && !wire_chunk.is_empty() {
            wire_chunk[0] ^= 0xff;
        }
        wire.extend_from_slice(&wire_chunk);
        wire.extend_from_slice(b"\r\n");
        prev_hex = sig_hex;
    }
    let zero_sts = format!("AWS4-HMAC-SHA256-PAYLOAD\n{STAMP}\n{SCOPE}\n{prev_hex}\n{EMPTY_SHA256_HEX}\n{EMPTY_SHA256_HEX}");
    prev_hex = hex_lower(&oracle_hmac_sha256(&k_signing, zero_sts.as_bytes()));
    wire.extend_from_slice(format!("0;chunk-signature={prev_hex}\r\n").as_bytes());

    let checksum_b64 = encode_base64_exact(&oracle_sha256(&full_payload));
    let trailer_line = format!("{CHECKSUM_TRAILER}:{checksum_b64}\n");
    let trailer_sts = format!(
        "AWS4-HMAC-SHA256-TRAILER\n{STAMP}\n{SCOPE}\n{prev_hex}\n{}",
        oracle_sha256_hex(trailer_line.as_bytes())
    );
    let mut trailer_sig = oracle_hmac_sha256(&k_signing, trailer_sts.as_bytes());
    if tamper_trailer_sig {
        trailer_sig[0] ^= 0x01;
    }
    wire.extend_from_slice(format!("{CHECKSUM_TRAILER}:{checksum_b64}\r\n").as_bytes());
    wire.extend_from_slice(format!("x-amz-trailer-signature:{}\r\n\r\n", hex_lower(&trailer_sig)).as_bytes());

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={AKID}/{SCOPE}, SignedHeaders=content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer, Signature={}",
        hex_lower(&oracle_hmac_sha256(&k_signing, head_sts.as_bytes()))
    );
    Request::builder()
        .method(Method::PUT)
        .uri("/bucket/streamed")
        .header("host", HOST)
        .header("content-encoding", "aws-chunked")
        .header("x-amz-date", STAMP)
        .header("x-amz-content-sha256", payload_token)
        .header("x-amz-decoded-content-length", decoded_len.to_string())
        .header("x-amz-trailer", CHECKSUM_TRAILER)
        .header("content-length", wire.len().to_string())
        .header("authorization", auth)
        .body(Bytes::from(wire))
        .expect("valid chunked PUT")
}

// ── SigV4a & SigV2 builders ───────────────────────────────────────────────────────────────────

fn v4a_signer(region_set: &str) -> SigV4aSigner {
    let stamp = AmzDate::parse(STAMP).expect("stamp");
    SigV4aSigner::new(
        SigningCredentials::new(AKID, SECRET).expect("credentials"),
        stamp.day(),
        SigService::S3,
        region_set,
    )
    .expect("signer")
}

fn flip_last_hex_nibble(hex_text: &str) -> String {
    let mut bytes = hex_text.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] = if bytes[last] == b'0' { b'1' } else { b'0' };
    String::from_utf8(bytes).expect("ascii hex")
}

fn sigv4a_header_put(body: &'static [u8], region_set: &str, tamper_sig: bool) -> Request<Bytes> {
    let signer = v4a_signer(region_set);
    let host = RawHost::from_host_header(HOST.as_bytes()).expect("host");
    let headers = HeaderMap::new();
    let payload = PayloadMode::ExactSha256(oracle_sha256(body));
    let stamp = AmzDate::parse(STAMP).expect("stamp");
    let req = SigningRequest::new(&Method::PUT, "/bucket/v4a", "", &headers, &host, payload, stamp);
    let signed = signer.sign_headers(&req).expect("signs");

    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri("/bucket/v4a")
        .header("host", HOST)
        .header("content-length", body.len().to_string());
    for (name, value) in signed.headers() {
        if tamper_sig && name == http::header::AUTHORIZATION {
            let text = value.to_str().expect("ascii auth");
            let replaced = text.replace(signed.signature_hex(), &flip_last_hex_nibble(signed.signature_hex()));
            builder = builder.header(name, replaced);
        } else {
            builder = builder.header(name, value);
        }
    }
    builder.body(Bytes::from_static(body)).expect("valid SigV4a PUT")
}

fn sigv4a_presigned_put(body: &'static [u8]) -> Request<Bytes> {
    let signer = v4a_signer("*");
    let host = RawHost::from_host_header(HOST.as_bytes()).expect("host");
    let headers = HeaderMap::new();
    let stamp = AmzDate::parse(STAMP).expect("stamp");
    let req = SigningRequest::new(&Method::PUT, "/bucket/v4a-pre", "", &headers, &host, PayloadMode::Unsigned, stamp);
    let signed = signer.presign(&req, 900).expect("presigns");

    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri(format!("/bucket/v4a-pre?{}", signed.query()))
        .header("host", HOST)
        .header("content-length", body.len().to_string());
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder.body(Bytes::from_static(body)).expect("valid SigV4a presigned PUT")
}

fn sigv4a_chunked_trailer_put(payload: &[u8], tamper_chunk_sig: bool, tamper_trailer_sig: bool) -> Request<Bytes> {
    let signer = v4a_signer("us-east-1");
    let host = RawHost::from_host_header(HOST.as_bytes()).expect("host");
    let mut headers = HeaderMap::new();
    headers.insert(http::header::CONTENT_ENCODING, HeaderValue::from_static("aws-chunked"));
    headers.insert("x-amz-trailer", HeaderValue::from_static(CHECKSUM_TRAILER));
    let mode = PayloadMode::StreamingEcdsa {
        trailer: TrailerSet::Declared(
            DeclaredTrailers::new([TrailerName::new(CHECKSUM_TRAILER).expect("trailer")], false).expect("declared"),
        ),
    };
    let stamp = AmzDate::parse(STAMP).expect("stamp");
    let req = SigningRequest::new(&Method::PUT, "/bucket/v4a-stream", "", &headers, &host, mode, stamp)
        .with_decoded_content_length(payload.len() as u64);
    let signed = signer.sign_headers(&req).expect("signs head");
    let mut chunk_signer = signer.chunk_signer(signed.signature_hex(), stamp);

    let mut wire = Vec::new();
    if tamper_chunk_sig {
        let valid_sig = chunk_signer.sign_chunk(payload).to_owned();
        let forged = flip_last_hex_nibble(&valid_sig);
        wire.extend_from_slice(format!("{:x};chunk-signature={forged}\r\n", payload.len()).as_bytes());
        wire.extend_from_slice(payload);
        wire.extend_from_slice(b"\r\n");
    } else {
        wire.extend_from_slice(&chunk_signer.encode_chunk_padded(payload));
    }
    let term_sig = chunk_signer.sign_chunk_padded(b"");
    wire.extend_from_slice(format!("0;chunk-signature={term_sig}\r\n").as_bytes());

    let checksum_b64 = encode_base64_exact(&oracle_sha256(payload));
    let trailer_canon = format!("{CHECKSUM_TRAILER}:{checksum_b64}\n");
    let trailer_sig = if tamper_trailer_sig {
        let valid = chunk_signer.sign_trailer(&trailer_canon).to_owned();
        flip_last_hex_nibble(&valid)
    } else {
        chunk_signer.sign_trailer_padded(&trailer_canon)
    };
    wire.extend_from_slice(format!("{CHECKSUM_TRAILER}:{checksum_b64}\r\n").as_bytes());
    wire.extend_from_slice(format!("x-amz-trailer-signature:{trailer_sig}\r\n\r\n").as_bytes());

    let mut builder = Request::builder()
        .method(Method::PUT)
        .uri("/bucket/v4a-stream")
        .header("host", HOST)
        .header("content-length", wire.len().to_string());
    for (name, value) in signed.headers() {
        builder = builder.header(name, value);
    }
    builder.body(Bytes::from(wire)).expect("valid SigV4a chunked PUT")
}

fn sigv2_header_ping(secret: &[u8]) -> Request<Bytes> {
    let mut map = HeaderMap::new();
    map.insert(http::header::HOST, HeaderValue::from_static(HOST));
    map.insert(http::header::DATE, HeaderValue::from_static(RFC1123_STAMP));
    let query = RawQuery::new("");
    let spec = SigV2StringToSignSpec::new(SigV2Mode::HeaderAuth, &Method::POST, "/", &query, &map, None);
    let auth = SigV2Signer::new(AKID, secret)
        .expect("signer")
        .authorization(&spec)
        .expect("signs");
    Request::builder()
        .method(Method::POST)
        .uri("/")
        .header("host", HOST)
        .header("date", RFC1123_STAMP)
        .header("authorization", auth)
        .body(Bytes::new())
        .expect("valid SigV2 header request")
}

fn sigv2_presigned_ping(secret: &[u8]) -> Request<Bytes> {
    let mut map = HeaderMap::new();
    map.insert(http::header::HOST, HeaderValue::from_static(HOST));
    let expires = u64::try_from(support::SIGNED_AT_UNIX_SECONDS).expect("positive epoch") + 900;
    let raw = format!("AWSAccessKeyId={AKID}&Expires={expires}");
    let query = RawQuery::new(&raw);
    let spec = SigV2StringToSignSpec::new(SigV2Mode::PresignedUrl, &Method::POST, "/", &query, &map, None);
    let sig = SigV2Signer::new(AKID, secret)
        .expect("signer")
        .presigned_signature(&spec)
        .expect("signs");
    Request::builder()
        .method(Method::POST)
        .uri(format!("/?{raw}&Signature={}", percent_encode(sig.as_bytes())))
        .header("host", HOST)
        .body(Bytes::new())
        .expect("valid SigV2 presigned request")
}

// =============================================================================
// Positive parity cases (7)
// =============================================================================

#[tokio::test]
async fn sigv4_header_with_multiframe_sha256_obligation_commits() {
    let (service, recorder) = assembled_service();
    let req = oracle_sigv4_header_put(b"frame-one|frame-two", &[b"frame-one", b"|frame-two"], false);
    let (status, body) = call_multichunk(&service, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 1);
    assert_eq!(
        recorder.put_bytes.lock().expect("unpoisoned").as_slice(),
        &[b"frame-one|frame-two".to_vec()]
    );
}

#[tokio::test]
async fn sigv4_presigned_put_signed_by_oracle_commits() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, oracle_sigv4_presigned_put(b"presigned-bytes", false)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 1);
    assert_eq!(recorder.put_bytes.lock().expect("unpoisoned").as_slice(), &[b"presigned-bytes".to_vec()]);
}

#[tokio::test]
async fn sigv4_post_policy_signed_by_oracle_commits() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, oracle_sigv4_post_form(b"browser-upload", false)).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(recorder.post_commits.load(Ordering::SeqCst), 1);
    assert_eq!(recorder.put_bytes.lock().expect("unpoisoned").as_slice(), &[b"browser-upload".to_vec()]);
}

#[tokio::test]
async fn sigv4_aws_chunked_with_signed_trailer_commits() {
    let (service, recorder) = assembled_service();
    let req = oracle_sigv4_chunked_trailer_put(&[b"alpha-", b"beta-gamma"], false, false);
    let (status, body) = call_service(&service, req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 1);
    assert_eq!(recorder.put_bytes.lock().expect("unpoisoned").as_slice(), &[b"alpha-beta-gamma".to_vec()]);
}

#[tokio::test]
async fn sigv4a_header_and_presigned_puts_commit() {
    let (service, recorder) = assembled_service();
    let (status_h, body_h) = call_service(&service, sigv4a_header_put(b"v4a-head", "eu-west-1,us-east-1", false)).await;
    assert_eq!(status_h, StatusCode::OK, "{body_h}");
    let (status_q, body_q) = call_service(&service, sigv4a_presigned_put(b"v4a-pre")).await;
    assert_eq!(status_q, StatusCode::OK, "{body_q}");
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn sigv4a_aws_chunked_with_crt_padded_signatures_and_trailer_commits() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, sigv4a_chunked_trailer_put(b"ecdsa-stream-payload", false, false)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 1);
    assert_eq!(
        recorder.put_bytes.lock().expect("unpoisoned").as_slice(),
        &[b"ecdsa-stream-payload".to_vec()]
    );
}

#[tokio::test]
async fn sigv2_header_and_presigned_requests_authenticate() {
    let (service, recorder) = assembled_service();
    let (status_h, body_h) = call_service(&service, sigv2_header_ping(SECRET)).await;
    assert_eq!(status_h, StatusCode::OK, "{body_h}");
    let (status_q, body_q) = call_service(&service, sigv2_presigned_ping(SECRET)).await;
    assert_eq!(status_q, StatusCode::OK, "{body_q}");
    assert_eq!(recorder.ping_calls.load(Ordering::SeqCst), 2);
}

// =============================================================================
// Negative and refusal cases (11 — strictly outnumbering positive cases)
// =============================================================================

/// Negative: the assembled gateway test binary must link the exact backend selected by `fips` and
/// report AWS-LC's FIPS self-test active iff `fips` is enabled.
#[test]
fn gateway_binary_rejects_any_crypto_backend_or_fips_mode_mismatch() {
    assert_eq!(auth_crypto::BACKEND, if cfg!(feature = "fips") { "aws-lc-fips" } else { "rustcrypto" });
    assert_eq!(auth_crypto::fips_mode_active(), cfg!(feature = "fips"));
}

/// Negative: a flipped SigV4 header signature is refused before `PutObject` runs.
#[tokio::test]
async fn sigv4_header_with_tampered_signature_is_refused_before_handler() {
    let (service, recorder) = assembled_service();
    let req = oracle_sigv4_header_put(b"payload", &[b"payload"], true);
    let (status, body) = call_multichunk(&service, req).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SignatureDoesNotMatch"), "{body}");
    assert_eq!(recorder.put_entries.load(Ordering::SeqCst), 0);
}

/// Negative: a valid SigV4 header signature whose second body frame is mutated by one byte fails
/// `wire_read`'s `BodyDigestObligation::Sha256` before the handler commits.
#[tokio::test]
async fn sigv4_multiframe_body_mutation_is_caught_by_wire_read_sha256() {
    let (service, recorder) = assembled_service();
    let req = oracle_sigv4_header_put(b"frame-one|frame-two", &[b"frame-one", b"|frame-twX"], false);
    let (status, body) = call_multichunk(&service, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("XAmzContentSHA256Mismatch"), "{body}");
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 0);
}

/// Negative: a tampered SigV4 presigned signature is refused before `PutObject` runs.
#[tokio::test]
async fn sigv4_presigned_put_with_tampered_signature_is_refused() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, oracle_sigv4_presigned_put(b"presigned-bytes", true)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SignatureDoesNotMatch"), "{body}");
    assert_eq!(recorder.put_entries.load(Ordering::SeqCst), 0);
}

/// Negative: a browser `POST` form with a mutated policy HMAC is refused before storage.
#[tokio::test]
async fn sigv4_post_policy_with_tampered_signature_is_refused() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, oracle_sigv4_post_form(b"browser-upload", true)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SignatureDoesNotMatch"), "{body}");
    assert_eq!(recorder.post_commits.load(Ordering::SeqCst), 0);
}

/// Negative: a mutated byte inside a SigV4 `aws-chunked` frame breaks the chunk hash/HMAC chain
/// and prevents commit.
#[tokio::test]
async fn sigv4_aws_chunked_with_mutated_chunk_byte_aborts_before_commit() {
    let (service, recorder) = assembled_service();
    let req = oracle_sigv4_chunked_trailer_put(&[b"alpha-", b"beta-gamma"], true, false);
    let (status, _body) = call_service(&service, req).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 0);
}

/// Negative: a forged `x-amz-trailer-signature` on a SigV4 `aws-chunked` upload aborts before
/// commit.
#[tokio::test]
async fn sigv4_aws_chunked_with_forged_trailer_signature_aborts_before_commit() {
    let (service, recorder) = assembled_service();
    let req = oracle_sigv4_chunked_trailer_put(&[b"alpha-", b"beta-gamma"], false, true);
    let (status, _body) = call_service(&service, req).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 0);
}

/// Negative: a SigV4a header signature with a flipped DER nibble or a disallowed `x-amz-region-set`
/// is refused before `PutObject` runs.
#[tokio::test]
async fn sigv4a_tampered_der_or_disallowed_region_set_is_refused() {
    let (service, recorder) = assembled_service();
    let (status_sig, _) = call_service(&service, sigv4a_header_put(b"v4a-head", "us-east-1", true)).await;
    assert_eq!(status_sig, StatusCode::FORBIDDEN);
    let (status_reg, body_reg) = call_service(&service, sigv4a_header_put(b"v4a-head", "ap-south-1", false)).await;
    assert_eq!(status_reg, StatusCode::BAD_REQUEST, "{body_reg}");
    assert!(body_reg.contains("AuthorizationHeaderMalformed"), "{body_reg}");
    assert_eq!(recorder.put_entries.load(Ordering::SeqCst), 0);
}

/// Negative: a forged SigV4a chunk or trailer ECDSA signature aborts before commit.
#[tokio::test]
async fn sigv4a_aws_chunked_with_forged_chunk_or_trailer_signature_aborts() {
    let (service, recorder) = assembled_service();
    let (status_c, _) = call_service(&service, sigv4a_chunked_trailer_put(b"ecdsa-stream", true, false)).await;
    assert_ne!(status_c, StatusCode::OK);
    let (status_t, _) = call_service(&service, sigv4a_chunked_trailer_put(b"ecdsa-stream", false, true)).await;
    assert_ne!(status_t, StatusCode::OK);
    assert_eq!(recorder.put_commits.load(Ordering::SeqCst), 0);
}

/// Negative: a SigV2 header signature computed under the wrong secret is refused with `403` and
/// never degrades to anonymous on `Ping`.
#[tokio::test]
async fn sigv2_header_with_wrong_secret_never_degrades_to_anonymous() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, sigv2_header_ping(b"wrong-secret")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SignatureDoesNotMatch"), "{body}");
    assert_eq!(recorder.ping_calls.load(Ordering::SeqCst), 0);
}

/// Negative: a SigV2 presigned signature computed under the wrong secret is refused with `403` and
/// never degrades to anonymous on `Ping`.
#[tokio::test]
async fn sigv2_presigned_with_wrong_secret_never_degrades_to_anonymous() {
    let (service, recorder) = assembled_service();
    let (status, body) = call_service(&service, sigv2_presigned_ping(b"wrong-secret")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("SignatureDoesNotMatch"), "{body}");
    assert_eq!(recorder.ping_calls.load(Ordering::SeqCst), 0);
}
