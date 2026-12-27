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

//! How a `+` in a query is read, by the signature and by the operation (rustfs/gateway#2008).
//!
//! Responsible for: proving through the whole service that a `+` in a query value is the space
//! Amazon S3 reads it as, that `%2B` stays a plus, that the gateway still reads a `+` in the
//! path as a plus, and that the handler always receives the value the signature covers. Each case picks the bytes it sends
//! and the bytes it signs separately, so the gateway's own canonicalization proves nothing here.
//! NOT responsible for: the decoders on their own (`rustfs-gateway-sig` and `rustfs-gateway-core`)
//! or paths beyond `+` (`raw_path_fallback.rs`).
//! Upstream: `S3Service` with recording backends. Downstream: none.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rustfs_gateway::{
    ClockSkewAck, Credentials, Handler, HandlerResult, RegionSet, Req, Resp, S3Service, ServiceBuilder, SigV4Authenticator,
    StaticCredentials, allow_when, dto,
};
use rustfs_gateway_sig::RawQuery;
use rustfs_gateway_sig::sig_v2::{SigV2Mode, SigV2Signer, SigV2StringToSignSpec};
use sha2::{Digest as _, Sha256};

use crate::raw_path_fallback::{hex, hmac_sha256};
use crate::support;

type Seen = Arc<Mutex<Vec<String>>>;

struct Backend(Seen);

impl Backend {
    fn record(&self, value: Option<String>) {
        self.0
            .lock()
            .expect("the record is never poisoned")
            .push(value.unwrap_or_else(|| "<absent>".to_owned()));
    }
}

impl Handler<dto::ListObjectsV2> for Backend {
    async fn call(&self, request: Req<dto::ListObjectsV2>) -> HandlerResult<dto::ListObjectsV2> {
        self.record(request.into_input().start_after);
        Ok(Resp::new(dto::ListObjectsV2Output::default()))
    }
}

impl Handler<dto::GetObject> for Backend {
    async fn call(&self, request: Req<dto::GetObject>) -> HandlerResult<dto::GetObject> {
        let input = request.into_input();
        self.record(Some(input.key.as_str().to_owned()));
        self.record(input.response_content_disposition);
        Ok(Resp::new(dto::GetObjectOutput::default()))
    }
}

fn service() -> (S3Service, Seen) {
    let seen = Seen::default();
    let credentials =
        Arc::new(StaticCredentials::new().with(Credentials::new("AKIDEXAMPLE", b"secret").expect("a valid access key id")));
    let service = ServiceBuilder::new()
        .authenticator(SigV4Authenticator::new(credentials, RegionSet::new(["us-east-1"]).expect("non-empty")))
        .authorizer(allow_when(|_| true))
        .clock_with_skew_ack(
            support::fixed_clock(),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<dto::ListObjectsV2, _>(Arc::new(Backend(Arc::clone(&seen))))
        .register::<dto::GetObject, _>(Arc::new(Backend(Arc::clone(&seen))))
        .build()
        .expect("a complete assembly");
    (service, seen)
}

const SCOPE: &str = "20260102/us-east-1/s3/aws4_request";

fn signature(canonical: &str) -> String {
    let stamp = support::SIGNED_AT_STAMP;
    let digest = hex(&Sha256::digest(canonical.as_bytes()));
    let mut key = hmac_sha256(b"AWS4secret", b"20260102");
    for part in ["us-east-1", "s3", "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    hex(&hmac_sha256(&key, format!("AWS4-HMAC-SHA256\n{stamp}\n{SCOPE}\n{digest}").as_bytes()))
}

/// A header-signed `GET` for `wire`, signed over the canonical path and query of `signed`.
fn get(wire: &str, signed: &str) -> http::Request<Bytes> {
    let stamp = support::SIGNED_AT_STAMP;
    let (path, query) = signed.split_once('?').unwrap_or((signed, ""));
    let names = "host;x-amz-content-sha256;x-amz-date";
    let signature = signature(&format!(
        "GET\n{path}\n{query}\nhost:s3.example.com\nx-amz-content-sha256:UNSIGNED-PAYLOAD\nx-amz-date:{stamp}\n\n{names}\nUNSIGNED-PAYLOAD"
    ));
    http::Request::builder()
        .uri(wire)
        .header(http::header::HOST, "s3.example.com")
        .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
        .header("x-amz-date", stamp)
        .header(
            http::header::AUTHORIZATION,
            format!("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/{SCOPE}, SignedHeaders={names}, Signature={signature}"),
        )
        .body(Bytes::new())
        .expect("a valid request")
}

fn listing(value: &str) -> String {
    format!("/bucket?list-type=2&start-after=data%2Fsp{value}ace")
}

fn disposition(value: &str) -> String {
    format!("response-content-disposition=inline%3Bfilename%3Da{value}b")
}

/// A presigned `GetObject` that sends `wire` and signs `signed` in a response override.
fn presigned(wire: &str, signed: &str) -> http::Request<Bytes> {
    let stamp = support::SIGNED_AT_STAMP;
    let query = |value: &str| {
        format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDEXAMPLE%2F{}&X-Amz-Date={stamp}\
             &X-Amz-Expires=900&X-Amz-SignedHeaders=host&{}",
            SCOPE.replace('/', "%2F"),
            disposition(value)
        )
    };
    let signature = signature(&format!(
        "GET\n/bucket/k\n{}\nhost:s3.example.com\n\nhost\nUNSIGNED-PAYLOAD",
        query(signed)
    ));
    support::plain(http::Method::GET, &format!("/bucket/k?{}&X-Amz-Signature={signature}", query(wire)))
}

/// A SigV2 header-signed `GetObject` that sends `wire` and signs `signed` in a covered override.
fn sigv2(wire: &str, signed: &str) -> http::Request<Bytes> {
    let signed = disposition(signed);
    let mut headers = http::HeaderMap::new();
    headers.insert(http::header::DATE, http::HeaderValue::from_static("Fri, 02 Jan 2026 03:04:05 GMT"));
    let raw = RawQuery::new(&signed);
    let spec = SigV2StringToSignSpec::new(SigV2Mode::HeaderAuth, &http::Method::GET, "/bucket/k", &raw, &headers, None);
    let authorization = SigV2Signer::new("AKIDEXAMPLE", b"secret")
        .expect("a valid access key id")
        .authorization(&spec)
        .expect("a signable request");
    let mut request = support::plain(http::Method::GET, &format!("/bucket/k?{}", disposition(wire)));
    headers.insert(http::header::AUTHORIZATION, authorization.parse().expect("a header value"));
    request.headers_mut().extend(headers);
    request
}

async fn assert_served(request: http::Request<Bytes>, expected: &[&str]) {
    let (service, seen) = service();
    let target = request.uri().to_string();
    let (status, body) = support::exchange(&service, request).await;
    assert_eq!(status, http::StatusCode::OK, "{target}: {body}");
    assert_eq!(*seen.lock().expect("the record is never poisoned"), expected, "{target}");
}

async fn assert_refused(request: http::Request<Bytes>) {
    let (service, seen) = service();
    let target = request.uri().to_string();
    let (status, body) = support::exchange(&service, request).await;
    assert_eq!(status, http::StatusCode::FORBIDDEN, "{target}: {body}");
    assert!(body.contains("<Code>SignatureDoesNotMatch</Code>"), "{target}: {body}");
    assert!(seen.lock().expect("the record is never poisoned").is_empty(), "{target}");
}

/// (sent, signed, the character the operation reads).
const SERVED: [(&str, &str, &str); 3] = [("+", "%20", " "), ("%20", "%20", " "), ("%2B", "%2B", "+")];

/// (sent, signed) for signatures over a value other than the one sent.
const REFUSED: [(&str, &str); 4] = [("+", "%2B"), ("+", "+"), ("%20", "%2B"), ("%2B", "%20")];

/// Positive — the handler receives the value the signature covers, whichever spelling was sent.
#[tokio::test]
async fn a_query_plus_is_verified_and_served_as_a_space() {
    for (wire, signed, read) in SERVED {
        assert_served(get(&listing(wire), &listing(signed)), &[&format!("data/sp{read}ace")]).await;
        let disposition = format!("inline;filename=a{read}b");
        assert_served(presigned(wire, signed), &["k", &disposition]).await;
        assert_served(sigv2(wire, signed), &["k", &disposition]).await;
    }
}

/// Negative — a header signature over the other character is refused before the handler.
#[tokio::test]
async fn n_a_header_signature_over_the_other_character_is_refused() {
    for (wire, signed) in REFUSED {
        assert_refused(get(&listing(wire), &listing(signed))).await;
    }
}

/// Negative — a presigned URL follows the same rule.
#[tokio::test]
async fn n_a_presigned_signature_over_the_other_character_is_refused() {
    for (wire, signed) in REFUSED {
        assert_refused(presigned(wire, signed)).await;
    }
}

/// Negative — SigV2 signs decoded values, so it must decode a `+` as the operation does.
#[tokio::test]
async fn n_a_sigv2_signature_over_the_other_character_is_refused() {
    for (wire, signed) in [("+", "%2B"), ("%20", "%2B"), ("%2B", "%20")] {
        assert_refused(sigv2(wire, signed)).await;
    }
}

/// Negative — the query rule does not reach the path, where the gateway reads a `+` as a plus: a
/// signature over a space is refused, and the key keeps it. Amazon S3 reads a space there too.
#[tokio::test]
async fn n_a_path_plus_is_never_a_space() {
    assert_refused(get("/bucket/a+b", "/bucket/a%20b")).await;
    assert_refused(get("/bucket/a%20b", "/bucket/a%2Bb")).await;
    for signed in ["/bucket/a%2Bb", "/bucket/a+b"] {
        assert_served(get("/bucket/a+b", signed), &["a+b", "<absent>"]).await;
    }
}
