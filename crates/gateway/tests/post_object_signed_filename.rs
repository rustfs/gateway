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

//! Signed browser forms whose key refers to the file-part name.
//!
//! Responsible for: checking the actual file name against the signed policy before storage.
//! NOT responsible for: individual multipart parser rules or signature primitives.
//! Upstream: a complete gateway service. Downstream: an in-memory observing handler.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::BodyExt as _;
use rustfs_gateway::dto::{PostObject, PostObjectOutput};
use rustfs_gateway::{Handler, HandlerError, HandlerResult, Req, Resp};
use rustfs_gateway_sig::codec::encode_base64_exact;
use sha2::{Digest as _, Sha256};

use crate::support;

const BOUNDARY: &str = "signed-filename";
const POLICY: &[u8; 257] = br#"{"expiration":"2026-01-02T04:04:05Z","conditions":[{"bucket":"example-bucket"},["starts-with","$key","uploads/"],{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#;
const EXACT_POLICY: &[u8; 254] = br#"{"expiration":"2026-01-02T04:04:05Z","conditions":[{"bucket":"example-bucket"},{"key":"uploads/approved.txt"},{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#;
const LONG_LIVED_POLICY: &[u8; 257] = br#"{"expiration":"2099-12-31T23:59:59Z","conditions":[{"bucket":"example-bucket"},["starts-with","$key","uploads/"],{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#;
const NEGATIVE_TTL_POLICY: &[u8; 257] = br#"{"expiration":"2026-01-02T03:04:04Z","conditions":[{"bucket":"example-bucket"},["starts-with","$key","uploads/"],{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#;
const ZERO_TTL_POLICY: &[u8; 257] = br#"{"expiration":"2026-01-02T03:04:05Z","conditions":[{"bucket":"example-bucket"},["starts-with","$key","uploads/"],{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#;
const ONE_SECOND_TTL_POLICY: &[u8; 257] = br#"{"expiration":"2026-01-02T03:04:06Z","conditions":[{"bucket":"example-bucket"},["starts-with","$key","uploads/"],{"x-amz-algorithm":"AWS4-HMAC-SHA256"},{"x-amz-credential":"AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"},{"x-amz-date":"20260102T030405Z"}]}"#;

#[derive(Default)]
struct Backend(Mutex<Vec<(String, Bytes)>>);

impl Handler<PostObject> for Backend {
    async fn call(&self, request: Req<PostObject>) -> HandlerResult<PostObject> {
        let constraints = request
            .context()
            .post_object_key_constraints()
            .ok_or_else(|| HandlerError::internal_error("the signed form key constraints are missing"))?;
        assert!(constraints.permits(request.input().key.as_str()));
        assert!(!constraints.permits("outside/untrusted"));
        let input = request.into_input();
        let key = input.key.as_str().to_owned();
        let bytes = input
            .body
            .into_body()
            .collect()
            .await
            .map_err(|_| HandlerError::internal_error("the form body failed"))?
            .to_bytes();
        self.0
            .lock()
            .map_err(|_| HandlerError::internal_error("the observation lock failed"))?
            .push((key, bytes));
        Ok(Resp::new(PostObjectOutput {
            e_tag: None,
            version_id: None,
        }))
    }
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; 64];
    block[..key.len()].copy_from_slice(key);
    let mut inner = Sha256::new();
    inner.update(block.map(|byte| byte ^ 0x36));
    inner.update(data);
    let mut outer = Sha256::new();
    outer.update(block.map(|byte| byte ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn signed_form_with_policy<const N: usize>(policy_json: &[u8; N], key: &str, filename: Option<&str>, tamper: bool) -> Vec<u8> {
    let policy = encode_base64_exact(policy_json);
    let mut signing_key = hmac(b"AWS4secret", b"20260102");
    for part in ["us-east-1", "s3", "aws4_request"] {
        signing_key = hmac(&signing_key, part.as_bytes());
    }
    let signature: String = hmac(&signing_key, policy.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let signature = if tamper { "0".repeat(64) } else { signature };
    let fields = [
        ("bucket", "example-bucket"),
        ("key", key),
        ("x-amz-algorithm", "AWS4-HMAC-SHA256"),
        ("x-amz-credential", "AKIDEXAMPLE/20260102/us-east-1/s3/aws4_request"),
        ("x-amz-date", "20260102T030405Z"),
        ("policy", policy.as_str()),
        ("x-amz-signature", signature.as_str()),
    ];
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n").as_bytes(),
        );
    }
    let filename = filename.map_or_else(String::new, |value| format!("; filename=\"{value}\""));
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"{filename}\r\n\r\ncontent\r\n--{BOUNDARY}--\r\n")
            .as_bytes(),
    );
    body
}

fn signed_form(key: &str, filename: Option<&str>, tamper: bool, exact: bool) -> Vec<u8> {
    if exact {
        signed_form_with_policy(EXACT_POLICY, key, filename, tamper)
    } else {
        signed_form_with_policy(POLICY, key, filename, tamper)
    }
}

async fn send(
    legacy: bool,
    declared: bool,
    key: &str,
    filename: Option<&str>,
    tamper: bool,
    exact: bool,
) -> (StatusCode, String, Vec<(String, Bytes)>) {
    let backend = Arc::new(Backend::default());
    let builder = support::wired_at_signed_time().register::<PostObject, _>(Arc::clone(&backend));
    let service = if legacy { builder.legacy_rustfs_post_forms() } else { builder }
        .build()
        .expect("complete service");
    let body = signed_form(key, filename, tamper, exact);
    let mut request = Request::builder()
        .method("POST")
        .uri("http://host.invalid/example-bucket")
        .header("host", "host.invalid")
        .header("content-type", format!("multipart/form-data; boundary={BOUNDARY}"));
    if declared {
        request = request.header("content-length", body.len());
    }
    let (status, body) = support::exchange(&service, request.body(Bytes::from(body)).expect("valid request")).await;
    let stored = backend.0.lock().expect("observation lock").clone();
    (status, body, stored)
}

#[tokio::test]
async fn signed_filename_is_resolved_for_both_profiles_and_body_lengths() {
    for legacy in [false, true] {
        for declared in [false, true] {
            let (status, _, stored) = send(legacy, declared, "uploads/${filename}", Some("report.txt"), false, false).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "legacy={legacy}, declared={declared}");
            assert_eq!(stored, vec![("uploads/report.txt".to_owned(), Bytes::from_static(b"content"))]);
        }
    }
}

#[tokio::test]
async fn signed_filename_does_not_bypass_signature_verification() {
    let (status, body, stored) = send(true, true, "uploads/${filename}", Some("report.txt"), true, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("<Code>SignatureDoesNotMatch</Code>"), "{body}");
    assert!(stored.is_empty());
}

#[tokio::test]
async fn signed_filename_does_not_bypass_the_key_prefix() {
    let (status, body, stored) = send(true, true, "other/${filename}", Some("report.txt"), false, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("<Code>InvalidAccessKeyId</Code>"), "{body}");
    assert!(stored.is_empty());
}

#[tokio::test]
async fn missing_filename_is_not_admitted_by_the_gateway_profile() {
    let (status, _, stored) = send(false, true, "uploads/${filename}", None, false, false).await;
    assert!(!status.is_success());
    assert!(stored.is_empty());
    let (status, _, stored) = send(false, true, "uploads/fixed", None, false, false).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(stored, vec![("uploads/fixed".to_owned(), Bytes::from_static(b"content"))]);
}

#[tokio::test]
async fn legacy_filename_cannot_change_the_stored_key_after_policy_resolution() {
    let (status, body, stored) = send(true, true, "uploads/${filename}", Some("../report.txt"), false, false).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert!(body.contains("<Code>NotImplemented</Code>"), "{body}");
    assert!(stored.is_empty());
}

#[tokio::test]
async fn signed_exact_key_requires_the_resolved_filename() {
    for legacy in [false, true] {
        let (status, _, stored) = send(legacy, true, "uploads/${filename}", Some("approved.txt"), false, true).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "legacy={legacy}");
        assert_eq!(stored, vec![("uploads/approved.txt".to_owned(), Bytes::from_static(b"content"))]);
        let (status, body, stored) = send(legacy, true, "uploads/${filename}", Some("other.txt"), false, true).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "legacy={legacy}");
        assert!(body.contains("<Code>InvalidAccessKeyId</Code>"), "{body}");
        assert!(stored.is_empty());
    }
}

/// Posts the same signed form four times at once to one service whose clock reads `offset` seconds
/// after signing, and returns the answer all four must share.
async fn send_policy_together_at<const N: usize>(
    policy_json: &[u8; N],
    legacy: bool,
    uri: &str,
    offset: i64,
) -> (StatusCode, String, usize) {
    const SIGNED_AT_UNIX: i64 = 1_767_323_045;
    let backend = Arc::new(Backend::default());
    let builder = support::wired()
        .clock_with_skew_ack(
            rustfs_gateway::FixedClock::at_unix_seconds(SIGNED_AT_UNIX + offset),
            rustfs_gateway::ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .register::<PostObject, _>(Arc::clone(&backend));
    let builder = if legacy {
        builder.select_operations_as_legacy_rustfs().legacy_rustfs_post_forms()
    } else {
        builder
    };
    let service = builder.build().expect("complete service");
    let post = || {
        let request = Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", "host.invalid")
            .header("content-type", format!("multipart/form-data; boundary={BOUNDARY}"))
            .body(Bytes::from(signed_form_with_policy(
                policy_json,
                "uploads/fixed",
                Some("report.txt"),
                false,
            )))
            .expect("valid request");
        support::exchange(&service, request)
    };
    let (first, second, third, fourth) = tokio::join!(post(), post(), post(), post());
    for other in [&second, &third, &fourth] {
        assert_eq!(other.0, first.0, "legacy={legacy}, offset={offset}");
    }
    let stored = backend.0.lock().expect("observation lock").len();
    (first.0, first.1, stored)
}

async fn send_together_at(legacy: bool, uri: &str, offset: i64) -> (StatusCode, String, usize) {
    send_policy_together_at(POLICY, legacy, uri, offset).await
}

/// rustfs/rustfs#10856: the policy's `expiration`, not the clock-skew window, bounds a form's age.
#[tokio::test]
async fn signed_form_is_accepted_until_its_policy_expires() {
    for legacy in [false, true] {
        for offset in [0, 900, 901, 3599] {
            let (status, body, stored) = send_together_at(legacy, "http://host.invalid/example-bucket", offset).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "legacy={legacy}, offset={offset}: {body}");
            assert_eq!(stored, 4);
        }
        for offset in [3600, 3601, 86_400] {
            let (status, body, stored) = send_together_at(legacy, "http://host.invalid/example-bucket", offset).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "legacy={legacy}, offset={offset}: {body}");
            assert_eq!(stored, 0);
        }
    }
}

#[tokio::test]
async fn signed_form_dated_beyond_the_window_ahead_is_refused() {
    for legacy in [false, true] {
        let (status, body, stored) = send_together_at(legacy, "http://host.invalid/example-bucket", -901).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "legacy={legacy}");
        assert!(body.contains("<Code>RequestTimeTooSkewed</Code>"), "{body}");
        assert_eq!(stored, 0);
    }
}

/// A SigV4 derived signing key expires after seven days even when the policy's `expiration` is
/// far in the future.
#[tokio::test]
async fn signed_form_older_than_seven_days_is_refused_before_expiration() {
    const SEVEN_DAYS: i64 = 604_800;
    for legacy in [false, true] {
        let (status, body, stored) =
            send_policy_together_at(LONG_LIVED_POLICY, legacy, "http://host.invalid/example-bucket", SEVEN_DAYS).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "legacy={legacy}: {body}");
        assert_eq!(stored, 4);

        let (status, body, stored) =
            send_policy_together_at(LONG_LIVED_POLICY, legacy, "http://host.invalid/example-bucket", SEVEN_DAYS + 1).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "legacy={legacy}: {body}");
        assert!(body.contains("<Code>RequestTimeTooSkewed</Code>"), "legacy={legacy}: {body}");
        assert_eq!(stored, 0);
    }
}

/// A SigV4 POST policy must expire strictly after its signing timestamp (`expiration > x-amz-date`),
/// even when the request arrives slightly ahead of `x-amz-date` within the future clock-skew window.
#[tokio::test]
async fn signed_form_with_non_positive_ttl_is_refused_with_positive_control() {
    const URI: &str = "http://host.invalid/example-bucket";
    for legacy in [false, true] {
        // Check both at signing time (offset = 0) and 60s before signing time (offset = -60,
        // inside the 15-minute future skew window where `now < expiration` still holds for
        // zero- and negative-TTL policies), proving rejection comes from `expiration <= signed_at`
        // rather than only `now >= expiration`.
        for offset in [-60, 0] {
            for (label, policy) in [("negative_ttl", NEGATIVE_TTL_POLICY), ("zero_ttl", ZERO_TTL_POLICY)] {
                let (status, body, stored) = send_policy_together_at(policy, legacy, URI, offset).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "label={label}, legacy={legacy}, offset={offset}: {body}");
                assert!(
                    body.contains("<Code>InvalidAccessKeyId</Code>"),
                    "label={label}, legacy={legacy}, offset={offset}: {body}"
                );
                assert_eq!(stored, 0, "label={label}, legacy={legacy}, offset={offset}");
            }

            let (status, body, stored) = send_policy_together_at(ONE_SECOND_TTL_POLICY, legacy, URI, offset).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "positive_ttl, legacy={legacy}, offset={offset}: {body}");
            assert_eq!(stored, 4, "positive_ttl, legacy={legacy}, offset={offset}");
        }

        let (status, body, stored) = send_policy_together_at(ONE_SECOND_TTL_POLICY, legacy, URI, 1).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "positive_ttl_expired, legacy={legacy}: {body}");
        assert!(
            body.contains("<Code>InvalidAccessKeyId</Code>"),
            "positive_ttl_expired, legacy={legacy}: {body}"
        );
        assert_eq!(stored, 0, "positive_ttl_expired, legacy={legacy}");
    }
}

/// An object-path form is refused without its policy's `expiration` being read, so it keeps the
/// window's past bound.
#[tokio::test]
async fn unrouted_signed_form_keeps_the_past_bound() {
    const URI: &str = "http://host.invalid/example-bucket/object";
    for (offset, expected, code) in [
        (900, StatusCode::METHOD_NOT_ALLOWED, "<Code>MethodNotAllowed</Code>"),
        (901, StatusCode::FORBIDDEN, "<Code>RequestTimeTooSkewed</Code>"),
        (-901, StatusCode::FORBIDDEN, "<Code>RequestTimeTooSkewed</Code>"),
    ] {
        let (status, body, stored) = send_together_at(true, URI, offset).await;
        assert_eq!(status, expected, "offset={offset}: {body}");
        assert!(body.contains(code), "offset={offset}: {body}");
        assert_eq!(stored, 0);
    }
}
