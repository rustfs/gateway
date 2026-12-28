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

//! SigV2 browser forms through the real multipart reader and authentication pipeline.
//!
//! Responsible for: opt-in verification and for proving refusals never commit object bytes.
//! NOT responsible for: storage implementation or multipart grammar edge cases.
//! Upstream: the RustFS compatibility settings. Downstream: the integration test target.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use rustfs_gateway::dto::{PostObject, PostObjectOutput};
use rustfs_gateway::{
    Credentials, Handler, HandlerError, HandlerResult, RegionSet, Req, Resp, SigV4Authenticator, StaticCredentials,
    TransportSecurity, allow_when,
};
use rustfs_gateway_sig::{SecurityFloor, SessionBinding, SigV2Signer, codec::encode_base64_exact};

use crate::support;

#[path = "post_object_sigv2/aws_policy_errors.rs"]
mod aws_policy_errors;
#[path = "post_object_sigv2/policy_bytes.rs"]
mod policy_bytes;
#[path = "post_object_sigv2/policy_elements.rs"]
mod policy_elements;
#[path = "post_object_sigv2/profile_binding.rs"]
mod profile_binding;

const POLICY: &[u8; 127] = br#"{"expiration":"2026-01-02T04:04:05Z","conditions":[{"bucket":"example-bucket"},{"key":"upload"},["content-length-range",1,16]]}"#;
const BOUNDARY: &str = "sigv2-browser-form";

#[derive(Default)]
struct Backend {
    stored: Mutex<Option<(String, Vec<u8>)>>,
    calls: AtomicUsize,
}

impl Handler<PostObject> for Backend {
    async fn call(&self, request: Req<PostObject>) -> HandlerResult<PostObject> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let input = request.into_input();
        let mut body = input.body.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| HandlerError::internal_error("the POST file stream failed"))?;
            if let Ok(data) = frame.into_data() {
                bytes.extend_from_slice(&data);
            }
        }
        *self.stored.lock().expect("observation lock") = Some((input.key.as_str().to_owned(), bytes));
        Ok(Resp::new(PostObjectOutput {
            e_tag: None,
            version_id: None,
        }))
    }
}

async fn post(opt_in: bool, fields: &[(&str, &str)], file: &str) -> (StatusCode, String, Option<(String, Vec<u8>)>) {
    post_with_credentials(
        opt_in,
        fields,
        file,
        Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials"),
        true,
    )
    .await
}

async fn post_with_credentials(
    opt_in: bool,
    fields: &[(&str, &str)],
    file: &str,
    credentials: Credentials,
    legacy_forms: bool,
) -> (StatusCode, String, Option<(String, Vec<u8>)>) {
    post_at_uri(
        opt_in,
        fields,
        file,
        credentials,
        legacy_forms,
        "http://host.invalid/example-bucket",
        false,
    )
    .await
}

async fn post_at_uri(
    opt_in: bool,
    fields: &[(&str, &str)],
    file: &str,
    credentials: Credentials,
    legacy_forms: bool,
    uri: &str,
    legacy_routing: bool,
) -> (StatusCode, String, Option<(String, Vec<u8>)>) {
    let backend = Arc::new(Backend::default());
    let floor = if opt_in {
        SecurityFloor::new()
            .enable_sigv2_presigned_compatibility()
            .recognize_signatures_as_legacy_rustfs()
    } else {
        SecurityFloor::new()
    };
    let builder = support::wired_at_signed_time()
        .authenticator(SigV4Authenticator::new(
            Arc::new(StaticCredentials::new().with(credentials)),
            RegionSet::new(["us-east-1"]).expect("non-empty"),
        ))
        .register::<PostObject, _>(Arc::clone(&backend))
        .security_floor(floor)
        .authorizer(allow_when(|request| request.identity.is_some()));
    let builder = if legacy_forms {
        builder.legacy_rustfs_post_forms()
    } else {
        builder
    };
    let builder = if legacy_routing {
        builder.select_operations_as_legacy_rustfs()
    } else {
        builder
    };
    let service = builder.build().expect("complete service");
    let mut body = String::new();
    for (name, value) in fields {
        body.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str(&format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"upload\"\r\nContent-Type: application/octet-stream\r\n\r\n{file}\r\n--{BOUNDARY}--\r\n"));
    let mut request = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "host.invalid")
        .header("content-type", format!("multipart/form-data; boundary={BOUNDARY}"))
        .header("content-length", body.len())
        .body(Bytes::from(body))
        .expect("valid request");
    // An `https` URI arrives as a TLS-terminating transport marks it; any other stays cleartext.
    if uri.starts_with("https://") {
        request.extensions_mut().insert(TransportSecurity::Encrypted);
    }
    // Large policy fixtures arrive in ordinary frames under the unchanged streaming window.
    let response = service.call(request.map(policy_bytes::PolicyFrames)).await;
    let response = rustfs_gateway::collect(response).await.expect("in-memory response");
    let status = response.status();
    let response = String::from_utf8(response.body().to_vec()).expect("UTF-8 response");
    let stored = backend.stored.lock().expect("observation lock").clone();
    (status, response, stored)
}

fn fields<'a>(policy: &'a str, signature: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("key", "upload"),
        ("AWSAccessKeyId", "AKIDEXAMPLE"),
        ("policy", policy),
        ("signature", signature),
    ]
}

#[tokio::test]
async fn a_sigv2_browser_form_stores_only_after_authentication() {
    let policy = encode_base64_exact(POLICY);
    // Independently computed with Python hmac/hashlib over the base64 policy.
    let signature = "2ZkeVZV3N4SN7bWn9jlgrNF9b5A=";
    let (status, response, stored) = post(true, &fields(&policy, signature), "hello").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
    assert_eq!(stored, Some(("upload".to_owned(), b"hello".to_vec())));
}

#[tokio::test]
async fn the_default_floor_refuses_sigv2_browser_forms() {
    let policy = encode_base64_exact(POLICY);
    let signature = SigV2Signer::new("AKIDEXAMPLE", b"secret")
        .expect("valid signer")
        .post_policy_signature(&policy);
    let (status, _, stored) = post(false, &fields(&policy, &signature), "hello").await;
    assert!(!status.is_success());
    assert_eq!(stored, None);
}

#[tokio::test]
async fn a_wrong_secret_cannot_store_an_object() {
    let policy = encode_base64_exact(POLICY);
    let signature = SigV2Signer::new("AKIDEXAMPLE", b"wrong")
        .expect("valid signer")
        .post_policy_signature(&policy);
    let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(response.contains("<Code>SignatureDoesNotMatch</Code>"));
    assert_eq!(stored, None);
}

/// Negative — under the RustFS profile a form `signature` that is not twenty base64-encoded bytes
/// is refused `403 SignatureDoesNotMatch` after the access key is looked up, as legacy RustFS's
/// `v2_check_post_signature` refuses it; an unknown key is still `InvalidAccessKeyId` first, and
/// nothing is stored either way (rustfs/gateway#1185).
#[tokio::test]
async fn n_a_malformed_sigv2_form_signature_is_a_mismatch_after_the_key_lookup() {
    let policy = encode_base64_exact(POLICY);
    for signature in ["", "!!!", "dGVzdA==", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="] {
        let (status, response, stored) = post(true, &fields(&policy, signature), "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{signature:?}: {response}");
        assert!(response.contains("<Code>SignatureDoesNotMatch</Code>"), "{signature:?}: {response}");
        assert_eq!(stored, None, "{signature:?}");
        let unknown = [
            ("key", "upload"),
            ("AWSAccessKeyId", "AKIDUNKNOWN"),
            ("policy", policy.as_str()),
            ("signature", signature),
        ];
        let (status, response, stored) = post(true, &unknown, "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{signature:?}: {response}");
        assert!(response.contains("<Code>InvalidAccessKeyId</Code>"), "{signature:?}: {response}");
        assert_eq!(stored, None, "{signature:?}");
    }
}

fn signed_policy(policy: &str) -> String {
    SigV2Signer::new("AKIDEXAMPLE", b"secret")
        .expect("valid signer")
        .post_policy_signature(policy)
}

#[tokio::test]
async fn an_expired_policy_cannot_store_an_object() {
    let policy = encode_base64_exact(
        br#"{"expiration":"2026-01-02T03:04:04Z","conditions":[{"bucket":"example-bucket"},{"key":"upload"}]}"#,
    );
    let signature = signed_policy(&policy);
    let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(response.contains("<Code>AccessDenied</Code>"));
    assert_eq!(stored, None);
}

#[tokio::test]
async fn a_policy_for_another_bucket_cannot_store_an_object() {
    let policy = encode_base64_exact(
        br#"{"expiration":"2026-01-02T04:04:05Z","conditions":[{"bucket":"other-bucket"},{"key":"upload"}]}"#,
    );
    let signature = signed_policy(&policy);
    let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
    // AWS's answer, where legacy RustFS answers 400 InvalidPolicyDocument (rustfs/gateway#1444).
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert!(response.contains("<Code>AccessDenied</Code>"), "{response}");
    assert_eq!(stored, None);
}

#[tokio::test]
async fn changing_the_key_cannot_store_an_object() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    let mut fields = fields(&policy, &signature);
    fields[0].1 = "another-key";
    let (status, response, stored) = post(true, &fields, "hello").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert!(response.contains("<Code>AccessDenied</Code>"), "{response}");
    assert_eq!(stored, None);
}

#[tokio::test]
async fn a_file_outside_the_policy_range_cannot_be_committed() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    for (file, code) in [("", "EntityTooSmall"), ("12345678901234567", "EntityTooLarge")] {
        let (status, response, stored) = post(true, &fields(&policy, &signature), file).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response.contains(&format!("<Code>{code}</Code>")), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn both_file_size_boundaries_are_accepted() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    for file in ["1", "1234567890123456"] {
        let (status, response, stored) = post(true, &fields(&policy, &signature), file).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
        assert_eq!(stored, Some(("upload".to_owned(), file.as_bytes().to_vec())));
    }
}

fn temporary_credentials() -> Credentials {
    Credentials::new("AKIDEXAMPLE", b"secret")
        .expect("valid credentials")
        .with_session(
            "session-token",
            SessionBinding::new("sts.example.com", support::SIGNED_AT_UNIX_SECONDS + 3600).expect("valid session"),
        )
        .expect("valid token")
}

#[tokio::test]
async fn a_session_token_is_required_for_temporary_credentials() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    for token in [None, Some("wrong-token")] {
        let mut fields = fields(&policy, &signature);
        if let Some(token) = token {
            fields.push(("x-amz-security-token", token));
        }
        let (status, response, stored) = post_with_credentials(true, &fields, "hello", temporary_credentials(), true).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(response.contains("<Code>InvalidAccessKeyId</Code>"));
        assert_eq!(stored, None);
    }
}

/// Under the gateway's own form grammar, whose policy coverage exempts a session token. The RustFS
/// profile's grammar holds the token to legacy RustFS's coverage instead
/// (`a_legacy_sigv2_form_is_held_to_legacy_policy_coverage`, rustfs/gateway#1185).
#[tokio::test]
async fn a_valid_session_token_allows_the_signed_upload() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    let mut fields = fields(&policy, &signature);
    fields.push(("x-amz-security-token", "session-token"));
    let (status, response, stored) = post_with_credentials(true, &fields, "hello", temporary_credentials(), false).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
    assert_eq!(stored, Some(("upload".to_owned(), b"hello".to_vec())));
}

/// Negative — SigV2 never answers `ExpiredToken` (rustfs/gateway#1575 scopes it to SigV4): the
/// upload `a_valid_session_token_allows_the_signed_upload` accepts, with the session's lifetime
/// ended, is the uniform `403 InvalidAccessKeyId` and stores nothing.
#[tokio::test]
async fn an_expired_session_on_a_sigv2_form_stays_the_uniform_refusal() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    let mut fields = fields(&policy, &signature);
    fields.push(("x-amz-security-token", "session-token"));
    let expired = Credentials::new("AKIDEXAMPLE", b"secret")
        .expect("valid credentials")
        .with_session(
            "session-token",
            SessionBinding::new("sts.example.com", support::SIGNED_AT_UNIX_SECONDS - 1).expect("valid session"),
        )
        .expect("valid token");
    let (status, response, stored) = post_with_credentials(true, &fields, "hello", expired, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert!(response.contains("<Code>InvalidAccessKeyId</Code>"), "{response}");
    assert!(!response.contains("ExpiredToken"), "{response}");
    assert_eq!(stored, None);
}

#[tokio::test]
async fn a_case_variant_cannot_hide_a_second_access_key() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    let mut fields = fields(&policy, &signature);
    fields.push(("awsaccesskeyid", "AKIDEXAMPLE"));
    let (status, _, stored) = post(true, &fields, "hello").await;
    assert!(!status.is_success());
    assert_eq!(stored, None);
}

#[tokio::test]
async fn the_generic_form_grammar_keeps_its_stream_failure_code() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    for file in ["", "12345678901234567"] {
        let (status, response, stored) = post_with_credentials(
            true,
            &fields(&policy, &signature),
            file,
            Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials"),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response.contains("<Code>IncompleteBody</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

// Ordering measured on legacy RustFS; gateway#1185 records the separate binary identity.
#[tokio::test]
async fn forged_signatures_hide_policy_document_failures() {
    let policies = [
        encode_base64_exact(POLICY),
        encode_base64_exact(br#"{"expiration":"2026-01-02T03:04:04Z","conditions":[{"key":"upload"}]}"#),
        encode_base64_exact(b"{"),
    ];
    for policy in policies {
        let signature = SigV2Signer::new("AKIDEXAMPLE", b"wrong")
            .expect("valid signer")
            .post_policy_signature(&policy);
        let mut fields = fields(&policy, &signature);
        fields[0].1 = "another-key";
        let (status, response, stored) = post(true, &fields, "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert!(response.contains("<Code>SignatureDoesNotMatch</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn signed_malformed_json_is_an_invalid_policy_document() {
    let policy = encode_base64_exact(b"{");
    let signature = signed_policy(&policy);
    let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(response.contains("<Code>InvalidPolicyDocument</Code>"), "{response}");
    assert_eq!(stored, None);
}

#[tokio::test]
async fn invalid_policy_encoding_is_refused_before_signature_comparison() {
    for policy in ["not-base64", "e===", "e0==", "e30"] {
        for secret in [b"secret".as_slice(), b"wrong".as_slice()] {
            let signature = SigV2Signer::new("AKIDEXAMPLE", secret)
                .expect("valid signer")
                .post_policy_signature(policy);
            let (status, response, stored) = post(true, &fields(policy, &signature), "hello").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
            assert!(response.contains("<Code>InvalidRequest</Code>"), "{response}");
            assert_eq!(stored, None);
        }
    }
}

#[tokio::test]
async fn generic_forms_keep_their_policy_condition_error() {
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    let mut fields = fields(&policy, &signature);
    fields[0].1 = "another-key";
    let (status, response, stored) = post_with_credentials(
        true,
        &fields,
        "hello",
        Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials"),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert!(response.contains("<Code>AccessDenied</Code>"), "{response}");
    assert_eq!(stored, None);
}

fn operator_policy(condition: &str) -> String {
    let document = format!(
        r#"{{"expiration":"2026-01-02T04:04:05Z","conditions":[{{"bucket":"example-bucket"}},{{"key":"upload"}},{condition}]}}"#
    );
    encode_policy_document(&document)
}

fn encode_policy_document(document: &str) -> String {
    document
        .as_bytes()
        .chunks(3)
        .map(|chunk| match chunk {
            [a, b, c] => encode_base64_exact(&[*a, *b, *c]),
            [a, b] => encode_base64_exact(&[*a, *b]),
            [a] => encode_base64_exact(&[*a]),
            _ => unreachable!("chunks of three bytes are nonempty"),
        })
        .collect()
}

// Frozen native HTTP observations: https://github.com/rustfs/gateway/issues/1185#issuecomment-6001449377
// Only the three operator names ignore ASCII case; field values and signed policy bytes do not.
#[tokio::test]
async fn mixed_case_operators_accept_matching_conditions() {
    for condition in [
        r#"["Eq","$key","upload"]"#,
        r#"["StArTs-WiTh","$key","up"]"#,
        r#"["CoNtEnT-LeNgTh-RaNgE",1,16]"#,
    ] {
        let policy = operator_policy(condition);
        let signature = signed_policy(&policy);
        for file in ["1", "1234567890123456"] {
            let (status, response, stored) = post(true, &fields(&policy, &signature), file).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
            assert_eq!(stored, Some(("upload".to_owned(), file.as_bytes().to_vec())));
        }
    }
}

#[tokio::test]
async fn mixed_case_operators_keep_values_case_sensitive() {
    for condition in [
        r#"["Eq","$key","UPLOAD"]"#,
        r#"["Eq","$key","other"]"#,
        r#"["Starts-With","$key","UP"]"#,
        r#"["Starts-With","$key","other"]"#,
    ] {
        let policy = operator_policy(condition);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert!(response.contains("<Code>AccessDenied</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn mixed_case_operators_keep_both_size_limits() {
    let policy = operator_policy(r#"["CONTENT-LENGTH-RANGE",1,16]"#);
    let signature = signed_policy(&policy);
    for (file, code) in [("", "EntityTooSmall"), ("12345678901234567", "EntityTooLarge")] {
        let (status, response, stored) = post(true, &fields(&policy, &signature), file).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response.contains(&format!("<Code>{code}</Code>")), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn mixed_case_operators_do_not_admit_other_spellings_or_invalid_ranges() {
    for condition in [
        r#"["Equals","$key","upload"]"#,
        r#"[" eq","$key","upload"]"#,
        r#"["eq ","$key","upload"]"#,
        r#"["ſtarts-with","$key","up"]"#,
        r#"["CONTENT-LENGTH-RANGE",16,1]"#,
    ] {
        let policy = operator_policy(condition);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response.contains("<Code>InvalidPolicyDocument</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn mixed_case_operators_cannot_change_the_signed_policy_bytes() {
    let mixed = operator_policy(r#"["Eq","$key","upload"]"#);
    let lower = operator_policy(r#"["eq","$key","upload"]"#);
    for (policy, signed) in [(&mixed, &lower), (&lower, &mixed)] {
        let signature = signed_policy(signed);
        let (status, response, stored) = post(true, &fields(policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert!(response.contains("<Code>SignatureDoesNotMatch</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn mixed_case_operators_remain_opt_in_for_generic_forms() {
    for condition in [
        r#"["Eq","$key","upload"]"#,
        r#"["Starts-With","$key","up"]"#,
        r#"["Content-Length-Range",1,16]"#,
    ] {
        let policy = operator_policy(condition);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post_with_credentials(
            true,
            &fields(&policy, &signature),
            "hello",
            Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials"),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response.contains("<Code>MalformedPOSTRequest</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

// JSON string contents permit the explicit control-character escapes used by this fixture.
fn expiration_policy(expiration: &str) -> String {
    encode_policy_document(&format!(
        r#"{{"expiration":"{expiration}","conditions":[{{"bucket":"example-bucket"}},{{"key":"upload"}}]}}"#
    ))
}

#[tokio::test]
async fn legacy_expiration_spellings_store_the_exact_file() {
    for expiration in [
        "2026-01-02t05:04:05+01:00",
        "2026-01-02T02:04:05-02:00",
        "2026-01-02T04:04:05.123456789012Z",
        "2030-01-31T23:59:60Z",
        "2030-07-01T00:59:60+01:00",
    ] {
        let policy = expiration_policy(expiration);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{expiration}: {response}");
        assert_eq!(stored, Some(("upload".to_owned(), b"hello".to_vec())));
    }
}

#[tokio::test]
async fn legacy_expiration_offsets_cannot_extend_an_expired_policy() {
    for expiration in [
        "2026-01-02T04:04:05+01:00",
        "2026-01-02T02:04:04-01:00",
        "2026-01-02T03:04:05.9Z",
        "2016-12-31T23:59:60Z",
    ] {
        let policy = expiration_policy(expiration);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{expiration}: {response}");
        assert!(response.contains("<Code>AccessDenied</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn legacy_expiration_malformed_fields_cannot_store_an_object() {
    for expiration in [
        "2026-01-02T04:04:60Z",
        "2030-01-30T23:59:60Z",
        "2030-06-30T23:59:60+01:00",
        "2026-01-02T04:04:05+24:00",
        "2026-01-02T04:04:05.Z",
        "2026-01-02  04:04:05Z",
        "2026-01-02\u{a0}04:04:05Z",
        // A separator other than the `T` designator is malformed, as AWS reads it, where legacy
        // RustFS accepts any single ASCII byte (rustfs/gateway#1444).
        "2026-01-02 04:04:05Z",
        "2026-01-02 04:04:05+01:00",
        "2026-01-02_04:04:05Z",
        r"2026-01-02\u000004:04:05Z",
    ] {
        let policy = expiration_policy(expiration);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{expiration:?}: {response}");
        assert!(response.contains("<Code>InvalidPolicyDocument</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn legacy_expiration_never_bypasses_signature_verification() {
    let signature = signed_policy(&expiration_policy("2026-01-02T04:04:05Z"));
    for expiration in ["2026-01-02 04:04:05Z", "2026-01-02T04:04:05+24:00", "2026-01-02 03:04:04Z"] {
        let policy = expiration_policy(expiration);
        let (status, response, stored) = post(true, &fields(&policy, &signature), "hello").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
        assert!(response.contains("<Code>SignatureDoesNotMatch</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

#[tokio::test]
async fn legacy_expiration_is_not_enabled_for_generic_forms() {
    for expiration in [
        "2026-01-02 04:04:05Z",
        "2026-01-02T04:04:05+00:00",
        "2026-01-02T04:04:05.123456789012Z",
    ] {
        let policy = expiration_policy(expiration);
        let signature = signed_policy(&policy);
        let (status, response, stored) = post_with_credentials(
            true,
            &fields(&policy, &signature),
            "hello",
            Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials"),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert!(response.contains("<Code>MalformedPOSTRequest</Code>"), "{response}");
        assert_eq!(stored, None);
    }
}

/// A policy naming the bucket and the key, and nothing else.
const COVERAGE: &[u8; 97] =
    br#"{"expiration":"2026-01-02T04:04:05Z","conditions":[{"bucket":"example-bucket"},{"key":"upload"}]}"#;

/// The bucket the coverage fixture names, over cleartext and over TLS (see `post_at_uri`).
const CLEARTEXT: &str = "http://host.invalid/example-bucket";
const OVER_TLS: &str = "https://host.invalid/example-bucket";

/// Posts the coverage fixture's form with `extra` appended to `uri`, under the RustFS profile's
/// form grammar when `legacy_forms`.
async fn post_coverage(
    extra: &[(&str, &str)],
    credentials: Credentials,
    legacy_forms: bool,
    uri: &str,
) -> (StatusCode, String, Option<(String, Vec<u8>)>) {
    let policy = encode_base64_exact(COVERAGE);
    let signature = signed_policy(&policy);
    let mut form = fields(&policy, &signature);
    form.extend_from_slice(extra);
    post_at_uri(true, &form, "hello", credentials, legacy_forms, uri, false).await
}

/// Positive and negative — under the RustFS profile a SigV2 form is held to legacy RustFS's policy
/// coverage (rustfs/gateway#1185): a `submit` field and an `x-ignore-*` field need no condition and
/// the upload is stored; an unlisted metadata field or session token is refused `403 AccessDenied`
/// and nothing is stored. An unlisted SSE-C trio needs no condition either, and since the profile
/// carries it (rustfs/gateway#1167) the customer-key gate judges it: over TLS the upload is stored,
/// over cleartext it is refused `400 InvalidRequest` before anything is stored. The gateway's own
/// grammar keeps its own coverage: an unlisted `submit` is refused there.
#[tokio::test]
async fn a_legacy_sigv2_form_is_held_to_legacy_policy_coverage() {
    let credentials = || Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials");
    for extra in [("submit", "Upload"), ("x-ignore-note", "n")] {
        let (status, response, stored) = post_coverage(&[extra], credentials(), true, CLEARTEXT).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{extra:?}: {response}");
        assert_eq!(stored, Some(("upload".to_owned(), b"hello".to_vec())), "{extra:?}");
    }
    for (extra, credentials) in [
        (("x-amz-meta-color", "red"), credentials()),
        (("x-amz-security-token", "session-token"), temporary_credentials()),
    ] {
        let (status, response, stored) = post_coverage(&[extra], credentials, true, CLEARTEXT).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{extra:?}: {response}");
        assert!(response.contains("<Code>AccessDenied</Code>"), "{response}");
        assert_eq!(stored, None, "{extra:?}");
    }
    // A 32-byte key and its MD5, computed independently with Python's `hashlib`.
    let trio = [
        ("x-amz-server-side-encryption-customer-algorithm", "AES256"),
        (
            "x-amz-server-side-encryption-customer-key",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        ),
        ("x-amz-server-side-encryption-customer-key-md5", "tP/LI3N87DFaSk0aoqYgzg=="),
    ];
    let (status, response, stored) = post_coverage(&trio, credentials(), true, OVER_TLS).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{response}");
    assert_eq!(stored, Some(("upload".to_owned(), b"hello".to_vec())));
    let (status, response, stored) = post_coverage(&trio, credentials(), true, CLEARTEXT).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
    assert!(response.contains("<Code>InvalidRequest</Code>"), "{response}");
    assert_eq!(stored, None);
    let (status, response, stored) = post_coverage(&[("submit", "Upload")], credentials(), false, CLEARTEXT).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
    assert_eq!(stored, None);
}
