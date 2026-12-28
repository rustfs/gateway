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

//! An empty file is a valid upload. Form fields control the stored metadata and redirect.
//!
//! The parent service fixture supplies the requests and backend (rustfs/backlog#2684).
//! These are end-to-end checks of the RustFS profile. The core suites cover other profiles.

use super::*;

use rustfs_gateway::sig::SigV2Signer;

const BUCKET: &str = "uploads";
const PUBLIC_WRITE: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:PutObject","Resource":"arn:aws:s3:::uploads/*"}]}"#;
const BOUNDARY: &str = "----RustFSFormFile";

async fn public_bucket() -> (TestRoot, S3Service) {
    let root = TestRoot::new();
    let options = two_identity_options(&root, &[]);
    let (_backend, service) = assembled(&options);
    let created = exchange(&service, as_main(http::Method::PUT, &format!("/{BUCKET}"), Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    let policy = exchange(
        &service,
        put_config_as_main(&format!("/{BUCKET}?policy"), Bytes::from_static(PUBLIC_WRITE.as_bytes())),
    )
    .await;
    assert!(policy.status().is_success(), "{}", body_of(&policy));
    (root, service)
}

/// The body of an anonymous form storing `content` under `key`, with `fields` before the file.
fn form(key: &str, fields: &[(&str, &str)], content: &str) -> String {
    let mut body = String::new();
    for (name, value) in [("key", key)].iter().chain(fields) {
        body.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str(&format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\n{content}\r\n--{BOUNDARY}--\r\n"
    ));
    body
}

/// Posts `body` to `target`, with `Content-Length` when `declared`, and `headers` besides.
async fn post(service: &S3Service, target: &str, body: String, declared: bool, headers: &[(&str, &str)]) -> WireResponse {
    let mut request = http::Request::builder()
        .method(http::Method::POST)
        .uri(target)
        .header(http::header::HOST, "s3.example.com")
        .header(http::header::CONTENT_TYPE, format!("multipart/form-data; boundary={BOUNDARY}"));
    if declared {
        request = request.header(http::header::CONTENT_LENGTH, body.len());
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    exchange(service, request.body(Bytes::from(body)).expect("a valid form request")).await
}

async fn get(service: &S3Service, target: &str) -> WireResponse {
    exchange(service, as_main(http::Method::GET, target, Bytes::new())).await
}

fn header<'a>(response: &'a WireResponse, name: &str) -> Option<&'a str> {
    response
        .headers()
        .iter()
        .find_map(|(header, value)| (header.as_str() == name).then(|| value.to_str().ok()).flatten())
}

// ── an empty file ────────────────────────────────────────────────────────────────────────────

/// Both framing modes publish an empty object when the policy allows it.
#[tokio::test]
async fn an_empty_file_is_readable() {
    let (_root, service) = public_bucket().await;
    for declared in [true, false] {
        let key = if declared { "known" } else { "chunked" };
        let posted = post(&service, &format!("/{BUCKET}"), form(key, &[], ""), declared, &[]).await;
        assert_eq!(posted.status(), 204, "declared {declared}: {}", body_of(&posted));
        let read = get(&service, &format!("/{BUCKET}/{key}")).await;
        assert_eq!(read.status(), 200);
        assert!(read.body().is_empty());
    }
}

#[tokio::test]
async fn an_empty_file_replaces_the_stored_object() {
    let (_root, service) = public_bucket().await;
    for content in ["original", ""] {
        let written = post(&service, &format!("/{BUCKET}"), form("kept", &[], content), true, &[]).await;
        assert_eq!(written.status(), 204, "{}", body_of(&written));
        let read = get(&service, &format!("/{BUCKET}/kept")).await;
        assert_eq!(read.status(), 200);
        assert_eq!(read.body().as_ref(), content.as_bytes());
    }
}

/// Positive — the control: a one-byte file is stored.
#[tokio::test]
async fn a_one_byte_file_is_stored() {
    let (_root, service) = public_bucket().await;
    let posted = post(&service, &format!("/{BUCKET}"), form("one", &[], "x"), true, &[]).await;
    assert_eq!(posted.status(), 204, "{}", body_of(&posted));
    assert_eq!(get(&service, &format!("/{BUCKET}/one")).await.body().as_ref(), b"x");
}

// ── what the request itself cannot change ────────────────────────────────────────────────────

/// Negative — `?versionId=` naming a stored version never overwrites it: the form is stored as a
/// new version and the named one still holds its bytes.
#[tokio::test]
async fn n_a_version_id_on_the_request_never_overwrites_that_version() {
    let (_root, service) = public_bucket().await;
    let versioning = exchange(
        &service,
        put_config_as_main(
            &format!("/{BUCKET}?versioning"),
            Bytes::from_static(b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        ),
    )
    .await;
    assert_eq!(versioning.status(), 200, "{}", body_of(&versioning));
    let first = post(&service, &format!("/{BUCKET}"), form("doc", &[], "first"), true, &[]).await;
    assert_eq!(first.status(), 204, "{}", body_of(&first));
    let listed = versions(&service).await;
    let [named] = listed.as_slice() else {
        panic!("one version after one upload: {listed:?}");
    };
    let named = named.clone();

    let second = post(&service, &format!("/{BUCKET}?versionId={named}"), form("doc", &[], "second"), true, &[]).await;
    assert_eq!(second.status(), 204, "{}", body_of(&second));
    let listed = versions(&service).await;
    assert_eq!(listed.len(), 2, "the upload replaced a version instead of adding one: {listed:?}");
    assert!(listed.contains(&named), "the named version is gone: {listed:?}");

    let kept = get(&service, &format!("/{BUCKET}/doc?versionId={named}")).await;
    assert_eq!(kept.status(), 200);
    assert_eq!(kept.body().as_ref(), b"first", "the named version was overwritten");
    assert_eq!(get(&service, &format!("/{BUCKET}/doc")).await.body().as_ref(), b"second");
}

/// Every version id stored under `doc`, as `ListObjectVersions` reports them.
async fn versions(service: &S3Service) -> Vec<String> {
    let listed = get(service, &format!("/{BUCKET}?versions&prefix=doc")).await;
    assert_eq!(listed.status(), 200, "{}", body_of(&listed));
    body_of(&listed)
        .split("<VersionId>")
        .skip(1)
        .filter_map(|rest| rest.split_once("</VersionId>").map(|(id, _)| id.to_owned()))
        .collect()
}

/// Negative — the request's own headers neither override a form field nor add a member the form
/// did not set: the stored object carries the form's `Cache-Control`, no header metadata, no
/// header tags and no header storage class.
#[tokio::test]
async fn n_the_requests_own_headers_never_change_what_the_form_stores() {
    let (_root, service) = public_bucket().await;
    let posted = post(
        &service,
        &format!("/{BUCKET}"),
        form("page", &[("Cache-Control", "max-age=60")], "body"),
        true,
        &[
            ("cache-control", "no-cache"),
            ("x-amz-meta-from-header", "1"),
            ("x-amz-tagging", "from=header"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ],
    )
    .await;
    assert_eq!(posted.status(), 204, "{}", body_of(&posted));
    let read = get(&service, &format!("/{BUCKET}/page")).await;
    assert_eq!(read.status(), 200);
    assert_eq!(header(&read, "cache-control"), Some("max-age=60"));
    assert_eq!(header(&read, "x-amz-meta-from-header"), None);
    assert_eq!(header(&read, "x-amz-storage-class"), None);
    let tagging = get(&service, &format!("/{BUCKET}/page?tagging")).await;
    assert_eq!(tagging.status(), 200, "{}", body_of(&tagging));
    assert!(!body_of(&tagging).contains("<Key>from</Key>"), "{}", body_of(&tagging));
}

// ── the `redirect` field ─────────────────────────────────────────────────────────────────────

/// Positive — without `success_action_redirect`, the `redirect` field redirects to the stored
/// object as legacy RustFS's POST decoding reads it, and the object is stored.
#[tokio::test]
async fn a_redirect_field_redirects_to_the_stored_object() {
    let (_root, service) = public_bucket().await;
    let posted = post(
        &service,
        &format!("/{BUCKET}"),
        form("routed", &[("redirect", "https://client.example/done")], "routed body"),
        true,
        &[],
    )
    .await;
    assert_eq!(posted.status(), 303, "{}", body_of(&posted));
    let location = header(&posted, "location").expect("a Location");
    assert!(
        location.starts_with("https://client.example/done?bucket=uploads&key=routed&etag="),
        "{location}"
    );
    assert_eq!(get(&service, &format!("/{BUCKET}/routed")).await.body().as_ref(), b"routed body");
}

/// Negative — a `redirect` that is not an absolute URL is refused before storage.
#[tokio::test]
async fn n_an_unparseable_redirect_field_stores_nothing() {
    let (_root, service) = public_bucket().await;
    let posted = post(
        &service,
        &format!("/{BUCKET}"),
        form("unrouted", &[("redirect", "://nowhere")], "x"),
        true,
        &[],
    )
    .await;
    assert_eq!(posted.status(), 400, "{}", body_of(&posted));
    assert!(body_of(&posted).contains("<Code>MalformedPOSTRequest</Code>"), "{}", body_of(&posted));
    assert_eq!(get(&service, &format!("/{BUCKET}/unrouted")).await.status(), 404);
}

/// Base64 for a policy document in the signed-form fixtures.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let word = chunk
            .iter()
            .enumerate()
            .fold(0u32, |word, (at, byte)| word | u32::from(*byte) << (16 - 8 * at));
        for at in 0..4 {
            if at <= chunk.len() {
                out.push(char::from(ALPHABET[(word >> (18 - 6 * at) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The encoded policy and its SigV2 signature for the throwaway main credential.
fn signed_policy(document: &str) -> (String, String) {
    let encoded = base64(document.as_bytes());
    let signature = SigV2Signer::new(MAIN_KEY, MAIN_SECRET.as_bytes())
        .expect("valid throwaway credentials")
        .post_policy_signature(&encoded);
    (encoded, signature)
}

/// A form with `fields` followed by a file part carrying `filename` and `content`.
fn signed_form(fields: &[(&str, &str)], filename: &str, content: &str) -> String {
    let mut body = String::new();
    for (name, value) in fields {
        body.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str(&format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\r\n{content}\r\n--{BOUNDARY}--\r\n"
    ));
    body
}

async fn private_bucket(service: &S3Service, bucket: &str) {
    let made = exchange(service, as_main(http::Method::PUT, &format!("/{bucket}"), Bytes::new())).await;
    assert_eq!(made.status(), 200, "{}", body_of(&made));
}

/// Mixed-case SigV2 condition operators and fields, as Ceph s3-tests sends them, store the file.
#[tokio::test]
async fn mixed_case_sigv2_policy_conditions_and_fields_store_the_file() {
    let root = TestRoot::new();
    let (_backend, service) = assembled(&two_identity_options(&root, &[]));
    private_bucket(&service, "forms").await;
    let document = r#"{"expiration":"2099-01-01T00:00:00Z","conditions":[{"bUcKeT":"forms"},["StArTs-WiTh","$KeY","foo"],{"AcL":"private"},["StArTs-WiTh","$CoNtEnT-TyPe","text/plain"],["content-length-range",0,1024]]}"#;
    let (policy, signature) = signed_policy(document);
    let body = signed_form(
        &[
            ("kEy", "foo.txt"),
            ("AWSAccessKeyId", MAIN_KEY),
            ("aCl", "private"),
            ("signature", &signature),
            ("pOLICy", &policy),
            ("Content-Type", "text/plain"),
        ],
        "foo.txt",
        "bar",
    );
    let response = post(&service, "/forms", body, true, &[]).await;
    assert_eq!(response.status(), 204, "{}", body_of(&response));
    let read = exchange(&service, as_main(http::Method::GET, "/forms/foo.txt", Bytes::new())).await;
    assert_eq!(read.status(), 200);
    assert_eq!(read.body().as_ref(), b"bar");
}

/// Parse-time SigV2 policy refusals under the bounded RustFS form use the same contract as its
/// file-time policy refusals: a malformed expiration is `400 InvalidPolicyDocument`, and a failed
/// condition is `403 AccessDenied` "Invalid according to Policy".
#[tokio::test]
async fn n_bounded_sigv2_policy_parse_refusals_match_the_rustfs_profile_contract() {
    let root = TestRoot::new();
    let (_backend, service) = assembled(&two_identity_options(&root, &[]));
    private_bucket(&service, "forms").await;
    let post_signed = |document: &str| {
        let (policy, signature) = signed_policy(document);
        signed_form(
            &[
                ("key", "foo.txt"),
                ("AWSAccessKeyId", MAIN_KEY),
                ("signature", &signature),
                ("policy", &policy),
            ],
            "foo.txt",
            "bar",
        )
    };
    let malformed = r#"{"expiration":"2099-01-01 00:00:00Z","conditions":[{"bucket":"forms"},{"key":"foo.txt"}]}"#;
    let response = post(&service, "/forms", post_signed(malformed), true, &[]).await;
    assert_eq!(response.status(), 400, "{}", body_of(&response));
    assert!(
        body_of(&response).contains("<Code>InvalidPolicyDocument</Code>"),
        "{}",
        body_of(&response)
    );

    let failed_condition = r#"{"expiration":"2099-01-01T00:00:00Z","conditions":[{"bucket":"forms"},{"key":"other.txt"}]}"#;
    let response = post(&service, "/forms", post_signed(failed_condition), true, &[]).await;
    assert_eq!(response.status(), 403, "{}", body_of(&response));
    let refused = body_of(&response);
    assert!(refused.contains("<Code>AccessDenied</Code>"), "{refused}");
    assert!(refused.contains("Invalid according to Policy: Policy Condition failed"), "{refused}");
    let read = exchange(&service, as_main(http::Method::GET, "/forms/foo.txt", Bytes::new())).await;
    assert_eq!(read.status(), 404);
}

/// A SigV2 form carrying an access key but no signature is `400 InvalidArgument`, as AWS answers.
#[tokio::test]
async fn n_a_sigv2_post_form_without_its_signature_is_invalid_argument() {
    let root = TestRoot::new();
    let (_backend, service) = assembled(&two_identity_options(&root, &[]));
    private_bucket(&service, "forms").await;
    let document = r#"{"expiration":"2099-01-01T00:00:00Z","conditions":[{"bucket":"forms"},{"key":"foo.txt"}]}"#;
    let (policy, _) = signed_policy(document);
    let body = signed_form(&[("key", "foo.txt"), ("AWSAccessKeyId", MAIN_KEY), ("policy", &policy)], "foo.txt", "bar");
    let response = post(&service, "/forms", body, true, &[]).await;
    assert_eq!(response.status(), 400, "{}", body_of(&response));
    assert!(body_of(&response).contains("<Code>InvalidArgument</Code>"), "{}", body_of(&response));
    let read = exchange(&service, as_main(http::Method::GET, "/forms/foo.txt", Bytes::new())).await;
    assert_eq!(read.status(), 404);
}

/// A policy signed for one bucket and posted to another is `403 AccessDenied`; its own bucket stores it.
#[tokio::test]
async fn n_a_sigv2_form_posted_to_another_bucket_is_access_denied() {
    let root = TestRoot::new();
    let (_backend, service) = assembled(&two_identity_options(&root, &[]));
    private_bucket(&service, "forms").await;
    private_bucket(&service, "other").await;
    let document = r#"{"expiration":"2099-01-01T00:00:00Z","conditions":[{"bucket":"forms"},["starts-with","$key","foo"],["content-length-range",0,1024]]}"#;
    let (policy, signature) = signed_policy(document);
    let body = || {
        signed_form(
            &[
                ("key", "${filename}"),
                ("bucket", "forms"),
                ("AWSAccessKeyId", MAIN_KEY),
                ("signature", &signature),
                ("policy", &policy),
            ],
            "foo.txt",
            "bar",
        )
    };
    let refused = post(&service, "/other", body(), true, &[]).await;
    assert_eq!(refused.status(), 403, "{}", body_of(&refused));
    assert!(body_of(&refused).contains("<Code>AccessDenied</Code>"), "{}", body_of(&refused));
    assert_eq!(
        exchange(&service, as_main(http::Method::GET, "/other/foo.txt", Bytes::new()))
            .await
            .status(),
        404
    );

    let stored = post(&service, "/forms", body(), true, &[]).await;
    assert_eq!(stored.status(), 204, "{}", body_of(&stored));
    let read = exchange(&service, as_main(http::Method::GET, "/forms/foo.txt", Bytes::new())).await;
    assert_eq!(read.status(), 200);
    assert_eq!(read.body().as_ref(), b"bar");
}
