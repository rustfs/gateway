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

//! Bounded RustFS-profile POST form policy binding before authorization and handler dispatch.
//!
//! Responsible for: proving a form for another bucket is refused without invoking either stage.
//! NOT responsible for: legacy form grammar refusal codes (`aws_policy_errors`).
//! Upstream: the parent SigV2 browser form suite. Downstream: nothing.

use super::*;

/// Negative — a bounded RustFS-profile form posted to a different bucket than its policy binds is
/// refused before route authorization or the `PostObject` handler runs.
#[tokio::test]
async fn n_a_profile_form_posted_to_another_bucket_is_refused_before_authorization_and_handler() {
    let backend = Arc::new(Backend::default());
    let authenticated = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&authenticated);
    let credentials =
        Arc::new(StaticCredentials::new().with(Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials")));
    let authenticator =
        Arc::new(SigV4Authenticator::new(credentials, RegionSet::new(["us-east-1"]).expect("region")).rustfs_profile());
    let service = crate::support::wired_at_signed_time()
        .rustfs_profile()
        .authenticator(authenticator)
        .register::<PostObject, _>(Arc::clone(&backend))
        .authorizer(allow_when(move |request| {
            seen.lock().expect("observation lock").push(request.identity.is_some());
            true
        }))
        .build()
        .expect("complete profile service");
    let policy = encode_base64_exact(POLICY);
    let signature = signed_policy(&policy);
    let mut body = String::new();
    for (name, value) in fields(&policy, &signature) {
        body.push_str(&format!(
            "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ));
    }
    body.push_str(&format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"upload\"\r\n\r\nhello\r\n--{BOUNDARY}--\r\n"
    ));
    let request = Request::builder()
        .method("POST")
        .uri("http://host.invalid/other-bucket")
        .header("host", "host.invalid")
        .header("content-type", format!("multipart/form-data; boundary={BOUNDARY}"))
        .header("content-length", body.len())
        .body(Bytes::from(body))
        .expect("valid request");
    let response = service.call_bytes(request).await;
    let status = response.status();
    let refusal = String::from_utf8(
        response
            .into_body()
            .collect()
            .await
            .expect("response body")
            .to_bytes()
            .to_vec(),
    )
    .expect("UTF-8 response");
    assert_eq!(status, StatusCode::FORBIDDEN, "{refusal}");
    assert!(refusal.contains("<Code>AccessDenied</Code>"), "{refusal}");
    assert_eq!(backend.stored.lock().expect("observation lock").clone(), None);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0, "the PostObject handler must not be invoked");
    assert!(
        authenticated.lock().expect("observation lock").is_empty(),
        "route authorization must not run"
    );
}
