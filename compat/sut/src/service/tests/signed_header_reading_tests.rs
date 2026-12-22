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

//! Header and query signatures require an ordered, unique list of lowercase signed header names.
//!
//! The parent service fixture supplies the requests and backend (rustfs/backlog#2684).
//! These are end-to-end checks of the RustFS profile. The core suites cover other profiles.

use super::hand_signer::HandSigned;
use super::*;

/// The three headers a request sends, named in uppercase.
const UPPERCASE: &str = "HOST;X-AMZ-CONTENT-SHA256;X-AMZ-DATE";
/// The same three out of order.
const UNSORTED: &str = "x-amz-date;host;x-amz-content-sha256";
/// The same three with `host` named twice in a row.
const REPEATED: &str = "host;host;x-amz-content-sha256;x-amz-date";

/// Legacy RustFS's sentence for an `x-amz-*` header a signature leaves out.
const UNSIGNED: &str = "There were headers present in the request which were not signed";

async fn with_object(root: &TestRoot) -> S3Service {
    let (_backend, service) = assembled(&two_identity_options(root, &[]));
    let created = exchange(&service, as_main(http::Method::PUT, "/listing", Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    let stored = exchange(&service, as_main(http::Method::PUT, "/listing/k", Bytes::from_static(b"stored"))).await;
    assert_eq!(stored.status(), 200, "{}", body_of(&stored));
    service
}

fn get() -> HandSigned {
    HandSigned::new(http::Method::GET, "/listing/k", Bytes::new())
}

fn put(path: &'static str) -> HandSigned {
    HandSigned::new(http::Method::PUT, path, Bytes::from_static(b"replaced"))
}

fn refused(answer: &WireResponse, status: u16, code: &str, sentence: Option<&str>) {
    let body = body_of(answer);
    assert_eq!(answer.status(), status, "{body}");
    assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
    if let Some(sentence) = sentence {
        assert!(body.contains(&format!("<Message>{sentence}</Message>")), "{body}");
    }
}

async fn read(service: &S3Service, path: &str) -> (u16, String) {
    let answer = exchange(service, as_main(http::Method::GET, path, Bytes::new())).await;
    (answer.status().as_u16(), body_of(&answer))
}

/// Reordering at signing time cannot make a malformed wire list valid.
#[tokio::test]
async fn signed_headers_must_be_lowercase_sorted_and_unique() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for list in [UPPERCASE, UNSORTED, REPEATED] {
        for request in [
            get().presenting(list).canonicalising_verbatim().request(),
            get().presenting(list).request(),
        ] {
            refused(&exchange(&service, request).await, 400, "AuthorizationHeaderMalformed", None);
        }
    }
    let signed_meta = exchange(&service, get().sending("x-amz-meta-note", "kept", true).request()).await;
    assert_eq!(signed_meta.status(), 200, "{}", body_of(&signed_meta));
    for request in [
        put("/listing/upper")
            .presenting(UPPERCASE)
            .canonicalising_verbatim()
            .request(),
        put("/listing/absent").presenting(UPPERCASE).request(),
    ] {
        refused(&exchange(&service, request).await, 400, "AuthorizationHeaderMalformed", None);
    }
    for path in ["/listing/upper", "/listing/absent"] {
        assert_eq!(read(&service, path).await.0, 404);
    }
}

#[tokio::test]
async fn a_missing_signed_header_is_not_echoed() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for (list, status, code) in [
        ("host;x-amz-content-sha256;x-amz-date;x-amz-meta-gone", 403, "SignatureDoesNotMatch"),
        (
            "HOST;X-AMZ-CONTENT-SHA256;X-AMZ-DATE;X-Amz-Meta-Gone",
            400,
            "AuthorizationHeaderMalformed",
        ),
    ] {
        let answer = exchange(&service, get().presenting(list).canonicalising_verbatim().request()).await;
        refused(&answer, status, code, None);
        assert!(!body_of(&answer).to_ascii_lowercase().contains("x-amz-meta-gone"));
    }
}

/// Negative — an `x-amz-*` header the signature leaves out is `403 AccessDenied` with legacy
/// RustFS's sentence, header-signed and presigned, and a write carrying one stores nothing.
#[tokio::test]
async fn n_an_unsigned_amz_header_is_access_denied() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    // `x-amz-cf-id` is not here: the profile serves it unsigned (rustfs/backlog#2684), below.
    for (name, value) in [("x-amz-meta-note", "unsigned"), ("x-amz-cf-id-2", "cdn"), ("x-amz-cf", "cdn")] {
        let header = exchange(&service, get().sending(name, value, false).request()).await;
        refused(&header, 403, "AccessDenied", Some(UNSIGNED));
        let presigned = exchange(&service, get().sending(name, value, false).presigned()).await;
        refused(&presigned, 403, "AccessDenied", Some(UNSIGNED));
    }
    let payload_hash = get().sending("x-amz-content-sha256", "UNSIGNED-PAYLOAD", false);
    refused(&exchange(&service, payload_hash.presigned()).await, 403, "AccessDenied", Some(UNSIGNED));
    for path in ["/listing/absent", "/listing/k"] {
        let header = exchange(&service, put(path).sending("x-amz-meta-note", "unsigned", false).request()).await;
        refused(&header, 403, "AccessDenied", Some(UNSIGNED));
        let presigned = exchange(&service, put(path).sending("x-amz-meta-note", "unsigned", false).presigned()).await;
        refused(&presigned, 403, "AccessDenied", Some(UNSIGNED));
    }
    assert_eq!(read(&service, "/listing/absent").await.0, 404);
    assert_eq!(read(&service, "/listing/k").await, (200, "stored".to_owned()));
}

/// Positive — CloudFront adds `x-amz-cf-id` after the client signed, and legacy RustFS serves the
/// request, header-signed and presigned (rustfs/backlog#2684); a write carrying it is stored.
#[tokio::test]
async fn an_unsigned_cloudfront_id_is_served_by_the_profile() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for request in [
        get().sending("x-amz-cf-id", "cdn", false).request(),
        get().sending("x-amz-cf-id", "cdn", false).presigned(),
    ] {
        let answer = exchange(&service, request).await;
        assert_eq!((answer.status().as_u16(), body_of(&answer).as_str()), (200, "stored"));
    }
    let stored = exchange(&service, put("/listing/cf").sending("x-amz-cf-id", "cdn", false).request()).await;
    assert_eq!(stored.status(), 200, "{}", body_of(&stored));
    assert_eq!(read(&service, "/listing/cf").await, (200, "replaced".to_owned()));
}

/// Positive — AWS covers the payload declaration through HashedPayload, so the RustFS profile
/// accepts a valid header signature that leaves it out of SignedHeaders (`rd-loc-0010`).
#[tokio::test]
async fn a_payload_hash_outside_signed_headers_reads_the_stored_object() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    let answer = exchange(&service, get().leaving_unsigned(&["x-amz-content-sha256"]).request()).await;
    assert_eq!(answer.status(), 200, "{}", body_of(&answer));
    assert_eq!(body_of(&answer), "stored");
}
