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

//! Scope dates and region syntax are checked consistently across header, query and form authentication.
//!
//! The parent service fixture supplies the requests and backend (rustfs/backlog#2684).
//! These are end-to-end checks of the RustFS profile. The core suites cover other profiles.

use super::hand_signer::HandSigned;
use super::*;

/// The regions legacy RustFS reads and refuses that the gateway cannot read: a space and a comma
/// (the `Authorization` header's own separators), a tab, a DEL and a non-ASCII letter.
const UNREADABLE: [&str; 5] = ["us east", "us,east", "us\teast", "us\u{7f}east", "us-\u{e9}ast"];

async fn with_object(root: &TestRoot) -> S3Service {
    let (_backend, service) = assembled(&two_identity_options(root, &[]));
    let created = exchange(&service, as_main(http::Method::PUT, "/scopes", Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    let stored = exchange(&service, as_main(http::Method::PUT, "/scopes/k", Bytes::from_static(b"stored"))).await;
    assert_eq!(stored.status(), 200, "{}", body_of(&stored));
    service
}

fn get() -> HandSigned {
    HandSigned::new(http::Method::GET, "/scopes/k", Bytes::new())
}

fn put(path: &'static str) -> HandSigned {
    HandSigned::new(http::Method::PUT, path, Bytes::from_static(b"replaced"))
}

fn form() -> HandSigned {
    HandSigned::new(http::Method::POST, "/scopes", Bytes::new())
}

/// Whether a header value or a form field can carry `region`: the `http` crate refuses a DEL in a
/// header value, and the form reader refuses one in a field value under both grammars (it fails
/// closed on control bytes, an open item on rustfs/backlog#1677), so only a presigned URL sends it.
fn fits_a_field(region: &str) -> bool {
    !region.contains('\u{7f}')
}

fn invalid_scope(answer: &WireResponse, query: bool) {
    let body = body_of(answer);
    let code = if query {
        "AuthorizationQueryParametersError"
    } else {
        "AuthorizationHeaderMalformed"
    };
    assert_eq!(answer.status(), 400, "{body}");
    assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
    assert!(!body.contains("<Region>"), "{body}");
}

fn refused(answer: &WireResponse, status: u16, code: &str, sentence: &str) {
    let body = body_of(answer);
    assert_eq!(answer.status(), status, "{sentence}: {body}");
    assert!(body.contains(&format!("<Code>{code}</Code>")), "{sentence}: {body}");
    assert!(body.contains(&format!("<Message>{sentence}</Message>")), "{sentence}: {body}");
}

/// Positive — the controls: a scope legacy RustFS reads, dated the signed day, in the configured
/// region or another region of its grammar, is served on each surface.
#[tokio::test]
async fn a_scope_legacy_rustfs_reads_is_still_served() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for region in ["us-east-1", "rustfs-local-2"] {
        for request in [get().in_region(region).request(), get().in_region(region).presigned()] {
            let answer = exchange(&service, request).await;
            assert_eq!((answer.status().as_u16(), body_of(&answer).as_str()), (200, "stored"), "{region}");
        }
        let posted = exchange(&service, form().in_region(region).posted("posted", "form body")).await;
        assert_eq!(posted.status(), 204, "{region}: {}", body_of(&posted));
    }
    let read = exchange(&service, as_main(http::Method::GET, "/scopes/posted", Bytes::new())).await;
    assert_eq!((read.status().as_u16(), body_of(&read).as_str()), (200, "form body"));
}

/// Negative — a scope dated other than the signed day is `403 SignatureDoesNotMatch` "credential
/// scope date does not match x-amz-date" on each surface, before the key is looked up and before
/// the service is judged, as legacy RustFS answers it.
#[tokio::test]
async fn n_a_scope_date_other_than_the_signed_day_is_answered_as_legacy_rustfs_answers_it() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    let sentence = "credential scope date does not match x-amz-date";
    for signer in [
        get().scoped_to_day("20200101"),
        get().scoped_to_day("20200101").under_an_unknown_key(),
    ] {
        refused(&exchange(&service, signer.request()).await, 403, "SignatureDoesNotMatch", sentence);
        refused(&exchange(&service, signer.presigned()).await, 403, "SignatureDoesNotMatch", sentence);
    }
    let foreign_service = get().scoped_to_day("20200101").in_service("foo");
    refused(
        &exchange(&service, foreign_service.presigned()).await,
        403,
        "SignatureDoesNotMatch",
        sentence,
    );
    for signer in [
        form().scoped_to_day("20200101"),
        form().scoped_to_day("20200101").under_an_unknown_key(),
        form().scoped_to_day("20200101").in_service("foo"),
    ] {
        refused(
            &exchange(&service, signer.posted("dated", "form body")).await,
            403,
            "SignatureDoesNotMatch",
            sentence,
        );
    }
}

/// Malformed regions must fail consistently for valid signatures, incorrect signatures and unknown identities.
#[tokio::test]
async fn invalid_regions_are_refused_before_credential_resolution() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for region in UNREADABLE.into_iter().chain(["US-EAST-1"]) {
        for signer in [
            get().in_region(region),
            get().in_region(region).forged(),
            get().in_region(region).under_an_unknown_key(),
        ] {
            if fits_a_field(region) {
                invalid_scope(&exchange(&service, signer.request()).await, false);
            }
            invalid_scope(&exchange(&service, signer.presigned()).await, true);
        }
        if fits_a_field(region) {
            for signer in [
                form().in_region(region),
                form().in_region(region).forged(),
                form().in_region(region).under_an_unknown_key(),
            ] {
                invalid_scope(&exchange(&service, signer.posted("regioned", "form body")).await, false);
            }
        }
    }
    let absent = exchange(&service, as_main(http::Method::GET, "/scopes/regioned", Bytes::new())).await;
    assert_eq!(absent.status(), 404);
}

/// Negative — a refused scope stores nothing: a new key stays absent and an overwrite leaves the
/// stored bytes, header-signed, presigned and posted.
#[tokio::test]
async fn n_a_refused_scope_stores_nothing() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for path in ["/scopes/absent", "/scopes/k"] {
        for signer in [
            put(path).in_region("us east"),
            put(path).in_region("US-EAST-1"),
            put(path).scoped_to_day("20200101"),
        ] {
            let header = exchange(&service, signer.request()).await;
            assert!(matches!(header.status().as_u16(), 400 | 403), "{}", body_of(&header));
            let presigned = exchange(&service, signer.presigned()).await;
            assert!(matches!(presigned.status().as_u16(), 400 | 403), "{}", body_of(&presigned));
        }
    }
    for signer in [
        form().in_region("us\teast"),
        form().in_region("US-EAST-1"),
        form().scoped_to_day("20200101"),
    ] {
        let posted = exchange(&service, signer.posted("absent", "form body")).await;
        assert!(matches!(posted.status().as_u16(), 400 | 403), "{}", body_of(&posted));
    }
    let absent = exchange(&service, as_main(http::Method::GET, "/scopes/absent", Bytes::new())).await;
    assert_eq!(absent.status(), 404, "{}", body_of(&absent));
    let kept = exchange(&service, as_main(http::Method::GET, "/scopes/k", Bytes::new())).await;
    assert_eq!((kept.status().as_u16(), body_of(&kept).as_str()), (200, "stored"));
}
