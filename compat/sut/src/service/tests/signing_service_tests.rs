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

//! Only a credential scope for S3 can authorize standard object reads and writes.
//!
//! The parent service fixture supplies the requests and backend (rustfs/backlog#2684).
//! These are end-to-end checks of the RustFS profile. The core suites cover other profiles.

use super::hand_signer::HandSigned;
use super::*;

async fn with_object(root: &TestRoot) -> S3Service {
    let (_backend, service) = assembled(&two_identity_options(root, &[]));
    let created = exchange(&service, as_main(http::Method::PUT, "/services", Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    let stored = exchange(&service, as_main(http::Method::PUT, "/services/k", Bytes::from_static(b"stored"))).await;
    assert_eq!(stored.status(), 200, "{}", body_of(&stored));
    service
}

/// A service outside the route scope must be rejected.
fn assert_scope_refused(answer: &WireResponse, query: bool) {
    let body = body_of(answer);
    assert_eq!(answer.status(), 400, "{body}");
    let code = if query {
        "AuthorizationQueryParametersError"
    } else {
        "AuthorizationHeaderMalformed"
    };
    assert!(body.contains(&format!("<Code>{code}</Code>")), "{body}");
    assert!(!body.contains("foo") && !body.contains("region is wrong"), "{body}");
}

#[tokio::test]
async fn only_s3_signatures_can_read_a_standard_object() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for scoped in ["s3", "sts", "s3tables", "foo", "s3express", "S3"] {
        let read = HandSigned::new(http::Method::GET, "/services/k", Bytes::new()).in_service(scoped);
        for (request, query) in [(read.request(), false), (read.presigned(), true)] {
            let answer = exchange(&service, request).await;
            if scoped == "s3" {
                assert_eq!((answer.status().as_u16(), body_of(&answer).as_str()), (200, "stored"));
            } else {
                assert_scope_refused(&answer, query);
            }
        }
    }
}

#[tokio::test]
async fn cross_service_uploads_never_create_or_replace_an_object() {
    let root = TestRoot::new();
    let service = with_object(&root).await;
    for scoped in ["sts", "s3tables", "foo", "s3express", "S3"] {
        for (path, key) in [("/services/k", "k"), ("/services/absent", "absent")] {
            for forged in [false, true] {
                let upload = HandSigned::new(http::Method::PUT, path, Bytes::from_static(b"replaced")).in_service(scoped);
                let form = HandSigned::new(http::Method::POST, "/services", Bytes::new()).in_service(scoped);
                let (upload, form) = if forged {
                    (upload.forged(), form.forged())
                } else {
                    (upload, form)
                };
                assert_scope_refused(&exchange(&service, upload.request()).await, false);
                assert_scope_refused(&exchange(&service, upload.presigned()).await, true);
                assert_scope_refused(&exchange(&service, form.posted(key, "replaced")).await, false);
            }
        }
    }
    let kept = exchange(&service, as_main(http::Method::GET, "/services/k", Bytes::new())).await;
    assert_eq!((kept.status().as_u16(), body_of(&kept).as_str()), (200, "stored"));
    let absent = exchange(&service, as_main(http::Method::GET, "/services/absent", Bytes::new())).await;
    assert_eq!(absent.status(), 404, "{}", body_of(&absent));
}
