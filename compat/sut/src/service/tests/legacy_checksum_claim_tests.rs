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

//! The SDK algorithm, checksum type and concrete checksum must describe one verifiable claim.
//!
//! The parent service fixture supplies the requests and backend (rustfs/backlog#2684).
//! These are end-to-end checks of the RustFS profile. The core suites cover other profiles.

use super::*;

const CRC32: (&str, &str) = ("x-amz-checksum-crc32", "NhCmhg==");
const SHA256: (&str, &str) = ("x-amz-checksum-sha256", "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=");
const WRONG_SHA256: (&str, &str) = ("x-amz-checksum-sha256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
const SDK_CRC32: (&str, &str) = ("x-amz-sdk-checksum-algorithm", "CRC32");
const ALGORITHM_CRC32: (&str, &str) = ("x-amz-checksum-algorithm", "CRC32");
const TAGGING: &[u8] = b"<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>";

fn element<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    body.split_once(&format!("<{name}>"))
        .and_then(|(_, rest)| rest.split_once(&format!("</{name}>")))
        .map(|(value, _)| value)
}

async fn with_bucket(root: &TestRoot) -> S3Service {
    let (_backend, service) = assembled(&two_identity_options(root, &[]));
    let created = exchange(&service, as_main(http::Method::PUT, "/claims", Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    service
}

async fn put(service: &S3Service, key: &str, extra: &[(&str, &str)]) -> WireResponse {
    let target = format!("/claims/{key}");
    exchange(
        service,
        signed(MAIN_KEY, MAIN_SECRET, http::Method::PUT, &target, Bytes::from_static(b"hello"), extra),
    )
    .await
}

async fn assert_stored(service: &S3Service, key: &str) {
    let read = exchange(service, as_main(http::Method::GET, &format!("/claims/{key}"), Bytes::new())).await;
    assert_eq!(
        (read.status().as_u16(), read.body().as_ref()),
        (200, &b"hello"[..]),
        "{key}: {}",
        body_of(&read)
    );
}

async fn assert_absent(service: &S3Service, key: &str) {
    let read = exchange(service, as_main(http::Method::GET, &format!("/claims/{key}"), Bytes::new())).await;
    assert_eq!(read.status(), 404, "{key}: {}", body_of(&read));
}

fn assert_refused(response: &WireResponse, code: &str, what: &str) {
    let body = body_of(response);
    assert_eq!(response.status(), 400, "{what}: {body}");
    assert_eq!(element(&body, "Code"), Some(code), "{what}: {body}");
}

/// Positive — `x-amz-sdk-checksum-algorithm` is not read: alone it is served, and beside another
/// algorithm's right value it is served.
#[tokio::test]
async fn the_sdk_algorithm_requires_a_matching_value() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    for (key, extra, code) in [
        ("sdk-alone", &[SDK_CRC32][..], "InvalidRequest"),
        ("sdk-beside", &[SDK_CRC32, SHA256][..], "BadDigest"),
        ("sdk-wrong", &[SDK_CRC32, WRONG_SHA256][..], "BadDigest"),
        ("algorithm-wrong", &[ALGORITHM_CRC32, WRONG_SHA256][..], "BadDigest"),
        ("algorithm-other", &[ALGORITHM_CRC32, SHA256][..], "BadDigest"),
    ] {
        assert_refused(&put(&service, key, extra).await, code, key);
        assert_absent(&service, key).await;
    }
    let right = put(&service, "matched", &[SDK_CRC32, CRC32]).await;
    assert_eq!(right.status(), 200, "{}", body_of(&right));
    assert_stored(&service, "matched").await;
}

#[tokio::test]
async fn invalid_checksum_types_and_unknown_algorithms_do_not_store_objects() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    for (key, extra) in [
        ("type-alone", &[("x-amz-checksum-type", "FOO")][..]),
        ("type-beside", &[("x-amz-checksum-type", "FOO"), CRC32][..]),
        ("type-wrong", &[("x-amz-checksum-type", "FOO"), WRONG_SHA256][..]),
        ("composite-plain", &[("x-amz-checksum-type", "COMPOSITE"), CRC32][..]),
        ("algorithm-unknown", &[("x-amz-checksum-algorithm", "FOO")][..]),
        ("algorithm-type", &[ALGORITHM_CRC32, ("x-amz-checksum-type", "FOO")][..]),
    ] {
        assert_refused(&put(&service, key, extra).await, "InvalidRequest", key);
        assert_absent(&service, key).await;
    }
    let full = put(&service, "full-sha256", &[("x-amz-checksum-type", "FULL_OBJECT"), SHA256]).await;
    assert_eq!(full.status(), 200, "{}", body_of(&full));
    assert_stored(&service, "full-sha256").await;
}

/// Negative — two value headers that both match stay refused before the body is read, and store
/// nothing: legacy RustFS stores the body, but the operation's input carries one claim and legacy
/// RustFS hands its handler both and echoes both on its answer, so serving the pair would drop one
/// on the way to RustFS (rustfs/gateway#1349 records this as open).
#[tokio::test]
async fn n_two_matching_value_headers_stay_refused() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    assert_refused(&put(&service, "both", &[CRC32, SHA256]).await, "InvalidRequest", "both");
    assert_absent(&service, "both").await;
}

/// Tagging also rejects an unsupported checksum selector.
#[tokio::test]
async fn a_tagging_write_rejects_an_unverifiable_algorithm() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    assert_eq!(put(&service, "tagged", &[]).await.status(), 200);
    let tagging = exchange(
        &service,
        signed(
            MAIN_KEY,
            MAIN_SECRET,
            http::Method::PUT,
            "/claims/tagged?tagging",
            Bytes::from_static(TAGGING),
            &[("x-amz-checksum-algorithm", "FOO"), ("x-amz-sdk-checksum-algorithm", "CRC32")],
        ),
    )
    .await;
    assert_refused(&tagging, "InvalidRequest", "tagging");
    let tags = exchange(&service, as_main(http::Method::GET, "/claims/tagged?tagging", Bytes::new())).await;
    assert!(!body_of(&tags).contains("<Key>k</Key>"), "{}", body_of(&tags));
}
