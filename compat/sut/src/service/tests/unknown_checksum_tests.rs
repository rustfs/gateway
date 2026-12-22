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

//! Unsupported checksum algorithms prevent both streamed and buffered writes.
//!
//! The parent service fixture supplies the requests and backend (rustfs/backlog#2684).
//! These are end-to-end checks of the RustFS profile. The core suites cover other profiles.

use super::*;

/// The CRC-32 of `hello`, base64.
const HELLO_CRC32: &str = "NhCmhg==";
/// A well-formed CRC-32 that is not the digest of `hello`.
const OTHER_CRC32: &str = "AAAAAA==";

/// The two forms of an unknown algorithm.
const UNKNOWN: [(&str, &str); 2] = [
    ("x-amz-checksum-blake3", HELLO_CRC32),
    ("x-amz-sdk-checksum-algorithm", "BLAKE3"),
];

async fn with_bucket(root: &TestRoot) -> S3Service {
    let (_backend, service) = assembled(&two_identity_options(root, &[]));
    let created = exchange(&service, as_main(http::Method::PUT, "/unknown", Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    service
}

async fn put(service: &S3Service, target: &str, body: &'static [u8], extra: &[(&str, &str)]) -> WireResponse {
    let request = signed(MAIN_KEY, MAIN_SECRET, http::Method::PUT, target, Bytes::from_static(body), extra);
    exchange(service, request).await
}

async fn get(service: &S3Service, target: &str) -> WireResponse {
    exchange(service, as_main(http::Method::GET, target, Bytes::new())).await
}

/// A request for an unsupported algorithm must not store a new object.
#[tokio::test]
async fn an_upload_with_an_unknown_checksum_algorithm_is_refused() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    for (index, pair) in UNKNOWN.into_iter().enumerate() {
        let target = format!("/unknown/object-{index}");
        let stored = put(&service, &target, b"hello", &[pair]).await;
        assert_eq!(stored.status(), 400, "{pair:?}: {}", body_of(&stored));
        assert!(body_of(&stored).contains("<Code>InvalidRequest</Code>"));
        assert_eq!(get(&service, &target).await.status(), 404, "{pair:?}");
    }
}

/// Buffered writes also reject unsupported algorithms.
#[tokio::test]
async fn a_buffered_write_with_an_unknown_checksum_algorithm_is_refused() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    assert_eq!(put(&service, "/unknown/tagged", b"hello", &[]).await.status(), 200);
    for (index, pair) in UNKNOWN.into_iter().enumerate() {
        let tagging = if index == 0 {
            "<Tagging><TagSet><Tag><Key>first</Key><Value>1</Value></Tag></TagSet></Tagging>"
        } else {
            "<Tagging><TagSet><Tag><Key>second</Key><Value>2</Value></Tag></TagSet></Tagging>"
        };
        let request = signed(
            MAIN_KEY,
            MAIN_SECRET,
            http::Method::PUT,
            "/unknown/tagged?tagging",
            Bytes::from_static(tagging.as_bytes()),
            &[pair],
        );
        let applied = exchange(&service, request).await;
        assert_eq!(applied.status(), 400, "{pair:?}: {}", body_of(&applied));
        let read = body_of(&get(&service, "/unknown/tagged?tagging").await);
        let key = if index == 0 { "first" } else { "second" };
        assert!(body_of(&applied).contains("<Code>InvalidRequest</Code>"));
        assert!(!read.contains(&format!("<Key>{key}</Key>")), "{pair:?}: {read}");
    }
}

/// A supported checksum does not cancel an unsupported claim.
#[tokio::test]
async fn n_a_known_checksum_does_not_hide_an_unknown_algorithm() {
    let root = TestRoot::new();
    let service = with_bucket(&root).await;
    for (index, pair) in UNKNOWN.into_iter().enumerate() {
        let refused_target = format!("/unknown/refused-{index}");
        let refused = put(&service, &refused_target, b"hello", &[pair, ("x-amz-checksum-crc32", OTHER_CRC32)]).await;
        assert_eq!(refused.status(), 400, "{pair:?}: {}", body_of(&refused));
        assert!(
            body_of(&refused).contains("<Code>InvalidRequest</Code>"),
            "{pair:?}: {}",
            body_of(&refused)
        );
        assert_eq!(get(&service, &refused_target).await.status(), 404, "{pair:?}");

        let stored_target = format!("/unknown/stored-{index}");
        let stored = put(&service, &stored_target, b"hello", &[pair, ("x-amz-checksum-crc32", HELLO_CRC32)]).await;
        assert_eq!(stored.status(), 400, "{pair:?}: {}", body_of(&stored));
        assert!(body_of(&stored).contains("<Code>InvalidRequest</Code>"));
        assert_eq!(get(&service, &stored_target).await.status(), 404, "{pair:?}");
    }
}
