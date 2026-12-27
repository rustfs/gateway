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

//! Security-floor contract for S3 Express session-token admission across regional control-plane
//! and zonal data-plane operations.
//!
//! Responsible for: proving `SecurityFloor::admit` (via `admit_s3_express_session`) rejects
//! `x-amz-s3session-token` with `AuthError::AccessDenied` on `CreateSession` and all 20 regional
//! S3 Express control-plane operations (while still permitting non-session `s3express` signing),
//! and admits `x-amz-s3session-token` with `expected_service() == SigService::S3Express` on all
//! 17 zonal data-plane operations.
//! NOT responsible for: SigV4 cryptographic verification or end-to-end HTTP dispatch
//! (`crates/gateway/tests/s3_express_runtime.rs` and `s3_express_protocol.rs`).
//! Upstream: `rustfs-gateway-core::op::Operation`, `rustfs-gateway-sig::SecurityFloor`.
//! Downstream: Cargo's integration test harness.

#![allow(clippy::expect_used, clippy::panic)]

use http::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use rustfs_gateway_core::op::Operation;
use rustfs_gateway_sig::{
    Admission, AuthError, OperationFloor, RawQuery, RequestNow, SecurityFloor, SigService, WireView, X_AMZ_DATE_HEADER,
    X_AMZ_S3SESSION_TOKEN_HEADER,
};
use rustfs_gateway_types::dto;

// 2026-04-15T12:00:00Z
const STAMP: &str = "20260415T120000Z";
const NOW_UNIX_SECONDS: i64 = 1_776_254_400;
const AUTH_HEADER_EXPRESS: &str = "AWS4-HMAC-SHA256 Credential=ASIAEXPRESSTEST0001/20260415/us-east-1/s3express/aws4_request, SignedHeaders=host;x-amz-date;x-amz-s3session-token, Signature=0000000000000000000000000000000000000000000000000000000000000000";
const AUTH_HEADER_NO_SESSION: &str = "AWS4-HMAC-SHA256 Credential=AKIAEXPRESSTEST0001/20260415/us-east-1/s3express/aws4_request, SignedHeaders=host;x-amz-date, Signature=0000000000000000000000000000000000000000000000000000000000000000";

fn express_session_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static(AUTH_HEADER_EXPRESS));
    headers.insert(HeaderName::from_static(X_AMZ_DATE_HEADER), HeaderValue::from_static(STAMP));
    headers.insert(
        HeaderName::from_static(X_AMZ_S3SESSION_TOKEN_HEADER),
        HeaderValue::from_static("sealed-express-session-token"),
    );
    headers
}

fn non_session_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, HeaderValue::from_static(AUTH_HEADER_NO_SESSION));
    headers.insert(HeaderName::from_static(X_AMZ_DATE_HEADER), HeaderValue::from_static(STAMP));
    headers
}

fn regional_and_session_creation_floors() -> Vec<(&'static str, &'static OperationFloor)> {
    vec![
        (dto::CreateSession::NAME, dto::CreateSession::floor()),
        (dto::CreateBucket::NAME, dto::CreateBucket::floor()),
        (dto::DeleteBucket::NAME, dto::DeleteBucket::floor()),
        (dto::ListDirectoryBuckets::NAME, dto::ListDirectoryBuckets::floor()),
        (dto::GetBucketPolicy::NAME, dto::GetBucketPolicy::floor()),
        (dto::PutBucketPolicy::NAME, dto::PutBucketPolicy::floor()),
        (dto::DeleteBucketPolicy::NAME, dto::DeleteBucketPolicy::floor()),
        (dto::GetBucketEncryption::NAME, dto::GetBucketEncryption::floor()),
        (dto::PutBucketEncryption::NAME, dto::PutBucketEncryption::floor()),
        (dto::DeleteBucketEncryption::NAME, dto::DeleteBucketEncryption::floor()),
        (dto::GetBucketLifecycleConfiguration::NAME, dto::GetBucketLifecycleConfiguration::floor()),
        (dto::PutBucketLifecycleConfiguration::NAME, dto::PutBucketLifecycleConfiguration::floor()),
        (dto::DeleteBucketLifecycle::NAME, dto::DeleteBucketLifecycle::floor()),
        (dto::GetBucketMetricsConfiguration::NAME, dto::GetBucketMetricsConfiguration::floor()),
        (dto::PutBucketMetricsConfiguration::NAME, dto::PutBucketMetricsConfiguration::floor()),
        (
            dto::DeleteBucketMetricsConfiguration::NAME,
            dto::DeleteBucketMetricsConfiguration::floor(),
        ),
        (dto::ListBucketMetricsConfigurations::NAME, dto::ListBucketMetricsConfigurations::floor()),
        (dto::GetBucketInventoryConfiguration::NAME, dto::GetBucketInventoryConfiguration::floor()),
        (dto::PutBucketInventoryConfiguration::NAME, dto::PutBucketInventoryConfiguration::floor()),
        (
            dto::DeleteBucketInventoryConfiguration::NAME,
            dto::DeleteBucketInventoryConfiguration::floor(),
        ),
        (
            dto::ListBucketInventoryConfigurations::NAME,
            dto::ListBucketInventoryConfigurations::floor(),
        ),
    ]
}

fn zonal_data_floors() -> Vec<(&'static str, &'static OperationFloor)> {
    vec![
        (dto::PutObject::NAME, dto::PutObject::floor()),
        (dto::GetObject::NAME, dto::GetObject::floor()),
        (dto::HeadObject::NAME, dto::HeadObject::floor()),
        (dto::DeleteObject::NAME, dto::DeleteObject::floor()),
        (dto::DeleteObjects::NAME, dto::DeleteObjects::floor()),
        (dto::ListObjectsV2::NAME, dto::ListObjectsV2::floor()),
        (dto::RenameObject::NAME, dto::RenameObject::floor()),
        (dto::CreateMultipartUpload::NAME, dto::CreateMultipartUpload::floor()),
        (dto::UploadPart::NAME, dto::UploadPart::floor()),
        (dto::CompleteMultipartUpload::NAME, dto::CompleteMultipartUpload::floor()),
        (dto::AbortMultipartUpload::NAME, dto::AbortMultipartUpload::floor()),
        (dto::ListMultipartUploads::NAME, dto::ListMultipartUploads::floor()),
        (dto::ListParts::NAME, dto::ListParts::floor()),
        (dto::GetObjectAttributes::NAME, dto::GetObjectAttributes::floor()),
        (dto::HeadBucket::NAME, dto::HeadBucket::floor()),
        (dto::CopyObject::NAME, dto::CopyObject::floor()),
        (dto::UploadPartCopy::NAME, dto::UploadPartCopy::floor()),
    ]
}

/// Negative + control — `SecurityFloor::admit` rejects `x-amz-s3session-token` with
/// `AuthError::AccessDenied` on `CreateSession` and all 20 regional control-plane operations,
/// while still admitting non-session `s3express`-capable requests on those operations.
#[test]
fn n_regional_control_ops_and_create_session_refuse_s3_express_session_auth() {
    let floor = SecurityFloor::default();
    let now = RequestNow::from_unix_seconds(NOW_UNIX_SECONDS);
    let session_hdrs = express_session_headers();
    let plain_hdrs = non_session_headers();
    let ops = regional_and_session_creation_floors();
    assert_eq!(ops.len(), 21, "CreateSession + 20 regional control-plane operations");

    for (name, op_floor) in ops {
        assert!(
            op_floor.refuses_s3_express_session_auth(),
            "{name} must declare refuse_s3_express_session_auth()"
        );
        let session_result = floor.admit(WireView::new(&session_hdrs, RawQuery::new("")), op_floor, now);
        assert!(
            matches!(session_result, Err(AuthError::AccessDenied)),
            "{name} must refuse x-amz-s3session-token with AccessDenied"
        );

        let plain_result = floor
            .admit(WireView::new(&plain_hdrs, RawQuery::new("")), op_floor, now)
            .expect("non-session SigV4 request must still be admitted");
        let Admission::Sealed(sealed) = plain_result else {
            panic!("{name} expected Sealed admission");
        };
        let accepts_express = sealed.expected_service() == SigService::S3Express || sealed.also_accepts_s3_express();
        assert!(accepts_express, "{name} must still accept non-session s3express signing");
    }
}

/// Positive — `SecurityFloor::admit` admits `x-amz-s3session-token` on all 17 zonal data-plane
/// operations and seals `SigService::S3Express` as the expected signing service.
#[test]
fn zonal_data_ops_admit_s3_express_session_auth() {
    let floor = SecurityFloor::default();
    let now = RequestNow::from_unix_seconds(NOW_UNIX_SECONDS);
    let session_hdrs = express_session_headers();
    let ops = zonal_data_floors();
    assert_eq!(ops.len(), 17, "17 zonal data-plane operations");

    for (name, op_floor) in ops {
        assert!(!op_floor.refuses_s3_express_session_auth(), "{name} must admit S3 Express session auth");
        let result = floor
            .admit(WireView::new(&session_hdrs, RawQuery::new("")), op_floor, now)
            .expect("zonal op must admit x-amz-s3session-token");
        let Admission::Sealed(sealed) = result else {
            panic!("{name} expected Sealed admission");
        };
        assert_eq!(
            sealed.expected_service(),
            SigService::S3Express,
            "{name} must seal S3Express service for session token"
        );
    }
}
