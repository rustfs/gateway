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

//! Native v5 bucket provisioning routes.
//!
//! Responsible for: literal action suffixes, signed request bodies and contextual receipt permissions.
//! NOT responsible for: validating setup options or authorizing the selected bucket in RustFS.
//! Upstream: the native dialect and shared resolver. Downstream: nothing.

use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

use super::resolver;

#[test]
fn bucket_provisioning_writes_are_exact_signed_admin_actions() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let data_only = resolver(None);
    for (path, operation, handler, checks) in [
        (
            "/rustfs/admin/v5/buckets:provision",
            "rustfs:PostV5BucketsProvision",
            "ProvisionBucketV5Handler",
            &["bucket-provision-authorization"][..],
        ),
        (
            "/rustfs/admin/v5/bucketSetups/{setup}:resume",
            "rustfs:PostV5BucketSetupsBySetupResume",
            "ResumeBucketProvisioningV5Handler",
            &["bucket-provision-owner", "bucket-provision-authorization"][..],
        ),
    ] {
        let request = path.replace("{setup}", "setup-42");
        assert_eq!(resolve("POST", &request), Some(operation));
        assert_ne!(data_only("POST", &request), Some(operation));
        for method in ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            assert_eq!(resolve(method, &request), Some("rustfs:AdminFallback"), "{method} {request}");
        }
        for other in [
            request.replace("/rustfs/", "/minio/"),
            request.replace("/v5/", "/v3/"),
            request.replace(':', "%3A"),
            request.replace(':', "/"),
            format!("{request}/"),
            format!("{request}Extra"),
        ] {
            assert_eq!(resolve("POST", &other), Some("rustfs:AdminFallback"), "{other}");
        }
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("bucket setup route");
        assert_eq!((row.method, row.path, row.group), ("POST", path, "admin_v5"));
        assert_eq!(row.rustfs_handler, handler);
        assert_eq!(row.ruled, Some("MultipleActions"));
        assert_eq!(
            row.action,
            "anyOf(s3:CreateBucket, s3:PutBucketVersioning, s3:PutBucketObjectLockConfiguration, admin:SetBucketQuota)"
        );
        assert_eq!(row.retained, checks);
        assert_eq!((row.request_body, row.response_body), (BodyKind::Buffered, BodyKind::Buffered));
        assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
    }
    for other in [
        "/rustfs/admin/v5/buckets",
        "/rustfs/admin/v5/buckets/example:provision",
        "/rustfs/admin/v5/bucketSetups/:resume",
        "/rustfs/admin/v5/bucketSetups/setup-42",
        "/rustfs/admin/v5/bucketSetups/a/b:resume",
    ] {
        assert_eq!(resolve("POST", other), Some("rustfs:AdminFallback"), "{other}");
    }
}

#[test]
fn bucket_provisioning_receipts_only_allow_list_and_get() {
    for row in [
        &native::ops::get_v5_operations::RECORD,
        &native::ops::get_v5_operations_by_operation::RECORD,
        &native::ops::post_v5_operations_by_operation_cancel::RECORD,
        &native::ops::get_v5_operations_by_operation_results::RECORD,
    ] {
        let supported = row.method == "GET" && !row.path.ends_with("/results");
        assert_eq!(row.retained.contains(&"bucket-provision-owner-and-actions"), supported, "{}", row.path);
        assert_eq!(row.action.contains("s3:CreateBucket"), supported, "{}", row.path);
    }
}
