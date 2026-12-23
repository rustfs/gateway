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

//! Native Admin v5 read routing, including reserved paths and rejected legacy aliases.
//!
//! Responsible for: exercising the generated declarations through the core router.
//! NOT responsible for: listener selection or RustFS's resource-specific policy decisions.
//! Upstream: the native dialect and the shared test resolver. Downstream: nothing.

use rustfs_gateway_core::dialect::BucketParam;
use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

use super::resolver;

#[test]
fn native_v5_reads_only_match_their_rustfs_get_paths() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let fallback = Some("rustfs:AdminFallback");
    for prefix in ["/rustfs/admin", "/minio/admin"] {
        assert_eq!(resolve("GET", &format!("{prefix}/v4/unknown")), Some("rustfs:AdminV4Fallback"));
    }
    for (path, operation, action, rule, bucket) in [
        (
            "/rustfs/admin/v5/apiCapabilities",
            "rustfs:GetV5ApiCapabilities",
            "rustfs:GetApiCapabilities about caller",
            "CredentialOnly",
            None,
        ),
        (
            "/rustfs/admin/v5/account",
            "rustfs:GetV5Account",
            "rustfs:GetAccountV5 about caller",
            "CredentialOnly",
            None,
        ),
        (
            "/rustfs/admin/v5/storageUnits",
            "rustfs:GetV5StorageUnits",
            "rustfs:GetStorageUnitsV5 about caller",
            "CredentialOnly",
            None,
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/quota",
            "rustfs:GetV5BucketsByBucketQuota",
            "anyOf(s3:GetBucketQuota, admin:SetBucketQuota)",
            "S3Action",
            Some(BucketParam::Path("bucket")),
        ),
    ] {
        let target = path.replace("{bucket}", "photos");
        assert_eq!(resolve("GET", &target), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native v5 route");
        assert_eq!((row.method, row.path, row.alias), ("GET", path, None));
        assert_eq!((row.action, row.ruled, row.bucket), (action, Some(rule), bucket));
        assert_eq!(row.request_body, BodyKind::NotRead);
        if bucket.is_some() {
            assert_eq!(row.retained, ["quota-view-and-bucket-action"]);
        }
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert_eq!(resolve("GET", &target.replace("/rustfs/", "/minio/")), fallback);
        for method in ["PUT", "PATCH", "HEAD", "POST", "DELETE", "OPTIONS"] {
            assert_eq!(resolve(method, &target), fallback, "{method} {target}");
        }
        for suffix in ["/", "/extra", ":clear"] {
            assert_eq!(resolve("GET", &format!("{target}{suffix}")), fallback, "{target}{suffix}");
        }
    }
    for path in [
        "/rustfs/admin/v5",
        "/rustfs/admin/v5/apicapabilities",
        "/rustfs/admin/v5/buckets//quota",
        "/rustfs/admin/v5/buckets/photos/archive/quota",
        "/rustfs/admin/media/v5/uploads/file",
        "/minio/admin/media/v5/uploads/file",
    ] {
        assert_eq!(resolve("GET", path), fallback, "{path}");
    }
}
