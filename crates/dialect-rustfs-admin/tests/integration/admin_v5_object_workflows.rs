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

//! Native v5 object workflow route contracts.
//!
//! Responsible for: exact listener, path, bucket, action and receipt metadata.
//! NOT responsible for: validating selections or applying a migration change.
//! Upstream: the native dialect and shared resolver. Downstream: nothing.

use super::{BodyKind, BucketParam, native, resolver};

#[test]
fn object_workflow_routes_preserve_the_actual_scope_and_reject_aliases() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let data_only = resolver(None);
    let bucket = Some(BucketParam::Path("bucket"));
    let migration = "admin:SetBucketOnDemandMigration";
    for (method, suffix, operation, scope, action) in [
        (
            "POST",
            "buckets/{bucket}/objectDeletions",
            "rustfs:PostV5BucketsByBucketObjectDeletions",
            bucket,
            "anyOf(s3:ListBucket, s3:ListBucketVersions, s3:DeleteObject, s3:DeleteObjectVersion)",
        ),
        (
            "POST",
            "objectTransfers",
            "rustfs:PostV5ObjectTransfers",
            None,
            "anyOf(s3:GetObject, s3:GetObjectVersion, s3:PutObject, s3:GetObjectTagging, s3:GetObjectVersionTagging, s3:PutObjectTagging, s3:DeleteObject, s3:DeleteObjectVersion, s3:AbortMultipartUpload, kms:Decrypt, kms:GenerateDataKey)",
        ),
        (
            "PATCH",
            "buckets/{bucket}/migration",
            "rustfs:PatchV5BucketsByBucketMigration",
            bucket,
            migration,
        ),
        (
            "POST",
            "buckets/{bucket}/migration:reset",
            "rustfs:PostV5BucketsByBucketMigrationReset",
            bucket,
            migration,
        ),
        (
            "POST",
            "buckets/{bucket}/backfill:start",
            "rustfs:PostV5BucketsByBucketBackfillStart",
            bucket,
            migration,
        ),
    ] {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let request = path.replace("{bucket}", "photos");
        assert_eq!(resolve(method, &request), Some(operation));
        assert_ne!(data_only(method, &request), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native object workflow");
        assert_eq!((row.method, row.path, row.group), (method, path.as_str(), "admin_v5"));
        assert_eq!((row.action, row.bucket, row.request_body), (action, scope, BodyKind::Buffered));
        assert!(row.alias.is_none() && row.query.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        for wrong in ["GET", "DELETE", "HEAD", "PUT", "POST", "PATCH"] {
            if wrong == method {
                continue;
            }
            let expected = if wrong == "GET" && suffix.ends_with("/migration") {
                Some("rustfs:GetV5BucketsByBucketMigration")
            } else {
                Some("rustfs:AdminFallback")
            };
            assert_eq!(resolve(wrong, &request), expected, "{wrong} {request}");
        }
        for other in [
            request.replace("/rustfs/", "/minio/"),
            request.replace("/v5/", "/v3/"),
            format!("{request}/"),
            format!("{request}/extra"),
        ] {
            assert_eq!(resolve(method, &other), Some("rustfs:AdminFallback"), "{other}");
        }
        if request.contains(':') {
            assert_eq!(resolve(method, &request.replace(':', "%3A")), Some("rustfs:AdminFallback"));
        }
    }
}

#[test]
fn object_workflow_receipts_keep_transfers_and_backfill_out_of_results_and_cancellation() {
    for row in [
        &native::ops::get_v5_operations::RECORD,
        &native::ops::get_v5_operations_by_operation::RECORD,
        &native::ops::post_v5_operations_by_operation_cancel::RECORD,
        &native::ops::get_v5_operations_by_operation_results::RECORD,
    ] {
        let read = row.method == "GET" && !row.path.ends_with("/results");
        assert!(row.retained.contains(&"object-deletion-owner-and-actions"));
        assert_eq!(row.retained.contains(&"object-transfer-owner-and-actions"), read);
        assert_eq!(row.retained.contains(&"bucket-backfill-read-access"), read);
        let list: Vec<_> = row
            .action
            .trim_start_matches("anyOf(")
            .trim_end_matches(')')
            .split(", ")
            .collect();
        for action in [
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
        ] {
            assert_eq!(list.iter().filter(|a| **a == action).count(), 1, "{action} {:?}", row.path);
        }
        for action in [
            "s3:GetObject",
            "s3:AbortMultipartUpload",
            "kms:GenerateDataKey",
            "admin:GetBucketOnDemandMigration",
        ] {
            assert_eq!(list.contains(&action), read, "{action} {:?}", row.path);
        }
    }
}
