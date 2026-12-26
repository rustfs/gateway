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

//! Native v5 deletion, tagging and ZIP routes.
//!
//! Responsible for: strict route selection, granted actions, request shape and bucket scope.
//! NOT responsible for: checking the stored etag or filtering a ZIP by object permission.
//! Upstream: the native dialect and shared resolver. Downstream: nothing.

use super::{BodyKind, BucketParam, native, resolver};

#[test]
fn bucket_action_routes_bind_their_service_or_path_bucket() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let s3_only = resolver(None);
    let bucket = Some(BucketParam::Path("bucket"));
    for (method, path, operation, handler, scope, action) in [
        (
            "DELETE",
            "/rustfs/admin/v5/buckets/{bucket}",
            "rustfs:DeleteV5BucketsByBucket",
            "DeleteBucketV5Handler",
            bucket,
            "s3:DeleteBucket",
        ),
        (
            "POST",
            "/rustfs/admin/v5/buckets/{bucket}/objects:modifyTags",
            "rustfs:PostV5BucketsByBucketObjectsModifyTags",
            "ModifyObjectTagsV5Handler",
            bucket,
            "anyOf(s3:GetObjectTagging, s3:PutObjectTagging, s3:DeleteObjectTagging, s3:GetObjectVersionTagging, s3:PutObjectVersionTagging, s3:DeleteObjectVersionTagging)",
        ),
        (
            "POST",
            "/rustfs/admin/v5/objectZipDownloads",
            "rustfs:PostV5ObjectZipDownloads",
            "CreateObjectZipDownloadV5Handler",
            None,
            "anyOf(s3:ListBucket, s3:GetObject, s3:GetObjectVersion, kms:Decrypt)",
        ),
    ] {
        let request = path.replace("{bucket}", "photos");
        assert_eq!(resolve(method, &request), Some(operation));
        assert_ne!(s3_only(method, &request), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native bucket operation");
        assert_eq!((row.method, row.path, row.group), (method, path, "admin_v5"));
        assert_eq!(row.rustfs_handler, handler);
        assert_eq!(row.action, action);
        assert_eq!(row.bucket, scope);
        assert!(row.alias.is_none() && row.query.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        assert_eq!(
            row.request_body,
            if method == "DELETE" {
                BodyKind::NotRead
            } else {
                BodyKind::Buffered
            }
        );
        for wrong in ["GET", "PUT", "PATCH", "OPTIONS"] {
            assert_eq!(resolve(wrong, &request), Some("rustfs:AdminFallback"), "{wrong} {request}");
        }
        for wrong in [
            request.replace("/rustfs/", "/minio/"),
            request.replace("/v5/", "/v3/"),
            format!("{request}/"),
            format!("{request}/extra"),
        ] {
            assert_eq!(resolve(method, &wrong), Some("rustfs:AdminFallback"), "{method} {wrong}");
        }
    }
    for wrong in [
        "/rustfs/admin/v5/buckets/photos/objects%3AmodifyTags",
        "/rustfs/admin/v5/buckets/photos/objects/modifyTags",
        "/rustfs/admin/v5/buckets/photos/objects:modifytags",
        "/rustfs/admin/v5/buckets/photos/objectZipDownloads",
    ] {
        assert_eq!(resolve("POST", wrong), Some("rustfs:AdminFallback"), "{wrong}");
    }
}
