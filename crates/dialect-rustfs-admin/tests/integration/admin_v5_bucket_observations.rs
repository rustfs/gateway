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

//! Native routes for bucket modes, hourly rules and operational reads.
//!
//! Responsible for: preserving the listener, HTTP verb, resource and authority of each route.
//! NOT responsible for: interpreting request masks or stored inventory.
//! Upstream: the native resolver. Downstream: the dialect test runner.

use super::{BodyKind, BucketParam, native, resolver};

#[test]
fn bucket_and_site_routes_bind_their_method_resource_and_authority() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let data_only = resolver(None);
    let bucket = Some(BucketParam::Path("bucket"));
    let routes = [
        (
            "GET",
            "buckets/{bucket}/durability",
            "rustfs:GetV5BucketsByBucketDurability",
            bucket,
            "admin:ConfigUpdate",
        ),
        (
            "PATCH",
            "buckets/{bucket}/durability",
            "rustfs:PatchV5BucketsByBucketDurability",
            bucket,
            "admin:ConfigUpdate",
        ),
        (
            "POST",
            "buckets/{bucket}/durability:reset",
            "rustfs:PostV5BucketsByBucketDurabilityReset",
            bucket,
            "admin:ConfigUpdate",
        ),
        (
            "GET",
            "buckets/{bucket}/etagConfig",
            "rustfs:GetV5BucketsByBucketEtagConfig",
            bucket,
            "admin:ConfigUpdate",
        ),
        (
            "PATCH",
            "buckets/{bucket}/etagConfig",
            "rustfs:PatchV5BucketsByBucketEtagConfig",
            bucket,
            "admin:ConfigUpdate",
        ),
        (
            "POST",
            "buckets/{bucket}/etagConfig:reset",
            "rustfs:PostV5BucketsByBucketEtagConfigReset",
            bucket,
            "admin:ConfigUpdate",
        ),
        ("GET", "integrityReadiness", "rustfs:GetV5IntegrityReadiness", None, "admin:ServerInfo"),
        (
            "GET",
            "buckets/{bucket}/integrityInventory",
            "rustfs:GetV5BucketsByBucketIntegrityInventory",
            bucket,
            "admin:InspectData",
        ),
        (
            "GET",
            "buckets/{bucket}/integrityJobs/{job}",
            "rustfs:GetV5BucketsByBucketIntegrityJobsByJob",
            bucket,
            "admin:DescribeBatchJob",
        ),
        (
            "GET",
            "siteReplication/metadata",
            "rustfs:GetV5SiteReplicationMetadata",
            None,
            "admin:SiteReplicationInfo",
        ),
        (
            "GET",
            "siteReplication/repairStatus",
            "rustfs:GetV5SiteReplicationRepairStatus",
            None,
            "admin:SiteReplicationOperation",
        ),
        (
            "GET",
            "siteReplication/removalCapabilities",
            "rustfs:GetV5SiteReplicationRemovalCapabilities",
            None,
            "admin:SiteReplicationRemove",
        ),
        (
            "GET",
            "buckets/{bucket}/hourlyLifecycle",
            "rustfs:GetV5BucketsByBucketHourlyLifecycle",
            bucket,
            "s3:GetLifecycleConfiguration",
        ),
        (
            "PATCH",
            "buckets/{bucket}/hourlyLifecycle",
            "rustfs:PatchV5BucketsByBucketHourlyLifecycle",
            bucket,
            "s3:PutLifecycleConfiguration",
        ),
        (
            "GET",
            "buckets/{bucket}/usage",
            "rustfs:GetV5BucketsByBucketUsage",
            bucket,
            "anyOf(admin:DataUsageInfo, s3:ListBucket)",
        ),
    ];
    for (method, suffix, operation, scope, action) in routes {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let request = path
            .replace("{bucket}", "photos")
            .replace("{job}", "acb40f86-0490-4f56-9fb5-9d788e1d3945");
        assert_eq!(resolve(method, &request), Some(operation), "{method} {request}");
        assert_ne!(data_only(method, &request), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native route");
        let body = if method == "GET" {
            BodyKind::NotRead
        } else {
            BodyKind::Buffered
        };
        assert_eq!((row.method, row.path, row.group), (method, path.as_str(), "admin_v5"));
        assert_eq!((row.action, row.bucket, row.request_body), (action, scope, body));
        assert!(row.alias.is_none() && row.query.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        for other in ["GET", "DELETE", "PUT", "POST", "PATCH", "HEAD"] {
            let expected = routes
                .iter()
                .find(|route| route.0 == other && route.1 == suffix)
                .map_or("rustfs:AdminFallback", |route| route.2);
            assert_eq!(resolve(other, &request), Some(expected), "{other} {request}");
        }
        for other in [
            request.replace("/rustfs/", "/minio/"),
            request.replace("/v5/", "/v3/"),
            format!("{request}/"),
            format!("{request}/extra"),
        ] {
            assert_eq!(resolve(method, &other), Some("rustfs:AdminFallback"), "{other}");
        }
    }
}

#[test]
fn site_repair_status_permission_is_available_only_on_the_direct_operation_read() {
    for row in [
        &native::ops::get_v5_operations::RECORD,
        &native::ops::get_v5_operations_by_operation::RECORD,
        &native::ops::post_v5_operations_by_operation_cancel::RECORD,
        &native::ops::get_v5_operations_by_operation_results::RECORD,
    ] {
        let direct = row.operation == "rustfs:GetV5OperationsByOperation";
        assert_eq!(
            row.action.contains("admin:SiteReplicationOperation"),
            direct || row.operation == "rustfs:GetV5Operations"
        );
        assert_eq!(row.retained.contains(&"site-repair-status-access"), direct);
    }
}
