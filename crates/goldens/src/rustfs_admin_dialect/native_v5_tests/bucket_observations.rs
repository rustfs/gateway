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

//! Signed bucket configuration and maintenance requests.
//!
//! Responsible for: binding the path, query and JSON to the authorized operation.
//! NOT responsible for: evaluating inventory contents or applying mutations.
//! Upstream: the native recording service. Downstream: the golden test runner.

use super::{Bytes, ContextRequest, Method, REGION, assemble_with_policy, digest, signed_json_method, wire};

use super::{Admin, Arc, RecordedJson, ServiceBuilder};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_buckets_by_bucket_durability as durability, patch_v5_buckets_by_bucket_etag_config as etag_config,
    patch_v5_buckets_by_bucket_hourly_lifecycle as hourly, post_v5_buckets_by_bucket_durability_reset as reset_durability,
    post_v5_buckets_by_bucket_etag_config_reset as reset_etag_config,
};

pub(super) fn records_json(operation: &str) -> bool {
    matches!(
        operation,
        durability::NAME | reset_durability::NAME | etag_config::NAME | reset_etag_config::NAME | hourly::NAME
    )
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    builder
        .register::<durability::PatchV5BucketsByBucketDurability, _>(recorder())
        .register::<reset_durability::PostV5BucketsByBucketDurabilityReset, _>(recorder())
        .register::<etag_config::PatchV5BucketsByBucketEtagConfig, _>(recorder())
        .register::<reset_etag_config::PostV5BucketsByBucketEtagConfigReset, _>(recorder())
        .register::<hourly::PatchV5BucketsByBucketHourlyLifecycle, _>(recorder())
}

#[test]
fn site_and_bucket_reads_sign_the_filters_and_check_the_specific_action() {
    let denied = assemble_with_policy(|_, action| action == "admin:StartBatchJob");
    for (suffix, query, operation, action) in [
        (
            "buckets/photos/durability",
            "",
            "rustfs:GetV5BucketsByBucketDurability",
            "admin:ConfigUpdate",
        ),
        (
            "buckets/photos/etagConfig",
            "",
            "rustfs:GetV5BucketsByBucketEtagConfig",
            "admin:ConfigUpdate",
        ),
        ("integrityReadiness", "", "rustfs:GetV5IntegrityReadiness", "admin:ServerInfo"),
        (
            "buckets/photos/integrityInventory",
            "prefix=logs%2F%2B%20%25",
            "rustfs:GetV5BucketsByBucketIntegrityInventory",
            "admin:InspectData",
        ),
        (
            "buckets/photos/integrityJobs/acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "",
            "rustfs:GetV5BucketsByBucketIntegrityJobsByJob",
            "admin:DescribeBatchJob",
        ),
        (
            "siteReplication/metadata",
            "site=replicationSites%2Fwest",
            "rustfs:GetV5SiteReplicationMetadata",
            "admin:SiteReplicationInfo",
        ),
        (
            "siteReplication/repairStatus",
            "site=replicationSites%2Fwest",
            "rustfs:GetV5SiteReplicationRepairStatus",
            "admin:SiteReplicationOperation",
        ),
        (
            "siteReplication/removalCapabilities",
            "",
            "rustfs:GetV5SiteReplicationRemovalCapabilities",
            "admin:SiteReplicationRemove",
        ),
        (
            "buckets/photos/hourlyLifecycle",
            "",
            "rustfs:GetV5BucketsByBucketHourlyLifecycle",
            "s3:GetLifecycleConfiguration",
        ),
        (
            "buckets/photos/usage",
            "prefix=logs%2F%2B&maxEntries=12",
            "rustfs:GetV5BucketsByBucketUsage",
            "admin:DataUsageInfo",
        ),
        (
            "buckets/photos/usage",
            "prefix=logs%2F%2B&maxEntries=12",
            "rustfs:GetV5BucketsByBucketUsage",
            "s3:ListBucket",
        ),
    ] {
        let allowed = assemble_with_policy(move |_, requested| requested == action);
        let path = format!("/rustfs/admin/v5/{suffix}");
        let signed = ContextRequest::get("admin.example.org:9001", &path, query).signed(REGION);
        let accepted = allowed.exchange(wire(&signed));
        assert_eq!(accepted.status, 200, "{operation} {action}");
        assert_eq!(accepted.reached, [operation]);
        assert_eq!(accepted.handed[0].raw_query, query);
        let bucket = suffix.starts_with("buckets/").then_some("photos");
        assert_eq!(accepted.handed[0].bucket.as_deref(), bucket);
        let refused = denied.exchange(wire(&signed));
        assert_eq!(refused.status, 403, "{operation}");
        assert!(!refused.asked.is_empty() && refused.reached.is_empty());
        let mut changed = wire(&signed);
        *changed.uri_mut() = format!("{path}?{query}x").parse().expect("altered query");
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
}

#[test]
fn signed_settings_apply_their_body_ceiling_and_never_accept_read_access() {
    let revision = format!("\"{}\"", "0".repeat(64));
    let durability = serde_json::json!({"name":"buckets/photos/durability","mode":"file-sync","etag":revision});
    let etag = serde_json::json!({"name":"buckets/photos/etagConfig","mode":"md5","etag":revision});
    let reset = serde_json::json!({"etag":revision});
    let hourly = serde_json::json!({
        "name":"buckets/photos/hourlyLifecycle","etag":revision,
        "rules":[{"id":"expire","enabled":true,"expireHours":3}]
    });
    let denied = assemble_with_policy(|_, action| action == "s3:GetLifecycleConfiguration");
    let config = assemble_with_policy(|_, action| action == "admin:ConfigUpdate");
    let lifecycle = assemble_with_policy(|_, action| action == "s3:PutLifecycleConfiguration");
    for (method, suffix, query, operation, json, limit, allowed) in [
        (
            Method::PATCH,
            "buckets/photos/durability",
            "updateMask=mode",
            "rustfs:PatchV5BucketsByBucketDurability",
            &durability,
            16 * 1024,
            &config,
        ),
        (
            Method::POST,
            "buckets/photos/durability:reset",
            "",
            "rustfs:PostV5BucketsByBucketDurabilityReset",
            &reset,
            16 * 1024,
            &config,
        ),
        (
            Method::PATCH,
            "buckets/photos/etagConfig",
            "updateMask=mode",
            "rustfs:PatchV5BucketsByBucketEtagConfig",
            &etag,
            16 * 1024,
            &config,
        ),
        (
            Method::POST,
            "buckets/photos/etagConfig:reset",
            "",
            "rustfs:PostV5BucketsByBucketEtagConfigReset",
            &reset,
            16 * 1024,
            &config,
        ),
        (
            Method::PATCH,
            "buckets/photos/hourlyLifecycle",
            "updateMask=rules&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PatchV5BucketsByBucketHourlyLifecycle",
            &hourly,
            256 * 1024,
            &lifecycle,
        ),
    ] {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let uri = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let mut raw = serde_json::to_vec(json).expect("JSON");
        raw.resize(limit, b' ');
        let body = Bytes::from(raw);
        let signed = |bytes: &Bytes| signed_json_method(method.clone(), &uri, bytes.clone(), digest(bytes), true);
        let accepted = allowed.exchange(signed(&body));
        assert_eq!(accepted.status, 200, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert_eq!(accepted.handed[0].raw_query, query);
        assert_eq!(accepted.handed[0].bucket.as_deref(), Some("photos"));
        assert_eq!(allowed.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));
        let refused = denied.exchange(signed(&body));
        assert_eq!(refused.status, 403);
        assert!(refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.uri_mut() = format!("{path}?updateMask=changed").parse().expect("changed mask");
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.body_mut() = Bytes::from(vec![b' '; limit]);
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 400);
        assert!(refused.reached.is_empty());
        let oversized = Bytes::from(vec![b' '; limit + 1]);
        let refused = allowed.exchange(signed(&oversized));
        assert_eq!(refused.status, 413);
        assert!(refused.reached.is_empty());
    }
}

#[test]
fn only_the_signed_replication_target_read_accepts_the_literal_all_buckets_selector() {
    use rustfs_gateway_core::ResourceShape;
    use rustfs_gateway_dialect_rustfs_admin::native::ops::get_v5_buckets_by_bucket_replication_targets as targets;

    let allowed = assemble_with_policy(|_, action| action == "admin:GetBucketTarget");
    let denied = assemble_with_policy(|_, action| action == "s3:GetReplicationConfiguration");
    let get = |path: &str| wire(&ContextRequest::get("admin.example.org:9001", path, "").signed(REGION));
    for (segment, shape, bucket) in [
        ("-", ResourceShape::Service, None),
        ("photos", ResourceShape::Bucket, Some("photos")),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/{segment}/replicationTargets");
        let result = allowed.exchange(get(&path));
        assert_eq!(result.status, 200, "{path}");
        assert_eq!(result.reached, [targets::NAME]);
        assert_eq!(result.handed[0].bucket.as_deref(), bucket);
        assert_eq!(result.handed[0].params, [("bucket".to_owned(), segment.to_owned())]);
        assert_eq!(result.asked.iter().map(|ask| ask.stage).collect::<Vec<_>>(), ["route", "input"]);
        for ask in result.asked {
            assert_eq!(ask.resource, shape);
            assert_eq!(ask.target_origin, rustfs_gateway::TargetOrigin::Path);
            assert!(ask.key.is_none() && ask.subject.is_none());
            assert_eq!(ask.action, "admin:GetBucketTarget");
            assert_eq!(ask.bucket.as_deref(), bucket);
            assert_eq!(ask.route_bucket.as_deref(), bucket);
        }
        let refusal = denied.exchange(get(&path));
        assert_eq!(refusal.status, 403);
        assert!(refusal.reached.is_empty());
        let unsigned = allowed.exchange(super::unsigned(&targets::RECORD, &path));
        assert!(!matches!(unsigned.status, 200..=299));
        assert!(unsigned.reached.is_empty());
    }
    for suffix in [
        "%2D/replicationTargets",
        "x/replicationTargets",
        "-/replication",
        "-/notifications",
    ] {
        let result = allowed.exchange(get(&format!("/rustfs/admin/v5/buckets/{suffix}")));
        assert_eq!(result.status, 400, "{suffix}");
        assert!(result.asked.is_empty() && result.reached.is_empty());
    }
    let body = Bytes::from_static(b"{}");
    let create = signed_json_method(
        Method::POST,
        "/rustfs/admin/v5/buckets/-/replicationTargets",
        body.clone(),
        digest(&body),
        true,
    );
    let result = allowed.exchange(create);
    assert_eq!(result.status, 400);
    assert!(result.asked.is_empty() && result.reached.is_empty());
}
