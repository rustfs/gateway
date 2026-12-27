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

//! Native object selection and migration request signatures.
//!
//! Responsible for: signed query and JSON integrity, payload ceilings and bucket handoff.
//! NOT responsible for: authorizing each selected object or assigning job state.
//! Upstream: the native recording service and signer. Downstream: the golden test runner.

use super::{
    Admin, Arc, Bytes, Method, RecordedJson, ServiceBuilder, assemble, assemble_with_policy, digest, signed_json_method,
};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_buckets_by_bucket_migration as update, post_v5_buckets_by_bucket_backfill_start as start,
    post_v5_buckets_by_bucket_migration_reset as reset, post_v5_buckets_by_bucket_object_deletions as delete,
    post_v5_object_transfers as transfer,
};

pub(super) fn records_json(operation: &str) -> bool {
    matches!(operation, update::NAME | start::NAME | reset::NAME | delete::NAME | transfer::NAME)
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    builder
        .register::<update::PatchV5BucketsByBucketMigration, _>(recorder())
        .register::<start::PostV5BucketsByBucketBackfillStart, _>(recorder())
        .register::<reset::PostV5BucketsByBucketMigrationReset, _>(recorder())
        .register::<delete::PostV5BucketsByBucketObjectDeletions, _>(recorder())
        .register::<transfer::PostV5ObjectTransfers, _>(recorder())
}

#[test]
fn object_workflow_signatures_bind_the_original_query_and_body_to_the_operation() {
    let object = serde_json::json!({"scope":"EXACT","object":"report.txt","allVersions":false,"confirm":true});
    let transfer = serde_json::json!({
        "mode":"COPY","source":{"bucket":"photos","object":"old.jpg"},"destination":{"bucket":"photos","object":"new.jpg"}
    });
    let revision = format!("\"{}\"", "0".repeat(64));
    let update = serde_json::json!({"name":"buckets/photos/migration","etag":revision,"enabled":false});
    let check = serde_json::json!({"etag":revision});
    let request_id = "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945";
    let service = assemble(true);
    let denied = assemble_with_policy(|_, action| action == "admin:GetBucketOnDemandMigration");
    for (method, suffix, query, operation, json, limit, bucket) in [
        (
            Method::POST,
            "buckets/photos/objectDeletions",
            request_id,
            "rustfs:PostV5BucketsByBucketObjectDeletions",
            &object,
            1024 * 1024,
            Some("photos"),
        ),
        (
            Method::POST,
            "objectTransfers",
            request_id,
            "rustfs:PostV5ObjectTransfers",
            &transfer,
            64 * 1024,
            None,
        ),
        (
            Method::PATCH,
            "buckets/photos/migration",
            "updateMask=enabled&validateOnly=true",
            "rustfs:PatchV5BucketsByBucketMigration",
            &update,
            16 * 1024,
            Some("photos"),
        ),
        (
            Method::POST,
            "buckets/photos/migration:reset",
            "",
            "rustfs:PostV5BucketsByBucketMigrationReset",
            &check,
            16 * 1024,
            Some("photos"),
        ),
        (
            Method::POST,
            "buckets/photos/backfill:start",
            "",
            "rustfs:PostV5BucketsByBucketBackfillStart",
            &check,
            16 * 1024,
            Some("photos"),
        ),
    ] {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let uri = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let mut raw = serde_json::to_vec(json).expect("request JSON");
        raw.resize(limit, b' ');
        let body = Bytes::from(raw);
        let signed = |bytes: &Bytes| signed_json_method(method.clone(), &uri, bytes.clone(), digest(bytes), true);
        let accepted = service.exchange(signed(&body));
        assert_eq!(accepted.status, if operation == start::NAME { 202 } else { 200 }, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert_eq!(accepted.handed[0].raw_query, query);
        assert_eq!(accepted.handed[0].bucket.as_deref(), bucket);
        assert_eq!(service.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));
        let refused = denied.exchange(signed(&body));
        assert_eq!(refused.status, 403, "{path}");
        assert!(!refused.asked.is_empty() && refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.uri_mut() = format!("{path}?{request_id}0").parse().expect("changed query");
        let refused = service.exchange(changed);
        assert_eq!(refused.status, 403, "{path}");
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
        let mut content = body.to_vec();
        content[0] = b' ';
        let mut changed = signed(&body);
        *changed.body_mut() = Bytes::from(content);
        let refused = service.exchange(changed);
        assert_eq!(refused.status, 400, "{path}");
        assert!(refused.reached.is_empty());
        let too_big = Bytes::from(vec![b' '; limit + 1]);
        let refused = service.exchange(signed(&too_big));
        assert_eq!(refused.status, 413, "{path}");
        assert!(refused.reached.is_empty());
    }
}

#[test]
fn replication_rule_save_defaults_to_accepted_after_authorization() {
    let path = "/rustfs/admin/v5/buckets/photos/replication:saveRule";
    let body = Bytes::from_static(br#"{"rule":{"id":"backup"}}"#);
    let signed = || signed_json_method(Method::POST, path, body.clone(), digest(&body), true);
    let allowed = assemble_with_policy(|_, action| action == "s3:PutReplicationConfiguration").exchange(signed());
    assert_eq!(allowed.status, 202);
    assert_eq!(allowed.reached, ["rustfs:PostV5BucketsByBucketReplicationSaveRule"]);
    assert_eq!(allowed.handed[0].bucket.as_deref(), Some("photos"));
    let denied = assemble_with_policy(|_, action| action == "s3:GetReplicationConfiguration").exchange(signed());
    assert_eq!(denied.status, 403);
    assert!(denied.reached.is_empty());
}
