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

//! Signed conditional bucket mutations, object tag changes and ZIP download requests.
//!
//! Responsible for: the exact query, selected bucket, signed JSON and route permissions handed to RustFS.
//! NOT responsible for: comparing the stored revision or authorizing each object in a ZIP.
//! Upstream: the native v5 recording service. Downstream: the golden test runner.

use super::{
    Admin, Arc, Bytes, ContextRequest, Method, REGION, RecordedJson, ServiceBuilder, assemble, assemble_with_policy, digest,
    signed_json, signed_json_method, wire,
};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_buckets_by_bucket_settings as settings, post_v5_buckets_by_bucket_backfill_cancel as cancel,
    post_v5_buckets_by_bucket_lifecycle_remove_rule as remove_lifecycle,
    post_v5_buckets_by_bucket_lifecycle_save_rule as save_lifecycle, post_v5_buckets_by_bucket_objects_modify_tags as tags,
    post_v5_buckets_by_bucket_replication_remove_rule as remove_replication, post_v5_buckets_by_bucket_settings_clear as clear,
};
use serde_json::json;

pub(super) fn records_json(operation: &str) -> bool {
    matches!(
        operation,
        settings::NAME
            | clear::NAME
            | cancel::NAME
            | save_lifecycle::NAME
            | remove_lifecycle::NAME
            | remove_replication::NAME
            | tags::NAME
    )
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    builder
        .register::<settings::PatchV5BucketsByBucketSettings, _>(recorder())
        .register::<clear::PostV5BucketsByBucketSettingsClear, _>(recorder())
        .register::<cancel::PostV5BucketsByBucketBackfillCancel, _>(recorder())
        .register::<save_lifecycle::PostV5BucketsByBucketLifecycleSaveRule, _>(recorder())
        .register::<remove_lifecycle::PostV5BucketsByBucketLifecycleRemoveRule, _>(recorder())
        .register::<remove_replication::PostV5BucketsByBucketReplicationRemoveRule, _>(recorder())
        .register::<tags::PostV5BucketsByBucketObjectsModifyTags, _>(recorder())
}

const HOST: &str = "admin.example.org:9001";

#[test]
fn bucket_action_delete_binds_the_etag_and_actual_bucket() {
    let path = "/rustfs/admin/v5/buckets/photos";
    let query = format!("etag=%22{}%22", "a".repeat(64));
    let signed = ContextRequest::delete(HOST, path, &query).signed(REGION);
    let service = assemble_with_policy(|_, action| action == "s3:DeleteBucket");
    let accepted = service.exchange(wire(&signed));
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.reached, ["rustfs:DeleteV5BucketsByBucket"]);
    assert_eq!(accepted.handed[0].raw_query, query);
    assert_eq!(accepted.handed[0].bucket.as_deref(), Some("photos"));
    assert!(!accepted.asked.is_empty());
    assert!(
        accepted
            .asked
            .iter()
            .all(|ask| ask.action == "s3:DeleteBucket" && ask.bucket.as_deref() == Some("photos"))
    );
    let denied = assemble_with_policy(|_, action| action != "s3:DeleteBucket").exchange(wire(&signed));
    assert_eq!(denied.status, 403);
    assert!(!denied.asked.is_empty() && denied.reached.is_empty());
    for (changed, status) in [
        (path.to_owned(), 403),
        (format!("{path}?etag=%22{}%22", "b".repeat(64)), 403),
        (format!("{path}?{query}&{query}"), 400),
        (format!("{path}?{query}&%65tag=x"), 400),
        (format!("{path}?{query}&requestId=x"), 403),
        (format!("/rustfs/admin/v5/buckets/other?{query}"), 403),
    ] {
        let mut request = wire(&signed);
        *request.uri_mut() = changed.parse().expect("changed bucket URI");
        let rejected = service.exchange(request);
        assert_eq!(rejected.status, status, "{changed}");
        assert!(rejected.asked.is_empty() && rejected.reached.is_empty());
    }
}

#[test]
fn bucket_deletions_preserve_the_signed_request_id_for_host_validation() {
    let etag = format!("etag=%22{}%22", "a".repeat(64));
    let id = "acb40f86-0490-4f56-9fb5-9d788e1d3945";
    let single = format!("{etag}&requestId={id}");
    for (suffix, operation, action) in [
        ("", "rustfs:DeleteV5BucketsByBucket", "s3:DeleteBucket"),
        (
            "/replicationTargets/arn%3Arustfs%3Areplication%3A%3Aremote%3Aarchive",
            "rustfs:DeleteV5BucketsByBucketReplicationTargetsByTarget",
            "admin:SetBucketTarget",
        ),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos{suffix}");
        let service = assemble_with_policy(move |_, asked| asked == action);
        for query in [&etag, &single] {
            let signed = ContextRequest::delete(HOST, &path, query).signed(REGION);
            let accepted = service.exchange(wire(&signed));
            assert_eq!(accepted.status, 200);
            assert_eq!(accepted.reached, [operation]);
            assert_eq!(accepted.handed[0].raw_query, *query);
            assert_eq!(accepted.handed[0].bucket.as_deref(), Some("photos"));
        }
        let signed = ContextRequest::delete(HOST, &path, &single).signed(REGION);
        for (query, status) in [
            (single.replace(id, "dadcd32a-e595-4809-99d8-3c0bbc98fc15"), 403),
            (format!("{single}&requestId={id}"), 400),
            (format!("{single}&request%49d={id}"), 400),
        ] {
            let mut changed = wire(&signed);
            *changed.uri_mut() = format!("{path}?{query}").parse().expect("changed query");
            let rejected = service.exchange(changed);
            assert_eq!(rejected.status, status);
            assert!(rejected.reached.is_empty());
        }
    }
}

#[test]
fn signed_bucket_mutations_preserve_optional_request_ids_and_kv_binding() {
    let id = "acb40f86-0490-4f56-9fb5-9d788e1d3945";
    let etag = format!("\"{}\"", "b".repeat(64));
    let tags = json!([{"key":"team","value":"blue"}]);
    let service = assemble(true);
    for (suffix, operation, body) in [
        (
            "settings",
            settings::NAME,
            json!({"name":"buckets/photos/settings","etag":etag,"tags":tags}),
        ),
        ("settings:clear", clear::NAME, json!({"section":"tags","etag":etag})),
        ("backfill:cancel", cancel::NAME, json!({"runId":"70426b10-d1e8-4038-89ff-63677d36d2bb"})),
        (
            "lifecycle:saveRule",
            save_lifecycle::NAME,
            json!({"kind":"HOURLY","intent":"CREATE","etag":etag,"rule":{"id":"logs","status":"Enabled","hours":1,"filter":{"prefix":"logs/"}}}),
        ),
        (
            "lifecycle:removeRule",
            remove_lifecycle::NAME,
            json!({"kind":"HOURLY","ruleId":"logs","etag":etag}),
        ),
        ("replication:removeRule", remove_replication::NAME, json!({"ruleId":"logs","etag":etag})),
        ("objects:modifyTags", tags::NAME, json!({"object":"old/file","etag":etag,"upsert":tags})),
        (
            "objectDeletions",
            "rustfs:PostV5BucketsByBucketObjectDeletions",
            json!({"scope":"SELECTION","objects":[{"object":"logs"}],"allVersions":false,"confirm":true}),
        ),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/{suffix}");
        for with_id in [false, true] {
            let mut input = body.clone();
            let (method, query) = match suffix {
                "settings" => (
                    Method::PATCH,
                    if with_id {
                        format!("updateMask=tags&requestId={id}")
                    } else {
                        "updateMask=tags".to_owned()
                    },
                ),
                "objectDeletions" => {
                    if with_id {
                        input["bindingEtag"] = json!(etag);
                    }
                    (Method::POST, format!("requestId={id}"))
                }
                _ => {
                    if with_id {
                        input["requestId"] = json!(id);
                    }
                    (Method::POST, String::new())
                }
            };
            let uri = if query.is_empty() {
                path.clone()
            } else {
                format!("{path}?{query}")
            };
            let bytes = Bytes::from(serde_json::to_vec(&input).expect("request JSON"));
            let signed = || signed_json_method(method.clone(), &uri, bytes.clone(), digest(&bytes), true);
            let accepted = service.exchange(signed());
            assert_eq!(accepted.status, 200, "{uri}");
            assert_eq!(accepted.reached, [operation]);
            assert_eq!(accepted.handed[0].raw_query, query);
            assert_eq!(accepted.handed[0].bucket.as_deref(), Some("photos"));
            assert_eq!(service.admin.stored_bodies.lock().expect("recorded body").pop(), Some(bytes.clone()));
            if !with_id {
                continue;
            }
            let mut changed = signed();
            let status = if suffix == "settings" {
                *changed.uri_mut() = format!("{path}?updateMask=tags").parse().expect("changed URI");
                403
            } else {
                let field = if suffix == "objectDeletions" {
                    "bindingEtag"
                } else {
                    "requestId"
                };
                input[field] = json!(input[field].as_str().expect("text field").replace(['a', 'b'], "c"));
                *changed.body_mut() = Bytes::from(serde_json::to_vec(&input).expect("changed body"));
                400
            };
            let rejected = service.exchange(changed);
            assert_eq!(rejected.status, status);
            assert!(rejected.reached.is_empty());
        }
    }
}

#[test]
fn bucket_action_modify_tags_binds_the_version_and_rejects_added_queries() {
    let path = "/rustfs/admin/v5/buckets/photos/objects:modifyTags";
    let body = Bytes::from(
        serde_json::to_vec(&serde_json::json!({
            "object":"proof/key","versionId":"null","etag":format!("\"{}\"", "a".repeat(64)),
            "upsert":[{"key":"team","value":"alpha"}],"remove":["stale"]
        }))
        .expect("tag changes"),
    );
    let signed = || signed_json(path, body.clone(), digest(&body), true);
    let service = assemble(true);
    let accepted = service.exchange(signed());
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.reached, ["rustfs:PostV5BucketsByBucketObjectsModifyTags"]);
    assert_eq!(accepted.handed[0].bucket.as_deref(), Some("photos"));
    assert!(accepted.handed[0].raw_query.is_empty());
    let denied = assemble_with_policy(|_, action| action == "s3:PutObject").exchange(signed());
    assert_eq!(denied.status, 403);
    assert!(!denied.asked.is_empty() && denied.reached.is_empty());
    for changed in [
        format!("{path}?versionId=null"),
        format!("{path}?requestId=x"),
        path.replace("photos", "other"),
        path.replace("modifyTags", "inspect"),
    ] {
        let mut request = signed();
        *request.uri_mut() = changed.parse().expect("changed tag URI");
        let rejected = service.exchange(request);
        assert_eq!(rejected.status, 403, "{changed}");
        assert!(rejected.asked.is_empty() && rejected.reached.is_empty());
    }
    let mut request = signed();
    *request.body_mut() = Bytes::from(String::from_utf8(body.to_vec()).expect("tag JSON").replace("null", "else"));
    let rejected = service.exchange(request);
    assert_eq!(rejected.status, 400);
    assert!(rejected.reached.is_empty());
}

#[test]
fn bucket_action_zip_preserves_the_optional_request_id_and_refuses_retargeting() {
    let path = "/rustfs/admin/v5/objectZipDownloads";
    let query = "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945";
    let target = format!("{path}?{query}");
    let body = Bytes::from_static(br#"{"bucket":"photos","objects":[{"object":"folder/report + %.txt"}]}"#);
    let signed = |uri: &str| signed_json(uri, body.clone(), digest(&body), true);
    let service = assemble(true);
    for (uri, expected) in [(path, ""), (target.as_str(), query)] {
        let accepted = service.exchange(signed(uri));
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.reached, ["rustfs:PostV5ObjectZipDownloads"]);
        assert_eq!(accepted.handed[0].raw_query, expected);
        assert!(accepted.handed[0].bucket.is_none());
    }
    let denied = assemble_with_policy(|_, action| action == "s3:DeleteBucket").exchange(signed(&target));
    assert_eq!(denied.status, 403);
    assert!(!denied.asked.is_empty() && denied.reached.is_empty());
    for (changed, status) in [
        (path.to_owned(), 403),
        (target.replace("acb40f86", "b6a5096a"), 403),
        (format!("{target}&{query}"), 400),
        (format!("{target}&request%49d=x"), 400),
        (format!("{target}&bucket=other"), 403),
    ] {
        let mut request = signed(&target);
        *request.uri_mut() = changed.parse().expect("changed ZIP URI");
        let rejected = service.exchange(request);
        assert_eq!(rejected.status, status, "{changed}");
        assert!(rejected.asked.is_empty() && rejected.reached.is_empty());
    }
}
