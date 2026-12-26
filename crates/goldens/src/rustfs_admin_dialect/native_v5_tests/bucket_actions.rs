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

//! Signed bucket deletion, object tag changes and ZIP download requests.
//!
//! Responsible for: the exact query, selected bucket, signed JSON and route permissions handed to RustFS.
//! NOT responsible for: comparing the stored revision or authorizing each object in a ZIP.
//! Upstream: the native v5 recording service. Downstream: the golden test runner.

use super::{Bytes, ContextRequest, REGION, assemble, assemble_with_policy, digest, signed_json, wire};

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
