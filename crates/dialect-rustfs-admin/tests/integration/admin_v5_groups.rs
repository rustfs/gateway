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

//! Native v5 IAM group writes.
//!
//! Responsible for: the literal group action suffix, service permission and buffered request type.
//! NOT responsible for: IAM state, JSON validation or the provider's revision comparison.
//! Upstream: the native dialect and shared test resolver. Downstream: nothing.

use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

use super::resolver;

#[test]
fn native_v5_group_creation_is_a_signed_collection_write() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let operation = "rustfs:PostV5Groups";
    assert_eq!(resolve("POST", "/rustfs/admin/v5/groups?groupId=engineering"), Some(operation));
    for path in ["/minio/admin/v5/groups", "/rustfs/admin/v5/groups/"] {
        assert_eq!(resolve("POST", path), Some("rustfs:AdminFallback"));
    }
    let row = &native::ops::post_v5_groups::RECORD;
    assert_eq!(row.rustfs_handler, "CreateGroupV5Handler");
    assert_eq!((row.method, row.path, row.group), ("POST", "/rustfs/admin/v5/groups", "admin_v5"));
    assert_eq!(row.action, "admin:AddUserToGroup");
    assert_eq!(row.retained, ["group-create-only"]);
    assert_eq!((row.request_body, row.response_body), (BodyKind::Buffered, BodyKind::Buffered));
    assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
    assert!(!row.anonymous && !row.caller_secret);
}

#[test]
fn deletion_requires_one_named_group_and_no_body() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let row = &native::ops::delete_v5_groups_by_group::RECORD;
    assert_eq!(
        resolve("DELETE", "/rustfs/admin/v5/groups/ops%2Bblue?etag=x"),
        Some("rustfs:DeleteV5GroupsByGroup")
    );
    assert_eq!(
        (row.method, row.path, row.rustfs_handler),
        ("DELETE", "/rustfs/admin/v5/groups/{group}", "DeleteGroupV5Handler")
    );
    assert_eq!(row.action, "admin:RemoveUserFromGroup");
    assert_eq!(row.retained, ["empty-group-revision"]);
    assert_eq!((row.request_body, row.response_body), (BodyKind::NotRead, BodyKind::Buffered));
    assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
    assert!(!row.anonymous && !row.caller_secret);
    for path in [
        "/rustfs/admin/v5/groups",
        "/rustfs/admin/v5/groups/team/extra",
        "/minio/admin/v5/groups/team",
    ] {
        assert_eq!(resolve("DELETE", path), Some("rustfs:AdminFallback"), "{path}");
    }
}

#[test]
fn batch_membership_changes_require_the_exact_collection_action() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let operation = "rustfs:PostV5GroupsBatchModifyMembers";
    let path = "/rustfs/admin/v5/groups:batchModifyMembers";
    assert_eq!(resolve("POST", path), Some(operation));
    assert_eq!(resolve("POST", "/rustfs/admin/v5/groups"), Some("rustfs:PostV5Groups"));
    assert_eq!(resolve("GET", "/rustfs/admin/v5/groups"), Some("rustfs:GetV5Groups"));
    for method in ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"), "{method}");
    }
    for other in [
        "/minio/admin/v5/groups:batchModifyMembers",
        "/rustfs/admin/v3/groups:batchModifyMembers",
        "/rustfs/admin/v5/groups%3AbatchModifyMembers",
        "/rustfs/admin/v5/groups:batch%4DodifyMembers",
        "/rustfs/admin/v5/groups/batchModifyMembers",
        "/rustfs/admin/v5/groups/:batchModifyMembers",
        "/rustfs/admin/v5/groups/team:batchModifyMembers",
        "/rustfs/admin/v5/groups:batchmodifymembers",
        "/rustfs/admin/v5/groups:batchModifyMembers/",
        "/rustfs/admin/v5/groups:batchModifyMembersExtra",
    ] {
        assert_eq!(resolve("POST", other), Some("rustfs:AdminFallback"), "{other}");
    }
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("batch route");
    assert_eq!((row.method, row.path, row.group), ("POST", path, "admin_v5"));
    assert_eq!(row.rustfs_handler, "BatchModifyGroupMembersV5Handler");
    assert_eq!(row.ruled, Some("MultipleActions"));
    assert_eq!(row.action, "anyOf(admin:AddUserToGroup, admin:RemoveUserFromGroup)");
    assert_eq!(row.retained, ["group-batch-member-authorization", "group-update-revision"]);
    assert_eq!((row.request_body, row.response_body), (BodyKind::Buffered, BodyKind::Buffered));
    assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
    assert!(!row.anonymous && !row.caller_secret);
}

#[test]
fn group_batch_receipts_keep_their_owner_and_action_checks() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let list = &native::ops::get_v5_operations::RECORD;
    assert_eq!(resolve("GET", "/rustfs/admin/v5/operations"), Some(list.operation));
    assert_eq!(
        list.action,
        "anyOf(s3:GetReplicationConfiguration, admin:AddUserToGroup, admin:RemoveUserFromGroup, s3:CreateBucket, s3:PutBucketVersioning, s3:PutBucketObjectLockConfiguration, admin:SetBucketQuota, s3:ListBucket, s3:ListBucketVersions, s3:DeleteObject, s3:DeleteObjectVersion, s3:GetObject, s3:GetObjectVersion, s3:PutObject, s3:GetObjectTagging, s3:GetObjectVersionTagging, s3:PutObjectTagging, s3:AbortMultipartUpload, kms:Decrypt, kms:GenerateDataKey, admin:GetBucketOnDemandMigration, admin:SiteReplicationOperation, admin:ImportBucketMetadata, admin:SetTier, admin:RepairReplicationMetadata, admin:SiteReplicationAdd, admin:SiteReplicationRemove, admin:Decommission, admin:ConfigUpdate, admin:Rebalance, admin:OBDInfo, admin:Profiling, admin:AttachUserOrGroupPolicy, admin:DeleteUser, admin:RemoveServiceAccount, admin:ImportIAM)"
    );
    for row in [
        list,
        &native::ops::get_v5_operations_by_operation::RECORD,
        &native::ops::post_v5_operations_by_operation_cancel::RECORD,
        &native::ops::get_v5_operations_by_operation_results::RECORD,
    ] {
        assert_eq!(row.ruled, Some("ContextualAuthorization"));
        assert!(row.retained.contains(&"group-batch-owner-and-actions"), "{}", row.operation);
        assert_eq!(row.retained.contains(&"group-batch-result-read"), row.path.ends_with("/results"));
    }
}

#[test]
fn group_actions_require_the_exact_terminal_suffix() {
    use native::ops::{
        post_v5_groups_by_group_add_members, post_v5_groups_by_group_disable, post_v5_groups_by_group_enable,
        post_v5_groups_by_group_remove_members,
    };
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let fallback = Some("rustfs:AdminFallback");
    for (suffix, row, permission) in [
        ("addMembers", &post_v5_groups_by_group_add_members::RECORD, "admin:AddUserToGroup"),
        (
            "removeMembers",
            &post_v5_groups_by_group_remove_members::RECORD,
            "admin:RemoveUserFromGroup",
        ),
        ("enable", &post_v5_groups_by_group_enable::RECORD, "admin:EnableGroup"),
        ("disable", &post_v5_groups_by_group_disable::RECORD, "admin:DisableGroup"),
    ] {
        assert_eq!(row.path, format!("/rustfs/admin/v5/groups/{{group}}:{suffix}"));
        assert_eq!((row.method, row.group, row.action), ("POST", "admin_v5", permission));
        assert_eq!(row.rustfs_handler, "GroupMutationV5Handler");
        assert_eq!(row.retained, ["group-update-revision"]);
        assert_eq!((row.request_body, row.response_body), (BodyKind::Buffered, BodyKind::Buffered));
        assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        for group in ["ops+blue", "ops%2Bblue", "ops:enable", "ops%3Aenable"] {
            let path = format!("/rustfs/admin/v5/groups/{group}:{suffix}");
            assert_eq!(resolve("POST", &path), Some(row.operation), "{path}");
            assert_eq!(resolve("GET", &path), Some("rustfs:GetV5GroupsByGroup"));
            // DELETE treats the entire segment as the group ID, never as a POST action.
            assert_eq!(resolve("DELETE", &path), Some("rustfs:DeleteV5GroupsByGroup"));
        }
        for path in [
            format!("/minio/admin/v5/groups/team:{suffix}"),
            format!("/rustfs/admin/v5/groups/team%3A{suffix}"),
            format!("/rustfs/admin/v5/groups/:{suffix}"),
            format!("/rustfs/admin/v5/groups/%2e%2e:{suffix}"),
            format!("/rustfs/admin/v5/groups/ops%2Fblue:{suffix}"),
            format!("/rustfs/admin/v5/groups/team:{suffix}/"),
            format!("/rustfs/admin/v5/groups/team:{suffix}Extra"),
        ] {
            assert_eq!(resolve("POST", &path), fallback, "{path}");
        }
    }
}
