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
            assert_eq!(resolve("DELETE", &path), fallback);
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
