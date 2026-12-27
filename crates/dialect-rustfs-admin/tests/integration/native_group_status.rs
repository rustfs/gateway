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

//! Native group and user status routing and the host’s current v3 permission declarations.
//!
//! Responsible for: verifying that both raw and percent-encoded `status=enabled` / `status=disabled`
//! query spellings select the matching native operation on both admin aliases, while unknown,
//! trailing-space, double-encoded, missing, or repeated `status` queries fall through to
//! `rustfs:AdminFallback`.
//! NOT responsible for: authentication or IAM policy evaluation (`rustfs-gateway-goldens`).
//! Upstream: `super` and `rustfs_gateway_dialect_rustfs_admin::native`.
//! Downstream: nothing.

#[test]
fn native_group_status_routes_both_raw_and_percent_encoded_status_spellings() {
    use rustfs_gateway_dialect_rustfs_admin::native::{self, ops};

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    let path = "/rustfs/admin/v3/set-group-status";
    let alias = "/minio/admin/v3/set-group-status";

    for (operation, action, spellings) in [
        (
            ops::put_v3_set_group_status_enabled::NAME,
            "admin:EnableGroup",
            &[
                "group=ops&status=enabled",
                "group=ops&status=%65nabled",
                "group=ops&status=en%61bl%65%64",
                "status=%65%6E%61%62%6C%65%64&group=ops",
            ][..],
        ),
        (
            ops::put_v3_set_group_status_disabled::NAME,
            "admin:DisableGroup",
            &[
                "group=ops&status=disabled",
                "group=ops&status=%64isabled",
                "group=ops&status=dis%61bl%65%64",
                "status=%64%69%73%61%62%6C%65%64&group=ops",
            ][..],
        ),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .unwrap_or_else(|| panic!("missing {operation}"));
        assert_eq!((row.method, row.path, row.alias), ("PUT", path, Some(alias)));
        assert_eq!((row.action, row.ruled), (action, Some("MultipleActions")));
        assert!(!row.anonymous);
        for prefix in [path, alias] {
            for query in spellings {
                let target = format!("{prefix}?{query}");
                assert_eq!(resolve("PUT", &target), Some(operation), "PUT {target}");
                assert_eq!(resolve("POST", &target), Some("rustfs:AdminFallback"), "POST {target}");
            }
        }
    }

    for prefix in [path, alias] {
        for rejected in [
            "",
            "?group=ops",
            "?group=ops&status=other",
            "?group=ops&status=%2565nabled",
            "?group=ops&status=enabled+",
            "?group=ops&status=enabled%20",
            "?group=ops&status=enabled&status=disabled",
            "?group=ops&status=enabled&status=enabled",
        ] {
            let target = format!("{prefix}{rejected}");
            assert_eq!(resolve("PUT", &target), Some("rustfs:AdminFallback"), "PUT {target}");
        }
    }
}

#[test]
fn native_group_status_retains_the_handlers_status_specific_action() {
    use rustfs_gateway_dialect_rustfs_admin::native;

    let rows: Vec<_> = native::ROUTES
        .iter()
        .filter(|row| row.path == "/rustfs/admin/v3/set-group-status")
        .collect();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.method, "PUT");
        assert_eq!(row.alias, Some("/minio/admin/v3/set-group-status"));
        assert_eq!(row.retained, ["group-status-action"]);
        match row.query {
            Some(("status", "enabled")) => assert_eq!(row.action, "admin:EnableGroup"),
            Some(("status", "disabled")) => assert_eq!(row.action, "admin:DisableGroup"),
            _ => panic!("unexpected group status selector"),
        }
    }
}

#[test]
fn native_user_status_routes_select_the_decoded_direction_and_keep_the_self_check() {
    use rustfs_gateway_dialect_rustfs_admin::native;
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    for (status, encoded, operation, action) in [
        ("enabled", "%65nabled", "rustfs:PutV3SetUserStatusEnabled", "admin:EnableUser"),
        ("disabled", "%64isabled", "rustfs:PutV3SetUserStatusDisabled", "admin:DisableUser"),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("user status");
        assert_eq!(row.query, Some(("status", status)));
        assert_eq!(row.action, action);
        assert_eq!(row.ruled, Some("MultipleActions"));
        assert_eq!(row.retained, ["user-status-action", "self-or-parent"]);
        assert!(!row.anonymous);
        for prefix in ["/rustfs", "/minio"] {
            let path = format!("{prefix}/admin/v3/set-user-status?accessKey=user");
            for value in [status, encoded] {
                assert_eq!(resolve("PUT", &format!("{path}&status={value}")), Some(operation));
            }
            for invalid in ["", "&status=on", "&status=%2565nabled", "&status=enabled&status=disabled"] {
                assert_eq!(resolve("PUT", &format!("{path}{invalid}")), Some("rustfs:AdminFallback"));
            }
        }
    }
}

#[test]
fn native_admin_permissions_follow_the_current_host_policy() {
    use rustfs_gateway_dialect_rustfs_admin::native::ROUTES;
    for (method, suffix, action) in [
        ("GET", "inspect-data", "admin:InspectData"),
        ("POST", "inspect-data", "admin:InspectData"),
        ("GET", "list-remote-targets", "admin:GetBucketTarget"),
        ("PUT", "site-replication/peer/edit", "admin:SiteReplicationOperation"),
        ("GET", "decommission/status", "anyOf(admin:ServerInfo, admin:Decommission)"),
    ] {
        let path = format!("/rustfs/admin/v3/{suffix}");
        let row = ROUTES
            .iter()
            .find(|row| row.method == method && row.path == path)
            .expect("native v3 route");
        assert_eq!(row.action, action);
        assert_eq!(row.ruled, (suffix == "decommission/status").then_some("MultipleActions"));
    }
    for (value, action) in [
        ("restart", "admin:ServiceRestart"),
        ("stop", "admin:ServiceStop"),
        ("freeze", "admin:ServiceFreeze"),
        ("unfreeze", "admin:ServiceFreeze"),
    ] {
        let row = ROUTES
            .iter()
            .find(|row| row.path == "/rustfs/admin/v3/service" && row.query == Some(("action", value)))
            .expect("service action");
        assert_eq!((row.method, row.action, row.ruled), ("POST", action, Some("MultipleActions")));
    }
}
