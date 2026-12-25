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

//! Native `PUT /rustfs/admin/v3/set-group-status` query-decoded routing tests.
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
