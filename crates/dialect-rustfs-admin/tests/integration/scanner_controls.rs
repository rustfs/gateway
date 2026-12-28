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

//! Native scanner progress and speed control route declarations.
//!
//! Responsible for: verifying that both scanner reads require signed `admin:ServerInfo`, the
//! speed control update requires signed `admin:ConfigUpdate` with a buffered body, both admin
//! aliases resolve to the same operation, and wrong methods or extra path segments do not.
//! NOT responsible for: authentication or IAM policy evaluation (`rustfs-gateway-goldens`).
//! Upstream: `super` and `rustfs_gateway_dialect_rustfs_admin::native`.
//! Downstream: nothing.

#[test]
fn native_scanner_progress_and_config_routes_require_server_info_and_config_update() {
    use rustfs_gateway_core::Operation;
    use rustfs_gateway_core::codec::{OperationCodec, RequestBodyMode};
    use rustfs_gateway_dialect_rustfs_admin::BodyKind;
    use rustfs_gateway_dialect_rustfs_admin::native::{self, ops};

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    for (method, path, operation, action, rejected) in [
        (
            "GET",
            "/rustfs/admin/v3/scanner/progress",
            ops::get_v3_scanner_progress::NAME,
            "admin:ServerInfo",
            "PUT",
        ),
        (
            "GET",
            "/rustfs/admin/v3/scanner/config",
            ops::get_v3_scanner_config::NAME,
            "admin:ServerInfo",
            "PUT",
        ),
        (
            "PUT",
            "/rustfs/admin/v3/scanner/config",
            ops::put_v3_scanner_config::NAME,
            "admin:ConfigUpdate",
            "GET",
        ),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.method == method && row.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        let alias = path.replacen("/rustfs/", "/minio/", 1);
        assert_eq!(row.operation, operation);
        assert_eq!(row.alias, Some(alias.as_str()));
        assert_eq!(row.action, action);
        assert_eq!(
            row.request_body,
            if method == "PUT" {
                BodyKind::Buffered
            } else {
                BodyKind::NotRead
            }
        );
        assert_eq!(row.response_body, BodyKind::Buffered);
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert!(row.bucket.is_none());
        for spelling in [path, &alias] {
            assert_eq!(resolve(method, spelling), Some(operation));
            assert_ne!(resolve(rejected, spelling), Some(operation));
            assert_ne!(resolve(method, &format!("{spelling}/extra")), Some(operation));
        }
    }
    for floor in [
        ops::get_v3_scanner_progress::GetV3ScannerProgress::floor(),
        ops::get_v3_scanner_config::GetV3ScannerConfig::floor(),
        ops::put_v3_scanner_config::PutV3ScannerConfig::floor(),
    ] {
        assert!(floor.requires_sigv4_under_every_policy());
        assert!(!floor.allows_anonymous());
        assert!(!floor.allowed_schemes().allows_presigned());
    }
    assert_eq!(ops::get_v3_scanner_progress::GetV3ScannerProgress::REQUEST_BODY, RequestBodyMode::None);
    assert_eq!(ops::get_v3_scanner_config::GetV3ScannerConfig::REQUEST_BODY, RequestBodyMode::None);
    assert_eq!(ops::put_v3_scanner_config::PutV3ScannerConfig::REQUEST_BODY, RequestBodyMode::Full);
}

#[test]
fn v5_scanner_controls_are_signed_host_operations_without_legacy_aliases() {
    use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    let s3 = super::resolver(None);
    for (method, path, name, action, body) in [
        (
            "GET",
            "/rustfs/admin/v5/scanner/progress",
            "rustfs:GetV5ScannerProgress",
            "admin:ServerInfo",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "/rustfs/admin/v5/scanner/config",
            "rustfs:GetV5ScannerConfig",
            "admin:ServerInfo",
            BodyKind::NotRead,
        ),
        (
            "PUT",
            "/rustfs/admin/v5/scanner/config",
            "rustfs:PutV5ScannerConfig",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
        ),
    ] {
        let row = native::host_routes()
            .find(|row| row.method == method && row.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        assert_eq!(row.operation, name);
        assert_eq!(row.action, action);
        assert_eq!(row.request_body, body);
        assert_eq!(row.response_body, BodyKind::Buffered);
        assert!(row.alias.is_none() && row.bucket.is_none() && !row.anonymous && !row.caller_secret);
        assert_eq!(resolve(method, path), Some(name));
        assert_ne!(resolve(method, &path.replacen("/rustfs/", "/minio/", 1)), Some(name));
        assert_ne!(resolve("DELETE", path), Some(name));
        assert_ne!(s3(method, path), Some(name));
    }
}
