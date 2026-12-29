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

//! Responsible for: the signed server-license read and import routes on the v5 management endpoint.
//! NOT responsible for: license validation, storage, or IAM evaluation in RustFS.
//! Upstream: the native RustFS admin dialect and the integration resolver.
//! Downstream: nothing.

#[test]
fn server_license_routes_keep_read_and_update_authority_separate() {
    use native::ops::{get_v5_server_license::GetV5ServerLicense, post_v5_server_license_import::PostV5ServerLicenseImport};
    use rustfs_gateway_core::Operation;
    use rustfs_gateway_core::codec::{OperationCodec, RequestBodyMode};
    use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

    let dialect = native::dialect().expect("native dialect");
    let resolve = super::resolver(Some(&dialect));
    let show = "/rustfs/admin/v5/serverLicense";
    let import = "/rustfs/admin/v5/serverLicense:import";
    for (method, path, action, body) in [
        ("GET", show, "admin:ServerInfo", BodyKind::NotRead),
        ("POST", import, "admin:ConfigUpdate", BodyKind::Buffered),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|r| r.method == method && r.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        assert_eq!(row.alias, None);
        assert_eq!(row.action, action);
        assert_eq!(row.request_body, body);
        assert_eq!(row.response_body, BodyKind::Buffered);
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert!(row.bucket.is_none());
        assert_eq!(resolve(method, path), Some(row.operation));
        for rejected in ["GET", "PUT", "POST", "PATCH", "DELETE", "HEAD"] {
            if rejected != method {
                assert_ne!(resolve(rejected, path), Some(row.operation));
            }
        }
        assert_ne!(resolve(method, &path.replace("/rustfs/", "/minio/")), Some(row.operation));
        assert_ne!(resolve(method, &format!("{path}/extra")), Some(row.operation));
        assert_ne!(resolve(method, &format!("{path}s")), Some(row.operation));
    }
    for method in ["GET", "PUT"] {
        assert_eq!(resolve(method, "/rustfs/admin/v3/license"), Some("rustfs:AdminFallback"));
    }
    for floor in [GetV5ServerLicense::floor(), PostV5ServerLicenseImport::floor()] {
        assert!(floor.requires_sigv4_under_every_policy());
        assert!(!floor.allows_anonymous());
        assert!(!floor.allowed_schemes().allows_presigned());
    }
    assert_eq!(GetV5ServerLicense::REQUEST_BODY, RequestBodyMode::None);
    assert_eq!(PostV5ServerLicenseImport::REQUEST_BODY, RequestBodyMode::Full);
}
