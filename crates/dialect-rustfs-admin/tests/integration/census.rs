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

//! The dialect's census against ADR-0024's plan: which groups are declared at which order, which
//! are pending, which operations bind a bucket (ADR-0030, ADR-0031), and which prefixes the
//! dialect claims, the table catalog's among them (rustfs/gateway#1232).
//!
//! Responsible for: those assertions over `ROUTES`, `PENDING`, `CLAIMS` and the assembled dialect.
//! NOT responsible for: routing (`super`), or the binding to the inventory (goldens).
//! Upstream: `super`. Downstream: nothing.

use std::collections::{BTreeMap, BTreeSet};

use rustfs_gateway_core::codec::RequestBodyMode;
use rustfs_gateway_core::dialect::BucketParam;
use rustfs_gateway_core::op::Operation;
use rustfs_gateway_dialect_rustfs_admin::ops::admin_fallback::AdminFallback;
use rustfs_gateway_dialect_rustfs_admin::ops::admin_v4_fallback::AdminV4Fallback;
use rustfs_gateway_dialect_rustfs_admin::ops::get_v3_object_zip_downloads_by_id_zip::GetV3ObjectZipDownloadsByIdZip as Download;
use rustfs_gateway_dialect_rustfs_admin::{
    AdminOperation, BodyKind, CLAIMS, FORM_ROUTES, OperationFold, PENDING, ROUTES, RouteRecord, STAYING, TABLE_CATALOG_PREFIXES,
    fold_every_operation,
};

use super::{HandlerDeadlineClass, OVERLAY, Predicate, ResourceShape, captured, declared, dialect, param, templates};

/// Positive and negative — exactly the twenty-two `{bucket}` and 55 `{warehouse}` templates bind
/// their bucket (`BucketParam::Path`) and exactly the two compat quota routes bind a `bucket` query
/// parameter (`BucketParam::Query`), all of orders 5 and 6; every other operation, `{prefix}`
/// templates included, stays service-level; and every claimed entry carries its operation's
/// binding, canonical row and alias alike (ADR-0025 (c), ADR-0026 (e), ADR-0027, ADR-0030, ADR-0031).
#[test]
fn exactly_the_bucket_and_warehouse_routes_bind_their_bucket() {
    let templated: Vec<&RouteRecord> = ROUTES.iter().filter(|record| record.path.contains('{')).collect();
    assert_eq!(templated.len(), 121);
    let mut by_path = 0;
    let mut by_query = 0;
    for record in ROUTES {
        let names_bucket = record
            .path
            .split('/')
            .filter_map(param)
            .find(|segment| ["bucket", "warehouse"].contains(segment));
        let expected = match (names_bucket, record.path) {
            (Some("bucket"), _) => Some(BucketParam::Path("bucket")),
            (Some(_), _) => Some(BucketParam::Path("warehouse")),
            (None, "/rustfs/admin/v3/get-bucket-quota" | "/rustfs/admin/v3/set-bucket-quota") => {
                Some(BucketParam::Query("bucket"))
            }
            (None, _) => None,
        };
        assert_eq!(record.bucket, expected, "{}", record.operation);
        match record.bucket {
            Some(BucketParam::Path(_)) => by_path += 1,
            Some(BucketParam::Query(_)) => by_query += 1,
            None => {}
        }
        if record.bucket.is_some() {
            assert!(matches!(record.order, 5 | 6), "{}", record.operation);
            assert!(!record.anonymous, "{}", record.operation);
        }
    }
    assert_eq!((by_path, by_query), (22 + 55, 2));
    let dialect = dialect();
    let mut entries = 0;
    let mut synthetic = Vec::new();
    for operation in dialect.claimed_operations() {
        if ["rustfs:AdminV4Fallback", "rustfs:AdminFallback"].contains(&operation.name()) {
            let count = operation
                .entries()
                .iter()
                .map(|entry| {
                    assert_eq!(entry.bucket_param(), None, "{}", operation.name());
                    1
                })
                .sum::<usize>();
            synthetic.push((operation.name(), count));
            continue;
        }
        let record = ROUTES
            .iter()
            .find(|record| record.operation == operation.name())
            .expect("a record per claimed operation");
        for entry in operation.entries() {
            assert_eq!(entry.bucket_param(), record.bucket, "{}", record.operation);
            entries += 1;
        }
    }
    assert_eq!(entries, 670);
    assert_eq!(synthetic, [("rustfs:AdminV4Fallback", 6), ("rustfs:AdminFallback", 6)]);
}

/// Positive — every order of ADR-0024's plan is declared, each inventory route once (the service
/// command as its four forms; the table catalog's compat rows as aliases), no group is pending,
/// exactly the four `/health` routes stay with RustFS, each with its recorded reason (ADR-0032),
/// the STS endpoint ADR-0032 (b) left with RustFS is served behind its form claim (ADR-0041), and
/// the object-zip-download pair it left there is claimed (rustfs/backlog#2753).
#[test]
fn every_order_is_declared_and_four_routes_stay_with_rustfs() {
    let order_seven = ["oidc", "sts", "object_zip_download"];
    let order_five = [
        "bucket_recovery",
        "durability_handler",
        "heal",
        "integrity",
        "on_demand_migration",
        "quota_handler",
        "usage_prefix",
    ];
    let order_four = ["account", "idp_compat", "mfa", "replication_handler", "user"];
    let order_three = [
        "audit",
        "batch_job",
        "config_admin",
        "gateway_key_inventory",
        "ilm_transition",
        "kms",
        "plugin_attempt",
        "plugin_delegation",
        "plugins_instances",
        "pools",
        "scanner",
        "site_replication",
        "tier",
    ];
    let mut by_group: BTreeMap<&str, BTreeSet<(&str, &str)>> = BTreeMap::new();
    for record in ROUTES {
        by_group.entry(record.group).or_default().insert((record.method, record.path));
        let order = match record.group {
            "system" => 1,
            group if order_three.contains(&group) => 3,
            group if order_four.contains(&group) => 4,
            group if order_five.contains(&group) => 5,
            "table_catalog" => 6,
            group if order_seven.contains(&group) => 7,
            "health" => 8,
            _ => 2,
        };
        assert_eq!(record.order, order, "{}", record.operation);
    }
    let counts: Vec<(&str, usize)> = by_group.iter().map(|(group, routes)| (*group, routes.len())).collect();
    assert_eq!(
        counts,
        [
            ("account", 2),
            ("audit", 3),
            ("batch_job", 5),
            ("bucket_meta", 4),
            ("bucket_recovery", 1),
            ("cluster_snapshot", 1),
            ("config_admin", 9),
            ("diagnostics", 12),
            ("durability_handler", 3),
            ("extensions", 2),
            ("gateway_key_inventory", 1),
            ("heal", 7),
            ("health", 2),
            ("idp_compat", 13),
            ("ilm_transition", 11),
            ("inspect_archive", 1),
            ("integrity", 5),
            ("kms", 35),
            ("mfa", 8),
            ("module_switch", 2),
            ("object_data_cache", 2),
            ("object_zip_download", 2),
            ("oidc", 8),
            ("on_demand_migration", 6),
            ("plugin_attempt", 1),
            ("plugin_delegation", 9),
            ("plugins_catalog", 1),
            ("plugins_instances", 4),
            ("pools", 6),
            ("profile_admin", 6),
            ("quota_handler", 8),
            ("rebalance", 3),
            ("replication_handler", 6),
            ("scanner", 5),
            ("site_replication", 22),
            ("sts", 1),
            ("system", 9),
            ("table_catalog", 56),
            ("tier", 9),
            ("tls_certificate", 2),
            ("tls_debug", 1),
            ("usage_prefix", 1),
            ("user", 38),
        ]
    );
    assert_eq!(ROUTES.len(), 336);
    assert!(PENDING.is_empty(), "{PENDING:?}");
    // 277 admin and profiling routes declared, the 112 table-catalog routes as 56 operations with
    // 56 alias rows, four routes that stay with RustFS (ADR-0032) and the form-claimed STS endpoint
    // (ADR-0041): the whole inventory.
    let staying: Vec<(&str, &str, &str)> = STAYING.iter().map(|route| (route.group, route.method, route.path)).collect();
    assert_eq!(
        staying,
        [
            ("health", "GET", "/health"),
            ("health", "GET", "/health/ready"),
            ("health", "HEAD", "/health"),
            ("health", "HEAD", "/health/ready"),
        ]
    );
    assert!(STAYING.iter().all(|route| route.reason.contains("ADR-00")));
    assert!(STAYING.iter().all(|route| {
        !ROUTES
            .iter()
            .any(|record| record.method == route.method && record.path == route.path)
    }));
    let formed: Vec<(&str, &str, &str)> = FORM_ROUTES
        .iter()
        .map(|route| (route.group, route.method, route.path))
        .collect();
    assert_eq!(formed, [("sts", "POST", "/")]);
    let declared: usize = by_group.values().map(BTreeSet::len).sum();
    assert_eq!(declared + 56 + STAYING.len() + FORM_ROUTES.len(), 394);
}

/// Positive and negative — names are unique, precedences strictly increase, and the overlay
/// records every operation exactly once, in the same order.
#[test]
fn names_and_precedences_are_unique_and_the_overlay_is_complete() {
    let declared = declared();
    let names: BTreeSet<&str> = declared.iter().map(|operation| operation.name).collect();
    assert_eq!(names.len(), declared.len());
    assert!(declared.windows(2).all(|pair| pair[0].precedence < pair[1].precedence));
    let recorded: Vec<(&str, u16)> = OVERLAY.operations.iter().map(|row| (row.name, row.precedence)).collect();
    let mut declared: Vec<(&str, u16)> = declared
        .iter()
        .map(|operation| (operation.name, operation.precedence))
        .collect();
    declared.extend([
        ("rustfs:AdminV4Fallback", u16::MAX - 1),
        ("rustfs:AdminFallback", u16::MAX),
        ("rustfs:StsFormPost", 99),
    ]);
    // Then the S3-shaped extension rows, in their own order (rustfs/backlog#2753).
    let dialect = dialect();
    declared.extend(
        dialect
            .operations()
            .iter()
            .map(|operation| (operation.name(), operation.entry().precedence)),
    );
    assert_eq!(recorded, declared);
    assert!(OVERLAY.operations.iter().all(|row| !row.evidence.is_empty()));
}

/// Positive — every operation declares what its record says: name, group, action, rows,
/// selector, secret, and a service-level resource under the `Standard` deadline.
#[test]
fn every_operation_declares_what_its_record_says() {
    let declared = declared();
    assert_eq!(declared.len(), ROUTES.len());
    for (operation, record) in declared.iter().zip(ROUTES) {
        let name = record.operation;
        assert_eq!(operation.name, name);
        assert_eq!(operation.group, record.group, "{name}");
        assert_eq!(operation.action.as_deref(), Some(record.action), "{name}");
        assert_eq!(operation.subject, record.subject, "{name}");
        assert_eq!(operation.bucket, record.bucket, "{name}");
        let resource = if record.bucket.is_some() {
            ResourceShape::Bucket
        } else {
            ResourceShape::Service
        };
        assert_eq!(operation.resource, Some(resource), "{name}");
        assert_eq!(operation.secret, record.caller_secret, "{name}");
        assert_eq!(operation.deadline, Some(HandlerDeadlineClass::Standard), "{name}");
        let native: Vec<String> = operation
            .rows
            .iter()
            .map(|row| {
                // Admin and table-catalog rows alike capture raw segments (ADR-0040).
                assert!(
                    !row.template
                        .split('/')
                        .any(|part| part.starts_with('{') && !part.starts_with("{+") && !part.starts_with("{*")),
                    "{name}: strict capture"
                );
                row.template.replace("{+", "{")
            })
            .collect();
        let recorded: Vec<String> = templates(record).into_iter().map(captured).collect();
        assert_eq!(native, recorded, "{name}");
        for row in operation.rows {
            match (row.selector, record.query) {
                ([Predicate::Method(method)], None) => assert_eq!(method.as_str(), record.method, "{name}"),
                ([Predicate::Method(method), Predicate::QueryEquals(key, value)], Some((k, v))) => {
                    assert_eq!((method.as_str(), *key, *value), (record.method, k, v), "{name}");
                }
                (selector, query) => panic!("{name}: selector {selector:?} for query {query:?}"),
            }
        }
    }
}

/// Positive — the dialect assembles, claiming exactly the two admin prefixes, the two
/// table-catalog prefixes and the two profiling triggers (ADR-0024, ADR-0031, ADR-0032).
#[test]
fn the_dialect_assembles_with_its_six_claims() {
    let _ = dialect();
    let prefixes: Vec<&str> = CLAIMS.iter().map(|claim| claim.prefix).collect();
    assert_eq!(
        prefixes,
        [
            "/rustfs/admin",
            "/minio/admin",
            "/_iceberg/v1",
            "/iceberg/v1",
            "/profile/cpu",
            "/profile/memory"
        ]
    );
}

/// Positive and negative — the table-catalog prefixes a RustFS assembly signs as generic SigV4
/// does are exactly the table catalog's two claims, and no admin or profiling claim
/// (rustfs/gateway#1232).
#[test]
fn the_table_catalog_prefixes_are_exactly_its_two_claims() {
    assert_eq!(TABLE_CATALOG_PREFIXES, ["/_iceberg/v1", "/iceberg/v1"]);
    for prefix in TABLE_CATALOG_PREFIXES {
        let claim = CLAIMS
            .iter()
            .find(|claim| claim.prefix == *prefix)
            .expect("a table-catalog prefix is a claim");
        assert!(claim.reason.contains("table catalog"), "{prefix}: {}", claim.reason);
    }
    for claim in CLAIMS.iter().filter(|claim| !TABLE_CATALOG_PREFIXES.contains(&claim.prefix)) {
        assert!(!claim.reason.contains("table catalog"), "{}", claim.prefix);
    }
}

/// Positive and negative — exactly the routes whose RustFS handler keeps a check the floor cannot
/// represent record it (rustfs/gateway#1232): the TLS certificate pair keeps RustFS's
/// native-listener TLS check, and the plugin-delegation routes keep RustFS's original-user check
/// (issue-attempt its built-in-IAM check too). The certificate POST hands its body on unread so
/// that check runs before anything reads a private key, while its record still says RustFS
/// buffers it; every other buffered operation is still buffered by the gateway.
#[test]
fn every_handler_retained_check_is_recorded() {
    const TLS: &[&str] = &["native-tls-listener"];
    const ORIGINAL: &[&str] = &["original-user"];
    let retained: Vec<(&str, &[&str])> = ROUTES
        .iter()
        .filter(|record| !record.retained.is_empty())
        .map(|record| (record.operation, record.retained))
        .collect();
    assert_eq!(
        retained,
        [
            ("rustfs:GetV3PluginDelegationsById", ORIGINAL),
            ("rustfs:GetV3TlsCertificateState", TLS),
            ("rustfs:PostV3PluginDelegations", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdIssueAttempt", &["original-user", "builtin-iam"][..]),
            ("rustfs:PostV3PluginDelegationsByIdRevoke", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdRunsCancel", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdRunsHistory", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdRunsPage", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdRunsQuery", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdRunsReplay", ORIGINAL),
            ("rustfs:PostV3PluginDelegationsByIdSubmit", ORIGINAL),
            ("rustfs:PostV3TlsCertificate", TLS),
        ]
    );
    struct BodyModes;
    impl OperationFold for BodyModes {
        type Carry = Vec<(&'static str, RequestBodyMode)>;
        fn step<O: AdminOperation>(&mut self, mut carry: Self::Carry) -> Self::Carry {
            carry.push((O::NAME, O::REQUEST_BODY));
            carry
        }
    }
    let modes = fold_every_operation(&mut BodyModes, Vec::new());
    let mode = |name: &str| modes.iter().find(|(operation, _)| *operation == name).map(|(_, mode)| *mode);
    assert_eq!(mode("rustfs:PostV3TlsCertificate"), Some(RequestBodyMode::Streaming));
    let publish = ROUTES
        .iter()
        .find(|record| record.operation == "rustfs:PostV3TlsCertificate")
        .expect("the certificate POST is declared");
    assert_eq!(publish.request_body, BodyKind::Buffered);
    for record in ROUTES.iter().filter(|record| record.request_body == BodyKind::Buffered) {
        if record.operation != "rustfs:PostV3TlsCertificate" {
            assert_eq!(mode(record.operation), Some(RequestBodyMode::Full), "{}", record.operation);
        }
    }
}

/// Positive and negative — every operation the fold declares requires SigV4 under every policy
/// except the four OIDC bootstrap operations, which admit an anonymous request, and the zip
/// download, whose bearer claim the requirement would refuse and which refuses SigV2 instead
/// (ADR-0052); and so do both admin fallbacks, which the fold does not declare. A new
/// admin operation therefore cannot be added without the requirement unless it joins one of
/// those two named exemptions (rustfs/gateway#1582).
#[test]
fn every_admin_operation_but_the_named_exemptions_requires_sigv4() {
    let declared = declared();
    let mut exempt: Vec<&str> = declared.iter().filter(|op| !op.sigv4).map(|op| op.name).collect();
    let mut expected: Vec<&str> = declared.iter().filter(|op| op.anonymous).map(|op| op.name).collect();
    assert_eq!(expected.len(), 4, "the four OIDC bootstrap operations: {expected:?}");
    expected.push("rustfs:GetV3ObjectZipDownloadsByIdZip");
    exempt.sort_unstable();
    expected.sort_unstable();
    assert_eq!(exempt, expected, "only the OIDC bootstrap operations and the zip download are exempt");
    assert!(AdminFallback::floor().requires_sigv4_under_every_policy());
    assert!(AdminV4Fallback::floor().requires_sigv4_under_every_policy());
}

/// Positive — the zip download keeps its bearer claim (ADR-0042). The SigV4 requirement every
/// other admin floor carries would refuse that claim's token, so the download's floor has none.
#[test]
fn the_zip_download_keeps_its_bearer_claim() {
    assert!(Download::floor().query_bearer_claim().is_some());
}

/// Negative — the zip download's floor refuses SigV2 under every policy without requiring SigV4,
/// which closes the difference recorded on rustfs/gateway#1592 (ADR-0052): legacy RustFS refuses
/// a SigV2 header in its access check, and the floor now refuses it before any credential lookup
/// rather than leaving it to a later refusal.
#[test]
fn the_zip_download_refuses_sigv2_without_requiring_sigv4() {
    assert!(Download::floor().refuses_sigv2_under_every_policy());
    assert!(!Download::floor().requires_sigv4_under_every_policy());
}

/// Negative — every OIDC bootstrap operation (`admin::anonymous_floor`) refuses SigV2 under every
/// policy while continuing to admit anonymous requests (without requiring SigV4).
#[test]
fn n_every_oidc_bootstrap_operation_refuses_sigv2_while_admitting_anonymous() {
    struct OidcFloors;
    impl OperationFold for OidcFloors {
        type Carry = Vec<(&'static str, bool, bool, bool)>;
        fn step<O: AdminOperation>(&mut self, mut carry: Self::Carry) -> Self::Carry {
            let floor = O::floor();
            if floor.allows_anonymous() {
                carry.push((
                    O::NAME,
                    floor.allows_anonymous(),
                    floor.requires_sigv4_under_every_policy(),
                    floor.refuses_sigv2_under_every_policy(),
                ));
            }
            carry
        }
    }
    let oidc = fold_every_operation(&mut OidcFloors, Vec::new());
    assert_eq!(oidc.len(), 4, "expected the four OIDC bootstrap operations: {oidc:?}");
    for (name, allows_anon, requires_sigv4, refuses_sigv2) in oidc {
        assert!(allows_anon, "{name} lost anonymous admission");
        assert!(!requires_sigv4, "{name} must not require SigV4");
        assert!(refuses_sigv2, "{name} must refuse SigV2 under every policy");
    }
}

/// The native dialect covers the complete host inventory.
#[test]
fn native_dialect_assembles_and_declares_pool_maintenance_and_hot_reload_routes() {
    use rustfs_gateway_core::codec::OperationCodec;
    use rustfs_gateway_dialect_rustfs_admin::{EXTENSION_ROUTES, native};

    let native_dialect = native::dialect().expect("the native dialect assembles");
    let unique_paths: BTreeSet<(&str, &str)> = native::ROUTES
        .iter()
        .flat_map(|record| {
            std::iter::once((record.method, record.path)).chain(
                record
                    .alias
                    .filter(|alias| alias.starts_with("/iceberg/v1/"))
                    .map(|alias| (record.method, alias)),
            )
        })
        .collect();
    let control_extensions = native::extensions::control_plane::ROWS
        .iter()
        .filter(|row| row.name != "rustfs:InvokeObjectLambda")
        .count();
    assert_eq!(EXTENSION_ROUTES.len(), 10);
    assert_eq!(control_extensions, 7);
    assert_eq!(
        unique_paths.len() + native::STAYING.len() + native::FORM_ROUTES.len() + control_extensions,
        808
    );
    for method in ["GET", "PUT"] {
        assert!(native::STAYING.iter().any(|route| {
            route.method == method
                && route.path == "/rustfs/admin/v3/site-replication/admin-endpoint"
                && route.group == "site_replication"
        }));
    }

    let status = native::ROUTES
        .iter()
        .find(|record| record.operation == "rustfs:GetV3PoolsMaintenanceStatus")
        .expect("pool maintenance status record");
    assert_eq!(status.method, "GET");
    assert_eq!(status.path, "/rustfs/admin/v3/pools/maintenance/status");
    assert_eq!(status.alias, Some("/minio/admin/v3/pools/maintenance/status"));
    assert_eq!(status.action, "anyOf(admin:ServerInfo, admin:Decommission)");
    assert_eq!(status.ruled, Some("MultipleActions"));
    assert_eq!(status.request_body, BodyKind::NotRead);
    assert!(!status.caller_secret);
    assert_eq!(
        <native::ops::get_v3_pools_maintenance_status::GetV3PoolsMaintenanceStatus as OperationCodec>::REQUEST_BODY,
        RequestBodyMode::None
    );

    for (operation, path) in [
        ("rustfs:PostV3PoolsConfigCheck", "/rustfs/admin/v3/pools/config/check"),
        ("rustfs:PostV3PoolsMaintenanceEnter", "/rustfs/admin/v3/pools/maintenance/enter"),
        ("rustfs:PostV3PoolsMaintenanceExit", "/rustfs/admin/v3/pools/maintenance/exit"),
        ("rustfs:PostV3PoolsPreflight", "/rustfs/admin/v3/pools/preflight"),
        ("rustfs:PostV3PoolsReload", "/rustfs/admin/v3/pools/reload"),
    ] {
        let record = native::ROUTES
            .iter()
            .find(|record| record.operation == operation)
            .unwrap_or_else(|| panic!("missing {operation}"));
        assert_eq!((record.method, record.path), ("POST", path));
        assert!(record.alias.is_some_and(|alias| alias.starts_with("/minio/admin/v3/pools/")));
        assert_eq!((record.action, record.ruled), ("admin:Decommission", None));
        assert_eq!(record.request_body, BodyKind::Buffered);
        assert!(!record.caller_secret);
        assert!(
            native_dialect
                .claimed_operations()
                .iter()
                .any(|claimed| claimed.name() == operation),
            "{operation} not claimed in native dialect"
        );
    }

    assert_eq!(
        <native::ops::post_v3_account_mfa_enroll::PostV3AccountMfaEnroll as OperationCodec>::REQUEST_BODY,
        RequestBodyMode::Streaming
    );

    let version_check = native::ROUTES
        .iter()
        .find(|record| record.operation == "rustfs:GetV3VersionCheck")
        .expect("version check record");
    assert_eq!(version_check.method, "GET");
    assert_eq!(version_check.path, "/rustfs/admin/v3/version-check");
    assert_eq!(version_check.alias, Some("/minio/admin/v3/version-check"));
    assert_eq!((version_check.action, version_check.ruled), ("admin:ServerInfo", None));
    assert_eq!(version_check.request_body, BodyKind::NotRead);
    assert!(!version_check.caller_secret);
    assert_eq!(
        <native::ops::get_v3_version_check::GetV3VersionCheck as OperationCodec>::REQUEST_BODY,
        RequestBodyMode::None
    );
    assert!(
        native_dialect
            .claimed_operations()
            .iter()
            .any(|claimed| claimed.name() == "rustfs:GetV3VersionCheck"),
        "rustfs:GetV3VersionCheck not claimed in native dialect"
    );
}

#[test]
fn hourly_lifecycle_routes_require_bucket_permissions_and_only_put_reads_a_body() {
    use rustfs_gateway_dialect_rustfs_admin::native;

    let path = "/rustfs/admin/v4/buckets/{bucket}/lifecycle/hourly";
    let alias = "/minio/admin/v4/buckets/{bucket}/lifecycle/hourly";
    let dialect = native::dialect().expect("the native dialect assembles");
    for (method, action, body) in [
        ("GET", "s3:GetLifecycleConfiguration", BodyKind::NotRead),
        ("PUT", "s3:PutLifecycleConfiguration", BodyKind::Buffered),
    ] {
        let route = native::ROUTES
            .iter()
            .find(|route| route.method == method && route.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        assert_eq!(route.alias, Some(alias));
        assert_eq!(route.action, action);
        assert!(route.bucket.is_some(), "{method} must bind the bucket path parameter");
        assert_eq!(route.request_body, body);
        assert!(!route.caller_secret);
        assert!(dialect.claimed_operations().iter().any(|op| op.name() == route.operation));
    }
}

/// Replica repair keeps the evidence and version-specific authorization in RustFS.
#[test]
fn native_replica_repair_routes_preserve_body_and_authorization_decisions() {
    use rustfs_gateway_core::codec::OperationCodec;
    use rustfs_gateway_dialect_rustfs_admin::native::{self, ops};

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    assert_eq!(
        ops::get_v3_replication_legacy_metadata::GetV3ReplicationLegacyMetadata::REQUEST_BODY,
        RequestBodyMode::None
    );
    for mode in [
        ops::post_v3_replication_legacy_metadata::PostV3ReplicationLegacyMetadata::REQUEST_BODY,
        ops::post_v3_replication_replica_metadata_by_bucket::PostV3ReplicationReplicaMetadataByBucket::REQUEST_BODY,
        ops::post_v3_replication_replica_tags_by_bucket::PostV3ReplicationReplicaTagsByBucket::REQUEST_BODY,
    ] {
        assert_eq!(mode, RequestBodyMode::Streaming, "signed evidence must reach the host unread");
    }
    let routes = [
        (
            "GET",
            "/rustfs/admin/v3/replication/legacy-metadata",
            "admin:ReplicationDiff",
            None,
            BodyKind::NotRead,
            &[][..],
        ),
        (
            "POST",
            "/rustfs/admin/v3/replication/legacy-metadata",
            "admin:RepairReplicationMetadata",
            None,
            BodyKind::Buffered,
            &["signed-repair-evidence"][..],
        ),
        (
            "POST",
            "/rustfs/admin/v3/replication/replica-tags/{bucket}",
            "s3:ReplicateTags",
            Some("S3Action"),
            BodyKind::Buffered,
            &["signed-repair-evidence", "replica-version-policy"][..],
        ),
        (
            "POST",
            "/rustfs/admin/v3/replication/replica-metadata/{bucket}",
            "admin:RepairReplicationMetadata",
            Some("MultipleActions"),
            BodyKind::Buffered,
            &["signed-repair-evidence", "replica-version-policy"][..],
        ),
    ];
    for (method, path, action, ruling, body, retained) in routes {
        let row = native::ROUTES
            .iter()
            .find(|record| record.method == method && record.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        let alias = path.replacen("/rustfs/", "/minio/", 1);
        assert_eq!(row.alias, Some(alias.as_str()));
        assert_eq!((row.action, row.ruled), (action, ruling));
        assert_eq!(row.request_body, body);
        assert_eq!(row.retained, retained);
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert_eq!(row.bucket, ruling.map(|_| BucketParam::Path("bucket")));
        for spelling in [path, &alias] {
            let target = spelling.replace("{bucket}", "destination");
            assert_eq!(resolve(method, &target), Some(row.operation));
            if ruling.is_some() {
                assert_ne!(resolve("GET", &target), Some(row.operation));
                assert_ne!(resolve(method, &target.replace("/destination", "")), Some(row.operation));
            }
        }
    }
}

#[test]
fn native_tier_mutations_preserve_permissions_and_compat_aliases() {
    use rustfs_gateway_dialect_rustfs_admin::native;

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    for (method, path, action, wrong_method) in [
        ("GET", "/rustfs/admin/v3/tier/{tier}/mutation", "admin:ListTier", "DELETE"),
        ("GET", "/rustfs/admin/v3/tier/{tier}/mutations/{mutation_id}", "admin:ListTier", "DELETE"),
        ("DELETE", "/rustfs/admin/v3/tier/{tier}/mutations/{mutation_id}", "admin:SetTier", "GET"),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|record| record.method == method && record.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        let alias = path.replacen("/rustfs/", "/minio/", 1);
        assert_eq!(row.alias, Some(alias.as_str()));
        assert_eq!(row.action, action);
        assert_eq!(row.request_body, BodyKind::NotRead);
        assert_eq!(row.response_body, BodyKind::Buffered);
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert_eq!(row.bucket, None);
        for spelling in [path, &alias] {
            let target = spelling
                .replace("{tier}", "COLD%2FTEST")
                .replace("{mutation_id}", "ea11f9c5-a96d-41ed-aca2-f3860dfb8e48");
            assert_eq!(resolve(method, &target), Some(row.operation));
            assert_ne!(resolve(wrong_method, &target), Some(row.operation));
            assert_ne!(resolve(method, &target.replace("/COLD%2FTEST/", "/")), Some(row.operation));
        }
    }
}

#[test]
fn native_delete_residue_routes_require_heal_and_only_discard_reads_a_body() {
    use rustfs_gateway_dialect_rustfs_admin::native;

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    for (method, path, body, rejected) in [
        ("GET", "/rustfs/admin/v4/heal/delete-residue", BodyKind::NotRead, "POST"),
        ("GET", "/rustfs/admin/v4/heal/delete-residue/inspect", BodyKind::NotRead, "POST"),
        ("POST", "/rustfs/admin/v4/heal/delete-residue/discard", BodyKind::Buffered, "GET"),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.method == method && row.path == path)
            .unwrap_or_else(|| panic!("missing {method} {path}"));
        let alias = path.replacen("/rustfs/", "/minio/", 1);
        assert_eq!(row.alias, Some(alias.as_str()));
        assert_eq!(row.action, "admin:Heal");
        assert_eq!(row.request_body, body);
        assert_eq!(row.response_body, BodyKind::Buffered);
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert!(row.bucket.is_none());
        for spelling in [path, &alias] {
            assert_eq!(resolve(method, spelling), Some(row.operation));
            assert_ne!(resolve(rejected, spelling), Some(row.operation));
            assert_ne!(resolve(method, &format!("{spelling}/extra")), Some(row.operation));
        }
    }
}

#[test]
fn native_storage_unit_routes_require_a_signed_caller_and_limit_config_updates() {
    use rustfs_gateway_core::codec::OperationCodec;
    use rustfs_gateway_dialect_rustfs_admin::native::{self, ops};

    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = super::resolver(Some(&dialect));
    let path = "/rustfs/admin/v3/storage-units";
    let alias = "/minio/admin/v3/storage-units";

    for (method, operation, action, ruling, body) in [
        (
            "GET",
            ops::get_v3_storage_units::NAME,
            "rustfs:ReadStorageUnits about caller",
            Some("CredentialOnly"),
            BodyKind::NotRead,
        ),
        ("PUT", ops::put_v3_storage_units::NAME, "admin:ConfigUpdate", None, BodyKind::Buffered),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native storage units operation");
        assert_eq!((row.method, row.path, row.alias), (method, path, Some(alias)));
        assert_eq!((row.action, row.ruled, row.request_body), (action, ruling, body));
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert!(row.bucket.is_none());
        for spelling in [path, alias] {
            assert_eq!(resolve(method, spelling), Some(operation));
            assert_ne!(resolve("POST", spelling), Some(operation));
            assert_ne!(resolve(method, &format!("{spelling}/extra")), Some(operation));
        }
    }
    for floor in [
        ops::get_v3_storage_units::GetV3StorageUnits::floor(),
        ops::put_v3_storage_units::PutV3StorageUnits::floor(),
    ] {
        assert!(floor.requires_sigv4_under_every_policy());
        assert!(!floor.allows_anonymous());
        assert!(!floor.allowed_schemes().allows_presigned());
    }
    assert_eq!(ops::get_v3_storage_units::GetV3StorageUnits::REQUEST_BODY, RequestBodyMode::None);
    assert_eq!(ops::put_v3_storage_units::PutV3StorageUnits::REQUEST_BODY, RequestBodyMode::Full);
}

#[test]
fn native_backchannel_logout_accepts_only_post_with_a_buffered_form() {
    use rustfs_gateway_dialect_rustfs_admin::native;
    let logout = "/rustfs/admin/v3/oidc/backchannel-logout/{provider_id}";
    let mut records = native::ROUTES.iter().filter(|row| row.path == logout);
    let row = records.next().expect("OIDC back-channel logout route");
    assert!(native::host_routes().any(|host| host.operation == row.operation));
    assert!(records.next().is_none());
    assert!(row.anonymous);
    assert_eq!((row.method, row.ruled), ("POST", Some("OidcBootstrap")));
    assert_eq!(row.alias, Some("/minio/admin/v3/oidc/backchannel-logout/{provider_id}"));
    assert_eq!(row.request_body, BodyKind::Buffered);
    assert!(!row.caller_secret);
    assert!(row.bucket.is_none());
}
