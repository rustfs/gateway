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

//! Proves the recorded RustFS admin route inventory is read strictly and refused on every drift.
//!
//! Responsible for: the recorded document validating, its census equalling what its rows add up
//! to, and each way the document can drift — shape, format, commit, order, a self-contradicting
//! row, a count — being refused by name. NOT responsible for: whether the rows describe RustFS
//! (the generator's `--check` re-reads a checkout for that), or the proof slice.
//! Upstream: `rustfs_admin_routes.rs` and the recorded JSON. Downstream: nothing.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use serde_json::Value;

use super::{
    AdminAuthMode, BodySealing, INVENTORY_FORMAT, RECORDED, RUSTFS_SOURCE_COMMIT, RouteInventoryError, RouteMethod,
    derive_census, parse_inventory, rustfs_admin_route_inventory,
};

fn recorded() -> Value {
    serde_json::from_str(RECORDED).expect("the recorded inventory is JSON")
}

fn reparse(value: &Value) -> Result<super::RustfsAdminRouteInventory, RouteInventoryError> {
    parse_inventory(&value.to_string())
}

fn route_mut(value: &mut Value, index: usize) -> &mut serde_json::Map<String, Value> {
    value["routes"][index].as_object_mut().expect("a route is an object")
}

/// The index of the first route whose auth mode is `mode`.
fn first_with_mode(value: &Value, mode: &str) -> usize {
    value["routes"]
        .as_array()
        .expect("routes is an array")
        .iter()
        .position(|route| route["auth_mode"] == mode)
        .expect("the recorded inventory holds every mode")
}

// ── the recorded document ─────────────────────────────────────────────────────────────────────

/// Positive — the recorded inventory validates, and every count in it is what its rows add up to.
#[test]
fn the_recorded_inventory_is_what_its_rows_add_up_to() {
    let inventory = rustfs_admin_route_inventory().expect("the recorded inventory validates");
    assert_eq!(inventory.source().commit, RUSTFS_SOURCE_COMMIT);
    assert_eq!(inventory.census(), &derive_census(inventory.routes(), inventory.extension_routes()));
    assert_eq!(inventory.census().routes, inventory.routes().len());
    let rendered = inventory.render();
    assert!(rendered.contains(RUSTFS_SOURCE_COMMIT), "{rendered}");
    assert!(rendered.contains(&format!("routes={} ", inventory.routes().len())), "{rendered}");
}

/// Positive — the three rows the proof slice binds to say what the proof relies on.
#[test]
fn the_proof_rows_carry_the_facts_the_proof_slice_relies_on() {
    let inventory = rustfs_admin_route_inventory().expect("the recorded inventory validates");
    let info = inventory
        .route(RouteMethod::Get, "/rustfs/admin/v3/info")
        .expect("server info is registered");
    assert_eq!(info.auth_mode, AdminAuthMode::Sigv4Admin);
    assert_eq!(info.iam_action_wire.as_deref(), Some("admin:ServerInfo"));
    assert_eq!(info.caller_secret_body, BodySealing::None);

    let add = inventory
        .route(RouteMethod::Put, "/rustfs/admin/v3/add-service-account")
        .expect("add service account is registered");
    assert_eq!(add.auth_mode, AdminAuthMode::Sigv4Admin);
    assert_eq!(add.iam_action_wire.as_deref(), Some("admin:CreateServiceAccount"));
    assert!(add.minio_admin_alias);
    assert_eq!(add.caller_secret_body, BodySealing::RequestAndResponseOnMinioAlias);

    let metrics = inventory
        .extension_route("ReplicationExtRoute::MetricsV2")
        .expect("replication metrics v2 is claimed by query");
    assert_eq!(metrics.target, "bucket");
    assert_eq!(metrics.query_discriminator.key, "replication-metrics");
    assert_eq!(metrics.query_discriminator.rule, "equals:2");
    assert_eq!(metrics.iam_action_wire, "s3:GetReplicationConfiguration");
}

// ── shape, format and commit ──────────────────────────────────────────────────────────────────

/// Negative — a field the reader does not know is a refusal, not a field silently dropped.
#[test]
fn n_an_unknown_route_field_is_refused() {
    let mut value = recorded();
    route_mut(&mut value, 0).insert("owner".to_owned(), Value::from("nobody"));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Shape(reason)) if reason.contains("owner")));
}

/// Negative — a field the reader needs is a refusal when it is missing.
#[test]
fn n_a_missing_route_field_is_refused() {
    let mut value = recorded();
    route_mut(&mut value, 0).remove("caller_secret_body");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Shape(reason)) if reason.contains("caller_secret_body")));
}

/// Negative — an auth mode outside the recorded vocabulary is a refusal.
#[test]
fn n_an_unknown_auth_mode_is_refused() {
    let mut value = recorded();
    route_mut(&mut value, 0).insert("auth_mode".to_owned(), Value::from("bearer-token"));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Shape(_))));
}

/// Negative — another row shape is a refusal even when every row still parses.
#[test]
fn n_another_format_marker_is_refused() {
    let mut value = recorded();
    value["format"] = Value::from("rustfs-admin-route-inventory/2");
    assert_eq!(
        reparse(&value).err(),
        Some(RouteInventoryError::Format("rustfs-admin-route-inventory/2".to_owned()))
    );
    assert_ne!(INVENTORY_FORMAT, "rustfs-admin-route-inventory/2");
}

/// Negative — rows from another RustFS commit are refused until the pin moves with them.
#[test]
fn n_rows_from_another_commit_are_refused() {
    let mut value = recorded();
    value["source"]["commit"] = Value::from("62cc19e937c8cac4a14f4a353405a19d19319bd7");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::SourceCommit(_))));
}

// ── order ─────────────────────────────────────────────────────────────────────────────────────

/// Negative — two rows swapped are refused: a regenerated inventory diffs route by route.
#[test]
fn n_rows_out_of_order_are_refused() {
    let mut value = recorded();
    value["routes"].as_array_mut().expect("routes").swap(0, 1);
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Order(_))));
}

/// Negative — one route recorded twice is refused, even with the census moved to match.
#[test]
fn n_a_repeated_route_is_refused() {
    let mut value = recorded();
    let first = value["routes"][0].clone();
    value["routes"].as_array_mut().expect("routes").insert(1, first);
    value["census"]["routes"] = Value::from(value["routes"].as_array().expect("routes").len());
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Order(_))));
}

// ── rows that contradict themselves ───────────────────────────────────────────────────────────

/// Negative — an admin-action route without its action is refused.
#[test]
fn n_an_admin_route_without_its_action_is_refused() {
    let mut value = recorded();
    let index = first_with_mode(&value, "sigv4-admin");
    route_mut(&mut value, index).insert("iam_action".to_owned(), Value::Null);
    route_mut(&mut value, index).insert("iam_action_wire".to_owned(), Value::Null);
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — an anonymous route that names an action is refused: one policy row cannot be both.
#[test]
fn n_an_anonymous_route_naming_an_action_is_refused() {
    let mut value = recorded();
    let index = first_with_mode(&value, "anonymous");
    route_mut(&mut value, index).insert("iam_action".to_owned(), Value::from("ServerInfoAdminAction"));
    route_mut(&mut value, index).insert("iam_action_wire".to_owned(), Value::from("admin:ServerInfo"));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — a custom route with a reason the route policy does not have is refused.
#[test]
fn n_a_custom_route_with_an_unknown_reason_is_refused() {
    let mut value = recorded();
    let index = first_with_mode(&value, "custom");
    route_mut(&mut value, index).insert("auth_detail".to_owned(), Value::from("TrustMe"));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — an action without a `service:Action` spelling cannot be matched by a policy.
#[test]
fn n_an_action_without_a_wire_spelling_is_refused() {
    let mut value = recorded();
    let index = first_with_mode(&value, "sigv4-admin");
    route_mut(&mut value, index).insert("iam_action_wire".to_owned(), Value::from("ServerInfo"));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — the MinIO alias flag is read off the path, not asserted beside it.
#[test]
fn n_an_alias_flag_that_disagrees_with_the_path_is_refused() {
    let mut value = recorded();
    let flipped = !value["routes"][0]["minio_admin_alias"].as_bool().expect("a flag");
    route_mut(&mut value, 0).insert("minio_admin_alias".to_owned(), Value::from(flipped));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — path parameters are read off the path too.
#[test]
fn n_path_parameters_that_disagree_with_the_path_are_refused() {
    let mut value = recorded();
    route_mut(&mut value, 0).insert("path_params".to_owned(), Value::from(vec!["invented"]));
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — a path-table route cannot carry a query discriminator: the RustFS path router has
/// none, and a row saying otherwise would send a migration looking for one.
#[test]
fn n_a_path_table_route_with_a_query_discriminator_is_refused() {
    let mut value = recorded();
    let discriminator = serde_json::json!([{"key": "action", "rule": "present"}]);
    route_mut(&mut value, 0).insert("query_discriminators".to_owned(), discriminator);
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — an extension route with a rule outside `present` / `equals:` is refused.
#[test]
fn n_an_extension_route_with_an_unknown_rule_is_refused() {
    let mut value = recorded();
    value["extension_routes"][0]["query_discriminator"]["rule"] = Value::from("prefix:v");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Positive — RustFS's two metadata listing routes are recorded first, as its metadata route is
/// asked before its admin router: each gated on `metadata=true`, claimed by the metadata route,
/// signed or anonymous, and authorised as the matching listing action (rustfs/gateway#1588).
#[test]
fn the_metadata_listing_routes_are_recorded_first_with_their_gate_and_action() {
    let inventory = rustfs_admin_route_inventory().expect("the recorded inventory validates");
    let names: Vec<&str> = inventory
        .extension_routes()
        .iter()
        .take(2)
        .map(|route| route.name.as_str())
        .collect();
    assert_eq!(names, ["MetadataOperation::ListObjectVersions", "MetadataOperation::ListObjectsV2"]);
    let gate = [super::QueryDiscriminator {
        key: "metadata".to_owned(),
        rule: "equals:true".to_owned(),
    }];
    for (name, key, rule, action) in [
        ("MetadataOperation::ListObjectVersions", "versions", "present", "s3:ListBucketVersions"),
        ("MetadataOperation::ListObjectsV2", "list-type", "equals:2", "s3:ListBucket"),
    ] {
        let route = inventory.extension_route(name).expect("recorded");
        assert_eq!((route.method, route.target.as_str()), (RouteMethod::Get, "bucket"), "{name}");
        assert_eq!(
            (route.query_discriminator.key.as_str(), route.query_discriminator.rule.as_str()),
            (key, rule)
        );
        assert_eq!(route.query_requires, gate, "{name}");
        assert_eq!(route.claimed_by.as_deref(), Some("rustfs/src/app/metadata_route.rs"), "{name}");
        assert_eq!(route.auth_detail, "SignedOrAnonymousThenBucketListing", "{name}");
        assert_eq!(route.iam_action_wire, action, "{name}");
    }
    // Every admin-router extension route still has no second rule and names no other claimer.
    for route in inventory.extension_routes().iter().skip(2) {
        assert!(route.query_requires.is_empty() && route.claimed_by.is_none(), "{}", route.name);
        assert_eq!(route.auth_detail, "SignatureRequiredThenHandlerCheck", "{}", route.name);
    }
}

/// Negative — a gate rule outside `present` / `equals:` is refused, as a discriminator's is.
#[test]
fn n_an_extension_route_with_an_unknown_gate_rule_is_refused() {
    let mut value = recorded();
    value["extension_routes"][0]["query_requires"][0]["rule"] = Value::from("prefix:t");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — a gate with an empty key is refused.
#[test]
fn n_an_extension_route_with_an_empty_gate_key_is_refused() {
    let mut value = recorded();
    value["extension_routes"][0]["query_requires"][0]["key"] = Value::from("");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — a gate on the discriminator's own key is refused: one key, one rule.
#[test]
fn n_an_extension_route_gated_on_its_own_key_is_refused() {
    let mut value = recorded();
    value["extension_routes"][1]["query_requires"][0]["key"] = Value::from("list-type");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — a claimer outside RustFS's server sources is refused.
#[test]
fn n_an_extension_route_claimed_outside_rustfs_sources_is_refused() {
    let mut value = recorded();
    value["extension_routes"][0]["claimed_by"] = Value::from("../elsewhere.rs");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

/// Negative — an authorisation class the generator has no floor for is refused.
#[test]
fn n_an_extension_route_with_an_unknown_auth_class_is_refused() {
    let mut value = recorded();
    value["extension_routes"][0]["auth_detail"] = Value::from("AnonymousOnly");
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Row { .. })));
}

// ── counts ────────────────────────────────────────────────────────────────────────────────────

/// Negative — a hand-edited total is refused: the census is what the rows add up to.
#[test]
fn n_a_hand_edited_total_is_refused() {
    let mut value = recorded();
    value["census"]["routes"] = Value::from(318);
    assert!(matches!(reparse(&value), Err(RouteInventoryError::Census { field: "routes", .. })));
}

/// Negative — a count moved between two modes, the total unchanged, is still refused.
#[test]
fn n_a_count_moved_between_modes_is_refused() {
    let mut value = recorded();
    let modes = value["census"]["by_auth_mode"].as_object_mut().expect("by_auth_mode");
    let admin = modes["sigv4-admin"].as_u64().expect("a count");
    let custom = modes["custom"].as_u64().expect("a count");
    modes.insert("sigv4-admin".to_owned(), Value::from(admin - 1));
    modes.insert("custom".to_owned(), Value::from(custom + 1));
    assert!(matches!(
        reparse(&value),
        Err(RouteInventoryError::Census {
            field: "by_auth_mode",
            ..
        })
    ));
}

/// Negative — a row dropped with every count moved to match still disagrees with RustFS's own
/// registration matrix, whose per-helper call counts are recorded beside the rows.
#[test]
fn n_a_row_dropped_with_the_census_rewritten_is_refused() {
    let mut value = recorded();
    value["routes"].as_array_mut().expect("routes").remove(0);
    let inventory: super::RustfsAdminRouteInventory = serde_json::from_value(value.clone()).expect("still the shape");
    let census = derive_census(inventory.routes(), inventory.extension_routes());
    value["census"] = serde_json::to_value(CensusJson::from(&census)).expect("a census serialises");
    assert!(matches!(
        reparse(&value),
        Err(RouteInventoryError::Census {
            field: "source.matrix_helper_calls",
            ..
        })
    ));
}

/// The census as the recorded JSON spells it, for rewriting one in a test.
#[derive(serde::Serialize)]
struct CensusJson {
    routes: usize,
    extension_routes: usize,
    by_auth_mode: std::collections::BTreeMap<String, usize>,
    by_auth_detail: std::collections::BTreeMap<String, usize>,
    by_surface: std::collections::BTreeMap<String, usize>,
    by_group: std::collections::BTreeMap<String, usize>,
    by_caller_secret_body: std::collections::BTreeMap<String, usize>,
    by_request_body: std::collections::BTreeMap<String, usize>,
    by_response_body: std::collections::BTreeMap<String, usize>,
    with_path_params: usize,
    with_minio_admin_alias: usize,
    router_admits_anonymous: usize,
    distinct_iam_actions: usize,
}

impl From<&super::InventoryCensus> for CensusJson {
    fn from(census: &super::InventoryCensus) -> Self {
        Self {
            routes: census.routes,
            extension_routes: census.extension_routes,
            by_auth_mode: census.by_auth_mode.clone(),
            by_auth_detail: census.by_auth_detail.clone(),
            by_surface: census.by_surface.clone(),
            by_group: census.by_group.clone(),
            by_caller_secret_body: census.by_caller_secret_body.clone(),
            by_request_body: census.by_request_body.clone(),
            by_response_body: census.by_response_body.clone(),
            with_path_params: census.with_path_params,
            with_minio_admin_alias: census.with_minio_admin_alias,
            router_admits_anonymous: census.router_admits_anonymous,
            distinct_iam_actions: census.distinct_iam_actions,
        }
    }
}

#[test]
fn native_tables_preserve_independent_precedence_and_require_the_expected_host() {
    let mut value = recorded();
    value["format"] = Value::from("rustfs-admin-route-inventory/2");
    value.as_object_mut().unwrap().remove("extension_routes");
    let native = |name, query, floor| {
        serde_json::json!({
            "name": name, "method": "GET", "target": "bucket", "precedence": 80,
            "query_discriminator": {"key": query, "rule": "present"},
            "query_requires": [], "iam_action_wire": "s3:ListBucket", "floor": floor,
            "source": format!("{}:crates/dialect-rustfs-admin/src/ops/sample.rs", "1".repeat(40))
        })
    };
    let mut listing = native("rustfs:Listing", "versions", "listing_floor");
    listing["query_requires"] = serde_json::json!([{"key":"metadata","rule":"equals:true"}]);
    let mut lambda = native("rustfs:InvokeObjectLambda", "lambdaArn", "presigned_floor");
    lambda["target"] = Value::from("object");
    value["extension_tables"] = serde_json::json!({
        "s3": [listing], "control_plane": [lambda]
    });
    value["census"]["extension_routes"] = Value::from(2);
    let parse = |v: &Value, pin: &str| super::RustfsAdminRouteInventory::parse_native_at(&v.to_string(), pin);
    let inventory = parse(&value, RUSTFS_SOURCE_COMMIT).unwrap();
    let tables = inventory.tables();
    assert_eq!(tables.s3[0].name, "rustfs:Listing");
    assert_eq!(tables.control_plane[0].precedence, tables.s3[0].precedence);
    assert!(matches!(parse(&value, &"0".repeat(40)), Err(RouteInventoryError::Shape(_))));
    for (pointer, replacement) in [
        ("/extension_tables/s3/0/floor", Value::from("floor")),
        ("/extension_tables/control_plane/0/source", Value::from("../origin.rs")),
        ("/extension_tables/control_plane/0/query_discriminator/key", Value::from("")),
        ("/extension_tables/control_plane/0/query_discriminator/key", Value::from("events")),
        ("/census/extension_routes", Value::from(1)),
    ] {
        let mut bad = value.clone();
        *bad.pointer_mut(pointer).unwrap() = replacement;
        assert!(parse(&bad, RUSTFS_SOURCE_COMMIT).is_err(), "{pointer}");
    }
    let mut mixed = value.clone();
    mixed["extension_routes"] = serde_json::json!([]);
    assert!(parse(&mixed, RUSTFS_SOURCE_COMMIT).is_err());
    let mut duplicate = value.clone();
    duplicate["extension_tables"]["s3"].as_array_mut().unwrap().push(listing);
    assert!(parse(&duplicate, RUSTFS_SOURCE_COMMIT).is_err());
}

#[test]
fn native_v5_service_reads_keep_their_admin_actions_and_risk() {
    let document = include_str!("../rustfs_admin_routes_native.json");
    let pin = rustfs_gateway_dialect_rustfs_admin::native::RUSTFS_SOURCE_COMMIT;
    let inventory = super::RustfsAdminRouteInventory::parse_native_at(document, pin).unwrap();
    for (path, action, params) in [
        ("/rustfs/admin/v5/configuration/directives", "admin:ConfigUpdate", &[][..]),
        ("/rustfs/admin/v5/deleteResidueInspection", "admin:Heal", &[][..]),
        ("/rustfs/admin/v5/oidcRuntime", "admin:ServerInfo", &[][..]),
        ("/rustfs/admin/v5/siteReplication/adminEndpoint", "admin:SiteReplicationAdd", &[][..]),
        ("/rustfs/admin/v5/kms", "kms:ServiceControl", &[][..]),
        ("/rustfs/admin/v5/kms/status", "kms:ServiceControl", &[][..]),
        ("/rustfs/admin/v5/kms/config", "kms:Configure", &[][..]),
        ("/rustfs/admin/v5/kms/backupStatus", "kms:Backup", &[][..]),
        ("/rustfs/admin/v5/kms/localBackupStatus", "kms:Backup", &[][..]),
        ("/rustfs/admin/v5/tlsCertificate", "admin:TLSCertificateStatus", &[][..]),
        ("/rustfs/admin/v5/healSummary", "admin:Heal", &[][..]),
        ("/rustfs/admin/v5/replacementRecovery", "admin:Heal", &[][..]),
        ("/rustfs/admin/v5/objectDataCache", "admin:ServerInfo", &[][..]),
        ("/rustfs/admin/v5/profilingStatus", "admin:Profiling", &[][..]),
        ("/rustfs/admin/v5/tlsDiagnostics", "admin:Profiling", &[][..]),
        ("/rustfs/admin/v5/scanner", "admin:ServerInfo", &[][..]),
        ("/rustfs/admin/v5/scanner/progress", "admin:ServerInfo", &[][..]),
        ("/rustfs/admin/v5/scanner/config", "admin:ServerInfo", &[][..]),
        ("/rustfs/admin/v5/expiryStatus", "admin:ServerInfo", &[][..]),
        ("/rustfs/admin/v5/usageRecoveryIntents/{intent}", "admin:ConfigUpdate", &["intent"][..]),
        ("/rustfs/admin/v5/backgroundHeal", "admin:Heal", &[][..]),
        ("/rustfs/admin/v5/siteResyncs/{resync}", "admin:SiteReplicationResync", &["resync"][..]),
    ] {
        let route = inventory
            .routes()
            .iter()
            .find(|row| row.method == RouteMethod::Get && row.path == path)
            .expect("native service read");
        assert_eq!(route.auth_mode, AdminAuthMode::Sigv4Admin);
        let risk = if matches!(action, "admin:ConfigUpdate" | "admin:Profiling") {
            super::RouteRisk::High
        } else {
            super::RouteRisk::Sensitive
        };
        assert_eq!(route.risk, Some(risk));
        assert_eq!(route.iam_action_wire.as_deref(), Some(action));
        assert!(!route.router_admits_anonymous && !route.minio_admin_alias);
        assert_eq!(route.path_params, params);
        assert!(route.query_discriminators.is_empty());
    }
}

#[test]
fn native_v5_routes_never_have_a_minio_alias() {
    let document = include_str!("../rustfs_admin_routes_native.json");
    let mut value: Value = serde_json::from_str(document).unwrap();
    let pin = rustfs_gateway_dialect_rustfs_admin::native::RUSTFS_SOURCE_COMMIT;
    let parse = |v: &Value| super::RustfsAdminRouteInventory::parse_native_at(&v.to_string(), pin);
    let inventory = parse(&value).expect("the recorded native inventory validates");
    let census = inventory.census();
    assert_eq!(census.by_surface.get("admin-v5"), Some(&365));
    let mut public: Vec<_> = inventory
        .routes()
        .iter()
        .filter(|row| row.surface == super::RouteSurface::AdminV5 && row.router_admits_anonymous)
        .map(|row| (row.method, row.path.as_str()))
        .collect();
    public.sort_unstable();
    assert_eq!(
        public,
        [
            (RouteMethod::Get, "/rustfs/admin/auth/v5/oidc/authorize/{provider_id}"),
            (RouteMethod::Get, "/rustfs/admin/auth/v5/oidc/callback/{provider_id}"),
            (RouteMethod::Get, "/rustfs/admin/auth/v5/oidc/logout"),
            (RouteMethod::Get, "/rustfs/admin/auth/v5/oidc/providers"),
            (RouteMethod::Get, "/rustfs/admin/media/v5/objectZipDownloads/{id}.zip"),
            (RouteMethod::Post, "/rustfs/admin/auth/v5/oidc/backchannel-logout/{provider_id}"),
        ]
    );
    assert_eq!(census.by_surface.get("admin-v3"), Some(&291));
    assert_eq!(census.by_surface.get("admin-v4"), Some(&23));
    assert_eq!(census.with_minio_admin_alias, 314);
    let index = value["routes"]
        .as_array()
        .unwrap()
        .iter()
        .position(|row| row["path"] == "/rustfs/admin/v5/account")
        .unwrap();
    assert_eq!(value["routes"][index]["caller_secret_body"], "none");
    value["routes"][index]["caller_secret_body"] = "response-on-minio-alias".into();
    assert!(matches!(
        parse(&value),
        Err(RouteInventoryError::Row {
            reason: "only a MinIO alias can use caller-secret body sealing",
            ..
        })
    ));
    value["routes"][index]["caller_secret_body"] = "none".into();
    value["routes"][index]["minio_admin_alias"] = true.into();
    assert!(matches!(
        parse(&value),
        Err(RouteInventoryError::Row {
            reason: "the MinIO alias flag disagrees with the path prefix",
            ..
        })
    ));
}

#[test]
fn only_the_pinned_gateway_routes_extend_the_native_host_census() {
    use rustfs_gateway_dialect_rustfs_admin::native;
    use std::collections::BTreeSet;

    let host = super::RustfsAdminRouteInventory::parse_native_at(
        include_str!("../rustfs_admin_routes_native.json"),
        native::RUSTFS_SOURCE_COMMIT,
    )
    .expect("the collected host inventory");
    let registered: BTreeSet<_> = host
        .routes()
        .iter()
        .filter(|row| !row.path.starts_with('?'))
        .map(|row| (row.method.as_str(), row.path.as_str()))
        .collect();
    let mut declared = BTreeSet::new();
    let mut operations = BTreeSet::new();
    for row in native::host_routes() {
        assert!(operations.insert(row.operation), "duplicate host claim {}", row.operation);
        declared.insert((row.method, row.path));
        if let Some(alias) = row.alias.filter(|alias| alias.starts_with("/iceberg/v1/")) {
            declared.insert((row.method, alias));
        }
    }
    declared.extend(native::STAYING.iter().map(|row| (row.method, row.path)));
    declared.extend(native::FORM_ROUTES.iter().map(|row| (row.method, row.path)));
    assert_eq!(declared, registered);
    let logout = "/rustfs/admin/v3/oidc/backchannel-logout/{provider_id}";
    assert!(registered.contains(&("POST", logout)));
    assert!(!registered.contains(&("GET", logout)));

    // A single registration may select multiple operations. Check each form in overlay order.
    assert!(native::host_routes().eq(native::ROUTES.iter()));
}

#[test]
fn logout_uses_the_host_handler_evidence() {
    use rustfs_gateway_dialect_rustfs_admin::native;

    let record: Value = serde_json::from_str(include_str!("../rustfs_admin_routes_gateway.json")).unwrap();
    assert_eq!(record["gateway_commit"], "e7c829c83ff76d814e575975761001858c46a214");
    let pin = "b4e48a6e99152d625255a28a696a300d2004d5d4";
    assert_eq!(record["rustfs_commit"], pin);
    assert_eq!(record["routes"], serde_json::json!([]));

    let pin = native::RUSTFS_SOURCE_COMMIT;
    let host = super::RustfsAdminRouteInventory::parse_native_at(include_str!("../rustfs_admin_routes_native.json"), pin)
        .expect("the collected host inventory");
    let route = host
        .routes()
        .iter()
        .find(|row| row.method.as_str() == "POST" && row.path == "/rustfs/admin/v3/oidc/backchannel-logout/{provider_id}")
        .expect("host logout registration");
    super::check_route(route, false).unwrap();
    let row = native::host_routes()
        .find(|row| row.method == route.method.as_str() && row.path == route.path)
        .expect("host logout operation");
    assert_eq!(row.rustfs_handler, route.handler);
    let overlay = native::OVERLAY.operations.iter().find(|op| op.name == row.operation).unwrap();
    let evidence = format!("https://github.com/rustfs/rustfs/blob/{pin}/{}", route.handler_file);
    assert!(overlay.evidence.contains(&evidence.as_str()), "{}", row.operation);
}
