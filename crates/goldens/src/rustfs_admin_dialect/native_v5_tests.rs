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

//! SigV4 admission and request preservation for native v5 operations.
//!
//! Responsible for: sending signed requests through the facade to recording handlers.
//! NOT responsible for: RustFS's listener split, application JSON or the handler's IAM decisions.
//! Upstream: the native dialect and the shared credentials and recorder. Downstream: nothing.

mod body_ceilings;
mod bucket_actions;
mod bucket_observations;
mod maintenance_actions;
mod maintenance_commands;
mod maintenance_reads;
mod object_workflows;
mod recovery;
mod self_service;

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, header};
use rustfs_gateway::{
    Credentials, Handler, HandlerResult, Req, ServiceBuilder, ServiceConfig, SigV4Authenticator, StaticCredentials,
};
use rustfs_gateway_core::dialect::ClaimedRoute;
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    post_v5_account_check_permissions as permissions, post_v5_bucket_setups_by_setup_resume as resume,
    post_v5_buckets_by_bucket_kv_entries_verify_read as kv_verify, post_v5_buckets_by_bucket_object_versions_search as versions,
    post_v5_buckets_by_bucket_objects_inspect as inspection, post_v5_buckets_provision as provision, post_v5_groups as groups,
    post_v5_groups_batch_modify_members as batch_members, post_v5_groups_by_group_add_members as add_members,
    post_v5_groups_by_group_disable as disable, post_v5_groups_by_group_enable as enable,
    post_v5_groups_by_group_remove_members as remove_members,
    post_v5_vector_buckets_by_vector_bucket_indexes_by_index_vectors_check_keys as vector_keys,
    post_v5_vector_buckets_by_vector_bucket_indexes_by_index_vectors_query_by_key as vector_query,
};
use rustfs_gateway_dialect_rustfs_admin::{AdminOperation, native};
use rustfs_gateway_http::RawHost;
use rustfs_gateway_sig::{
    AmzDate, PayloadMode, RegionSet, RequestNow, SigService, SigV4Signer, SigningCredentials, SigningRequest, SigningScope,
};
use sha2::{Digest, Sha256};

use super::{
    ACCESS_KEY, Admin, AdmitAll, Assembled, BUCKET, ContextRequest, REGION, REGIONS, RecordingAuthorizer, SECRET_KEY, actions,
    amz_date, concrete, presigned, rustfs_profile_floor, unsigned, wire,
};

struct RecordedJson(Arc<Admin>);

impl<O: AdminOperation<Input = Bytes>> Handler<O> for RecordedJson {
    async fn call(&self, request: Req<O>) -> HandlerResult<O> {
        self.0
            .stored_bodies
            .lock()
            .expect("recorded JSON")
            .push(request.input().clone());
        self.0.serve(&request)
    }
}

struct RegisterV5(Arc<Admin>);

impl native::OperationFold for RegisterV5 {
    type Carry = ServiceBuilder;

    fn step<O: AdminOperation>(&mut self, builder: ServiceBuilder, _: ClaimedRoute) -> ServiceBuilder {
        if O::GROUP == "admin_v5"
            && !self_service::records_json(O::NAME)
            && !recovery::records_json(O::NAME)
            && !bucket_actions::records_json(O::NAME)
            && !bucket_observations::records_json(O::NAME)
            && !object_workflows::records_json(O::NAME)
            && !matches!(
                O::NAME,
                groups::NAME
                    | provision::NAME
                    | resume::NAME
                    | batch_members::NAME
                    | add_members::NAME
                    | remove_members::NAME
                    | enable::NAME
                    | disable::NAME
                    | permissions::NAME
                    | versions::NAME
                    | inspection::NAME
                    | kv_verify::NAME
                    | vector_keys::NAME
                    | vector_query::NAME
            )
        {
            builder.register::<O, _>(Arc::clone(&self.0))
        } else {
            builder
        }
    }
}

fn assemble(allow: bool) -> Assembled {
    assemble_with_policy(move |_, _| allow)
}

fn assemble_with_policy(policy: impl Fn(&str, &str) -> bool + Send + Sync + 'static) -> Assembled {
    let admin = Arc::new(Admin::default());
    let asked = Arc::new(Mutex::new(Vec::new()));
    let credentials = Credentials::new(ACCESS_KEY, SECRET_KEY.as_bytes()).expect("fixture credentials");
    let (builder, _) =
        ServiceBuilder::new().config(ServiceConfig::new(1024 * 1024).with_signed_admin_json_body_ceiling(8 * 1024 * 1024));
    let builder = builder
        .bound_claimed_route_bodies_as_legacy_rustfs()
        .security_floor(rustfs_profile_floor())
        .authenticator(
            SigV4Authenticator::new(
                Arc::new(StaticCredentials::new().with(credentials)),
                RegionSet::new(REGIONS).expect("fixture regions"),
            )
            .hand_caller_secret_to_handlers(),
        )
        .authorizer(RecordingAuthorizer {
            policy: Box::new(policy),
            asked: Arc::clone(&asked),
        })
        .governor(AdmitAll)
        .dialect(&native::dialect().expect("native dialect"));
    let builder = self_service::register_json(builder, &admin);
    let builder = recovery::register_json(builder, &admin);
    let builder = bucket_actions::register_json(builder, &admin);
    let builder = bucket_observations::register_json(builder, &admin);
    let builder = object_workflows::register_json(builder, &admin);
    let service = native::fold_every_operation(&mut RegisterV5(Arc::clone(&admin)), builder)
        .register::<provision::PostV5BucketsProvision, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<resume::PostV5BucketSetupsBySetupResume, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<groups::PostV5Groups, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<batch_members::PostV5GroupsBatchModifyMembers, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<add_members::PostV5GroupsByGroupAddMembers, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<remove_members::PostV5GroupsByGroupRemoveMembers, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<enable::PostV5GroupsByGroupEnable, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<disable::PostV5GroupsByGroupDisable, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<permissions::PostV5AccountCheckPermissions, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<versions::PostV5BucketsByBucketObjectVersionsSearch, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<inspection::PostV5BucketsByBucketObjectsInspect, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<kv_verify::PostV5BucketsByBucketKvEntriesVerifyRead, _>(Arc::new(RecordedJson(Arc::clone(&admin))))
        .register::<vector_keys::PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsCheckKeys, _>(Arc::new(RecordedJson(
            Arc::clone(&admin),
        )))
        .register::<vector_query::PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsQueryByKey, _>(Arc::new(RecordedJson(
            Arc::clone(&admin),
        )))
        .build()
        .expect("native v5 handlers");
    Assembled { service, admin, asked }
}

#[test]
fn native_v5_requires_the_original_header_signed_request() {
    check_signed_reads(false, 80);
}

#[test]
fn native_v5_parameterized_reads_require_the_original_header_signed_request() {
    check_signed_reads(true, 56);
}

fn check_signed_reads(parameterized: bool, expected: usize) {
    let service = assemble(true);
    let denied = assemble(false);
    let reads: Vec<_> = native::ROUTES
        .iter()
        .filter(|row| row.group == "admin_v5" && row.method == "GET")
        .filter(|row| row.path.contains('{') == parameterized)
        .collect();
    assert_eq!(reads.len(), expected);
    for row in reads {
        let path = concrete(row.path);
        let query = match path.rsplit('/').next().unwrap_or_default() {
            "account" | "tiers" => "view=BASIC",
            "usage" if path.ends_with("/account/usage") => "view=SNAPSHOT",
            "quota" => "view=CONFIG",
            "kvOverview" => "includeSample=true",
            "bucketEngines" => "engine=kv-cache&prefix=app-&pageSize=2&pageToken=x%2Fy",
            "bucketSummaries" => "view=CATALOG&filter=photos&pageSize=3&pageToken=a%2Bb%3D",
            "objectEntries" => {
                "prefix=2025%2F%E9%9B%AA%2B&delimiter=%2F&deletedView=SHOW&search=a%20b&pageSize=2&pageToken=x%2Fy"
            }
            "replicationTargets" => "pageSize=2&pageToken=x%2Fy",
            _ if path.starts_with("/rustfs/admin/v5/siteResyncs/") => "pageSize=2&pageToken=x%2Fy",
            "migrationStatus" => "view=MANAGEMENT",
            "settings" => "sections=versioning&sections=policy&sections=cors",
            "healthReport" => "scope=STORAGE",
            "topLocks" => "count=50",
            "clusterSnapshot" => "sections=system&sections=usage&sections=storage",
            _ => "",
        };
        let signed = ContextRequest::get("admin.example.org:9001", &path, query).signed(REGION);
        let success = service.exchange(wire(&signed));
        assert_eq!(success.status, 200, "{path}");
        assert_eq!(success.reached, [row.operation]);
        let [request] = success.handed.as_slice() else { panic!("expected one handoff") };
        assert_eq!(request.raw_query, query);
        assert_eq!(request.bucket.as_deref(), row.bucket.map(|_| BUCKET));
        assert_eq!(request.subjects, if row.subject.is_some() { "caller" } else { "none" });
        let asked: Vec<_> = success
            .asked
            .iter()
            .filter(|ask| ask.stage == "route")
            .map(|ask| ask.action.as_str())
            .collect();
        assert_eq!(asked, actions(row), "{path}");
        for ask in &success.asked {
            assert_eq!(ask.operation, row.operation);
            assert_eq!(ask.bucket, request.bucket);
            assert!(ask.key.is_none());
            assert_eq!(ask.subject, row.subject.map(|_| None));
        }
        assert_eq!(request.principal.as_deref(), Some(ACCESS_KEY));
        assert!(!request.holds_secret);

        let refused = denied.exchange(wire(&signed));
        assert_eq!(refused.status, 403, "{path}");
        assert!(!refused.asked.is_empty(), "denied before policy for {path}");
        assert!(refused.reached.is_empty(), "policy denied {path}");

        let mut wrong_target = wire(&signed);
        let changed = if row.bucket.is_some() {
            format!("{}?{query}", path.replace(BUCKET, "archive"))
        } else {
            format!("{path}?view=SESSION")
        };
        *wrong_target.uri_mut() = changed.parse().expect("modified URI");
        let mut wrong_authority = wire(&signed);
        wrong_authority
            .headers_mut()
            .insert(http::header::HOST, http::HeaderValue::from_static("admin.example.com:9001"));
        let mut wrong_port = wire(&signed);
        wrong_port
            .headers_mut()
            .insert(http::header::HOST, http::HeaderValue::from_static("admin.example.org:9000"));
        for rejected in [
            unsigned(row, &path),
            presigned(row, &path),
            wrong_target,
            wrong_authority,
            wrong_port,
        ] {
            let exchange = service.exchange(rejected);
            assert_eq!(exchange.status, 403, "{path}");
            assert!(exchange.asked.is_empty(), "reached policy for {path}");
            assert!(exchange.reached.is_empty(), "reached a handler for {path}");
        }
    }
}

#[test]
fn native_v5_account_views_sign_the_caller_scope_without_requiring_server_info() {
    let host = "admin.example.org:9001";
    let service = assemble_with_policy(|_, action| action != "admin:ServerInfo");
    for (suffix, operation, view, changed) in [
        ("account", "rustfs:GetV5Account", "BASIC", "SESSION"),
        ("account", "rustfs:GetV5Account", "SESSION", "BASIC"),
        ("account/usage", "rustfs:GetV5AccountUsage", "SNAPSHOT", "snapshot"),
        ("account/usage", "rustfs:GetV5AccountUsage", "snapshot", "SNAPSHOT"),
    ] {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let query = format!("view={view}");
        let signed = ContextRequest::get(host, &path, &query).signed(REGION);
        let reply = service.exchange(wire(&signed));
        assert_eq!(reply.status, 200);
        assert_eq!(reply.reached, [operation]);
        assert_eq!(reply.handed[0].raw_query, query);
        assert_eq!(reply.handed[0].subjects, "caller");
        assert!(reply.handed[0].bucket.is_none());
        for (extra, status) in [
            (format!("view={changed}"), 403),
            (format!("{query}&target=other"), 403),
            (format!("{query}&%76iew={view}"), 400),
        ] {
            let mut altered = wire(&signed);
            *altered.uri_mut() = format!("{path}?{extra}").parse().expect("altered account query");
            let denied = service.exchange(altered);
            assert_eq!(denied.status, status);
            assert!(denied.asked.is_empty() && denied.reached.is_empty());
        }
    }
    let switches = ContextRequest::get(host, "/rustfs/admin/v5/moduleSwitches", "").signed(REGION);
    let denied = service.exchange(wire(&switches));
    assert_eq!(denied.status, 403);
    assert!(denied.reached.is_empty());
    let read_only = assemble_with_policy(|_, action| action == "admin:ServerInfo");
    let accepted = read_only.exchange(wire(&switches));
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.reached, ["rustfs:GetV5ModuleSwitches"]);
    assert!(accepted.asked.iter().all(|ask| ask.action == "admin:ServerInfo"));
}

#[test]
fn native_v5_kms_config_backup_and_certificate_reads_keep_separate_actions() {
    let other = assemble_with_policy(|_, action| matches!(action, "kms:ServiceControl" | "admin:TLSCertificatePublish"));
    for (path, operation, required) in [
        ("/rustfs/admin/v5/kms/config", "rustfs:GetV5KmsConfig", "kms:Configure"),
        ("/rustfs/admin/v5/kms/backupStatus", "rustfs:GetV5KmsBackupStatus", "kms:Backup"),
        ("/rustfs/admin/v5/kms/localBackupStatus", "rustfs:GetV5KmsLocalBackupStatus", "kms:Backup"),
        (
            "/rustfs/admin/v5/tlsCertificate",
            "rustfs:GetV5TlsCertificate",
            "admin:TLSCertificateStatus",
        ),
    ] {
        let signed = ContextRequest::get("admin.example.org:9001", path, "").signed(REGION);
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native read");
        if operation == "rustfs:GetV5TlsCertificate" {
            assert_eq!(row.retained, ["native-tls-listener"]);
        } else {
            assert!(row.retained.is_empty());
        }
        let allowed = assemble_with_policy(move |_, action| action == required);
        let accepted = allowed.exchange(wire(&signed));
        assert_eq!(accepted.status, 200, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert!(!accepted.asked.is_empty());
        assert!(accepted.asked.iter().all(|ask| ask.action == required));
        let refused = other.exchange(wire(&signed));
        assert_eq!(refused.status, 403, "{path}");
        assert!(refused.reached.is_empty());
    }
}

#[test]
fn native_v5_keeps_the_signed_authority_and_query_for_handler_validation() {
    let service = assemble(true);
    let path = "/rustfs/admin/v5/account";
    // Keep the raw encoding and arrival order for the application to validate.
    let query = "view=BASIC&note=a%20b&literal=%2525";
    let signed = ContextRequest::get("[2001:db8::1]:9001", path, query).signed(REGION);
    for request in [signed.clone(), signed.http2("https")] {
        let exchange = service.exchange(wire(&request));
        assert_eq!(exchange.status, 200);
        assert_eq!(exchange.reached, ["rustfs:GetV5Account"]);
        assert_eq!(exchange.handed[0].raw_query, query);
        assert!(exchange.asked.iter().any(|ask| ask.query.as_deref() == Some(query)));
    }
}

#[test]
fn native_v5_repeated_views_are_refused_before_policy() {
    let service = assemble(true);
    let path = "/rustfs/admin/v5/account";
    let host = "admin.example.org:9001";
    for query in ["view=BASIC&view=BASIC", "view=BASIC&view=FULL", "view=BASIC&%76iew=FULL"] {
        let repeated = ContextRequest::get(host, path, query).signed(REGION);
        assert!(repeated.wire_headers(RequestNow::capture()).is_err(), "{query}");
        let mut changed = wire(&ContextRequest::get(host, path, "view=BASIC").signed(REGION));
        *changed.uri_mut() = format!("{path}?{query}").parse().expect("a URI");
        let exchange = service.exchange(changed);
        assert_eq!(exchange.status, 400, "{query}");
        assert!(exchange.asked.is_empty());
        assert!(exchange.reached.is_empty());
    }
}

#[test]
fn native_v5_kv_overview_preserves_the_signed_sample_choice_and_rejects_duplicates() {
    let service = assemble(true);
    let path = "/rustfs/admin/v5/buckets/photos/kvOverview";
    let host = "admin.example.org:9001";
    for query in ["", "includeSample=true", "includeSample=false"] {
        let signed = ContextRequest::get(host, path, query).signed(REGION);
        let exchange = service.exchange(wire(&signed));
        assert_eq!(exchange.status, 200, "{query}");
        assert_eq!(exchange.reached, ["rustfs:GetV5BucketsByBucketKvOverview"]);
        assert_eq!(exchange.handed[0].raw_query, query);
        assert_eq!(exchange.handed[0].bucket.as_deref(), Some("photos"));
        assert!(exchange.asked.iter().all(|asked| asked.action == "s3:GetObject"));

        let mut changed = wire(&signed);
        let tampered = if query == "includeSample=true" { "false" } else { "true" };
        *changed.uri_mut() = format!("{path}?includeSample={tampered}").parse().expect("a URI");
        let refused = service.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
    for duplicate in ["includeSample=true", "includeSample=false", "%69ncludeSample=false"] {
        let mut changed = wire(&ContextRequest::get(host, path, "includeSample=true").signed(REGION));
        *changed.uri_mut() = format!("{path}?includeSample=true&{duplicate}").parse().expect("a URI");
        let refused = service.exchange(changed);
        assert_eq!(refused.status, 400);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
}

#[test]
fn native_v5_snapshot_checks_each_route_action_before_section_policy() {
    let path = "/rustfs/admin/v5/clusterSnapshot";
    let query = "sections=system&sections=usage&sections=storage";
    let signed = ContextRequest::get("admin.example.org:9001", path, query).signed(REGION);
    let expected = [
        "admin:ServerInfo",
        "admin:StorageInfo",
        "admin:DataUsageInfo",
        "s3:ListBucket",
    ];
    for allowed in expected {
        let service = assemble_with_policy(move |_, action| action == allowed);
        let exchange = service.exchange(wire(&signed));
        assert_eq!(exchange.status, 200, "{allowed}");
        assert_eq!(exchange.reached, ["rustfs:GetV5ClusterSnapshot"]);
        assert_eq!(exchange.handed[0].raw_query, query);
        let asked: Vec<_> = exchange
            .asked
            .iter()
            .filter(|ask| ask.stage == "route")
            .map(|ask| ask.action.as_str())
            .collect();
        assert_eq!(asked, expected);
        assert!(exchange.asked.iter().all(|ask| ask.query.as_deref() == Some(query)));
    }
}

#[test]
fn native_v5_snapshot_rejects_changed_section_values_and_counts_before_policy() {
    let service = assemble(true);
    let path = "/rustfs/admin/v5/clusterSnapshot";
    let host = "admin.example.org:9001";
    let signed = ContextRequest::get(host, path, "sections=system&sections=usage").signed(REGION);
    for query in [
        "sections=system&sections=storage",
        "sections=storage&sections=usage",
        "sections=system",
        "sections=system&sections=usage&sections=usage",
        "sections=system&sections=usage&sections=storage",
    ] {
        let mut changed = wire(&signed);
        *changed.uri_mut() = format!("{path}?{query}").parse().expect("a URI");
        let refused = service.exchange(changed);
        assert_eq!(refused.status, 403, "{query}");
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
    for (other_path, query) in [
        (path, "sections=system&sections=storage&scope=a&scope=b"),
        ("/rustfs/admin/v5/healthReport", "scope=NODE&scope=STORAGE"),
        ("/rustfs/admin/v5/cluster", "sections=system&sections=storage"),
        ("/rustfs/admin/v5/dataUsage", "sections=system&sections=storage"),
    ] {
        let mut changed = wire(&ContextRequest::get(host, other_path, "").signed(REGION));
        *changed.uri_mut() = format!("{other_path}?{query}").parse().expect("a URI");
        let refused = service.exchange(changed);
        assert_eq!(refused.status, 400, "{other_path}?{query}");
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
}

#[test]
fn native_v5_listing_rejects_changed_scope_and_duplicate_page_parameters_before_policy() {
    let service = assemble(true);
    let host = "admin.example.org:9001";
    let engines = "/rustfs/admin/v5/bucketEngines";
    let summaries = "/rustfs/admin/v5/bucketSummaries";
    let entries = "/rustfs/admin/v5/buckets/photos/objectEntries";
    for (path, signed_query, target, changed, status) in [
        (engines, "engine=object", engines, "engine=kv-cache", 403),
        (engines, "engine=object", engines, "engine=object&%65ngine=object", 400),
        (engines, "prefix=a", engines, "prefix=b", 403),
        (engines, "pageToken=a", engines, "pageToken=a&pageToken=b", 400),
        (summaries, "view=BASIC", summaries, "view=FULL", 403),
        (summaries, "pageToken=a%2Bb", summaries, "pageToken=a%20b", 403),
        (summaries, "pageSize=1", summaries, "pageSize=1&pageSize=2", 400),
        (summaries, "view=BASIC", summaries, "view=BASIC&%76iew=FULL", 400),
        (entries, "prefix=a%2Fb", entries, "prefix=a%2Fc", 403),
        (entries, "deletedView=HIDE", entries, "deletedView=ONLY", 403),
        (entries, "prefix=x", entries, "prefix=x&%70refix=y", 400),
        (entries, "pageToken=a", entries, "pageToken=a&pageToken=b", 400),
        (entries, "prefix=x", "/rustfs/admin/v5/buckets/other/objectEntries", "prefix=x", 403),
    ] {
        let mut request = wire(&ContextRequest::get(host, path, signed_query).signed(REGION));
        *request.uri_mut() = format!("{target}?{changed}").parse().expect("a listing URI");
        let exchange = service.exchange(request);
        assert_eq!(exchange.status, status, "{target}?{changed}");
        assert!(exchange.asked.is_empty() && exchange.reached.is_empty());
    }
}

#[test]
fn native_v5_settings_signs_the_bucket_and_each_section_before_authorization() {
    let service = assemble(true);
    let path = "/rustfs/admin/v5/buckets/photos/settings";
    let signed = ContextRequest::get("admin.example.org:9001", path, "sections=policy&sections=cors").signed(REGION);
    for (query, status) in [
        ("sections=policy", 403),
        ("sections=policy&sections=policy", 403),
        ("sections=policy&sections=quota", 403),
        ("sections=policy&sections=cors&sections=cors", 403),
        ("sections=policy&sections=cors&view=BASIC&%76iew=FULL", 400),
    ] {
        let mut changed = wire(&signed);
        *changed.uri_mut() = format!("{path}?{query}").parse().expect("settings URI");
        let denied = service.exchange(changed);
        assert_eq!(denied.status, status, "{query}");
        assert!(denied.asked.is_empty() && denied.reached.is_empty());
    }
}

fn signed_json(target: &str, body: Bytes, payload: PayloadMode, length: bool) -> Request<Bytes> {
    signed_json_method(Method::POST, target, body, payload, length)
}

fn signed_json_method(method: Method, target: &str, body: Bytes, payload: PayloadMode, length: bool) -> Request<Bytes> {
    const HOST: &str = "admin.example.org:9001";
    let stamp = AmzDate::parse(&amz_date(RequestNow::capture().unix_seconds())).expect("a stamp");
    let scope = SigningScope::new(stamp.day(), REGION, SigService::S3).expect("a scope");
    let credentials = SigningCredentials::new(ACCESS_KEY, SECRET_KEY.as_bytes()).expect("credentials");
    let mut signer = SigV4Signer::new(credentials, scope);
    let raw_host = RawHost::from_host_header(HOST.as_bytes()).expect("a host");
    let mut headers = http::HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static(HOST));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if length {
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut signing = SigningRequest::new(&method, path, query, &headers, &raw_host, payload, stamp);
    if length {
        signing = signing.with_wire_content_length(body.len() as u64);
    }
    let signed = signer.sign_headers(&signing).expect("a signed JSON request");
    let mut request = Request::builder()
        .method(method)
        .uri(target)
        .body(body)
        .expect("a JSON request");
    *request.headers_mut() = signed.headers().clone();
    request
}

fn digest(bytes: &Bytes) -> PayloadMode {
    PayloadMode::ExactSha256(Sha256::digest(bytes).into())
}

#[test]
fn native_v5_signed_json_requests_verify_the_original_bounded_bytes_before_handoff() {
    let service = assemble(true);
    let denied = assemble(false);
    let object = " { \"object\" : \"\u{96ea}/+%2F\\u0020x\" }".as_bytes();
    let checks: Vec<_> = (0..128)
        .map(|id| serde_json::json!({"id": format!("check-{id}"), "action": "admin:ServerInfo"}))
        .collect();
    let batch = serde_json::to_vec(&serde_json::json!({"checks": checks})).expect("permission checks");
    let create =
        br#"{"bucket":"archive","versioning":true,"objectLock":false,"requestId":"cf27bd0a-8b9e-4739-8b10-f8ddbc7a44e3"}"#;
    let retry = br#"{"etag":"\"revision\"","requestId":"a729180a-eb27-41bc-b770-f4dd9d9bca4c"}"#;
    for (row, raw, limit, bucket, subjects) in [
        (&versions::RECORD, object, 16 * 1024, Some(BUCKET), "none"),
        (&inspection::RECORD, object, 16 * 1024, Some(BUCKET), "none"),
        (&permissions::RECORD, batch.as_slice(), 64 * 1024, None, "caller"),
        (&self_service::password::RECORD, b"{}".as_slice(), 16 * 1024, None, "caller"),
        (&self_service::enroll::RECORD, b"{}".as_slice(), 16 * 1024, None, "caller"),
        (&self_service::activate::RECORD, b"{}".as_slice(), 16 * 1024, None, "caller"),
        (&self_service::disable::RECORD, b"{}".as_slice(), 16 * 1024, None, "caller"),
        (&self_service::recovery_codes::RECORD, b"{}".as_slice(), 16 * 1024, None, "caller"),
        (&provision::RECORD, create.as_slice(), 16 * 1024, None, "none"),
        (&resume::RECORD, retry.as_slice(), 16 * 1024, None, "none"),
        (&groups::RECORD, b"{}".as_slice(), 1024 * 1024, None, "none"),
        (&batch_members::RECORD, b"{}".as_slice(), 1024 * 1024, None, "none"),
        (&add_members::RECORD, b"{}".as_slice(), 1024 * 1024, None, "none"),
        (&remove_members::RECORD, b"{}".as_slice(), 1024 * 1024, None, "none"),
        (&enable::RECORD, b"{}".as_slice(), 1024 * 1024, None, "none"),
        (&disable::RECORD, b"{}".as_slice(), 1024 * 1024, None, "none"),
        (&kv_verify::RECORD, br#"{"key":"point"}"#.as_slice(), 16 * 1024, Some(BUCKET), "none"),
        (&vector_keys::RECORD, br#"{"keys":["point"]}"#.as_slice(), 8 * 1024 * 1024, None, "none"),
        (&vector_query::RECORD, br#"{"key":"point"}"#.as_slice(), 1024 * 1024, None, "none"),
    ] {
        let setup = "bf653c05-9479-4d20-b169-ccbafe720758";
        let path = concrete(&row.path.replace("{setup}", setup));
        let mut raw = raw.to_vec();
        assert!(raw.len() < limit);
        raw.resize(limit, b' ');
        let body = Bytes::from(raw);
        for length in [true, false] {
            let request = signed_json(&path, body.clone(), digest(&body), length);
            let accepted = service.exchange(request);
            assert_eq!(accepted.status, 200, "{path} {}", accepted.body);
            assert_eq!(accepted.reached, [row.operation]);
            assert_eq!(service.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));
            let [handed] = accepted.handed.as_slice() else { panic!("one handoff") };
            assert_eq!(handed.bucket.as_deref(), bucket);
            assert_eq!(handed.principal.as_deref(), Some(ACCESS_KEY));
            assert_eq!(handed.subjects, subjects);
            if row.operation == resume::NAME {
                assert_eq!(handed.params, [("setup".to_owned(), setup.to_owned())]);
                let mut changed = signed_json(&path, body.clone(), digest(&body), length);
                *changed.uri_mut() = path
                    .replace(setup, "90deaa1a-1964-4cf1-a4b1-4c60038d7f49")
                    .parse()
                    .expect("another setup");
                let rejected = service.exchange(changed);
                assert_eq!(rejected.status, 403);
                assert!(rejected.asked.is_empty() && rejected.reached.is_empty());
            }
            assert!(!handed.holds_secret);
            assert!(accepted.asked.iter().all(|ask| ask.operation == row.operation
                && ask.bucket == handed.bucket
                && ask.key.is_none()
                && ask.subject == row.subject.map(|_| None)));
            let route: Vec<_> = accepted
                .asked
                .iter()
                .filter(|ask| ask.stage == "route")
                .map(|ask| ask.action.as_str())
                .collect();
            assert_eq!(route, actions(row));

            let oversized = Bytes::from(vec![b' '; body.len() + 1]);
            let refused = service.exchange(signed_json(&path, oversized.clone(), digest(&oversized), length));
            assert_eq!(refused.status, 413, "{path} {}", refused.body);
            assert!(refused.reached.is_empty());
        }
        let mut modified = body.to_vec();
        *modified.last_mut().expect("padding") = b'\n';
        let changed = service.exchange(signed_json(&path, Bytes::from(modified), digest(&body), true));
        assert_eq!(changed.status, 400, "{path}");
        assert!(changed.body.contains("XAmzContentSHA256Mismatch"));
        assert!(changed.reached.is_empty());
        let denied = denied.exchange(signed_json(&path, body.clone(), digest(&body), true));
        assert_eq!(denied.status, 403);
        assert!(!denied.asked.is_empty() && denied.reached.is_empty());
        assert!(service.admin.stored_bodies.lock().expect("JSON").is_empty());
    }
}

#[test]
fn native_v5_signed_json_requests_reject_unsigned_ambiguous_and_retargeted_requests() {
    const HASH: &str = "x-amz-content-sha256";
    let service = assemble(true);
    let body = Bytes::from_static(br#"{"object":"a/b"}"#);
    for row in [
        &versions::RECORD,
        &inspection::RECORD,
        &permissions::RECORD,
        &provision::RECORD,
        &resume::RECORD,
        &groups::RECORD,
        &batch_members::RECORD,
        &add_members::RECORD,
        &remove_members::RECORD,
        &enable::RECORD,
        &disable::RECORD,
        &kv_verify::RECORD,
        &vector_keys::RECORD,
        &vector_query::RECORD,
    ] {
        let path = concrete(row.path);
        let signed = || signed_json(&path, body.clone(), digest(&body), true);
        let mut duplicate = signed();
        let hash = duplicate.headers().get(HASH).expect("signed digest").clone();
        duplicate.headers_mut().append(HASH, hash);
        let mut wrong_port = signed();
        wrong_port
            .headers_mut()
            .insert(header::HOST, HeaderValue::from_static("admin.example.org:9000"));
        let mut retargeted = signed();
        let target = if row.bucket.is_some() {
            path.replace(BUCKET, "archive")
        } else {
            inspection::RECORD.path.replace("{bucket}", "photos")
        };
        *retargeted.uri_mut() = target.parse().expect("another target");
        let mut added_query = signed();
        *added_query.uri_mut() = format!("{path}?versionId=x").parse().expect("a query");
        for (invalid, status) in [
            (unsigned(row, &path), 403),
            (presigned(row, &path), 403),
            (signed_json(&path, body.clone(), PayloadMode::Unsigned, true), 400),
            (signed_json(&path, body.clone(), PayloadMode::Empty, true), 400),
            (duplicate, 400),
            (wrong_port, 403),
            (retargeted, 403),
            (added_query, 403),
        ] {
            let rejected = service.exchange(invalid);
            assert_eq!(rejected.status, status, "{path} {}", rejected.body);
            assert!(rejected.asked.is_empty() && rejected.reached.is_empty());
        }
        assert!(service.admin.stored_bodies.lock().expect("JSON").is_empty());
    }
}

#[test]
fn native_v5_group_creation_binds_the_group_id_and_requires_the_write_action() {
    let service = assemble_with_policy(|_, action| action == "admin:AddUserToGroup");
    let body = Bytes::from_static(b" { } ");
    let target = "/rustfs/admin/v5/groups?groupId=ops%2Bblue";
    let signed = || signed_json(target, body.clone(), digest(&body), true);
    let accepted = service.exchange(signed());
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.reached, ["rustfs:PostV5Groups"]);
    assert_eq!(accepted.handed[0].raw_query, "groupId=ops%2Bblue");
    assert_eq!(service.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));

    let read_only = assemble_with_policy(|_, action| matches!(action, "admin:ListGroups" | "admin:GetGroup"));
    let denied = read_only.exchange(signed());
    assert_eq!(denied.status, 403);
    assert!(!denied.asked.is_empty() && denied.reached.is_empty());
    for query in ["groupId=other", "groupId=ops%2Bblue&groupId=other"] {
        let mut changed = signed();
        *changed.uri_mut() = format!("/rustfs/admin/v5/groups?{query}").parse().expect("a URI");
        let refused = service.exchange(changed);
        assert_eq!(refused.status, if query.contains('&') { 400 } else { 403 });
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
}

#[test]
fn native_v5_group_batches_forward_signed_deltas_for_handler_authorization() {
    let target = "/rustfs/admin/v5/groups:batchModifyMembers";
    let read_only = assemble_with_policy(|_, action| matches!(action, "admin:GetGroup" | "admin:ListGroups"));
    for (direction, permission) in [("add", "admin:AddUserToGroup"), ("remove", "admin:RemoveUserFromGroup")] {
        let service = assemble_with_policy(move |_, action| action == permission);
        let body = Bytes::from(
            serde_json::to_vec(&serde_json::json!({
                "requestId": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "requests": [{"name": "groups/ops+blue", "etag": format!("\"{}\"", "a".repeat(64)), (direction): ["users/alice"]}],
            }))
            .expect("group batch"),
        );
        let signed = || signed_json(target, body.clone(), digest(&body), true);
        let accepted = service.exchange(signed());
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.reached, ["rustfs:PostV5GroupsBatchModifyMembers"]);
        assert!(accepted.handed[0].params.is_empty());
        assert!(accepted.asked.iter().any(|asked| asked.action == permission));
        assert_eq!(service.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));

        let denied = read_only.exchange(signed());
        assert_eq!(denied.status, 403);
        assert!(!denied.asked.is_empty() && denied.reached.is_empty());
        for alternate in ["/rustfs/admin/v5/groups", "/rustfs/admin/v5/groups/ops+blue:addMembers"] {
            let mut changed = signed();
            *changed.uri_mut() = alternate.parse().expect("another valid group route");
            let refused = service.exchange(changed);
            assert_eq!(refused.status, 403);
            assert!(refused.asked.is_empty() && refused.reached.is_empty());
        }
    }
}

#[test]
fn native_v5_group_actions_bind_the_signed_target_and_the_exact_permission() {
    for (row, permission, alternate) in [
        (&add_members::RECORD, "admin:AddUserToGroup", &remove_members::RECORD),
        (&remove_members::RECORD, "admin:RemoveUserFromGroup", &add_members::RECORD),
        (&enable::RECORD, "admin:EnableGroup", &disable::RECORD),
        (&disable::RECORD, "admin:DisableGroup", &enable::RECORD),
    ] {
        let service = assemble_with_policy(move |_, action| action == permission);
        let denied = assemble_with_policy(move |_, action| action != permission);
        let body = if matches!(row.operation, add_members::NAME | remove_members::NAME) {
            Bytes::from_static(br#"{ "etag": "revision", "members": ["users/alice"] }"#)
        } else {
            Bytes::from_static(br#"{ "etag": "revision" }"#)
        };
        for (raw, id) in [
            ("team+1", "team+1"),
            ("team%2B1", "team+1"),
            ("team%252B1", "team%2B1"),
            ("ops%3Aenable", "ops:enable"),
        ] {
            let target = row.path.replace("{group}", raw);
            let signed = || signed_json(&target, body.clone(), digest(&body), true);
            let accepted = service.exchange(signed());
            assert_eq!(accepted.status, 200, "{target}");
            assert_eq!(accepted.reached, [row.operation]);
            assert_eq!(accepted.handed[0].params, [("group".to_owned(), id.to_owned())]);
            assert_eq!(service.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));
            let forbidden = denied.exchange(signed());
            assert_eq!(forbidden.status, 403);
            assert!(!forbidden.asked.is_empty() && forbidden.reached.is_empty());
            for changed in [alternate.path.replace("{group}", raw), row.path.replace("{group}", "other")] {
                let mut retargeted = signed();
                *retargeted.uri_mut() = changed.parse().expect("another valid action path");
                let refused = service.exchange(retargeted);
                assert_eq!(refused.status, 403);
                assert!(refused.asked.is_empty() && refused.reached.is_empty());
            }
        }
    }
}
