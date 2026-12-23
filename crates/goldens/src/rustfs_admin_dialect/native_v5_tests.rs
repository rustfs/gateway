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

//! SigV4 admission and request preservation for native v5 reads.
//!
//! Responsible for: sending signed requests through the facade to recording handlers.
//! NOT responsible for: RustFS's listener split, application JSON or the handler's IAM decisions.
//! Upstream: the native dialect and the shared credentials and recorder. Downstream: nothing.

use std::sync::{Arc, Mutex};

use rustfs_gateway::{Credentials, ServiceBuilder, SigV4Authenticator, StaticCredentials};
use rustfs_gateway_core::dialect::ClaimedRoute;
use rustfs_gateway_dialect_rustfs_admin::{AdminOperation, native};
use rustfs_gateway_sig::{RegionSet, RequestNow};

use super::{
    ACCESS_KEY, Admin, AdmitAll, Assembled, ContextRequest, REGION, REGIONS, RecordingAuthorizer, SECRET_KEY, actions, presigned,
    rustfs_profile_floor, unsigned, wire,
};

struct RegisterV5(Arc<Admin>);

impl native::OperationFold for RegisterV5 {
    type Carry = ServiceBuilder;

    fn step<O: AdminOperation>(&mut self, builder: ServiceBuilder, _: ClaimedRoute) -> ServiceBuilder {
        if O::GROUP == "admin_v5" {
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
    let builder = ServiceBuilder::new()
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
    let service = native::fold_every_operation(&mut RegisterV5(Arc::clone(&admin)), builder)
        .build()
        .expect("native v5 handlers");
    Assembled { service, admin, asked }
}

#[test]
fn native_v5_requires_the_original_header_signed_request() {
    let service = assemble(true);
    let denied = assemble(false);
    let reads: Vec<_> = native::ROUTES.iter().filter(|row| row.group == "admin_v5").collect();
    assert_eq!(reads.len(), 15);
    for row in reads {
        let path = row.path.replace("{bucket}", "photos");
        let query = if path.ends_with("/account") {
            "view=BASIC"
        } else if path.ends_with("/quota") {
            "view=CONFIG"
        } else if path.ends_with("/kvOverview") {
            "includeSample=true"
        } else if path.ends_with("/bucketSummaries") {
            "view=CATALOG&filter=photos&pageSize=3&pageToken=a%2Bb%3D"
        } else if path.ends_with("/objectEntries") {
            "prefix=2025%2F%E9%9B%AA%2B&delimiter=%2F&deletedView=SHOW&search=a%20b&pageSize=2&pageToken=x%2Fy"
        } else if path.ends_with("/healthReport") {
            "scope=STORAGE"
        } else if path.ends_with("/clusterSnapshot") {
            "sections=system&sections=usage&sections=storage"
        } else {
            ""
        };
        let signed = ContextRequest::get("admin.example.org:9001", &path, query).signed(REGION);
        let success = service.exchange(wire(&signed));
        assert_eq!(success.status, 200, "{path}");
        assert_eq!(success.reached, [row.operation]);
        let [request] = success.handed.as_slice() else { panic!("expected one handoff") };
        assert_eq!(request.raw_query, query);
        assert_eq!(request.bucket.as_deref(), row.bucket.map(|_| "photos"));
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
            format!("{}?{query}", path.replace("photos", "archive"))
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
    let summaries = "/rustfs/admin/v5/bucketSummaries";
    let entries = "/rustfs/admin/v5/buckets/photos/objectEntries";
    for (path, signed_query, target, changed, status) in [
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
