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

//! Signed v5 maintenance reads against the recording service.
//!
//! Responsible for: confirming each read requires its specific service action.
//! NOT responsible for: checking response data or host-side filtering.
//! Upstream: the native v5 service fixture. Downstream: the golden test runner.

use super::{ContextRequest, REGION, assemble_with_policy, wire};

#[test]
fn native_v5_maintenance_reads_require_their_own_service_action() {
    let heal = assemble_with_policy(|_, action| action == "admin:Heal");
    let resync = assemble_with_policy(|_, action| action == "admin:SiteReplicationResync");
    let server = assemble_with_policy(|_, action| action == "admin:ServerInfo");
    let config = assemble_with_policy(|_, action| action == "admin:ConfigUpdate");
    let profiling = assemble_with_policy(|_, action| action == "admin:Profiling");
    let selection = format!("pool=pools%2F{}&set=0", "a".repeat(64));
    let intent = format!("/rustfs/admin/v5/usageRecoveryIntents/{}", "a".repeat(64));
    for (path, query, operation, allowed, denied) in [
        ("/rustfs/admin/v5/healSummary", "", "rustfs:GetV5HealSummary", &heal, &server),
        (
            "/rustfs/admin/v5/replacementRecovery",
            selection.as_str(),
            "rustfs:GetV5ReplacementRecovery",
            &heal,
            &server,
        ),
        ("/rustfs/admin/v5/objectDataCache", "", "rustfs:GetV5ObjectDataCache", &server, &profiling),
        ("/rustfs/admin/v5/profilingStatus", "", "rustfs:GetV5ProfilingStatus", &profiling, &server),
        ("/rustfs/admin/v5/tlsDiagnostics", "", "rustfs:GetV5TlsDiagnostics", &profiling, &server),
        ("/rustfs/admin/v5/scanner", "", "rustfs:GetV5Scanner", &server, &config),
        ("/rustfs/admin/v5/expiryStatus", "", "rustfs:GetV5ExpiryStatus", &server, &config),
        (intent.as_str(), "", "rustfs:GetV5UsageRecoveryIntentsByIntent", &config, &server),
        ("/rustfs/admin/v5/backgroundHeal", "", "rustfs:GetV5BackgroundHeal", &heal, &resync),
        (
            "/rustfs/admin/v5/siteResyncs/job-1",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5SiteResyncsByResync",
            &resync,
            &heal,
        ),
    ] {
        let signed = ContextRequest::get("admin.example.org:9001", path, query).signed(REGION);
        let accepted = allowed.exchange(wire(&signed));
        assert_eq!(accepted.status, 200, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert!(!accepted.asked.is_empty());
        assert!(accepted.asked.iter().all(|ask| ask.bucket.is_none() && ask.key.is_none()));
        let refused = denied.exchange(wire(&signed));
        assert_eq!(refused.status, 403, "{path}");
        assert!(refused.reached.is_empty());
    }
}

#[test]
fn native_v5_site_reads_bind_filters_and_reject_the_resync_permission() {
    let info = assemble_with_policy(|_, action| action == "admin:SiteReplicationInfo");
    let resync = assemble_with_policy(|_, action| action == "admin:SiteReplicationResync");
    for (suffix, query, operation) in [
        ("", "view=BASIC", "rustfs:GetV5SiteReplication"),
        ("", "view=HEALTH", "rustfs:GetV5SiteReplication"),
        (
            "/status",
            "site=peer&bucket=photos&pageSize=10&pageToken=x%2Fy",
            "rustfs:GetV5SiteReplicationStatus",
        ),
        (
            "/status",
            "policy=readonly&user=bob%2Bdev&group=team",
            "rustfs:GetV5SiteReplicationStatus",
        ),
    ] {
        let path = format!("/rustfs/admin/v5/siteReplication{suffix}");
        let signed = ContextRequest::get("admin.example.org:9001", &path, query).signed(REGION);
        let accepted = info.exchange(wire(&signed));
        assert_eq!(accepted.status, 200, "{query}");
        assert_eq!(accepted.reached, [operation]);
        assert_eq!(accepted.handed[0].raw_query, query);
        assert!(accepted.handed[0].bucket.is_none());
        let refused = resync.exchange(wire(&signed));
        assert_eq!(refused.status, 403);
        assert!(refused.reached.is_empty());
        let mut changed = wire(&signed);
        *changed.uri_mut() = format!("{path}?{query}x").parse().expect("changed filter");
        let refused = info.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
}
