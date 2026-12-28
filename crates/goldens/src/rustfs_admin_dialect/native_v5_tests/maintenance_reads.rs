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
    let consolelog = assemble_with_policy(|_, action| action == "admin:ConsoleLog");
    let servertrace = assemble_with_policy(|_, action| action == "admin:ServerTrace");
    let getmetrics = assemble_with_policy(|_, action| action == "admin:GetMetrics");
    let resync = assemble_with_policy(|_, action| action == "admin:SiteReplicationResync");
    let server = assemble_with_policy(|_, action| action == "admin:ServerInfo");
    let list_jobs = assemble_with_policy(|_, action| action == "admin:ListBatchJobs");
    let describe_job = assemble_with_policy(|_, action| action == "admin:DescribeBatchJob");
    let config = assemble_with_policy(|_, action| action == "admin:ConfigUpdate");
    let profiling = assemble_with_policy(|_, action| action == "admin:Profiling");
    let targets = assemble_with_policy(|_, action| action == "admin:GetBucketTarget");
    let run = assemble_with_policy(|_, action| action == "admin:GetPluginRun");
    let runs = assemble_with_policy(|_, action| action == "admin:ListPluginRuns");
    let delegation = assemble_with_policy(|_, action| action == "admin:GetPluginDelegation");
    let inspect = assemble_with_policy(|_, action| action == "admin:InspectData");
    let list_keys = assemble_with_policy(|_, action| action == "kms:ListKeys");
    let describe_key = assemble_with_policy(|_, action| action == "kms:DescribeKey");
    let selection = format!("pool=pools%2F{}&set=0", "a".repeat(64));
    let intent = format!("/rustfs/admin/v5/usageRecoveryIntents/{}", "a".repeat(64));
    for (path, query, operation, allowed, denied) in [
        ("/rustfs/admin/v5/configuration", "", "rustfs:GetV5Configuration", &config, &server),
        (
            "/rustfs/admin/v5/pluginDelegations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/runs",
            "",
            "rustfs:GetV5PluginDelegationsByDelegationRuns",
            &runs,
            &run,
        ),
        (
            "/rustfs/admin/v5/pluginDelegations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/runs/1fe19d64-3027-413f-929a-c86768851203",
            "",
            "rustfs:GetV5PluginDelegationsByDelegationRunsByRun",
            &run,
            &runs,
        ),
        (
            "/rustfs/admin/v5/pluginDelegations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/runs/1fe19d64-3027-413f-929a-c86768851203/events",
            "",
            "rustfs:GetV5PluginDelegationsByDelegationRunsByRunEvents",
            &runs,
            &run,
        ),
        (
            "/rustfs/admin/v5/pluginDelegations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "",
            "rustfs:GetV5PluginDelegationsByDelegation",
            &delegation,
            &server,
        ),
        (
            "/rustfs/admin/v5/gatewayKeyInventory",
            "",
            "rustfs:GetV5GatewayKeyInventory",
            &inspect,
            &list_keys,
        ),
        (
            "/rustfs/admin/v5/batchJobs",
            "pageSize=2&filter=kind%20%3D%20%22REPLICATE%22",
            "rustfs:GetV5BatchJobs",
            &list_jobs,
            &describe_job,
        ),
        (
            "/rustfs/admin/v5/batchJobs/f4951fd4-0a4b-43e7-860b-e70b744a9812",
            "",
            "rustfs:GetV5BatchJobsByJob",
            &describe_job,
            &list_jobs,
        ),
        (
            "/rustfs/admin/v5/batchJobs/f4951fd4-0a4b-43e7-860b-e70b744a9812/status",
            "",
            "rustfs:GetV5BatchJobsByJobStatus",
            &describe_job,
            &list_jobs,
        ),
        (
            "/rustfs/admin/v5/configSections/identity_openid:primary",
            "",
            "rustfs:GetV5ConfigSectionsBySection",
            &config,
            &server,
        ),
        (
            "/rustfs/admin/v5/configSchemas/scanner",
            "",
            "rustfs:GetV5ConfigSchemasBySchema",
            &config,
            &server,
        ),
        (
            "/rustfs/admin/v5/configRevisions",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5ConfigRevisions",
            &config,
            &server,
        ),
        (
            "/rustfs/admin/v5/healJobs/b953f371-9337-485b-88e7-55ea90ba3143",
            "pageToken=x%2Fy&pageSize=2",
            "rustfs:GetV5HealJobsByJob",
            &heal,
            &server,
        ),
        (
            "/rustfs/admin/v5/deleteResidues",
            "filter=bucket%3D%22assets%22&pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5DeleteResidues",
            &heal,
            &server,
        ),
        (
            "/rustfs/admin/v5/deleteResidues/residue-id",
            "",
            "rustfs:GetV5DeleteResiduesByResidue",
            &heal,
            &server,
        ),
        (
            "/rustfs/admin/v5/logEntries",
            "startTime=2026-01-01T12%3A00%3A00Z&endTime=2026-01-01T12%3A01%3A00Z&filter=severity%3D%22INFO%22&pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5LogEntries",
            &consolelog,
            &server,
        ),
        (
            "/rustfs/admin/v5/traceEntries",
            "startTime=2026-01-01T12%3A00%3A00Z&endTime=2026-01-01T12%3A01%3A00Z&filter=status%3D200&pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5TraceEntries",
            &servertrace,
            &server,
        ),
        (
            "/rustfs/admin/v5/metricSamples",
            "startTime=2026-01-01T12%3A00%3A00Z&endTime=2026-01-01T12%3A01%3A00Z&filter=metric%3D%22http_requests_total%22&pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5MetricSamples",
            &getmetrics,
            &server,
        ),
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
        (
            "/rustfs/admin/v5/extensions",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5Extensions",
            &server,
            &targets,
        ),
        (
            "/rustfs/admin/v5/extensionInstances",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5ExtensionInstances",
            &targets,
            &server,
        ),
        (
            "/rustfs/admin/v5/plugins",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5Plugins",
            &server,
            &targets,
        ),
        (
            "/rustfs/admin/v5/pluginInstances",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5PluginInstances",
            &targets,
            &server,
        ),
        (
            "/rustfs/admin/v5/pluginInstances/webhook-1",
            "",
            "rustfs:GetV5PluginInstancesByInstance",
            &targets,
            &server,
        ),
        (
            "/rustfs/admin/v5/kmsKeys",
            "pageSize=2&pageToken=x%2Fy",
            "rustfs:GetV5KmsKeys",
            &list_keys,
            &describe_key,
        ),
        (
            "/rustfs/admin/v5/kmsKeys/daily",
            "includeImpact=true",
            "rustfs:GetV5KmsKeysByKey",
            &describe_key,
            &list_keys,
        ),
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
        assert_eq!(accepted.handed[0].raw_query, query);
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

#[test]
fn native_v5_kms_reads_require_service_control_without_configure() {
    let control = assemble_with_policy(|_, action| action == "kms:ServiceControl");
    let other_kms = assemble_with_policy(|_, action| matches!(action, "kms:Configure" | "kms:Rekey"));
    for (path, operation) in [
        ("/rustfs/admin/v5/kms", "rustfs:GetV5Kms"),
        ("/rustfs/admin/v5/kms/status", "rustfs:GetV5KmsStatus"),
    ] {
        let signed = ContextRequest::get("admin.example.org:9001", path, "").signed(REGION);
        let accepted = control.exchange(wire(&signed));
        assert_eq!(accepted.status, 200, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert!(!accepted.asked.is_empty());
        assert!(accepted.asked.iter().all(|ask| ask.action == "kms:ServiceControl"));
        let refused = other_kms.exchange(wire(&signed));
        assert_eq!(refused.status, 403, "{path}");
        assert!(refused.reached.is_empty());
    }
}
