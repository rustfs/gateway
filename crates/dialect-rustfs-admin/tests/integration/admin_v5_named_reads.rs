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

//! Native v5 named admin reads.
//!
//! Responsible for: GET path matching, service permissions and fallback for unknown paths.
//! NOT responsible for: handler-specific parameters or returned resource state.
//! Upstream: the native dialect and shared test resolver. Downstream: nothing.

use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

use super::resolver;

#[test]
fn native_v5_directory_target_and_provider_reads_bind_named_get_routes() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let fallback = Some("rustfs:AdminFallback");
    for (path, operation, action) in [
        ("/configuration", "GetV5Configuration", "admin:ConfigUpdate"),
        (
            "/pluginDelegations/{delegation}/runs",
            "GetV5PluginDelegationsByDelegationRuns",
            "admin:ListPluginRuns",
        ),
        (
            "/pluginDelegations/{delegation}/runs/{run}",
            "GetV5PluginDelegationsByDelegationRunsByRun",
            "admin:GetPluginRun",
        ),
        (
            "/pluginDelegations/{delegation}/runs/{run}/events",
            "GetV5PluginDelegationsByDelegationRunsByRunEvents",
            "admin:ListPluginRuns",
        ),
        (
            "/pluginDelegations/{delegation}",
            "GetV5PluginDelegationsByDelegation",
            "admin:GetPluginDelegation",
        ),
        ("/gatewayKeyInventory", "GetV5GatewayKeyInventory", "admin:InspectData"),
        ("/batchJobs", "GetV5BatchJobs", "admin:ListBatchJobs"),
        ("/batchJobs/{job}", "GetV5BatchJobsByJob", "admin:DescribeBatchJob"),
        ("/batchJobs/{job}/status", "GetV5BatchJobsByJobStatus", "admin:DescribeBatchJob"),
        ("/configSections/{section}", "GetV5ConfigSectionsBySection", "admin:ConfigUpdate"),
        ("/configSchemas/{schema}", "GetV5ConfigSchemasBySchema", "admin:ConfigUpdate"),
        ("/configRevisions", "GetV5ConfigRevisions", "admin:ConfigUpdate"),
        ("/extensions", "GetV5Extensions", "admin:ServerInfo"),
        ("/extensionInstances", "GetV5ExtensionInstances", "admin:GetBucketTarget"),
        ("/plugins", "GetV5Plugins", "admin:ServerInfo"),
        ("/pluginInstances", "GetV5PluginInstances", "admin:GetBucketTarget"),
        ("/pluginInstances/{instance}", "GetV5PluginInstancesByInstance", "admin:GetBucketTarget"),
        ("/kmsKeys", "GetV5KmsKeys", "kms:ListKeys"),
        ("/kmsKeys/{key}", "GetV5KmsKeysByKey", "kms:DescribeKey"),
        ("/accessKeys", "GetV5AccessKeys", "admin:ListServiceAccounts"),
        ("/accessKeys/{key}", "GetV5AccessKeysByKey", "admin:ListServiceAccounts"),
        ("/auditTargets", "GetV5AuditTargets", "admin:GetBucketTarget"),
        ("/groups", "GetV5Groups", "admin:ListGroups"),
        ("/groups/{group}", "GetV5GroupsByGroup", "admin:GetGroup"),
        ("/identityProviders", "GetV5IdentityProviders", "admin:ServerInfo"),
        ("/identityProviders/{provider}", "GetV5IdentityProvidersByProvider", "admin:ServerInfo"),
        ("/kms/config", "GetV5KmsConfig", "kms:Configure"),
        ("/kms/backupStatus", "GetV5KmsBackupStatus", "kms:Backup"),
        ("/kms/localBackupStatus", "GetV5KmsLocalBackupStatus", "kms:Backup"),
        ("/tlsCertificate", "GetV5TlsCertificate", "admin:TLSCertificateStatus"),
        ("/notificationTargets", "GetV5NotificationTargets", "admin:GetBucketTarget"),
        ("/policies", "GetV5Policies", "admin:ListUserPolicies"),
        ("/policies/{policy}", "GetV5PoliciesByPolicy", "admin:GetPolicy"),
        ("/healSummary", "GetV5HealSummary", "admin:Heal"),
        ("/replacementRecovery", "GetV5ReplacementRecovery", "admin:Heal"),
        ("/objectDataCache", "GetV5ObjectDataCache", "admin:ServerInfo"),
        ("/profilingStatus", "GetV5ProfilingStatus", "admin:Profiling"),
        ("/tlsDiagnostics", "GetV5TlsDiagnostics", "admin:Profiling"),
        ("/scanner", "GetV5Scanner", "admin:ServerInfo"),
        ("/expiryStatus", "GetV5ExpiryStatus", "admin:ServerInfo"),
        (
            "/usageRecoveryIntents/{intent}",
            "GetV5UsageRecoveryIntentsByIntent",
            "admin:ConfigUpdate",
        ),
        ("/siteReplication", "GetV5SiteReplication", "admin:SiteReplicationInfo"),
        ("/siteReplication/status", "GetV5SiteReplicationStatus", "admin:SiteReplicationInfo"),
        ("/siteResyncs/{resync}", "GetV5SiteResyncsByResync", "admin:SiteReplicationResync"),
        (
            "/temporaryAccounts/{temporary_account}",
            "GetV5TemporaryAccountsByTemporaryAccount",
            "admin:ListTemporaryAccounts",
        ),
        ("/users", "GetV5Users", "admin:ListUsers"),
        ("/users/{user}", "GetV5UsersByUser", "admin:GetUser"),
        ("/users/{user}/mfa", "GetV5UsersByUserMfa", "admin:GetUser"),
    ] {
        let path = format!("/rustfs/admin/v5{path}");
        let operation = format!("rustfs:{operation}");
        let target = path.replace(['{', '}'], "");
        assert_eq!(resolve("GET", &target), Some(operation.as_str()), "{target}");
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native admin read");
        assert_eq!((row.method, row.path, row.action), ("GET", path.as_str(), action));
        assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        assert_eq!(row.request_body, BodyKind::NotRead);
        if operation == "rustfs:GetV5SiteResyncsByResync" {
            assert_eq!(row.retained, ["site-resync-context-and-page-token"]);
        }
        if operation == "rustfs:GetV5UsersByUser" {
            assert_eq!(row.ruled, Some("ContextualAuthorization"));
            assert_eq!(row.retained, ["named-user-authorization"]);
        }
        assert_eq!(resolve("GET", &target.replace("/rustfs/", "/minio/")), fallback);
        assert_eq!(resolve("GET", &format!("{target}/")), fallback);
        for method in ["POST", "PUT", "HEAD", "DELETE", "PATCH"] {
            let expected = match (method, path.as_str()) {
                ("PATCH", "/rustfs/admin/v5/kmsKeys/{key}") => Some("rustfs:PatchV5KmsKeysByKey"),
                ("POST", "/rustfs/admin/v5/batchJobs") => Some("rustfs:PostV5BatchJobs"),
                ("POST", "/rustfs/admin/v5/users") => Some("rustfs:PostV5Users"),
                ("POST", "/rustfs/admin/v5/identityProviders") => Some("rustfs:PostV5IdentityProviders"),
                ("PATCH", "/rustfs/admin/v5/identityProviders/{provider}") => Some("rustfs:PatchV5IdentityProvidersByProvider"),
                ("DELETE", "/rustfs/admin/v5/identityProviders/{provider}") => Some("rustfs:DeleteV5IdentityProvidersByProvider"),
                ("PATCH", "/rustfs/admin/v5/configuration") => Some("rustfs:PatchV5Configuration"),
                ("POST", "/rustfs/admin/v5/pluginDelegations/{delegation}/runs") => {
                    Some("rustfs:PostV5PluginDelegationsByDelegationRuns")
                }
                ("PATCH", "/rustfs/admin/v5/configSections/{section}") => Some("rustfs:PatchV5ConfigSectionsBySection"),
                ("POST", "/rustfs/admin/v5/auditTargets") => Some("rustfs:PostV5AuditTargets"),
                ("POST", "/rustfs/admin/v5/notificationTargets") => Some("rustfs:PostV5NotificationTargets"),
                ("DELETE", "/rustfs/admin/v5/users/{user}") => Some("rustfs:DeleteV5UsersByUser"),
                ("POST", "/rustfs/admin/v5/pluginInstances") => Some("rustfs:PostV5PluginInstances"),
                ("PATCH", "/rustfs/admin/v5/pluginInstances/{instance}") => Some("rustfs:PatchV5PluginInstancesByInstance"),
                ("DELETE", "/rustfs/admin/v5/pluginInstances/{instance}") => Some("rustfs:DeleteV5PluginInstancesByInstance"),
                ("POST", "/rustfs/admin/v5/policies") => Some("rustfs:PostV5Policies"),
                ("PATCH", "/rustfs/admin/v5/policies/{policy}") => Some("rustfs:PatchV5PoliciesByPolicy"),
                ("PATCH", "/rustfs/admin/v5/kms/config") => Some("rustfs:PatchV5KmsConfig"),
                ("PATCH", "/rustfs/admin/v5/siteReplication") => Some("rustfs:PatchV5SiteReplication"),
                ("DELETE", "/rustfs/admin/v5/policies/{policy}") => Some("rustfs:DeleteV5PoliciesByPolicy"),
                ("POST", "/rustfs/admin/v5/kmsKeys") => Some("rustfs:PostV5KmsKeys"),
                ("POST", "/rustfs/admin/v5/groups") => Some("rustfs:PostV5Groups"),
                ("DELETE", "/rustfs/admin/v5/groups/{group}") => Some("rustfs:DeleteV5GroupsByGroup"),
                _ => fallback,
            };
            assert_eq!(resolve(method, &target), expected, "{method} {target}");
        }
    }
    for target in [
        "/rustfs/admin/v5/pluginInstances/webhook/extra",
        "/rustfs/admin/v5/kmsKeys/key/extra",
        "/rustfs/admin/v5/extensionInstances/named",
        "/rustfs/admin/v5/configSections",
        "/rustfs/admin/v5/configSchemas",
        "/rustfs/admin/v5/configRevisions/extra",
        "/rustfs/admin/v5/batchJobs/job/status/extra",
        "/rustfs/admin/v5/batchJobs/job/unsupported",
        "/rustfs/admin/v5/healSummary/extra",
        "/rustfs/admin/v5/replacementRecovery/extra",
        "/rustfs/admin/v5/objectDataCache/extra",
        "/rustfs/admin/v5/profilingStatus/extra",
        "/rustfs/admin/v5/tlsDiagnostics/extra",
        "/rustfs/admin/v5/scanner/status",
        "/rustfs/admin/v5/siteReplication/status/extra",
        "/rustfs/admin/v5/siteReplication/Status",
        "/rustfs/admin/v5/siteReplication%2Fstatus",
        "/rustfs/admin/v5/expiryStatus/extra",
        "/rustfs/admin/v5/usageRecoveryIntents",
        "/rustfs/admin/v5/usageRecoveryIntents/",
        "/rustfs/admin/v5/usageRecoveryIntents/task/extra",
        "/rustfs/admin/v5/siteResyncs",
        "/rustfs/admin/v5/siteResyncs/",
        "/rustfs/admin/v5/siteResyncs/job/extra",
        "/rustfs/admin/v5/groups/engineering/extra",
        "/rustfs/admin/v5/users//mfa",
        "/rustfs/admin/v5/users/alice/MFA",
        "/rustfs/admin/v5/identityproviders/example",
    ] {
        assert_eq!(resolve("GET", target), fallback, "{target}");
    }
}

#[test]
fn account_mutations_require_the_caller_and_keep_their_own_checks() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (path, operation, action, check) in [
        (
            "/rustfs/admin/v5/account:changePassword",
            "rustfs:PostV5AccountChangePassword",
            "rustfs:ChangeAccountPasswordV5 about caller",
            "account-password",
        ),
        (
            "/rustfs/admin/v5/account/mfa:enroll",
            "rustfs:PostV5AccountMfaEnroll",
            "rustfs:EnrollAccountMfaV5 about caller",
            "account-mfa-enrollment",
        ),
        (
            "/rustfs/admin/v5/account/mfa:activate",
            "rustfs:PostV5AccountMfaActivate",
            "rustfs:ActivateAccountMfaV5 about caller",
            "account-mfa-activation",
        ),
        (
            "/rustfs/admin/v5/account/mfa:disable",
            "rustfs:PostV5AccountMfaDisable",
            "rustfs:DisableAccountMfaV5 about caller",
            "account-mfa-disable",
        ),
        (
            "/rustfs/admin/v5/account/mfa:regenerateRecoveryCodes",
            "rustfs:PostV5AccountMfaRegenerateRecoveryCodes",
            "rustfs:RegenerateMfaRecoveryCodesV5 about caller",
            "account-mfa-recovery-codes",
        ),
    ] {
        assert_eq!(resolve("POST", path), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("self-service route");
        assert_eq!((row.method, row.path, row.action), ("POST", path, action));
        assert_eq!(row.ruled, Some("ContextualAuthorization"));
        assert_eq!(row.retained, [check]);
        assert_eq!(row.subject, Some(rustfs_gateway_core::SubjectRule::Caller));
        assert_eq!(row.request_body, BodyKind::Buffered);
        assert!(!row.anonymous && !row.caller_secret);
        assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none());
        for method in ["GET", "DELETE", "PATCH", "PUT", "HEAD"] {
            assert_ne!(resolve(method, path), Some(operation));
        }
        for other in [
            path.replace("/rustfs/", "/minio/"),
            path.replace("/v5/", "/v3/"),
            path.replace(':', "%3A"),
            format!("{path}/"),
        ] {
            assert_ne!(resolve("POST", &other), Some(operation));
        }
    }
}

#[test]
fn native_v5_unregistered_get_paths_keep_the_admin_fallback() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let fallback = Some("rustfs:AdminFallback");
    for path in [
        "/rustfs/admin/v5",
        "/rustfs/admin/v5/apicapabilities",
        "/rustfs/admin/v5/account/admin-status",
        "/rustfs/admin/v5/account/MFA",
        "/rustfs/admin/v5/accounts/usage",
        "/rustfs/admin/v5/account/other/usage",
        "/rustfs/admin/v5/module-switches",
        "/rustfs/admin/v5/modules/switches",
        "/rustfs/admin/v5/buckets//quota",
        "/rustfs/admin/v5/buckets//quotaStats",
        "/rustfs/admin/v5/buckets/photos/quotastats",
        "/rustfs/admin/v5/buckets/photos/archive/kvOverview",
        "/rustfs/admin/v5/buckets/photos/kvOverview:verifyRead",
        "/rustfs/admin/v5/runtime/capabilities",
        "/rustfs/admin/v5/release-info",
        "/rustfs/admin/v5/cluster/snapshot",
        "/rustfs/admin/v5/clusterSnapshot:refresh",
        "/rustfs/admin/v5/data-usage",
        "/rustfs/admin/v5/health",
        "/rustfs/admin/v5/storage/info",
        "/rustfs/admin/v5/bucket-engines",
        "/rustfs/admin/v5/buckets/photos/bucketEngines",
        "/rustfs/admin/v5/buckets//engine",
        "/rustfs/admin/v5/buckets/photos/archive/engine",
        "/rustfs/admin/v5/bucket-summaries",
        "/rustfs/admin/v5/buckets/photos/bucketSummaries",
        "/rustfs/admin/v5/buckets//objectEntries",
        "/rustfs/admin/v5/buckets/photos/archive/objectEntries",
        "/rustfs/admin/v5/buckets/photos/objectentries",
        "/rustfs/admin/v5/objectEntries",
        "/rustfs/admin/v5/buckets/photos/archive/quota",
        "/rustfs/admin/media/v5/uploads/file",
        "/minio/admin/media/v5/uploads/file",
    ] {
        assert_eq!(resolve("GET", path), fallback, "{path}");
    }
}
