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

//! Native claims for tier, site, recovery, quota and integrity operations.
//!
//! Responsible for: proving method, path, scope, body and authority stay together.
//! NOT responsible for: deciding which integrity checkpoints can advance.
//! Upstream: the native admin dialect. Downstream: the integration test runner.

use super::{BodyKind, BucketParam, native, resolver};

#[test]
fn native_recovery_routes_do_not_share_authority_or_listeners() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let data_only = resolver(None);
    let bucket = Some(BucketParam::Path("bucket"));
    let heal_read = |path, name| ("GET", path, name, None, "admin:Heal", BodyKind::NotRead);
    let heal_action = |path, name| ("POST", path, name, None, "admin:Heal", BodyKind::Buffered);
    for (method, suffix, operation, scope, action, body) in [
        (
            "PATCH",
            "storageUnits",
            "rustfs:PatchV5StorageUnits",
            None,
            "admin:ConfigUpdate",
            BodyKind::Buffered,
        ),
        (
            "PATCH",
            "moduleSwitches",
            "rustfs:PatchV5ModuleSwitches",
            None,
            "admin:ConfigUpdate",
            BodyKind::Buffered,
        ),
        ("POST", "speedTests", "rustfs:PostV5SpeedTests", None, "admin:OBDInfo", BodyKind::Buffered),
        (
            "GET",
            "notificationTargets/{target}/subscriptions",
            "rustfs:GetV5NotificationTargetsByTargetSubscriptions",
            None,
            "admin:GetBucketTarget",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "policyBindings:search",
            "rustfs:PostV5PolicyBindingsSearch",
            None,
            "anyOf(admin:ListGroups, admin:ListUsers, admin:ListUserPolicies)",
            BodyKind::Buffered,
        ),
        heal_read("healResponsibilities", "rustfs:GetV5HealResponsibilities"),
        heal_read("nodes/{node}/healResponsibilities", "rustfs:GetV5NodesByNodeHealResponsibilities"),
        heal_read(
            "nodes/{node}/healResponsibilities/{responsibility}",
            "rustfs:GetV5NodesByNodeHealResponsibilitiesByResponsibility",
        ),
        ("GET", "topLocks", "rustfs:GetV5TopLocks", None, "admin:TopLocksInfo", BodyKind::NotRead),
        ("GET", "locks", "rustfs:GetV5Locks", None, "admin:TopLocksInfo", BodyKind::NotRead),
        (
            "POST",
            "locks/{lock}:forceUnlock",
            "rustfs:PostV5LocksByLockForceUnlock",
            None,
            "admin:ForceUnlock",
            BodyKind::Buffered,
        ),
        heal_action(
            "healResponsibilities/{responsibility}:refresh",
            "rustfs:PostV5HealResponsibilitiesByResponsibilityRefresh",
        ),
        heal_action(
            "healResponsibilities/{responsibility}:recheck",
            "rustfs:PostV5HealResponsibilitiesByResponsibilityRecheck",
        ),
        heal_action(
            "healResponsibilities/{responsibility}:acceptUnverifiedRisk",
            "rustfs:PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
        ),
        heal_action(
            "nodes/{node}/healResponsibilities/{responsibility}:refresh",
            "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh",
        ),
        heal_action(
            "nodes/{node}/healResponsibilities/{responsibility}:recheck",
            "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck",
        ),
        heal_action(
            "nodes/{node}/healResponsibilities/{responsibility}:acceptUnverifiedRisk",
            "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
        ),
        ("POST", "kmsKeys", "rustfs:PostV5KmsKeys", None, "kms:Configure", BodyKind::Buffered),
        (
            "PATCH",
            "kms/config",
            "rustfs:PatchV5KmsConfig",
            None,
            "kms:Configure",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "nodes/{node}:freeze",
            "rustfs:PostV5NodesByNodeFreeze",
            None,
            "admin:ServiceFreeze",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "nodes/{node}:unfreeze",
            "rustfs:PostV5NodesByNodeUnfreeze",
            None,
            "admin:ServiceFreeze",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "objectDataCache:flush",
            "rustfs:PostV5ObjectDataCacheFlush",
            None,
            "admin:ConfigUpdate",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "decommissions",
            "rustfs:PostV5Decommissions",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "decommissions/{decommission}:cancel",
            "rustfs:PostV5DecommissionsByDecommissionCancel",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "decommissions/{decommission}:clear",
            "rustfs:PostV5DecommissionsByDecommissionClear",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "cluster:startRebalance",
            "rustfs:PostV5ClusterStartRebalance",
            None,
            "admin:Rebalance",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "diagnosticReports",
            "rustfs:PostV5DiagnosticReports",
            None,
            "admin:OBDInfo",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "pools:reload",
            "rustfs:PostV5PoolsReload",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "nodes/{node}:restart",
            "rustfs:PostV5NodesByNodeRestart",
            None,
            "admin:ServiceRestart",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "nodes/{node}:stop",
            "rustfs:PostV5NodesByNodeStop",
            None,
            "admin:ServiceStop",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "scanner:resetCycle",
            "rustfs:PostV5ScannerResetCycle",
            None,
            "admin:ConfigUpdate",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "scanner:resetUsage",
            "rustfs:PostV5ScannerResetUsage",
            None,
            "admin:ConfigUpdate",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "pools:checkConfig",
            "rustfs:PostV5PoolsCheckConfig",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "pools:enterMaintenance",
            "rustfs:PostV5PoolsEnterMaintenance",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "pools:exitMaintenance",
            "rustfs:PostV5PoolsExitMaintenance",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "pools:preflightReload",
            "rustfs:PostV5PoolsPreflightReload",
            None,
            "admin:Decommission",
            BodyKind::Buffered,
        ),
        ("POST", "healJobs", "rustfs:PostV5HealJobs", None, "admin:Heal", BodyKind::Buffered),
        (
            "GET",
            "healJobs/{job}",
            "rustfs:GetV5HealJobsByJob",
            None,
            "admin:Heal",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "healJobs/{job}:cancel",
            "rustfs:PostV5HealJobsByJobCancel",
            None,
            "admin:Heal",
            BodyKind::Buffered,
        ),
        (
            "GET",
            "deleteResidues",
            "rustfs:GetV5DeleteResidues",
            None,
            "admin:Heal",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "deleteResidues/{residue}",
            "rustfs:GetV5DeleteResiduesByResidue",
            None,
            "admin:Heal",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "deleteResidues/{residue}:discard",
            "rustfs:PostV5DeleteResiduesByResidueDiscard",
            None,
            "admin:Heal",
            BodyKind::Buffered,
        ),
        ("GET", "logEntries", "rustfs:GetV5LogEntries", None, "admin:ConsoleLog", BodyKind::NotRead),
        (
            "GET",
            "traceEntries",
            "rustfs:GetV5TraceEntries",
            None,
            "admin:ServerTrace",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "metricSamples",
            "rustfs:GetV5MetricSamples",
            None,
            "admin:GetMetrics",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "siteReplication:repair",
            "rustfs:PostV5SiteReplicationRepair",
            None,
            "admin:SiteReplicationOperation",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "siteReplication:addSites",
            "rustfs:PostV5SiteReplicationAddSites",
            None,
            "admin:SiteReplicationAdd",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "siteReplication:removeSites",
            "rustfs:PostV5SiteReplicationRemoveSites",
            None,
            "admin:SiteReplicationRemove",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "transitionTransactions/{transaction}:reconcile",
            "rustfs:PostV5TransitionTransactionsByTransactionReconcile",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "transitionState:reconcile",
            "rustfs:PostV5TransitionStateReconcile",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "recoveryRecords/{record}:abandonRemoteCleanup",
            "rustfs:PostV5RecoveryRecordsByRecordAbandonRemoteCleanup",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "recoveryRecords/{record}:retryTransition",
            "rustfs:PostV5RecoveryRecordsByRecordRetryTransition",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "bucketMetadataExports",
            "rustfs:PostV5BucketMetadataExports",
            None,
            "admin:ExportBucketMetadata",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "bucketMetadataImports",
            "rustfs:PostV5BucketMetadataImports",
            None,
            "admin:ImportBucketMetadata",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}/replicationTargets",
            "rustfs:PostV5BucketsByBucketReplicationTargets",
            bucket,
            "admin:SetBucketTarget",
            BodyKind::Buffered,
        ),
        (
            "PATCH",
            "buckets/{bucket}/replicationTargets/{target}",
            "rustfs:PatchV5BucketsByBucketReplicationTargetsByTarget",
            bucket,
            "admin:SetBucketTarget",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "siteResyncs",
            "rustfs:PostV5SiteResyncs",
            None,
            "admin:SiteReplicationResync",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "siteResyncs/{resync}:cancel",
            "rustfs:PostV5SiteResyncsByResyncCancel",
            None,
            "admin:SiteReplicationResync",
            BodyKind::Buffered,
        ),
        (
            "PATCH",
            "siteReplication",
            "rustfs:PatchV5SiteReplication",
            None,
            "admin:SiteReplicationAdd",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "siteReplication:editState",
            "rustfs:PostV5SiteReplicationEditState",
            None,
            "admin:SiteReplicationOperation",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "siteReplication:rotateServiceAccount",
            "rustfs:PostV5SiteReplicationRotateServiceAccount",
            None,
            "admin:SiteReplicationOperation",
            BodyKind::Buffered,
        ),
        (
            "PATCH",
            "replicationSites/{site}",
            "rustfs:PatchV5ReplicationSitesBySite",
            None,
            "admin:SiteReplicationAdd",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "replicationDiffs",
            "rustfs:PostV5ReplicationDiffs",
            None,
            "admin:ReplicationDiff",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "legacyReplicaMetadata:repair",
            "rustfs:PostV5LegacyReplicaMetadataRepair",
            None,
            "admin:RepairReplicationMetadata",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}:repairReplicaMetadata",
            "rustfs:PostV5BucketsByBucketRepairReplicaMetadata",
            bucket,
            "anyOf(admin:RepairReplicationMetadata, s3:ReplicateTags, s3:ReplicateObject)",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}:repairReplicaTags",
            "rustfs:PostV5BucketsByBucketRepairReplicaTags",
            bucket,
            "s3:ReplicateTags",
            BodyKind::Buffered,
        ),
        ("POST", "tiers", "rustfs:PostV5Tiers", None, "admin:SetTier", BodyKind::Buffered),
        (
            "PATCH",
            "tiers/{tier}",
            "rustfs:PatchV5TiersByTier",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "DELETE",
            "tiers/{tier}",
            "rustfs:DeleteV5TiersByTier",
            None,
            "admin:SetTier",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "tiers:clear",
            "rustfs:PostV5TiersClear",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "tiers/{tier}:retryCleanup",
            "rustfs:PostV5TiersByTierRetryCleanup",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "tiers/{tier}/mutations/{mutation}:cancel",
            "rustfs:PostV5TiersByTierMutationsByMutationCancel",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "recoveryRecords/{record}:export",
            "rustfs:PostV5RecoveryRecordsByRecordExport",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "transitionJobs",
            "rustfs:PostV5TransitionJobs",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "transitionJobs/{job}:cancel",
            "rustfs:PostV5TransitionJobsByJobCancel",
            None,
            "admin:SetTier",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}/integrityJobs",
            "rustfs:PostV5BucketsByBucketIntegrityJobs",
            bucket,
            "admin:StartBatchJob",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}/integrityJobs/{job}:pause",
            "rustfs:PostV5BucketsByBucketIntegrityJobsByJobPause",
            bucket,
            "admin:StartBatchJob",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}/integrityJobs/{job}:resume",
            "rustfs:PostV5BucketsByBucketIntegrityJobsByJobResume",
            bucket,
            "admin:StartBatchJob",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}/integrityJobs/{job}:cancel",
            "rustfs:PostV5BucketsByBucketIntegrityJobsByJobCancel",
            bucket,
            "admin:StartBatchJob",
            BodyKind::Buffered,
        ),
        ("GET", "tierStats", "rustfs:GetV5TierStats", None, "admin:ListTier", BodyKind::NotRead),
        (
            "POST",
            "tiers/{tier}:verify",
            "rustfs:PostV5TiersByTierVerify",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "tiers/{tier}/latestMutation",
            "rustfs:GetV5TiersByTierLatestMutation",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "tiers/{tier}/mutations/{mutation}",
            "rustfs:GetV5TiersByTierMutationsByMutation",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "transitionJobs/{job}",
            "rustfs:GetV5TransitionJobsByJob",
            None,
            "admin:SetTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "transitionTransactions/{transaction}",
            "rustfs:GetV5TransitionTransactionsByTransaction",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "transitionState",
            "rustfs:GetV5TransitionState",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "recoveryRecords",
            "rustfs:GetV5RecoveryRecords",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "recoveryRecords/{record}",
            "rustfs:GetV5RecoveryRecordsByRecord",
            None,
            "admin:ListTier",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "buckets/{bucket}/quota:check",
            "rustfs:PostV5BucketsByBucketQuotaCheck",
            bucket,
            "anyOf(s3:GetBucketQuota, admin:SetBucketQuota)",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets:migrateQuotaProtocol",
            "rustfs:PostV5BucketsMigrateQuotaProtocol",
            None,
            "admin:SetBucketQuota",
            BodyKind::Buffered,
        ),
        (
            "GET",
            "replicationMetrics",
            "rustfs:GetV5ReplicationMetrics",
            None,
            "admin:GetReplicationMetrics",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "replicationFailures",
            "rustfs:GetV5ReplicationFailures",
            None,
            "admin:ReplicationDiff",
            BodyKind::NotRead,
        ),
        (
            "GET",
            "legacyReplicaMetadata",
            "rustfs:GetV5LegacyReplicaMetadata",
            None,
            "admin:ReplicationDiff",
            BodyKind::NotRead,
        ),
        (
            "POST",
            "siteReplication:testNetwork",
            "rustfs:PostV5SiteReplicationTestNetwork",
            None,
            "admin:SiteReplicationOperation",
            BodyKind::Buffered,
        ),
        (
            "POST",
            "buckets/{bucket}:recover",
            "rustfs:PostV5BucketsByBucketRecover",
            bucket,
            "admin:RecoverOrphanedBucket",
            BodyKind::Buffered,
        ),
    ] {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let request = path
            .replace("{bucket}", "photos")
            .replace("{target}", "arn%3Arustfs%3Areplication%3A%3Aid%3Abackup")
            .replace("{resync}", "resync-id")
            .replace("{site}", "east")
            .replace("{tier}", "ARCHIVE")
            .replace("{mutation}", "mutation-id")
            .replace("{record}", "record-id")
            .replace("{transaction}", "transaction-id")
            .replace("{responsibility}", "responsibility-id")
            .replace("{lock}", "lock-id")
            .replace("{residue}", "residue-id")
            .replace("{decommission}", "decommission-id")
            .replace("{node}", "node-id")
            .replace("{job}", "job-id");
        assert_eq!(resolve(method, &request), Some(operation), "{method} {request}");
        assert_ne!(data_only(method, &request), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native route");
        assert_eq!((row.method, row.path, row.group), (method, path.as_str(), "admin_v5"));
        assert_eq!((row.action, row.bucket, row.request_body), (action, scope, body));
        assert!(row.alias.is_none() && row.query.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        for other in ["GET", "DELETE", "PUT", "POST", "PATCH", "HEAD"] {
            if method != other {
                assert_ne!(resolve(other, &request), Some(operation), "{other} {request}");
            }
        }
        for other in [
            request.replace("/rustfs/", "/minio/"),
            request.replace("/v5/", "/v3/"),
            format!("{request}/"),
            format!("{request}/extra"),
        ] {
            assert_ne!(resolve(method, &other), Some(operation), "{other}");
        }
        if request.contains(':') {
            assert_ne!(resolve(method, &request.replace(':', "%3A")), Some(operation));
        }
    }
}

#[test]
fn site_network_and_quota_migration_are_visible_only_to_operation_readers() {
    for row in [
        &native::ops::get_v5_operations::RECORD,
        &native::ops::get_v5_operations_by_operation::RECORD,
        &native::ops::post_v5_operations_by_operation_cancel::RECORD,
        &native::ops::get_v5_operations_by_operation_results::RECORD,
    ] {
        let read = matches!(row.operation, "rustfs:GetV5Operations" | "rustfs:GetV5OperationsByOperation");
        for action in [
            "admin:SiteReplicationOperation",
            "admin:SetBucketQuota",
            "admin:SiteReplicationAdd",
            "admin:ConfigUpdate",
            "admin:Decommission",
            "admin:OBDInfo",
            "admin:Profiling",
            "admin:SiteReplicationRemove",
        ] {
            assert_eq!(row.action.contains(action), read);
        }
        for check in [
            "site-network-operation-access",
            "quota-migration-operation-access",
            "site-membership-operation-access",
            "pool-reload-operation-access",
            "scanner-reset-operation-access",
            "rebalance-operation-access",
            "diagnostic-report-operation-access",
            "profile-operation-access",
        ] {
            assert_eq!(row.retained.contains(&check), read);
        }
    }
}

#[test]
fn native_transfer_permissions_follow_the_upload_or_artifact_purpose() {
    const UPLOAD: &str =
        "anyOf(admin:ImportIAM, admin:ImportBucketMetadata, kms:Restore, admin:TLSCertificatePublish, admin:InspectData)";
    const ARTIFACT: &str = "anyOf(admin:ExportIAM, admin:ExportBucketMetadata, admin:SetTier, admin:ReplicationDiff, admin:OBDInfo, admin:Profiling, kms:Backup, admin:InspectData)";
    for (operation, actions) in [
        ("rustfs:PostV5Uploads", UPLOAD),
        ("rustfs:GetV5UploadsByUpload", UPLOAD),
        ("rustfs:DeleteV5UploadsByUpload", UPLOAD),
        ("rustfs:PutMediaV5UploadsByUpload", UPLOAD),
        ("rustfs:GetV5ArtifactsByArtifact", ARTIFACT),
        ("rustfs:GetMediaV5ArtifactsByArtifact", ARTIFACT),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native media operation");
        assert_eq!((row.action, row.ruled), (actions, Some("ContextualAuthorization")));
        assert!(row.bucket.is_none() && row.query.is_none() && row.alias.is_none());
        assert!(!row.anonymous && !row.caller_secret);
    }
}
