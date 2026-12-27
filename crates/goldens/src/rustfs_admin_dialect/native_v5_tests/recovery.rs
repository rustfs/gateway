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

//! Signed reads, empty verification probes and bounded mutation requests.
//!
//! Responsible for: proving the signed bytes reach only their intended admin handler.
//! NOT responsible for: interpreting job state or tier inventory.
//! Upstream: the native admin stack. Downstream: the golden test runner.

use super::{Bytes, ContextRequest, Method, REGION, assemble_with_policy, digest, signed_json_method, wire};

use super::{Admin, Arc, RecordedJson, ServiceBuilder};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_buckets_by_bucket_replication_targets_by_target as update_replication_target,
    patch_v5_replication_sites_by_site as update_replication_site, patch_v5_site_replication as update_site_replication,
    patch_v5_tiers_by_tier as update_tier, post_v5_bucket_metadata_exports as create_bucket_metadata_export,
    post_v5_bucket_metadata_imports as create_bucket_metadata_import, post_v5_buckets_by_bucket_integrity_jobs as audit,
    post_v5_buckets_by_bucket_integrity_jobs_by_job_cancel as cancel,
    post_v5_buckets_by_bucket_integrity_jobs_by_job_pause as pause,
    post_v5_buckets_by_bucket_integrity_jobs_by_job_resume as resume, post_v5_buckets_by_bucket_quota_check as quota,
    post_v5_buckets_by_bucket_recover as recover, post_v5_buckets_by_bucket_repair_replica_metadata as repair_replica_metadata,
    post_v5_buckets_by_bucket_repair_replica_tags as repair_replica_tags,
    post_v5_buckets_by_bucket_replication_targets as create_replication_target,
    post_v5_buckets_migrate_quota_protocol as migrate, post_v5_legacy_replica_metadata_repair as repair_legacy_replica_metadata,
    post_v5_recovery_records_by_record_abandon_remote_cleanup as abandon_remote_cleanup,
    post_v5_recovery_records_by_record_export as export_recovery_record,
    post_v5_recovery_records_by_record_retry_transition as retry_transition_recovery,
    post_v5_replication_diffs as create_replication_diff, post_v5_site_replication_add_sites as add_replication_sites,
    post_v5_site_replication_edit_state as edit_site_replication_state,
    post_v5_site_replication_remove_sites as remove_replication_sites,
    post_v5_site_replication_repair as repair_site_replication,
    post_v5_site_replication_rotate_service_account as rotate_site_service_account,
    post_v5_site_replication_test_network as network, post_v5_site_resyncs as create_site_resync,
    post_v5_site_resyncs_by_resync_cancel as cancel_site_resync, post_v5_tiers as create_tier,
    post_v5_tiers_by_tier_mutations_by_mutation_cancel as cancel_tier_mutation,
    post_v5_tiers_by_tier_retry_cleanup as retry_tier_cleanup, post_v5_tiers_clear as clear_tiers,
    post_v5_transition_jobs as create_transition_job, post_v5_transition_jobs_by_job_cancel as cancel_transition_job,
    post_v5_transition_state_reconcile as reconcile_transition_state,
    post_v5_transition_transactions_by_transaction_reconcile as reconcile_transition_transaction,
};

pub(super) fn records_json(operation: &str) -> bool {
    matches!(
        operation,
        repair_site_replication::NAME
            | add_replication_sites::NAME
            | remove_replication_sites::NAME
            | reconcile_transition_transaction::NAME
            | reconcile_transition_state::NAME
            | abandon_remote_cleanup::NAME
            | retry_transition_recovery::NAME
            | create_bucket_metadata_export::NAME
            | create_bucket_metadata_import::NAME
            | create_replication_target::NAME
            | update_replication_target::NAME
            | create_site_resync::NAME
            | cancel_site_resync::NAME
            | update_site_replication::NAME
            | edit_site_replication_state::NAME
            | rotate_site_service_account::NAME
            | update_replication_site::NAME
            | create_replication_diff::NAME
            | repair_legacy_replica_metadata::NAME
            | repair_replica_metadata::NAME
            | repair_replica_tags::NAME
            | create_tier::NAME
            | update_tier::NAME
            | clear_tiers::NAME
            | retry_tier_cleanup::NAME
            | cancel_tier_mutation::NAME
            | export_recovery_record::NAME
            | create_transition_job::NAME
            | cancel_transition_job::NAME
            | audit::NAME
            | pause::NAME
            | resume::NAME
            | cancel::NAME
            | quota::NAME
            | migrate::NAME
            | network::NAME
            | recover::NAME
    ) || super::maintenance_actions::records_json(operation)
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    super::maintenance_actions::register_json(builder, admin)
        .register::<create_bucket_metadata_export::PostV5BucketMetadataExports, _>(recorder())
        .register::<create_bucket_metadata_import::PostV5BucketMetadataImports, _>(recorder())
        .register::<create_replication_target::PostV5BucketsByBucketReplicationTargets, _>(recorder())
        .register::<update_replication_target::PatchV5BucketsByBucketReplicationTargetsByTarget, _>(recorder())
        .register::<create_site_resync::PostV5SiteResyncs, _>(recorder())
        .register::<cancel_site_resync::PostV5SiteResyncsByResyncCancel, _>(recorder())
        .register::<update_site_replication::PatchV5SiteReplication, _>(recorder())
        .register::<edit_site_replication_state::PostV5SiteReplicationEditState, _>(recorder())
        .register::<rotate_site_service_account::PostV5SiteReplicationRotateServiceAccount, _>(recorder())
        .register::<update_replication_site::PatchV5ReplicationSitesBySite, _>(recorder())
        .register::<create_replication_diff::PostV5ReplicationDiffs, _>(recorder())
        .register::<repair_legacy_replica_metadata::PostV5LegacyReplicaMetadataRepair, _>(recorder())
        .register::<repair_replica_metadata::PostV5BucketsByBucketRepairReplicaMetadata, _>(recorder())
        .register::<repair_replica_tags::PostV5BucketsByBucketRepairReplicaTags, _>(recorder())
        .register::<create_tier::PostV5Tiers, _>(recorder())
        .register::<update_tier::PatchV5TiersByTier, _>(recorder())
        .register::<clear_tiers::PostV5TiersClear, _>(recorder())
        .register::<retry_tier_cleanup::PostV5TiersByTierRetryCleanup, _>(recorder())
        .register::<cancel_tier_mutation::PostV5TiersByTierMutationsByMutationCancel, _>(recorder())
        .register::<export_recovery_record::PostV5RecoveryRecordsByRecordExport, _>(recorder())
        .register::<create_transition_job::PostV5TransitionJobs, _>(recorder())
        .register::<cancel_transition_job::PostV5TransitionJobsByJobCancel, _>(recorder())
        .register::<repair_site_replication::PostV5SiteReplicationRepair, _>(recorder())
        .register::<add_replication_sites::PostV5SiteReplicationAddSites, _>(recorder())
        .register::<remove_replication_sites::PostV5SiteReplicationRemoveSites, _>(recorder())
        .register::<reconcile_transition_transaction::PostV5TransitionTransactionsByTransactionReconcile, _>(recorder())
        .register::<reconcile_transition_state::PostV5TransitionStateReconcile, _>(recorder())
        .register::<abandon_remote_cleanup::PostV5RecoveryRecordsByRecordAbandonRemoteCleanup, _>(recorder())
        .register::<retry_transition_recovery::PostV5RecoveryRecordsByRecordRetryTransition, _>(recorder())
        .register::<audit::PostV5BucketsByBucketIntegrityJobs, _>(recorder())
        .register::<pause::PostV5BucketsByBucketIntegrityJobsByJobPause, _>(recorder())
        .register::<resume::PostV5BucketsByBucketIntegrityJobsByJobResume, _>(recorder())
        .register::<cancel::PostV5BucketsByBucketIntegrityJobsByJobCancel, _>(recorder())
        .register::<quota::PostV5BucketsByBucketQuotaCheck, _>(recorder())
        .register::<migrate::PostV5BucketsMigrateQuotaProtocol, _>(recorder())
        .register::<network::PostV5SiteReplicationTestNetwork, _>(recorder())
        .register::<recover::PostV5BucketsByBucketRecover, _>(recorder())
}

#[test]
fn signed_recovery_reads_preserve_their_query_and_use_the_declared_action() {
    let denied = assemble_with_policy(|_, action| action == "admin:StartBatchJob");
    for (suffix, query, operation, action) in [
        ("tierStats", "tier=ARCHIVE", "rustfs:GetV5TierStats", "admin:ListTier"),
        (
            "tiers/ARCHIVE/latestMutation",
            "",
            "rustfs:GetV5TiersByTierLatestMutation",
            "admin:ListTier",
        ),
        (
            "tiers/ARCHIVE/mutations/acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "",
            "rustfs:GetV5TiersByTierMutationsByMutation",
            "admin:ListTier",
        ),
        (
            "transitionJobs/acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "",
            "rustfs:GetV5TransitionJobsByJob",
            "admin:SetTier",
        ),
        (
            "transitionTransactions/tx-001",
            "",
            "rustfs:GetV5TransitionTransactionsByTransaction",
            "admin:ListTier",
        ),
        (
            "transitionState",
            "bucket=photos&object=old%2Fkey%20%2B.txt&versionId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:GetV5TransitionState",
            "admin:ListTier",
        ),
        (
            "recoveryRecords",
            "filter=state%3D%22PENDING%22&pageSize=5&pageToken=opaque",
            "rustfs:GetV5RecoveryRecords",
            "admin:ListTier",
        ),
        ("recoveryRecords/record-001", "", "rustfs:GetV5RecoveryRecordsByRecord", "admin:ListTier"),
        (
            "replicationMetrics",
            "bucket=photos&target=arn%3Arustfs%3Areplication%3A%3Atarget%3Aremote",
            "rustfs:GetV5ReplicationMetrics",
            "admin:GetReplicationMetrics",
        ),
        (
            "replicationFailures",
            "bucket=photos&filter=target%3D%22arn%3Arustfs%3Areplication%3A%3Atarget%3Aremote%22&pageSize=2&pageToken=opaque",
            "rustfs:GetV5ReplicationFailures",
            "admin:ReplicationDiff",
        ),
        (
            "legacyReplicaMetadata",
            "bucket=photos&prefix=dir%2F%2B%25",
            "rustfs:GetV5LegacyReplicaMetadata",
            "admin:ReplicationDiff",
        ),
    ] {
        let allowed = assemble_with_policy(move |_, requested| requested == action);
        let path = format!("/rustfs/admin/v5/{suffix}");
        let signed = ContextRequest::get("admin.example.org:9001", &path, query).signed(REGION);
        let accepted = allowed.exchange(wire(&signed));
        assert_eq!(accepted.status, 200, "{operation} {action}");
        assert_eq!(accepted.reached, [operation]);
        assert_eq!(accepted.handed[0].raw_query, query);
        assert!(accepted.handed[0].bucket.is_none());
        let refused = denied.exchange(wire(&signed));
        assert_eq!(refused.status, 403, "{operation}");
        assert!(!refused.asked.is_empty() && refused.reached.is_empty());
        let mut changed = wire(&signed);
        *changed.uri_mut() = format!("{path}?{query}x").parse().expect("altered query");
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
    }
}

#[test]
fn verify_tier_is_a_signed_empty_post_even_when_length_is_absent() {
    let path = "/rustfs/admin/v5/tiers/ARCHIVE:verify";
    let allowed = assemble_with_policy(|_, action| action == "admin:ListTier");
    let denied = assemble_with_policy(|_, action| action == "admin:SetTier");
    for length in [false, true] {
        let signed = |body: Bytes| signed_json_method(Method::POST, path, body.clone(), digest(&body), length);
        let accepted = allowed.exchange(signed(Bytes::new()));
        assert_eq!(accepted.status, 200);
        assert_eq!(accepted.reached, ["rustfs:PostV5TiersByTierVerify"]);
        let refused = denied.exchange(signed(Bytes::new()));
        assert_eq!(refused.status, 403);
        assert!(refused.reached.is_empty());
        let refused = allowed.exchange(signed(Bytes::from_static(b"{}")));
        assert_eq!(refused.status, 400);
        assert!(refused.reached.is_empty());
    }
}

#[test]
fn recovery_writes_require_the_signed_json_and_bound_each_payload() {
    let revision = format!("\"{}\"", "0".repeat(64));
    let audit = serde_json::json!({"mode":"AUDIT","prefix":"logs","versionId":"null"});
    let control = serde_json::json!({"etag":revision});
    let quota = serde_json::json!({"operationSize":"128"});
    let migration = serde_json::json!({"buckets":["photos"],"targetProtocol":2,"validateOnly":true});
    let network = serde_json::json!({"sites":["replicationSites/2dc571ef-369a-4742-8314-aa2bc766a37f"],"duration":"1s"});
    let recover = serde_json::json!({"expectedIncarnationId":"56e83fa8-d870-4506-b3b4-c0db23d7dc58"});
    let denied = assemble_with_policy(|_, action| action == "admin:DescribeBatchJob");
    for (suffix, query, operation, json, limit, action) in [
        (
            "buckets/photos/integrityJobs",
            "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5BucketsByBucketIntegrityJobs",
            &audit,
            16 * 1024,
            "admin:StartBatchJob",
        ),
        (
            "buckets/photos/integrityJobs/acb40f86-0490-4f56-9fb5-9d788e1d3945:pause",
            "",
            "rustfs:PostV5BucketsByBucketIntegrityJobsByJobPause",
            &control,
            16 * 1024,
            "admin:StartBatchJob",
        ),
        (
            "buckets/photos/integrityJobs/acb40f86-0490-4f56-9fb5-9d788e1d3945:resume",
            "",
            "rustfs:PostV5BucketsByBucketIntegrityJobsByJobResume",
            &control,
            16 * 1024,
            "admin:StartBatchJob",
        ),
        (
            "buckets/photos/integrityJobs/acb40f86-0490-4f56-9fb5-9d788e1d3945:cancel",
            "",
            "rustfs:PostV5BucketsByBucketIntegrityJobsByJobCancel",
            &control,
            16 * 1024,
            "admin:StartBatchJob",
        ),
        (
            "buckets/photos/quota:check",
            "",
            "rustfs:PostV5BucketsByBucketQuotaCheck",
            &quota,
            16 * 1024,
            "s3:GetBucketQuota",
        ),
        (
            "buckets/photos/quota:check",
            "",
            "rustfs:PostV5BucketsByBucketQuotaCheck",
            &quota,
            16 * 1024,
            "admin:SetBucketQuota",
        ),
        (
            "buckets:migrateQuotaProtocol",
            "",
            "rustfs:PostV5BucketsMigrateQuotaProtocol",
            &migration,
            128 * 1024,
            "admin:SetBucketQuota",
        ),
        (
            "siteReplication:testNetwork",
            "",
            "rustfs:PostV5SiteReplicationTestNetwork",
            &network,
            16 * 1024,
            "admin:SiteReplicationOperation",
        ),
        (
            "buckets/photos:recover",
            "",
            "rustfs:PostV5BucketsByBucketRecover",
            &recover,
            16 * 1024,
            "admin:RecoverOrphanedBucket",
        ),
    ] {
        let allowed = assemble_with_policy(move |_, requested| requested == action);
        let path = format!("/rustfs/admin/v5/{suffix}");
        let uri = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let mut raw = serde_json::to_vec(json).expect("JSON");
        raw.resize(limit, b' ');
        let body = Bytes::from(raw);
        let signed = |bytes: &Bytes| signed_json_method(Method::POST, &uri, bytes.clone(), digest(bytes), true);
        let accepted = allowed.exchange(signed(&body));
        assert_eq!(accepted.status, 200, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert_eq!(accepted.handed[0].raw_query, query);
        assert_eq!(accepted.handed[0].bucket.as_deref(), suffix.starts_with("buckets/").then_some("photos"));
        assert_eq!(allowed.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));
        let refused = denied.exchange(signed(&body));
        assert_eq!(refused.status, 403);
        assert!(refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.uri_mut() = format!("{path}?requestId=changed").parse().expect("changed query");
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.body_mut() = Bytes::from(vec![b' '; limit]);
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 400);
        assert!(refused.reached.is_empty());
        let oversized = Bytes::from(vec![b' '; limit + 1]);
        let refused = allowed.exchange(signed(&oversized));
        assert_eq!(refused.status, 413);
        assert!(refused.reached.is_empty());
    }
}

#[test]
fn signed_configuration_writes_bind_their_target_and_limit_the_original_bytes() {
    check_signed_writes([
        (
            Method::POST,
            "siteReplication:repair",
            "",
            "rustfs:PostV5SiteReplicationRepair",
            16 * 1024,
            "admin:SiteReplicationOperation",
        ),
        (
            Method::POST,
            "siteReplication:addSites",
            "",
            "rustfs:PostV5SiteReplicationAddSites",
            16 * 1024,
            "admin:SiteReplicationAdd",
        ),
        (
            Method::POST,
            "siteReplication:removeSites",
            "",
            "rustfs:PostV5SiteReplicationRemoveSites",
            16 * 1024,
            "admin:SiteReplicationRemove",
        ),
        (
            Method::POST,
            "transitionTransactions/59b063c8-5818-4d69-8253-570cb043a355:reconcile",
            "",
            "rustfs:PostV5TransitionTransactionsByTransactionReconcile",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "transitionState:reconcile",
            "",
            "rustfs:PostV5TransitionStateReconcile",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "recoveryRecords/59b063c8-5818-4d69-8253-570cb043a355:abandonRemoteCleanup",
            "",
            "rustfs:PostV5RecoveryRecordsByRecordAbandonRemoteCleanup",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "recoveryRecords/59b063c8-5818-4d69-8253-570cb043a355:retryTransition",
            "",
            "rustfs:PostV5RecoveryRecordsByRecordRetryTransition",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "bucketMetadataExports",
            "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5BucketMetadataExports",
            128 * 1024,
            "admin:ExportBucketMetadata",
        ),
        (
            Method::POST,
            "bucketMetadataImports",
            "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5BucketMetadataImports",
            16 * 1024,
            "admin:ImportBucketMetadata",
        ),
        (
            Method::POST,
            "buckets/photos/replicationTargets",
            "validateOnly=true&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5BucketsByBucketReplicationTargets",
            128 * 1024,
            "admin:SetBucketTarget",
        ),
        (
            Method::PATCH,
            "buckets/photos/replicationTargets/arn%3Arustfs%3Areplication%3A%3Aid%3Abackup",
            "updateMask=options&validateOnly=true&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PatchV5BucketsByBucketReplicationTargetsByTarget",
            128 * 1024,
            "admin:SetBucketTarget",
        ),
        (
            Method::POST,
            "siteResyncs",
            "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5SiteResyncs",
            16 * 1024,
            "admin:SiteReplicationResync",
        ),
        (
            Method::POST,
            "siteResyncs/acb40f86-0490-4f56-9fb5-9d788e1d3945:cancel",
            "",
            "rustfs:PostV5SiteResyncsByResyncCancel",
            16 * 1024,
            "admin:SiteReplicationResync",
        ),
        (
            Method::PATCH,
            "siteReplication",
            "updateMask=replicateIlmExpiry&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PatchV5SiteReplication",
            16 * 1024,
            "admin:SiteReplicationAdd",
        ),
        (
            Method::POST,
            "siteReplication:editState",
            "",
            "rustfs:PostV5SiteReplicationEditState",
            16 * 1024,
            "admin:SiteReplicationOperation",
        ),
        (
            Method::POST,
            "siteReplication:rotateServiceAccount",
            "",
            "rustfs:PostV5SiteReplicationRotateServiceAccount",
            16 * 1024,
            "admin:SiteReplicationOperation",
        ),
        (
            Method::PATCH,
            "replicationSites/east",
            "updateMask=displayName&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PatchV5ReplicationSitesBySite",
            16 * 1024,
            "admin:SiteReplicationAdd",
        ),
        (
            Method::POST,
            "replicationDiffs",
            "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5ReplicationDiffs",
            16 * 1024,
            "admin:ReplicationDiff",
        ),
        (
            Method::POST,
            "legacyReplicaMetadata:repair",
            "",
            "rustfs:PostV5LegacyReplicaMetadataRepair",
            64 * 1024,
            "admin:RepairReplicationMetadata",
        ),
        (
            Method::POST,
            "buckets/photos:repairReplicaMetadata",
            "",
            "rustfs:PostV5BucketsByBucketRepairReplicaMetadata",
            64 * 1024,
            "admin:RepairReplicationMetadata",
        ),
        (
            Method::POST,
            "buckets/photos:repairReplicaTags",
            "",
            "rustfs:PostV5BucketsByBucketRepairReplicaTags",
            64 * 1024,
            "s3:ReplicateTags",
        ),
        (
            Method::POST,
            "tiers",
            "tierId=ARCHIVE&validateOnly=true&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5Tiers",
            128 * 1024,
            "admin:SetTier",
        ),
        (
            Method::PATCH,
            "tiers/ARCHIVE",
            "updateMask=source&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PatchV5TiersByTier",
            128 * 1024,
            "admin:SetTier",
        ),
        (Method::POST, "tiers:clear", "", "rustfs:PostV5TiersClear", 64 * 1024, "admin:SetTier"),
        (
            Method::POST,
            "tiers/ARCHIVE:retryCleanup",
            "",
            "rustfs:PostV5TiersByTierRetryCleanup",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "tiers/ARCHIVE/mutations/acb40f86-0490-4f56-9fb5-9d788e1d3945:cancel",
            "",
            "rustfs:PostV5TiersByTierMutationsByMutationCancel",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "recoveryRecords/acb40f86-0490-4f56-9fb5-9d788e1d3945:export",
            "",
            "rustfs:PostV5RecoveryRecordsByRecordExport",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "transitionJobs",
            "requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945",
            "rustfs:PostV5TransitionJobs",
            16 * 1024,
            "admin:SetTier",
        ),
        (
            Method::POST,
            "transitionJobs/acb40f86-0490-4f56-9fb5-9d788e1d3945:cancel",
            "",
            "rustfs:PostV5TransitionJobsByJobCancel",
            16 * 1024,
            "admin:SetTier",
        ),
    ]);
}

#[test]
fn signed_maintenance_writes_bind_their_target_and_limit_the_original_bytes() {
    check_signed_writes(super::maintenance_commands::COMMANDS);
}

fn check_signed_writes(commands: impl IntoIterator<Item = super::maintenance_commands::Command>) {
    let allowed = assemble_with_policy(|_, _| true);
    let denied = assemble_with_policy(|_, action| action == "admin:ServerInfo");
    let users_only = assemble_with_policy(|_, action| action == "admin:ListUsers");
    for (method, suffix, query, operation, limit, action) in commands {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let uri = if query.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query}")
        };
        let mut raw = serde_json::to_vec(&serde_json::json!({"name":suffix})).expect("JSON");
        raw.resize(limit, b' ');
        let body = Bytes::from(raw);
        let signed = |bytes: &Bytes| signed_json_method(method.clone(), &uri, bytes.clone(), digest(bytes), true);
        let accepted = allowed.exchange(signed(&body));
        assert_eq!(accepted.status, 200, "{path}");
        assert_eq!(accepted.reached, [operation]);
        assert!(
            accepted
                .asked
                .iter()
                .any(|asked| asked.operation == operation && asked.action == action)
        );
        assert_eq!(accepted.handed[0].raw_query, query);
        assert_eq!(accepted.handed[0].bucket.as_deref(), suffix.starts_with("buckets/").then_some("photos"));
        assert_eq!(allowed.admin.stored_bodies.lock().expect("JSON").pop(), Some(body.clone()));
        let unrelated = if action == "admin:ServerInfo" { &users_only } else { &denied };
        let refused = unrelated.exchange(signed(&body));
        assert_eq!(refused.status, 403, "{path}");
        assert!(refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.uri_mut() = format!("{path}?requestId=changed").parse().expect("changed query");
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 403);
        assert!(refused.asked.is_empty() && refused.reached.is_empty());
        let mut changed = signed(&body);
        *changed.body_mut() = Bytes::from(vec![b' '; limit]);
        let refused = allowed.exchange(changed);
        assert_eq!(refused.status, 400);
        assert!(refused.reached.is_empty());
        let oversized = Bytes::from(vec![b' '; limit + 1]);
        let refused = allowed.exchange(signed(&oversized));
        assert_eq!(refused.status, 413);
        assert!(refused.reached.is_empty());
    }
}

mod deletes;

fn signed_delete(path: &str, successor: &str, operation: &str, permission: &'static str, other: &'static str) {
    let query = format!("etag=%22{}%22&requestId=acb40f86-0490-4f56-9fb5-9d788e1d3945", "a".repeat(64));
    let signed = ContextRequest::delete("admin.example.org:9001", path, &query).signed(REGION);
    let service = assemble_with_policy(move |_, action| action == permission);
    let accepted = service.exchange(wire(&signed));
    assert_eq!(accepted.status, 200);
    assert_eq!(accepted.reached, [operation]);
    assert_eq!(accepted.handed[0].raw_query, query);
    assert!(accepted.handed[0].bucket.is_none());
    assert!(!accepted.asked.is_empty());
    assert!(
        accepted
            .asked
            .iter()
            .all(|ask| ask.action == permission && ask.bucket.is_none())
    );
    for length in [false, true] {
        let body = Bytes::from_static(b"{}");
        let request = signed_json_method(Method::DELETE, &format!("{path}?{query}"), body.clone(), digest(&body), length);
        let rejected = service.exchange(request);
        assert_eq!(rejected.status, 400);
        assert!(rejected.reached.is_empty());
    }
    let denied = assemble_with_policy(move |_, action| action == other).exchange(wire(&signed));
    assert_eq!(denied.status, 403);
    assert!(denied.reached.is_empty());
    for (changed, status) in [
        (format!("{path}?{}", query.split_once('&').expect("request id").0), 403),
        (format!("{path}?{}", query.replace(&"a".repeat(64), &"b".repeat(64))), 403),
        (format!("{path}?{query}&%65tag=x"), 400),
        (format!("{successor}?{query}"), 403),
    ] {
        let mut request = wire(&signed);
        *request.uri_mut() = changed.parse().expect("changed deletion URI");
        let rejected = service.exchange(request);
        assert_eq!(rejected.status, status, "{changed}");
        assert!(rejected.asked.is_empty() && rejected.reached.is_empty());
    }
}

#[test]
fn upload_and_artifact_reads_admit_their_own_purposes_only() {
    let exports = [
        "admin:ExportIAM",
        "admin:ExportBucketMetadata",
        "admin:SetTier",
        "admin:ReplicationDiff",
        "admin:OBDInfo",
        "admin:Profiling",
        "kms:Backup",
        "admin:InspectData",
    ];
    let imports = [
        "admin:ImportIAM",
        "admin:ImportBucketMetadata",
        "kms:Restore",
        "admin:TLSCertificatePublish",
        "admin:InspectData",
    ];
    let id = "acb40f86-0490-4f56-9fb5-9d788e1d3945";
    for (base, operation, permitted, unrelated) in [
        ("v5/uploads", "rustfs:GetV5UploadsByUpload", imports.as_slice(), exports[0]),
        ("v5/artifacts", "rustfs:GetV5ArtifactsByArtifact", exports.as_slice(), imports[0]),
        (
            "media/v5/artifacts",
            "rustfs:GetMediaV5ArtifactsByArtifact",
            exports.as_slice(),
            imports[0],
        ),
    ] {
        let path = format!("/rustfs/admin/{base}/{id}");
        let signed = ContextRequest::get("admin.example.org:9001", &path, "").signed(REGION);
        for &purpose in permitted {
            let service = assemble_with_policy(move |_, action| action == purpose);
            let received = service.exchange(wire(&signed));
            assert_eq!(received.status, 200, "{operation} {purpose}");
            assert_eq!(received.reached, [operation]);
            assert!(received.asked.iter().any(|ask| ask.action == purpose));
            assert!(
                received
                    .asked
                    .iter()
                    .all(|ask| permitted.contains(&ask.action.as_str()) && ask.bucket.is_none())
            );
        }
        let denied = assemble_with_policy(move |_, action| action == unrelated).exchange(wire(&signed));
        assert_eq!(denied.status, 403);
        assert!(denied.reached.is_empty());
    }
}

#[test]
fn profiling_allows_operation_reads_but_not_results_or_uploads() {
    let service = assemble_with_policy(|_, action| action == "admin:Profiling");
    let id = "stop-profile-acb40f86-0490-4f56-9fb5-9d788e1d3945";
    for (suffix, operation) in [
        ("operations".to_owned(), Some("rustfs:GetV5Operations")),
        (format!("operations/{id}"), Some("rustfs:GetV5OperationsByOperation")),
        (format!("operations/{id}/results"), None),
        (format!("uploads/{id}"), None),
    ] {
        let path = format!("/rustfs/admin/v5/{suffix}");
        let signed = ContextRequest::get("admin.example.org:9001", &path, "").signed(REGION);
        let received = service.exchange(wire(&signed));
        assert_eq!(received.status, if operation.is_some() { 200 } else { 403 }, "{path}");
        assert_eq!(received.reached, operation.as_slice(), "{path}");
        assert_eq!(received.asked.iter().any(|ask| ask.action == "admin:Profiling"), operation.is_some());
    }
}

#[test]
fn site_membership_permissions_are_not_interchangeable() {
    let actions = [
        ("addSites", "admin:SiteReplicationAdd", "rustfs:PostV5SiteReplicationAddSites"),
        ("removeSites", "admin:SiteReplicationRemove", "rustfs:PostV5SiteReplicationRemoveSites"),
        ("repair", "admin:SiteReplicationOperation", "rustfs:PostV5SiteReplicationRepair"),
    ];
    for (_, granted, _) in actions {
        let service = assemble_with_policy(move |_, action| action == granted);
        for (suffix, required, operation) in actions {
            let path = format!("/rustfs/admin/v5/siteReplication:{suffix}");
            let body = Bytes::from_static(br#"{"sites":["replicationSites/east"],"validateOnly":true}"#);
            let request = signed_json_method(Method::POST, &path, body.clone(), digest(&body), true);
            let received = service.exchange(request);
            assert!(!received.asked.is_empty());
            assert!(
                received
                    .asked
                    .iter()
                    .all(|ask| ask.action == required && ask.bucket.is_none())
            );
            if required == granted {
                assert_eq!(received.status, 200);
                assert_eq!(received.reached, [operation]);
            } else {
                assert_eq!(received.status, 403);
                assert!(received.reached.is_empty());
            }
        }
    }
}
