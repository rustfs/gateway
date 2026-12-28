# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Native authority and concrete paths for recovery, integrity and tier operations."""

# Keep the verb and path next to the actions they authorize. The host validates
# submitted selectors and re-evaluates the applicable bucket permissions.
_CLAIMS = {
    "post_v5_buckets_by_bucket_integrity_jobs": (
        "PostV5BucketsByBucketIntegrityJobs", "POST", "buckets/{bucket}/integrityJobs",
        "Bucket", ("admin:StartBatchJob",),
    ),
    "post_v5_buckets_by_bucket_integrity_jobs_by_job_pause": (
        "PostV5BucketsByBucketIntegrityJobsByJobPause", "POST", "buckets/{bucket}/integrityJobs/{job}:pause",
        "Bucket", ("admin:StartBatchJob",),
    ),
    "post_v5_buckets_by_bucket_integrity_jobs_by_job_resume": (
        "PostV5BucketsByBucketIntegrityJobsByJobResume", "POST", "buckets/{bucket}/integrityJobs/{job}:resume",
        "Bucket", ("admin:StartBatchJob",),
    ),
    "post_v5_buckets_by_bucket_integrity_jobs_by_job_cancel": (
        "PostV5BucketsByBucketIntegrityJobsByJobCancel", "POST", "buckets/{bucket}/integrityJobs/{job}:cancel",
        "Bucket", ("admin:StartBatchJob",),
    ),
    "get_v5_tier_stats": (
        "GetV5TierStats", "GET", "tierStats",
        "Service", ("admin:ListTier",),
    ),
    "post_v5_tiers_by_tier_verify": (
        "PostV5TiersByTierVerify", "POST", "tiers/{tier}:verify",
        "Service", ("admin:ListTier",),
    ),
    "get_v5_tiers_by_tier_latest_mutation": (
        "GetV5TiersByTierLatestMutation", "GET", "tiers/{tier}/latestMutation",
        "Service", ("admin:ListTier",),
    ),
    "get_v5_tiers_by_tier_mutations_by_mutation": (
        "GetV5TiersByTierMutationsByMutation", "GET", "tiers/{tier}/mutations/{mutation}",
        "Service", ("admin:ListTier",),
    ),
    "get_v5_transition_jobs_by_job": (
        "GetV5TransitionJobsByJob", "GET", "transitionJobs/{job}",
        "Service", ("admin:SetTier",),
    ),
    "get_v5_transition_transactions_by_transaction": (
        "GetV5TransitionTransactionsByTransaction", "GET", "transitionTransactions/{transaction}",
        "Service", ("admin:ListTier",),
    ),
    "get_v5_transition_state": (
        "GetV5TransitionState", "GET", "transitionState",
        "Service", ("admin:ListTier",),
    ),
    "get_v5_recovery_records": (
        "GetV5RecoveryRecords", "GET", "recoveryRecords",
        "Service", ("admin:ListTier",),
    ),
    "get_v5_recovery_records_by_record": (
        "GetV5RecoveryRecordsByRecord", "GET", "recoveryRecords/{record}",
        "Service", ("admin:ListTier",),
    ),
    "post_v5_buckets_by_bucket_quota_check": (
        "PostV5BucketsByBucketQuotaCheck", "POST", "buckets/{bucket}/quota:check",
        "Bucket", ("s3:GetBucketQuota", "admin:SetBucketQuota"),
    ),
    "post_v5_buckets_migrate_quota_protocol": (
        "PostV5BucketsMigrateQuotaProtocol", "POST", "buckets:migrateQuotaProtocol",
        "Service", ("admin:SetBucketQuota",),
    ),
    "get_v5_replication_metrics": (
        "GetV5ReplicationMetrics", "GET", "replicationMetrics",
        "Service", ("admin:GetReplicationMetrics",),
    ),
    "get_v5_replication_failures": (
        "GetV5ReplicationFailures", "GET", "replicationFailures",
        "Service", ("admin:ReplicationDiff",),
    ),
    "get_v5_legacy_replica_metadata": (
        "GetV5LegacyReplicaMetadata", "GET", "legacyReplicaMetadata",
        "Service", ("admin:ReplicationDiff",),
    ),
    "post_v5_site_replication_test_network": (
        "PostV5SiteReplicationTestNetwork", "POST", "siteReplication:testNetwork",
        "Service", ("admin:SiteReplicationOperation",),
    ),
    "post_v5_buckets_by_bucket_recover": (
        "PostV5BucketsByBucketRecover", "POST", "buckets/{bucket}:recover",
        "Bucket", ("admin:RecoverOrphanedBucket",),
    ),
}

RECOVERY_OPS = {
    module: (name, actions, scope, False)
    for module, (name, _method, _path, scope, actions) in _CLAIMS.items()
}
RECOVERY_ROUTES = {
    name: (method, "/rustfs/admin/v5/" + path)
    for name, method, path, _scope, _actions in _CLAIMS.values()
}
