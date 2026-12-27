#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Verify the native v5 operations that defer serving-instance authorization to the handler."""

import re
from rustfs_admin_recovery_routes import RECOVERY_OPS, RECOVERY_ROUTES
from rustfs_admin_config_routes import CONFIG_ROUTES, CONTROL_VARIANTS, CONTEXTUAL_WRITES, config_operations, workflow_operations, maintenance_operations, control_operations, lifecycle_operations, recovery_action_operations, directory_and_speed_operations, settings_and_group_operations, policy_and_catalog_operations, binding_plugin_and_profile_operations, user_and_target_operations, configuration_section_operations, user_credential_operations, batch_job_operations, account_and_key_operations, service_account_and_kms_operations, identity_and_recovery_operations, configuration_and_execution_operations, profile_read_operations

INITIAL_READS = {
    "get_v5_account": ("GetV5Account", ("rustfs:GetAccountV5",), "Service", True),
    "get_v5_api_capabilities": ("GetV5ApiCapabilities", ("rustfs:GetApiCapabilities",), "Service", True),
    "get_v5_storage_units": ("GetV5StorageUnits", ("rustfs:GetStorageUnitsV5",), "Service", True),
    "get_v5_buckets_by_bucket_quota": ("GetV5BucketsByBucketQuota", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
}
SERVER_READS = {
    "get_v5_release_info": ("GetV5ReleaseInfo", ("admin:ServerInfo",), "Service", False),
    "get_v5_runtime_capabilities": ("GetV5RuntimeCapabilities", ("admin:ServerInfo",), "Service", False),
}
RUNTIME_READS = {
    **INITIAL_READS,
    **SERVER_READS,
    "get_v5_buckets_by_bucket_kv_overview": ("GetV5BucketsByBucketKvOverview", ("s3:GetObject",), "Bucket", False),
    "get_v5_buckets_by_bucket_quota_stats": ("GetV5BucketsByBucketQuotaStats", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
}
CLUSTER_READS = {
    **RUNTIME_READS,
    "get_v5_cluster": ("GetV5Cluster", ("admin:ServerInfo",), "Service", False),
    "get_v5_cluster_snapshot": (
        "GetV5ClusterSnapshot", ("admin:ServerInfo", "admin:StorageInfo", "admin:DataUsageInfo", "s3:ListBucket"), "Service", False,
    ),
    "get_v5_storage": ("GetV5Storage", ("admin:StorageInfo",), "Service", False),
    "get_v5_data_usage": ("GetV5DataUsage", ("admin:DataUsageInfo", "s3:ListBucket"), "Service", False),
    "get_v5_health_report": ("GetV5HealthReport", ("admin:OBDInfo",), "Service", False),
}
LISTING_READS = {
    **CLUSTER_READS,
    "get_v5_bucket_summaries": ("GetV5BucketSummaries", ("s3:ListAllMyBuckets",), "Service", False),
    "get_v5_buckets_by_bucket_object_entries": ("GetV5BucketsByBucketObjectEntries", ("s3:ListBucket",), "Bucket", False),
}

OBJECT_READS = {
    **LISTING_READS,
    "get_v5_buckets_by_bucket_settings": (
        "GetV5BucketsByBucketSettings",
        ("s3:GetBucketPolicy", "s3:GetBucketEncryption", "s3:GetBucketCors", "s3:GetBucketTagging",
         "s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetBucketQuota", "admin:SetBucketQuota"),
        "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_object_versions_search": (
        "PostV5BucketsByBucketObjectVersionsSearch", ("s3:ListBucketVersions",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_objects_inspect": (
        "PostV5BucketsByBucketObjectsInspect",
        ("s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
         "s3:GetObjectRetention", "s3:GetObjectLegalHold"),
        "Bucket", False,
    ),
}
ACCOUNT_READS = {
    **OBJECT_READS,
    "get_v5_account_admin_status": ("GetV5AccountAdminStatus", ("rustfs:GetAccountAdminStatusV5",), "Service", True),
    "get_v5_account_mfa": ("GetV5AccountMfa", ("rustfs:GetAccountMfaV5",), "Service", True),
    "get_v5_account_usage": ("GetV5AccountUsage", ("rustfs:GetAccountUsageV5",), "Service", True),
    "post_v5_account_check_permissions": ("PostV5AccountCheckPermissions", ("rustfs:CheckAccountPermissionsV5",), "Service", True),
    "get_v5_module_switches": ("GetV5ModuleSwitches", ("admin:ServerInfo",), "Service", False),
}
DIRECTORY_READS = {
    **ACCOUNT_READS,
    "get_v5_audit_targets": ("GetV5AuditTargets", ("admin:GetBucketTarget",), "Service", False),
    "get_v5_groups": ("GetV5Groups", ("admin:ListGroups",), "Service", False),
    "get_v5_groups_by_group": ("GetV5GroupsByGroup", ("admin:GetGroup",), "Service", False),
    "get_v5_identity_providers": ("GetV5IdentityProviders", ("admin:ServerInfo",), "Service", False),
    "get_v5_identity_providers_by_provider": ("GetV5IdentityProvidersByProvider", ("admin:ServerInfo",), "Service", False),
    "get_v5_notification_targets": ("GetV5NotificationTargets", ("admin:GetBucketTarget",), "Service", False),
    "get_v5_policies": ("GetV5Policies", ("admin:ListUserPolicies",), "Service", False),
    "get_v5_policies_by_policy": ("GetV5PoliciesByPolicy", ("admin:GetPolicy",), "Service", False),
    "get_v5_users": ("GetV5Users", ("admin:ListUsers",), "Service", False),
    "get_v5_users_by_user": ("GetV5UsersByUser", ("admin:GetUser",), "Service", False),
    "get_v5_users_by_user_mfa": ("GetV5UsersByUserMfa", ("admin:GetUser",), "Service", False),
}
OPERATIONS_READS = {
    **DIRECTORY_READS,
    "get_v5_buckets_by_bucket_notifications": ("GetV5BucketsByBucketNotifications", ("s3:GetBucketNotification",), "Bucket", False),
    "get_v5_decommissions": ("GetV5Decommissions", ("admin:ServerInfo", "admin:Decommission"), "Service", False),
    "get_v5_pool_maintenance": ("GetV5PoolMaintenance", ("admin:ServerInfo", "admin:Decommission"), "Service", False),
    "get_v5_pools": ("GetV5Pools", ("admin:ServerInfo", "admin:Decommission"), "Service", False),
    "get_v5_pools_by_pool": ("GetV5PoolsByPool", ("admin:ServerInfo", "admin:Decommission"), "Service", False),
    "get_v5_rebalance": ("GetV5Rebalance", ("admin:Rebalance",), "Service", False),
    "post_v5_buckets_by_bucket_kv_entries_verify_read": ("PostV5BucketsByBucketKvEntriesVerifyRead", ("s3:GetObject",), "Bucket", False),
    "post_v5_vector_buckets_by_vector_bucket_indexes_by_index_vectors_check_keys": ("PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsCheckKeys", ("s3vectors:GetVectors",), "Service", False),
    "post_v5_vector_buckets_by_vector_bucket_indexes_by_index_vectors_query_by_key": ("PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsQueryByKey", ("s3vectors:GetVectors", "s3vectors:QueryVectors"), "Service", False),
}
SERVICE_ACCOUNT_READS = {
    **OPERATIONS_READS,
    "get_v5_service_accounts": ("GetV5ServiceAccounts", ("admin:ListServiceAccounts",), "Service", False),
    "get_v5_service_accounts_by_service_account": ("GetV5ServiceAccountsByServiceAccount", ("admin:ListServiceAccounts",), "Service", False),
}
TEMPORARY_ACCOUNT_READS = {
    **SERVICE_ACCOUNT_READS,
    "get_v5_temporary_accounts_by_temporary_account": (
        "GetV5TemporaryAccountsByTemporaryAccount", ("admin:ListTemporaryAccounts",), "Service", False,
    ),
}
ACCESS_KEY_READS = {
    **TEMPORARY_ACCOUNT_READS,
    "get_v5_access_keys_by_key": ("GetV5AccessKeysByKey", ("admin:ListServiceAccounts",), "Service", False),
}
ACCESS_KEY_DIRECTORY_READS = {
    **ACCESS_KEY_READS,
    "get_v5_access_keys": ("GetV5AccessKeys", ("admin:ListServiceAccounts",), "Service", False),
}
ACCESS_KEY_SEARCH_READS = {
    **ACCESS_KEY_DIRECTORY_READS,
    "post_v5_access_keys_search": ("PostV5AccessKeysSearch", ("admin:ListServiceAccounts",), "Service", False),
}
MFA_CHALLENGE_OPS = {
    **ACCESS_KEY_SEARCH_READS,
    "post_v5_account_begin_mfa_challenge": ("PostV5AccountBeginMfaChallenge", ("rustfs:BeginMfaChallengeV5",), "Service", True),
}
QUOTA_OPS = {
    **MFA_CHALLENGE_OPS,
    "patch_v5_buckets_by_bucket_quota": ("PatchV5BucketsByBucketQuota", ("admin:SetBucketQuota",), "Bucket", False),
    "post_v5_buckets_by_bucket_quota_clear": ("PostV5BucketsByBucketQuotaClear", ("admin:SetBucketQuota",), "Bucket", False),
}
TAGGING_OPS = {
    **QUOTA_OPS,
    "patch_v5_buckets_by_bucket_settings": ("PatchV5BucketsByBucketSettings", ("s3:PutBucketTagging",), "Bucket", False),
    "post_v5_buckets_by_bucket_settings_clear": ("PostV5BucketsByBucketSettingsClear", ("s3:PutBucketTagging",), "Bucket", False),
}
CORS_OPS = {
    **TAGGING_OPS,
    "patch_v5_buckets_by_bucket_settings": ("PatchV5BucketsByBucketSettings", ("s3:PutBucketTagging", "s3:PutBucketCors"), "Bucket", False),
    "post_v5_buckets_by_bucket_settings_clear": ("PostV5BucketsByBucketSettingsClear", ("s3:PutBucketTagging", "s3:DeleteBucketCors"), "Bucket", False),
}
ENCRYPTION_OPS = {
    **CORS_OPS,
    "patch_v5_buckets_by_bucket_settings": ("PatchV5BucketsByBucketSettings", ("s3:PutBucketTagging", "s3:PutBucketCors", "s3:PutBucketEncryption"), "Bucket", False),
    "post_v5_buckets_by_bucket_settings_clear": ("PostV5BucketsByBucketSettingsClear", ("s3:PutBucketTagging", "s3:DeleteBucketCors", "s3:PutBucketEncryption"), "Bucket", False),
}
POLICY_OPS = {
    **ENCRYPTION_OPS,
    "patch_v5_buckets_by_bucket_settings": ("PatchV5BucketsByBucketSettings", ("s3:PutBucketTagging", "s3:PutBucketCors", "s3:PutBucketEncryption", "s3:PutBucketPolicy"), "Bucket", False),
    "post_v5_buckets_by_bucket_settings_clear": ("PostV5BucketsByBucketSettingsClear", ("s3:PutBucketTagging", "s3:DeleteBucketCors", "s3:PutBucketEncryption", "s3:DeleteBucketPolicy"), "Bucket", False),
}
OBJECT_LOCK_OPS = {
    **POLICY_OPS,
    "patch_v5_buckets_by_bucket_settings": ("PatchV5BucketsByBucketSettings", ("s3:PutBucketTagging", "s3:PutBucketCors", "s3:PutBucketEncryption", "s3:PutBucketPolicy", "s3:PutBucketObjectLockConfiguration"), "Bucket", False),
}
VERSIONING_OPS = {
    **OBJECT_LOCK_OPS,
    "patch_v5_buckets_by_bucket_settings": ("PatchV5BucketsByBucketSettings", ("s3:PutBucketTagging", "s3:PutBucketCors", "s3:PutBucketEncryption", "s3:PutBucketPolicy", "s3:PutBucketObjectLockConfiguration", "s3:PutBucketVersioning"), "Bucket", False),
}
LIFECYCLE_OPS = {
    **VERSIONING_OPS,
    "get_v5_buckets_by_bucket_lifecycle": (
        "GetV5BucketsByBucketLifecycle", ("s3:GetBucketLifecycle", "s3:GetBucketVersioning"), "Bucket", False,
    ),
    "get_v5_tiers": ("GetV5Tiers", ("admin:ListTier",), "Service", False),
}
TIER_DELETION_OPS = {
    **LIFECYCLE_OPS,
    "get_v5_tiers_by_tier_deletion_check": ("GetV5TiersByTierDeletionCheck", ("admin:ListTier",), "Service", False),
}
LIFECYCLE_RULE_OPS = {
    **TIER_DELETION_OPS,
    "post_v5_buckets_by_bucket_lifecycle_remove_rule": (
        "PostV5BucketsByBucketLifecycleRemoveRule", ("s3:PutBucketLifecycle",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_lifecycle_save_rule": (
        "PostV5BucketsByBucketLifecycleSaveRule", ("s3:PutBucketLifecycle",), "Bucket", False,
    ),
}
NOTIFICATION_RULE_OPS = {
    **LIFECYCLE_RULE_OPS,
    "post_v5_buckets_by_bucket_notifications_remove_rule": (
        "PostV5BucketsByBucketNotificationsRemoveRule", ("s3:PutBucketNotification",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_notifications_save_rule": (
        "PostV5BucketsByBucketNotificationsSaveRule", ("s3:PutBucketNotification",), "Bucket", False,
    ),
}
REPLICATION_READ_OPS = {
    **NOTIFICATION_RULE_OPS,
    "get_v5_buckets_by_bucket_replication": (
        "GetV5BucketsByBucketReplication", ("s3:GetReplicationConfiguration", "admin:GetBucketTarget"), "Bucket", False,
    ),
    "get_v5_buckets_by_bucket_replication_targets": (
        "GetV5BucketsByBucketReplicationTargets", ("admin:GetBucketTarget",), "Bucket", False,
    ),
}
REPLICATION_TARGET_DELETE_OPS = {
    **REPLICATION_READ_OPS,
    "delete_v5_buckets_by_bucket_replication_targets_by_target": (
        "DeleteV5BucketsByBucketReplicationTargetsByTarget", ("admin:SetBucketTarget",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_replication_remove_rule": (
        "PostV5BucketsByBucketReplicationRemoveRule", ("s3:PutReplicationConfiguration",), "Bucket", False,
    ),
}
MIGRATION_READ_OPS = {
    **REPLICATION_TARGET_DELETE_OPS,
    "get_v5_buckets_by_bucket_backfill": (
        "GetV5BucketsByBucketBackfill", ("admin:GetBucketOnDemandMigration",), "Bucket", False,
    ),
    "get_v5_buckets_by_bucket_migration": (
        "GetV5BucketsByBucketMigration", ("admin:GetBucketOnDemandMigration",), "Bucket", False,
    ),
    "get_v5_buckets_by_bucket_migration_status": (
        "GetV5BucketsByBucketMigrationStatus", ("admin:GetBucketOnDemandMigration",), "Bucket", False,
    ),
}
BACKFILL_CANCEL_OPS = {
    **MIGRATION_READ_OPS,
    "post_v5_buckets_by_bucket_backfill_cancel": (
        "PostV5BucketsByBucketBackfillCancel", ("admin:SetBucketOnDemandMigration",), "Bucket", False,
    ),
}
REPLICATION_SAVE_OPS = {
    **BACKFILL_CANCEL_OPS,
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation", ("s3:GetReplicationConfiguration",), "Service", False,
    ),
    "post_v5_buckets_by_bucket_replication_save_rule": (
        "PostV5BucketsByBucketReplicationSaveRule", ("s3:PutReplicationConfiguration",), "Bucket", False,
    ),
}
OPERATION_LIST_OPS = {
    **REPLICATION_SAVE_OPS,
    "get_v5_operations": (
        "GetV5Operations", ("s3:GetReplicationConfiguration",), "Service", False,
    ),
}
OPERATION_RESULTS_OPS = {
    **OPERATION_LIST_OPS,
    "get_v5_operations_by_operation_results": (
        "GetV5OperationsByOperationResults", ("s3:GetReplicationConfiguration",), "Service", False,
    ),
}
CANCEL_OPS = {
    **OPERATION_RESULTS_OPS,
    "get_v5_kms_rekey_status": ("GetV5KmsRekeyStatus", ("kms:Rekey",), "Service", False),
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation", ("s3:GetReplicationConfiguration", "admin:Rebalance", "kms:Rekey"), "Service", False,
    ),
    "post_v5_operations_by_operation_cancel": (
        "PostV5OperationsByOperationCancel", ("admin:Rebalance", "kms:Rekey"), "Service", False,
    ),
}
IAM_TRANSFER_OPS = {
    **CANCEL_OPS,
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation",
        ("s3:GetReplicationConfiguration", "admin:Rebalance", "kms:Rekey", "admin:ExportIAM"),
        "Service",
        False,
    ),
    "post_v5_uploads": ("PostV5Uploads", ("admin:ImportIAM",), "Service", False),
    "get_v5_uploads_by_upload": ("GetV5UploadsByUpload", ("admin:ImportIAM",), "Service", False),
    "delete_v5_uploads_by_upload": ("DeleteV5UploadsByUpload", ("admin:ImportIAM",), "Service", False),
    "put_media_v5_uploads_by_upload": ("PutMediaV5UploadsByUpload", ("admin:ImportIAM",), "Service", False),
    "post_v5_iam_exports": ("PostV5IamExports", ("admin:ExportIAM",), "Service", False),
    "get_v5_artifacts_by_artifact": ("GetV5ArtifactsByArtifact", ("admin:ExportIAM",), "Service", False),
    "get_media_v5_artifacts_by_artifact": ("GetMediaV5ArtifactsByArtifact", ("admin:ExportIAM",), "Service", False),
}
CREATE_GROUP_OPS = {
    **IAM_TRANSFER_OPS,
    "post_v5_groups": ("PostV5Groups", ("admin:AddUserToGroup",), "Service", False),
}
GROUP_UPDATE_OPS = {
    **CREATE_GROUP_OPS,
    "post_v5_groups_by_group_add_members": ("PostV5GroupsByGroupAddMembers", ("admin:AddUserToGroup",), "Service", False),
    "post_v5_groups_by_group_remove_members": ("PostV5GroupsByGroupRemoveMembers", ("admin:RemoveUserFromGroup",), "Service", False),
    "post_v5_groups_by_group_enable": ("PostV5GroupsByGroupEnable", ("admin:EnableGroup",), "Service", False),
    "post_v5_groups_by_group_disable": ("PostV5GroupsByGroupDisable", ("admin:DisableGroup",), "Service", False),
}
GROUP_BATCH_ACTIONS = ("admin:AddUserToGroup", "admin:RemoveUserFromGroup")
GROUP_BATCH_OPS = {
    **GROUP_UPDATE_OPS,
    "post_v5_groups_batch_modify_members": (
        "PostV5GroupsBatchModifyMembers", GROUP_BATCH_ACTIONS, "Service", False,
    ),
    "get_v5_operations": (
        "GetV5Operations", ("s3:GetReplicationConfiguration", *GROUP_BATCH_ACTIONS), "Service", False,
    ),
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation",
        ("s3:GetReplicationConfiguration", "admin:Rebalance", "kms:Rekey", "admin:ExportIAM", *GROUP_BATCH_ACTIONS),
        "Service",
        False,
    ),
    "post_v5_operations_by_operation_cancel": (
        "PostV5OperationsByOperationCancel", ("admin:Rebalance", "kms:Rekey", *GROUP_BATCH_ACTIONS), "Service", False,
    ),
    "get_v5_operations_by_operation_results": (
        "GetV5OperationsByOperationResults", ("s3:GetReplicationConfiguration", *GROUP_BATCH_ACTIONS, "admin:GetGroup"), "Service", False,
    ),
}
KMS_READ_OPS = {
    **GROUP_BATCH_OPS,
    "get_v5_kms": ("GetV5Kms", ("kms:ServiceControl",), "Service", False),
    "get_v5_kms_status": ("GetV5KmsStatus", ("kms:ServiceControl",), "Service", False),
}
MAINTENANCE_READ_OPS = {
    **KMS_READ_OPS,
    "get_v5_background_heal": ("GetV5BackgroundHeal", ("admin:Heal",), "Service", False),
    "get_v5_site_resyncs_by_resync": ("GetV5SiteResyncsByResync", ("admin:SiteReplicationResync",), "Service", False),
}
KMS_AND_TLS_READ_OPS = {
    **MAINTENANCE_READ_OPS,
    "get_v5_kms_backup_status": ("GetV5KmsBackupStatus", ("kms:Backup",), "Service", False),
    "get_v5_kms_config": ("GetV5KmsConfig", ("kms:Configure",), "Service", False),
    "get_v5_tls_certificate": ("GetV5TlsCertificate", ("admin:TLSCertificateStatus",), "Service", False),
}
SCANNER_READ_OPS = {
    **KMS_AND_TLS_READ_OPS,
    "get_v5_expiry_status": ("GetV5ExpiryStatus", ("admin:ServerInfo",), "Service", False),
    "get_v5_scanner": ("GetV5Scanner", ("admin:ServerInfo",), "Service", False),
    "get_v5_usage_recovery_intents_by_intent": ("GetV5UsageRecoveryIntentsByIntent", ("admin:ConfigUpdate",), "Service", False),
}
DIAGNOSTIC_READ_OPS = {
    **SCANNER_READ_OPS,
    "get_v5_heal_summary": ("GetV5HealSummary", ("admin:Heal",), "Service", False),
    "get_v5_object_data_cache": ("GetV5ObjectDataCache", ("admin:ServerInfo",), "Service", False),
    "get_v5_profiling_status": ("GetV5ProfilingStatus", ("admin:Profiling",), "Service", False),
    "get_v5_replacement_recovery": ("GetV5ReplacementRecovery", ("admin:Heal",), "Service", False),
    "get_v5_tls_diagnostics": ("GetV5TlsDiagnostics", ("admin:Profiling",), "Service", False),
}
BUCKET_PROVISION_ACTIONS = (
    "s3:CreateBucket", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration", "admin:SetBucketQuota",
)
BUCKET_PROVISION_OPS = {
    **DIAGNOSTIC_READ_OPS,
    "post_v5_buckets_provision": ("PostV5BucketsProvision", BUCKET_PROVISION_ACTIONS, "Service", False),
    "post_v5_bucket_setups_by_setup_resume": (
        "PostV5BucketSetupsBySetupResume", BUCKET_PROVISION_ACTIONS, "Service", False,
    ),
    "get_v5_operations": (
        "GetV5Operations", ("s3:GetReplicationConfiguration", *GROUP_BATCH_ACTIONS, *BUCKET_PROVISION_ACTIONS), "Service", False,
    ),
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation",
        ("s3:GetReplicationConfiguration", "admin:Rebalance", "kms:Rekey", "admin:ExportIAM",
         *GROUP_BATCH_ACTIONS, *BUCKET_PROVISION_ACTIONS),
        "Service",
        False,
    ),
}
BUCKET_ACTION_OPS = {
    **BUCKET_PROVISION_OPS,
    "get_v5_site_replication": ("GetV5SiteReplication", ("admin:SiteReplicationInfo",), "Service", False),
    "get_v5_site_replication_status": ("GetV5SiteReplicationStatus", ("admin:SiteReplicationInfo",), "Service", False),
    "delete_v5_buckets_by_bucket": ("DeleteV5BucketsByBucket", ("s3:DeleteBucket",), "Bucket", False),
    "post_v5_buckets_by_bucket_objects_modify_tags": (
        "PostV5BucketsByBucketObjectsModifyTags",
        ("s3:GetObjectTagging", "s3:PutObjectTagging", "s3:DeleteObjectTagging",
         "s3:GetObjectVersionTagging", "s3:PutObjectVersionTagging", "s3:DeleteObjectVersionTagging"),
        "Bucket",
        False,
    ),
    "post_v5_object_zip_downloads": (
        "PostV5ObjectZipDownloads", ("s3:ListBucket", "s3:GetObject", "s3:GetObjectVersion", "kms:Decrypt"), "Service", False,
    ),
}
OBJECT_DELETION_ACTIONS = ("s3:ListBucket", "s3:ListBucketVersions", "s3:DeleteObject", "s3:DeleteObjectVersion")
OBJECT_TRANSFER_ACTIONS = (
    "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
    "s3:PutObjectTagging", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:AbortMultipartUpload",
    "kms:Decrypt", "kms:GenerateDataKey",
)
OBJECT_OPERATION_READS = (
    *OBJECT_DELETION_ACTIONS,
    *(action for action in OBJECT_TRANSFER_ACTIONS if action not in OBJECT_DELETION_ACTIONS),
    "admin:GetBucketOnDemandMigration",
)
OBJECT_WORKFLOW_OPS = {
    **BUCKET_ACTION_OPS,
    "post_v5_buckets_by_bucket_object_deletions": (
        "PostV5BucketsByBucketObjectDeletions", OBJECT_DELETION_ACTIONS, "Bucket", False,
    ),
    "post_v5_object_transfers": ("PostV5ObjectTransfers", OBJECT_TRANSFER_ACTIONS, "Service", False),
    "patch_v5_buckets_by_bucket_migration": (
        "PatchV5BucketsByBucketMigration", ("admin:SetBucketOnDemandMigration",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_migration_reset": (
        "PostV5BucketsByBucketMigrationReset", ("admin:SetBucketOnDemandMigration",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_backfill_start": (
        "PostV5BucketsByBucketBackfillStart", ("admin:SetBucketOnDemandMigration",), "Bucket", False,
    ),
    "get_v5_operations": (
        "GetV5Operations", (*BUCKET_ACTION_OPS["get_v5_operations"][1], *OBJECT_OPERATION_READS), "Service", False,
    ),
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation", (*BUCKET_ACTION_OPS["get_v5_operations_by_operation"][1], *OBJECT_OPERATION_READS),
        "Service", False,
    ),
    "post_v5_operations_by_operation_cancel": (
        "PostV5OperationsByOperationCancel",
        (*BUCKET_ACTION_OPS["post_v5_operations_by_operation_cancel"][1], *OBJECT_DELETION_ACTIONS), "Service", False,
    ),
    "get_v5_operations_by_operation_results": (
        "GetV5OperationsByOperationResults",
        (*BUCKET_ACTION_OPS["get_v5_operations_by_operation_results"][1], *OBJECT_DELETION_ACTIONS), "Service", False,
    ),
}
BUCKET_OBSERVATION_OPS = {
    **OBJECT_WORKFLOW_OPS,
    "get_v5_operations_by_operation": (
        "GetV5OperationsByOperation",
        (*OBJECT_WORKFLOW_OPS["get_v5_operations_by_operation"][1], "admin:SiteReplicationOperation"),
        "Service", False,
    ),
    "get_v5_buckets_by_bucket_durability": (
        "GetV5BucketsByBucketDurability", ("admin:ConfigUpdate",), "Bucket", False,
    ),
    "patch_v5_buckets_by_bucket_durability": (
        "PatchV5BucketsByBucketDurability", ("admin:ConfigUpdate",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_durability_reset": (
        "PostV5BucketsByBucketDurabilityReset", ("admin:ConfigUpdate",), "Bucket", False,
    ),
    "get_v5_buckets_by_bucket_etag_config": (
        "GetV5BucketsByBucketEtagConfig", ("admin:ConfigUpdate",), "Bucket", False,
    ),
    "patch_v5_buckets_by_bucket_etag_config": (
        "PatchV5BucketsByBucketEtagConfig", ("admin:ConfigUpdate",), "Bucket", False,
    ),
    "post_v5_buckets_by_bucket_etag_config_reset": (
        "PostV5BucketsByBucketEtagConfigReset", ("admin:ConfigUpdate",), "Bucket", False,
    ),
    "get_v5_integrity_readiness": (
        "GetV5IntegrityReadiness", ("admin:ServerInfo",), "Service", False,
    ),
    "get_v5_buckets_by_bucket_integrity_inventory": (
        "GetV5BucketsByBucketIntegrityInventory", ("admin:InspectData",), "Bucket", False,
    ),
    "get_v5_buckets_by_bucket_integrity_jobs_by_job": (
        "GetV5BucketsByBucketIntegrityJobsByJob", ("admin:DescribeBatchJob",), "Bucket", False,
    ),
    "get_v5_site_replication_metadata": (
        "GetV5SiteReplicationMetadata", ("admin:SiteReplicationInfo",), "Service", False,
    ),
    "get_v5_site_replication_repair_status": (
        "GetV5SiteReplicationRepairStatus", ("admin:SiteReplicationOperation",), "Service", False,
    ),
    "get_v5_site_replication_removal_capabilities": (
        "GetV5SiteReplicationRemovalCapabilities", ("admin:SiteReplicationRemove",), "Service", False,
    ),
    "get_v5_buckets_by_bucket_hourly_lifecycle": (
        "GetV5BucketsByBucketHourlyLifecycle", ("s3:GetLifecycleConfiguration",), "Bucket", False,
    ),
    "patch_v5_buckets_by_bucket_hourly_lifecycle": (
        "PatchV5BucketsByBucketHourlyLifecycle", ("s3:PutLifecycleConfiguration",), "Bucket", False,
    ),
    "get_v5_buckets_by_bucket_usage": (
        "GetV5BucketsByBucketUsage", ("admin:DataUsageInfo", "s3:ListBucket"), "Bucket", False,
    ),
}
RECOVERY_CONTROL_OPS = {
    **BUCKET_OBSERVATION_OPS,
    **RECOVERY_OPS,
    "get_v5_operations": (
        "GetV5Operations",
        (*BUCKET_OBSERVATION_OPS["get_v5_operations"][1], "admin:SiteReplicationOperation"),
        "Service", False,
    ),
}
CONFIGURATION_OPS = config_operations(RECOVERY_CONTROL_OPS)
WORKFLOW_OPS = workflow_operations(CONFIGURATION_OPS)
MAINTENANCE_OPS = maintenance_operations(WORKFLOW_OPS)
CONTROL_OPS = control_operations(MAINTENANCE_OPS)
LIFECYCLE_CONTROL_OPS = lifecycle_operations(CONTROL_OPS)
RECOVERY_ACTION_OPS = recovery_action_operations(LIFECYCLE_CONTROL_OPS)
DIRECTORY_AND_SPEED_OPS = directory_and_speed_operations(RECOVERY_ACTION_OPS)
SETTINGS_AND_GROUP_OPS = settings_and_group_operations(DIRECTORY_AND_SPEED_OPS)
POLICY_AND_CATALOG_OPS = policy_and_catalog_operations(SETTINGS_AND_GROUP_OPS)
BINDING_PLUGIN_AND_PROFILE_OPS = binding_plugin_and_profile_operations(POLICY_AND_CATALOG_OPS)
USER_AND_TARGET_OPS = user_and_target_operations(BINDING_PLUGIN_AND_PROFILE_OPS)
CONFIGURATION_SECTION_OPS = configuration_section_operations(USER_AND_TARGET_OPS)
USER_CREDENTIAL_OPS = user_credential_operations(CONFIGURATION_SECTION_OPS)
BATCH_JOB_OPS = batch_job_operations(USER_CREDENTIAL_OPS)
ACCOUNT_AND_KEY_OPS = account_and_key_operations(BATCH_JOB_OPS)
SERVICE_ACCOUNT_AND_KMS_OPS = service_account_and_kms_operations(ACCOUNT_AND_KEY_OPS)
IDENTITY_AND_RECOVERY_OPS = identity_and_recovery_operations(SERVICE_ACCOUNT_AND_KMS_OPS)
CONFIGURATION_AND_EXECUTION_OPS = configuration_and_execution_operations(IDENTITY_AND_RECOVERY_OPS)
OPS = profile_read_operations(CONFIGURATION_AND_EXECUTION_OPS)
ROUTES = {
    **CONFIG_ROUTES,
    **RECOVERY_ROUTES,
    "GetV5BucketsByBucketDurability": ("GET", "/rustfs/admin/v5/buckets/{bucket}/durability"),
    "PatchV5BucketsByBucketDurability": ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/durability"),
    "PostV5BucketsByBucketDurabilityReset": ("POST", "/rustfs/admin/v5/buckets/{bucket}/durability:reset"),
    "GetV5BucketsByBucketEtagConfig": ("GET", "/rustfs/admin/v5/buckets/{bucket}/etagConfig"),
    "PatchV5BucketsByBucketEtagConfig": ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/etagConfig"),
    "PostV5BucketsByBucketEtagConfigReset": ("POST", "/rustfs/admin/v5/buckets/{bucket}/etagConfig:reset"),
    "GetV5IntegrityReadiness": ("GET", "/rustfs/admin/v5/integrityReadiness"),
    "GetV5BucketsByBucketIntegrityInventory": ("GET", "/rustfs/admin/v5/buckets/{bucket}/integrityInventory"),
    "GetV5BucketsByBucketIntegrityJobsByJob": ("GET", "/rustfs/admin/v5/buckets/{bucket}/integrityJobs/{job}"),
    "GetV5SiteReplicationMetadata": ("GET", "/rustfs/admin/v5/siteReplication/metadata"),
    "GetV5SiteReplicationRepairStatus": ("GET", "/rustfs/admin/v5/siteReplication/repairStatus"),
    "GetV5SiteReplicationRemovalCapabilities": ("GET", "/rustfs/admin/v5/siteReplication/removalCapabilities"),
    "GetV5BucketsByBucketHourlyLifecycle": ("GET", "/rustfs/admin/v5/buckets/{bucket}/hourlyLifecycle"),
    "PatchV5BucketsByBucketHourlyLifecycle": ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/hourlyLifecycle"),
    "GetV5BucketsByBucketUsage": ("GET", "/rustfs/admin/v5/buckets/{bucket}/usage"),
    "PostV5BucketsByBucketObjectDeletions": ("POST", "/rustfs/admin/v5/buckets/{bucket}/objectDeletions"),
    "PostV5ObjectTransfers": ("POST", "/rustfs/admin/v5/objectTransfers"),
    "PatchV5BucketsByBucketMigration": ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/migration"),
    "PostV5BucketsByBucketMigrationReset": ("POST", "/rustfs/admin/v5/buckets/{bucket}/migration:reset"),
    "PostV5BucketsByBucketBackfillStart": ("POST", "/rustfs/admin/v5/buckets/{bucket}/backfill:start"),
    "GetV5SiteReplication": ("GET", "/rustfs/admin/v5/siteReplication"),
    "GetV5SiteReplicationStatus": ("GET", "/rustfs/admin/v5/siteReplication/status"),
    "DeleteV5BucketsByBucket": ("DELETE", "/rustfs/admin/v5/buckets/{bucket}"),
    "PostV5BucketsByBucketObjectsModifyTags": ("POST", "/rustfs/admin/v5/buckets/{bucket}/objects:modifyTags"),
    "PostV5ObjectZipDownloads": ("POST", "/rustfs/admin/v5/objectZipDownloads"),
    "PostV5BucketsProvision": ("POST", "/rustfs/admin/v5/buckets:provision"),
    "PostV5BucketSetupsBySetupResume": ("POST", "/rustfs/admin/v5/bucketSetups/{setup}:resume"),
    "GetV5HealSummary": ("GET", "/rustfs/admin/v5/healSummary"),
    "GetV5ObjectDataCache": ("GET", "/rustfs/admin/v5/objectDataCache"),
    "GetV5ProfilingStatus": ("GET", "/rustfs/admin/v5/profilingStatus"),
    "GetV5ReplacementRecovery": ("GET", "/rustfs/admin/v5/replacementRecovery"),
    "GetV5TlsDiagnostics": ("GET", "/rustfs/admin/v5/tlsDiagnostics"),
    "GetV5ExpiryStatus": ("GET", "/rustfs/admin/v5/expiryStatus"),
    "GetV5Scanner": ("GET", "/rustfs/admin/v5/scanner"),
    "GetV5UsageRecoveryIntentsByIntent": ("GET", "/rustfs/admin/v5/usageRecoveryIntents/{intent}"),
    "GetV5KmsBackupStatus": ("GET", "/rustfs/admin/v5/kms/backupStatus"),
    "GetV5KmsConfig": ("GET", "/rustfs/admin/v5/kms/config"),
    "GetV5TlsCertificate": ("GET", "/rustfs/admin/v5/tlsCertificate"),
    "GetV5BackgroundHeal": ("GET", "/rustfs/admin/v5/backgroundHeal"),
    "GetV5SiteResyncsByResync": ("GET", "/rustfs/admin/v5/siteResyncs/{resync}"),
    "PostV5Uploads": ("POST", "/rustfs/admin/v5/uploads"),
    "GetV5UploadsByUpload": ("GET", "/rustfs/admin/v5/uploads/{upload}"),
    "DeleteV5UploadsByUpload": ("DELETE", "/rustfs/admin/v5/uploads/{upload}"),
    "PutMediaV5UploadsByUpload": ("PUT", "/rustfs/admin/media/v5/uploads/{upload}"),
    "PostV5IamExports": ("POST", "/rustfs/admin/v5/iamExports"),
    "GetV5ArtifactsByArtifact": ("GET", "/rustfs/admin/v5/artifacts/{artifact}"),
    "GetMediaV5ArtifactsByArtifact": ("GET", "/rustfs/admin/media/v5/artifacts/{artifact}"),
    "GetV5Operations": ("GET", "/rustfs/admin/v5/operations"),
    "GetV5OperationsByOperation": ("GET", "/rustfs/admin/v5/operations/{operation}"),
    "GetV5OperationsByOperationResults": ("GET", "/rustfs/admin/v5/operations/{operation}/results"),
    "GetV5Kms": ("GET", "/rustfs/admin/v5/kms"),
    "GetV5KmsStatus": ("GET", "/rustfs/admin/v5/kms/status"),
    "GetV5KmsRekeyStatus": ("GET", "/rustfs/admin/v5/kms/rekeyStatus"),
    "PostV5OperationsByOperationCancel": ("POST", "/rustfs/admin/v5/operations/{operation}:cancel"),
    "PostV5BucketsByBucketReplicationSaveRule": ("POST", "/rustfs/admin/v5/buckets/{bucket}/replication:saveRule"),
    "PostV5BucketsByBucketBackfillCancel": ("POST", "/rustfs/admin/v5/buckets/{bucket}/backfill:cancel"),
    "GetV5BucketsByBucketBackfill": ("GET", "/rustfs/admin/v5/buckets/{bucket}/backfill"),
    "GetV5BucketsByBucketMigration": ("GET", "/rustfs/admin/v5/buckets/{bucket}/migration"),
    "GetV5BucketsByBucketMigrationStatus": ("GET", "/rustfs/admin/v5/buckets/{bucket}/migrationStatus"),
    "DeleteV5BucketsByBucketReplicationTargetsByTarget": (
        "DELETE", "/rustfs/admin/v5/buckets/{bucket}/replicationTargets/{target}",
    ),
    "PostV5BucketsByBucketReplicationRemoveRule": ("POST", "/rustfs/admin/v5/buckets/{bucket}/replication:removeRule"),
    "GetV5BucketsByBucketReplication": ("GET", "/rustfs/admin/v5/buckets/{bucket}/replication"),
    "GetV5BucketsByBucketReplicationTargets": ("GET", "/rustfs/admin/v5/buckets/{bucket}/replicationTargets"),
    "PostV5BucketsByBucketNotificationsRemoveRule": ("POST", "/rustfs/admin/v5/buckets/{bucket}/notifications:removeRule"),
    "PostV5BucketsByBucketNotificationsSaveRule": ("POST", "/rustfs/admin/v5/buckets/{bucket}/notifications:saveRule"),
    "PostV5BucketsByBucketLifecycleRemoveRule": ("POST", "/rustfs/admin/v5/buckets/{bucket}/lifecycle:removeRule"),
    "PostV5BucketsByBucketLifecycleSaveRule": ("POST", "/rustfs/admin/v5/buckets/{bucket}/lifecycle:saveRule"),
    "GetV5BucketsByBucketLifecycle": ("GET", "/rustfs/admin/v5/buckets/{bucket}/lifecycle"),
    "GetV5Tiers": ("GET", "/rustfs/admin/v5/tiers"),
    "GetV5TiersByTierDeletionCheck": ("GET", "/rustfs/admin/v5/tiers/{tier}/deletionCheck"),
    "PatchV5BucketsByBucketSettings": ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/settings"),
    "PostV5BucketsByBucketSettingsClear": ("POST", "/rustfs/admin/v5/buckets/{bucket}/settings:clear"),
    "PatchV5BucketsByBucketQuota": ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/quota"),
    "PostV5BucketsByBucketQuotaClear": ("POST", "/rustfs/admin/v5/buckets/{bucket}/quota:clear"),
    "PostV5AccountBeginMfaChallenge": ("POST", "/rustfs/admin/v5/account:beginMfaChallenge"),
    "PostV5AccessKeysSearch": ("POST", "/rustfs/admin/v5/accessKeys:search"),
    "GetV5AccessKeys": ("GET", "/rustfs/admin/v5/accessKeys"),
    "GetV5AccessKeysByKey": ("GET", "/rustfs/admin/v5/accessKeys/{key}"),
    "GetV5BucketsByBucketNotifications": ("GET", "/rustfs/admin/v5/buckets/{bucket}/notifications"),
    "GetV5Decommissions": ("GET", "/rustfs/admin/v5/decommissions"),
    "GetV5PoolMaintenance": ("GET", "/rustfs/admin/v5/poolMaintenance"),
    "GetV5Pools": ("GET", "/rustfs/admin/v5/pools"),
    "GetV5PoolsByPool": ("GET", "/rustfs/admin/v5/pools/{pool}"),
    "GetV5Rebalance": ("GET", "/rustfs/admin/v5/rebalance"),
    "PostV5BucketsByBucketKvEntriesVerifyRead": ("POST", "/rustfs/admin/v5/buckets/{bucket}/kvEntries:verifyRead"),
    "PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsCheckKeys": ("POST", "/rustfs/admin/v5/vectorBuckets/{vector_bucket}/indexes/{index}/vectors:checkKeys"),
    "PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsQueryByKey": ("POST", "/rustfs/admin/v5/vectorBuckets/{vector_bucket}/indexes/{index}/vectors:queryByKey"),
    "GetV5AccountAdminStatus": ("GET", "/rustfs/admin/v5/account/adminStatus"),
    "GetV5AccountMfa": ("GET", "/rustfs/admin/v5/account/mfa"),
    "GetV5AccountUsage": ("GET", "/rustfs/admin/v5/account/usage"),
    "PostV5AccountCheckPermissions": ("POST", "/rustfs/admin/v5/account:checkPermissions"),
    "GetV5ModuleSwitches": ("GET", "/rustfs/admin/v5/moduleSwitches"),
    "GetV5BucketsByBucketSettings": ("GET", "/rustfs/admin/v5/buckets/{bucket}/settings"),
    "PostV5BucketsByBucketObjectVersionsSearch": ("POST", "/rustfs/admin/v5/buckets/{bucket}/objectVersions:search"),
    "PostV5BucketsByBucketObjectsInspect": ("POST", "/rustfs/admin/v5/buckets/{bucket}/objects:inspect"),
    "GetV5AuditTargets": ("GET", "/rustfs/admin/v5/auditTargets"),
    "GetV5Groups": ("GET", "/rustfs/admin/v5/groups"),
    "PostV5Groups": ("POST", "/rustfs/admin/v5/groups"),
    "PostV5GroupsBatchModifyMembers": ("POST", "/rustfs/admin/v5/groups:batchModifyMembers"),
    "PostV5GroupsByGroupAddMembers": ("POST", "/rustfs/admin/v5/groups/{group}:addMembers"),
    "PostV5GroupsByGroupRemoveMembers": ("POST", "/rustfs/admin/v5/groups/{group}:removeMembers"),
    "PostV5GroupsByGroupEnable": ("POST", "/rustfs/admin/v5/groups/{group}:enable"),
    "PostV5GroupsByGroupDisable": ("POST", "/rustfs/admin/v5/groups/{group}:disable"),
    "GetV5GroupsByGroup": ("GET", "/rustfs/admin/v5/groups/{group}"),
    "GetV5IdentityProviders": ("GET", "/rustfs/admin/v5/identityProviders"),
    "GetV5IdentityProvidersByProvider": ("GET", "/rustfs/admin/v5/identityProviders/{provider}"),
    "GetV5NotificationTargets": ("GET", "/rustfs/admin/v5/notificationTargets"),
    "GetV5Policies": ("GET", "/rustfs/admin/v5/policies"),
    "GetV5PoliciesByPolicy": ("GET", "/rustfs/admin/v5/policies/{policy}"),
    "GetV5ServiceAccounts": ("GET", "/rustfs/admin/v5/serviceAccounts"),
    "GetV5ServiceAccountsByServiceAccount": ("GET", "/rustfs/admin/v5/serviceAccounts/{service_account}"),
    "GetV5TemporaryAccountsByTemporaryAccount": ("GET", "/rustfs/admin/v5/temporaryAccounts/{temporary_account}"),
    "GetV5Users": ("GET", "/rustfs/admin/v5/users"),
    "GetV5UsersByUser": ("GET", "/rustfs/admin/v5/users/{user}"),
    "GetV5UsersByUserMfa": ("GET", "/rustfs/admin/v5/users/{user}/mfa"),
}


def check_route(method, source, fail):
    """Check the mounted row and the runtime specification as well as the inventory record."""
    normalized = " ".join(source.split())
    path = re.search(r'\bpath: "(/rustfs/admin/(?:media/)?v5/[^"]+)", alias: None, query: None,', normalized)
    operation = re.search(r'pub const NAME: &str = "rustfs:(\w+)";', normalized)
    if not path or not operation:
        fail("native authority: v5 requires a named RustFS-only endpoint")
    expected = ROUTES.get(operation[1])
    if expected:
        if expected != (method, path[1]):
            fail("native authority: v5 read disagrees with its method or path")
    elif method != "GET" or (method, path[1]) in ROUTES.values():
        fail("native authority: unsupported v5 read")
    # Only a terminal {name}:action uses a strict parameter with a literal suffix.
    template = re.sub(r"\{([a-z_]+)\}(?!:[A-Za-z0-9]+$)", r"{+\1}", path[1])
    row = 'pub static ROWS: &[ClaimedRow] = &[ClaimedRow { template: "' + template + '", selector: SELECTOR, }];'
    if row not in normalized:
        fail("native authority: v5 requires one canonical route")
    if "{bucket}" in path[1] and not all(part in normalized for part in (
        'pub const BUCKET: BucketParam = BucketParam::Path("bucket");',
        "const BUCKET: Option<BucketParam> = Some(BUCKET);",
        "bucket: Some(BUCKET),",
    )):
        fail("native authority: v5 bucket reads must use the path bucket")
    if operation[1] == "PutMediaV5UploadsByUpload":
        if not all(part in normalized for part in (
            "const REQUEST_BODY: RequestBodyMode = RequestBodyMode::Streaming;",
            "request_body: BodyKind::Buffered,", "type Input = ByteStream;", "admin::streamed(body)",
        )):
            fail("native authority: the upload handler must receive and limit the live body")
    elif operation[1] in {"PostV5TiersByTierVerify", "DeleteV5TiersByTier", "DeleteV5GroupsByGroup", "DeleteV5PoliciesByPolicy", "DeleteV5PluginInstancesByInstance", "DeleteV5UsersByUser", "DeleteV5ServiceAccountsByServiceAccount", "DeleteV5IdentityProvidersByProvider", "DeleteV5AuditTargetsByTarget", "DeleteV5NotificationTargetsByTarget"}:
        if not all(part in normalized for part in (
            "const REQUEST_BODY: RequestBodyMode = RequestBodyMode::Full;",
            "request_body: BodyKind::NotRead,", "type Input = ();", "admin::require_empty(body)",
        )):
            fail("native authority: tier verification and conditional deletion must reject nonempty bodies")
    elif method in ("PATCH", "POST"):
        if not all(part in normalized for part in (
            "const REQUEST_BODY: RequestBodyMode = RequestBodyMode::Full;",
            "request_body: BodyKind::Buffered,", "type Input = Bytes;", "admin::buffered(body)",
        )):
            fail("native authority: v5 JSON operations require the buffered request bytes")
    elif "const REQUEST_BODY: RequestBodyMode = RequestBodyMode::None;" not in normalized or "request_body: BodyKind::NotRead," not in normalized:
        fail("native authority: this v5 operation must not consume a request body")
    spec = "admin::spec(NAME, AUTH, false)"
    if "success_status: 202," in normalized:
        if operation[1] not in {"PostV5BucketsByBucketBackfillStart", "PostV5BucketsByBucketReplicationSaveRule"}:
            fail("native authority: unexpected v5 accepted response")
        spec = "admin::spec_with_status(NAME, AUTH, false, OVERLAY_ROW.success_status)"
    elif "success_status: 200," not in normalized:
        fail("native authority: unexpected v5 success status")
    if f"static SPEC: OperationSpec = {spec};" not in normalized or "caller_secret: false," not in normalized:
        fail("native authority: v5 must bind its response status without requesting a caller secret")


def enabled(op_specs, fail):
    mounted = {module: spec for module, spec in op_specs.items() if re.match(r"[a-z]+_(?:media_)?v5_", module)}
    if mounted and mounted not in (
        INITIAL_READS, RUNTIME_READS, CLUSTER_READS, LISTING_READS, OBJECT_READS, ACCOUNT_READS, DIRECTORY_READS,
        OPERATIONS_READS, SERVICE_ACCOUNT_READS, TEMPORARY_ACCOUNT_READS, ACCESS_KEY_READS, ACCESS_KEY_DIRECTORY_READS, ACCESS_KEY_SEARCH_READS, MFA_CHALLENGE_OPS, QUOTA_OPS, TAGGING_OPS, CORS_OPS, ENCRYPTION_OPS, POLICY_OPS, OBJECT_LOCK_OPS, VERSIONING_OPS, LIFECYCLE_OPS, TIER_DELETION_OPS, LIFECYCLE_RULE_OPS, NOTIFICATION_RULE_OPS, REPLICATION_READ_OPS, REPLICATION_TARGET_DELETE_OPS, MIGRATION_READ_OPS, BACKFILL_CANCEL_OPS, REPLICATION_SAVE_OPS, OPERATION_LIST_OPS, OPERATION_RESULTS_OPS, CANCEL_OPS, IAM_TRANSFER_OPS, CREATE_GROUP_OPS, GROUP_UPDATE_OPS, GROUP_BATCH_OPS, KMS_READ_OPS, MAINTENANCE_READ_OPS, KMS_AND_TLS_READ_OPS, SCANNER_READ_OPS, DIAGNOSTIC_READ_OPS, BUCKET_PROVISION_OPS, BUCKET_ACTION_OPS, OBJECT_WORKFLOW_OPS, BUCKET_OBSERVATION_OPS, RECOVERY_CONTROL_OPS, CONFIGURATION_OPS, WORKFLOW_OPS, MAINTENANCE_OPS, CONTROL_OPS, LIFECYCLE_CONTROL_OPS, RECOVERY_ACTION_OPS, DIRECTORY_AND_SPEED_OPS, SETTINGS_AND_GROUP_OPS, POLICY_AND_CATALOG_OPS, BINDING_PLUGIN_AND_PROFILE_OPS, USER_AND_TARGET_OPS, CONFIGURATION_SECTION_OPS, USER_CREDENTIAL_OPS, BATCH_JOB_OPS, ACCOUNT_AND_KEY_OPS, SERVICE_ACCOUNT_AND_KMS_OPS, IDENTITY_AND_RECOVERY_OPS, CONFIGURATION_AND_EXECUTION_OPS, OPS,
    ):
        fail("native authority: unsupported v5 operations or authorization requirements")
    return frozenset(mounted)


def auth_read_branch(mounted, *, check_target=False):
    reads = " | ".join(f"ops::{module}::NAME" for module in ["get_v3_storage_units", *sorted(mounted)])
    check = "return check_native_target(request, &head.method, head.uri.path());" if check_target else "permission(request)?; return Ok(());"
    return re.escape(f"if matches!( request.operation, {reads} ) {{ {check} }}") + r"\s*"


def service_permissions(body, mounted, admin_actions, fail):
    """Check all mounted service operations, including those with handler-level authorization."""
    variants = {
        "admin:AddUserToGroup": "AddUserToGroupAdminAction",
        "admin:ConsoleLog": "ConsoleLogAdminAction",
        "admin:Decommission": "DecommissionAdminAction",
        "admin:DisableGroup": "DisableGroupAdminAction",
        "admin:EnableGroup": "EnableGroupAdminAction",
        "admin:ExportIAM": "ExportIAMAction",
        "admin:GetBucketTarget": "GetBucketTargetAction",
        "admin:GetGroup": "GetGroupAdminAction",
        "admin:GetMetrics": "GetMetricsAction",
        "admin:GetPolicy": "GetPolicyAdminAction",
        "admin:GetReplicationMetrics": "GetReplicationMetricsAction",
        "admin:GetUser": "GetUserAdminAction",
        "admin:Heal": "HealAdminAction",
        "admin:ImportIAM": "ImportIAMAction",
        "admin:ListGroups": "ListGroupsAdminAction",
        "admin:ListUserPolicies": "ListUserPoliciesAdminAction",
        "admin:ListServiceAccounts": "ListServiceAccountsAdminAction",
        "admin:ListTemporaryAccounts": "ListTemporaryAccountsAdminAction",
        "admin:ListTier": "ListTierAction",
        "admin:ListUsers": "ListUsersAdminAction",
        "admin:OBDInfo": "HealthInfoAdminAction",
        "admin:Profiling": "ProfilingAdminAction",
        "admin:Rebalance": "RebalanceAdminAction",
        "admin:ReplicationDiff": "ReplicationDiff",
        "admin:RemoveUserFromGroup": "RemoveUserFromGroupAdminAction",
        "admin:ServerInfo": "ServerInfoAdminAction",
        "admin:ServerTrace": "TraceAdminAction",
        **CONTROL_VARIANTS,
        "admin:SetBucketQuota": "SetBucketQuotaAdminAction",
        "admin:SetTier": "SetTierAction",
        "admin:SiteReplicationAdd": "SiteReplicationAddAction",
        "admin:SiteReplicationInfo": "SiteReplicationInfoAction",
        "admin:SiteReplicationOperation": "SiteReplicationOperationAction",
        "admin:SiteReplicationRemove": "SiteReplicationRemoveAction",
        "admin:SiteReplicationResync": "SiteReplicationResyncAction",
        "admin:StorageInfo": "StorageInfoAdminAction",
        "admin:TLSCertificateStatus": "TLSCertificateStatusAdminAction",
    }
    prefix = re.escape("let v5_service = match request.operation { ")
    # The older transfer methods authorized IAM only. Check them against their
    # original action until the host installs the complete purpose-aware set.
    supported = RECOVERY_CONTROL_OPS if set(mounted) <= RECOVERY_CONTROL_OPS.keys() else OPS
    for module, (_, actions, shape, caller) in sorted(supported.items()):
        if module not in mounted or shape != "Service" or caller:
            continue
        required = "None"
        if module not in CONTEXTUAL_WRITES and len(actions) == 1 and actions[0].startswith("admin:"):
            variant = variants[actions[0]]
            if not admin_actions or admin_actions.get(variant) != actions[0]:
                fail(f"native authority: {module} disagrees with {variant}")
            required = f"Some(AdminAction::{variant})"
        value = r"Some\(\(\s*" + re.escape(f"ops::{module}::AUTH, {required}") + r",?\s*\)\)"
        prefix += re.escape(f"ops::{module}::NAME => ") + rf"(?:{value},|\{{ {value} \}},?) "
    prefix += re.escape(" ".join("""
        _ => None,
        };
        if let Some((auth, required)) = v5_service {
            if !auth.actions().contains(&request.action) || request.resource != ResourceShape::Service
                || request.subject.is_some() || request.bucket.is_some() || request.route_bucket.is_some()
                || request.key.is_some() || request.route_key.is_some() || request.version_id.is_some()
                || request.copy_source_identity.is_some()
            { return Err(s3_error!(AccessDenied, "unexpected v5 service read authorization requirement")); }
            return match required {
                Some(admin) => {
                    let action = Action::AdminAction(admin);
                    if request.action != <&str>::from(&action) {
                        return Err(s3_error!(AccessDenied, "unexpected v5 service action"));
                    }
                    Ok(Permission::Admin { action, bucket: None })
                }
                None => Ok(Permission::SectionRead),
            };
        }
    """.split()))
    match = re.match(prefix + " ", body)
    if not match:
        fail("native authority: missing or unsupported v5 service permission")
    return body[match.end():]


def caller_permissions_prefix(body, mounted, legacy_mfa, fail):
    operations = [*legacy_mfa, *(module for module, (_, _, _, caller) in OPS.items() if caller and module in mounted)]
    arms = []
    for module in operations:
        pattern = f"ops::{module}::NAME => "
        value = f"Some(ops::{module}::AUTH.action)"
        # rustfmt wraps long match arms in a block without a trailing comma.
        block = pattern + "{ " + value + " }"
        arms.append(block if block in body else pattern + value + ",")
    binding = "caller_action" if legacy_mfa else "v5_caller"
    denial = "admin operation requires the caller subject" if legacy_mfa else "v5 service reads require the caller subject"
    prefix = f"let {binding} = match request.operation {{ {' '.join(arms)} _ => None, }}; " + " ".join("""
        if let Some(action) = $binding {
            if request.action == action && request.resource == ResourceShape::Service
                && matches!(request.subject, Some(Subject::Caller))
                && request.bucket.is_none() && request.route_bucket.is_none()
                && request.key.is_none() && request.route_key.is_none() && request.version_id.is_none()
                && request.copy_source_identity.is_none()
            { return Ok(Permission::Caller); }
            return Err(s3_error!(AccessDenied, "$denial"));
        }
    """.replace("$binding", binding).replace("$denial", denial).split())
    if not body.startswith(prefix + " "):
        fail("native authority: missing or unsupported caller permission")
    return body[len(prefix):].lstrip()


def permissions_prefix(body, mounted, admin_actions, fail):
    # Earlier hosts registered the two runtime reads through the general admin permission match.
    covered = mounted.difference(SERVER_READS)
    if "get_v5_cluster_snapshot" in mounted:
        body = service_permissions(body, mounted, admin_actions, fail)
        covered = mounted
    if "get_v5_buckets_by_bucket_quota_stats" in mounted:
        bucket_match = re.escape("let v5_bucket = match request.operation { ")
        for module in sorted(mounted):
            if OPS[module][2] != "Bucket":
                continue
            value = re.escape(f"Some(ops::{module}::AUTH)")
            bucket_match += re.escape(f"ops::{module}::NAME => ") + rf"(?:{value},|\{{ {value} \}},?) "
        match = re.match(bucket_match + re.escape("_ => None, }; "), body)
        if not match:
            fail("native authority: missing or unsupported v5 bucket operation")
        body = body[match.end():]
        prefix = "if let Some(auth) = v5_bucket { if auth.actions().contains(&request.action)"
        permission, error = "BucketRead", "unexpected v5 bucket read authorization requirement"
    else:
        prefix = "if request.operation == ops::get_v5_buckets_by_bucket_quota::NAME {"
        prefix += " if request.action == ops::get_v5_buckets_by_bucket_quota::AUTH.action"
        permission, error = "BucketQuotaRead", "unexpected quota read authorization requirement"
    prefix += " " + " ".join("""
        && request.resource == ResourceShape::Bucket
        && request.bucket.is_some() && request.route_bucket == request.bucket
        && request.subject.is_none() && request.key.is_none() && request.route_key.is_none()
        && request.version_id.is_none() && request.copy_source_identity.is_none()
    """.split())
    prefix += f' {{ return Ok(Permission::{permission}); }} return Err(s3_error!(AccessDenied, "{error}")); }}'
    if not body.startswith(prefix + " "):
        fail("native authority: missing or unsupported v5 bucket permission")
    return body[len(prefix):].lstrip(), covered
