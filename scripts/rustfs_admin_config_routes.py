# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Reviewed v5 writes plus the methods that reauthorize uploads, artifacts and receipts."""

CONTROL_VARIANTS = {
    "admin:TLSCertificatePublish": "TLSCertificatePublishAdminAction",
    "admin:SubmitPluginJob": "SubmitPluginJobAction",
    "admin:ListPluginRuns": "ListPluginRunsAction",
    "admin:GetPluginRun": "GetPluginRunAction",
    "admin:CancelPluginRun": "CancelPluginRunAction",
    "admin:ReplayPluginRun": "ReplayPluginRunAction",
    "admin:RemoveServiceAccount": "RemoveServiceAccountAdminAction",
    "admin:CreatePluginDelegation": "CreatePluginDelegationAction",
    "admin:GetPluginDelegation": "GetPluginDelegationAction",
    "admin:IssuePluginAttempt": "IssuePluginAttemptAction",
    "admin:RevokePluginDelegation": "RevokePluginDelegationAction",
    "admin:CreateServiceAccount": "CreateServiceAccountAdminAction",
    "admin:InspectData": "InspectDataAction",
    "admin:AttachUserOrGroupPolicy": "AttachPolicyAdminAction",
    "admin:SetBucketTarget": "SetBucketTargetAction",
    "admin:ConfigUpdate": "ConfigUpdateAdminAction",
    "admin:CancelBatchJob": "CancelBatchJobAction",
    "admin:DescribeBatchJob": "DescribeBatchJobAction",
    "admin:ListBatchJobs": "ListBatchJobsAction",
    "admin:StartBatchJob": "StartBatchJobAction",
    "admin:CreatePolicy": "CreatePolicyAdminAction",
    "admin:CreateUser": "CreateUserAdminAction",
    "admin:DeletePolicy": "DeletePolicyAdminAction",
    "admin:DeleteUser": "DeleteUserAdminAction",
    "admin:DisableUser": "DisableUserAdminAction",
    "admin:EnableUser": "EnableUserAdminAction",
    "admin:ForceUnlock": "ForceUnlockAdminAction",
    "admin:ServiceFreeze": "ServiceFreezeAdminAction",
    "admin:ServiceRestart": "ServiceRestartAdminAction",
    "admin:ServiceStop": "ServiceStopAdminAction",
    "admin:TopLocksInfo": "TopLocksAdminAction",
}

CONTEXTUAL_WRITES = {
    "post_v5_service_accounts_batch_delete",
    "patch_v5_service_accounts_by_service_account",
    "post_v5_service_accounts_by_service_account_rotate_secret",
    "delete_v5_service_accounts_by_service_account",
    "post_v5_bucket_metadata_exports", "post_v5_bucket_metadata_imports",
    "post_v5_replication_diffs", "post_v5_legacy_replica_metadata_repair",
}
_CLAIMS = {
    "post_v5_bucket_metadata_exports": (
        "PostV5BucketMetadataExports", "POST", "bucketMetadataExports",
        "Service", ("admin:ExportBucketMetadata",),
    ),
    "post_v5_bucket_metadata_imports": (
        "PostV5BucketMetadataImports", "POST", "bucketMetadataImports",
        "Service", ("admin:ImportBucketMetadata",),
    ),
    "post_v5_buckets_by_bucket_replication_targets": (
        "PostV5BucketsByBucketReplicationTargets", "POST", "buckets/{bucket}/replicationTargets",
        "Bucket", ("admin:SetBucketTarget",),
    ),
    "patch_v5_buckets_by_bucket_replication_targets_by_target": (
        "PatchV5BucketsByBucketReplicationTargetsByTarget", "PATCH", "buckets/{bucket}/replicationTargets/{target}",
        "Bucket", ("admin:SetBucketTarget",),
    ),
    "post_v5_site_resyncs": (
        "PostV5SiteResyncs", "POST", "siteResyncs",
        "Service", ("admin:SiteReplicationResync",),
    ),
    "post_v5_site_resyncs_by_resync_cancel": (
        "PostV5SiteResyncsByResyncCancel", "POST", "siteResyncs/{resync}:cancel",
        "Service", ("admin:SiteReplicationResync",),
    ),
    "patch_v5_site_replication": (
        "PatchV5SiteReplication", "PATCH", "siteReplication",
        "Service", ("admin:SiteReplicationAdd",),
    ),
    "post_v5_site_replication_edit_state": (
        "PostV5SiteReplicationEditState", "POST", "siteReplication:editState",
        "Service", ("admin:SiteReplicationOperation",),
    ),
    "post_v5_site_replication_rotate_service_account": (
        "PostV5SiteReplicationRotateServiceAccount", "POST", "siteReplication:rotateServiceAccount",
        "Service", ("admin:SiteReplicationOperation",),
    ),
    "patch_v5_replication_sites_by_site": (
        "PatchV5ReplicationSitesBySite", "PATCH", "replicationSites/{site}",
        "Service", ("admin:SiteReplicationAdd",),
    ),
    "post_v5_replication_diffs": (
        "PostV5ReplicationDiffs", "POST", "replicationDiffs",
        "Service", ("admin:ReplicationDiff",),
    ),
    "post_v5_legacy_replica_metadata_repair": (
        "PostV5LegacyReplicaMetadataRepair", "POST", "legacyReplicaMetadata:repair",
        "Service", ("admin:RepairReplicationMetadata",),
    ),
    "post_v5_buckets_by_bucket_repair_replica_metadata": (
        "PostV5BucketsByBucketRepairReplicaMetadata", "POST", "buckets/{bucket}:repairReplicaMetadata",
        "Bucket", ("admin:RepairReplicationMetadata", "s3:ReplicateTags", "s3:ReplicateObject"),
    ),
    "post_v5_buckets_by_bucket_repair_replica_tags": (
        "PostV5BucketsByBucketRepairReplicaTags", "POST", "buckets/{bucket}:repairReplicaTags",
        "Bucket", ("s3:ReplicateTags",),
    ),
    "post_v5_tiers": (
        "PostV5Tiers", "POST", "tiers",
        "Service", ("admin:SetTier",),
    ),
    "patch_v5_tiers_by_tier": (
        "PatchV5TiersByTier", "PATCH", "tiers/{tier}",
        "Service", ("admin:SetTier",),
    ),
    "delete_v5_tiers_by_tier": (
        "DeleteV5TiersByTier", "DELETE", "tiers/{tier}",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_tiers_clear": (
        "PostV5TiersClear", "POST", "tiers:clear",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_tiers_by_tier_retry_cleanup": (
        "PostV5TiersByTierRetryCleanup", "POST", "tiers/{tier}:retryCleanup",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_tiers_by_tier_mutations_by_mutation_cancel": (
        "PostV5TiersByTierMutationsByMutationCancel", "POST", "tiers/{tier}/mutations/{mutation}:cancel",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_recovery_records_by_record_export": (
        "PostV5RecoveryRecordsByRecordExport", "POST", "recoveryRecords/{record}:export",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_transition_jobs": (
        "PostV5TransitionJobs", "POST", "transitionJobs",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_transition_jobs_by_job_cancel": (
        "PostV5TransitionJobsByJobCancel", "POST", "transitionJobs/{job}:cancel",
        "Service", ("admin:SetTier",),
    ),
}
_WORKFLOWS = {
    "post_v5_site_replication_repair": (
        "PostV5SiteReplicationRepair", "POST", "siteReplication:repair",
        "Service", ("admin:SiteReplicationOperation",),
    ),
    "post_v5_site_replication_add_sites": (
        "PostV5SiteReplicationAddSites", "POST", "siteReplication:addSites",
        "Service", ("admin:SiteReplicationAdd",),
    ),
    "post_v5_site_replication_remove_sites": (
        "PostV5SiteReplicationRemoveSites", "POST", "siteReplication:removeSites",
        "Service", ("admin:SiteReplicationRemove",),
    ),
    "post_v5_transition_transactions_by_transaction_reconcile": (
        "PostV5TransitionTransactionsByTransactionReconcile", "POST", "transitionTransactions/{transaction}:reconcile",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_transition_state_reconcile": (
        "PostV5TransitionStateReconcile", "POST", "transitionState:reconcile",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_recovery_records_by_record_abandon_remote_cleanup": (
        "PostV5RecoveryRecordsByRecordAbandonRemoteCleanup", "POST", "recoveryRecords/{record}:abandonRemoteCleanup",
        "Service", ("admin:SetTier",),
    ),
    "post_v5_recovery_records_by_record_retry_transition": (
        "PostV5RecoveryRecordsByRecordRetryTransition", "POST", "recoveryRecords/{record}:retryTransition",
        "Service", ("admin:SetTier",),
    ),
}
_MAINTENANCE = {
    "post_v5_pools_check_config": (
        "PostV5PoolsCheckConfig", "POST", "pools:checkConfig",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_pools_enter_maintenance": (
        "PostV5PoolsEnterMaintenance", "POST", "pools:enterMaintenance",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_pools_exit_maintenance": (
        "PostV5PoolsExitMaintenance", "POST", "pools:exitMaintenance",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_pools_preflight_reload": (
        "PostV5PoolsPreflightReload", "POST", "pools:preflightReload",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_heal_jobs": (
        "PostV5HealJobs", "POST", "healJobs",
        "Service", ("admin:Heal",),
    ),
    "get_v5_heal_jobs_by_job": (
        "GetV5HealJobsByJob", "GET", "healJobs/{job}",
        "Service", ("admin:Heal",),
    ),
    "post_v5_heal_jobs_by_job_cancel": (
        "PostV5HealJobsByJobCancel", "POST", "healJobs/{job}:cancel",
        "Service", ("admin:Heal",),
    ),
    "get_v5_delete_residues": (
        "GetV5DeleteResidues", "GET", "deleteResidues",
        "Service", ("admin:Heal",),
    ),
    "get_v5_delete_residues_by_residue": (
        "GetV5DeleteResiduesByResidue", "GET", "deleteResidues/{residue}",
        "Service", ("admin:Heal",),
    ),
    "post_v5_delete_residues_by_residue_discard": (
        "PostV5DeleteResiduesByResidueDiscard", "POST", "deleteResidues/{residue}:discard",
        "Service", ("admin:Heal",),
    ),
    "get_v5_log_entries": (
        "GetV5LogEntries", "GET", "logEntries",
        "Service", ("admin:ConsoleLog",),
    ),
    "get_v5_trace_entries": (
        "GetV5TraceEntries", "GET", "traceEntries",
        "Service", ("admin:ServerTrace",),
    ),
    "get_v5_metric_samples": (
        "GetV5MetricSamples", "GET", "metricSamples",
        "Service", ("admin:GetMetrics",),
    ),
}
_CONTROLS = {
    "post_v5_pools_reload": (
        "PostV5PoolsReload", "POST", "pools:reload",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_nodes_by_node_restart": (
        "PostV5NodesByNodeRestart", "POST", "nodes/{node}:restart",
        "Service", ("admin:ServiceRestart",),
    ),
    "post_v5_nodes_by_node_stop": (
        "PostV5NodesByNodeStop", "POST", "nodes/{node}:stop",
        "Service", ("admin:ServiceStop",),
    ),
    "post_v5_scanner_reset_cycle": (
        "PostV5ScannerResetCycle", "POST", "scanner:resetCycle",
        "Service", ("admin:ConfigUpdate",),
    ),
    "post_v5_scanner_reset_usage": (
        "PostV5ScannerResetUsage", "POST", "scanner:resetUsage",
        "Service", ("admin:ConfigUpdate",),
    ),
}
_LIFECYCLE = {
    "post_v5_decommissions": (
        "PostV5Decommissions", "POST", "decommissions",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_decommissions_by_decommission_cancel": (
        "PostV5DecommissionsByDecommissionCancel", "POST", "decommissions/{decommission}:cancel",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_decommissions_by_decommission_clear": (
        "PostV5DecommissionsByDecommissionClear", "POST", "decommissions/{decommission}:clear",
        "Service", ("admin:Decommission",),
    ),
    "post_v5_cluster_start_rebalance": (
        "PostV5ClusterStartRebalance", "POST", "cluster:startRebalance",
        "Service", ("admin:Rebalance",),
    ),
    "post_v5_diagnostic_reports": (
        "PostV5DiagnosticReports", "POST", "diagnosticReports",
        "Service", ("admin:OBDInfo",),
    ),
}
_RECOVERY_ACTIONS = {
    "get_v5_heal_responsibilities": (
        "GetV5HealResponsibilities", "GET", "healResponsibilities",
        "Service", ("admin:Heal",),
    ),
    "get_v5_nodes_by_node_heal_responsibilities": (
        "GetV5NodesByNodeHealResponsibilities", "GET", "nodes/{node}/healResponsibilities",
        "Service", ("admin:Heal",),
    ),
    "get_v5_nodes_by_node_heal_responsibilities_by_responsibility": (
        "GetV5NodesByNodeHealResponsibilitiesByResponsibility", "GET", "nodes/{node}/healResponsibilities/{responsibility}",
        "Service", ("admin:Heal",),
    ),
    "get_v5_locks": (
        "GetV5Locks", "GET", "locks",
        "Service", ("admin:TopLocksInfo",),
    ),
    "post_v5_locks_by_lock_force_unlock": (
        "PostV5LocksByLockForceUnlock", "POST", "locks/{lock}:forceUnlock",
        "Service", ("admin:ForceUnlock",),
    ),
    "post_v5_heal_responsibilities_by_responsibility_refresh": (
        "PostV5HealResponsibilitiesByResponsibilityRefresh", "POST", "healResponsibilities/{responsibility}:refresh",
        "Service", ("admin:Heal",),
    ),
    "post_v5_heal_responsibilities_by_responsibility_recheck": (
        "PostV5HealResponsibilitiesByResponsibilityRecheck", "POST", "healResponsibilities/{responsibility}:recheck",
        "Service", ("admin:Heal",),
    ),
    "post_v5_heal_responsibilities_by_responsibility_accept_unverified_risk": (
        "PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk", "POST", "healResponsibilities/{responsibility}:acceptUnverifiedRisk",
        "Service", ("admin:Heal",),
    ),
    "post_v5_nodes_by_node_heal_responsibilities_by_responsibility_refresh": (
        "PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh", "POST", "nodes/{node}/healResponsibilities/{responsibility}:refresh",
        "Service", ("admin:Heal",),
    ),
    "post_v5_nodes_by_node_heal_responsibilities_by_responsibility_recheck": (
        "PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck", "POST", "nodes/{node}/healResponsibilities/{responsibility}:recheck",
        "Service", ("admin:Heal",),
    ),
    "post_v5_nodes_by_node_heal_responsibilities_by_responsibility_accept_unverified_risk": (
        "PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk", "POST", "nodes/{node}/healResponsibilities/{responsibility}:acceptUnverifiedRisk",
        "Service", ("admin:Heal",),
    ),
    "post_v5_kms_keys": (
        "PostV5KmsKeys", "POST", "kmsKeys",
        "Service", ("kms:Configure",),
    ),
    "patch_v5_kms_config": (
        "PatchV5KmsConfig", "PATCH", "kms/config",
        "Service", ("kms:Configure",),
    ),
    "post_v5_nodes_by_node_freeze": (
        "PostV5NodesByNodeFreeze", "POST", "nodes/{node}:freeze",
        "Service", ("admin:ServiceFreeze",),
    ),
    "post_v5_nodes_by_node_unfreeze": (
        "PostV5NodesByNodeUnfreeze", "POST", "nodes/{node}:unfreeze",
        "Service", ("admin:ServiceFreeze",),
    ),
    "post_v5_object_data_cache_flush": (
        "PostV5ObjectDataCacheFlush", "POST", "objectDataCache:flush",
        "Service", ("admin:ConfigUpdate",),
    ),
}
_DIRECTORY_AND_SPEED = {
    "post_v5_speed_tests": (
        "PostV5SpeedTests", "POST", "speedTests",
        "Service", ("admin:OBDInfo",),
    ),
    "get_v5_notification_targets_by_target_subscriptions": (
        "GetV5NotificationTargetsByTargetSubscriptions", "GET", "notificationTargets/{target}/subscriptions",
        "Service", ("admin:GetBucketTarget",),
    ),
    "post_v5_policy_bindings_search": (
        "PostV5PolicyBindingsSearch", "POST", "policyBindings:search",
        "Service", ("admin:ListGroups", "admin:ListUsers", "admin:ListUserPolicies"),
    ),
}
_SETTINGS_AND_GROUP_DELETION = {
    "delete_v5_groups_by_group": (
        "DeleteV5GroupsByGroup", "DELETE", "groups/{group}",
        "Service", ("admin:RemoveUserFromGroup",),
    ),
    "patch_v5_storage_units": (
        "PatchV5StorageUnits", "PATCH", "storageUnits",
        "Service", ("admin:ConfigUpdate",),
    ),
    "patch_v5_module_switches": (
        "PatchV5ModuleSwitches", "PATCH", "moduleSwitches",
        "Service", ("admin:ConfigUpdate",),
    ),
}
_POLICIES_AND_CATALOGS = {
    "post_v5_policies": (
        "PostV5Policies", "POST", "policies",
        "Service", ("admin:CreatePolicy",),
    ),
    "patch_v5_policies_by_policy": (
        "PatchV5PoliciesByPolicy", "PATCH", "policies/{policy}",
        "Service", ("admin:CreatePolicy",),
    ),
    "delete_v5_policies_by_policy": (
        "DeleteV5PoliciesByPolicy", "DELETE", "policies/{policy}",
        "Service", ("admin:DeletePolicy",),
    ),
    "get_v5_extensions": (
        "GetV5Extensions", "GET", "extensions",
        "Service", ("admin:ServerInfo",),
    ),
    "get_v5_extension_instances": (
        "GetV5ExtensionInstances", "GET", "extensionInstances",
        "Service", ("admin:GetBucketTarget",),
    ),
    "get_v5_plugins": (
        "GetV5Plugins", "GET", "plugins",
        "Service", ("admin:ServerInfo",),
    ),
    "get_v5_plugin_instances": (
        "GetV5PluginInstances", "GET", "pluginInstances",
        "Service", ("admin:GetBucketTarget",),
    ),
    "get_v5_plugin_instances_by_instance": (
        "GetV5PluginInstancesByInstance", "GET", "pluginInstances/{instance}",
        "Service", ("admin:GetBucketTarget",),
    ),
    "get_v5_kms_keys": (
        "GetV5KmsKeys", "GET", "kmsKeys",
        "Service", ("kms:ListKeys",),
    ),
    "get_v5_kms_keys_by_key": (
        "GetV5KmsKeysByKey", "GET", "kmsKeys/{key}",
        "Service", ("kms:DescribeKey",),
    ),
}
_BINDINGS_PLUGINS_AND_PROFILES = {
    "post_v5_policy_bindings_attach": (
        "PostV5PolicyBindingsAttach", "POST", "policyBindings:attach",
        "Service", ("admin:AttachUserOrGroupPolicy",),
    ),
    "post_v5_policy_bindings_detach": (
        "PostV5PolicyBindingsDetach", "POST", "policyBindings:detach",
        "Service", ("admin:AttachUserOrGroupPolicy",),
    ),
    "post_v5_policy_bindings_replace": (
        "PostV5PolicyBindingsReplace", "POST", "policyBindings:replace",
        "Service", ("admin:AttachUserOrGroupPolicy",),
    ),
    "post_v5_plugin_instances": (
        "PostV5PluginInstances", "POST", "pluginInstances",
        "Service", ("admin:SetBucketTarget",),
    ),
    "patch_v5_plugin_instances_by_instance": (
        "PatchV5PluginInstancesByInstance", "PATCH", "pluginInstances/{instance}",
        "Service", ("admin:SetBucketTarget",),
    ),
    "delete_v5_plugin_instances_by_instance": (
        "DeleteV5PluginInstancesByInstance", "DELETE", "pluginInstances/{instance}",
        "Service", ("admin:SetBucketTarget",),
    ),
    "post_v5_profiles": (
        "PostV5Profiles", "POST", "profiles",
        "Service", ("admin:Profiling",),
    ),
    "post_v5_profiles_by_profile_stop": (
        "PostV5ProfilesByProfileStop", "POST", "profiles/{profile}:stop",
        "Service", ("admin:Profiling",),
    ),
}
_USER_AND_TARGET_MUTATIONS = {
    "post_v5_audit_targets": (
        "PostV5AuditTargets", "POST", "auditTargets",
        "Service", ("admin:SetBucketTarget",),
    ),
    "patch_v5_audit_targets_by_target": (
        "PatchV5AuditTargetsByTarget", "PATCH", "auditTargets/{target}",
        "Service", ("admin:SetBucketTarget",),
    ),
    "delete_v5_audit_targets_by_target": (
        "DeleteV5AuditTargetsByTarget", "DELETE", "auditTargets/{target}",
        "Service", ("admin:SetBucketTarget",),
    ),
    "post_v5_notification_targets": (
        "PostV5NotificationTargets", "POST", "notificationTargets",
        "Service", ("admin:SetBucketTarget",),
    ),
    "patch_v5_notification_targets_by_target": (
        "PatchV5NotificationTargetsByTarget", "PATCH", "notificationTargets/{target}",
        "Service", ("admin:SetBucketTarget",),
    ),
    "delete_v5_notification_targets_by_target": (
        "DeleteV5NotificationTargetsByTarget", "DELETE", "notificationTargets/{target}",
        "Service", ("admin:SetBucketTarget",),
    ),
    "post_v5_users_by_user_enable": (
        "PostV5UsersByUserEnable", "POST", "users/{user}:enable",
        "Service", ("admin:EnableUser",),
    ),
    "post_v5_users_by_user_disable": (
        "PostV5UsersByUserDisable", "POST", "users/{user}:disable",
        "Service", ("admin:DisableUser",),
    ),
    "delete_v5_users_by_user": (
        "DeleteV5UsersByUser", "DELETE", "users/{user}",
        "Service", ("admin:DeleteUser",),
    ),
}
_CONFIGURATION_SECTIONS = {
    "get_v5_config_sections_by_section": (
        "GetV5ConfigSectionsBySection", "GET", "configSections/{section}",
        "Service", ("admin:ConfigUpdate",),
    ),
    "get_v5_config_schemas_by_schema": (
        "GetV5ConfigSchemasBySchema", "GET", "configSchemas/{schema}",
        "Service", ("admin:ConfigUpdate",),
    ),
    "get_v5_config_revisions": (
        "GetV5ConfigRevisions", "GET", "configRevisions",
        "Service", ("admin:ConfigUpdate",),
    ),
    "patch_v5_config_sections_by_section": (
        "PatchV5ConfigSectionsBySection", "PATCH", "configSections/{section}",
        "Service", ("admin:ConfigUpdate",),
    ),
    "post_v5_config_sections_by_section_reset": (
        "PostV5ConfigSectionsBySectionReset", "POST", "configSections/{section}:reset",
        "Service", ("admin:ConfigUpdate",),
    ),
}
_USER_CREDENTIALS = {
    "post_v5_users": (
        "PostV5Users", "POST", "users",
        "Service", ("admin:CreateUser",),
    ),
    "post_v5_users_by_user_reset_secret": (
        "PostV5UsersByUserResetSecret", "POST", "users/{user}:resetSecret",
        "Service", ("admin:CreateUser",),
    ),
}
_BATCH_JOBS = {
    "get_v5_batch_jobs": (
        "GetV5BatchJobs", "GET", "batchJobs",
        "Service", ("admin:ListBatchJobs",),
    ),
    "get_v5_batch_jobs_by_job": (
        "GetV5BatchJobsByJob", "GET", "batchJobs/{job}",
        "Service", ("admin:DescribeBatchJob",),
    ),
    "get_v5_batch_jobs_by_job_status": (
        "GetV5BatchJobsByJobStatus", "GET", "batchJobs/{job}/status",
        "Service", ("admin:DescribeBatchJob",),
    ),
    "post_v5_batch_jobs": (
        "PostV5BatchJobs", "POST", "batchJobs",
        "Service", ("admin:StartBatchJob",),
    ),
    "post_v5_batch_jobs_by_job_cancel": (
        "PostV5BatchJobsByJobCancel", "POST", "batchJobs/{job}:cancel",
        "Service", ("admin:CancelBatchJob",),
    ),
}
_SELF_SERVICE = {
    "post_v5_account_change_password": (
        "PostV5AccountChangePassword", "POST", "account:changePassword",
        "Service", ("rustfs:ChangeAccountPasswordV5",),
    ),
    "post_v5_account_mfa_enroll": (
        "PostV5AccountMfaEnroll", "POST", "account/mfa:enroll",
        "Service", ("rustfs:EnrollAccountMfaV5",),
    ),
    "post_v5_account_mfa_activate": (
        "PostV5AccountMfaActivate", "POST", "account/mfa:activate",
        "Service", ("rustfs:ActivateAccountMfaV5",),
    ),
    "post_v5_account_mfa_disable": (
        "PostV5AccountMfaDisable", "POST", "account/mfa:disable",
        "Service", ("rustfs:DisableAccountMfaV5",),
    ),
    "post_v5_account_mfa_regenerate_recovery_codes": (
        "PostV5AccountMfaRegenerateRecoveryCodes", "POST", "account/mfa:regenerateRecoveryCodes",
        "Service", ("rustfs:RegenerateMfaRecoveryCodesV5",),
    ),
}
_KEY_AND_MFA_ADMIN = {
    "post_v5_users_by_user_reset_mfa": (
        "PostV5UsersByUserResetMfa", "POST", "users/{user}:resetMfa",
        "Service", ("admin:EnableUser",),
    ),
    "patch_v5_kms_keys_by_key": (
        "PatchV5KmsKeysByKey", "PATCH", "kmsKeys/{key}",
        "Service", ("kms:UpdateKeyDescription",),
    ),
    "post_v5_kms_keys_by_key_add_tags": (
        "PostV5KmsKeysByKeyAddTags", "POST", "kmsKeys/{key}:addTags",
        "Service", ("kms:TagResource",),
    ),
    "post_v5_kms_keys_by_key_remove_tags": (
        "PostV5KmsKeysByKeyRemoveTags", "POST", "kmsKeys/{key}:removeTags",
        "Service", ("kms:UntagResource",),
    ),
    "post_v5_kms_keys_by_key_enable": (
        "PostV5KmsKeysByKeyEnable", "POST", "kmsKeys/{key}:enable",
        "Service", ("kms:EnableKey",),
    ),
    "post_v5_kms_keys_by_key_disable": (
        "PostV5KmsKeysByKeyDisable", "POST", "kmsKeys/{key}:disable",
        "Service", ("kms:DisableKey",),
    ),
    "post_v5_kms_keys_by_key_schedule_deletion": (
        "PostV5KmsKeysByKeyScheduleDeletion", "POST", "kmsKeys/{key}:scheduleDeletion",
        "Service", ("kms:DeleteKey",),
    ),
    "post_v5_kms_keys_by_key_cancel_deletion": (
        "PostV5KmsKeysByKeyCancelDeletion", "POST", "kmsKeys/{key}:cancelDeletion",
        "Service", ("kms:DeleteKey",),
    ),
    "post_v5_kms_keys_by_key_rotate": (
        "PostV5KmsKeysByKeyRotate", "POST", "kmsKeys/{key}:rotate",
        "Service", ("kms:RotateKey",),
    ),
}
_SERVICE_ACCOUNT_AND_KMS = {
    "get_v5_gateway_key_inventory": (
        "GetV5GatewayKeyInventory", "GET", "gatewayKeyInventory",
        "Service", ("admin:InspectData",),
    ),
    "post_v5_service_accounts": (
        "PostV5ServiceAccounts", "POST", "serviceAccounts",
        "Service", ("admin:CreateServiceAccount",),
    ),
    "post_v5_service_accounts_issue": (
        "PostV5ServiceAccountsIssue", "POST", "serviceAccounts:issue",
        "Service", ("admin:CreateServiceAccount",),
    ),
    "patch_v5_service_accounts_by_service_account": (
        "PatchV5ServiceAccountsByServiceAccount", "PATCH", "serviceAccounts/{service_account}",
        "Service", ("admin:UpdateServiceAccount",),
    ),
    "post_v5_service_accounts_by_service_account_rotate_secret": (
        "PostV5ServiceAccountsByServiceAccountRotateSecret", "POST", "serviceAccounts/{service_account}:rotateSecret",
        "Service", ("admin:UpdateServiceAccount",),
    ),
    "delete_v5_service_accounts_by_service_account": (
        "DeleteV5ServiceAccountsByServiceAccount", "DELETE", "serviceAccounts/{service_account}",
        "Service", ("admin:RemoveServiceAccount",),
    ),
    "post_v5_kms_start": (
        "PostV5KmsStart", "POST", "kms:start",
        "Service", ("kms:ServiceControl",),
    ),
    "post_v5_kms_stop": (
        "PostV5KmsStop", "POST", "kms:stop",
        "Service", ("kms:ServiceControl",),
    ),
    "post_v5_kms_reload": (
        "PostV5KmsReload", "POST", "kms:reload",
        "Service", ("kms:ServiceControl",),
    ),
    "post_v5_kms_clear_cache": (
        "PostV5KmsClearCache", "POST", "kms:clearCache",
        "Service", ("kms:ClearCache",),
    ),
    "post_v5_kms_keys_by_key_destroy": (
        "PostV5KmsKeysByKeyDestroy", "POST", "kmsKeys/{key}:destroy",
        "Service", ("kms:DeleteKey",),
    ),
    "post_v5_kms_keys_by_key_generate_data_key": (
        "PostV5KmsKeysByKeyGenerateDataKey", "POST", "kmsKeys/{key}:generateDataKey",
        "Service", ("kms:GenerateDataKey",),
    ),
    "post_v5_kms_rekey": (
        "PostV5KmsRekey", "POST", "kms:rekey",
        "Service", ("kms:Rekey",),
    ),
}
_IDENTITY_AND_RECOVERY = {
    "post_v5_identity_providers": (
        "PostV5IdentityProviders", "POST", "identityProviders",
        "Service", ("admin:ConfigUpdate",),
    ),
    "patch_v5_identity_providers_by_provider": (
        "PatchV5IdentityProvidersByProvider", "PATCH", "identityProviders/{provider}",
        "Service", ("admin:ConfigUpdate",),
    ),
    "delete_v5_identity_providers_by_provider": (
        "DeleteV5IdentityProvidersByProvider", "DELETE", "identityProviders/{provider}",
        "Service", ("admin:ConfigUpdate",),
    ),
    "post_v5_identity_providers_validate": (
        "PostV5IdentityProvidersValidate", "POST", "identityProviders:validate",
        "Service", ("admin:ServerInfo",),
    ),
    "post_v5_identity_providers_by_provider_revoke_tokens": (
        "PostV5IdentityProvidersByProviderRevokeTokens", "POST", "identityProviders/{provider}:revokeTokens",
        "Service", ("admin:RemoveServiceAccount",),
    ),
    "post_v5_kms_backups": (
        "PostV5KmsBackups", "POST", "kmsBackups",
        "Service", ("kms:Backup",),
    ),
    "post_v5_kms_restores_validate": (
        "PostV5KmsRestoresValidate", "POST", "kmsRestores:validate",
        "Service", ("kms:Restore",),
    ),
    "post_v5_kms_restores": (
        "PostV5KmsRestores", "POST", "kmsRestores",
        "Service", ("kms:Restore",),
    ),
    "post_v5_kms_restores_by_restore_abort": (
        "PostV5KmsRestoresByRestoreAbort", "POST", "kmsRestores/{restore}:abort",
        "Service", ("kms:Restore",),
    ),
    "post_v5_plugin_delegations": (
        "PostV5PluginDelegations", "POST", "pluginDelegations",
        "Service", ("admin:CreatePluginDelegation",),
    ),
    "get_v5_plugin_delegations_by_delegation": (
        "GetV5PluginDelegationsByDelegation", "GET", "pluginDelegations/{delegation}",
        "Service", ("admin:GetPluginDelegation",),
    ),
    "post_v5_plugin_delegations_by_delegation_issue_attempt": (
        "PostV5PluginDelegationsByDelegationIssueAttempt", "POST", "pluginDelegations/{delegation}:issueAttempt",
        "Service", ("admin:IssuePluginAttempt",),
    ),
    "post_v5_plugin_delegations_by_delegation_revoke": (
        "PostV5PluginDelegationsByDelegationRevoke", "POST", "pluginDelegations/{delegation}:revoke",
        "Service", ("admin:RevokePluginDelegation",),
    ),
    "post_v5_policy_bindings_batch_replace": (
        "PostV5PolicyBindingsBatchReplace", "POST", "policyBindings:batchReplace",
        "Service", ("admin:AttachUserOrGroupPolicy",),
    ),
    "post_v5_users_batch_delete": (
        "PostV5UsersBatchDelete", "POST", "users:batchDelete",
        "Service", ("admin:DeleteUser",),
    ),
    "post_v5_service_accounts_batch_delete": (
        "PostV5ServiceAccountsBatchDelete", "POST", "serviceAccounts:batchDelete",
        "Service", ("admin:RemoveServiceAccount",),
    ),
}
_CONFIG_AND_EXECUTION = {
    "get_v5_configuration": (
        "GetV5Configuration", "GET", "configuration",
        "Service", ("admin:ConfigUpdate",),
    ),
    "patch_v5_configuration": (
        "PatchV5Configuration", "PATCH", "configuration",
        "Service", ("admin:ConfigUpdate",),
    ),
    "post_v5_config_revisions_by_revision_restore": (
        "PostV5ConfigRevisionsByRevisionRestore", "POST", "configRevisions/{revision}:restore",
        "Service", ("admin:ConfigUpdate",),
    ),
    "post_v5_config_revisions_purge": (
        "PostV5ConfigRevisionsPurge", "POST", "configRevisions:purge",
        "Service", ("admin:ConfigUpdate",),
    ),
    "post_v5_iam_imports": (
        "PostV5IamImports", "POST", "iamImports",
        "Service", ("admin:ImportIAM",),
    ),
    "post_v5_users_by_user_set_access": (
        "PostV5UsersByUserSetAccess", "POST", "users/{user}:setAccess",
        "Service", ("admin:AttachUserOrGroupPolicy", "admin:AddUserToGroup", "admin:RemoveUserFromGroup"),
    ),
    "post_v5_inspection_archives": (
        "PostV5InspectionArchives", "POST", "inspectionArchives",
        "Service", ("admin:InspectData",),
    ),
    "post_v5_tls_certificate_publish": (
        "PostV5TlsCertificatePublish", "POST", "tlsCertificate:publish",
        "Service", ("admin:TLSCertificatePublish",),
    ),
    "post_v5_plugin_delegations_by_delegation_runs": (
        "PostV5PluginDelegationsByDelegationRuns", "POST", "pluginDelegations/{delegation}/runs",
        "Service", ("admin:SubmitPluginJob",),
    ),
    "get_v5_plugin_delegations_by_delegation_runs": (
        "GetV5PluginDelegationsByDelegationRuns", "GET", "pluginDelegations/{delegation}/runs",
        "Service", ("admin:ListPluginRuns",),
    ),
    "get_v5_plugin_delegations_by_delegation_runs_by_run": (
        "GetV5PluginDelegationsByDelegationRunsByRun", "GET", "pluginDelegations/{delegation}/runs/{run}",
        "Service", ("admin:GetPluginRun",),
    ),
    "get_v5_plugin_delegations_by_delegation_runs_by_run_events": (
        "GetV5PluginDelegationsByDelegationRunsByRunEvents", "GET", "pluginDelegations/{delegation}/runs/{run}/events",
        "Service", ("admin:ListPluginRuns",),
    ),
    "post_v5_plugin_delegations_by_delegation_runs_by_run_cancel": (
        "PostV5PluginDelegationsByDelegationRunsByRunCancel", "POST", "pluginDelegations/{delegation}/runs/{run}:cancel",
        "Service", ("admin:CancelPluginRun",),
    ),
    "post_v5_plugin_delegations_by_delegation_runs_by_run_replay": (
        "PostV5PluginDelegationsByDelegationRunsByRunReplay", "POST", "pluginDelegations/{delegation}/runs/{run}:replay",
        "Service", ("admin:ReplayPluginRun",),
    ),
}
CONFIG_ROUTES = {
    name: (method, "/rustfs/admin/v5/" + path)
    for name, method, path, _scope, _actions in (*_CLAIMS.values(), *_WORKFLOWS.values(), *_MAINTENANCE.values(), *_CONTROLS.values(), *_LIFECYCLE.values(), *_RECOVERY_ACTIONS.values(), *_DIRECTORY_AND_SPEED.values(), *_SETTINGS_AND_GROUP_DELETION.values(), *_POLICIES_AND_CATALOGS.values(), *_BINDINGS_PLUGINS_AND_PROFILES.values(), *_USER_AND_TARGET_MUTATIONS.values(), *_CONFIGURATION_SECTIONS.values(), *_USER_CREDENTIALS.values(), *_BATCH_JOBS.values(), *_SELF_SERVICE.values(), *_KEY_AND_MFA_ADMIN.values(), *_SERVICE_ACCOUNT_AND_KMS.values(), *_IDENTITY_AND_RECOVERY.values(), *_CONFIG_AND_EXECUTION.values())
}


def _operations(previous, claims, *, caller=False):
    return {
        **previous,
        **{module: (name, actions, scope, caller)
           for module, (name, _method, _path, scope, actions) in claims.items()},
    }


def config_operations(previous):
    """Extend only the complete preceding set, keeping IAM-only hosts verifiable."""
    ops = _operations(previous, _CLAIMS)

    def extend(module, *extra):
        name, actions, scope, caller = previous[module]
        ops[module] = (name, (*actions, *extra), scope, caller)

    extend("post_v5_uploads", "admin:ImportBucketMetadata")
    extend("get_v5_uploads_by_upload", "admin:ImportBucketMetadata")
    extend("delete_v5_uploads_by_upload", "admin:ImportBucketMetadata")
    extend("put_media_v5_uploads_by_upload", "admin:ImportBucketMetadata")
    extend("get_v5_artifacts_by_artifact", "admin:ExportBucketMetadata", "admin:SetTier", "admin:ReplicationDiff")
    extend("get_media_v5_artifacts_by_artifact", "admin:ExportBucketMetadata", "admin:SetTier", "admin:ReplicationDiff")
    extend("get_v5_operations", "admin:ImportBucketMetadata", "admin:SetTier", "admin:RepairReplicationMetadata")
    extend("get_v5_operations_by_operation", "admin:ExportBucketMetadata", "admin:ImportBucketMetadata", "admin:SetTier", "admin:ReplicationDiff", "admin:RepairReplicationMetadata")
    return ops


def workflow_operations(previous):
    """Site membership receipts recheck the original add or remove permission."""
    ops = _operations(previous, _WORKFLOWS)
    for module in ("get_v5_operations", "get_v5_operations_by_operation"):
        name, actions, scope, caller = previous[module]
        ops[module] = (name, (*actions, "admin:SiteReplicationAdd", "admin:SiteReplicationRemove"), scope, caller)
    return ops


def maintenance_operations(previous):
    """Add whole-node controls and local observations without changing their permissions."""
    return _operations(previous, _MAINTENANCE)


def control_operations(previous):
    """Keep pool and scanner receipts subject to their original action."""
    ops = _operations(previous, _CONTROLS)
    for module in ("get_v5_operations", "get_v5_operations_by_operation"):
        name, actions, scope, caller = previous[module]
        ops[module] = (name, (*actions, "admin:Decommission", "admin:ConfigUpdate"), scope, caller)
    return ops


def lifecycle_operations(previous):
    """Preserve the authority for an operation or report when reading it later."""
    ops = _operations(previous, _LIFECYCLE)
    for module in ("get_v5_operations", "get_v5_operations_by_operation",
                   "get_v5_artifacts_by_artifact", "get_media_v5_artifacts_by_artifact"):
        name, actions, scope, caller = previous[module]
        additions = ("admin:Rebalance", "admin:OBDInfo") if module == "get_v5_operations" else ("admin:OBDInfo",)
        ops[module] = (name, (*actions, *additions), scope, caller)
    return ops


def recovery_action_operations(previous):
    """Retain the exact action for each maintenance and key operation."""
    return _operations(previous, _RECOVERY_ACTIONS)


def directory_and_speed_operations(previous):
    """Keep the full set of policy discovery alternatives in the native binding."""
    return _operations(previous, _DIRECTORY_AND_SPEED)


def settings_and_group_operations(previous):
    """Add conditional settings and group changes without extending earlier host cohorts."""
    return _operations(previous, _SETTINGS_AND_GROUP_DELETION)


def policy_and_catalog_operations(previous):
    """Keep policy changes, plugin catalogs and key lookups separate from older deployments."""
    return _operations(previous, _POLICIES_AND_CATALOGS)


def binding_plugin_and_profile_operations(previous):
    """Add direct policy assignments and plugin mutations alongside local profile sampling."""
    return _operations(previous, _BINDINGS_PLUGINS_AND_PROFILES)


def user_and_target_operations(previous):
    """Add local user state changes and audit and notification target mutations."""
    return _operations(previous, _USER_AND_TARGET_MUTATIONS)


def configuration_section_operations(previous):
    """Bind section reads, schema, history and conditional configuration edits."""
    return _operations(previous, _CONFIGURATION_SECTIONS)


def user_credential_operations(previous):
    """Bind local user creation and generation-bound credential changes."""
    return _operations(previous, _USER_CREDENTIALS)


def batch_job_operations(previous):
    """Require the original action for each caller-owned batch operation."""
    return _operations(previous, _BATCH_JOBS)


def account_and_key_operations(previous):
    """Scope self-service writes to the caller and keep explicit permissions for administrative writes."""
    own = _operations(previous, _SELF_SERVICE, caller=True)
    return _operations(own, _KEY_AND_MFA_ADMIN)


def service_account_and_kms_operations(previous):
    """Add conditional credentials, KMS control and the object-name inventory as a complete group."""
    return _operations(previous, _SERVICE_ACCOUNT_AND_KMS)


def identity_and_recovery_operations(previous):
    """Keep historical action sets intact until all new consumers are installed."""
    ops = _operations(previous, _IDENTITY_AND_RECOVERY)
    batch = ("admin:AttachUserOrGroupPolicy", "admin:DeleteUser", "admin:RemoveServiceAccount")
    for module, extra in (
        ("get_v5_operations_by_operation", (*batch, "kms:Backup", "kms:Restore")),
        ("get_v5_operations", batch),
        ("get_v5_operations_by_operation_results", batch),
        ("post_v5_operations_by_operation_cancel", batch),
        ("get_v5_artifacts_by_artifact", ("kms:Backup",)),
        ("get_media_v5_artifacts_by_artifact", ("kms:Backup",)),
        ("post_v5_uploads", ("kms:Restore",)),
        ("get_v5_uploads_by_upload", ("kms:Restore",)),
        ("delete_v5_uploads_by_upload", ("kms:Restore",)),
        ("put_media_v5_uploads_by_upload", ("kms:Restore",)),
    ):
        name, actions, scope, caller = previous[module]
        ops[module] = (name, (*actions, *extra), scope, caller)
    return ops


def configuration_and_execution_operations(previous):
    """Enable media and operation permissions together with the routes that use them."""
    ops = _operations(previous, _CONFIG_AND_EXECUTION)
    upload = ("admin:TLSCertificatePublish", "admin:InspectData")
    for module, extra in (
        ("get_v5_operations_by_operation", ("admin:ImportIAM", *upload)),
        ("get_v5_operations", ("admin:ImportIAM",)),
        ("get_v5_operations_by_operation_results", ("admin:ImportIAM",)),
        ("get_v5_artifacts_by_artifact", ("admin:InspectData",)),
        ("get_media_v5_artifacts_by_artifact", ("admin:InspectData",)),
        ("post_v5_uploads", upload),
        ("get_v5_uploads_by_upload", upload),
        ("delete_v5_uploads_by_upload", upload),
        ("put_media_v5_uploads_by_upload", upload),
    ):
        name, actions, scope, caller = previous[module]
        ops[module] = (name, (*actions, *extra), scope, caller)
    return ops


def profile_read_operations(previous):
    """Profile receipts and downloads require the matching sampling permission."""
    ops = previous.copy()
    for module in ("get_v5_operations", "get_v5_operations_by_operation",
                   "get_v5_artifacts_by_artifact", "get_media_v5_artifacts_by_artifact"):
        name, actions, scope, caller = previous[module]
        index = actions.index("admin:OBDInfo") + 1
        ops[module] = (name, (*actions[:index], "admin:Profiling", *actions[index:]), scope, caller)
    return ops
