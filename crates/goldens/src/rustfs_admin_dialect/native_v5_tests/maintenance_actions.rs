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

//! Service bindings for signed maintenance commands.
//!
//! Responsible for: recording JSON bodies handed to maintenance handlers.
//! NOT responsible for: executing a heal or changing a pool.
//! Upstream: the native admin dialect. Downstream: the shared signed-request tests.

use super::{Admin, Arc, RecordedJson, ServiceBuilder};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_audit_targets_by_target as update_audit_target, patch_v5_config_sections_by_section as update_config_section,
    patch_v5_configuration as update_configuration, patch_v5_identity_providers_by_provider as update_identity_provider,
    patch_v5_kms_config as update_kms_config, patch_v5_kms_keys_by_key as update_kms_key,
    patch_v5_module_switches as update_module_switches, patch_v5_notification_targets_by_target as update_notification_target,
    patch_v5_plugin_instances_by_instance as update_plugin_instance, patch_v5_policies_by_policy as update_policy,
    patch_v5_service_accounts_by_service_account as update_service_account, patch_v5_storage_units as update_storage_units,
    post_v5_audit_targets as create_audit_target, post_v5_batch_jobs as create_batch_job,
    post_v5_batch_jobs_by_job_cancel as cancel_batch_job, post_v5_cluster_start_rebalance as start_rebalance,
    post_v5_config_revisions_by_revision_restore as restore_config_revision,
    post_v5_config_revisions_purge as purge_config_revisions, post_v5_config_sections_by_section_reset as reset_config_section,
    post_v5_decommissions as create_decommission, post_v5_decommissions_by_decommission_cancel as cancel_decommission,
    post_v5_decommissions_by_decommission_clear as clear_decommission,
    post_v5_delete_residues_by_residue_discard as discard_delete_residue, post_v5_diagnostic_reports as create_diagnostic_report,
    post_v5_heal_jobs as create_heal_job, post_v5_heal_jobs_by_job_cancel as cancel_heal_job,
    post_v5_heal_responsibilities_by_responsibility_accept_unverified_risk as accept_heal_unverified_risk,
    post_v5_heal_responsibilities_by_responsibility_recheck as recheck_heal_responsibility,
    post_v5_heal_responsibilities_by_responsibility_refresh as refresh_heal_responsibility,
    post_v5_iam_imports as create_iam_import, post_v5_identity_providers as create_identity_provider,
    post_v5_identity_providers_by_provider_revoke_tokens as revoke_identity_provider_tokens,
    post_v5_identity_providers_validate as validate_identity_provider, post_v5_inspection_archives as create_inspection_archive,
    post_v5_kms_backups as create_kms_backup, post_v5_kms_clear_cache as clear_kms_cache, post_v5_kms_keys as create_kms_key,
    post_v5_kms_keys_by_key_add_tags as add_kms_key_tags, post_v5_kms_keys_by_key_cancel_deletion as cancel_kms_key_deletion,
    post_v5_kms_keys_by_key_destroy as destroy_kms_key, post_v5_kms_keys_by_key_disable as disable_kms_key,
    post_v5_kms_keys_by_key_enable as enable_kms_key, post_v5_kms_keys_by_key_generate_data_key as generate_data_key,
    post_v5_kms_keys_by_key_remove_tags as remove_kms_key_tags, post_v5_kms_keys_by_key_rotate as rotate_kms_key,
    post_v5_kms_keys_by_key_schedule_deletion as schedule_kms_key_deletion, post_v5_kms_local_backups as create_local_backup,
    post_v5_kms_local_restores as create_local_restore, post_v5_kms_local_restores_abort as abort_local_restore,
    post_v5_kms_local_restores_validate as validate_local_restore, post_v5_kms_rekey as rekey_kms,
    post_v5_kms_reload as reload_kms, post_v5_kms_restores as create_kms_restore,
    post_v5_kms_restores_by_restore_abort as abort_kms_restore, post_v5_kms_restores_validate as validate_kms_restore,
    post_v5_kms_start as start_kms, post_v5_kms_stop as stop_kms, post_v5_locks_by_lock_force_unlock as force_unlock,
    post_v5_nodes_by_node_freeze as freeze_node,
    post_v5_nodes_by_node_heal_responsibilities_by_responsibility_accept_unverified_risk as accept_node_heal_unverified_risk,
    post_v5_nodes_by_node_heal_responsibilities_by_responsibility_recheck as recheck_node_heal_responsibility,
    post_v5_nodes_by_node_heal_responsibilities_by_responsibility_refresh as refresh_node_heal_responsibility,
    post_v5_nodes_by_node_restart as restart_node, post_v5_nodes_by_node_stop as stop_node,
    post_v5_nodes_by_node_unfreeze as unfreeze_node, post_v5_notification_targets as create_notification_target,
    post_v5_object_data_cache_flush as flush_object_data_cache, post_v5_plugin_delegations as create_plugin_delegation,
    post_v5_plugin_delegations_by_delegation_issue_attempt as issue_plugin_attempt,
    post_v5_plugin_delegations_by_delegation_revoke as revoke_plugin_delegation,
    post_v5_plugin_delegations_by_delegation_runs as create_plugin_run,
    post_v5_plugin_delegations_by_delegation_runs_by_run_cancel as cancel_plugin_run,
    post_v5_plugin_delegations_by_delegation_runs_by_run_replay as replay_plugin_run,
    post_v5_plugin_instances as create_plugin_instance, post_v5_policies as create_policy,
    post_v5_policy_bindings_attach as attach_policies, post_v5_policy_bindings_batch_replace as batch_replace_policy_bindings,
    post_v5_policy_bindings_detach as detach_policies, post_v5_policy_bindings_replace as replace_policy_bindings,
    post_v5_policy_bindings_search as search_policy_bindings, post_v5_pools_check_config as check_pool_config,
    post_v5_pools_enter_maintenance as enter_pool_maintenance, post_v5_pools_exit_maintenance as exit_pool_maintenance,
    post_v5_pools_preflight_reload as preflight_pool_reload, post_v5_pools_reload as reload_pools,
    post_v5_profiles as create_profile, post_v5_profiles_by_profile_stop as stop_profile,
    post_v5_scanner_reset_cycle as reset_scanner_cycle, post_v5_scanner_reset_usage as reset_scanner_usage,
    post_v5_service_accounts as create_service_account, post_v5_service_accounts_batch_delete as batch_delete_service_accounts,
    post_v5_service_accounts_by_service_account_rotate_secret as rotate_service_account_secret,
    post_v5_service_accounts_issue as issue_service_account, post_v5_speed_tests as create_speed_test,
    post_v5_tls_certificate_publish as publish_tls_certificate, post_v5_users as create_user,
    post_v5_users_batch_delete as batch_delete_users, post_v5_users_by_user_disable as disable_user,
    post_v5_users_by_user_enable as enable_user, post_v5_users_by_user_reset_mfa as reset_user_mfa,
    post_v5_users_by_user_reset_secret as reset_user_secret, post_v5_users_by_user_set_access as set_user_access,
};

pub(super) fn records_json(operation: &str) -> bool {
    matches!(
        operation,
        check_pool_config::NAME
            | enter_pool_maintenance::NAME
            | exit_pool_maintenance::NAME
            | preflight_pool_reload::NAME
            | create_heal_job::NAME
            | cancel_heal_job::NAME
            | discard_delete_residue::NAME
            | update_configuration::NAME
            | restore_config_revision::NAME
            | purge_config_revisions::NAME
            | create_iam_import::NAME
            | set_user_access::NAME
            | create_inspection_archive::NAME
            | publish_tls_certificate::NAME
            | create_plugin_run::NAME
            | cancel_plugin_run::NAME
            | replay_plugin_run::NAME
            | create_identity_provider::NAME
            | update_identity_provider::NAME
            | validate_identity_provider::NAME
            | revoke_identity_provider_tokens::NAME
            | create_kms_backup::NAME
            | validate_kms_restore::NAME
            | create_kms_restore::NAME
            | abort_kms_restore::NAME
            | create_local_backup::NAME
            | validate_local_restore::NAME
            | create_local_restore::NAME
            | abort_local_restore::NAME
            | create_plugin_delegation::NAME
            | issue_plugin_attempt::NAME
            | revoke_plugin_delegation::NAME
            | batch_replace_policy_bindings::NAME
            | batch_delete_users::NAME
            | batch_delete_service_accounts::NAME
            | create_service_account::NAME
            | issue_service_account::NAME
            | update_service_account::NAME
            | rotate_service_account_secret::NAME
            | start_kms::NAME
            | stop_kms::NAME
            | reload_kms::NAME
            | clear_kms_cache::NAME
            | destroy_kms_key::NAME
            | generate_data_key::NAME
            | rekey_kms::NAME
            | reset_user_mfa::NAME
            | update_kms_key::NAME
            | add_kms_key_tags::NAME
            | remove_kms_key_tags::NAME
            | enable_kms_key::NAME
            | disable_kms_key::NAME
            | schedule_kms_key_deletion::NAME
            | cancel_kms_key_deletion::NAME
            | rotate_kms_key::NAME
            | create_batch_job::NAME
            | cancel_batch_job::NAME
            | create_user::NAME
            | reset_user_secret::NAME
            | update_config_section::NAME
            | reset_config_section::NAME
            | create_audit_target::NAME
            | update_audit_target::NAME
            | create_notification_target::NAME
            | update_notification_target::NAME
            | enable_user::NAME
            | disable_user::NAME
            | attach_policies::NAME
            | detach_policies::NAME
            | replace_policy_bindings::NAME
            | create_plugin_instance::NAME
            | update_plugin_instance::NAME
            | create_profile::NAME
            | stop_profile::NAME
            | create_policy::NAME
            | update_policy::NAME
            | update_storage_units::NAME
            | update_module_switches::NAME
            | create_speed_test::NAME
            | search_policy_bindings::NAME
            | force_unlock::NAME
            | refresh_heal_responsibility::NAME
            | recheck_heal_responsibility::NAME
            | accept_heal_unverified_risk::NAME
            | refresh_node_heal_responsibility::NAME
            | recheck_node_heal_responsibility::NAME
            | accept_node_heal_unverified_risk::NAME
            | create_kms_key::NAME
            | update_kms_config::NAME
            | freeze_node::NAME
            | unfreeze_node::NAME
            | flush_object_data_cache::NAME
            | create_decommission::NAME
            | cancel_decommission::NAME
            | clear_decommission::NAME
            | start_rebalance::NAME
            | create_diagnostic_report::NAME
            | reload_pools::NAME
            | restart_node::NAME
            | stop_node::NAME
            | reset_scanner_cycle::NAME
            | reset_scanner_usage::NAME
    )
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    builder
        .register::<reload_pools::PostV5PoolsReload, _>(recorder())
        .register::<restart_node::PostV5NodesByNodeRestart, _>(recorder())
        .register::<stop_node::PostV5NodesByNodeStop, _>(recorder())
        .register::<reset_scanner_cycle::PostV5ScannerResetCycle, _>(recorder())
        .register::<reset_scanner_usage::PostV5ScannerResetUsage, _>(recorder())
        .register::<create_decommission::PostV5Decommissions, _>(recorder())
        .register::<cancel_decommission::PostV5DecommissionsByDecommissionCancel, _>(recorder())
        .register::<clear_decommission::PostV5DecommissionsByDecommissionClear, _>(recorder())
        .register::<start_rebalance::PostV5ClusterStartRebalance, _>(recorder())
        .register::<create_diagnostic_report::PostV5DiagnosticReports, _>(recorder())
        .register::<force_unlock::PostV5LocksByLockForceUnlock, _>(recorder())
        .register::<refresh_heal_responsibility::PostV5HealResponsibilitiesByResponsibilityRefresh, _>(recorder())
        .register::<recheck_heal_responsibility::PostV5HealResponsibilitiesByResponsibilityRecheck, _>(recorder())
        .register::<accept_heal_unverified_risk::PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk, _>(recorder())
        .register::<refresh_node_heal_responsibility::PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh, _>(recorder())
        .register::<recheck_node_heal_responsibility::PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck, _>(recorder())
        .register::<accept_node_heal_unverified_risk::PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk, _>(recorder())
        .register::<create_kms_key::PostV5KmsKeys, _>(recorder())
        .register::<update_kms_config::PatchV5KmsConfig, _>(recorder())
        .register::<freeze_node::PostV5NodesByNodeFreeze, _>(recorder())
        .register::<unfreeze_node::PostV5NodesByNodeUnfreeze, _>(recorder())
        .register::<flush_object_data_cache::PostV5ObjectDataCacheFlush, _>(recorder())
        .register::<create_speed_test::PostV5SpeedTests, _>(recorder())
        .register::<search_policy_bindings::PostV5PolicyBindingsSearch, _>(recorder())
        .register::<update_storage_units::PatchV5StorageUnits, _>(recorder())
        .register::<update_module_switches::PatchV5ModuleSwitches, _>(recorder())
        .register::<create_policy::PostV5Policies, _>(recorder())
        .register::<update_policy::PatchV5PoliciesByPolicy, _>(recorder())
        .register::<attach_policies::PostV5PolicyBindingsAttach, _>(recorder())
        .register::<detach_policies::PostV5PolicyBindingsDetach, _>(recorder())
        .register::<replace_policy_bindings::PostV5PolicyBindingsReplace, _>(recorder())
        .register::<create_plugin_instance::PostV5PluginInstances, _>(recorder())
        .register::<update_plugin_instance::PatchV5PluginInstancesByInstance, _>(recorder())
        .register::<create_profile::PostV5Profiles, _>(recorder())
        .register::<stop_profile::PostV5ProfilesByProfileStop, _>(recorder())
        .register::<create_audit_target::PostV5AuditTargets, _>(recorder())
        .register::<update_audit_target::PatchV5AuditTargetsByTarget, _>(recorder())
        .register::<create_notification_target::PostV5NotificationTargets, _>(recorder())
        .register::<update_notification_target::PatchV5NotificationTargetsByTarget, _>(recorder())
        .register::<enable_user::PostV5UsersByUserEnable, _>(recorder())
        .register::<disable_user::PostV5UsersByUserDisable, _>(recorder())
        .register::<update_config_section::PatchV5ConfigSectionsBySection, _>(recorder())
        .register::<reset_config_section::PostV5ConfigSectionsBySectionReset, _>(recorder())
        .register::<create_user::PostV5Users, _>(recorder())
        .register::<reset_user_secret::PostV5UsersByUserResetSecret, _>(recorder())
        .register::<create_batch_job::PostV5BatchJobs, _>(recorder())
        .register::<cancel_batch_job::PostV5BatchJobsByJobCancel, _>(recorder())
        .register::<reset_user_mfa::PostV5UsersByUserResetMfa, _>(recorder())
        .register::<update_kms_key::PatchV5KmsKeysByKey, _>(recorder())
        .register::<add_kms_key_tags::PostV5KmsKeysByKeyAddTags, _>(recorder())
        .register::<remove_kms_key_tags::PostV5KmsKeysByKeyRemoveTags, _>(recorder())
        .register::<enable_kms_key::PostV5KmsKeysByKeyEnable, _>(recorder())
        .register::<disable_kms_key::PostV5KmsKeysByKeyDisable, _>(recorder())
        .register::<schedule_kms_key_deletion::PostV5KmsKeysByKeyScheduleDeletion, _>(recorder())
        .register::<cancel_kms_key_deletion::PostV5KmsKeysByKeyCancelDeletion, _>(recorder())
        .register::<rotate_kms_key::PostV5KmsKeysByKeyRotate, _>(recorder())
        .register::<create_service_account::PostV5ServiceAccounts, _>(recorder())
        .register::<issue_service_account::PostV5ServiceAccountsIssue, _>(recorder())
        .register::<update_service_account::PatchV5ServiceAccountsByServiceAccount, _>(recorder())
        .register::<rotate_service_account_secret::PostV5ServiceAccountsByServiceAccountRotateSecret, _>(recorder())
        .register::<start_kms::PostV5KmsStart, _>(recorder())
        .register::<stop_kms::PostV5KmsStop, _>(recorder())
        .register::<reload_kms::PostV5KmsReload, _>(recorder())
        .register::<clear_kms_cache::PostV5KmsClearCache, _>(recorder())
        .register::<destroy_kms_key::PostV5KmsKeysByKeyDestroy, _>(recorder())
        .register::<generate_data_key::PostV5KmsKeysByKeyGenerateDataKey, _>(recorder())
        .register::<rekey_kms::PostV5KmsRekey, _>(recorder())
        .register::<create_identity_provider::PostV5IdentityProviders, _>(recorder())
        .register::<update_identity_provider::PatchV5IdentityProvidersByProvider, _>(recorder())
        .register::<validate_identity_provider::PostV5IdentityProvidersValidate, _>(recorder())
        .register::<revoke_identity_provider_tokens::PostV5IdentityProvidersByProviderRevokeTokens, _>(recorder())
        .register::<create_kms_backup::PostV5KmsBackups, _>(recorder())
        .register::<validate_kms_restore::PostV5KmsRestoresValidate, _>(recorder())
        .register::<create_kms_restore::PostV5KmsRestores, _>(recorder())
        .register::<abort_kms_restore::PostV5KmsRestoresByRestoreAbort, _>(recorder())
        .register::<create_local_backup::PostV5KmsLocalBackups, _>(recorder())
        .register::<validate_local_restore::PostV5KmsLocalRestoresValidate, _>(recorder())
        .register::<create_local_restore::PostV5KmsLocalRestores, _>(recorder())
        .register::<abort_local_restore::PostV5KmsLocalRestoresAbort, _>(recorder())
        .register::<create_plugin_delegation::PostV5PluginDelegations, _>(recorder())
        .register::<issue_plugin_attempt::PostV5PluginDelegationsByDelegationIssueAttempt, _>(recorder())
        .register::<revoke_plugin_delegation::PostV5PluginDelegationsByDelegationRevoke, _>(recorder())
        .register::<batch_replace_policy_bindings::PostV5PolicyBindingsBatchReplace, _>(recorder())
        .register::<batch_delete_users::PostV5UsersBatchDelete, _>(recorder())
        .register::<batch_delete_service_accounts::PostV5ServiceAccountsBatchDelete, _>(recorder())
        .register::<update_configuration::PatchV5Configuration, _>(recorder())
        .register::<restore_config_revision::PostV5ConfigRevisionsByRevisionRestore, _>(recorder())
        .register::<purge_config_revisions::PostV5ConfigRevisionsPurge, _>(recorder())
        .register::<create_iam_import::PostV5IamImports, _>(recorder())
        .register::<set_user_access::PostV5UsersByUserSetAccess, _>(recorder())
        .register::<create_inspection_archive::PostV5InspectionArchives, _>(recorder())
        .register::<publish_tls_certificate::PostV5TlsCertificatePublish, _>(recorder())
        .register::<create_plugin_run::PostV5PluginDelegationsByDelegationRuns, _>(recorder())
        .register::<cancel_plugin_run::PostV5PluginDelegationsByDelegationRunsByRunCancel, _>(recorder())
        .register::<replay_plugin_run::PostV5PluginDelegationsByDelegationRunsByRunReplay, _>(recorder())
        .register::<check_pool_config::PostV5PoolsCheckConfig, _>(recorder())
        .register::<enter_pool_maintenance::PostV5PoolsEnterMaintenance, _>(recorder())
        .register::<exit_pool_maintenance::PostV5PoolsExitMaintenance, _>(recorder())
        .register::<preflight_pool_reload::PostV5PoolsPreflightReload, _>(recorder())
        .register::<create_heal_job::PostV5HealJobs, _>(recorder())
        .register::<cancel_heal_job::PostV5HealJobsByJobCancel, _>(recorder())
        .register::<discard_delete_residue::PostV5DeleteResiduesByResidueDiscard, _>(recorder())
}
