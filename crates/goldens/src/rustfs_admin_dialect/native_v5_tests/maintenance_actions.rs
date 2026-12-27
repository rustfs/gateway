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

//! Golden cases for signed maintenance commands.
//!
//! Responsible for: pairing service permissions with signed path, query and body limits.
//! NOT responsible for: executing a heal or changing a pool.
//! Upstream: the native admin dialect. Downstream: the shared signed-request tests.

use super::{Admin, Arc, Method, RecordedJson, ServiceBuilder};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    patch_v5_audit_targets_by_target as update_audit_target, patch_v5_config_sections_by_section as update_config_section,
    patch_v5_kms_config as update_kms_config, patch_v5_kms_keys_by_key as update_kms_key,
    patch_v5_module_switches as update_module_switches, patch_v5_notification_targets_by_target as update_notification_target,
    patch_v5_plugin_instances_by_instance as update_plugin_instance, patch_v5_policies_by_policy as update_policy,
    patch_v5_service_accounts_by_service_account as update_service_account, patch_v5_storage_units as update_storage_units,
    post_v5_audit_targets as create_audit_target, post_v5_batch_jobs as create_batch_job,
    post_v5_batch_jobs_by_job_cancel as cancel_batch_job, post_v5_cluster_start_rebalance as start_rebalance,
    post_v5_config_sections_by_section_reset as reset_config_section, post_v5_decommissions as create_decommission,
    post_v5_decommissions_by_decommission_cancel as cancel_decommission,
    post_v5_decommissions_by_decommission_clear as clear_decommission,
    post_v5_delete_residues_by_residue_discard as discard_delete_residue, post_v5_diagnostic_reports as create_diagnostic_report,
    post_v5_heal_jobs as create_heal_job, post_v5_heal_jobs_by_job_cancel as cancel_heal_job,
    post_v5_heal_responsibilities_by_responsibility_accept_unverified_risk as accept_heal_unverified_risk,
    post_v5_heal_responsibilities_by_responsibility_recheck as recheck_heal_responsibility,
    post_v5_heal_responsibilities_by_responsibility_refresh as refresh_heal_responsibility,
    post_v5_kms_clear_cache as clear_kms_cache, post_v5_kms_keys as create_kms_key,
    post_v5_kms_keys_by_key_add_tags as add_kms_key_tags, post_v5_kms_keys_by_key_cancel_deletion as cancel_kms_key_deletion,
    post_v5_kms_keys_by_key_destroy as destroy_kms_key, post_v5_kms_keys_by_key_disable as disable_kms_key,
    post_v5_kms_keys_by_key_enable as enable_kms_key, post_v5_kms_keys_by_key_generate_data_key as generate_data_key,
    post_v5_kms_keys_by_key_remove_tags as remove_kms_key_tags, post_v5_kms_keys_by_key_rotate as rotate_kms_key,
    post_v5_kms_keys_by_key_schedule_deletion as schedule_kms_key_deletion, post_v5_kms_rekey as rekey_kms,
    post_v5_kms_reload as reload_kms, post_v5_kms_start as start_kms, post_v5_kms_stop as stop_kms,
    post_v5_locks_by_lock_force_unlock as force_unlock, post_v5_nodes_by_node_freeze as freeze_node,
    post_v5_nodes_by_node_heal_responsibilities_by_responsibility_accept_unverified_risk as accept_node_heal_unverified_risk,
    post_v5_nodes_by_node_heal_responsibilities_by_responsibility_recheck as recheck_node_heal_responsibility,
    post_v5_nodes_by_node_heal_responsibilities_by_responsibility_refresh as refresh_node_heal_responsibility,
    post_v5_nodes_by_node_restart as restart_node, post_v5_nodes_by_node_stop as stop_node,
    post_v5_nodes_by_node_unfreeze as unfreeze_node, post_v5_notification_targets as create_notification_target,
    post_v5_object_data_cache_flush as flush_object_data_cache, post_v5_plugin_instances as create_plugin_instance,
    post_v5_policies as create_policy, post_v5_policy_bindings_attach as attach_policies,
    post_v5_policy_bindings_detach as detach_policies, post_v5_policy_bindings_replace as replace_policy_bindings,
    post_v5_policy_bindings_search as search_policy_bindings, post_v5_pools_check_config as check_pool_config,
    post_v5_pools_enter_maintenance as enter_pool_maintenance, post_v5_pools_exit_maintenance as exit_pool_maintenance,
    post_v5_pools_preflight_reload as preflight_pool_reload, post_v5_pools_reload as reload_pools,
    post_v5_profiles as create_profile, post_v5_profiles_by_profile_stop as stop_profile,
    post_v5_scanner_reset_cycle as reset_scanner_cycle, post_v5_scanner_reset_usage as reset_scanner_usage,
    post_v5_service_accounts as create_service_account,
    post_v5_service_accounts_by_service_account_rotate_secret as rotate_service_account_secret,
    post_v5_service_accounts_issue as issue_service_account, post_v5_speed_tests as create_speed_test,
    post_v5_users as create_user, post_v5_users_by_user_disable as disable_user, post_v5_users_by_user_enable as enable_user,
    post_v5_users_by_user_reset_mfa as reset_user_mfa, post_v5_users_by_user_reset_secret as reset_user_secret,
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
        .register::<check_pool_config::PostV5PoolsCheckConfig, _>(recorder())
        .register::<enter_pool_maintenance::PostV5PoolsEnterMaintenance, _>(recorder())
        .register::<exit_pool_maintenance::PostV5PoolsExitMaintenance, _>(recorder())
        .register::<preflight_pool_reload::PostV5PoolsPreflightReload, _>(recorder())
        .register::<create_heal_job::PostV5HealJobs, _>(recorder())
        .register::<cancel_heal_job::PostV5HealJobsByJobCancel, _>(recorder())
        .register::<discard_delete_residue::PostV5DeleteResiduesByResidueDiscard, _>(recorder())
}

pub(super) type Command = (Method, &'static str, &'static str, &'static str, usize, &'static str);

pub(super) const COMMANDS: [Command; 74] = [
    (
        Method::POST,
        "serviceAccounts",
        "",
        "rustfs:PostV5ServiceAccounts",
        64 * 1024,
        "admin:CreateServiceAccount",
    ),
    (
        Method::POST,
        "serviceAccounts:issue",
        "",
        "rustfs:PostV5ServiceAccountsIssue",
        64 * 1024,
        "admin:CreateServiceAccount",
    ),
    (
        Method::PATCH,
        "serviceAccounts/child-42",
        "updateMask=description&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5ServiceAccountsByServiceAccount",
        64 * 1024,
        "admin:UpdateServiceAccount",
    ),
    (
        Method::POST,
        "serviceAccounts/child-42:rotateSecret",
        "",
        "rustfs:PostV5ServiceAccountsByServiceAccountRotateSecret",
        16 * 1024,
        "admin:UpdateServiceAccount",
    ),
    (Method::POST, "kms:start", "", "rustfs:PostV5KmsStart", 16 * 1024, "kms:ServiceControl"),
    (Method::POST, "kms:stop", "", "rustfs:PostV5KmsStop", 16 * 1024, "kms:ServiceControl"),
    (Method::POST, "kms:reload", "", "rustfs:PostV5KmsReload", 16 * 1024, "kms:ServiceControl"),
    (
        Method::POST,
        "kms:clearCache",
        "",
        "rustfs:PostV5KmsClearCache",
        16 * 1024,
        "kms:ClearCache",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:destroy",
        "",
        "rustfs:PostV5KmsKeysByKeyDestroy",
        16 * 1024,
        "kms:DeleteKey",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:generateDataKey",
        "",
        "rustfs:PostV5KmsKeysByKeyGenerateDataKey",
        16 * 1024,
        "kms:GenerateDataKey",
    ),
    (Method::POST, "kms:rekey", "", "rustfs:PostV5KmsRekey", 16 * 1024, "kms:Rekey"),
    (
        Method::POST,
        "users/alice:resetMfa",
        "",
        "rustfs:PostV5UsersByUserResetMfa",
        16 * 1024,
        "admin:EnableUser",
    ),
    (
        Method::PATCH,
        "kmsKeys/key-34",
        "updateMask=description&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5KmsKeysByKey",
        16 * 1024,
        "kms:UpdateKeyDescription",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:addTags",
        "",
        "rustfs:PostV5KmsKeysByKeyAddTags",
        16 * 1024,
        "kms:TagResource",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:removeTags",
        "",
        "rustfs:PostV5KmsKeysByKeyRemoveTags",
        16 * 1024,
        "kms:UntagResource",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:enable",
        "",
        "rustfs:PostV5KmsKeysByKeyEnable",
        16 * 1024,
        "kms:EnableKey",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:disable",
        "",
        "rustfs:PostV5KmsKeysByKeyDisable",
        16 * 1024,
        "kms:DisableKey",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:scheduleDeletion",
        "",
        "rustfs:PostV5KmsKeysByKeyScheduleDeletion",
        16 * 1024,
        "kms:DeleteKey",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:cancelDeletion",
        "",
        "rustfs:PostV5KmsKeysByKeyCancelDeletion",
        16 * 1024,
        "kms:DeleteKey",
    ),
    (
        Method::POST,
        "kmsKeys/key-34:rotate",
        "",
        "rustfs:PostV5KmsKeysByKeyRotate",
        16 * 1024,
        "kms:RotateKey",
    ),
    (
        Method::POST,
        "batchJobs",
        "validateOnly=true&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5BatchJobs",
        16 * 1024,
        "admin:StartBatchJob",
    ),
    (
        Method::POST,
        "batchJobs/f4951fd4-0a4b-43e7-860b-e70b744a9812:cancel",
        "",
        "rustfs:PostV5BatchJobsByJobCancel",
        16 * 1024,
        "admin:CancelBatchJob",
    ),
    (
        Method::POST,
        "users",
        "userId=alice&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5Users",
        16 * 1024,
        "admin:CreateUser",
    ),
    (
        Method::POST,
        "users/alice:resetSecret",
        "",
        "rustfs:PostV5UsersByUserResetSecret",
        16 * 1024,
        "admin:CreateUser",
    ),
    (
        Method::PATCH,
        "configSections/scanner",
        "updateMask=values.speed&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5ConfigSectionsBySection",
        1024 * 1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::POST,
        "configSections/identity_openid:primary:reset",
        "",
        "rustfs:PostV5ConfigSectionsBySectionReset",
        1024 * 1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::POST,
        "auditTargets",
        "targetId=webhook%3Aprimary&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5AuditTargets",
        1024 * 1024,
        "admin:SetBucketTarget",
    ),
    (
        Method::PATCH,
        "auditTargets/webhook:primary",
        "updateMask=settings%2Ccredentials%2Cenabled&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5AuditTargetsByTarget",
        1024 * 1024,
        "admin:SetBucketTarget",
    ),
    (
        Method::POST,
        "notificationTargets",
        "targetId=webhook%3Aprimary&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5NotificationTargets",
        1024 * 1024,
        "admin:SetBucketTarget",
    ),
    (
        Method::PATCH,
        "notificationTargets/webhook:primary",
        "updateMask=settings%2Ccredentials%2Cenabled&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5NotificationTargetsByTarget",
        1024 * 1024,
        "admin:SetBucketTarget",
    ),
    (
        Method::POST,
        "users/alice:enable",
        "",
        "rustfs:PostV5UsersByUserEnable",
        16 * 1024,
        "admin:EnableUser",
    ),
    (
        Method::POST,
        "users/alice:disable",
        "",
        "rustfs:PostV5UsersByUserDisable",
        16 * 1024,
        "admin:DisableUser",
    ),
    (
        Method::POST,
        "policyBindings:attach",
        "",
        "rustfs:PostV5PolicyBindingsAttach",
        64 * 1024,
        "admin:AttachUserOrGroupPolicy",
    ),
    (
        Method::POST,
        "policyBindings:detach",
        "",
        "rustfs:PostV5PolicyBindingsDetach",
        64 * 1024,
        "admin:AttachUserOrGroupPolicy",
    ),
    (
        Method::POST,
        "policyBindings:replace",
        "",
        "rustfs:PostV5PolicyBindingsReplace",
        64 * 1024,
        "admin:AttachUserOrGroupPolicy",
    ),
    (
        Method::POST,
        "pluginInstances",
        "instanceId=relay&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5PluginInstances",
        1024 * 1024,
        "admin:SetBucketTarget",
    ),
    (
        Method::PATCH,
        "pluginInstances/relay",
        "updateMask=keyValues&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5PluginInstancesByInstance",
        1024 * 1024,
        "admin:SetBucketTarget",
    ),
    (
        Method::POST,
        "profiles",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5Profiles",
        16 * 1024,
        "admin:Profiling",
    ),
    (
        Method::POST,
        "profiles/f4951fd4-0a4b-43e7-860b-e70b744a9812:stop",
        "",
        "rustfs:PostV5ProfilesByProfileStop",
        16 * 1024,
        "admin:Profiling",
    ),
    (
        Method::POST,
        "policies",
        "policyId=backup&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5Policies",
        1024 * 1024,
        "admin:CreatePolicy",
    ),
    (
        Method::PATCH,
        "policies/backup",
        "updateMask=document&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5PoliciesByPolicy",
        1024 * 1024,
        "admin:CreatePolicy",
    ),
    (
        Method::PATCH,
        "storageUnits",
        "updateMask=mode&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5StorageUnits",
        1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::PATCH,
        "moduleSwitches",
        "updateMask=switches&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5ModuleSwitches",
        1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::POST,
        "speedTests",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5SpeedTests",
        4 * 1024,
        "admin:OBDInfo",
    ),
    (
        Method::POST,
        "policyBindings:search",
        "",
        "rustfs:PostV5PolicyBindingsSearch",
        64 * 1024,
        "admin:ListGroups",
    ),
    (
        Method::POST,
        "locks/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb:forceUnlock",
        "",
        "rustfs:PostV5LocksByLockForceUnlock",
        4 * 1024,
        "admin:ForceUnlock",
    ),
    (
        Method::POST,
        "healResponsibilities/b953f371-9337-485b-88e7-55ea90ba3143:refresh",
        "",
        "rustfs:PostV5HealResponsibilitiesByResponsibilityRefresh",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "healResponsibilities/b953f371-9337-485b-88e7-55ea90ba3143:recheck",
        "",
        "rustfs:PostV5HealResponsibilitiesByResponsibilityRecheck",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "healResponsibilities/b953f371-9337-485b-88e7-55ea90ba3143:acceptUnverifiedRisk",
        "",
        "rustfs:PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/healResponsibilities/b953f371-9337-485b-88e7-55ea90ba3143:refresh",
        "",
        "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/healResponsibilities/b953f371-9337-485b-88e7-55ea90ba3143:recheck",
        "",
        "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/healResponsibilities/b953f371-9337-485b-88e7-55ea90ba3143:acceptUnverifiedRisk",
        "",
        "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "kmsKeys",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5KmsKeys",
        16 * 1024,
        "kms:Configure",
    ),
    (
        Method::PATCH,
        "kms/config",
        "updateMask=defaultKey&requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PatchV5KmsConfig",
        16 * 1024,
        "kms:Configure",
    ),
    (
        Method::POST,
        "nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:freeze",
        "",
        "rustfs:PostV5NodesByNodeFreeze",
        16 * 1024,
        "admin:ServiceFreeze",
    ),
    (
        Method::POST,
        "nodes/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:unfreeze",
        "",
        "rustfs:PostV5NodesByNodeUnfreeze",
        16 * 1024,
        "admin:ServiceFreeze",
    ),
    (
        Method::POST,
        "objectDataCache:flush",
        "",
        "rustfs:PostV5ObjectDataCacheFlush",
        16 * 1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::POST,
        "decommissions",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5Decommissions",
        16 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "decommissions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:cancel",
        "",
        "rustfs:PostV5DecommissionsByDecommissionCancel",
        16 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "decommissions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:clear",
        "",
        "rustfs:PostV5DecommissionsByDecommissionClear",
        16 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "cluster:startRebalance",
        "",
        "rustfs:PostV5ClusterStartRebalance",
        16 * 1024,
        "admin:Rebalance",
    ),
    (
        Method::POST,
        "diagnosticReports",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5DiagnosticReports",
        16 * 1024,
        "admin:OBDInfo",
    ),
    (
        Method::POST,
        "pools:reload",
        "",
        "rustfs:PostV5PoolsReload",
        512 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "nodes/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee:restart",
        "",
        "rustfs:PostV5NodesByNodeRestart",
        16 * 1024,
        "admin:ServiceRestart",
    ),
    (
        Method::POST,
        "nodes/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee:stop",
        "",
        "rustfs:PostV5NodesByNodeStop",
        16 * 1024,
        "admin:ServiceStop",
    ),
    (
        Method::POST,
        "scanner:resetCycle",
        "",
        "rustfs:PostV5ScannerResetCycle",
        16 * 1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::POST,
        "scanner:resetUsage",
        "",
        "rustfs:PostV5ScannerResetUsage",
        16 * 1024,
        "admin:ConfigUpdate",
    ),
    (
        Method::POST,
        "pools:checkConfig",
        "",
        "rustfs:PostV5PoolsCheckConfig",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "pools:enterMaintenance",
        "",
        "rustfs:PostV5PoolsEnterMaintenance",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "pools:exitMaintenance",
        "",
        "rustfs:PostV5PoolsExitMaintenance",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "pools:preflightReload",
        "",
        "rustfs:PostV5PoolsPreflightReload",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "healJobs",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5HealJobs",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "healJobs/b953f371-9337-485b-88e7-55ea90ba3143:cancel",
        "",
        "rustfs:PostV5HealJobsByJobCancel",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "deleteResidues/residue-id:discard",
        "",
        "rustfs:PostV5DeleteResiduesByResidueDiscard",
        16 * 1024,
        "admin:Heal",
    ),
];
