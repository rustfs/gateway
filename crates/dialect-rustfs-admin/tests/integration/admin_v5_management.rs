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

//! Native management operation bindings.
//!
//! Responsible for: checking exact paths, actions, body modes and retained checks.
//! NOT responsible for: executing the host operations.
//! Upstream: native dialect and resolver. Downstream: integration assertions.

use std::collections::BTreeSet;

use super::{BodyKind, native, resolver};

#[test]
fn native_v5_transports_stay_with_the_host_and_site_bindings_keep_their_action() {
    let transports = native::STAYING
        .iter()
        .filter(|route| {
            ["/rustfs/admin/peer/v5/", "/rustfs/admin/auth/v5/", "/rustfs/admin/media/v5/"]
                .iter()
                .any(|prefix| route.path.starts_with(prefix))
        })
        .map(|route| (route.method, route.path))
        .collect::<BTreeSet<_>>();
    assert_eq!(transports.len(), 27);
    for transport in [
        ("POST", "/rustfs/admin/auth/v5/oidc/backchannel-logout/{provider_id}"),
        ("GET", "/rustfs/admin/media/v5/replicaRepair"),
        ("POST", "/rustfs/admin/media/v5/replicaRepair"),
    ] {
        assert!(transports.contains(&transport), "missing host transport {transport:?}");
        let (_, path) = transport;
        assert!(
            !native::ROUTES
                .iter()
                .any(|route| route.path == path || route.alias == Some(path))
        );
    }
    for (method, path) in transports {
        assert!(
            !native::ROUTES
                .iter()
                .any(|row| row.method == method && (row.path == path || row.alias == Some(path))),
            "{method} {path} must be handled by the host"
        );
    }
    for method in ["GET", "PUT"] {
        let binding = native::ROUTES
            .iter()
            .find(|row| row.method == method && row.path == "/rustfs/admin/v5/siteReplication/adminEndpoint")
            .expect("site management endpoint");
        assert_eq!(binding.action, "admin:SiteReplicationAdd");
        assert_eq!(binding.alias, None);
    }
}

#[test]
fn management_mutations_bind_the_exact_target_and_original_body_mode() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let data = resolver(None);
    for (method, path, operation, action, body, check) in [
        (
            "GET",
            "configSections/{section}",
            "rustfs:GetV5ConfigSectionsBySection",
            "admin:ConfigUpdate",
            BodyKind::NotRead,
            "config-section-view",
        ),
        (
            "GET",
            "configSchemas/{schema}",
            "rustfs:GetV5ConfigSchemasBySchema",
            "admin:ConfigUpdate",
            BodyKind::NotRead,
            "config-schema-fields",
        ),
        (
            "GET",
            "configRevisions",
            "rustfs:GetV5ConfigRevisions",
            "admin:ConfigUpdate",
            BodyKind::NotRead,
            "config-revision-page",
        ),
        (
            "PATCH",
            "configSections/{section}",
            "rustfs:PatchV5ConfigSectionsBySection",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "config-section-update",
        ),
        (
            "POST",
            "configSections/{section}:reset",
            "rustfs:PostV5ConfigSectionsBySectionReset",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "config-section-reset",
        ),
        (
            "POST",
            "users",
            "rustfs:PostV5Users",
            "admin:CreateUser",
            BodyKind::Buffered,
            "local-user-create",
        ),
        (
            "POST",
            "users/{user}:resetSecret",
            "rustfs:PostV5UsersByUserResetSecret",
            "admin:CreateUser",
            BodyKind::Buffered,
            "local-user-secret-reset",
        ),
        (
            "GET",
            "batchJobs",
            "rustfs:GetV5BatchJobs",
            "admin:ListBatchJobs",
            BodyKind::NotRead,
            "batch-job-list",
        ),
        (
            "GET",
            "batchJobs/{job}",
            "rustfs:GetV5BatchJobsByJob",
            "admin:DescribeBatchJob",
            BodyKind::NotRead,
            "batch-job-owner",
        ),
        (
            "GET",
            "batchJobs/{job}/status",
            "rustfs:GetV5BatchJobsByJobStatus",
            "admin:DescribeBatchJob",
            BodyKind::NotRead,
            "batch-job-progress",
        ),
        (
            "POST",
            "batchJobs",
            "rustfs:PostV5BatchJobs",
            "admin:StartBatchJob",
            BodyKind::Buffered,
            "batch-job-admission",
        ),
        (
            "POST",
            "batchJobs/{job}:cancel",
            "rustfs:PostV5BatchJobsByJobCancel",
            "admin:CancelBatchJob",
            BodyKind::Buffered,
            "batch-job-cancellation",
        ),
        (
            "POST",
            "users/{user}:resetMfa",
            "rustfs:PostV5UsersByUserResetMfa",
            "admin:EnableUser",
            BodyKind::Buffered,
            "user-mfa-reset",
        ),
        (
            "PATCH",
            "kmsKeys/{key}",
            "rustfs:PatchV5KmsKeysByKey",
            "kms:UpdateKeyDescription",
            BodyKind::Buffered,
            "kms-key-description",
        ),
        (
            "POST",
            "kmsKeys/{key}:addTags",
            "rustfs:PostV5KmsKeysByKeyAddTags",
            "kms:TagResource",
            BodyKind::Buffered,
            "kms-key-add-tags",
        ),
        (
            "POST",
            "kmsKeys/{key}:removeTags",
            "rustfs:PostV5KmsKeysByKeyRemoveTags",
            "kms:UntagResource",
            BodyKind::Buffered,
            "kms-key-remove-tags",
        ),
        (
            "POST",
            "kmsKeys/{key}:enable",
            "rustfs:PostV5KmsKeysByKeyEnable",
            "kms:EnableKey",
            BodyKind::Buffered,
            "kms-key-enable",
        ),
        (
            "POST",
            "kmsKeys/{key}:disable",
            "rustfs:PostV5KmsKeysByKeyDisable",
            "kms:DisableKey",
            BodyKind::Buffered,
            "kms-key-disable",
        ),
        (
            "POST",
            "kmsKeys/{key}:scheduleDeletion",
            "rustfs:PostV5KmsKeysByKeyScheduleDeletion",
            "kms:DeleteKey",
            BodyKind::Buffered,
            "kms-key-schedule-deletion",
        ),
        (
            "POST",
            "kmsKeys/{key}:cancelDeletion",
            "rustfs:PostV5KmsKeysByKeyCancelDeletion",
            "kms:DeleteKey",
            BodyKind::Buffered,
            "kms-key-cancel-deletion",
        ),
        (
            "POST",
            "kmsKeys/{key}:rotate",
            "rustfs:PostV5KmsKeysByKeyRotate",
            "kms:RotateKey",
            BodyKind::Buffered,
            "kms-key-rotation",
        ),
        (
            "POST",
            "serviceAccounts",
            "rustfs:PostV5ServiceAccounts",
            "admin:CreateServiceAccount",
            BodyKind::Buffered,
            "service-account-create",
        ),
        (
            "POST",
            "serviceAccounts:issue",
            "rustfs:PostV5ServiceAccountsIssue",
            "admin:CreateServiceAccount",
            BodyKind::Buffered,
            "service-account-issue",
        ),
        (
            "PATCH",
            "serviceAccounts/{service_account}",
            "rustfs:PatchV5ServiceAccountsByServiceAccount",
            "admin:UpdateServiceAccount",
            BodyKind::Buffered,
            "service-account-update",
        ),
        (
            "POST",
            "serviceAccounts/{service_account}:rotateSecret",
            "rustfs:PostV5ServiceAccountsByServiceAccountRotateSecret",
            "admin:UpdateServiceAccount",
            BodyKind::Buffered,
            "service-account-rotation",
        ),
        (
            "DELETE",
            "serviceAccounts/{service_account}",
            "rustfs:DeleteV5ServiceAccountsByServiceAccount",
            "admin:RemoveServiceAccount",
            BodyKind::NotRead,
            "service-account-delete",
        ),
        (
            "POST",
            "kms:start",
            "rustfs:PostV5KmsStart",
            "kms:ServiceControl",
            BodyKind::Buffered,
            "kms-service-start",
        ),
        (
            "POST",
            "kms:stop",
            "rustfs:PostV5KmsStop",
            "kms:ServiceControl",
            BodyKind::Buffered,
            "kms-service-stop",
        ),
        (
            "POST",
            "kms:reload",
            "rustfs:PostV5KmsReload",
            "kms:ServiceControl",
            BodyKind::Buffered,
            "kms-service-reload",
        ),
        (
            "POST",
            "kms:clearCache",
            "rustfs:PostV5KmsClearCache",
            "kms:ClearCache",
            BodyKind::Buffered,
            "kms-cache-clear",
        ),
        (
            "POST",
            "kmsKeys/{key}:destroy",
            "rustfs:PostV5KmsKeysByKeyDestroy",
            "kms:DeleteKey",
            BodyKind::Buffered,
            "kms-key-destroy",
        ),
        (
            "POST",
            "kmsKeys/{key}:generateDataKey",
            "rustfs:PostV5KmsKeysByKeyGenerateDataKey",
            "kms:GenerateDataKey",
            BodyKind::Buffered,
            "kms-data-key",
        ),
        ("POST", "kms:rekey", "rustfs:PostV5KmsRekey", "kms:Rekey", BodyKind::Buffered, "kms-rekey"),
        (
            "POST",
            "identityProviders",
            "rustfs:PostV5IdentityProviders",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "oidc-create",
        ),
        (
            "PATCH",
            "identityProviders/{provider}",
            "rustfs:PatchV5IdentityProvidersByProvider",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "oidc-update",
        ),
        (
            "DELETE",
            "identityProviders/{provider}",
            "rustfs:DeleteV5IdentityProvidersByProvider",
            "admin:ConfigUpdate",
            BodyKind::NotRead,
            "oidc-delete",
        ),
        (
            "POST",
            "identityProviders:validate",
            "rustfs:PostV5IdentityProvidersValidate",
            "admin:ServerInfo",
            BodyKind::Buffered,
            "oidc-probe",
        ),
        (
            "POST",
            "identityProviders/{provider}:revokeTokens",
            "rustfs:PostV5IdentityProvidersByProviderRevokeTokens",
            "admin:RemoveServiceAccount",
            BodyKind::Buffered,
            "oidc-revoke",
        ),
        (
            "POST",
            "kmsBackups",
            "rustfs:PostV5KmsBackups",
            "kms:Backup",
            BodyKind::Buffered,
            "kms-backup-archive",
        ),
        (
            "POST",
            "kmsRestores:validate",
            "rustfs:PostV5KmsRestoresValidate",
            "kms:Restore",
            BodyKind::Buffered,
            "kms-restore-validation",
        ),
        (
            "POST",
            "kmsRestores",
            "rustfs:PostV5KmsRestores",
            "kms:Restore",
            BodyKind::Buffered,
            "kms-restore-plan",
        ),
        (
            "POST",
            "kmsRestores/{restore}:abort",
            "rustfs:PostV5KmsRestoresByRestoreAbort",
            "kms:Restore",
            BodyKind::Buffered,
            "kms-restore-abort",
        ),
        (
            "POST",
            "kmsLocalBackups",
            "rustfs:PostV5KmsLocalBackups",
            "kms:Backup",
            BodyKind::Buffered,
            "kms-local-backup",
        ),
        (
            "POST",
            "kmsLocalRestores:validate",
            "rustfs:PostV5KmsLocalRestoresValidate",
            "kms:Restore",
            BodyKind::Buffered,
            "kms-local-restore-validation",
        ),
        (
            "POST",
            "kmsLocalRestores",
            "rustfs:PostV5KmsLocalRestores",
            "kms:Restore",
            BodyKind::Buffered,
            "kms-local-restore",
        ),
        (
            "POST",
            "kmsLocalRestores:abort",
            "rustfs:PostV5KmsLocalRestoresAbort",
            "kms:Restore",
            BodyKind::Buffered,
            "kms-local-restore-abort",
        ),
        (
            "POST",
            "pluginDelegations",
            "rustfs:PostV5PluginDelegations",
            "admin:CreatePluginDelegation",
            BodyKind::Buffered,
            "delegation-owner",
        ),
        (
            "POST",
            "pluginDelegations/{delegation}:issueAttempt",
            "rustfs:PostV5PluginDelegationsByDelegationIssueAttempt",
            "admin:IssuePluginAttempt",
            BodyKind::Buffered,
            "delegation-broker",
        ),
        (
            "POST",
            "pluginDelegations/{delegation}:revoke",
            "rustfs:PostV5PluginDelegationsByDelegationRevoke",
            "admin:RevokePluginDelegation",
            BodyKind::Buffered,
            "delegation-revoke",
        ),
        (
            "POST",
            "policyBindings:batchReplace",
            "rustfs:PostV5PolicyBindingsBatchReplace",
            "admin:AttachUserOrGroupPolicy",
            BodyKind::Buffered,
            "batch-policy-bindings",
        ),
        (
            "POST",
            "users:batchDelete",
            "rustfs:PostV5UsersBatchDelete",
            "admin:DeleteUser",
            BodyKind::Buffered,
            "batch-user-deletion",
        ),
        (
            "POST",
            "serviceAccounts:batchDelete",
            "rustfs:PostV5ServiceAccountsBatchDelete",
            "admin:RemoveServiceAccount",
            BodyKind::Buffered,
            "batch-service-account-deletion",
        ),
        (
            "PATCH",
            "configuration",
            "rustfs:PatchV5Configuration",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "configuration-update",
        ),
        (
            "POST",
            "configRevisions/{revision}:restore",
            "rustfs:PostV5ConfigRevisionsByRevisionRestore",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "revision-restore",
        ),
        (
            "POST",
            "configRevisions:purge",
            "rustfs:PostV5ConfigRevisionsPurge",
            "admin:ConfigUpdate",
            BodyKind::Buffered,
            "revision-purge",
        ),
        (
            "POST",
            "iamImports",
            "rustfs:PostV5IamImports",
            "admin:ImportIAM",
            BodyKind::Buffered,
            "iam-import",
        ),
        (
            "POST",
            "users/{user}:setAccess",
            "rustfs:PostV5UsersByUserSetAccess",
            "anyOf(admin:AttachUserOrGroupPolicy, admin:AddUserToGroup, admin:RemoveUserFromGroup)",
            BodyKind::Buffered,
            "user-access",
        ),
        (
            "POST",
            "inspectionArchives",
            "rustfs:PostV5InspectionArchives",
            "admin:InspectData",
            BodyKind::Buffered,
            "inspection-archive",
        ),
        (
            "POST",
            "tlsCertificate:publish",
            "rustfs:PostV5TlsCertificatePublish",
            "admin:TLSCertificatePublish",
            BodyKind::Buffered,
            "tls-publication",
        ),
        (
            "POST",
            "pluginDelegations/{delegation}/runs",
            "rustfs:PostV5PluginDelegationsByDelegationRuns",
            "admin:SubmitPluginJob",
            BodyKind::Buffered,
            "run-submission",
        ),
        (
            "POST",
            "pluginDelegations/{delegation}/runs/{run}:cancel",
            "rustfs:PostV5PluginDelegationsByDelegationRunsByRunCancel",
            "admin:CancelPluginRun",
            BodyKind::Buffered,
            "run-cancellation",
        ),
        (
            "POST",
            "pluginDelegations/{delegation}/runs/{run}:replay",
            "rustfs:PostV5PluginDelegationsByDelegationRunsByRunReplay",
            "admin:ReplayPluginRun",
            BodyKind::Buffered,
            "run-replay",
        ),
        (
            "POST",
            "policyBindings:attach",
            "rustfs:PostV5PolicyBindingsAttach",
            "admin:AttachUserOrGroupPolicy",
            BodyKind::Buffered,
            "binding-attach-generation",
        ),
        (
            "POST",
            "policyBindings:detach",
            "rustfs:PostV5PolicyBindingsDetach",
            "admin:AttachUserOrGroupPolicy",
            BodyKind::Buffered,
            "binding-detach-generation",
        ),
        (
            "POST",
            "policyBindings:replace",
            "rustfs:PostV5PolicyBindingsReplace",
            "admin:AttachUserOrGroupPolicy",
            BodyKind::Buffered,
            "binding-replace-generation",
        ),
        (
            "POST",
            "pluginInstances",
            "rustfs:PostV5PluginInstances",
            "admin:SetBucketTarget",
            BodyKind::Buffered,
            "plugin-create-generation",
        ),
        (
            "PATCH",
            "pluginInstances/{instance}",
            "rustfs:PatchV5PluginInstancesByInstance",
            "admin:SetBucketTarget",
            BodyKind::Buffered,
            "plugin-update-revision",
        ),
        (
            "DELETE",
            "pluginInstances/{instance}",
            "rustfs:DeleteV5PluginInstancesByInstance",
            "admin:SetBucketTarget",
            BodyKind::NotRead,
            "plugin-delete-revision",
        ),
        (
            "POST",
            "profiles",
            "rustfs:PostV5Profiles",
            "admin:Profiling",
            BodyKind::Buffered,
            "bounded-local-profile",
        ),
        (
            "POST",
            "profiles/{profile}:stop",
            "rustfs:PostV5ProfilesByProfileStop",
            "admin:Profiling",
            BodyKind::Buffered,
            "stopped-profile-revision",
        ),
        (
            "POST",
            "auditTargets",
            "rustfs:PostV5AuditTargets",
            "admin:SetBucketTarget",
            BodyKind::Buffered,
            "audit-target-create",
        ),
        (
            "PATCH",
            "auditTargets/{target}",
            "rustfs:PatchV5AuditTargetsByTarget",
            "admin:SetBucketTarget",
            BodyKind::Buffered,
            "audit-target-update",
        ),
        (
            "DELETE",
            "auditTargets/{target}",
            "rustfs:DeleteV5AuditTargetsByTarget",
            "admin:SetBucketTarget",
            BodyKind::NotRead,
            "audit-target-delete",
        ),
        (
            "POST",
            "notificationTargets",
            "rustfs:PostV5NotificationTargets",
            "admin:SetBucketTarget",
            BodyKind::Buffered,
            "notification-target-create",
        ),
        (
            "PATCH",
            "notificationTargets/{target}",
            "rustfs:PatchV5NotificationTargetsByTarget",
            "admin:SetBucketTarget",
            BodyKind::Buffered,
            "notification-target-update",
        ),
        (
            "DELETE",
            "notificationTargets/{target}",
            "rustfs:DeleteV5NotificationTargetsByTarget",
            "admin:SetBucketTarget",
            BodyKind::NotRead,
            "notification-target-delete",
        ),
        (
            "POST",
            "users/{user}:enable",
            "rustfs:PostV5UsersByUserEnable",
            "admin:EnableUser",
            BodyKind::Buffered,
            "user-enable-revision",
        ),
        (
            "POST",
            "users/{user}:disable",
            "rustfs:PostV5UsersByUserDisable",
            "admin:DisableUser",
            BodyKind::Buffered,
            "user-disable-revision",
        ),
        (
            "DELETE",
            "users/{user}",
            "rustfs:DeleteV5UsersByUser",
            "admin:DeleteUser",
            BodyKind::NotRead,
            "user-delete-revision",
        ),
        (
            "POST",
            "policies",
            "rustfs:PostV5Policies",
            "admin:CreatePolicy",
            BodyKind::Buffered,
            "policy-create-generation",
        ),
        (
            "PATCH",
            "policies/{policy}",
            "rustfs:PatchV5PoliciesByPolicy",
            "admin:CreatePolicy",
            BodyKind::Buffered,
            "policy-document-revision",
        ),
        (
            "DELETE",
            "policies/{policy}",
            "rustfs:DeleteV5PoliciesByPolicy",
            "admin:DeletePolicy",
            BodyKind::NotRead,
            "unbound-policy-revision",
        ),
    ] {
        let path = format!("/rustfs/admin/v5/{path}");
        let target = path
            .replace("{policy}", "backup")
            .replace("{instance}", "relay")
            .replace("{service_account}", "child-42")
            .replace("{provider}", "oidc:primary")
            .replace("{delegation}", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .replace("{run}", "1fe19d64-3027-413f-929a-c86768851203")
            .replace("{revision}", "5a880128-4d96-4cb1-a45e-735bce9f3338")
            .replace("{restore}", "1fe19d64-3027-413f-929a-c86768851203")
            .replace("{key}", "key-34")
            .replace("{job}", "f4951fd4-0a4b-43e7-860b-e70b744a9812")
            .replace("{section}", "identity_openid:primary")
            .replace("{schema}", "scanner")
            .replace("{user}", "alice")
            .replace("{target}", "webhook:primary")
            .replace("{profile}", "f4951fd4-0a4b-43e7-860b-e70b744a9812");
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("management operation");
        assert_eq!(resolve(method, &target), Some(operation));
        assert_ne!(data(method, &target), Some(operation));
        assert_eq!(
            (row.method, row.path, row.action, row.request_body),
            (method, path.as_str(), action, body)
        );
        assert_eq!(row.retained, [check]);
        assert!(!row.anonymous && !row.caller_secret);
        assert!(row.alias.is_none() && row.query.is_none() && row.subject.is_none() && row.bucket.is_none());
        for other in [
            target.replace("/rustfs/", "/minio/"),
            target.replace("/v5/", "/v3/"),
            format!("{target}/extra"),
        ] {
            assert_ne!(resolve(method, &other), Some(operation));
        }
    }
}
