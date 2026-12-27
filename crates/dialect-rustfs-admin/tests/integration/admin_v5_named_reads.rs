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
