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

//! Signed deletes bind the original resource, revision and request identifier.
//!
//! Responsible for: checking each delete route with the signed request fixture.
//! NOT responsible for: removing resources or evaluating their stored revisions.
//! Upstream: the native admin stack. Downstream: the golden test runner.

use super::signed_delete;

#[test]
fn deleting_a_tier_signs_its_etag_request_id_and_name() {
    signed_delete(
        "/rustfs/admin/v5/tiers/ARCHIVE",
        "/rustfs/admin/v5/tiers/SECOND",
        "rustfs:DeleteV5TiersByTier",
        "admin:SetTier",
        "admin:ListTier",
    );
}

#[test]
fn deleting_a_group_signs_its_etag_request_id_and_name() {
    signed_delete(
        "/rustfs/admin/v5/groups/engineering",
        "/rustfs/admin/v5/groups/second",
        "rustfs:DeleteV5GroupsByGroup",
        "admin:RemoveUserFromGroup",
        "admin:AddUserToGroup",
    );
}

#[test]
fn deleting_a_policy_signs_its_etag_request_id_and_name() {
    signed_delete(
        "/rustfs/admin/v5/policies/backup",
        "/rustfs/admin/v5/policies/second",
        "rustfs:DeleteV5PoliciesByPolicy",
        "admin:DeletePolicy",
        "admin:CreatePolicy",
    );
}

#[test]
fn deleting_a_plugin_instance_binds_the_target_and_its_revision() {
    signed_delete(
        "/rustfs/admin/v5/pluginInstances/relay",
        "/rustfs/admin/v5/pluginInstances/second",
        "rustfs:DeleteV5PluginInstancesByInstance",
        "admin:SetBucketTarget",
        "admin:GetBucketTarget",
    );
}

#[test]
fn delete_audit_target_binds_the_target_and_its_revision() {
    signed_delete(
        "/rustfs/admin/v5/auditTargets/webhook:primary",
        "/rustfs/admin/v5/auditTargets/second",
        "rustfs:DeleteV5AuditTargetsByTarget",
        "admin:SetBucketTarget",
        "admin:GetBucketTarget",
    );
}

#[test]
fn delete_notification_target_binds_the_target_and_its_revision() {
    signed_delete(
        "/rustfs/admin/v5/notificationTargets/webhook:primary",
        "/rustfs/admin/v5/notificationTargets/second",
        "rustfs:DeleteV5NotificationTargetsByTarget",
        "admin:SetBucketTarget",
        "admin:GetBucketTarget",
    );
}

#[test]
fn delete_user_binds_the_target_and_its_revision() {
    signed_delete(
        "/rustfs/admin/v5/users/alice",
        "/rustfs/admin/v5/users/second",
        "rustfs:DeleteV5UsersByUser",
        "admin:DeleteUser",
        "admin:GetUser",
    );
}

#[test]
fn deleting_a_service_account_binds_the_child_and_revision() {
    signed_delete(
        "/rustfs/admin/v5/serviceAccounts/child-42",
        "/rustfs/admin/v5/serviceAccounts/second",
        "rustfs:DeleteV5ServiceAccountsByServiceAccount",
        "admin:RemoveServiceAccount",
        "admin:ListServiceAccounts",
    );
}

#[test]
fn deleting_an_identity_provider_binds_the_provider_and_its_revision() {
    signed_delete(
        "/rustfs/admin/v5/identityProviders/oidc:primary",
        "/rustfs/admin/v5/identityProviders/oidc:secondary",
        "rustfs:DeleteV5IdentityProvidersByProvider",
        "admin:ConfigUpdate",
        "admin:ServerInfo",
    );
}
