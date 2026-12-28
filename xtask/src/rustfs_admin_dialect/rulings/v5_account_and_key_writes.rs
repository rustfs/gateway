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

//! Admin v5 account actions, KMS controls and gateway key inspection.
//!
//! Responsible for: contextual rulings and checks retained by these handlers.
//! NOT responsible for: repeating inventory actions or enforcing key state transitions.
//! Upstream: the RustFS account and key handlers. Downstream: native authorization rulings.

use super::{Retained, Ruling, one, own, ruling};

pub(super) const ACTIONS: &[Ruling] = &[
    ruling(
        "PATCH",
        "/rustfs/admin/v5/serviceAccounts/{service_account}",
        "ContextualAuthorization",
        &[one("admin:UpdateServiceAccount")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/serviceAccounts/{service_account}:rotateSecret",
        "ContextualAuthorization",
        &[one("admin:UpdateServiceAccount")],
    ),
    ruling(
        "DELETE",
        "/rustfs/admin/v5/serviceAccounts/{service_account}",
        "ContextualAuthorization",
        &[one("admin:RemoveServiceAccount")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/account:changePassword",
        "ContextualAuthorization",
        &[own("rustfs:ChangeAccountPasswordV5")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/account/mfa:enroll",
        "ContextualAuthorization",
        &[own("rustfs:EnrollAccountMfaV5")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/account/mfa:activate",
        "ContextualAuthorization",
        &[own("rustfs:ActivateAccountMfaV5")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/account/mfa:disable",
        "ContextualAuthorization",
        &[own("rustfs:DisableAccountMfaV5")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/account/mfa:regenerateRecoveryCodes",
        "ContextualAuthorization",
        &[own("rustfs:RegenerateMfaRecoveryCodesV5")],
    ),
];

pub(super) const CHECKS: &[Retained] = &[
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/gatewayKeyInventory",
        checks: &["gateway-key-inventory"],
        hand_on_body: false,
        note: "Scan object names only and exclude vector storage buckets.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/serviceAccounts",
        checks: &["service-account-create"],
        hand_on_body: false,
        note: "Bind the target identity, any delegated creation permission and the supplied key pair.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/serviceAccounts:issue",
        checks: &["service-account-issue"],
        hand_on_body: false,
        note: "Verify the parent and delegated creation permission before generating a key pair once.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/serviceAccounts/{service_account}",
        checks: &["service-account-update"],
        hand_on_body: false,
        note: "Check ownership or administrator permission, explicit denies, the update mask and the current revision.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/serviceAccounts/{service_account}:rotateSecret",
        checks: &["service-account-rotation"],
        hand_on_body: false,
        note: "Recheck ownership or administrator permission and the revision before replacing a secret once.",
    },
    Retained {
        method: "DELETE",
        path: "/rustfs/admin/v5/serviceAccounts/{service_account}",
        checks: &["service-account-delete"],
        hand_on_body: false,
        note: "Check the current service account revision and owner or administrator permission before removal.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kms:start",
        checks: &["kms-service-start"],
        hand_on_body: false,
        note: "Check the observed service revision and load the configured provider.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kms:stop",
        checks: &["kms-service-stop"],
        hand_on_body: false,
        note: "Check the service revision before withdrawing the active provider.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kms:reload",
        checks: &["kms-service-reload"],
        hand_on_body: false,
        note: "Validate a replacement before publishing it against the observed service revision.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kms:clearCache",
        checks: &["kms-cache-clear"],
        hand_on_body: false,
        note: "Limit eviction to the selected service and key scope.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:destroy",
        checks: &["kms-key-destroy"],
        hand_on_body: false,
        note: "Check the deletion state, force-delete policy and key revision.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:generateDataKey",
        checks: &["kms-data-key"],
        hand_on_body: false,
        note: "Check the target key and data key specification without caching the plaintext response.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kms:rekey",
        checks: &["kms-rekey"],
        hand_on_body: false,
        note: "Bind the sweep to the selected buckets and the original request ID.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/account:changePassword",
        checks: &["account-password"],
        hand_on_body: false,
        note: "Verify the current local password and apply the caller's password policy before invalidating sessions.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/account/mfa:enroll",
        checks: &["account-mfa-enrollment"],
        hand_on_body: false,
        note: "Validate the caller and any required replacement proof before returning a new enrollment.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/account/mfa:activate",
        checks: &["account-mfa-activation"],
        hand_on_body: false,
        note: "Verify the pending enrollment and its code before issuing recovery codes once.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/account/mfa:disable",
        checks: &["account-mfa-disable"],
        hand_on_body: false,
        note: "Require the caller's password and second factor before removing MFA.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/account/mfa:regenerateRecoveryCodes",
        checks: &["account-mfa-recovery-codes"],
        hand_on_body: false,
        note: "Verify the caller's current factor and replace the previous recovery codes.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/users/{user}:resetMfa",
        checks: &["user-mfa-reset"],
        hand_on_body: false,
        note: "Verify the local user and its MFA revision before removing the enrollment.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/kmsKeys/{key}",
        checks: &["kms-key-description"],
        hand_on_body: false,
        note: "Require the description mask and current local key revision.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:addTags",
        checks: &["kms-key-add-tags"],
        hand_on_body: false,
        note: "Validate the tag set and current key revision before merging tags.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:removeTags",
        checks: &["kms-key-remove-tags"],
        hand_on_body: false,
        note: "Validate tag names and the current key revision before removal.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:enable",
        checks: &["kms-key-enable"],
        hand_on_body: false,
        note: "Check the local key revision and whether its state permits enabling.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:disable",
        checks: &["kms-key-disable"],
        hand_on_body: false,
        note: "Check the local key revision and whether its state permits disabling.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:scheduleDeletion",
        checks: &["kms-key-schedule-deletion"],
        hand_on_body: false,
        note: "Check the current key revision and the deletion window.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:cancelDeletion",
        checks: &["kms-key-cancel-deletion"],
        hand_on_body: false,
        note: "Require the current key revision and a pending deletion.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsKeys/{key}:rotate",
        checks: &["kms-key-rotation"],
        hand_on_body: false,
        note: "Check Vault support and the key revision before admitting rotation.",
    },
];
