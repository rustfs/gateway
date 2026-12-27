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

//! Admin v5 self-service, user MFA reset and KMS key mutations.
//!
//! Responsible for: caller-only rulings and checks retained by these handlers.
//! NOT responsible for: repeating inventory actions or enforcing key state transitions.
//! Upstream: the RustFS account and key handlers. Downstream: native authorization rulings.

use super::{Retained, Ruling, own, ruling};

pub(super) const ACTIONS: &[Ruling] = &[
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
