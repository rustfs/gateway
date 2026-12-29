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

//! Admin v5 identity, KMS recovery and plugin delegation requests.
//!
//! Responsible for: contextual actions and checks retained by the host.
//! NOT responsible for: executing the operations or expanding user privileges.
//! Upstream: the host route inventory. Downstream: native authorization rulings.

use super::{Retained, Ruling, one, ruling};

pub(super) const ACTIONS: &[Ruling] = &[ruling(
    "POST",
    "/rustfs/admin/v5/serviceAccounts:batchDelete",
    "ContextualAuthorization",
    &[one("admin:RemoveServiceAccount")],
)];

pub(super) const CHECKS: &[Retained] = &[
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/identityProviders",
        checks: &["oidc-create"],
        hand_on_body: false,
        note: "Require management of OpenID configuration and validate the provider ID before creating a local configuration.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/identityProviders/{provider}",
        checks: &["oidc-update"],
        hand_on_body: false,
        note: "Recheck the provider type, update mask, saved revision and both configuration permissions.",
    },
    Retained {
        method: "DELETE",
        path: "/rustfs/admin/v5/identityProviders/{provider}",
        checks: &["oidc-delete"],
        hand_on_body: false,
        note: "Bind removal to the provider ID and current revision under both configuration permissions.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/identityProviders:validate",
        checks: &["oidc-probe"],
        hand_on_body: false,
        note: "Validate the submitted OpenID settings without modifying the saved provider.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/identityProviders/{provider}:revokeTokens",
        checks: &["oidc-revoke"],
        hand_on_body: false,
        note: "Match the provider and signed subject before revoking sessions. Recheck actor-specific permissions.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsBackups",
        checks: &["kms-backup-archive"],
        hand_on_body: false,
        note: "Archive only a local key store, with separate encryption and a caller-bound artifact.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsRestores:validate",
        checks: &["kms-restore-validation"],
        hand_on_body: false,
        note: "Verify the restore-purpose upload, manifest and target without installing any keys.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsRestores",
        checks: &["kms-restore-plan"],
        hand_on_body: false,
        note: "Bind the restore to a validated archive and target. Retain partial outcomes and the original claim.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsRestores/{restore}:abort",
        checks: &["kms-restore-abort"],
        hand_on_body: false,
        note: "Require the original restore, local staging identity and current revision before cleanup.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsLocalBackups",
        checks: &["kms-local-backup"],
        hand_on_body: false,
        note: "Confine the encrypted backup bundle to the configured local backup root.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsLocalRestores:validate",
        checks: &["kms-local-restore-validation"],
        hand_on_body: false,
        note: "Check the local bundle and target without installing keys.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsLocalRestores",
        checks: &["kms-local-restore"],
        hand_on_body: false,
        note: "Require explicit confirmation of the backup identity and conflict policy before restoring keys.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/kmsLocalRestores:abort",
        checks: &["kms-local-restore-abort"],
        hand_on_body: false,
        note: "Check the confirmed target key directory before rolling back the interrupted restore.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pluginDelegations",
        checks: &["delegation-owner"],
        hand_on_body: false,
        note: "Resolve the original user and check the signing snapshot, restrictions and expiry before saving.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}",
        checks: &["delegation-read"],
        hand_on_body: false,
        note: "Return an active delegation only to the original IAM owner.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}:issueAttempt",
        checks: &["delegation-broker"],
        hand_on_body: false,
        note: "Only the configured broker may request an attempt for the current delegation and input version.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}:revoke",
        checks: &["delegation-revoke"],
        hand_on_body: false,
        note: "Validate the original owner and immutable revision before persisting revocation.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/policyBindings:batchReplace",
        checks: &["batch-policy-bindings"],
        hand_on_body: false,
        note: "Reauthorize each replacement, retaining per-subject revisions and operation results.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/users:batchDelete",
        checks: &["batch-user-deletion"],
        hand_on_body: false,
        note: "Recheck the caller, user identity and revision on every deletion.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/serviceAccounts:batchDelete",
        checks: &["batch-service-account-deletion"],
        hand_on_body: false,
        note: "Retain the original parent and self-service checks for every service account in the batch.",
    },
];
