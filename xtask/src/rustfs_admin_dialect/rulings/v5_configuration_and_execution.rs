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

//! Admin v5 configuration, IAM import, user access, inspection and manual runs.
//!
//! Responsible for: declaring the actions and validation left to the host.
//! NOT responsible for: modifying user access or dispatching jobs.
//! Upstream: the host route inventory. Downstream: native authorization rulings.

use super::{Retained, Ruling, any_of, ruling};

pub(super) const UPLOAD_ACTIONS: &[super::Form] = &[any_of(&[
    "admin:ImportIAM",
    "admin:ImportBucketMetadata",
    "kms:Restore",
    "admin:TLSCertificatePublish",
    "admin:InspectData",
])];
pub(super) const ARTIFACT_ACTIONS: &[super::Form] = &[any_of(&[
    "admin:ExportIAM",
    "admin:ExportBucketMetadata",
    "admin:SetTier",
    "admin:ReplicationDiff",
    "admin:OBDInfo",
    "admin:Profiling",
    "kms:Backup",
    "admin:InspectData",
])];

pub(super) const ACTIONS: &[Ruling] = &[ruling(
    "POST",
    "/rustfs/admin/v5/users/{user}:setAccess",
    "MultipleActions",
    &[any_of(&[
        "admin:AttachUserOrGroupPolicy",
        "admin:AddUserToGroup",
        "admin:RemoveUserFromGroup",
    ])],
)];

pub(super) const CHECKS: &[Retained] = &[
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/configuration",
        checks: &["configuration-read"],
        hand_on_body: false,
        note: "Keep sensitive sections masked and require the OpenID permission before returning those settings.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/configuration",
        checks: &["configuration-update"],
        hand_on_body: false,
        note: "Check the live revision, update mask and section-specific permissions before writing local settings.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/configRevisions/{revision}:restore",
        checks: &["revision-restore"],
        hand_on_body: false,
        note: "Recheck access to the saved revision and its settings before replacing the local configuration.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/configRevisions:purge",
        checks: &["revision-purge"],
        hand_on_body: false,
        note: "Check the requested revision set and caller before removing history.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/iamImports",
        checks: &["iam-import"],
        hand_on_body: false,
        note: "Require the same caller, upload purpose and digest for validation and the confirmed IAM import.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/users/{user}:setAccess",
        checks: &["user-access"],
        hand_on_body: false,
        note: "Require every applicable policy and membership action, then compare the access revision before applying changes.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/inspectionArchives",
        checks: &["inspection-archive"],
        hand_on_body: false,
        note: "Require inspection permission for every target and bind the supplied encryption key to its owner.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/tlsCertificate:publish",
        checks: &["tls-publication"],
        hand_on_body: false,
        note: "Bind publication to the TLS upload, its revision and the authorized certificate publisher.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}/runs",
        checks: &["run-submission"],
        hand_on_body: false,
        note: "Check the active delegation, signing owner and exact input version before submitting to the configured runner.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}/runs",
        checks: &["run-list"],
        hand_on_body: false,
        note: "Bind filtering and continuation to the owner and immutable delegation revision.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}/runs/{run}",
        checks: &["run-read"],
        hand_on_body: false,
        note: "Read only a run belonging to the signing owner and delegation revision.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}/runs/{run}/events",
        checks: &["run-events"],
        hand_on_body: false,
        note: "Limit event history to one authorized run, with an owner-bound continuation token.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}/runs/{run}:cancel",
        checks: &["run-cancellation"],
        hand_on_body: false,
        note: "Require the signing owner, delegation revision and current run state and epoch.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pluginDelegations/{delegation}/runs/{run}:replay",
        checks: &["run-replay"],
        hand_on_body: false,
        note: "Require an active delegation, an authorized origin and a bounded replay deadline.",
    },
];
