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

//! V5 operation receipt authorization.
//!
//! Responsible for: the actions each operation endpoint can request and the checks retained by its handler.
//! NOT responsible for: choosing the required actions for a particular job.
//! Upstream: the RustFS operation handlers. Downstream: native authorization rulings.

use super::{Retained, Ruling, any_of, ruling};

const V5_OPERATION: &str = "/rustfs/admin/v5/operations/{operation}";
const V5_OPERATION_CANCEL: &str = "/rustfs/admin/v5/operations/{operation}:cancel";
const V5_OPERATION_RESULTS: &str = "/rustfs/admin/v5/operations/{operation}/results";
const V5_OPERATIONS: &str = "/rustfs/admin/v5/operations";

pub(super) const ACTIONS: &[Ruling] = &[
    ruling(
        "GET",
        V5_OPERATION,
        "ContextualAuthorization",
        &[any_of(&[
            "s3:GetReplicationConfiguration",
            "admin:Rebalance",
            "kms:Rekey",
            "admin:ExportIAM",
            "admin:AddUserToGroup",
            "admin:RemoveUserFromGroup",
            "s3:CreateBucket",
            "s3:PutBucketVersioning",
            "s3:PutBucketObjectLockConfiguration",
            "admin:SetBucketQuota",
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:GetObjectTagging",
            "s3:GetObjectVersionTagging",
            "s3:PutObjectTagging",
            "s3:AbortMultipartUpload",
            "kms:Decrypt",
            "kms:GenerateDataKey",
            "admin:GetBucketOnDemandMigration",
            "admin:SiteReplicationOperation",
            "admin:ExportBucketMetadata",
            "admin:ImportBucketMetadata",
            "admin:SetTier",
            "admin:ReplicationDiff",
            "admin:RepairReplicationMetadata",
            "admin:SiteReplicationAdd",
            "admin:SiteReplicationRemove",
            "admin:Decommission",
            "admin:ConfigUpdate",
            "admin:OBDInfo",
        ])],
    ),
    ruling(
        "POST",
        V5_OPERATION_CANCEL,
        "ContextualAuthorization",
        &[any_of(&[
            "admin:Rebalance",
            "kms:Rekey",
            "admin:AddUserToGroup",
            "admin:RemoveUserFromGroup",
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
        ])],
    ),
    ruling(
        "GET",
        V5_OPERATION_RESULTS,
        "ContextualAuthorization",
        &[any_of(&[
            "s3:GetReplicationConfiguration",
            "admin:AddUserToGroup",
            "admin:RemoveUserFromGroup",
            "admin:GetGroup",
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
        ])],
    ),
    ruling(
        "GET",
        V5_OPERATIONS,
        "ContextualAuthorization",
        &[any_of(&[
            "s3:GetReplicationConfiguration",
            "admin:AddUserToGroup",
            "admin:RemoveUserFromGroup",
            "s3:CreateBucket",
            "s3:PutBucketVersioning",
            "s3:PutBucketObjectLockConfiguration",
            "admin:SetBucketQuota",
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:GetObjectTagging",
            "s3:GetObjectVersionTagging",
            "s3:PutObjectTagging",
            "s3:AbortMultipartUpload",
            "kms:Decrypt",
            "kms:GenerateDataKey",
            "admin:GetBucketOnDemandMigration",
            "admin:SiteReplicationOperation",
            "admin:ImportBucketMetadata",
            "admin:SetTier",
            "admin:RepairReplicationMetadata",
            "admin:SiteReplicationAdd",
            "admin:SiteReplicationRemove",
            "admin:Decommission",
            "admin:ConfigUpdate",
            "admin:Rebalance",
            "admin:OBDInfo",
        ])],
    ),
];

pub(super) const CHECKS: &[Retained] = &[
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/decommissions",
        checks: &["decommission-sources"],
        hand_on_body: false,
        note: "Admit the full set of source pools against the expected local topology revision.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/decommissions/{decommission}:cancel",
        checks: &["decommission-cancel"],
        hand_on_body: false,
        note: "Match the source and its live generation under the movement lock before requesting cancellation.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/decommissions/{decommission}:clear",
        checks: &["decommission-clear"],
        hand_on_body: false,
        note: "Only clear a terminal record for the selected source revision.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/cluster:startRebalance",
        checks: &["rebalance-generation"],
        hand_on_body: false,
        note: "Bind the request to its run generation and check movement and maintenance fences.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/diagnosticReports",
        checks: &["diagnostic-report"],
        hand_on_body: false,
        note: "Limit sampling to the requested redacted sections and bind the report to its caller and expiry.",
    },
    Retained {
        method: "GET",
        path: V5_OPERATION,
        checks: &[
            "operation-owner-and-resource-read",
            "group-batch-owner-and-actions",
            "object-deletion-owner-and-actions",
            "bucket-provision-owner-and-actions",
            "object-transfer-owner-and-actions",
            "bucket-backfill-read-access",
            "site-network-operation-access",
            "quota-migration-operation-access",
            "artifact-source-permission",
            "bucket-metadata-import-scope",
            "tier-operation-access",
            "replication-repair-operation-access",
            "site-membership-operation-access",
            "pool-reload-operation-access",
            "scanner-reset-operation-access",
            "rebalance-operation-access",
            "diagnostic-report-operation-access",
            "site-repair-status-access",
        ],
        hand_on_body: false,
        note: "The handler checks the original bucket incarnation or run generation for resource operations. Group batches, bucket setups, deletions and transfers require the owner and recorded permissions. Backfill requires migration read access. The handler rechecks the caller and original site or quota permissions for network tests and quota migrations. Metadata imports and tier tasks require the corresponding original permissions. Legacy repairs and site membership changes require their original permissions. A site repair reference requires the site replication operation permission. Artifact lookups recheck the relevant export permission. Pool reloads require Decommission and scanner resets require ConfigUpdate for the original caller. Rebalance runs require Rebalance permission. Diagnostic reports require the owner and current OBDInfo permission.",
    },
    Retained {
        method: "POST",
        path: V5_OPERATION_CANCEL,
        checks: &[
            "operation-cancel-permission-and-run",
            "operation-cancel-request-claim",
            "group-batch-owner-and-actions",
            "object-deletion-owner-and-actions",
        ],
        hand_on_body: false,
        note: "The handler reauthorizes the operation kind and binds retries to the named run. Group batches and object deletions require their original owner and recorded permissions. Transfers cannot be canceled.",
    },
    Retained {
        method: "GET",
        path: V5_OPERATION_RESULTS,
        checks: &[
            "operation-owner-and-resource-read",
            "operation-results-page-scope",
            "group-batch-owner-and-actions",
            "object-deletion-owner-and-actions",
            "group-batch-result-read",
        ],
        hand_on_body: false,
        note: "The handler checks ownership and read access to the original bucket incarnation. Group results also require every recorded membership permission and GetGroup. Deletion results require the recorded object permissions.",
    },
    Retained {
        method: "GET",
        path: V5_OPERATIONS,
        checks: &[
            "operation-owner-and-resource-read",
            "operation-list-page-scope",
            "group-batch-owner-and-actions",
            "object-deletion-owner-and-actions",
            "bucket-provision-owner-and-actions",
            "object-transfer-owner-and-actions",
            "bucket-backfill-read-access",
            "site-network-operation-access",
            "quota-migration-operation-access",
            "bucket-metadata-import-scope",
            "tier-operation-access",
            "replication-repair-operation-access",
            "site-membership-operation-access",
            "pool-reload-operation-access",
            "scanner-reset-operation-access",
            "rebalance-operation-access",
            "diagnostic-report-operation-access",
        ],
        hand_on_body: false,
        note: "The handler paginates caller-owned operations after checking current resource access. Group batches, bucket setups, deletions and transfers require their recorded permissions. Backfill requires migration read access. The handler rechecks the caller and original site or quota permissions for network tests and quota migrations. Metadata imports and tier tasks require the corresponding original permissions. Legacy repairs and site membership changes require their original permissions. Pool reloads require Decommission and scanner resets require ConfigUpdate for the original caller. Rebalance runs require Rebalance permission. Diagnostic reports require the owner and current OBDInfo permission.",
    },
];
