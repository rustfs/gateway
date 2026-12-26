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

//! Native bucket, object and migration action authorization.
//!
//! Responsible for: binding each route to its possible actions and retaining resource-specific checks.
//! NOT responsible for: deciding which actions are required for a submitted selection.
//! Upstream: RustFS's v5 registrations. Downstream: the native rulings and retained checks.

use super::{Retained, Ruling, any_of, one, ruling};

const OBJECT_DELETIONS: &str = "/rustfs/admin/v5/buckets/{bucket}/objectDeletions";
const OBJECT_TRANSFERS: &str = "/rustfs/admin/v5/objectTransfers";
const DELETE_BUCKET: &str = "/rustfs/admin/v5/buckets/{bucket}";
const MODIFY_TAGS: &str = "/rustfs/admin/v5/buckets/{bucket}/objects:modifyTags";
const ZIP_DOWNLOADS: &str = "/rustfs/admin/v5/objectZipDownloads";

const HOURLY: &str = "/rustfs/admin/v5/buckets/{bucket}/hourlyLifecycle";
const USAGE: &str = "/rustfs/admin/v5/buckets/{bucket}/usage";

const QUOTA_CHECK: &str = "/rustfs/admin/v5/buckets/{bucket}/quota:check";

pub(super) const ACTIONS: &[Ruling] = &[
    ruling(
        "POST",
        "/rustfs/admin/v5/bucketMetadataExports",
        "ContextualAuthorization",
        &[one("admin:ExportBucketMetadata")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/bucketMetadataImports",
        "ContextualAuthorization",
        &[one("admin:ImportBucketMetadata")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/replicationDiffs",
        "ContextualAuthorization",
        &[one("admin:ReplicationDiff")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/legacyReplicaMetadata:repair",
        "ContextualAuthorization",
        &[one("admin:RepairReplicationMetadata")],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/buckets/{bucket}:repairReplicaMetadata",
        "MultipleActions",
        &[any_of(&[
            "admin:RepairReplicationMetadata",
            "s3:ReplicateTags",
            "s3:ReplicateObject",
        ])],
    ),
    ruling(
        "POST",
        "/rustfs/admin/v5/buckets/{bucket}:repairReplicaTags",
        "S3Action",
        &[one("s3:ReplicateTags")],
    ),
    ruling(
        "POST",
        QUOTA_CHECK,
        "MultipleActions",
        &[any_of(&["s3:GetBucketQuota", "admin:SetBucketQuota"])],
    ),
    ruling("GET", HOURLY, "S3Action", &[one("s3:GetLifecycleConfiguration")]),
    ruling("PATCH", HOURLY, "S3Action", &[one("s3:PutLifecycleConfiguration")]),
    ruling("GET", USAGE, "MultipleActions", &[any_of(&["admin:DataUsageInfo", "s3:ListBucket"])]),
    ruling(
        "POST",
        OBJECT_DELETIONS,
        "MultipleActions",
        &[any_of(&[
            "s3:ListBucket",
            "s3:ListBucketVersions",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
        ])],
    ),
    ruling(
        "POST",
        OBJECT_TRANSFERS,
        "MultipleActions",
        &[any_of(&[
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:PutObject",
            "s3:GetObjectTagging",
            "s3:GetObjectVersionTagging",
            "s3:PutObjectTagging",
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:AbortMultipartUpload",
            "kms:Decrypt",
            "kms:GenerateDataKey",
        ])],
    ),
    ruling("DELETE", DELETE_BUCKET, "S3Action", &[one("s3:DeleteBucket")]),
    ruling(
        "POST",
        MODIFY_TAGS,
        "MultipleActions",
        &[any_of(&[
            "s3:GetObjectTagging",
            "s3:PutObjectTagging",
            "s3:DeleteObjectTagging",
            "s3:GetObjectVersionTagging",
            "s3:PutObjectVersionTagging",
            "s3:DeleteObjectVersionTagging",
        ])],
    ),
    ruling(
        "POST",
        ZIP_DOWNLOADS,
        "MultipleActions",
        &[any_of(&[
            "s3:ListBucket",
            "s3:GetObject",
            "s3:GetObjectVersion",
            "kms:Decrypt",
        ])],
    ),
];

pub(super) const CHECKS: &[Retained] = &[
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteReplication:repair",
        checks: &["site-repair-scope"],
        hand_on_body: false,
        note: "The handler checks the current site topology and selected peers before repairing replication.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteReplication:addSites",
        checks: &["site-add-identity"],
        hand_on_body: false,
        note: "The handler validates the supplied deployment identities and endpoints before adding peers.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteReplication:removeSites",
        checks: &["site-removal-plan"],
        hand_on_body: false,
        note: "The handler checks the topology and removal plan before detaching the selected peers.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/transitionTransactions/{transaction}:reconcile",
        checks: &["transition-transaction-observation"],
        hand_on_body: false,
        note: "The handler rechecks the observed transaction and object generation before reconciliation.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/transitionState:reconcile",
        checks: &["transition-state-plan"],
        hand_on_body: false,
        note: "The handler checks the latest state and validated plan before applying changes.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/recoveryRecords/{record}:abandonRemoteCleanup",
        checks: &["remote-cleanup-proof"],
        hand_on_body: false,
        note: "The handler verifies the recovery record, export and explicit acknowledgement before abandoning cleanup.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/recoveryRecords/{record}:retryTransition",
        checks: &["transition-retry-source"],
        hand_on_body: false,
        note: "The handler checks the recorded control revision and source generation before retrying recovery.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/bucketMetadataExports",
        checks: &["bucket-metadata-export-scope"],
        hand_on_body: false,
        note: "The handler authorizes every selected bucket before exporting the archive.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/bucketMetadataImports",
        checks: &["bucket-metadata-import-scope"],
        hand_on_body: false,
        note: "The handler verifies upload ownership, target permissions and bucket generations before applying a validated plan.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/replicationTargets",
        checks: &["replication-target-destination"],
        hand_on_body: false,
        note: "The handler checks source and destination versioning, site ownership, and the deployment behind any management origin.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/buckets/{bucket}/replicationTargets/{target}",
        checks: &["replication-target-revision"],
        hand_on_body: false,
        note: "The handler validates the destination and checks the original target, rule and bucket revisions while preserving the ARN.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteResyncs",
        checks: &["site-resync-identity"],
        hand_on_body: false,
        note: "The handler resolves the registered deployment and guards admission for the requested peer.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteResyncs/{resync}:cancel",
        checks: &["site-resync-revision"],
        hand_on_body: false,
        note: "The handler resolves the resync identity and checks the current revision before cancellation.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/siteReplication",
        checks: &["site-replication-revision"],
        hand_on_body: false,
        note: "The handler checks the site topology revision and separately authorizes optional site information.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteReplication:editState",
        checks: &["site-repair-revision"],
        hand_on_body: false,
        note: "The handler checks the topology revision, the selected peers, and the supported repair fields.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteReplication:rotateServiceAccount",
        checks: &["site-rotation-revision"],
        hand_on_body: false,
        note: "The handler checks the site topology and rotation revision before changing the selected peers.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/replicationSites/{site}",
        checks: &["site-member-revision"],
        hand_on_body: false,
        note: "The handler checks the named peer and the observed revision before editing the site.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/replicationDiffs",
        checks: &["replication-diff-scope"],
        hand_on_body: false,
        note: "The handler checks access to the selected source bucket before exporting a diff.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/legacyReplicaMetadata:repair",
        checks: &["legacy-replica-repair-plan"],
        hand_on_body: false,
        note: "The handler verifies the plan and its observed revision before applying a repair.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}:repairReplicaMetadata",
        checks: &["replica-metadata-object-access"],
        hand_on_body: false,
        note: "The handler checks the exact key and version and requires the relevant replication permissions.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}:repairReplicaTags",
        checks: &["replica-tag-version-access"],
        hand_on_body: false,
        note: "The handler checks tag replication access to the selected key and version.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/tiers",
        checks: &["tier-create-identity"],
        hand_on_body: false,
        note: "The handler checks the tier name, supported storage provider and credentials before saving the configuration.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/tiers/{tier}",
        checks: &["tier-update-revision"],
        hand_on_body: false,
        note: "The handler verifies the named tier, field mask and current revision before replacing configuration.",
    },
    Retained {
        method: "DELETE",
        path: "/rustfs/admin/v5/tiers/{tier}",
        checks: &["tier-delete-revision"],
        hand_on_body: false,
        note: "The handler verifies the named tier and supplied revision before removal.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/tiers:clear",
        checks: &["tier-clear-selection"],
        hand_on_body: false,
        note: "The handler validates the requested tier selection before clearing configuration.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/tiers/{tier}:retryCleanup",
        checks: &["tier-cleanup-proof"],
        hand_on_body: false,
        note: "The handler checks the original tier and proof before retrying remote cleanup.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/tiers/{tier}/mutations/{mutation}:cancel",
        checks: &["tier-mutation-proof"],
        hand_on_body: false,
        note: "The handler checks the named tier and the original mutation before cancellation.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/recoveryRecords/{record}:export",
        checks: &["recovery-record-export"],
        hand_on_body: false,
        note: "The handler checks the requested recovery record and binds the download to its caller.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/transitionJobs",
        checks: &["transition-job-admission"],
        hand_on_body: false,
        note: "The handler verifies the requested bucket and transition mode before admitting work.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/transitionJobs/{job}:cancel",
        checks: &["transition-job-revision"],
        hand_on_body: false,
        note: "The handler checks the named transition and its revision before cancelling work.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/integrityJobs",
        checks: &["integrity-audit-selection"],
        hand_on_body: false,
        note: "The handler selects a bounded set of versions under the current bucket incarnation.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/integrityJobs/{job}:pause",
        checks: &["integrity-control-revision"],
        hand_on_body: false,
        note: "The handler checks the signed deployment precondition, bucket incarnation, job and observed checkpoint before changing state.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/integrityJobs/{job}:resume",
        checks: &["integrity-control-revision"],
        hand_on_body: false,
        note: "The handler checks the signed deployment precondition, bucket incarnation, job and observed checkpoint before changing state.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/integrityJobs/{job}:cancel",
        checks: &["integrity-control-revision"],
        hand_on_body: false,
        note: "The handler checks the signed deployment precondition, bucket incarnation, job and observed checkpoint before changing state.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/tiers/{tier}/mutations/{mutation}",
        checks: &["tier-mutation-ownership"],
        hand_on_body: false,
        note: "The handler checks that the requested mutation belongs to the named tier.",
    },
    Retained {
        method: "POST",
        path: QUOTA_CHECK,
        checks: &["quota-check-bucket-kind"],
        hand_on_body: false,
        note: "The handler requires quota read on ordinary buckets or the quota administration action on vector buckets.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets:migrateQuotaProtocol",
        checks: &["quota-protocol-targets"],
        hand_on_body: false,
        note: "The handler checks each selected bucket and separates validation from execution.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/replicationMetrics",
        checks: &["replication-selected-resource"],
        hand_on_body: false,
        note: "The handler checks the selected bucket and any prefix before exposing replication evidence.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/replicationFailures",
        checks: &["replication-selected-resource"],
        hand_on_body: false,
        note: "The handler checks the selected bucket and any prefix before exposing replication evidence.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/legacyReplicaMetadata",
        checks: &["replication-selected-resource"],
        hand_on_body: false,
        note: "The handler checks the selected bucket and any prefix before exposing replication evidence.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/siteReplication:testNetwork",
        checks: &["site-network-selected-peers"],
        hand_on_body: false,
        note: "The handler checks the named peers and caller before the bounded network test.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}:recover",
        checks: &["orphaned-bucket-incarnation"],
        hand_on_body: false,
        note: "The handler requires the requested bucket to match its exact orphaned incarnation.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/buckets/{bucket}/durability",
        checks: &["bucket-durability-mask-and-revision"],
        hand_on_body: false,
        note: "The handler validates the update mask and checks the bucket durability revision before changing the mode.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/durability:reset",
        checks: &["bucket-durability-reset-revision"],
        hand_on_body: false,
        note: "The handler checks the bucket durability revision before restoring inheritance.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/buckets/{bucket}/etagConfig",
        checks: &["bucket-etag-config-mask-and-revision"],
        hand_on_body: false,
        note: "The handler validates the update mask and checks the bucket ETag configuration revision before changing the mode.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/etagConfig:reset",
        checks: &["bucket-etag-config-reset-revision"],
        hand_on_body: false,
        note: "The handler checks the bucket ETag configuration revision before restoring inheritance.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/buckets/{bucket}/integrityJobs/{job}",
        checks: &["integrity-job-bucket-incarnation"],
        hand_on_body: false,
        note: "The handler checks the requested job and current bucket incarnation, and enforces any signed deployment precondition.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/siteReplication/repairStatus",
        checks: &["site-repair-status-access"],
        hand_on_body: false,
        note: "The handler excludes the internal site replicator and checks the selected peer before returning repair progress.",
    },
    Retained {
        method: "PATCH",
        path: HOURLY,
        checks: &["hourly-lifecycle-mask-and-revision"],
        hand_on_body: false,
        note: "The handler checks the field mask and revision before replacing the hourly rules.",
    },
    Retained {
        method: "GET",
        path: USAGE,
        checks: &["bucket-usage-snapshot-access"],
        hand_on_body: false,
        note: "The handler checks access to the requested bucket before returning the prefix snapshot.",
    },
    Retained {
        method: "POST",
        path: OBJECT_DELETIONS,
        checks: &["object-deletion-selection"],
        hand_on_body: false,
        note: "The handler checks listing and deletion permissions for the chosen bucket, selection and versions.",
    },
    Retained {
        method: "POST",
        path: OBJECT_TRANSFERS,
        checks: &["object-transfer-source-and-destination"],
        hand_on_body: false,
        note: "The handler authorizes each required source, destination, tagging, encryption and cleanup action for the requested transfer.",
    },
    Retained {
        method: "PATCH",
        path: "/rustfs/admin/v5/buckets/{bucket}/migration",
        checks: &["bucket-migration-update-mask-and-revision"],
        hand_on_body: false,
        note: "The handler validates the requested migration fields and the bucket configuration revision before applying changes.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/migration:reset",
        checks: &["bucket-migration-reset-revision"],
        hand_on_body: false,
        note: "The handler checks the selected bucket and migration revision before resetting the configuration.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/buckets/{bucket}/backfill:start",
        checks: &["bucket-backfill-start-revision"],
        hand_on_body: false,
        note: "The handler checks the bucket migration status revision before starting backfill.",
    },
    Retained {
        method: "DELETE",
        path: DELETE_BUCKET,
        checks: &["bucket-delete-revision"],
        hand_on_body: false,
        note: "The handler checks the bucket incarnation and supplied revision before deleting an empty bucket.",
    },
    Retained {
        method: "POST",
        path: MODIFY_TAGS,
        checks: &["object-tag-version-authorization", "object-tag-revision"],
        hand_on_body: false,
        note: "The handler authorizes reading and updating or deleting tags on the selected object version and checks its revision.",
    },
    Retained {
        method: "POST",
        path: ZIP_DOWNLOADS,
        checks: &["zip-selection-authorization"],
        hand_on_body: false,
        note: "The handler authorizes prefix listing and checks each selected object, version and required decryption permission.",
    },
];
