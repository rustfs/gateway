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

pub(super) const ACTIONS: &[Ruling] = &[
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
