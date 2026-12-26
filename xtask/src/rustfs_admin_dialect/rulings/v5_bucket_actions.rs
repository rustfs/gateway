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

//! Native bucket deletion, object tagging and ZIP selection authorization.
//!
//! Responsible for: binding each route to its possible actions and retaining resource-specific checks.
//! NOT responsible for: deciding which actions are required for a submitted selection.
//! Upstream: RustFS's v5 registrations. Downstream: the native rulings and retained checks.

use super::{Retained, Ruling, any_of, one, ruling};

const DELETE_BUCKET: &str = "/rustfs/admin/v5/buckets/{bucket}";
const MODIFY_TAGS: &str = "/rustfs/admin/v5/buckets/{bucket}/objects:modifyTags";
const ZIP_DOWNLOADS: &str = "/rustfs/admin/v5/objectZipDownloads";

pub(super) const ACTIONS: &[Ruling] = &[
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
