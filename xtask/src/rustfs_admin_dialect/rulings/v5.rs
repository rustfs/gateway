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

//! Native v5 admin authorization.
//!
//! Responsible for: custom-auth v5 actions and the checks that their handlers keep.
//! NOT responsible for: the inventory's explicit admin actions or evaluating a caller's policy.
//! Upstream: RustFS's v5 handler registrations. Downstream: `super::native_rulings` and `super::native_retained`.

use super::v5_configuration_and_execution::{ARTIFACT_ACTIONS, UPLOAD_ACTIONS};
use super::{NATIVE_TLS, Retained, Ruling, TLS_NOTE, any_of, one, own, ruling};

const V5_ACCOUNT_USAGE: &str = "/rustfs/admin/v5/account/usage";
const V5_BEGIN_MFA_CHALLENGE: &str = "/rustfs/admin/v5/account:beginMfaChallenge";
const V5_CHECK_PERMISSIONS: &str = "/rustfs/admin/v5/account:checkPermissions";
const V5_PROVISION_BUCKET: &str = "/rustfs/admin/v5/buckets:provision";
const V5_RESUME_BUCKET_PROVISIONING: &str = "/rustfs/admin/v5/bucketSetups/{setup}:resume";
const V5_QUOTA: &str = "/rustfs/admin/v5/buckets/{bucket}/quota";
const V5_QUOTA_CLEAR: &str = "/rustfs/admin/v5/buckets/{bucket}/quota:clear";
const V5_QUOTA_STATS: &str = "/rustfs/admin/v5/buckets/{bucket}/quotaStats";
const V5_KV_OVERVIEW: &str = "/rustfs/admin/v5/buckets/{bucket}/kvOverview";
const V5_DATA_USAGE: &str = "/rustfs/admin/v5/dataUsage";
const V5_CLUSTER_SNAPSHOT: &str = "/rustfs/admin/v5/clusterSnapshot";
const V5_BUCKET_SUMMARIES: &str = "/rustfs/admin/v5/bucketSummaries";
const V5_OBJECT_ENTRIES: &str = "/rustfs/admin/v5/buckets/{bucket}/objectEntries";
const V5_BUCKET_SETTINGS: &str = "/rustfs/admin/v5/buckets/{bucket}/settings";
const V5_CLEAR_BUCKET_SETTING: &str = "/rustfs/admin/v5/buckets/{bucket}/settings:clear";
const V5_SEARCH_VERSIONS: &str = "/rustfs/admin/v5/buckets/{bucket}/objectVersions:search";
const V5_INSPECT_OBJECT: &str = "/rustfs/admin/v5/buckets/{bucket}/objects:inspect";
const V5_USER: &str = "/rustfs/admin/v5/users/{user}";
const V5_ACCESS_KEYS: &str = "/rustfs/admin/v5/accessKeys";
const V5_REVOKE_SESSIONS: &str = "/rustfs/admin/v5/accessKeys:revokeSessions";
const V5_SEARCH_ACCESS_KEYS: &str = "/rustfs/admin/v5/accessKeys:search";
const V5_ACCESS_KEY: &str = "/rustfs/admin/v5/accessKeys/{key}";
const V5_SERVICE_ACCOUNTS: &str = "/rustfs/admin/v5/serviceAccounts";
const V5_SERVICE_ACCOUNT: &str = "/rustfs/admin/v5/serviceAccounts/{service_account}";

const V5_VECTOR_CHECK: &str = "/rustfs/admin/v5/vectorBuckets/{vector_bucket}/indexes/{index}/vectors:checkKeys";
const V5_VECTOR_QUERY: &str = "/rustfs/admin/v5/vectorBuckets/{vector_bucket}/indexes/{index}/vectors:queryByKey";
const V5_KV_VERIFY: &str = "/rustfs/admin/v5/buckets/{bucket}/kvEntries:verifyRead";
const V5_LIFECYCLE: &str = "/rustfs/admin/v5/buckets/{bucket}/lifecycle";
const V5_SAVE_LIFECYCLE_RULE: &str = "/rustfs/admin/v5/buckets/{bucket}/lifecycle:saveRule";
const V5_REMOVE_LIFECYCLE_RULE: &str = "/rustfs/admin/v5/buckets/{bucket}/lifecycle:removeRule";
const V5_REPLICATION: &str = "/rustfs/admin/v5/buckets/{bucket}/replication";
const V5_BUCKET_BACKFILL: &str = "/rustfs/admin/v5/buckets/{bucket}/backfill";
const V5_CANCEL_BUCKET_BACKFILL: &str = "/rustfs/admin/v5/buckets/{bucket}/backfill:cancel";
const V5_BUCKET_MIGRATION: &str = "/rustfs/admin/v5/buckets/{bucket}/migration";
const V5_BUCKET_MIGRATION_STATUS: &str = "/rustfs/admin/v5/buckets/{bucket}/migrationStatus";
const V5_REPLICATION_TARGETS: &str = "/rustfs/admin/v5/buckets/{bucket}/replicationTargets";
const V5_DELETE_REPLICATION_TARGET: &str = "/rustfs/admin/v5/buckets/{bucket}/replicationTargets/{target}";
const V5_REMOVE_REPLICATION_RULE: &str = "/rustfs/admin/v5/buckets/{bucket}/replication:removeRule";
const V5_SAVE_REPLICATION_RULE: &str = "/rustfs/admin/v5/buckets/{bucket}/replication:saveRule";
const V5_UPLOADS: &str = "/rustfs/admin/v5/uploads";
const V5_UPLOAD: &str = "/rustfs/admin/v5/uploads/{upload}";
const V5_UPLOAD_CONTENT: &str = "/rustfs/admin/media/v5/uploads/{upload}";
const V5_GROUPS: &str = "/rustfs/admin/v5/groups";
const V5_BATCH_MODIFY_GROUP_MEMBERS: &str = "/rustfs/admin/v5/groups:batchModifyMembers";
const V5_IAM_EXPORTS: &str = "/rustfs/admin/v5/iamExports";
const V5_ARTIFACT: &str = "/rustfs/admin/v5/artifacts/{artifact}";
const V5_ARTIFACT_CONTENT: &str = "/rustfs/admin/media/v5/artifacts/{artifact}";
const V5_NOTIFICATIONS: &str = "/rustfs/admin/v5/buckets/{bucket}/notifications";
const V5_SAVE_NOTIFICATION_RULE: &str = "/rustfs/admin/v5/buckets/{bucket}/notifications:saveRule";
const V5_REMOVE_NOTIFICATION_RULE: &str = "/rustfs/admin/v5/buckets/{bucket}/notifications:removeRule";
const V5_POOLS: &str = "/rustfs/admin/v5/pools";
const V5_POOL: &str = "/rustfs/admin/v5/pools/{pool}";
const V5_MAINTENANCE: &str = "/rustfs/admin/v5/poolMaintenance";
const V5_DECOMMISSIONS: &str = "/rustfs/admin/v5/decommissions";

const BUCKET_PROVISION_ACTIONS: &[super::Form] = &[any_of(&[
    "s3:CreateBucket",
    "s3:PutBucketVersioning",
    "s3:PutBucketObjectLockConfiguration",
    "admin:SetBucketQuota",
])];
const POOL_READ_ACTIONS: &[super::Form] = &[any_of(&["admin:ServerInfo", "admin:Decommission"])];

pub(super) const READS: &[Ruling] = &[
    ruling(
        "GET",
        "/rustfs/admin/v5/apiCapabilities",
        "CredentialOnly",
        &[own("rustfs:GetApiCapabilities")],
    ),
    ruling("GET", "/rustfs/admin/v5/account", "CredentialOnly", &[own("rustfs:GetAccountV5")]),
    ruling(
        "GET",
        "/rustfs/admin/v5/account/adminStatus",
        "CredentialOnly",
        &[own("rustfs:GetAccountAdminStatusV5")],
    ),
    ruling("GET", "/rustfs/admin/v5/account/mfa", "CredentialOnly", &[own("rustfs:GetAccountMfaV5")]),
    ruling("GET", V5_ACCOUNT_USAGE, "S3Action", &[own("rustfs:GetAccountUsageV5")]),
    ruling("POST", V5_BEGIN_MFA_CHALLENGE, "CredentialOnly", &[own("rustfs:BeginMfaChallengeV5")]),
    ruling("POST", V5_CHECK_PERMISSIONS, "CredentialOnly", &[own("rustfs:CheckAccountPermissionsV5")]),
    ruling("POST", V5_PROVISION_BUCKET, "MultipleActions", BUCKET_PROVISION_ACTIONS),
    ruling("POST", V5_RESUME_BUCKET_PROVISIONING, "MultipleActions", BUCKET_PROVISION_ACTIONS),
    ruling(
        "POST",
        V5_BATCH_MODIFY_GROUP_MEMBERS,
        "MultipleActions",
        &[any_of(&["admin:AddUserToGroup", "admin:RemoveUserFromGroup"])],
    ),
    ruling(
        "GET",
        "/rustfs/admin/v5/storageUnits",
        "CredentialOnly",
        &[own("rustfs:GetStorageUnitsV5")],
    ),
    ruling("GET", V5_QUOTA, "S3Action", &[any_of(&["s3:GetBucketQuota", "admin:SetBucketQuota"])]),
    ruling(
        "GET",
        V5_QUOTA_STATS,
        "S3Action",
        &[any_of(&["s3:GetBucketQuota", "admin:SetBucketQuota"])],
    ),
    ruling("GET", V5_BUCKET_SUMMARIES, "S3Action", &[one("s3:ListAllMyBuckets")]),
    ruling("POST", V5_SAVE_LIFECYCLE_RULE, "MultipleActions", &[one("s3:PutBucketLifecycle")]),
    ruling("POST", V5_REMOVE_LIFECYCLE_RULE, "MultipleActions", &[one("s3:PutBucketLifecycle")]),
    ruling("POST", V5_SAVE_NOTIFICATION_RULE, "MultipleActions", &[one("s3:PutBucketNotification")]),
    ruling("POST", V5_REMOVE_NOTIFICATION_RULE, "MultipleActions", &[one("s3:PutBucketNotification")]),
    ruling(
        "POST",
        V5_REMOVE_REPLICATION_RULE,
        "MultipleActions",
        &[one("s3:PutReplicationConfiguration")],
    ),
    ruling(
        "POST",
        V5_SAVE_REPLICATION_RULE,
        "MultipleActions",
        &[one("s3:PutReplicationConfiguration")],
    ),
    ruling("POST", V5_UPLOADS, "ContextualAuthorization", UPLOAD_ACTIONS),
    ruling("GET", V5_UPLOAD, "ContextualAuthorization", UPLOAD_ACTIONS),
    ruling("DELETE", V5_UPLOAD, "ContextualAuthorization", UPLOAD_ACTIONS),
    ruling("PUT", V5_UPLOAD_CONTENT, "ContextualAuthorization", UPLOAD_ACTIONS),
    ruling("POST", V5_IAM_EXPORTS, "ContextualAuthorization", &[one("admin:ExportIAM")]),
    ruling("GET", V5_ARTIFACT, "ContextualAuthorization", ARTIFACT_ACTIONS),
    ruling("GET", V5_ARTIFACT_CONTENT, "ContextualAuthorization", ARTIFACT_ACTIONS),
    ruling("GET", V5_OBJECT_ENTRIES, "S3Action", &[one("s3:ListBucket")]),
    ruling(
        "PATCH",
        V5_BUCKET_SETTINGS,
        "MultipleActions",
        &[any_of(&[
            "s3:PutBucketTagging",
            "s3:PutBucketCors",
            "s3:PutBucketEncryption",
            "s3:PutBucketPolicy",
            "s3:PutBucketObjectLockConfiguration",
            "s3:PutBucketVersioning",
        ])],
    ),
    ruling(
        "POST",
        V5_CLEAR_BUCKET_SETTING,
        "MultipleActions",
        &[any_of(&[
            "s3:PutBucketTagging",
            "s3:DeleteBucketCors",
            "s3:PutBucketEncryption",
            "s3:DeleteBucketPolicy",
        ])],
    ),
    ruling("GET", V5_USER, "ContextualAuthorization", &[one("admin:GetUser")]),
    ruling("GET", V5_ACCESS_KEYS, "ContextualAuthorization", &[one("admin:ListServiceAccounts")]),
    ruling(
        "POST",
        V5_REVOKE_SESSIONS,
        "ContextualAuthorization",
        &[one("admin:RemoveServiceAccount")],
    ),
    ruling(
        "POST",
        V5_SEARCH_ACCESS_KEYS,
        "ContextualAuthorization",
        &[one("admin:ListServiceAccounts")],
    ),
    ruling("GET", V5_ACCESS_KEY, "ContextualAuthorization", &[one("admin:ListServiceAccounts")]),
    ruling("GET", V5_SERVICE_ACCOUNTS, "ContextualAuthorization", &[one("admin:ListServiceAccounts")]),
    ruling("GET", V5_SERVICE_ACCOUNT, "ContextualAuthorization", &[one("admin:ListServiceAccounts")]),
    ruling(
        "GET",
        V5_BUCKET_SETTINGS,
        "MultipleActions",
        &[any_of(&[
            "s3:GetBucketPolicy",
            "s3:GetBucketEncryption",
            "s3:GetBucketCors",
            "s3:GetBucketTagging",
            "s3:GetBucketObjectLockConfiguration",
            "s3:GetBucketVersioning",
            "s3:GetBucketQuota",
            "admin:SetBucketQuota",
        ])],
    ),
    ruling("POST", V5_SEARCH_VERSIONS, "S3Action", &[one("s3:ListBucketVersions")]),
    ruling(
        "POST",
        V5_INSPECT_OBJECT,
        "MultipleActions",
        &[any_of(&[
            "s3:GetObject",
            "s3:GetObjectVersion",
            "s3:GetObjectTagging",
            "s3:GetObjectVersionTagging",
            "s3:GetObjectRetention",
            "s3:GetObjectLegalHold",
        ])],
    ),
    ruling("POST", V5_VECTOR_CHECK, "S3Action", &[one("s3vectors:GetVectors")]),
    ruling(
        "POST",
        V5_VECTOR_QUERY,
        "MultipleActions",
        &[any_of(&["s3vectors:GetVectors", "s3vectors:QueryVectors"])],
    ),
    ruling("POST", V5_KV_VERIFY, "S3Action", &[one("s3:GetObject")]),
    ruling(
        "GET",
        V5_LIFECYCLE,
        "MultipleActions",
        &[any_of(&["s3:GetBucketLifecycle", "s3:GetBucketVersioning"])],
    ),
    ruling(
        "GET",
        V5_REPLICATION,
        "MultipleActions",
        &[any_of(&["s3:GetReplicationConfiguration", "admin:GetBucketTarget"])],
    ),
    ruling("GET", V5_REPLICATION_TARGETS, "MultipleActions", &[one("admin:GetBucketTarget")]),
    ruling("GET", V5_NOTIFICATIONS, "MultipleActions", &[one("s3:GetBucketNotification")]),
    ruling("GET", V5_POOLS, "MultipleActions", POOL_READ_ACTIONS),
    ruling("GET", V5_POOL, "MultipleActions", POOL_READ_ACTIONS),
    ruling("GET", V5_MAINTENANCE, "MultipleActions", POOL_READ_ACTIONS),
    ruling("GET", V5_DECOMMISSIONS, "MultipleActions", POOL_READ_ACTIONS),
    ruling("GET", V5_KV_OVERVIEW, "S3Action", &[one("s3:GetObject")]),
    ruling(
        "GET",
        V5_DATA_USAGE,
        "MultipleActions",
        &[any_of(&["admin:DataUsageInfo", "s3:ListBucket"])],
    ),
    ruling(
        "GET",
        V5_CLUSTER_SNAPSHOT,
        "MultipleActions",
        &[any_of(&[
            "admin:ServerInfo",
            "admin:StorageInfo",
            "admin:DataUsageInfo",
            "s3:ListBucket",
        ])],
    ),
];

const fn group_update(path: &'static str) -> Retained {
    Retained {
        method: "POST",
        path,
        checks: &["group-update-revision"],
        hand_on_body: false,
        note: "The handler matches the supplied etag to this group's revision and permits updates only on a single node without site replication.",
    }
}

pub(super) const CHECKS: &[Retained] = &[
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pools:reload",
        checks: &["pool-reload-commit"],
        hand_on_body: false,
        note: "Recheck the sealed plan, owner, window and storage geometry before committing the layout.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/nodes/{node}:restart",
        checks: &["node-restart"],
        hand_on_body: false,
        note: "Match the serving node and process generation before requesting a restart.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/nodes/{node}:stop",
        checks: &["node-stop"],
        hand_on_body: false,
        note: "Match the serving node and process generation before requesting a stop.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/scanner:resetCycle",
        checks: &["scanner-cycle-reset"],
        hand_on_body: false,
        note: "Compare the scanner revision under its leader lock before opening a new cycle.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/scanner:resetUsage",
        checks: &["scanner-usage-reset"],
        hand_on_body: false,
        note: "Keep validation read-only and persist a caller-bound recovery intent on commit.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pools:checkConfig",
        checks: &["pool-config-validation"],
        hand_on_body: false,
        note: "Validate the submitted pool layout or the configured local file without changing the live topology.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pools:enterMaintenance",
        checks: &["pool-maintenance-entry"],
        hand_on_body: false,
        note: "Check the complete pool selection, snapshot and requested mode before opening the window.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pools:exitMaintenance",
        checks: &["pool-maintenance-exit"],
        hand_on_body: false,
        note: "Match the active window and generation, and retain maintenance during a pending commit.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/pools:preflightReload",
        checks: &["pool-reload-preflight"],
        hand_on_body: false,
        note: "Bind the topology, window and proposed configuration before issuing a reload plan.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/healJobs",
        checks: &["heal-job-admission"],
        hand_on_body: false,
        note: "Bind the heal target and request ID to a specific execution on the coordinator.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/healJobs/{job}",
        checks: &["heal-job-progress"],
        hand_on_body: false,
        note: "Resolve the original execution and validate the result window before returning progress.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/healJobs/{job}:cancel",
        checks: &["heal-job-cancellation"],
        hand_on_body: false,
        note: "Match the execution token and generation before requesting cancellation.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/deleteResidues",
        checks: &["delete-residue-scan"],
        hand_on_body: false,
        note: "Bound physical enumeration and bind the cursor to the caller, node and selection.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/deleteResidues/{residue}",
        checks: &["delete-residue-inspection"],
        hand_on_body: false,
        note: "Resolve the opaque residue identity and inspect the current state across drives.",
    },
    Retained {
        method: "POST",
        path: "/rustfs/admin/v5/deleteResidues/{residue}:discard",
        checks: &["delete-residue-fingerprint"],
        hand_on_body: false,
        note: "Verify a complete inspection and the expected fingerprint under the storage lock.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/logEntries",
        checks: &["log-window"],
        hand_on_body: false,
        note: "Return only sanitized events from the selected local window.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/traceEntries",
        checks: &["trace-window"],
        hand_on_body: false,
        note: "Return only method, status and timing from the selected local window.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/metricSamples",
        checks: &["metric-window"],
        hand_on_body: false,
        note: "Validate the requested metric selection and local sample window.",
    },
    group_update("/rustfs/admin/v5/groups/{group}:addMembers"),
    group_update("/rustfs/admin/v5/groups/{group}:removeMembers"),
    group_update("/rustfs/admin/v5/groups/{group}:enable"),
    group_update("/rustfs/admin/v5/groups/{group}:disable"),
    Retained {
        method: "POST",
        path: V5_PROVISION_BUCKET,
        checks: &["bucket-provision-authorization"],
        hand_on_body: false,
        note: "The handler authorizes bucket creation and each selected setup step against the requested bucket.",
    },
    Retained {
        method: "POST",
        path: V5_RESUME_BUCKET_PROVISIONING,
        checks: &["bucket-provision-owner", "bucket-provision-authorization"],
        hand_on_body: false,
        note: "The handler requires the original caller and rechecks every outstanding setup permission on the recorded bucket.",
    },
    Retained {
        method: "POST",
        path: V5_BATCH_MODIFY_GROUP_MEMBERS,
        checks: &["group-batch-member-authorization", "group-update-revision"],
        hand_on_body: false,
        note: "The handler authorizes each requested addition and removal and checks each group's revision on a single node without site replication.",
    },
    Retained {
        method: "POST",
        path: V5_GROUPS,
        checks: &["group-create-only"],
        hand_on_body: false,
        note: "The handler excludes the root user, checks for a single node without site replication and refuses to merge members into an existing group.",
    },
    Retained {
        method: "POST",
        path: V5_VECTOR_CHECK,
        checks: &["vector-index-read-access"],
        hand_on_body: false,
        note: "The handler binds GetVectors to the live index and returns only key presence.",
    },
    Retained {
        method: "POST",
        path: V5_VECTOR_QUERY,
        checks: &["vector-index-query-access"],
        hand_on_body: false,
        note: "The handler requires GetVectors and QueryVectors on the same live index before resolving the query key.",
    },
    Retained {
        method: "POST",
        path: V5_KV_VERIFY,
        checks: &["kv-object-key-access"],
        hand_on_body: false,
        note: "The handler checks GetObject on the exact signed key and verifies the active KV binding.",
    },
    Retained {
        method: "GET",
        path: V5_LIFECYCLE,
        checks: &["bucket-lifecycle-sections"],
        hand_on_body: false,
        note: "The handler checks the rules and versioning separately and requires ListTier for the tier directory.",
    },
    Retained {
        method: "POST",
        path: V5_SAVE_LIFECYCLE_RULE,
        checks: &["bucket-lifecycle-read-write-revision"],
        hand_on_body: false,
        note: "The handler also requires GetBucketLifecycle and compares the selected lifecycle revision before saving one rule.",
    },
    Retained {
        method: "POST",
        path: V5_REMOVE_LIFECYCLE_RULE,
        checks: &["bucket-lifecycle-read-write-revision"],
        hand_on_body: false,
        note: "The handler also requires GetBucketLifecycle and compares the selected lifecycle revision before removing one rule.",
    },
    Retained {
        method: "POST",
        path: V5_SAVE_NOTIFICATION_RULE,
        checks: &["bucket-notification-read-write-revision"],
        hand_on_body: false,
        note: "The handler also requires GetBucketNotification and compares the bucket notification revision before saving one rule.",
    },
    Retained {
        method: "POST",
        path: V5_REMOVE_NOTIFICATION_RULE,
        checks: &["bucket-notification-read-write-revision"],
        hand_on_body: false,
        note: "The handler also requires GetBucketNotification and compares the bucket notification revision before removing one rule.",
    },
    Retained {
        method: "GET",
        path: V5_REPLICATION,
        checks: &["bucket-replication-section-access"],
        hand_on_body: false,
        note: "The handler authorizes replication rules, the bucket target directory and server capabilities separately.",
    },
    Retained {
        method: "POST",
        path: V5_REMOVE_REPLICATION_RULE,
        checks: &["bucket-replication-read-write-revision"],
        hand_on_body: false,
        note: "The handler also requires GetReplicationConfiguration and compares the bucket incarnation and replication revision before removing one rule.",
    },
    Retained {
        method: "POST",
        path: V5_SAVE_REPLICATION_RULE,
        checks: &["bucket-replication-read-write-revision", "replication-request-claim"],
        hand_on_body: false,
        note: "The handler checks replication read access, target permissions for target changes, configuration revisions, and the durable request binding.",
    },
    Retained {
        method: "PUT",
        path: V5_UPLOAD_CONTENT,
        checks: &["upload-owner-and-purpose", "declared-upload-size-and-digest"],
        hand_on_body: true,
        note: "The handler checks ownership and import permission before reading the body under the reserved upload size, and rechecks permission before committing the verified bytes.",
    },
    Retained {
        method: "GET",
        path: V5_ARTIFACT_CONTENT,
        checks: &["artifact-owner-and-expiry", "artifact-source-permission"],
        hand_on_body: false,
        note: "The handler rechecks the owner, expiry and permissions for the original artifact purpose before returning its contents.",
    },
    Retained {
        method: "DELETE",
        path: V5_DELETE_REPLICATION_TARGET,
        checks: &["bucket-replication-target-revision-and-references"],
        hand_on_body: false,
        note: "The handler checks the target revision and rule references in the same bucket metadata transaction.",
    },
    Retained {
        method: "GET",
        path: V5_BUCKET_BACKFILL,
        checks: &["bucket-migration-instance-access"],
        hand_on_body: false,
        note: "The handler applies the existing migration read action and checks the current bucket incarnation.",
    },
    Retained {
        method: "POST",
        path: V5_CANCEL_BUCKET_BACKFILL,
        checks: &["bucket-migration-run-binding"],
        hand_on_body: false,
        note: "The handler checks the bucket incarnation, configuration revision, and run identity before cancelling.",
    },
    Retained {
        method: "GET",
        path: V5_BUCKET_MIGRATION,
        checks: &["bucket-migration-instance-access"],
        hand_on_body: false,
        note: "The handler applies the existing migration read action and checks the current bucket incarnation.",
    },
    Retained {
        method: "GET",
        path: V5_BUCKET_MIGRATION_STATUS,
        checks: &["bucket-migration-instance-access"],
        hand_on_body: false,
        note: "The handler applies the existing migration read action and checks the current bucket incarnation.",
    },
    Retained {
        method: "GET",
        path: V5_REPLICATION_TARGETS,
        checks: &["bucket-replication-target-access"],
        hand_on_body: false,
        note: "The handler authorizes the source bucket before opening the target directory cursor.",
    },
    Retained {
        method: "GET",
        path: V5_NOTIFICATIONS,
        checks: &["notification-section-access"],
        hand_on_body: false,
        note: "The handler checks bucket rule access and authorizes the server-wide module and target sections independently.",
    },
    Retained {
        method: "GET",
        path: V5_POOLS,
        checks: &["pool-operation-access"],
        hand_on_body: false,
        note: "The handler checks pool inventory access and separately authorizes rebalance progress.",
    },
    Retained {
        method: "GET",
        path: V5_POOL,
        checks: &["pool-operation-access"],
        hand_on_body: false,
        note: "The handler checks pool inventory access and separately authorizes rebalance progress.",
    },
    Retained {
        method: "GET",
        path: V5_MAINTENANCE,
        checks: &["pool-maintenance-access"],
        hand_on_body: false,
        note: "The handler checks pool inventory access and reports the current maintenance state.",
    },
    Retained {
        method: "GET",
        path: V5_DECOMMISSIONS,
        checks: &["decommission-read-access"],
        hand_on_body: false,
        note: "The handler checks pool inventory access and binds continuation to the deployment and topology.",
    },
    Retained {
        method: "GET",
        path: V5_SERVICE_ACCOUNTS,
        checks: &["service-account-parent-authorization"],
        hand_on_body: false,
        note: "The handler reauthorizes the requested parent on every page and applies explicit denies to eligible self-service callers.",
    },
    Retained {
        method: "GET",
        path: V5_SERVICE_ACCOUNT,
        checks: &["service-account-owner-authorization"],
        hand_on_body: false,
        note: "The handler verifies an explicit grant or an eligible self-service caller's ownership of the exact loaded account.",
    },
    Retained {
        method: "GET",
        path: V5_ACCESS_KEYS,
        checks: &["access-key-provider-and-parent-authorization"],
        hand_on_body: false,
        note: "The handler reauthorizes each page and requires ListUsers when the requested provider or parent differs from the caller.",
    },
    Retained {
        method: "POST",
        path: V5_REVOKE_SESSIONS,
        checks: &["access-key-revocation-scope-authorization"],
        hand_on_body: false,
        note: "The handler requires RemoveServiceAccount and checks ListUsers when the provider or parent differs from the caller.",
    },
    Retained {
        method: "POST",
        path: V5_SEARCH_ACCESS_KEYS,
        checks: &["access-key-search-scope-authorization"],
        hand_on_body: false,
        note: "The handler validates the signed provider and principal selection, verifies ListUsers for delegated or full-directory searches, and reauthorizes every page.",
    },
    Retained {
        method: "GET",
        path: V5_ACCESS_KEY,
        checks: &["access-key-owner-authorization"],
        hand_on_body: false,
        note: "The handler checks the configured read action or confirms eligible ownership of the loaded access key and enforces explicit denies.",
    },
    Retained {
        method: "GET",
        path: V5_USER,
        checks: &["named-user-authorization"],
        hand_on_body: false,
        note: "The handler resolves the requested user and enforces the caller's self-service or administrative permissions.",
    },
    Retained {
        method: "GET",
        path: V5_ACCOUNT_USAGE,
        checks: &["account-usage-visibility"],
        hand_on_body: false,
        note: "The handler filters measurements to buckets where the caller can list, read the location or put objects.",
    },
    Retained {
        method: "POST",
        path: V5_BEGIN_MFA_CHALLENGE,
        checks: &["mfa-login-challenge"],
        hand_on_body: false,
        note: "Only the signing identity may get a challenge. The handler rejects a request with a query or body.",
    },
    Retained {
        method: "POST",
        path: V5_CHECK_PERMISSIONS,
        checks: &["account-permission-checks"],
        hand_on_body: false,
        note: "The handler evaluates up to 128 advisory checks against the authenticated caller and server context.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/siteResyncs/{resync}",
        checks: &["site-resync-context-and-page-token"],
        hand_on_body: false,
        note: "The handler checks the current server and store before and after the lookup, and binds page tokens to the resync manifest.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/tlsCertificate",
        checks: &[NATIVE_TLS],
        hand_on_body: false,
        note: TLS_NOTE,
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/kms",
        checks: &["kms-configuration-visibility"],
        hand_on_body: false,
        note: "The handler includes configuration only when the caller also has kms:Configure.",
    },
    Retained {
        method: "GET",
        path: "/rustfs/admin/v5/moduleSwitches",
        checks: &["module-switch-update-permission"],
        hand_on_body: false,
        note: "The handler separately checks admin:ConfigUpdate to report whether the caller can change each switch.",
    },
    Retained {
        method: "GET",
        path: V5_BUCKET_SUMMARIES,
        checks: &["bucket-summary-visibility"],
        hand_on_body: false,
        note: "The handler filters buckets by caller visibility and authorises each optional summary field.",
    },
    Retained {
        method: "GET",
        path: V5_OBJECT_ENTRIES,
        checks: &["object-listing-authorization"],
        hand_on_body: false,
        note: "The handler authorises the exact listing prefix and deleted view, then checks versioning visibility separately.",
    },
    Retained {
        method: "GET",
        path: V5_BUCKET_SETTINGS,
        checks: &["bucket-settings-sections"],
        hand_on_body: false,
        note: "The handler authorises each selected section on the requested bucket.",
    },
    Retained {
        method: "PATCH",
        path: V5_BUCKET_SETTINGS,
        checks: &["bucket-settings-etag", "bucket-tag-binding", "bucket-settings-readback"],
        hand_on_body: false,
        note: "The handler checks the selected section write action and revision and separately authorises its readback.",
    },
    Retained {
        method: "POST",
        path: V5_CLEAR_BUCKET_SETTING,
        checks: &["bucket-settings-etag", "bucket-tag-binding", "bucket-settings-readback"],
        hand_on_body: false,
        note: "The handler checks the selected section clear action and revision and separately authorises its readback.",
    },
    Retained {
        method: "POST",
        path: V5_SEARCH_VERSIONS,
        checks: &["version-list-exact-key"],
        hand_on_body: false,
        note: "The handler checks version listing permission for the exact key in the signed JSON body.",
    },
    Retained {
        method: "POST",
        path: V5_INSPECT_OBJECT,
        checks: &["object-version-fields"],
        hand_on_body: false,
        note: "The handler authorises the selected object and version and checks each requested field separately.",
    },
    Retained {
        method: "GET",
        path: V5_DATA_USAGE,
        checks: &["usage-bucket-filter"],
        hand_on_body: false,
        note: "The handler filters usage by bucket for callers without global admin:DataUsageInfo.",
    },
    Retained {
        method: "GET",
        path: V5_CLUSTER_SNAPSHOT,
        checks: &["cluster-section-authorization"],
        hand_on_body: false,
        note: "The handler authorises each requested section independently and filters bucket usage.",
    },
    Retained {
        method: "GET",
        path: V5_KV_OVERVIEW,
        checks: &["kv-sample-list-bucket"],
        hand_on_body: false,
        note: "A requested sample also requires s3:ListBucket on the same bucket.",
    },
    Retained {
        method: "PATCH",
        path: V5_QUOTA,
        checks: &["quota-etag", "quota-usage-authorization"],
        hand_on_body: false,
        note: "The handler checks the etag at persistence and separately authorizes usage in the response.",
    },
    Retained {
        method: "POST",
        path: V5_QUOTA_CLEAR,
        checks: &["quota-etag", "quota-usage-authorization"],
        hand_on_body: false,
        note: "The handler checks the etag at persistence, retains protocol state and independently authorizes usage.",
    },
    Retained {
        method: "GET",
        path: V5_QUOTA_STATS,
        checks: &["quota-stats-bucket-action"],
        hand_on_body: false,
        note: "The handler checks s3:GetBucketQuota for ordinary buckets and admin:SetBucketQuota for vector buckets.",
    },
    Retained {
        method: "GET",
        path: V5_QUOTA,
        checks: &["quota-view-and-bucket-action"],
        hand_on_body: false,
        note: "The handler requires s3:GetBucketQuota for ordinary bucket usage and admin:SetBucketQuota for vector buckets or a configuration-only view. The latter view omits usage.",
    },
];
