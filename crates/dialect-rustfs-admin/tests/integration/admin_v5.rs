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

//! Native Admin v5 read routing, including reserved paths and rejected legacy aliases.
//!
//! Responsible for: exercising the generated declarations through the core router.
//! NOT responsible for: listener selection or RustFS's resource-specific policy decisions.
//! Upstream: the native dialect and the shared test resolver. Downstream: nothing.

use rustfs_gateway_core::dialect::BucketParam;
use rustfs_gateway_dialect_rustfs_admin::{BodyKind, native};

use super::resolver;

#[path = "admin_v5_bucket_actions.rs"]
mod bucket_actions;
#[path = "admin_v5_bucket_observations.rs"]
mod bucket_observations;
#[path = "admin_v5_groups.rs"]
mod groups;
#[path = "admin_v5_management.rs"]
mod management;
#[path = "admin_v5_named_reads.rs"]
mod named_reads;
#[path = "admin_v5_object_workflows.rs"]
mod object_workflows;
#[path = "admin_v5_provision.rs"]
mod provision;
#[path = "admin_v5_recovery.rs"]
mod recovery;

#[test]
fn native_v5_reads_only_match_their_rustfs_get_paths() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let fallback = Some("rustfs:AdminFallback");
    for prefix in ["/rustfs/admin", "/minio/admin"] {
        assert_eq!(resolve("GET", &format!("{prefix}/v4/unknown")), Some("rustfs:AdminV4Fallback"));
    }
    for (path, operation, action, rule, bucket) in [
        (
            "/rustfs/admin/v5/apiCapabilities",
            "rustfs:GetV5ApiCapabilities",
            "rustfs:GetApiCapabilities about caller",
            Some("CredentialOnly"),
            None,
        ),
        (
            "/rustfs/admin/v5/account",
            "rustfs:GetV5Account",
            "rustfs:GetAccountV5 about caller",
            Some("CredentialOnly"),
            None,
        ),
        (
            "/rustfs/admin/v5/account/adminStatus",
            "rustfs:GetV5AccountAdminStatus",
            "rustfs:GetAccountAdminStatusV5 about caller",
            Some("CredentialOnly"),
            None,
        ),
        (
            "/rustfs/admin/v5/account/mfa",
            "rustfs:GetV5AccountMfa",
            "rustfs:GetAccountMfaV5 about caller",
            Some("CredentialOnly"),
            None,
        ),
        (
            "/rustfs/admin/v5/account/usage",
            "rustfs:GetV5AccountUsage",
            "rustfs:GetAccountUsageV5 about caller",
            Some("S3Action"),
            None,
        ),
        ("/rustfs/admin/v5/kms", "rustfs:GetV5Kms", "kms:ServiceControl", None, None),
        ("/rustfs/admin/v5/kms/status", "rustfs:GetV5KmsStatus", "kms:ServiceControl", None, None),
        (
            "/rustfs/admin/v5/moduleSwitches",
            "rustfs:GetV5ModuleSwitches",
            "admin:ServerInfo",
            None,
            None,
        ),
        (
            "/rustfs/admin/v5/storageUnits",
            "rustfs:GetV5StorageUnits",
            "rustfs:GetStorageUnitsV5 about caller",
            Some("CredentialOnly"),
            None,
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/quota",
            "rustfs:GetV5BucketsByBucketQuota",
            "anyOf(s3:GetBucketQuota, admin:SetBucketQuota)",
            Some("S3Action"),
            Some(BucketParam::Path("bucket")),
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/kvOverview",
            "rustfs:GetV5BucketsByBucketKvOverview",
            "s3:GetObject",
            Some("S3Action"),
            Some(BucketParam::Path("bucket")),
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/quotaStats",
            "rustfs:GetV5BucketsByBucketQuotaStats",
            "anyOf(s3:GetBucketQuota, admin:SetBucketQuota)",
            Some("S3Action"),
            Some(BucketParam::Path("bucket")),
        ),
        (
            "/rustfs/admin/v5/runtimeCapabilities",
            "rustfs:GetV5RuntimeCapabilities",
            "admin:ServerInfo",
            None,
            None,
        ),
        (
            "/rustfs/admin/v5/bucketEngines",
            "rustfs:GetV5BucketEngines",
            "anyOf(s3:ListAllMyBuckets, s3:ListBucket, s3:GetBucketLocation)",
            Some("S3Action"),
            None,
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/engine",
            "rustfs:GetV5BucketsByBucketEngine",
            "s3:GetBucketLocation",
            Some("S3Action"),
            Some(BucketParam::Path("bucket")),
        ),
        (
            "/rustfs/admin/v5/bucketSummaries",
            "rustfs:GetV5BucketSummaries",
            "s3:ListAllMyBuckets",
            Some("S3Action"),
            None,
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/objectEntries",
            "rustfs:GetV5BucketsByBucketObjectEntries",
            "s3:ListBucket",
            Some("S3Action"),
            Some(BucketParam::Path("bucket")),
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/settings",
            "rustfs:GetV5BucketsByBucketSettings",
            "anyOf(s3:GetBucketPolicy, s3:GetBucketEncryption, s3:GetBucketCors, s3:GetBucketTagging, s3:GetBucketObjectLockConfiguration, s3:GetBucketVersioning, s3:GetBucketQuota, admin:SetBucketQuota)",
            Some("MultipleActions"),
            Some(BucketParam::Path("bucket")),
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/lifecycle",
            "rustfs:GetV5BucketsByBucketLifecycle",
            "anyOf(s3:GetBucketLifecycle, s3:GetBucketVersioning)",
            Some("MultipleActions"),
            Some(BucketParam::Path("bucket")),
        ),
        ("/rustfs/admin/v5/tiers", "rustfs:GetV5Tiers", "admin:ListTier", None, None),
        ("/rustfs/admin/v5/releaseInfo", "rustfs:GetV5ReleaseInfo", "admin:ServerInfo", None, None),
        ("/rustfs/admin/v5/cluster", "rustfs:GetV5Cluster", "admin:ServerInfo", None, None),
        ("/rustfs/admin/v5/storage", "rustfs:GetV5Storage", "admin:StorageInfo", None, None),
        ("/rustfs/admin/v5/backgroundHeal", "rustfs:GetV5BackgroundHeal", "admin:Heal", None, None),
        ("/rustfs/admin/v5/healthReport", "rustfs:GetV5HealthReport", "admin:OBDInfo", None, None),
        (
            "/rustfs/admin/v5/dataUsage",
            "rustfs:GetV5DataUsage",
            "anyOf(admin:DataUsageInfo, s3:ListBucket)",
            Some("MultipleActions"),
            None,
        ),
        (
            "/rustfs/admin/v5/clusterSnapshot",
            "rustfs:GetV5ClusterSnapshot",
            "anyOf(admin:ServerInfo, admin:StorageInfo, admin:DataUsageInfo, s3:ListBucket)",
            Some("MultipleActions"),
            None,
        ),
    ] {
        let target = path.replace("{bucket}", "photos");
        assert_eq!(resolve("GET", &target), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native v5 route");
        assert_eq!((row.method, row.path, row.alias), ("GET", path, None));
        assert_eq!((row.action, row.ruled, row.bucket), (action, rule, bucket));
        assert_eq!(row.group, "admin_v5");
        assert!(row.query.is_none(), "{target} must not use a query selector");
        assert_eq!(
            row.subject.is_some(),
            rule == Some("CredentialOnly") || operation == "rustfs:GetV5AccountUsage"
        );
        assert_eq!(row.request_body, BodyKind::NotRead);
        match path.rsplit('/').next() {
            Some("usage") => assert_eq!(row.retained, ["account-usage-visibility"]),
            Some("kms") => assert_eq!(row.retained, ["kms-configuration-visibility"]),
            Some("moduleSwitches") => assert_eq!(row.retained, ["module-switch-update-permission"]),
            Some("quota") => assert_eq!(row.retained, ["quota-view-and-bucket-action"]),
            Some("quotaStats") => assert_eq!(row.retained, ["quota-stats-bucket-action"]),
            Some("kvOverview") => assert_eq!(row.retained, ["kv-sample-list-bucket"]),
            Some("bucketEngines") => assert_eq!(row.retained, ["bucket-engine-visibility"]),
            Some("engine") => assert_eq!(row.retained, ["bucket-engine-authorization"]),
            Some("bucketSummaries") => assert_eq!(row.retained, ["bucket-summary-visibility"]),
            Some("objectEntries") => assert_eq!(row.retained, ["object-listing-authorization"]),
            Some("lifecycle") => assert_eq!(row.retained, ["bucket-lifecycle-sections"]),
            Some("settings") => assert_eq!(row.retained, ["bucket-settings-sections"]),
            Some("clusterSnapshot") => assert_eq!(row.retained, ["cluster-section-authorization"]),
            Some("dataUsage") => assert_eq!(row.retained, ["usage-bucket-filter"]),
            _ => assert!(row.retained.is_empty()),
        }
        assert!(!row.anonymous);
        assert!(!row.caller_secret);
        assert_eq!(resolve("GET", &target.replace("/rustfs/", "/minio/")), fallback);
        for method in ["PUT", "PATCH", "HEAD", "POST", "DELETE", "OPTIONS"] {
            let expected = match (method, path) {
                ("POST", "/rustfs/admin/v5/tiers") => Some("rustfs:PostV5Tiers"),
                ("PATCH", "/rustfs/admin/v5/moduleSwitches") => Some("rustfs:PatchV5ModuleSwitches"),
                ("PATCH", "/rustfs/admin/v5/storageUnits") => Some("rustfs:PatchV5StorageUnits"),
                ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/quota") => Some("rustfs:PatchV5BucketsByBucketQuota"),
                ("PATCH", "/rustfs/admin/v5/buckets/{bucket}/settings") => Some("rustfs:PatchV5BucketsByBucketSettings"),
                _ => fallback,
            };
            assert_eq!(resolve(method, &target), expected, "{method} {target}");
        }
        for suffix in ["/", "/extra", ":clear"] {
            assert_eq!(resolve("GET", &format!("{target}{suffix}")), fallback, "{target}{suffix}");
        }
    }
    for path in [
        "/rustfs/admin/v5",
        "/rustfs/admin/v5/apicapabilities",
        "/rustfs/admin/v5/account/admin-status",
        "/rustfs/admin/v5/account/MFA",
        "/rustfs/admin/v5/accounts/usage",
        "/rustfs/admin/v5/account/other/usage",
        "/rustfs/admin/v5/module-switches",
        "/rustfs/admin/v5/modules/switches",
        "/rustfs/admin/v5/buckets//quota",
        "/rustfs/admin/v5/buckets//quotaStats",
        "/rustfs/admin/v5/buckets/photos/quotastats",
        "/rustfs/admin/v5/buckets/photos/archive/kvOverview",
        "/rustfs/admin/v5/buckets/photos/kvOverview:verifyRead",
        "/rustfs/admin/v5/runtime/capabilities",
        "/rustfs/admin/v5/release-info",
        "/rustfs/admin/v5/cluster/snapshot",
        "/rustfs/admin/v5/clusterSnapshot:refresh",
        "/rustfs/admin/v5/data-usage",
        "/rustfs/admin/v5/health",
        "/rustfs/admin/v5/storage/info",
        "/rustfs/admin/v5/bucket-summaries",
        "/rustfs/admin/v5/buckets/photos/bucketSummaries",
        "/rustfs/admin/v5/buckets//objectEntries",
        "/rustfs/admin/v5/buckets/photos/archive/objectEntries",
        "/rustfs/admin/v5/buckets/photos/objectentries",
        "/rustfs/admin/v5/objectEntries",
        "/rustfs/admin/v5/buckets/photos/archive/quota",
        "/rustfs/admin/media/v5/uploads/file",
        "/minio/admin/media/v5/uploads/file",
    ] {
        assert_eq!(resolve("GET", path), fallback, "{path}");
    }
}

#[test]
fn native_v5_object_actions_match_only_the_literal_post_and_bucket() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let fallback = Some("rustfs:AdminFallback");
    for (path, operation, action, rule, check) in [
        (
            "/rustfs/admin/v5/buckets/{bucket}/objectVersions:search",
            "rustfs:PostV5BucketsByBucketObjectVersionsSearch",
            "s3:ListBucketVersions",
            "S3Action",
            "version-list-exact-key",
        ),
        (
            "/rustfs/admin/v5/buckets/{bucket}/objects:inspect",
            "rustfs:PostV5BucketsByBucketObjectsInspect",
            "anyOf(s3:GetObject, s3:GetObjectVersion, s3:GetObjectTagging, s3:GetObjectVersionTagging, s3:GetObjectRetention, s3:GetObjectLegalHold)",
            "MultipleActions",
            "object-version-fields",
        ),
    ] {
        let target = path.replace("{bucket}", "photos");
        assert_eq!(resolve("POST", &target), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native object read");
        assert_eq!((row.method, row.path, row.group), ("POST", path, "admin_v5"));
        assert!(row.alias.is_none() && row.query.is_none() && row.subject.is_none());
        assert!(!row.anonymous && !row.caller_secret);
        assert_eq!(
            (row.action, row.ruled, row.bucket),
            (action, Some(rule), Some(BucketParam::Path("bucket")))
        );
        assert_eq!(row.request_body, BodyKind::Buffered);
        assert_eq!(row.retained, [check]);
        for method in ["GET", "PUT", "PATCH", "HEAD", "DELETE", "OPTIONS"] {
            assert_eq!(resolve(method, &target), fallback, "{method} {target}");
        }
        for altered in [
            target.replace("/rustfs/", "/minio/"),
            target.replace("/v5/", "/v3/"),
            target.replace("photos", ""),
            target.replace("photos", "photos/archive"),
            target.replace(':', "%3A"),
            target.replace(':', "/"),
            target.replace("object", "Object"),
            format!("{target}/"),
            format!("{target}:write"),
        ] {
            assert_eq!(resolve("POST", &altered), fallback, "{altered}");
        }
    }
}

#[test]
fn native_v5_access_key_search_requires_the_literal_buffered_post() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/accessKeys:search";
    let operation = "rustfs:PostV5AccessKeysSearch";
    assert_eq!(resolve("POST", path), Some(operation));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native access-key search");
    assert_eq!((row.method, row.path, row.group), ("POST", path, "admin_v5"));
    assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
    assert!(!row.anonymous && !row.caller_secret);
    assert_eq!(row.action, "admin:ListServiceAccounts");
    assert_eq!(row.ruled, Some("ContextualAuthorization"));
    assert_eq!(row.request_body, BodyKind::Buffered);
    assert_eq!(row.retained, ["access-key-search-scope-authorization"]);
    for method in ["GET", "PUT", "PATCH", "HEAD", "DELETE", "OPTIONS"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"), "{method} {path}");
    }
    for altered in [
        "/minio/admin/v5/accessKeys:search",
        "/rustfs/admin/v5/accessKeys%3Asearch",
        "/rustfs/admin/v5/accessKeys/search",
        "/rustfs/admin/v5/accessKeys:search/",
    ] {
        assert_eq!(resolve("POST", altered), Some("rustfs:AdminFallback"), "{altered}");
    }
}

#[test]
fn native_v5_session_revocation_requires_the_literal_buffered_post() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/accessKeys:revokeSessions";
    let operation = "rustfs:PostV5AccessKeysRevokeSessions";
    assert_eq!(resolve("POST", path), Some(operation));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("session revocation");
    assert_eq!((row.method, row.path, row.group), ("POST", path, "admin_v5"));
    assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none() && row.subject.is_none());
    assert!(!row.anonymous && !row.caller_secret);
    assert_eq!(row.action, "admin:RemoveServiceAccount");
    assert_eq!(row.ruled, Some("ContextualAuthorization"));
    assert_eq!(row.request_body, BodyKind::Buffered);
    assert_eq!(row.retained, ["access-key-revocation-scope-authorization"]);
    for method in ["GET", "PUT", "PATCH", "HEAD", "DELETE", "OPTIONS"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"), "{method} {path}");
    }
    for altered in [
        "/minio/admin/v5/accessKeys:revokeSessions",
        "/rustfs/admin/v5/accessKeys%3ArevokeSessions",
        "/rustfs/admin/v5/accessKeys/revokeSessions",
        "/rustfs/admin/v5/accessKeys:revokeSessions/",
    ] {
        assert_eq!(resolve("POST", altered), Some("rustfs:AdminFallback"), "{altered}");
    }
}

#[test]
fn native_v5_mfa_challenge_is_a_signed_caller_only_post() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/account:beginMfaChallenge";
    let operation = "rustfs:PostV5AccountBeginMfaChallenge";
    assert_eq!(resolve("POST", path), Some(operation));
    assert_eq!(resolve("GET", path), Some("rustfs:AdminFallback"));
    assert_eq!(resolve("POST", "/minio/admin/v5/account:beginMfaChallenge"), Some("rustfs:AdminFallback"));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native MFA challenge");
    assert!(!row.anonymous && !row.caller_secret);
    assert_eq!(row.subject, Some(rustfs_gateway_core::SubjectRule::Caller));
    assert_eq!(row.action, "rustfs:BeginMfaChallengeV5 about caller");
    assert_eq!(row.ruled, Some("CredentialOnly"));
    assert_eq!(row.retained, ["mfa-login-challenge"]);
}

#[test]
fn native_v5_quota_writes_bind_the_bucket_and_buffer_signed_json() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (method, suffix, operation) in [
        ("PATCH", "quota", "rustfs:PatchV5BucketsByBucketQuota"),
        ("POST", "quota:clear", "rustfs:PostV5BucketsByBucketQuotaClear"),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/{suffix}");
        assert_eq!(resolve(method, &path), Some(operation));
        assert_eq!(resolve("DELETE", &path), Some("rustfs:AdminFallback"));
        let alias = format!("/minio/admin/v5/buckets/photos/{suffix}");
        assert_eq!(resolve(method, &alias), Some("rustfs:AdminFallback"));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native quota write");
        assert_eq!(row.action, "admin:SetBucketQuota");
        assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
        assert_eq!(row.request_body, BodyKind::Buffered);
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_bucket_settings_writes_bind_the_bucket_and_buffer_signed_json() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (method, suffix, operation, action) in [
        (
            "PATCH",
            "settings",
            "rustfs:PatchV5BucketsByBucketSettings",
            concat!(
                "anyOf(s3:PutBucketTagging, s3:PutBucketCors, s3:PutBucketEncryption, ",
                "s3:PutBucketPolicy, s3:PutBucketObjectLockConfiguration, s3:PutBucketVersioning)",
            ),
        ),
        (
            "POST",
            "settings:clear",
            "rustfs:PostV5BucketsByBucketSettingsClear",
            "anyOf(s3:PutBucketTagging, s3:DeleteBucketCors, s3:PutBucketEncryption, s3:DeleteBucketPolicy)",
        ),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/{suffix}");
        assert_eq!(resolve(method, &path), Some(operation));
        assert_eq!(resolve("DELETE", &path), Some("rustfs:AdminFallback"));
        assert_eq!(resolve(method, &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
        assert_eq!(resolve(method, &path.replace("/photos/", "//")), Some("rustfs:AdminFallback"));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native settings write");
        assert_eq!((row.action, row.ruled), (action, Some("MultipleActions")));
        assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
        assert_eq!(row.request_body, BodyKind::Buffered);
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_lifecycle_rule_writes_bind_the_bucket_and_buffer_signed_json() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (suffix, operation) in [
        ("saveRule", "rustfs:PostV5BucketsByBucketLifecycleSaveRule"),
        ("removeRule", "rustfs:PostV5BucketsByBucketLifecycleRemoveRule"),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/lifecycle:{suffix}");
        assert_eq!(resolve("POST", &path), Some(operation));
        for method in ["GET", "PUT", "PATCH", "DELETE"] {
            assert_eq!(resolve(method, &path), Some("rustfs:AdminFallback"));
        }
        assert_eq!(resolve("POST", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
        assert_eq!(resolve("POST", &path.replace("/photos/", "//")), Some("rustfs:AdminFallback"));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native lifecycle rule write");
        assert_eq!(row.action, "s3:PutBucketLifecycle");
        assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
        assert_eq!(row.retained, ["bucket-lifecycle-read-write-revision"]);
        assert_eq!(row.request_body, BodyKind::Buffered);
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_notification_rule_writes_bind_the_bucket_and_buffer_signed_json() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (suffix, operation) in [
        ("saveRule", "rustfs:PostV5BucketsByBucketNotificationsSaveRule"),
        ("removeRule", "rustfs:PostV5BucketsByBucketNotificationsRemoveRule"),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/notifications:{suffix}");
        assert_eq!(resolve("POST", &path), Some(operation));
        for method in ["GET", "PUT", "PATCH", "DELETE"] {
            assert_eq!(resolve(method, &path), Some("rustfs:AdminFallback"));
        }
        assert_eq!(resolve("POST", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
        assert_eq!(resolve("POST", &path.replace("/photos/", "//")), Some("rustfs:AdminFallback"));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native notification rule write");
        assert_eq!(row.action, "s3:PutBucketNotification");
        assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
        assert_eq!(row.retained, ["bucket-notification-read-write-revision"]);
        assert_eq!(row.request_body, BodyKind::Buffered);
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_permission_checks_are_caller_only_and_post_only() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/account:checkPermissions";
    let operation = "rustfs:PostV5AccountCheckPermissions";
    assert_eq!(resolve("POST", path), Some(operation));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native permission checks");
    assert_eq!((row.method, row.path, row.group), ("POST", path, "admin_v5"));
    assert!(row.alias.is_none() && row.query.is_none() && row.bucket.is_none());
    assert!(!row.anonymous && !row.caller_secret);
    assert_eq!(row.subject, Some(rustfs_gateway_core::SubjectRule::Caller));
    assert_eq!(row.action, "rustfs:CheckAccountPermissionsV5 about caller");
    assert_eq!(row.ruled, Some("CredentialOnly"));
    assert_eq!(row.request_body, BodyKind::Buffered);
    assert_eq!(row.retained, ["account-permission-checks"]);
    for method in ["GET", "PUT", "PATCH", "HEAD", "DELETE", "OPTIONS"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"), "{method} {path}");
    }
    for altered in [
        "/minio/admin/v5/account:checkPermissions",
        "/rustfs/admin/v5/account%3AcheckPermissions",
        "/rustfs/admin/v5/account/checkPermissions",
        "/rustfs/admin/v5/account:checkpermissions",
        "/rustfs/admin/v5/account:checkPermissions/",
        "/rustfs/admin/v5/account/other:checkPermissions",
    ] {
        assert_eq!(resolve("POST", altered), Some("rustfs:AdminFallback"), "{altered}");
    }
}

#[test]
fn native_v5_bucket_replication_reads_require_signed_bucket_routes() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (suffix, operation, action) in [
        (
            "replication",
            "rustfs:GetV5BucketsByBucketReplication",
            "anyOf(s3:GetReplicationConfiguration, admin:GetBucketTarget)",
        ),
        (
            "replicationTargets",
            "rustfs:GetV5BucketsByBucketReplicationTargets",
            "admin:GetBucketTarget",
        ),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/{suffix}");
        assert_eq!(resolve("GET", &path), Some(operation));
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let expected = match (method, suffix) {
                ("POST", "replicationTargets") => "rustfs:PostV5BucketsByBucketReplicationTargets",
                _ => "rustfs:AdminFallback",
            };
            assert_eq!(resolve(method, &path), Some(expected), "{method} {path}");
        }
        assert_eq!(resolve("GET", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native bucket replication read");
        assert_eq!((row.action, row.ruled), (action, Some("MultipleActions")));
        assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
        assert_eq!(row.request_body, BodyKind::NotRead);
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_replication_rule_removal_is_a_signed_bucket_write() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/buckets/photos/replication:removeRule";
    let operation = "rustfs:PostV5BucketsByBucketReplicationRemoveRule";
    assert_eq!(resolve("POST", path), Some(operation));
    for method in ["GET", "PUT", "PATCH", "DELETE"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"));
    }
    assert_eq!(resolve("POST", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native replication write");
    assert_eq!((row.action, row.ruled), ("s3:PutReplicationConfiguration", Some("MultipleActions")));
    assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
    assert_eq!(row.request_body, BodyKind::Buffered);
    assert!(!row.anonymous && !row.caller_secret);
}

#[test]
fn native_v5_replication_rule_save_and_receipt_have_distinct_signed_routes() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let routes = [
        (
            "POST",
            "/rustfs/admin/v5/buckets/photos/replication:saveRule",
            "rustfs:PostV5BucketsByBucketReplicationSaveRule",
            "s3:PutReplicationConfiguration",
            Some(BucketParam::Path("bucket")),
            BodyKind::Buffered,
        ),
        (
            "GET",
            "/rustfs/admin/v5/operations/save-replication-rule-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "rustfs:GetV5OperationsByOperation",
            "anyOf(s3:GetReplicationConfiguration, admin:Rebalance, kms:Rekey, admin:ExportIAM, admin:AddUserToGroup, admin:RemoveUserFromGroup, s3:CreateBucket, s3:PutBucketVersioning, s3:PutBucketObjectLockConfiguration, admin:SetBucketQuota, s3:ListBucket, s3:ListBucketVersions, s3:DeleteObject, s3:DeleteObjectVersion, s3:GetObject, s3:GetObjectVersion, s3:PutObject, s3:GetObjectTagging, s3:GetObjectVersionTagging, s3:PutObjectTagging, s3:AbortMultipartUpload, kms:Decrypt, kms:GenerateDataKey, admin:GetBucketOnDemandMigration, admin:SiteReplicationOperation, admin:ExportBucketMetadata, admin:ImportBucketMetadata, admin:SetTier, admin:ReplicationDiff, admin:RepairReplicationMetadata, admin:SiteReplicationAdd, admin:SiteReplicationRemove, admin:Decommission, admin:ConfigUpdate, admin:OBDInfo, admin:Profiling, admin:AttachUserOrGroupPolicy, admin:DeleteUser, admin:RemoveServiceAccount, kms:Backup, kms:Restore, admin:ImportIAM, admin:TLSCertificatePublish, admin:InspectData)",
            None,
            BodyKind::NotRead,
        ),
        (
            "GET",
            "/rustfs/admin/v5/operations/save-replication-rule-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/results",
            "rustfs:GetV5OperationsByOperationResults",
            "anyOf(s3:GetReplicationConfiguration, admin:AddUserToGroup, admin:RemoveUserFromGroup, admin:GetGroup, s3:ListBucket, s3:ListBucketVersions, s3:DeleteObject, s3:DeleteObjectVersion, admin:AttachUserOrGroupPolicy, admin:DeleteUser, admin:RemoveServiceAccount, admin:ImportIAM)",
            None,
            BodyKind::NotRead,
        ),
    ];
    for (method, path, operation, action, bucket, request_body) in routes {
        assert_eq!(resolve(method, path), Some(operation));
        assert_eq!(resolve(method, &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
        let other_method = if method == "GET" { "POST" } else { "GET" };
        assert_eq!(resolve(other_method, path), Some("rustfs:AdminFallback"));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("native route");
        assert_eq!((row.action, row.bucket, row.request_body), (action, bucket, request_body));
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_operation_cancellation_requires_its_literal_action_suffix() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let name = "/rustfs/admin/v5/operations/kms-rekey-aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let operation = "rustfs:PostV5OperationsByOperationCancel";
    assert_eq!(resolve("POST", &format!("{name}:cancel")), Some(operation));
    for path in [
        name.to_owned(),
        format!("{name}%3Acancel"),
        format!("{name}:other"),
        format!("{name}:cancel/"),
    ] {
        assert_eq!(resolve("POST", &path), Some("rustfs:AdminFallback"));
    }
    assert_eq!(resolve("GET", name), Some("rustfs:GetV5OperationsByOperation"));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native cancellation route");
    assert_eq!(
        row.action,
        "anyOf(admin:Rebalance, kms:Rekey, admin:AddUserToGroup, admin:RemoveUserFromGroup, s3:ListBucket, s3:ListBucketVersions, s3:DeleteObject, s3:DeleteObjectVersion, admin:AttachUserOrGroupPolicy, admin:DeleteUser, admin:RemoveServiceAccount)"
    );
    assert_eq!((row.bucket, row.request_body), (None, BodyKind::Buffered));
    assert!(!row.anonymous && !row.caller_secret);
}

#[test]
fn native_v5_upload_and_artifact_routes_keep_media_on_the_separate_prefix() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    for (method, template, request_body, response_body) in [
        ("POST", "/rustfs/admin/v5/uploads", BodyKind::Buffered, BodyKind::Buffered),
        ("GET", "/rustfs/admin/v5/uploads/{upload}", BodyKind::NotRead, BodyKind::Buffered),
        ("DELETE", "/rustfs/admin/v5/uploads/{upload}", BodyKind::NotRead, BodyKind::Buffered),
        ("PUT", "/rustfs/admin/media/v5/uploads/{upload}", BodyKind::Buffered, BodyKind::Buffered),
        ("POST", "/rustfs/admin/v5/iamExports", BodyKind::Buffered, BodyKind::Buffered),
        ("GET", "/rustfs/admin/v5/artifacts/{artifact}", BodyKind::NotRead, BodyKind::Buffered),
        (
            "GET",
            "/rustfs/admin/media/v5/artifacts/{artifact}",
            BodyKind::NotRead,
            BodyKind::Buffered,
        ),
    ] {
        let row = native::ROUTES
            .iter()
            .find(|row| row.method == method && row.path == template)
            .unwrap_or_else(|| panic!("missing native route {method} {template}"));
        assert_eq!((row.request_body, row.response_body), (request_body, response_body));
        assert!(row.alias.is_none() && row.bucket.is_none() && !row.anonymous && !row.caller_secret);
        let canonical = template.replace("{upload}", id).replace("{artifact}", id);
        assert_eq!(resolve(method, &canonical), Some(row.operation));
        assert_ne!(resolve(method, &canonical.replacen("/rustfs/", "/minio/", 1)), Some(row.operation));
        assert_ne!(resolve("PATCH", &canonical), Some(row.operation));
    }
    assert_eq!(resolve("PUT", &format!("/rustfs/admin/v5/uploads/{id}")), Some("rustfs:AdminFallback"));
    assert_eq!(
        resolve("DELETE", &format!("/rustfs/admin/media/v5/uploads/{id}")),
        Some("rustfs:AdminFallback")
    );
}

#[test]
fn native_v5_replication_target_deletion_requires_a_signed_bodyless_bucket_route() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/buckets/photos/replicationTargets/arn%3Arustfs%3Areplication%3A%3Aremote%3Aarchive";
    let operation = "rustfs:DeleteV5BucketsByBucketReplicationTargetsByTarget";
    assert_eq!(resolve("DELETE", path), Some(operation));
    assert_eq!(resolve("PATCH", path), Some("rustfs:PatchV5BucketsByBucketReplicationTargetsByTarget"));
    for method in ["GET", "POST", "PUT"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"));
    }
    assert_eq!(resolve("DELETE", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native target deletion");
    assert_eq!(row.action, "admin:SetBucketTarget");
    assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
    assert_eq!(row.request_body, BodyKind::NotRead);
    assert!(!row.anonymous && !row.caller_secret);
}

#[test]
fn native_v5_migration_reads_bind_the_bucket_and_require_the_existing_admin_action() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    for (resource, operation) in [
        ("migration", "rustfs:GetV5BucketsByBucketMigration"),
        ("migrationStatus", "rustfs:GetV5BucketsByBucketMigrationStatus"),
        ("backfill", "rustfs:GetV5BucketsByBucketBackfill"),
    ] {
        let path = format!("/rustfs/admin/v5/buckets/photos/{resource}");
        assert_eq!(resolve("POST", &path), Some("rustfs:AdminFallback"));
        assert_eq!(resolve("GET", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
        assert_eq!(resolve("GET", &path), Some(operation));
        let row = native::ROUTES
            .iter()
            .find(|row| row.operation == operation)
            .expect("migration read route");
        assert_eq!(row.action, "admin:GetBucketOnDemandMigration");
        assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
        assert_eq!(row.request_body, BodyKind::NotRead);
        assert!(!row.anonymous && !row.caller_secret);
    }
}

#[test]
fn native_v5_backfill_cancel_is_a_signed_bucket_write() {
    let dialect = native::dialect().expect("the native dialect assembles");
    let resolve = resolver(Some(&dialect));
    let path = "/rustfs/admin/v5/buckets/photos/backfill:cancel";
    let operation = "rustfs:PostV5BucketsByBucketBackfillCancel";
    assert_eq!(resolve("POST", path), Some(operation));
    for method in ["GET", "PUT", "PATCH", "DELETE"] {
        assert_eq!(resolve(method, path), Some("rustfs:AdminFallback"));
    }
    assert_eq!(resolve("POST", &path.replace("/rustfs/", "/minio/")), Some("rustfs:AdminFallback"));
    let row = native::ROUTES
        .iter()
        .find(|row| row.operation == operation)
        .expect("native backfill cancel");
    assert_eq!(row.action, "admin:SetBucketOnDemandMigration");
    assert_eq!(row.bucket, Some(BucketParam::Path("bucket")));
    assert_eq!(row.request_body, BodyKind::Buffered);
    assert!(!row.anonymous && !row.caller_secret);
}

#[test]
fn native_v5_only_replication_rule_save_and_backfill_start_default_to_accepted() {
    // Dialect assembly checks each OperationSpec against the published overlay.
    native::dialect().expect("native operation status matches its overlay");
    let mut accepted = Vec::new();
    for route in native::ROUTES.iter().filter(|row| row.group == "admin_v5") {
        let status = native::OVERLAY
            .row(route.operation)
            .expect("native v5 overlay row")
            .success_status;
        match status {
            200 => {}
            202 => accepted.push(route.rustfs_handler),
            _ => panic!("unexpected status {status} for {}", route.operation),
        }
    }
    accepted.sort_unstable();
    assert_eq!(accepted, ["SaveBucketReplicationRuleV5Handler", "StartBucketBackfillV5Handler"]);
}
