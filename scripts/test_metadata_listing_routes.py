#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Read RustFS's metadata listing selector, and refuse every shape the reader cannot vouch for."""

import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import gen_rustfs_admin_route_inventory as inventory
import rustfs_metadata_listing_routes as metadata

# A self-written fixture with the shape the reader expects: a GET-only selector over a bucket, one
# `metadata=true` gate, then the versions and list-type arms, and the access check's action match.
FIXTURE = '''
fn metadata_operation(method: &Method, uri: &Uri, headers: &HeaderMap, host: Option<&MultiDomain>) -> Option<BucketTarget> {
    if method != Method::GET {
        return None;
    }
    let bucket = bucket_from_request(uri, headers, host).ok()?;
    let query = uri.query()?;
    if query_value(query, "metadata").as_deref() != Some("true") {
        return None;
    }
    let operation = if query_has(query, "versions") {
        MetadataOperation::ListObjectVersions
    } else if query_value(query, "list-type").as_deref() == Some("2") {
        MetadataOperation::ListObjectsV2
    } else {
        return None;
    };
    Some(BucketTarget { operation, bucket })
}
async fn check_metadata_access(req: &mut S3Request<Body>, target: BucketTarget) -> S3Result<()> {
    let action = match target.operation {
        MetadataOperation::ListObjectVersions => S3Action::ListBucketVersionsAction,
        MetadataOperation::ListObjectsV2 => S3Action::ListBucketAction,
    };
    authorize_bucket_listing(req, &target.bucket, action).await
}
'''


def read(text):
    return metadata.metadata_listing_routes(text, metadata.METADATA_ROUTE, inventory.fail, inventory.matching_close)


class MetadataListingRoutes(unittest.TestCase):
    def test_reads_both_shapes_in_the_order_rustfs_tries_them(self):
        rows = read(FIXTURE)
        self.assertEqual([row["name"] for row in rows], [
            "MetadataOperation::ListObjectVersions",
            "MetadataOperation::ListObjectsV2",
        ])
        versions, v2 = rows
        self.assertEqual(versions["query_discriminator"], {"key": "versions", "rule": "present"})
        self.assertEqual(v2["query_discriminator"], {"key": "list-type", "rule": "equals:2"})
        for row in rows:
            self.assertEqual(row["method"], "GET")
            self.assertEqual(row["target"], "bucket")
            self.assertEqual(row["query_requires"], [{"key": "metadata", "rule": "equals:true"}])
            self.assertEqual(row["claimed_by"], "rustfs/src/app/metadata_route.rs")
            self.assertEqual((row["auth_mode"], row["auth_detail"]), ("custom", "SignedOrAnonymousThenBucketListing"))
            self.assertEqual(row["iam_action_enum"], "S3Action")
        self.assertEqual(versions["iam_action"], "ListBucketVersionsAction")
        self.assertEqual(v2["iam_action"], "ListBucketAction")

    def refused(self, text, fragment):
        with self.assertRaises(inventory.InventoryError) as raised:
            read(text)
        self.assertIn(fragment, str(raised.exception))

    def test_n_a_missing_selector_is_refused(self):
        self.refused(FIXTURE.replace("fn metadata_operation(", "fn other_operation("), "metadata_operation not found")

    def test_n_a_selector_that_is_not_get_only_is_refused(self):
        self.refused(FIXTURE.replace("if method != Method::GET {", "if method == Method::PUT {"), "GET-only")

    def test_n_a_selector_that_names_no_bucket_is_refused(self):
        self.refused(FIXTURE.replace("bucket_from_request(uri, headers, host)", "object_from_request(uri)"), "bucket")

    def test_n_a_changed_gate_value_is_refused(self):
        self.refused(FIXTURE.replace('Some("true")', 'Some("1")'), "metadata=true gate")

    def test_n_a_case_insensitive_gate_is_refused(self):
        changed = FIXTURE.replace(
            'query_value(query, "metadata").as_deref() != Some("true")',
            '!query_value(query, "metadata").is_some_and(|v| v.eq_ignore_ascii_case("true"))',
        )
        self.refused(changed, "metadata=true gate")

    def test_n_an_unreadable_arm_is_refused(self):
        changed = FIXTURE.replace('query_has(query, "versions")', 'query_starts(query, "versions")')
        self.refused(changed, "unreadable")

    def test_n_a_third_operation_is_refused(self):
        changed = FIXTURE.replace(
            "    } else {\n        return None;",
            '    } else if query_has(query, "uploads") {\n        MetadataOperation::ListMultipartUploads\n'
            "    } else {\n        return None;",
        )
        self.refused(changed, "ListMultipartUploads")

    def test_n_an_operation_without_an_action_is_refused(self):
        changed = FIXTURE.replace("        MetadataOperation::ListObjectsV2 => S3Action::ListBucketAction,\n", "")
        self.refused(changed, "no authorisation action")

    def test_n_an_action_outside_s3_action_is_refused(self):
        changed = FIXTURE.replace("S3Action::ListBucketAction", "AdminAction::ListBucketAction")
        self.refused(changed, "no authorisation action")


class NativeHourlyPermissionTests(unittest.TestCase):
    def test_requires_exact_bucket_action_and_subject_guards(self):
        expected = {
            "get_v4_buckets_by_bucket_lifecycle_hourly": ("GetHourly", ("s3:GetLifecycleConfiguration",), "Bucket", False),
            "put_v4_buckets_by_bucket_lifecycle_hourly": ("PutHourly", ("s3:PutLifecycleConfiguration",), "Bucket", False),
        }
        source = ' '.join('''
            let lifecycle_action = match request.operation {
                ops::get_v4_buckets_by_bucket_lifecycle_hourly::NAME => Some("s3:GetLifecycleConfiguration"),
                ops::put_v4_buckets_by_bucket_lifecycle_hourly::NAME => Some("s3:PutLifecycleConfiguration"),
                _ => None,
            };
            if let Some(action) = lifecycle_action {
                if request.action != action || request.resource != ResourceShape::Bucket
                    || request.bucket.is_none() || request.subject.is_some() {
                    return Err(s3_error!(AccessDenied, "unexpected hourly lifecycle authorization requirement"));
                }
                return Ok(Permission::HourlyLifecycle);
            }
            remaining_permissions
        '''.split())
        remaining, covered = metadata.native_hourly_permissions(source, expected, inventory.fail)
        self.assertEqual(remaining, "remaining_permissions")
        self.assertEqual(covered, set(expected))

        for changed, replacement in [
            ('"s3:GetLifecycleConfiguration"', '"s3:PutLifecycleConfiguration"'),
            (" || request.bucket.is_none()", ""),
            (" || request.subject.is_some()", ""),
            ("ResourceShape::Bucket", "ResourceShape::Service"),
        ]:
            with self.subTest(changed=changed):
                with self.assertRaisesRegex(inventory.InventoryError, "hourly lifecycle"):
                    metadata.native_hourly_permissions(source.replace(changed, replacement), expected, inventory.fail)

        get_module = "get_v4_buckets_by_bucket_lifecycle_hourly"
        wrong_dialect = dict(expected)
        wrong_dialect[get_module] = ("GetHourly", ("s3:ListBucket",), "Bucket", False)
        with self.assertRaisesRegex(inventory.InventoryError, "hourly lifecycle"):
            metadata.native_hourly_permissions(source, wrong_dialect, inventory.fail)


class NativeV5PermissionTests(unittest.TestCase):
    specs = {
        "get_v5_account": ("GetV5Account", ("rustfs:GetAccountV5",), "Service", True),
        "get_v5_api_capabilities": ("GetV5ApiCapabilities", ("rustfs:GetApiCapabilities",), "Service", True),
        "get_v5_storage_units": ("GetV5StorageUnits", ("rustfs:GetStorageUnitsV5",), "Service", True),
        "get_v5_buckets_by_bucket_quota": ("GetV5BucketsByBucketQuota", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
    }

    extended = {
        **specs,
        "get_v5_buckets_by_bucket_kv_overview": ("GetV5BucketsByBucketKvOverview", ("s3:GetObject",), "Bucket", False),
        "get_v5_buckets_by_bucket_quota_stats": ("GetV5BucketsByBucketQuotaStats", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
        "get_v5_release_info": ("GetV5ReleaseInfo", ("admin:ServerInfo",), "Service", False),
        "get_v5_runtime_capabilities": ("GetV5RuntimeCapabilities", ("admin:ServerInfo",), "Service", False),
    }

    services = {
        **extended,
        "get_v5_cluster": ("GetV5Cluster", ("admin:ServerInfo",), "Service", False),
        "get_v5_cluster_snapshot": (
            "GetV5ClusterSnapshot", ("admin:ServerInfo", "admin:StorageInfo", "admin:DataUsageInfo", "s3:ListBucket"), "Service", False,
        ),
        "get_v5_storage": ("GetV5Storage", ("admin:StorageInfo",), "Service", False),
        "get_v5_data_usage": ("GetV5DataUsage", ("admin:DataUsageInfo", "s3:ListBucket"), "Service", False),
        "get_v5_health_report": ("GetV5HealthReport", ("admin:OBDInfo",), "Service", False),
    }

    listings = {
        **services,
        "get_v5_bucket_summaries": ("GetV5BucketSummaries", ("s3:ListAllMyBuckets",), "Service", False),
        "get_v5_buckets_by_bucket_object_entries": ("GetV5BucketsByBucketObjectEntries", ("s3:ListBucket",), "Bucket", False),
    }

    object_reads = {
        **listings,
        "get_v5_buckets_by_bucket_settings": (
            "GetV5BucketsByBucketSettings",
            ("s3:GetBucketPolicy", "s3:GetBucketEncryption", "s3:GetBucketCors", "s3:GetBucketTagging",
             "s3:GetBucketObjectLockConfiguration", "s3:GetBucketVersioning", "s3:GetBucketQuota", "admin:SetBucketQuota"),
            "Bucket", False,
        ),
        "post_v5_buckets_by_bucket_object_versions_search": (
            "PostV5BucketsByBucketObjectVersionsSearch", ("s3:ListBucketVersions",), "Bucket", False,
        ),
        "post_v5_buckets_by_bucket_objects_inspect": (
            "PostV5BucketsByBucketObjectsInspect",
            ("s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
             "s3:GetObjectRetention", "s3:GetObjectLegalHold"),
            "Bucket", False,
        ),
    }

    account_and_switches = {
        **object_reads,
        "get_v5_account_admin_status": ("GetV5AccountAdminStatus", ("rustfs:GetAccountAdminStatusV5",), "Service", True),
        "get_v5_account_mfa": ("GetV5AccountMfa", ("rustfs:GetAccountMfaV5",), "Service", True),
        "get_v5_account_usage": ("GetV5AccountUsage", ("rustfs:GetAccountUsageV5",), "Service", True),
        "post_v5_account_check_permissions": ("PostV5AccountCheckPermissions", ("rustfs:CheckAccountPermissionsV5",), "Service", True),
        "get_v5_module_switches": ("GetV5ModuleSwitches", ("admin:ServerInfo",), "Service", False),
    }

    def test_caller_reads_and_module_switches_keep_their_distinct_scopes(self):
        v5 = metadata.admin_v5
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        self.assertEqual(v5.enabled(self.account_and_switches, inventory.fail), set(self.account_and_switches))
        for module in self.account_and_switches.keys() - self.object_reads.keys():
            kind, actions, shape, caller = self.account_and_switches[module]
            invalid = self.account_and_switches.copy()
            del invalid[module]
            with self.subTest(missing=module), self.assertRaises(inventory.InventoryError):
                v5.enabled(invalid, inventory.fail)
            for wrong in [(kind, actions, shape, not caller), (kind, actions, "Bucket", caller),
                          (kind, ("admin:ConfigUpdate",), shape, caller), (kind, ("rustfs:GetAccountV5",), shape, caller)]:
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**invalid, module: wrong}, inventory.fail)
            source = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            method = "POST" if module.startswith("post_") else "GET"
            v5.check_route(method, source, inventory.fail)
            with self.subTest(module=module), self.assertRaises(inventory.InventoryError):
                v5.check_route("GET" if method == "POST" else "POST", source, inventory.fail)
            changes = [
                ("rustfs:" + kind, "rustfs:GetV5Account"),
                ("/rustfs/admin/v5/", "/rustfs/admin/v5/other/"),
                ("alias: None", 'alias: Some("/minio/admin/v5/account")'),
                ("query: None", 'query: Some("target")'),
                ("caller_secret: false", "caller_secret: true"),
            ]
            if method == "POST":
                changes += [
                    ("account:checkPermissions", "account%3AcheckPermissions"),
                    ("RequestBodyMode::Full", "RequestBodyMode::None"),
                    ("request_body: BodyKind::Buffered", "request_body: BodyKind::NotRead"),
                    ("admin::buffered(body)", "admin::ignored(body)"),
                ]
            for old, new in changes:
                self.assertIn(old, source)
                with self.subTest(module=module, old=old), self.assertRaises(inventory.InventoryError):
                    v5.check_route(method, source.replace(old, new), inventory.fail)

    def test_directory_target_and_provider_reads_bind_the_exact_action(self):
        v5 = metadata.admin_v5
        additions = {
            "get_v5_audit_targets": ("GetV5AuditTargets", ("admin:GetBucketTarget",), "Service", False),
            "get_v5_groups": ("GetV5Groups", ("admin:ListGroups",), "Service", False),
            "get_v5_groups_by_group": ("GetV5GroupsByGroup", ("admin:GetGroup",), "Service", False),
            "get_v5_identity_providers": ("GetV5IdentityProviders", ("admin:ServerInfo",), "Service", False),
            "get_v5_identity_providers_by_provider": ("GetV5IdentityProvidersByProvider", ("admin:ServerInfo",), "Service", False),
            "get_v5_notification_targets": ("GetV5NotificationTargets", ("admin:GetBucketTarget",), "Service", False),
            "get_v5_policies": ("GetV5Policies", ("admin:ListUserPolicies",), "Service", False),
            "get_v5_policies_by_policy": ("GetV5PoliciesByPolicy", ("admin:GetPolicy",), "Service", False),
            "get_v5_users": ("GetV5Users", ("admin:ListUsers",), "Service", False),
            "get_v5_users_by_user": ("GetV5UsersByUser", ("admin:GetUser",), "Service", False),
            "get_v5_users_by_user_mfa": ("GetV5UsersByUserMfa", ("admin:GetUser",), "Service", False),
        }
        expected = {**self.account_and_switches, **additions}
        self.assertEqual(v5.enabled(expected, inventory.fail), set(expected))
        for module, (kind, actions, shape, _) in additions.items():
            for wrong in [(kind, ("admin:ConfigUpdate",), shape, False), (kind, actions, "Bucket", False),
                          (kind, actions, shape, True)]:
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**expected, module: wrong}, inventory.fail)

    def test_native_bucket_settings_and_object_reads_bind_their_exact_actions_and_input(self):
        v5 = metadata.admin_v5
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        self.assertEqual(v5.enabled(self.object_reads, inventory.fail), set(self.object_reads))
        for module in self.object_reads.keys() - self.listings.keys():
            kind, actions, shape, _ = self.object_reads[module]
            invalid = self.object_reads.copy()
            del invalid[module]
            with self.subTest(missing=module), self.assertRaises(inventory.InventoryError):
                v5.enabled(invalid, inventory.fail)
            for wrong in [(kind, actions[:-1], shape, False), (kind, actions, "Object", False),
                          (kind, actions, shape, True), (kind, ("s3:ListBucket",), shape, False)]:
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**invalid, module: wrong}, inventory.fail)
            source = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            post = module.startswith("post_")
            method = "POST" if post else "GET"
            v5.check_route(method, source, inventory.fail)
            with self.subTest(module=module), self.assertRaises(inventory.InventoryError):
                v5.check_route("GET" if post else "POST", source, inventory.fail)
            changes = [
                ('BucketParam::Path("bucket")', 'BucketParam::Path("other")'),
                ("alias: None", 'alias: Some("/minio/admin/v5/objects")'),
                ("query: None", 'query: Some("view")'),
                ("caller_secret: false", "caller_secret: true"),
                ("{bucket}/", "{bucket}/other/"),
                ("{+bucket}/", "{+bucket}/other/"),
                ("rustfs:" + kind, "rustfs:GetV5Account"),
            ]
            if post:
                changes += [
                    ("type Input = Bytes;", "type Input = ();"),
                    ("admin::buffered(body)", "admin::ignored(body)"),
                    ("RequestBodyMode::Full", "RequestBodyMode::None"),
                    ("request_body: BodyKind::Buffered", "request_body: BodyKind::NotRead"),
                ]
            for old, new in changes:
                self.assertIn(old, source)
                with self.subTest(module=module, old=old), self.assertRaises(inventory.InventoryError):
                    v5.check_route(method, source.replace(old, new), inventory.fail)

    def test_listing_operations_require_both_scopes_and_their_own_list_action(self):
        v5 = metadata.admin_v5
        self.assertEqual(v5.enabled(self.listings, inventory.fail), set(self.listings))
        for module in self.listings.keys() - self.services.keys():
            kind, actions, shape, _ = self.listings[module]
            wrong_action, wrong_shape = (("s3:ListBucket",), "Bucket") if shape == "Service" else (("s3:ListAllMyBuckets",), "Service")
            invalid = self.listings.copy()
            del invalid[module]
            with self.subTest(missing=module), self.assertRaises(inventory.InventoryError):
                v5.enabled(invalid, inventory.fail)
            for wrong in [(kind, wrong_action, shape, False), (kind, actions, wrong_shape, False),
                          (kind, actions, shape, True), (kind, actions + wrong_action, shape, False)]:
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**invalid, module: wrong}, inventory.fail)

    def test_cluster_reads_require_all_five_service_specs_and_their_action_sets(self):
        v5 = metadata.admin_v5
        mounted = v5.enabled(self.services, inventory.fail)
        self.assertEqual(mounted, set(self.services))
        for module in self.services.keys() - self.extended.keys():
            kind, actions, _, _ = self.services[module]
            invalid = self.services.copy()
            del invalid[module]
            with self.subTest(missing=module), self.assertRaises(inventory.InventoryError):
                v5.enabled(invalid, inventory.fail)
            for wrong in [(kind, actions, "Bucket", False), (kind, actions, "Service", True),
                          (kind, actions[:-1], "Service", False), (kind, ("admin:ConfigUpdate",), "Service", False)]:
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**invalid, module: wrong}, inventory.fail)

    def test_native_v5_registration_sets_require_the_scoped_read_branch(self):
        v5 = metadata.admin_v5
        read = " ".join("""
            if matches!( request.operation, ops::get_v3_storage_units::NAME
                | ops::get_v5_account::NAME | ops::get_v5_api_capabilities::NAME
                | ops::get_v5_buckets_by_bucket_kv_overview::NAME
                | ops::get_v5_buckets_by_bucket_quota::NAME
                | ops::get_v5_buckets_by_bucket_quota_stats::NAME
                | ops::get_v5_release_info::NAME
                | ops::get_v5_runtime_capabilities::NAME | ops::get_v5_storage_units::NAME
            ) { permission(request)?; return Ok(()); }
        """.split())
        mounted = v5.enabled(self.extended, inventory.fail)
        self.assertRegex(read, "^" + v5.auth_read_branch(mounted) + "$")
        self.assertIsNone(re.fullmatch(v5.auth_read_branch(v5.enabled(self.specs, inventory.fail)), read))
        for module, (kind, actions, shape, subject) in self.extended.items():
            invalid = self.extended.copy()
            del invalid[module]
            with self.subTest(module=module), self.assertRaises(inventory.InventoryError):
                v5.enabled(invalid, inventory.fail)
            for wrong in [(kind, actions, shape, not subject), (kind, actions, "Object", subject),
                          (kind, ("admin:ConfigUpdate",), shape, subject)]:
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**invalid, module: wrong}, inventory.fail)
            self.assertIsNone(re.fullmatch(v5.auth_read_branch(mounted), read.replace(module, "get_v3_version_check")))

    def test_only_the_reviewed_get_operations_can_defer_to_the_handler(self):
        v5 = metadata.admin_v5
        self.assertFalse(v5.enabled({}, inventory.fail))
        self.assertTrue(v5.enabled(self.specs, inventory.fail))
        with self.assertRaises(inventory.InventoryError):
            v5.enabled({**self.specs, "put_v5_storage_units": self.specs["get_v5_storage_units"]}, inventory.fail)
        for module, (kind, actions, shape, subject) in self.specs.items():
            for changed in [None, (kind, actions, shape, not subject), (kind, ("admin:ConfigUpdate",), shape, subject),
                            (kind, actions, "Object", subject)]:
                invalid = self.specs.copy()
                if changed is None:
                    del invalid[module]
                else:
                    invalid[module] = changed
                with self.subTest(module=module, changed=changed), self.assertRaises(inventory.InventoryError):
                    v5.enabled(invalid, inventory.fail)

        read = """if matches!( request.operation, ops::get_v3_storage_units::NAME | ops::get_v5_account::NAME
                  | ops::get_v5_api_capabilities::NAME | ops::get_v5_buckets_by_bucket_quota::NAME
                  | ops::get_v5_storage_units::NAME ) { permission(request)?; return Ok(()); }"""
        read = " ".join(read.split())
        self.assertRegex(read, "^" + v5.auth_read_branch(v5.enabled(self.specs, inventory.fail)) + "$")
        for wrong in (read.replace("permission(request)?;", ""), read.replace("get_v3_", "put_v3_"),
                      read.replace("get_v5_account", "put_v5_account"), read.replace("return Ok(());", "")):
            self.assertIsNone(re.fullmatch(v5.auth_read_branch(v5.enabled(self.specs, inventory.fail)), wrong))

    def test_profile_receipts_require_all_four_read_actions_as_one_cohort(self):
        v5 = metadata.admin_v5
        previous = v5.CONFIGURATION_AND_EXECUTION_OPS
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        self.assertEqual(v5.enabled(v5.PROFILE_READ_OPS, inventory.fail), frozenset(previous))
        modules = {"get_v5_operations", "get_v5_operations_by_operation",
                   "get_v5_artifacts_by_artifact", "get_media_v5_artifacts_by_artifact"}
        self.assertEqual({m for m in previous if previous[m] != v5.PROFILE_READ_OPS[m]}, modules)
        for module in modules:
            name, actions, scope, caller = v5.PROFILE_READ_OPS[module]
            self.assertEqual(actions[actions.index("admin:OBDInfo") + 1], "admin:Profiling")
            self.assertEqual((name, tuple(a for a in actions if a != "admin:Profiling"), scope, caller),
                             previous[module])
            for old, new in [(previous, v5.PROFILE_READ_OPS), (v5.PROFILE_READ_OPS, previous)]:
                with self.subTest(module=module), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**old, module: new[module]}, inventory.fail)

    def test_only_two_async_operations_bind_the_accepted_overlay_status(self):
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        verify = metadata.admin_v5.check_route
        accepted = "admin::spec_with_status(NAME, AUTH, false, OVERLAY_ROW.success_status)"
        default = "admin::spec(NAME, AUTH, false)"
        for module in ("post_v5_buckets_by_bucket_backfill_start", "post_v5_buckets_by_bucket_replication_save_rule"):
            body = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            verify("POST", body, inventory.fail)
            for old, new in [(accepted, default), ("success_status: 202,", "success_status: 200,"),
                             ("false, OVERLAY_ROW", "true, OVERLAY_ROW"), ("OVERLAY_ROW.success_status", "202")]:
                self.assertIn(old, body)
                with self.subTest(module=module, old=old), self.assertRaises(inventory.InventoryError):
                    verify("POST", body.replace(old, new), inventory.fail)
            historical = body.replace(accepted, default).replace("success_status: 202,", "success_status: 200,")
            verify("POST", historical, inventory.fail)
        read = inventory.strip_comments((ops / "get_v5_operations.rs").read_text(encoding="utf-8"))
        with self.assertRaises(inventory.InventoryError):
            verify("GET", read.replace(default, accepted).replace("success_status: 200,", "success_status: 202,"), inventory.fail)

    def test_replication_target_selector_requires_exact_host_authority(self):
        mounted = frozenset(metadata.admin_v5.OPS)
        guard = """const CROSS_BUCKET_TARGETS: &str = "/rustfs/admin/v5/buckets/-/replicationTargets";
        fn check_native_target(request: &AuthzRequest<'_>, method: &http::Method, path: &str) -> S3Result<()> {
            if path == CROSS_BUCKET_TARGETS {
                if method == http::Method::GET
                    && request.operation == ops::get_v5_buckets_by_bucket_replication_targets::NAME
                    && request.action == "admin:GetBucketTarget"
                    && request.route_action == request.action
                    && request.resource == ResourceShape::Service
                    && request.target_origin == rustfs_gateway::TargetOrigin::Path
                    && request.subject.is_none() && request.bucket.is_none() && request.route_bucket.is_none()
                    && request.key.is_none() && request.route_key.is_none() && request.version_id.is_none()
                    && request.copy_source_identity.is_none()
                { return Ok(()); }
                return Err(s3_error!(AccessDenied, "unexpected cross-bucket target listing requirement"));
            }
            permission(request).map(|_| ())
        }"""
        call = "return check_native_target(request, &head.method, head.uri.path());"
        deferred = mounted.difference(metadata.admin_v5.LICENSE_OPS)
        reads = " | ".join(f"ops::{m}::NAME" for m in ["get_v3_storage_units", *sorted(deferred)])
        branch = f"if matches!( request.operation, {reads} ) {{ {call} }}"
        def check(source):
            return metadata.native_read_branch(mounted, branch, source, inventory.matching_close, inventory.fail)
        self.assertRegex(branch, "^" + check(guard) + "$")
        self.assertNotRegex(branch.replace("head.uri.path()", '"/"'), "^" + check(guard) + "$")
        for old, new in [("/-/replicationTargets", "/%2D/replicationTargets"), ("http::Method::GET", "http::Method::POST"),
                         ("get_v5_buckets", "put_v5_buckets"), ("admin:GetBucketTarget", "admin:ServerInfo"),
                         ("route_action == request.action", "route_action != request.action"), ("::Service", "::Bucket"),
                         ("::Path", "::Host"), ("permission(request).map(|_| ())", "Ok(())"),
                         ("fn check_native_target", "#[cfg(test)] fn check_native_target"),
                         *((f"&& request.{field}.is_none()", "") for field in
                           ("subject", "bucket", "route_bucket", "key", "route_key", "version_id", "copy_source_identity"))]:
            self.assertIn(old, guard)
            with self.subTest(old=old), self.assertRaises(inventory.InventoryError):
                check(guard.replace(old, new))

    def test_v5_rows_never_mount_an_alias_or_request_the_callers_secret(self):
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        verify = metadata.admin_v5.check_route
        for module in self.services:
            source = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            verify("GET", source, inventory.fail)
            with self.assertRaises(inventory.InventoryError):
                verify("PUT", source, inventory.fail)
            for old, new in [
                ('template: "/rustfs/', 'template: "/minio/'),
                ('alias: None', 'alias: Some("/minio/admin/v5/account")'),
                ('query: None', 'query: Some("view")'),
                ('request_body: BodyKind::NotRead', 'request_body: BodyKind::Buffered'),
                ('const REQUEST_BODY: RequestBodyMode = RequestBodyMode::None;', 'const REQUEST_BODY: RequestBodyMode = RequestBodyMode::Buffered;'),
                ('admin::spec(NAME, AUTH, false)', 'admin::spec(NAME, AUTH, true)'),
                ('caller_secret: false', 'caller_secret: true'),
                ('selector: SELECTOR,', 'selector: SELECTOR, }, ClaimedRow { template: "/minio/admin/v5/account", selector: SELECTOR,'),
            ]:
                self.assertIn(old, source)
                with self.subTest(module=module, old=old), self.assertRaises(inventory.InventoryError):
                    verify("GET", source.replace(old, new, 1), inventory.fail)

    def test_bucket_settings_writes_require_buffered_input_and_the_path_bucket(self):
        v5 = metadata.admin_v5
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for module, method in [
            ("patch_v5_buckets_by_bucket_quota", "PATCH"),
            ("post_v5_buckets_by_bucket_quota_clear", "POST"),
            ("patch_v5_buckets_by_bucket_settings", "PATCH"),
            ("post_v5_buckets_by_bucket_settings_clear", "POST"),
        ]:
            source = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            v5.check_route(method, source, inventory.fail)
            with self.subTest(module=module, method="GET"), self.assertRaises(inventory.InventoryError):
                v5.check_route("GET", source, inventory.fail)
            for old, new in [
                ("RequestBodyMode::Full", "RequestBodyMode::None"),
                ('BucketParam::Path("bucket")', 'BucketParam::Path("other")'),
            ]:
                self.assertIn(old, source)
                with self.subTest(module=module, old=old), self.assertRaises(inventory.InventoryError):
                    v5.check_route(method, source.replace(old, new), inventory.fail)

    def test_bucket_settings_writes_admit_only_their_section_actions(self):
        v5 = metadata.admin_v5
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for module, method, cors_action, other_cors, policy_action, other_policy in [
            ("patch_v5_buckets_by_bucket_settings", "PATCH", "s3:PutBucketCors", "s3:DeleteBucketCors", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy"),
            ("post_v5_buckets_by_bucket_settings_clear", "POST", "s3:DeleteBucketCors", "s3:PutBucketCors", "s3:DeleteBucketPolicy", "s3:PutBucketPolicy"),
        ]:
            source = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            v5.check_route(method, source, inventory.fail)
            self.assertIn(f'"{cors_action}"', source)
            operation, actions, resource, caller = v5.OPS[module]
            self.assertIn('"s3:PutBucketEncryption"', source)
            self.assertIn(f'"{policy_action}"', source)
            object_lock = "s3:PutBucketObjectLockConfiguration"
            base = ("s3:PutBucketTagging", cors_action, "s3:PutBucketEncryption", policy_action)
            versioning = "s3:PutBucketVersioning"
            extra = (object_lock, versioning) if method == "PATCH" else ()
            self.assertEqual(f'"{object_lock}"' in source, method == "PATCH")
            self.assertEqual(f'"{versioning}"' in source, method == "PATCH")
            self.assertEqual(actions, base + extra)
            for wrong in [
                ("s3:PutBucketTagging", other_cors, "s3:PutBucketEncryption", policy_action) + extra,
                ("s3:PutBucketTagging", cors_action, "s3:GetBucketEncryption", policy_action) + extra,
                ("s3:PutBucketTagging", cors_action, "s3:PutBucketEncryption", other_policy) + extra,
                base + (("s3:GetBucketObjectLockConfiguration", versioning) if method == "PATCH" else (object_lock,)),
                base + ((object_lock, "s3:GetBucketVersioning") if method == "PATCH" else (versioning,)),
                ("s3:PutBucketTagging", cors_action, object_lock),
            ]:
                mutated = {**v5.OPS, module: (operation, wrong, resource, caller)}
                with self.subTest(module=module, wrong=wrong), self.assertRaises(inventory.InventoryError):
                    v5.enabled(mutated, inventory.fail)

    def test_bucket_action_routes_require_their_own_scope_actions_and_body_mode(self):
        v5 = metadata.admin_v5
        tagging = (
            "s3:GetObjectTagging", "s3:PutObjectTagging", "s3:DeleteObjectTagging",
            "s3:GetObjectVersionTagging", "s3:PutObjectVersionTagging", "s3:DeleteObjectVersionTagging",
        )
        archive = ("s3:ListBucket", "s3:GetObject", "s3:GetObjectVersion", "kms:Decrypt")
        for module, op, method, suffix, scope, actions in [
            ("delete_v5_buckets_by_bucket", "DeleteV5BucketsByBucket", "DELETE",
             "buckets/{bucket}", "Bucket", ("s3:DeleteBucket",)),
            ("post_v5_buckets_by_bucket_objects_modify_tags", "PostV5BucketsByBucketObjectsModifyTags", "POST",
             "buckets/{bucket}/objects:modifyTags", "Bucket", tagging),
            ("post_v5_object_zip_downloads", "PostV5ObjectZipDownloads", "POST",
             "objectZipDownloads", "Service", archive),
        ]:
            with self.subTest(module=module):
                path = "/rustfs/admin/v5/" + suffix
                self.assertEqual(v5.ROUTES.get(op), (method, path))
                self.assertEqual(v5.OPS.get(module), (op, actions, scope, False))
                for index in range(len(actions)):
                    wrong = (op, actions[:index] + actions[index + 1:], scope, False)
                    with self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: wrong}, inventory.fail)
                other = "Bucket" if scope == "Service" else "Service"
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: (op, actions, other, False)}, inventory.fail)
                source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
                body = inventory.strip_comments(source.read_text(encoding="utf-8"))
                v5.check_route(method, body, inventory.fail)
                modes = ("None", "Full") if method == "DELETE" else ("Full", "None")
                for old, new in [(path, path + "/extra"), ("query: None", "query: Some(QUERY)"),
                                 ("RequestBodyMode::" + modes[0], "RequestBodyMode::" + modes[1]),
                                 ("caller_secret: false", "caller_secret: true")]:
                    with self.subTest(new=new), self.assertRaises(inventory.InventoryError):
                        v5.check_route(method, body.replace(old, new), inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("GET", body, inventory.fail)

    def test_object_workflows_keep_the_route_scope_and_require_a_signed_body(self):
        v5 = metadata.admin_v5
        delete = ("s3:ListBucket", "s3:ListBucketVersions", "s3:DeleteObject", "s3:DeleteObjectVersion")
        transfer = (
            "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:GetObjectTagging", "s3:GetObjectVersionTagging",
            "s3:PutObjectTagging", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:AbortMultipartUpload",
            "kms:Decrypt", "kms:GenerateDataKey",
        )
        migration = ("admin:SetBucketOnDemandMigration",)
        self.check_v5_workflow_routes(v5.BUCKET_ACTION_OPS, [
            ("post_v5_buckets_by_bucket_object_deletions", "PostV5BucketsByBucketObjectDeletions", "POST",
             "buckets/{bucket}/objectDeletions", "Bucket", delete),
            ("post_v5_object_transfers", "PostV5ObjectTransfers", "POST", "objectTransfers", "Service", transfer),
            ("patch_v5_buckets_by_bucket_migration", "PatchV5BucketsByBucketMigration", "PATCH",
             "buckets/{bucket}/migration", "Bucket", migration),
            ("post_v5_buckets_by_bucket_migration_reset", "PostV5BucketsByBucketMigrationReset", "POST",
             "buckets/{bucket}/migration:reset", "Bucket", migration),
            ("post_v5_buckets_by_bucket_backfill_start", "PostV5BucketsByBucketBackfillStart", "POST",
             "buckets/{bucket}/backfill:start", "Bucket", migration),
        ])

    def test_bucket_and_site_operations_are_an_atomic_set_of_precise_claims(self):
        self.check_v5_workflow_routes(metadata.admin_v5.OBJECT_WORKFLOW_OPS, [
            ("get_v5_buckets_by_bucket_durability", "GetV5BucketsByBucketDurability", "GET",
             "buckets/{bucket}/durability", "Bucket", ("admin:ConfigUpdate",)),
            ("patch_v5_buckets_by_bucket_durability", "PatchV5BucketsByBucketDurability", "PATCH",
             "buckets/{bucket}/durability", "Bucket", ("admin:ConfigUpdate",)),
            ("post_v5_buckets_by_bucket_durability_reset", "PostV5BucketsByBucketDurabilityReset", "POST",
             "buckets/{bucket}/durability:reset", "Bucket", ("admin:ConfigUpdate",)),
            ("get_v5_buckets_by_bucket_etag_config", "GetV5BucketsByBucketEtagConfig", "GET",
             "buckets/{bucket}/etagConfig", "Bucket", ("admin:ConfigUpdate",)),
            ("patch_v5_buckets_by_bucket_etag_config", "PatchV5BucketsByBucketEtagConfig", "PATCH",
             "buckets/{bucket}/etagConfig", "Bucket", ("admin:ConfigUpdate",)),
            ("post_v5_buckets_by_bucket_etag_config_reset", "PostV5BucketsByBucketEtagConfigReset", "POST",
             "buckets/{bucket}/etagConfig:reset", "Bucket", ("admin:ConfigUpdate",)),
            ("get_v5_integrity_readiness", "GetV5IntegrityReadiness", "GET",
             "integrityReadiness", "Service", ("admin:ServerInfo",)),
            ("get_v5_buckets_by_bucket_integrity_inventory", "GetV5BucketsByBucketIntegrityInventory", "GET",
             "buckets/{bucket}/integrityInventory", "Bucket", ("admin:InspectData",)),
            ("get_v5_buckets_by_bucket_integrity_jobs_by_job", "GetV5BucketsByBucketIntegrityJobsByJob", "GET",
             "buckets/{bucket}/integrityJobs/{job}", "Bucket", ("admin:DescribeBatchJob",)),
            ("get_v5_site_replication_metadata", "GetV5SiteReplicationMetadata", "GET",
             "siteReplication/metadata", "Service", ("admin:SiteReplicationInfo",)),
            ("get_v5_site_replication_repair_status", "GetV5SiteReplicationRepairStatus", "GET",
             "siteReplication/repairStatus", "Service", ("admin:SiteReplicationOperation",)),
            ("get_v5_site_replication_removal_capabilities", "GetV5SiteReplicationRemovalCapabilities", "GET",
             "siteReplication/removalCapabilities", "Service", ("admin:SiteReplicationRemove",)),
            ("get_v5_buckets_by_bucket_hourly_lifecycle", "GetV5BucketsByBucketHourlyLifecycle", "GET",
             "buckets/{bucket}/hourlyLifecycle", "Bucket", ("s3:GetLifecycleConfiguration",)),
            ("patch_v5_buckets_by_bucket_hourly_lifecycle", "PatchV5BucketsByBucketHourlyLifecycle", "PATCH",
             "buckets/{bucket}/hourlyLifecycle", "Bucket", ("s3:PutLifecycleConfiguration",)),
            ("get_v5_buckets_by_bucket_usage", "GetV5BucketsByBucketUsage", "GET",
             "buckets/{bucket}/usage", "Bucket", ("admin:DataUsageInfo", "s3:ListBucket")),
        ])

    def test_recovery_routes_require_their_own_scope_actions_and_body_mode(self):
        self.check_v5_workflow_routes(metadata.admin_v5.BUCKET_OBSERVATION_OPS, [
            ("post_v5_buckets_by_bucket_integrity_jobs", "PostV5BucketsByBucketIntegrityJobs", "POST",
             "buckets/{bucket}/integrityJobs", "Bucket", ("admin:StartBatchJob",)),
            ("post_v5_buckets_by_bucket_integrity_jobs_by_job_pause", "PostV5BucketsByBucketIntegrityJobsByJobPause", "POST",
             "buckets/{bucket}/integrityJobs/{job}:pause", "Bucket", ("admin:StartBatchJob",)),
            ("post_v5_buckets_by_bucket_integrity_jobs_by_job_resume", "PostV5BucketsByBucketIntegrityJobsByJobResume", "POST",
             "buckets/{bucket}/integrityJobs/{job}:resume", "Bucket", ("admin:StartBatchJob",)),
            ("post_v5_buckets_by_bucket_integrity_jobs_by_job_cancel", "PostV5BucketsByBucketIntegrityJobsByJobCancel", "POST",
             "buckets/{bucket}/integrityJobs/{job}:cancel", "Bucket", ("admin:StartBatchJob",)),
            ("get_v5_tier_stats", "GetV5TierStats", "GET",
             "tierStats", "Service", ("admin:ListTier",)),
            ("post_v5_tiers_by_tier_verify", "PostV5TiersByTierVerify", "POST",
             "tiers/{tier}:verify", "Service", ("admin:ListTier",)),
            ("get_v5_tiers_by_tier_latest_mutation", "GetV5TiersByTierLatestMutation", "GET",
             "tiers/{tier}/latestMutation", "Service", ("admin:ListTier",)),
            ("get_v5_tiers_by_tier_mutations_by_mutation", "GetV5TiersByTierMutationsByMutation", "GET",
             "tiers/{tier}/mutations/{mutation}", "Service", ("admin:ListTier",)),
            ("get_v5_transition_jobs_by_job", "GetV5TransitionJobsByJob", "GET",
             "transitionJobs/{job}", "Service", ("admin:SetTier",)),
            ("get_v5_transition_transactions_by_transaction", "GetV5TransitionTransactionsByTransaction", "GET",
             "transitionTransactions/{transaction}", "Service", ("admin:ListTier",)),
            ("get_v5_transition_state", "GetV5TransitionState", "GET",
             "transitionState", "Service", ("admin:ListTier",)),
            ("get_v5_recovery_records", "GetV5RecoveryRecords", "GET",
             "recoveryRecords", "Service", ("admin:ListTier",)),
            ("get_v5_recovery_records_by_record", "GetV5RecoveryRecordsByRecord", "GET",
             "recoveryRecords/{record}", "Service", ("admin:ListTier",)),
            ("post_v5_buckets_by_bucket_quota_check", "PostV5BucketsByBucketQuotaCheck", "POST",
             "buckets/{bucket}/quota:check", "Bucket", ("s3:GetBucketQuota", "admin:SetBucketQuota")),
            ("post_v5_buckets_migrate_quota_protocol", "PostV5BucketsMigrateQuotaProtocol", "POST",
             "buckets:migrateQuotaProtocol", "Service", ("admin:SetBucketQuota",)),
            ("get_v5_replication_metrics", "GetV5ReplicationMetrics", "GET",
             "replicationMetrics", "Service", ("admin:GetReplicationMetrics",)),
            ("get_v5_replication_failures", "GetV5ReplicationFailures", "GET",
             "replicationFailures", "Service", ("admin:ReplicationDiff",)),
            ("get_v5_legacy_replica_metadata", "GetV5LegacyReplicaMetadata", "GET",
             "legacyReplicaMetadata", "Service", ("admin:ReplicationDiff",)),
            ("post_v5_site_replication_test_network", "PostV5SiteReplicationTestNetwork", "POST",
             "siteReplication:testNetwork", "Service", ("admin:SiteReplicationOperation",)),
            ("post_v5_buckets_by_bucket_recover", "PostV5BucketsByBucketRecover", "POST",
             "buckets/{bucket}:recover", "Bucket", ("admin:RecoverOrphanedBucket",)),
        ])

    def test_tier_verification_and_deletion_cannot_drop_a_nonempty_body(self):
        root = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for method, module in [("POST", "post_v5_tiers_by_tier_verify"), ("DELETE", "delete_v5_tiers_by_tier")]:
            body = inventory.strip_comments((root / f"{module}.rs").read_text(encoding="utf-8"))
            metadata.admin_v5.check_route(method, body, inventory.fail)
            for old, new in [("admin::require_empty(body)", "admin::buffered(body).map(drop)"),
                             ("BodyKind::NotRead", "BodyKind::Buffered"), ("type Input = ();", "type Input = Bytes;")]:
                self.assertIn(old, body)
                with self.subTest(module=module, new=new), self.assertRaises(inventory.InventoryError):
                    metadata.admin_v5.check_route(method, body.replace(old, new), inventory.fail)

    def test_target_site_and_metadata_writes_bind_their_permission_and_payload(self):
        self.check_v5_workflow_routes(metadata.admin_v5.RECOVERY_CONTROL_OPS, [
            ("post_v5_bucket_metadata_exports", "PostV5BucketMetadataExports", "POST",
             "bucketMetadataExports", "Service", ("admin:ExportBucketMetadata",)),
            ("post_v5_bucket_metadata_imports", "PostV5BucketMetadataImports", "POST",
             "bucketMetadataImports", "Service", ("admin:ImportBucketMetadata",)),
            ("post_v5_buckets_by_bucket_replication_targets", "PostV5BucketsByBucketReplicationTargets", "POST",
             "buckets/{bucket}/replicationTargets", "Bucket", ("admin:SetBucketTarget",)),
            ("patch_v5_buckets_by_bucket_replication_targets_by_target", "PatchV5BucketsByBucketReplicationTargetsByTarget", "PATCH",
             "buckets/{bucket}/replicationTargets/{target}", "Bucket", ("admin:SetBucketTarget",)),
            ("post_v5_site_resyncs", "PostV5SiteResyncs", "POST",
             "siteResyncs", "Service", ("admin:SiteReplicationResync",)),
            ("post_v5_site_resyncs_by_resync_cancel", "PostV5SiteResyncsByResyncCancel", "POST",
             "siteResyncs/{resync}:cancel", "Service", ("admin:SiteReplicationResync",)),
            ("patch_v5_site_replication", "PatchV5SiteReplication", "PATCH",
             "siteReplication", "Service", ("admin:SiteReplicationAdd",)),
            ("post_v5_site_replication_edit_state", "PostV5SiteReplicationEditState", "POST",
             "siteReplication:editState", "Service", ("admin:SiteReplicationOperation",)),
            ("post_v5_site_replication_rotate_service_account", "PostV5SiteReplicationRotateServiceAccount", "POST",
             "siteReplication:rotateServiceAccount", "Service", ("admin:SiteReplicationOperation",)),
            ("patch_v5_replication_sites_by_site", "PatchV5ReplicationSitesBySite", "PATCH",
             "replicationSites/{site}", "Service", ("admin:SiteReplicationAdd",)),
            ("post_v5_replication_diffs", "PostV5ReplicationDiffs", "POST",
             "replicationDiffs", "Service", ("admin:ReplicationDiff",)),
            ("post_v5_legacy_replica_metadata_repair", "PostV5LegacyReplicaMetadataRepair", "POST",
             "legacyReplicaMetadata:repair", "Service", ("admin:RepairReplicationMetadata",)),
            ("post_v5_buckets_by_bucket_repair_replica_metadata", "PostV5BucketsByBucketRepairReplicaMetadata", "POST",
             "buckets/{bucket}:repairReplicaMetadata", "Bucket", ("admin:RepairReplicationMetadata", "s3:ReplicateTags", "s3:ReplicateObject")),
            ("post_v5_buckets_by_bucket_repair_replica_tags", "PostV5BucketsByBucketRepairReplicaTags", "POST",
             "buckets/{bucket}:repairReplicaTags", "Bucket", ("s3:ReplicateTags",)),
            ("post_v5_tiers", "PostV5Tiers", "POST",
             "tiers", "Service", ("admin:SetTier",)),
            ("patch_v5_tiers_by_tier", "PatchV5TiersByTier", "PATCH",
             "tiers/{tier}", "Service", ("admin:SetTier",)),
            ("delete_v5_tiers_by_tier", "DeleteV5TiersByTier", "DELETE",
             "tiers/{tier}", "Service", ("admin:SetTier",)),
            ("post_v5_tiers_clear", "PostV5TiersClear", "POST",
             "tiers:clear", "Service", ("admin:SetTier",)),
            ("post_v5_tiers_by_tier_retry_cleanup", "PostV5TiersByTierRetryCleanup", "POST",
             "tiers/{tier}:retryCleanup", "Service", ("admin:SetTier",)),
            ("post_v5_tiers_by_tier_mutations_by_mutation_cancel", "PostV5TiersByTierMutationsByMutationCancel", "POST",
             "tiers/{tier}/mutations/{mutation}:cancel", "Service", ("admin:SetTier",)),
            ("post_v5_recovery_records_by_record_export", "PostV5RecoveryRecordsByRecordExport", "POST",
             "recoveryRecords/{record}:export", "Service", ("admin:SetTier",)),
            ("post_v5_transition_jobs", "PostV5TransitionJobs", "POST",
             "transitionJobs", "Service", ("admin:SetTier",)),
            ("post_v5_transition_jobs_by_job_cancel", "PostV5TransitionJobsByJobCancel", "POST",
             "transitionJobs/{job}:cancel", "Service", ("admin:SetTier",)),
        ])

    def test_purpose_aware_media_and_iam_only_media_are_distinct_complete_versions(self):
        v5 = metadata.admin_v5
        old = v5.RECOVERY_CONTROL_OPS
        self.assertEqual(v5.enabled(old, inventory.fail), frozenset(old))
        for module, actions in [
            ("post_v5_uploads", ("admin:ImportIAM", "admin:ImportBucketMetadata")),
            ("get_v5_uploads_by_upload", ("admin:ImportIAM", "admin:ImportBucketMetadata")),
            ("delete_v5_uploads_by_upload", ("admin:ImportIAM", "admin:ImportBucketMetadata")),
            ("put_media_v5_uploads_by_upload", ("admin:ImportIAM", "admin:ImportBucketMetadata")),
            ("get_v5_artifacts_by_artifact", ("admin:ExportIAM", "admin:ExportBucketMetadata", "admin:SetTier", "admin:ReplicationDiff", "admin:OBDInfo")),
            ("get_media_v5_artifacts_by_artifact", ("admin:ExportIAM", "admin:ExportBucketMetadata", "admin:SetTier", "admin:ReplicationDiff", "admin:OBDInfo")),
        ]:
            name, current, scope, caller = v5.OPS[module]
            previous = v5.SERVICE_ACCOUNT_AND_KMS_OPS
            self.assertEqual(previous[module], (name, actions, "Service", False))
            recovery = "kms:Restore" if "uploads" in module else "kms:Backup"
            previous_recovery = v5.IDENTITY_AND_RECOVERY_OPS[module]
            self.assertEqual(previous_recovery, (name, (*actions, recovery), "Service", False))
            publish = ("admin:TLSCertificatePublish",) if "uploads" in module else ()
            profile = () if "uploads" in module else ("admin:Profiling",)
            self.assertEqual((current, scope, caller), ((*actions, *profile, recovery, *publish, "admin:InspectData"), "Service", False))
            for missing in (*publish, "admin:InspectData"):
                reduced = tuple(a for a in current if a != missing)
                with self.subTest(module=module, missing=missing), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: (name, reduced, scope, caller)}, inventory.fail)
            self.assertEqual(old[module], (name, actions[:1], scope, caller))
            with self.subTest(module=module, missing=recovery), self.assertRaises(inventory.InventoryError):
                v5.enabled({**v5.OPS, module: previous[module]}, inventory.fail)
            for specs, wrong in [(old, v5.OPS[module]), (v5.OPS, old[module])]:
                with self.subTest(module=module), self.assertRaises(inventory.InventoryError):
                    v5.enabled({**specs, module: wrong}, inventory.fail)

    def test_site_and_transition_workflows_keep_their_own_actions(self):
        self.check_v5_workflow_routes(metadata.admin_v5.CONFIGURATION_OPS, [
            ("post_v5_site_replication_repair", "PostV5SiteReplicationRepair", "POST",
             "siteReplication:repair", "Service", ("admin:SiteReplicationOperation",)),
            ("post_v5_site_replication_add_sites", "PostV5SiteReplicationAddSites", "POST",
             "siteReplication:addSites", "Service", ("admin:SiteReplicationAdd",)),
            ("post_v5_site_replication_remove_sites", "PostV5SiteReplicationRemoveSites", "POST",
             "siteReplication:removeSites", "Service", ("admin:SiteReplicationRemove",)),
            ("post_v5_transition_transactions_by_transaction_reconcile", "PostV5TransitionTransactionsByTransactionReconcile", "POST",
             "transitionTransactions/{transaction}:reconcile", "Service", ("admin:SetTier",)),
            ("post_v5_transition_state_reconcile", "PostV5TransitionStateReconcile", "POST",
             "transitionState:reconcile", "Service", ("admin:SetTier",)),
            ("post_v5_recovery_records_by_record_abandon_remote_cleanup", "PostV5RecoveryRecordsByRecordAbandonRemoteCleanup", "POST",
             "recoveryRecords/{record}:abandonRemoteCleanup", "Service", ("admin:SetTier",)),
            ("post_v5_recovery_records_by_record_retry_transition", "PostV5RecoveryRecordsByRecordRetryTransition", "POST",
             "recoveryRecords/{record}:retryTransition", "Service", ("admin:SetTier",)),
        ])

    def test_maintenance_routes_are_bound_to_each_original_action(self):
        self.check_v5_workflow_routes(metadata.admin_v5.WORKFLOW_OPS, [
            ("post_v5_pools_check_config", "PostV5PoolsCheckConfig", "POST",
             "pools:checkConfig", "Service", ("admin:Decommission",)),
            ("post_v5_pools_enter_maintenance", "PostV5PoolsEnterMaintenance", "POST",
             "pools:enterMaintenance", "Service", ("admin:Decommission",)),
            ("post_v5_pools_exit_maintenance", "PostV5PoolsExitMaintenance", "POST",
             "pools:exitMaintenance", "Service", ("admin:Decommission",)),
            ("post_v5_pools_preflight_reload", "PostV5PoolsPreflightReload", "POST",
             "pools:preflightReload", "Service", ("admin:Decommission",)),
            ("post_v5_heal_jobs", "PostV5HealJobs", "POST",
             "healJobs", "Service", ("admin:Heal",)),
            ("get_v5_heal_jobs_by_job", "GetV5HealJobsByJob", "GET",
             "healJobs/{job}", "Service", ("admin:Heal",)),
            ("post_v5_heal_jobs_by_job_cancel", "PostV5HealJobsByJobCancel", "POST",
             "healJobs/{job}:cancel", "Service", ("admin:Heal",)),
            ("get_v5_delete_residues", "GetV5DeleteResidues", "GET",
             "deleteResidues", "Service", ("admin:Heal",)),
            ("get_v5_delete_residues_by_residue", "GetV5DeleteResiduesByResidue", "GET",
             "deleteResidues/{residue}", "Service", ("admin:Heal",)),
            ("post_v5_delete_residues_by_residue_discard", "PostV5DeleteResiduesByResidueDiscard", "POST",
             "deleteResidues/{residue}:discard", "Service", ("admin:Heal",)),
            ("get_v5_log_entries", "GetV5LogEntries", "GET",
             "logEntries", "Service", ("admin:ConsoleLog",)),
            ("get_v5_trace_entries", "GetV5TraceEntries", "GET",
             "traceEntries", "Service", ("admin:ServerTrace",)),
            ("get_v5_metric_samples", "GetV5MetricSamples", "GET",
             "metricSamples", "Service", ("admin:GetMetrics",)),
        ])

    def test_control_routes_keep_each_service_action(self):
        self.check_v5_workflow_routes(metadata.admin_v5.MAINTENANCE_OPS, [
            ("post_v5_pools_reload", "PostV5PoolsReload", "POST",
             "pools:reload", "Service", ("admin:Decommission",)),
            ("post_v5_nodes_by_node_restart", "PostV5NodesByNodeRestart", "POST",
             "nodes/{node}:restart", "Service", ("admin:ServiceRestart",)),
            ("post_v5_nodes_by_node_stop", "PostV5NodesByNodeStop", "POST",
             "nodes/{node}:stop", "Service", ("admin:ServiceStop",)),
            ("post_v5_scanner_reset_cycle", "PostV5ScannerResetCycle", "POST",
             "scanner:resetCycle", "Service", ("admin:ConfigUpdate",)),
            ("post_v5_scanner_reset_usage", "PostV5ScannerResetUsage", "POST",
             "scanner:resetUsage", "Service", ("admin:ConfigUpdate",)),
        ])
        for module in ("get_v5_operations", "get_v5_operations_by_operation"):
            self.assertEqual(metadata.admin_v5.CONTROL_OPS[module][1],
                             (*metadata.admin_v5.MAINTENANCE_OPS[module][1], "admin:Decommission", "admin:ConfigUpdate"))

    def test_lifecycle_routes_keep_each_service_action(self):
        self.check_v5_workflow_routes(metadata.admin_v5.CONTROL_OPS, [
            ("post_v5_decommissions", "PostV5Decommissions", "POST",
             "decommissions", "Service", ("admin:Decommission",)),
            ("post_v5_decommissions_by_decommission_cancel", "PostV5DecommissionsByDecommissionCancel", "POST",
             "decommissions/{decommission}:cancel", "Service", ("admin:Decommission",)),
            ("post_v5_decommissions_by_decommission_clear", "PostV5DecommissionsByDecommissionClear", "POST",
             "decommissions/{decommission}:clear", "Service", ("admin:Decommission",)),
            ("post_v5_cluster_start_rebalance", "PostV5ClusterStartRebalance", "POST",
             "cluster:startRebalance", "Service", ("admin:Rebalance",)),
            ("post_v5_diagnostic_reports", "PostV5DiagnosticReports", "POST",
             "diagnosticReports", "Service", ("admin:OBDInfo",)),
        ])
        v5 = metadata.admin_v5
        for module in ("get_v5_operations", "get_v5_operations_by_operation",
                       "get_v5_artifacts_by_artifact", "get_media_v5_artifacts_by_artifact"):
            additions = ("admin:Rebalance", "admin:OBDInfo") if module == "get_v5_operations" else ("admin:OBDInfo",)
            self.assertEqual(v5.SERVICE_ACCOUNT_AND_KMS_OPS[module][1], (*v5.CONTROL_OPS[module][1], *additions))
            self.assertEqual(v5.OPS[module][1][:len(v5.CONTROL_OPS[module][1]) + len(additions)],
                             (*v5.CONTROL_OPS[module][1], *additions))
        for module in ("post_v5_operations_by_operation_cancel", "get_v5_operations_by_operation_results"):
            self.assertEqual(v5.SERVICE_ACCOUNT_AND_KMS_OPS[module], v5.CONTROL_OPS[module])
            previous = (*v5.CONTROL_OPS[module][1], "admin:AttachUserOrGroupPolicy",
                        "admin:DeleteUser", "admin:RemoveServiceAccount")
            self.assertEqual(v5.IDENTITY_AND_RECOVERY_OPS[module][1], previous)
            extra = ("admin:ImportIAM",) if module.endswith("_results") else ()
            self.assertEqual(v5.OPS[module][1], (*previous, *extra))

    def test_recovery_actions_retain_their_declared_authority(self):
        self.check_v5_workflow_routes(metadata.admin_v5.LIFECYCLE_CONTROL_OPS, [
            ("get_v5_heal_responsibilities", "GetV5HealResponsibilities", "GET",
             "healResponsibilities", "Service", ("admin:Heal",)),
            ("get_v5_nodes_by_node_heal_responsibilities", "GetV5NodesByNodeHealResponsibilities", "GET",
             "nodes/{node}/healResponsibilities", "Service", ("admin:Heal",)),
            ("get_v5_nodes_by_node_heal_responsibilities_by_responsibility", "GetV5NodesByNodeHealResponsibilitiesByResponsibility", "GET",
             "nodes/{node}/healResponsibilities/{responsibility}", "Service", ("admin:Heal",)),
            ("get_v5_locks", "GetV5Locks", "GET",
             "locks", "Service", ("admin:TopLocksInfo",)),
            ("post_v5_locks_by_lock_force_unlock", "PostV5LocksByLockForceUnlock", "POST",
             "locks/{lock}:forceUnlock", "Service", ("admin:ForceUnlock",)),
            ("post_v5_heal_responsibilities_by_responsibility_refresh", "PostV5HealResponsibilitiesByResponsibilityRefresh", "POST",
             "healResponsibilities/{responsibility}:refresh", "Service", ("admin:Heal",)),
            ("post_v5_heal_responsibilities_by_responsibility_recheck", "PostV5HealResponsibilitiesByResponsibilityRecheck", "POST",
             "healResponsibilities/{responsibility}:recheck", "Service", ("admin:Heal",)),
            ("post_v5_heal_responsibilities_by_responsibility_accept_unverified_risk", "PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk", "POST",
             "healResponsibilities/{responsibility}:acceptUnverifiedRisk", "Service", ("admin:Heal",)),
            ("post_v5_nodes_by_node_heal_responsibilities_by_responsibility_refresh", "PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh", "POST",
             "nodes/{node}/healResponsibilities/{responsibility}:refresh", "Service", ("admin:Heal",)),
            ("post_v5_nodes_by_node_heal_responsibilities_by_responsibility_recheck", "PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck", "POST",
             "nodes/{node}/healResponsibilities/{responsibility}:recheck", "Service", ("admin:Heal",)),
            ("post_v5_nodes_by_node_heal_responsibilities_by_responsibility_accept_unverified_risk", "PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk", "POST",
             "nodes/{node}/healResponsibilities/{responsibility}:acceptUnverifiedRisk", "Service", ("admin:Heal",)),
            ("post_v5_kms_keys", "PostV5KmsKeys", "POST",
             "kmsKeys", "Service", ("kms:Configure",)),
            ("patch_v5_kms_config", "PatchV5KmsConfig", "PATCH",
             "kms/config", "Service", ("kms:Configure",)),
            ("post_v5_nodes_by_node_freeze", "PostV5NodesByNodeFreeze", "POST",
             "nodes/{node}:freeze", "Service", ("admin:ServiceFreeze",)),
            ("post_v5_nodes_by_node_unfreeze", "PostV5NodesByNodeUnfreeze", "POST",
             "nodes/{node}:unfreeze", "Service", ("admin:ServiceFreeze",)),
            ("post_v5_object_data_cache_flush", "PostV5ObjectDataCacheFlush", "POST",
             "objectDataCache:flush", "Service", ("admin:ConfigUpdate",)),
        ])

    def test_directory_and_speed_actions_keep_their_declared_authority(self):
        self.check_v5_workflow_routes(metadata.admin_v5.RECOVERY_ACTION_OPS, [
            ("post_v5_speed_tests", "PostV5SpeedTests", "POST",
             "speedTests", "Service", ("admin:OBDInfo",)),
            ("get_v5_notification_targets_by_target_subscriptions", "GetV5NotificationTargetsByTargetSubscriptions", "GET",
             "notificationTargets/{target}/subscriptions", "Service", ("admin:GetBucketTarget",)),
            ("post_v5_policy_bindings_search", "PostV5PolicyBindingsSearch", "POST",
             "policyBindings:search", "Service", ("admin:ListGroups", "admin:ListUsers", "admin:ListUserPolicies")),
        ])

    def test_group_delete_and_preference_writes_keep_their_scoped_authority(self):
        self.check_v5_workflow_routes(metadata.admin_v5.DIRECTORY_AND_SPEED_OPS, [
            ("delete_v5_groups_by_group", "DeleteV5GroupsByGroup", "DELETE",
             "groups/{group}", "Service", ("admin:RemoveUserFromGroup",)),
            ("patch_v5_storage_units", "PatchV5StorageUnits", "PATCH",
             "storageUnits", "Service", ("admin:ConfigUpdate",)),
            ("patch_v5_module_switches", "PatchV5ModuleSwitches", "PATCH",
             "moduleSwitches", "Service", ("admin:ConfigUpdate",)),
        ])

    def test_policy_writes_catalogs_and_key_reads_keep_distinct_authorities(self):
        self.check_v5_workflow_routes(metadata.admin_v5.SETTINGS_AND_GROUP_OPS, [
            ("post_v5_policies", "PostV5Policies", "POST",
             "policies", "Service", ("admin:CreatePolicy",)),
            ("patch_v5_policies_by_policy", "PatchV5PoliciesByPolicy", "PATCH",
             "policies/{policy}", "Service", ("admin:CreatePolicy",)),
            ("delete_v5_policies_by_policy", "DeleteV5PoliciesByPolicy", "DELETE",
             "policies/{policy}", "Service", ("admin:DeletePolicy",)),
            ("get_v5_extensions", "GetV5Extensions", "GET",
             "extensions", "Service", ("admin:ServerInfo",)),
            ("get_v5_extension_instances", "GetV5ExtensionInstances", "GET",
             "extensionInstances", "Service", ("admin:GetBucketTarget",)),
            ("get_v5_plugins", "GetV5Plugins", "GET",
             "plugins", "Service", ("admin:ServerInfo",)),
            ("get_v5_plugin_instances", "GetV5PluginInstances", "GET",
             "pluginInstances", "Service", ("admin:GetBucketTarget",)),
            ("get_v5_plugin_instances_by_instance", "GetV5PluginInstancesByInstance", "GET",
             "pluginInstances/{instance}", "Service", ("admin:GetBucketTarget",)),
            ("get_v5_kms_keys", "GetV5KmsKeys", "GET",
             "kmsKeys", "Service", ("kms:ListKeys",)),
            ("get_v5_kms_keys_by_key", "GetV5KmsKeysByKey", "GET",
             "kmsKeys/{key}", "Service", ("kms:DescribeKey",)),
        ])

    def test_binding_plugin_and_profile_writes_keep_distinct_authorities(self):
        self.check_v5_workflow_routes(metadata.admin_v5.POLICY_AND_CATALOG_OPS, [
            ("post_v5_policy_bindings_attach", "PostV5PolicyBindingsAttach", "POST",
             "policyBindings:attach", "Service", ("admin:AttachUserOrGroupPolicy",)),
            ("post_v5_policy_bindings_detach", "PostV5PolicyBindingsDetach", "POST",
             "policyBindings:detach", "Service", ("admin:AttachUserOrGroupPolicy",)),
            ("post_v5_policy_bindings_replace", "PostV5PolicyBindingsReplace", "POST",
             "policyBindings:replace", "Service", ("admin:AttachUserOrGroupPolicy",)),
            ("post_v5_plugin_instances", "PostV5PluginInstances", "POST",
             "pluginInstances", "Service", ("admin:SetBucketTarget",)),
            ("patch_v5_plugin_instances_by_instance", "PatchV5PluginInstancesByInstance", "PATCH",
             "pluginInstances/{instance}", "Service", ("admin:SetBucketTarget",)),
            ("delete_v5_plugin_instances_by_instance", "DeleteV5PluginInstancesByInstance", "DELETE",
             "pluginInstances/{instance}", "Service", ("admin:SetBucketTarget",)),
            ("post_v5_profiles", "PostV5Profiles", "POST",
             "profiles", "Service", ("admin:Profiling",)),
            ("post_v5_profiles_by_profile_stop", "PostV5ProfilesByProfileStop", "POST",
             "profiles/{profile}:stop", "Service", ("admin:Profiling",)),
        ])

    def test_user_and_target_writes_keep_distinct_authorities(self):
        self.check_v5_workflow_routes(metadata.admin_v5.BINDING_PLUGIN_AND_PROFILE_OPS, [
            ("post_v5_audit_targets", "PostV5AuditTargets", "POST",
             "auditTargets", "Service", ("admin:SetBucketTarget",)),
            ("patch_v5_audit_targets_by_target", "PatchV5AuditTargetsByTarget", "PATCH",
             "auditTargets/{target}", "Service", ("admin:SetBucketTarget",)),
            ("delete_v5_audit_targets_by_target", "DeleteV5AuditTargetsByTarget", "DELETE",
             "auditTargets/{target}", "Service", ("admin:SetBucketTarget",)),
            ("post_v5_notification_targets", "PostV5NotificationTargets", "POST",
             "notificationTargets", "Service", ("admin:SetBucketTarget",)),
            ("patch_v5_notification_targets_by_target", "PatchV5NotificationTargetsByTarget", "PATCH",
             "notificationTargets/{target}", "Service", ("admin:SetBucketTarget",)),
            ("delete_v5_notification_targets_by_target", "DeleteV5NotificationTargetsByTarget", "DELETE",
             "notificationTargets/{target}", "Service", ("admin:SetBucketTarget",)),
            ("post_v5_users_by_user_enable", "PostV5UsersByUserEnable", "POST",
             "users/{user}:enable", "Service", ("admin:EnableUser",)),
            ("post_v5_users_by_user_disable", "PostV5UsersByUserDisable", "POST",
             "users/{user}:disable", "Service", ("admin:DisableUser",)),
            ("delete_v5_users_by_user", "DeleteV5UsersByUser", "DELETE",
             "users/{user}", "Service", ("admin:DeleteUser",)),
        ])

    def test_configuration_reads_and_edits_keep_service_ownership(self):
        self.check_v5_workflow_routes(metadata.admin_v5.USER_AND_TARGET_OPS, [
            ("get_v5_config_sections_by_section", "GetV5ConfigSectionsBySection", "GET",
             "configSections/{section}", "Service", ("admin:ConfigUpdate",)),
            ("get_v5_config_schemas_by_schema", "GetV5ConfigSchemasBySchema", "GET",
             "configSchemas/{schema}", "Service", ("admin:ConfigUpdate",)),
            ("get_v5_config_revisions", "GetV5ConfigRevisions", "GET",
             "configRevisions", "Service", ("admin:ConfigUpdate",)),
            ("patch_v5_config_sections_by_section", "PatchV5ConfigSectionsBySection", "PATCH",
             "configSections/{section}", "Service", ("admin:ConfigUpdate",)),
            ("post_v5_config_sections_by_section_reset", "PostV5ConfigSectionsBySectionReset", "POST",
             "configSections/{section}:reset", "Service", ("admin:ConfigUpdate",)),
        ])

    def test_local_credential_edits_keep_service_ownership(self):
        self.check_v5_workflow_routes(metadata.admin_v5.CONFIGURATION_SECTION_OPS, [
            ("post_v5_users", "PostV5Users", "POST",
             "users", "Service", ("admin:CreateUser",)),
            ("post_v5_users_by_user_reset_secret", "PostV5UsersByUserResetSecret", "POST",
             "users/{user}:resetSecret", "Service", ("admin:CreateUser",)),
        ])

    def test_batch_jobs_preserve_each_original_service_action(self):
        self.check_v5_workflow_routes(metadata.admin_v5.USER_CREDENTIAL_OPS, [
            ("get_v5_batch_jobs", "GetV5BatchJobs", "GET",
             "batchJobs", "Service", ("admin:ListBatchJobs",)),
            ("get_v5_batch_jobs_by_job", "GetV5BatchJobsByJob", "GET",
             "batchJobs/{job}", "Service", ("admin:DescribeBatchJob",)),
            ("get_v5_batch_jobs_by_job_status", "GetV5BatchJobsByJobStatus", "GET",
             "batchJobs/{job}/status", "Service", ("admin:DescribeBatchJob",)),
            ("post_v5_batch_jobs", "PostV5BatchJobs", "POST",
             "batchJobs", "Service", ("admin:StartBatchJob",)),
            ("post_v5_batch_jobs_by_job_cancel", "PostV5BatchJobsByJobCancel", "POST",
             "batchJobs/{job}:cancel", "Service", ("admin:CancelBatchJob",)),
        ])

    def test_key_and_mfa_administration_bind_the_original_action_and_subject(self):
        self.check_v5_workflow_routes(metadata.admin_v5.BATCH_JOB_OPS, [
            ("post_v5_users_by_user_reset_mfa", "PostV5UsersByUserResetMfa", "POST",
             "users/{user}:resetMfa", "Service", ("admin:EnableUser",)),
            ("patch_v5_kms_keys_by_key", "PatchV5KmsKeysByKey", "PATCH",
             "kmsKeys/{key}", "Service", ("kms:UpdateKeyDescription",)),
            ("post_v5_kms_keys_by_key_add_tags", "PostV5KmsKeysByKeyAddTags", "POST",
             "kmsKeys/{key}:addTags", "Service", ("kms:TagResource",)),
            ("post_v5_kms_keys_by_key_remove_tags", "PostV5KmsKeysByKeyRemoveTags", "POST",
             "kmsKeys/{key}:removeTags", "Service", ("kms:UntagResource",)),
            ("post_v5_kms_keys_by_key_enable", "PostV5KmsKeysByKeyEnable", "POST",
             "kmsKeys/{key}:enable", "Service", ("kms:EnableKey",)),
            ("post_v5_kms_keys_by_key_disable", "PostV5KmsKeysByKeyDisable", "POST",
             "kmsKeys/{key}:disable", "Service", ("kms:DisableKey",)),
            ("post_v5_kms_keys_by_key_schedule_deletion", "PostV5KmsKeysByKeyScheduleDeletion", "POST",
             "kmsKeys/{key}:scheduleDeletion", "Service", ("kms:DeleteKey",)),
            ("post_v5_kms_keys_by_key_cancel_deletion", "PostV5KmsKeysByKeyCancelDeletion", "POST",
             "kmsKeys/{key}:cancelDeletion", "Service", ("kms:DeleteKey",)),
            ("post_v5_kms_keys_by_key_rotate", "PostV5KmsKeysByKeyRotate", "POST",
             "kmsKeys/{key}:rotate", "Service", ("kms:RotateKey",)),
        ])

    def test_self_service_mutations_bind_the_original_action_and_subject(self):
        self.check_v5_workflow_routes(metadata.admin_v5.BATCH_JOB_OPS, [
            ("post_v5_account_change_password", "PostV5AccountChangePassword", "POST",
             "account:changePassword", "Service", ("rustfs:ChangeAccountPasswordV5",)),
            ("post_v5_account_mfa_enroll", "PostV5AccountMfaEnroll", "POST",
             "account/mfa:enroll", "Service", ("rustfs:EnrollAccountMfaV5",)),
            ("post_v5_account_mfa_activate", "PostV5AccountMfaActivate", "POST",
             "account/mfa:activate", "Service", ("rustfs:ActivateAccountMfaV5",)),
            ("post_v5_account_mfa_disable", "PostV5AccountMfaDisable", "POST",
             "account/mfa:disable", "Service", ("rustfs:DisableAccountMfaV5",)),
            ("post_v5_account_mfa_regenerate_recovery_codes", "PostV5AccountMfaRegenerateRecoveryCodes", "POST",
             "account/mfa:regenerateRecoveryCodes", "Service", ("rustfs:RegenerateMfaRecoveryCodesV5",)),
        ], caller=True)

    def test_service_account_and_kms_operations_bind_each_action_and_body_mode(self):
        self.check_v5_workflow_routes(metadata.admin_v5.ACCOUNT_AND_KEY_OPS, [
            ("get_v5_gateway_key_inventory", "GetV5GatewayKeyInventory", "GET",
             "gatewayKeyInventory", "Service", ("admin:InspectData",)),
            ("post_v5_service_accounts", "PostV5ServiceAccounts", "POST",
             "serviceAccounts", "Service", ("admin:CreateServiceAccount",)),
            ("post_v5_service_accounts_issue", "PostV5ServiceAccountsIssue", "POST",
             "serviceAccounts:issue", "Service", ("admin:CreateServiceAccount",)),
            ("patch_v5_service_accounts_by_service_account", "PatchV5ServiceAccountsByServiceAccount", "PATCH",
             "serviceAccounts/{service_account}", "Service", ("admin:UpdateServiceAccount",)),
            ("post_v5_service_accounts_by_service_account_rotate_secret", "PostV5ServiceAccountsByServiceAccountRotateSecret", "POST",
             "serviceAccounts/{service_account}:rotateSecret", "Service", ("admin:UpdateServiceAccount",)),
            ("delete_v5_service_accounts_by_service_account", "DeleteV5ServiceAccountsByServiceAccount", "DELETE",
             "serviceAccounts/{service_account}", "Service", ("admin:RemoveServiceAccount",)),
            ("post_v5_kms_start", "PostV5KmsStart", "POST",
             "kms:start", "Service", ("kms:ServiceControl",)),
            ("post_v5_kms_stop", "PostV5KmsStop", "POST",
             "kms:stop", "Service", ("kms:ServiceControl",)),
            ("post_v5_kms_reload", "PostV5KmsReload", "POST",
             "kms:reload", "Service", ("kms:ServiceControl",)),
            ("post_v5_kms_clear_cache", "PostV5KmsClearCache", "POST",
             "kms:clearCache", "Service", ("kms:ClearCache",)),
            ("post_v5_kms_keys_by_key_destroy", "PostV5KmsKeysByKeyDestroy", "POST",
             "kmsKeys/{key}:destroy", "Service", ("kms:DeleteKey",)),
            ("post_v5_kms_keys_by_key_generate_data_key", "PostV5KmsKeysByKeyGenerateDataKey", "POST",
             "kmsKeys/{key}:generateDataKey", "Service", ("kms:GenerateDataKey",)),
            ("post_v5_kms_rekey", "PostV5KmsRekey", "POST",
             "kms:rekey", "Service", ("kms:Rekey",)),
        ])

    def test_identity_and_recovery_operations_bind_each_action_and_body_mode(self):
        self.check_v5_workflow_routes(metadata.admin_v5.SERVICE_ACCOUNT_AND_KMS_OPS, [
            ("post_v5_identity_providers", "PostV5IdentityProviders", "POST",
             "identityProviders", "Service", ("admin:ConfigUpdate",)),
            ("patch_v5_identity_providers_by_provider", "PatchV5IdentityProvidersByProvider", "PATCH",
             "identityProviders/{provider}", "Service", ("admin:ConfigUpdate",)),
            ("delete_v5_identity_providers_by_provider", "DeleteV5IdentityProvidersByProvider", "DELETE",
             "identityProviders/{provider}", "Service", ("admin:ConfigUpdate",)),
            ("post_v5_identity_providers_validate", "PostV5IdentityProvidersValidate", "POST",
             "identityProviders:validate", "Service", ("admin:ServerInfo",)),
            ("post_v5_identity_providers_by_provider_revoke_tokens", "PostV5IdentityProvidersByProviderRevokeTokens", "POST",
             "identityProviders/{provider}:revokeTokens", "Service", ("admin:RemoveServiceAccount",)),
            ("post_v5_kms_backups", "PostV5KmsBackups", "POST",
             "kmsBackups", "Service", ("kms:Backup",)),
            ("post_v5_kms_restores_validate", "PostV5KmsRestoresValidate", "POST",
             "kmsRestores:validate", "Service", ("kms:Restore",)),
            ("post_v5_kms_restores", "PostV5KmsRestores", "POST",
             "kmsRestores", "Service", ("kms:Restore",)),
            ("post_v5_kms_restores_by_restore_abort", "PostV5KmsRestoresByRestoreAbort", "POST",
             "kmsRestores/{restore}:abort", "Service", ("kms:Restore",)),
            ("post_v5_plugin_delegations", "PostV5PluginDelegations", "POST",
             "pluginDelegations", "Service", ("admin:CreatePluginDelegation",)),
            ("get_v5_plugin_delegations_by_delegation", "GetV5PluginDelegationsByDelegation", "GET",
             "pluginDelegations/{delegation}", "Service", ("admin:GetPluginDelegation",)),
            ("post_v5_plugin_delegations_by_delegation_issue_attempt", "PostV5PluginDelegationsByDelegationIssueAttempt", "POST",
             "pluginDelegations/{delegation}:issueAttempt", "Service", ("admin:IssuePluginAttempt",)),
            ("post_v5_plugin_delegations_by_delegation_revoke", "PostV5PluginDelegationsByDelegationRevoke", "POST",
             "pluginDelegations/{delegation}:revoke", "Service", ("admin:RevokePluginDelegation",)),
            ("post_v5_policy_bindings_batch_replace", "PostV5PolicyBindingsBatchReplace", "POST",
             "policyBindings:batchReplace", "Service", ("admin:AttachUserOrGroupPolicy",)),
            ("post_v5_users_batch_delete", "PostV5UsersBatchDelete", "POST",
             "users:batchDelete", "Service", ("admin:DeleteUser",)),
            ("post_v5_service_accounts_batch_delete", "PostV5ServiceAccountsBatchDelete", "POST",
             "serviceAccounts:batchDelete", "Service", ("admin:RemoveServiceAccount",)),
        ])

    def test_configuration_and_execution_operations_bind_each_action_and_body_mode(self):
        self.check_v5_workflow_routes(metadata.admin_v5.IDENTITY_AND_RECOVERY_OPS, [
            ("get_v5_configuration", "GetV5Configuration", "GET",
             "configuration", "Service", ("admin:ConfigUpdate",)),
            ("patch_v5_configuration", "PatchV5Configuration", "PATCH",
             "configuration", "Service", ("admin:ConfigUpdate",)),
            ("post_v5_config_revisions_by_revision_restore", "PostV5ConfigRevisionsByRevisionRestore", "POST",
             "configRevisions/{revision}:restore", "Service", ("admin:ConfigUpdate",)),
            ("post_v5_config_revisions_purge", "PostV5ConfigRevisionsPurge", "POST",
             "configRevisions:purge", "Service", ("admin:ConfigUpdate",)),
            ("post_v5_iam_imports", "PostV5IamImports", "POST",
             "iamImports", "Service", ("admin:ImportIAM",)),
            ("post_v5_users_by_user_set_access", "PostV5UsersByUserSetAccess", "POST",
             "users/{user}:setAccess", "Service", ("admin:AttachUserOrGroupPolicy", "admin:AddUserToGroup", "admin:RemoveUserFromGroup")),
            ("post_v5_inspection_archives", "PostV5InspectionArchives", "POST",
             "inspectionArchives", "Service", ("admin:InspectData",)),
            ("post_v5_tls_certificate_publish", "PostV5TlsCertificatePublish", "POST",
             "tlsCertificate:publish", "Service", ("admin:TLSCertificatePublish",)),
            ("post_v5_plugin_delegations_by_delegation_runs", "PostV5PluginDelegationsByDelegationRuns", "POST",
             "pluginDelegations/{delegation}/runs", "Service", ("admin:SubmitPluginJob",)),
            ("get_v5_plugin_delegations_by_delegation_runs", "GetV5PluginDelegationsByDelegationRuns", "GET",
             "pluginDelegations/{delegation}/runs", "Service", ("admin:ListPluginRuns",)),
            ("get_v5_plugin_delegations_by_delegation_runs_by_run", "GetV5PluginDelegationsByDelegationRunsByRun", "GET",
             "pluginDelegations/{delegation}/runs/{run}", "Service", ("admin:GetPluginRun",)),
            ("get_v5_plugin_delegations_by_delegation_runs_by_run_events", "GetV5PluginDelegationsByDelegationRunsByRunEvents", "GET",
             "pluginDelegations/{delegation}/runs/{run}/events", "Service", ("admin:ListPluginRuns",)),
            ("post_v5_plugin_delegations_by_delegation_runs_by_run_cancel", "PostV5PluginDelegationsByDelegationRunsByRunCancel", "POST",
             "pluginDelegations/{delegation}/runs/{run}:cancel", "Service", ("admin:CancelPluginRun",)),
            ("post_v5_plugin_delegations_by_delegation_runs_by_run_replay", "PostV5PluginDelegationsByDelegationRunsByRunReplay", "POST",
             "pluginDelegations/{delegation}/runs/{run}:replay", "Service", ("admin:ReplayPluginRun",)),
        ])

    def check_v5_workflow_routes(self, previous, rows, *, caller=False):
        v5 = metadata.admin_v5
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        for module, operation, method, path, scope, actions in rows:
            with self.subTest(module=module):
                route = "/rustfs/admin/v5/" + path
                self.assertEqual(v5.ROUTES.get(operation), (method, route))
                self.assertEqual(v5.OPS.get(module), (operation, actions, scope, caller))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**previous, module: v5.OPS[module]}, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: (operation, actions, scope, not caller)}, inventory.fail)
                for i in range(len(actions)):
                    wrong = (operation, actions[:i] + actions[i + 1:], scope, caller)
                    with self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: wrong}, inventory.fail)
                other = "Bucket" if scope == "Service" else "Service"
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: (operation, actions, other, caller)}, inventory.fail)
                source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
                body = inventory.strip_comments(source.read_text(encoding="utf-8"))
                v5.check_route(method, body, inventory.fail)
                body_mode = ("None", "Full") if method == "GET" else ("Full", "None")
                for old, new in [(route, route + "/extra"), ("query: None", "query: Some(QUERY)"),
                                 (f"RequestBodyMode::{body_mode[0]}", f"RequestBodyMode::{body_mode[1]}"),
                                 ("caller_secret: false", "caller_secret: true")]:
                    with self.subTest(new=new), self.assertRaises(inventory.InventoryError):
                        v5.check_route(method, body.replace(old, new), inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("DELETE" if method == "GET" else "GET", body, inventory.fail)

    def test_operation_list_requires_the_canonical_route_and_original_resource_action(self):
        v5 = metadata.admin_v5
        module = "get_v5_operations"
        actions = (
            "s3:GetReplicationConfiguration", "admin:AddUserToGroup", "admin:RemoveUserFromGroup",
            "s3:CreateBucket", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration", "admin:SetBucketQuota",
            "s3:ListBucket", "s3:ListBucketVersions", "s3:DeleteObject", "s3:DeleteObjectVersion",
            "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:GetObjectTagging",
            "s3:GetObjectVersionTagging", "s3:PutObjectTagging", "s3:AbortMultipartUpload", "kms:Decrypt",
            "kms:GenerateDataKey", "admin:GetBucketOnDemandMigration", "admin:SiteReplicationOperation",
            "admin:ImportBucketMetadata", "admin:SetTier", "admin:RepairReplicationMetadata",
            "admin:SiteReplicationAdd", "admin:SiteReplicationRemove",
            "admin:Decommission", "admin:ConfigUpdate", "admin:Rebalance", "admin:OBDInfo", "admin:Profiling",
            "admin:AttachUserOrGroupPolicy", "admin:DeleteUser", "admin:RemoveServiceAccount",
            "admin:ImportIAM",
        )
        expected = {**v5.OPS, module: ("GetV5Operations", actions, "Service", False)}
        self.assertEqual(v5.enabled(expected, inventory.fail), frozenset(expected))
        for missing in ("admin:SiteReplicationRemove", "admin:Decommission", "admin:ConfigUpdate", "admin:Rebalance", "admin:OBDInfo", "admin:Profiling"):
            incomplete = tuple(action for action in actions if action != missing)
            with self.subTest(missing=missing), self.assertRaises(inventory.InventoryError):
                v5.enabled({**expected, module: ("GetV5Operations", incomplete, "Service", False)}, inventory.fail)
        with self.assertRaises(inventory.InventoryError):
            v5.enabled({**expected, module: ("GetV5Operations", ("admin:ServerInfo",), "Service", False)}, inventory.fail)

        path = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
        source = inventory.strip_comments(path.read_text(encoding="utf-8"))
        v5.check_route("GET", source, inventory.fail)
        with self.assertRaises(inventory.InventoryError):
            v5.check_route("GET", source.replace("/rustfs/admin/v5/operations", "/rustfs/admin/v5/otherOperations"), inventory.fail)

    def test_operation_results_cannot_drop_the_operation_resource_or_change_its_action(self):
        v5 = metadata.admin_v5
        module = "get_v5_operations_by_operation_results"
        operation = "GetV5OperationsByOperationResults"
        self.assertEqual(v5.ROUTES.get(operation), ("GET", "/rustfs/admin/v5/operations/{operation}/results"))
        actions = (
            "s3:GetReplicationConfiguration", "admin:AddUserToGroup", "admin:RemoveUserFromGroup", "admin:GetGroup",
            "s3:ListBucket", "s3:ListBucketVersions", "s3:DeleteObject", "s3:DeleteObjectVersion",
            "admin:AttachUserOrGroupPolicy", "admin:DeleteUser", "admin:RemoveServiceAccount",
            "admin:ImportIAM",
        )
        self.assertEqual(v5.OPS.get(module), (operation, actions, "Service", False))
        self.assertEqual(v5.enabled(v5.OPS, inventory.fail), frozenset(v5.OPS))
        with self.assertRaises(inventory.InventoryError):
            v5.enabled({**v5.OPS, module: (operation, ("admin:ServerInfo",), "Service", False)}, inventory.fail)

    def test_operation_cancel_declares_the_suffix_and_run_permissions(self):
        v5 = metadata.admin_v5
        module = "post_v5_operations_by_operation_cancel"
        self.assertEqual(v5.ROUTES["PostV5OperationsByOperationCancel"], (
            "POST", "/rustfs/admin/v5/operations/{operation}:cancel",
        ))
        self.assertEqual(v5.OPS[module], (
            "PostV5OperationsByOperationCancel",
            ("admin:Rebalance", "kms:Rekey", "admin:AddUserToGroup", "admin:RemoveUserFromGroup",
             "s3:ListBucket", "s3:ListBucketVersions", "s3:DeleteObject", "s3:DeleteObjectVersion",
             "admin:AttachUserOrGroupPolicy", "admin:DeleteUser", "admin:RemoveServiceAccount"),
            "Service", False,
        ))
        with self.assertRaises(inventory.InventoryError):
            v5.enabled({**v5.OPS, module: ("PostV5OperationsByOperationCancel", ("admin:Rebalance",), "Service", False)}, inventory.fail)

        path = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
        source = inventory.strip_comments(path.read_text(encoding="utf-8"))
        v5.check_route("POST", source, inventory.fail)
        canonical = 'template: "/rustfs/admin/v5/operations/{operation}:cancel"'
        self.assertIn(canonical, source)
        for invalid in (canonical.replace(":cancel", ""), canonical.replace("{operation}", "{+operation}")):
            with self.subTest(template=invalid), self.assertRaises(inventory.InventoryError):
                v5.check_route("POST", source.replace(canonical, invalid), inventory.fail)

    def test_v5_bucket_rows_cannot_drop_or_redirect_the_bucket_parameter(self):
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for module, (_, _, shape, _) in self.extended.items():
            if shape != "Bucket":
                continue
            source = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
            for old, new in [
                ('BucketParam::Path("bucket")', 'BucketParam::Path("key")'),
                ("const BUCKET: Option<BucketParam> = Some(BUCKET);", "const BUCKET: Option<BucketParam> = None;"),
                ("bucket: Some(BUCKET),", "bucket: None,"),
            ]:
                self.assertIn(old, source)
                with self.subTest(module=module, old=old), self.assertRaises(inventory.InventoryError):
                    metadata.admin_v5.check_route("GET", source.replace(old, new, 1), inventory.fail)

    caller = " ".join("""
            let v5_caller = match request.operation {
                ops::get_v5_account::NAME => Some(ops::get_v5_account::AUTH.action),
                ops::get_v5_api_capabilities::NAME => Some(ops::get_v5_api_capabilities::AUTH.action),
                ops::get_v5_storage_units::NAME => Some(ops::get_v5_storage_units::AUTH.action),
                _ => None,
            };
            if let Some(action) = v5_caller {
                if request.action == action && request.resource == ResourceShape::Service
                    && matches!(request.subject, Some(Subject::Caller))
                    && request.bucket.is_none() && request.route_bucket.is_none() && request.key.is_none()
                    && request.route_key.is_none() && request.version_id.is_none() && request.copy_source_identity.is_none()
                { return Ok(Permission::Caller); }
                return Err(s3_error!(AccessDenied, "v5 service reads require the caller subject"));
            }
        """.split())

    def parse_caller_and_bucket_permissions(self, source, mounted):
        source = metadata.admin_v5.caller_permissions_prefix(source, mounted, (), inventory.fail)
        return metadata.admin_v5.permissions_prefix(source, mounted, {}, inventory.fail)

    def test_caller_blocks_only_allow_the_matching_operation_action(self):
        module = "post_v5_account_mfa_regenerate_recovery_codes"
        mounted = {*self.specs, module}
        action = f"Some(ops::{module}::AUTH.action)"
        source = self.caller.replace("_ => None,", f"ops::{module}::NAME => {{ {action} }} _ => None,") + " tail"
        parse = metadata.admin_v5.caller_permissions_prefix
        self.assertEqual(parse(source, mounted, (), inventory.fail), "tail")
        for wrong in ("None", "Some(ops::get_v5_account::AUTH.action)", "return Ok(Permission::Caller);"):
            with self.subTest(wrong=wrong), self.assertRaises(inventory.InventoryError):
                parse(source.replace(action, wrong), mounted, (), inventory.fail)

    def test_v5_only_allows_caller_or_a_bound_bucket(self):
        source = self.caller + " " + " ".join("""
            if request.operation == ops::get_v5_buckets_by_bucket_quota::NAME {
                if request.action == ops::get_v5_buckets_by_bucket_quota::AUTH.action && request.resource == ResourceShape::Bucket
                    && request.bucket.is_some() && request.route_bucket == request.bucket && request.subject.is_none()
                    && request.key.is_none() && request.route_key.is_none() && request.version_id.is_none()
                    && request.copy_source_identity.is_none()
                { return Ok(Permission::BucketQuotaRead); }
                return Err(s3_error!(AccessDenied, "unexpected quota read authorization requirement"));
            }
            tail
        """.split())
        parse = self.parse_caller_and_bucket_permissions
        self.assertEqual(parse(source, set(self.specs)), ("tail", set(self.specs)))
        for old, new in [
            ("get_v5_account::AUTH", "get_v5_storage_units::AUTH"),
            ("matches!(request.subject, Some(Subject::Caller))", "true"),
            ("request.bucket.is_some()", "true"),
            ("request.route_bucket == request.bucket", "true"),
            ("request.subject.is_none()", "true"),
            ("Permission::BucketQuotaRead", "Permission::Caller"),
            ("request.key.is_none()", "true"),
        ]:
            self.assertIn(old, source)
            with self.subTest(old=old), self.assertRaises(inventory.InventoryError):
                parse(source.replace(old, new), set(self.specs))

    def test_extended_v5_requires_each_static_bucket_action_and_route_scope(self):
        source = self.caller + " " + " ".join("""
            let v5_bucket = match request.operation {
                ops::get_v5_buckets_by_bucket_kv_overview::NAME => Some(ops::get_v5_buckets_by_bucket_kv_overview::AUTH),
                ops::get_v5_buckets_by_bucket_quota::NAME => Some(ops::get_v5_buckets_by_bucket_quota::AUTH),
                ops::get_v5_buckets_by_bucket_quota_stats::NAME => Some(ops::get_v5_buckets_by_bucket_quota_stats::AUTH),
                _ => None,
            };
            if let Some(auth) = v5_bucket {
                if auth.actions().contains(&request.action) && request.resource == ResourceShape::Bucket
                    && request.bucket.is_some() && request.route_bucket == request.bucket && request.subject.is_none()
                    && request.key.is_none() && request.route_key.is_none() && request.version_id.is_none()
                    && request.copy_source_identity.is_none()
                { return Ok(Permission::BucketRead); }
                return Err(s3_error!(AccessDenied, "unexpected v5 bucket read authorization requirement"));
            }
            tail
        """.split())
        parse = self.parse_caller_and_bucket_permissions
        self.assertEqual(parse(source, set(self.extended)),
                         ("tail", set(self.extended) - {"get_v5_release_info", "get_v5_runtime_capabilities"}))
        with self.assertRaises(inventory.InventoryError):
            parse(source, set(self.specs))
        for old, new in [
            ("kv_overview::AUTH", "quota_stats::AUTH"),
            ("quota_stats::AUTH", "kv_overview::AUTH"),
            ("quota::NAME", "quota_stats::NAME"),
            ("auth.actions().contains(&request.action)", "request.action == auth.action"),
            ("request.bucket.is_some()", "true"),
            ("request.route_bucket == request.bucket", "true"),
            ("request.subject.is_none()", "true"),
            ("request.key.is_none()", "true"),
            ("request.route_key.is_none()", "true"),
            ("request.version_id.is_none()", "true"),
            ("request.copy_source_identity.is_none()", "true"),
            ("Permission::BucketRead", "Permission::Caller"),
        ]:
            self.assertIn(old, source)
            with self.subTest(old=old), self.assertRaises(inventory.InventoryError):
                parse(source.replace(old, new), set(self.extended))

    @staticmethod
    def service_source(arms):
        return " ".join(("let v5_service = match request.operation { " + arms + """
                _ => None,
            };
            if let Some((auth, required)) = v5_service {
                if !auth.actions().contains(&request.action) || request.resource != ResourceShape::Service
                    || request.subject.is_some() || request.bucket.is_some() || request.route_bucket.is_some()
                    || request.key.is_some() || request.route_key.is_some() || request.version_id.is_some()
                    || request.copy_source_identity.is_some()
                { return Err(s3_error!(AccessDenied, "unexpected v5 service read authorization requirement")); }
                return match required {
                    Some(admin) => {
                        let action = Action::AdminAction(admin);
                        if request.action != <&str>::from(&action) {
                            return Err(s3_error!(AccessDenied, "unexpected v5 service action"));
                        }
                        Ok(Permission::Admin { action, bucket: None })
                    }
                    None => Ok(Permission::SectionRead),
                };
            }
            tail
        """).split())

    def test_control_routes_preserve_exact_host_actions_and_handler_kms_checks(self):
        parse = metadata.admin_v5.service_permissions
        actions = {
            "TopLocksAdminAction": "admin:TopLocksInfo",
            "ForceUnlockAdminAction": "admin:ForceUnlock",
            "ServiceFreezeAdminAction": "admin:ServiceFreeze",
        }
        for module, variant in [
            ("get_v5_locks", "TopLocksAdminAction"),
            ("post_v5_locks_by_lock_force_unlock", "ForceUnlockAdminAction"),
            ("post_v5_nodes_by_node_freeze", "ServiceFreezeAdminAction"),
            ("post_v5_nodes_by_node_unfreeze", "ServiceFreezeAdminAction"),
            ("post_v5_kms_keys", None),
            ("patch_v5_kms_config", None),
        ]:
            with self.subTest(module=module):
                required = f"Some(AdminAction::{variant})" if variant else "None"
                wrong = "None" if variant else "Some(AdminAction::ConfigUpdateAdminAction)"
                arm = f"ops::{module}::NAME => Some((ops::{module}::AUTH, {required})),"
                self.assertEqual(parse(self.service_source(arm), {module}, actions, inventory.fail), "tail")
                with self.assertRaises(inventory.InventoryError):
                    parse(self.service_source(arm.replace(required, wrong)), {module}, actions, inventory.fail)

    def test_single_action_exports_and_repairs_defer_authorization_to_the_actual_bucket(self):
        parse = metadata.admin_v5.service_permissions
        modules = {
            "post_v5_bucket_metadata_exports", "post_v5_bucket_metadata_imports",
            "post_v5_replication_diffs", "post_v5_legacy_replica_metadata_repair",
        }
        arms = "".join(f"ops::{m}::NAME => Some((ops::{m}::AUTH, None)), " for m in sorted(modules))
        source = self.service_source(arms)
        self.assertEqual(parse(source, modules, {}, inventory.fail), "tail")
        for module in modules:
            direct = source.replace(f"{module}::AUTH, None", f"{module}::AUTH, Some(AdminAction::ImportIAMAction)")
            with self.subTest(module=module), self.assertRaises(inventory.InventoryError):
                parse(direct, modules, {}, inventory.fail)

    def test_media_host_permissions_follow_the_mounted_iam_or_bucket_workflow(self):
        parse = metadata.admin_v5.service_permissions
        operations = {
            "delete_v5_uploads_by_upload": "ImportIAMAction", "get_v5_uploads_by_upload": "ImportIAMAction",
            "post_v5_uploads": "ImportIAMAction", "put_media_v5_uploads_by_upload": "ImportIAMAction",
            "get_v5_artifacts_by_artifact": "ExportIAMAction", "get_media_v5_artifacts_by_artifact": "ExportIAMAction",
        }
        wire = {"ImportIAMAction": "admin:ImportIAM", "ExportIAMAction": "admin:ExportIAM"}
        for legacy in [True, False]:
            mounted = set(operations)
            if not legacy:
                mounted.add("post_v5_bucket_metadata_exports")
            arms = []
            for module in sorted(mounted):
                required = f"Some(AdminAction::{operations[module]})" if legacy else "None"
                arms.append(f"ops::{module}::NAME => Some((ops::{module}::AUTH, {required})),")
            source = self.service_source(" ".join(arms))
            self.assertEqual(parse(source, mounted, wire, inventory.fail), "tail")
            for module, action in operations.items():
                old, new = f"{module}::AUTH, Some(AdminAction::{action})", f"{module}::AUTH, None"
                changed = source.replace(old, new) if legacy else source.replace(new, old)
                with self.subTest(module=module, legacy=legacy), self.assertRaises(inventory.InventoryError):
                    parse(changed, mounted, wire, inventory.fail)

    def test_cluster_host_checks_static_service_actions_before_section_policy(self):
        source = self.service_source("""
                ops::get_v5_cluster::NAME => Some((ops::get_v5_cluster::AUTH, Some(AdminAction::ServerInfoAdminAction))),
                ops::get_v5_cluster_snapshot::NAME => Some((ops::get_v5_cluster_snapshot::AUTH, None)),
                ops::get_v5_data_usage::NAME => Some((ops::get_v5_data_usage::AUTH, None)),
                ops::get_v5_health_report::NAME => Some((ops::get_v5_health_report::AUTH, Some(AdminAction::HealthInfoAdminAction))),
                ops::get_v5_release_info::NAME => Some((ops::get_v5_release_info::AUTH, Some(AdminAction::ServerInfoAdminAction))),
                ops::get_v5_runtime_capabilities::NAME => {
                    Some((ops::get_v5_runtime_capabilities::AUTH, Some(AdminAction::ServerInfoAdminAction)))
                }
                ops::get_v5_storage::NAME => Some((ops::get_v5_storage::AUTH, Some(AdminAction::StorageInfoAdminAction))),
        """)
        actions = {"ServerInfoAdminAction": "admin:ServerInfo", "HealthInfoAdminAction": "admin:OBDInfo",
                   "StorageInfoAdminAction": "admin:StorageInfo"}
        parse = metadata.admin_v5.service_permissions
        self.assertEqual(parse(source, self.services, actions, inventory.fail), "tail")
        arm = "ops::get_v5_bucket_summaries::NAME => Some((ops::get_v5_bucket_summaries::AUTH, None)), "
        listing = source.replace("ops::get_v5_cluster::NAME", arm + "ops::get_v5_cluster::NAME")
        self.assertEqual(parse(listing, self.listings, actions, inventory.fail), "tail")
        with self.assertRaises(inventory.InventoryError):
            parse(listing, self.services, actions, inventory.fail)
        for wrong in [source, listing.replace("bucket_summaries::AUTH", "cluster::AUTH"),
                      listing.replace("bucket_summaries::AUTH, None", "bucket_summaries::AUTH, Some(AdminAction::ServerInfoAdminAction)")]:
            with self.subTest(wrong=wrong), self.assertRaises(inventory.InventoryError):
                parse(wrong, self.listings, actions, inventory.fail)
        for action in actions:
            with self.subTest(action=action), self.assertRaises(inventory.InventoryError):
                parse(source, self.services, {**actions, action: "admin:ConfigUpdate"}, inventory.fail)
        for old, new in [
            ("get_v5_cluster_snapshot::AUTH", "get_v5_data_usage::AUTH"),
            ("get_v5_data_usage::NAME", "get_v5_cluster_snapshot::NAME"),
            ("Some(AdminAction::HealthInfoAdminAction)", "None"),
            ("Some(AdminAction::StorageInfoAdminAction)", "Some(AdminAction::ServerInfoAdminAction)"),
            ("auth.actions().contains(&request.action)", "true"),
            ("request.resource != ResourceShape::Service", "false"),
            ("request.action != <&str>::from(&action)", "false"),
            ("Permission::SectionRead", "Permission::Caller"),
            *((f"request.{field}.is_some()", "false")
              for field in ["subject", "bucket", "route_bucket", "key", "route_key", "version_id", "copy_source_identity"]),
        ]:
            self.assertIn(old, source)
            with self.subTest(old=old), self.assertRaises(inventory.InventoryError):
                parse(source.replace(old, new), self.services, actions, inventory.fail)


class NativeStorageUnitsPermissionTests(unittest.TestCase):
    def test_requires_both_operations_with_exact_dialect_actions(self):
        units = metadata.storage_units
        get = ("GetV3StorageUnits", ("rustfs:ReadStorageUnits",), "Service", True)
        put = ("PutV3StorageUnits", ("admin:ConfigUpdate",), "Service", False)
        actions = {"ConfigUpdateAdminAction": "admin:ConfigUpdate"}
        self.assertFalse(units.enabled([], inventory.fail))
        self.assertTrue(units.enabled(units.OPS, inventory.fail))
        units.dialect_contract({units.READ: get, units.WRITE: put}, actions, inventory.fail)
        for module in units.OPS:
            with self.subTest(module=module), self.assertRaisesRegex(inventory.InventoryError, "requires both"):
                units.enabled([module], inventory.fail)
        for wrong in (("admin:ServerInfo",), ("admin:ConfigUpdate", "admin:ServerInfo")):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(inventory.InventoryError, "route requirements"):
                units.dialect_contract({units.READ: get, units.WRITE: (put[0], wrong, "Service", False)},
                                       actions, inventory.fail)
        with self.assertRaisesRegex(inventory.InventoryError, "requires ConfigUpdate"):
            units.dialect_contract({units.READ: get, units.WRITE: put},
                                   {"ConfigUpdateAdminAction": "admin:ServerInfo"}, inventory.fail)

    def test_license_admission_requires_both_service_permissions(self):
        v5 = metadata.admin_v5
        operations = {
            "get_v5_server_license": ("GetV5ServerLicense", ("admin:ServerInfo",), "Service", False),
            "post_v5_server_license_import": ("PostV5ServerLicenseImport", ("admin:ConfigUpdate",), "Service", False),
        }
        self.assertEqual(v5.LICENSE_OPS, operations)
        enabled = v5.enabled({**v5.KMS_LOCAL_OPS, **operations}, inventory.fail)
        self.assertTrue(operations.keys() <= enabled)
        for module, (name, _, _, _) in operations.items():
            with self.subTest(module=module):
                self.assertNotIn(module, v5.auth_read_branch(enabled))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.KMS_LOCAL_OPS, module: operations[module]}, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: (name, ("admin:All",), "Service", False)}, inventory.fail)

    def test_scope_branch_rejects_ambient_authorization_and_fallthrough(self):
        units = metadata.storage_units
        read = "if request.operation == ops::get_v3_storage_units::NAME { permission(request)?; return Ok(()); }"
        read_pattern = re.compile(units.auth_read_branch())
        self.assertIsNotNone(read_pattern.fullmatch(read))
        for wrong in (read.replace("permission(request)?;", ""), read.replace("return Ok(());", "")):
            self.assertIsNone(read_pattern.fullmatch(wrong))

        pattern = re.compile(units.auth_branch())
        source = """
            if request.operation == ops::put_v3_storage_units::NAME {
                permission(request)?;
                let transport = context.server_extensions();
                let mut extensions = Extensions::new();
                extensions.insert(Arc::clone(server_ctx));
                if let Some(peer) = transport.get::<Option<RemoteAddr>>() {
                    extensions.insert(*peer);
                }
                if let Some(client) = transport.get::<ClientInfo>() {
                    extensions.insert(client.clone());
                }
                let envelope = RequestEnvelope::from_parts(
                    RequestHead {
                        method: head.method.clone(),
                        uri: head.uri.clone(),
                        headers,
                        credentials: Some(credentials),
                        region: None,
                        service: Some("s3".to_owned()),
                    },
                    extensions,
                );
                let permit = AuthorizedStorageUnitsUpdate::authorize(&envelope).await?;
                return head.record_storage_units_update(permit);
            }
        """.strip()
        self.assertIsNotNone(pattern.fullmatch(source))
        for before, after in [
            ("Arc::clone(server_ctx)", "ServerContextSlot::new()"),
            ("AuthorizedStorageUnitsUpdate::authorize(&envelope).await?", "unscoped_update(&envelope).await?"),
            ("== ops::put_v3_storage_units::NAME", "!= ops::put_v3_storage_units::NAME"),
            ("return head.record_storage_units_update(permit);", "return Ok(());"),
            ("extensions.insert(client.clone());", ""),
        ]:
            with self.subTest(before=before):
                self.assertIn(before, source)
                self.assertIsNone(pattern.fullmatch(source.replace(before, after, 1)))

        licensed = source.replace(
            "request.operation == ops::put_v3_storage_units::NAME",
            "matches!(request.operation, ops::put_v3_storage_units::NAME | ops::get_v5_server_license::NAME | ops::post_v5_server_license_import::NAME)",
        ).replace("permission(request)?;", "let required = permission(request)?;").replace("let permit =", """
            if request.operation != ops::put_v3_storage_units::NAME {
                let Permission::Admin { action, bucket: None } = required else { return Err(s3_error!(AccessDenied)); };
                let input = envelope.credentials().ok_or_else(|| s3_error!(AccessDenied))?;
                let (credential, owner) = authenticate_envelope_credentials_with_context(input, &envelope).await?;
                authorize_authenticated_admin_envelope_with_context_and_scope(
                    &envelope, &credential, owner, vec![action], AdminResourceScope::bucket_object("", ""),
                )
                .await
                .map_err(crate::admin::handlers::admin_v5::pre_body_permission_error)?;
                return Ok(());
            }
            let permit =""")
        licensed_pattern = re.compile(units.auth_branch(licenses=True))
        self.assertIsNotNone(licensed_pattern.fullmatch(licensed))
        self.assertIsNone(licensed_pattern.fullmatch(source))
        self.assertIsNone(pattern.fullmatch(licensed))
        for before, after in [
            ("Arc::clone(server_ctx)", "ServerContextSlot::new()"),
            (" | ops::get_v5_server_license::NAME", ""),
            (" | ops::post_v5_server_license_import::NAME", ""),
            ("request.operation !=", "request.operation =="),
            ("return Err(s3_error!(AccessDenied));", "return Ok(());"),
            ("authenticate_envelope_credentials_with_context(input, &envelope)", "authenticate_envelope_credentials(input)"),
            ("authorize_authenticated_admin_envelope_with_context_and_scope", "validate_admin_request"),
            ("&credential, owner", "&credential, true"),
            ("vec![action]", "vec![]"),
            ("pre_body_permission_error)?;", "pre_body_permission_error);"),
            (".await?;", ".await;"),
            ("return head.record_storage_units_update(permit);", "return Ok(());"),
        ]:
            with self.subTest(before=before):
                self.assertIn(before, licensed)
                self.assertIsNone(licensed_pattern.fullmatch(licensed.replace(before, after, 1)))

    def test_handoff_rejects_unauthorized_replay_or_unscoped_execution(self):
        sources = {
            "slot": """
                storage_units_update: (request.method() == Method::PUT
                    && matches!(request.uri().path(), "/rustfs/admin/v3/storage-units" | "/minio/admin/v3/storage-units"))
                .then(|| Arc::new(OnceLock::new())),
            """,
            "record": """self.storage_units_update.as_deref()
                .ok_or_else(|| s3_error!(InternalError, "storage units admission was not attached"))?
                .set(Mutex::new(Some(permit)))
                .map_err(|_| s3_error!(InternalError, "storage units update was already admitted"))""",
            "take": """self.storage_units_update.as_deref().and_then(OnceLock::get)
                .ok_or_else(|| s3_error!(AccessDenied, "storage units update was not admitted"))?
                .lock().map_err(|_| s3_error!(InternalError, "storage units admission is unavailable"))?
                .take().ok_or_else(|| s3_error!(AccessDenied, "storage units update was not admitted"))""",
            "dispatch": """if O::NAME == rustfs_gateway_dialect_rustfs_admin::native::ops::put_v3_storage_units::NAME {
                let head = request.context().transport_extensions().get::<ClaimedHead>()
                    .ok_or_else(|| handler_error(s3_error!(InternalError, "storage units request head is unavailable")))?;
                let update = head.take_storage_units_update().map_err(handler_error)?;
                let response = update.apply(request.into_input().into_admin_body(), envelope.headers().get("x-request-id"))
                    .await.map_err(handler_error)?;
                return respond(response, false);
            }""",
            "read": """let (caller, is_owner) = authenticate_envelope_credentials_with_context(credentials, req.envelope()).await?;
                let can_update = match authorize_authenticated_admin_envelope_with_context_and_scope(
                    req.envelope(), &caller, is_owner, vec![Action::AdminAction(AdminAction::ConfigUpdateAdminAction)],
                    AdminResourceScope::bucket_object("", ""),
                ).await { Ok(_) => true, Err(error) if error.code() == &S3ErrorCode::AccessDenied => false,
                    Err(error) => return Err(error), };""",
            "write": """let context = app_context_from_envelope(envelope);
                authorize_admin_envelope_with_context_and_scope(envelope,
                    vec![Action::AdminAction(AdminAction::ConfigUpdateAdminAction)],
                    AdminResourceScope::bucket_object("", ""),
                ).await?;""",
        }
        metadata.storage_units.handoff_contract(sources, inventory.fail)
        bound = sources["write"].replace("authorize_admin_envelope_", "let credential = authorize_admin_envelope_") + """
            let update = Self {
                caller: super::operation_claims_v5::credential_digest(&credential),
                context: context.ok_or_else(|| s3_error!(ServiceUnavailable, "storage layer not initialized"))?,
                slot: envelope.server_context().cloned(),
            };
            update.active_store()?;
            Ok(update)"""
        metadata.storage_units.handoff_contract({**sources, "write": bound}, inventory.fail)
        for before, after in [
            ("ConfigUpdateAdminAction", "ServerInfoAdminAction"),
            ("credential_digest(&credential)", "credential_digest(&unverified)"),
            ("update.active_store()?;", ""),
            ("slot: envelope.server_context().cloned()", "slot: None"),
        ]:
            with self.subTest(changed=before), self.assertRaisesRegex(inventory.InventoryError, "write handoff"):
                metadata.storage_units.handoff_contract({**sources, "write": bound.replace(before, after)}, inventory.fail)
        for part, before, after in [
            ("slot", "Method::PUT", "Method::GET"),
            ("slot", ' | "/minio/admin/v3/storage-units"', ""),
            ("record", ".set(Mutex::new(Some(permit)))", ".replace(Mutex::new(Some(permit)))"),
            ("take", ".take()", ".clone()"),
            ("dispatch", "head.take_storage_units_update()", "ignore_admission()"),
            ("dispatch", ".apply(request.into_input().into_admin_body(),", ".apply(unchecked_body(),"),
            ("dispatch", "return respond(response, false);", ""),
            ("read", "authenticate_envelope_credentials_with_context", "authenticate_envelope_credentials"),
            ("read", "authorize_authenticated_admin_envelope_with_context_and_scope", "authorize_admin_envelope_with_context_and_scope"),
            ("read", "Err(error) => return Err(error)", "Err(_) => false"),
            ("write", "admin_envelope_with_context_and_scope", "admin_envelope_with_scope"),
            ("write", "ConfigUpdateAdminAction", "ServerInfoAdminAction"),
        ]:
            with self.subTest(part=part, before=before), self.assertRaisesRegex(inventory.InventoryError, part):
                metadata.storage_units.handoff_contract({**sources, part: sources[part].replace(before, after, 1)}, inventory.fail)

    def test_requires_caller_bound_read_and_service_write_without_a_client_resource(self):
        units = metadata.storage_units
        read = """
            if request.operation == ops::get_v3_storage_units::NAME {
                if request.action == ops::get_v3_storage_units::AUTH.action
                    && request.resource == ResourceShape::Service && matches!(request.subject, Some(Subject::Caller))
                    && request.bucket.is_none() && request.key.is_none() && request.version_id.is_none()
                    && request.route_bucket.is_none() && request.route_key.is_none() && request.copy_source_identity.is_none()
                { return Ok(Permission::StorageUnitsRead); }
                return Err(s3_error!(AccessDenied, "unexpected storage units read authorization requirement"));
            }
        """
        write = """
            if request.operation == ops::put_v3_storage_units::NAME {
                if request.action == ops::put_v3_storage_units::AUTH.action
                    && request.resource == ResourceShape::Service && request.subject.is_none()
                    && request.bucket.is_none() && request.key.is_none() && request.version_id.is_none()
                    && request.route_bucket.is_none() && request.route_key.is_none() && request.copy_source_identity.is_none()
                {
                    return Ok(Permission::Admin {
                        action: Action::AdminAction(AdminAction::ConfigUpdateAdminAction), bucket: None,
                    });
                }
                return Err(s3_error!(AccessDenied, "unexpected storage units update authorization requirement"));
            }
        """
        self.assertEqual(units.permissions_prefix((read + write + "tail").strip(), inventory.fail), "tail")
        for before, after in [
            ("matches!(request.subject, Some(Subject::Caller))", "request.subject.is_some()"),
            ("request.subject.is_none()", "request.subject.is_some()"),
            *((f"request.{field}.is_none()", "true")
              for field in ("bucket", "key", "version_id", "route_bucket", "route_key", "copy_source_identity")),
            ("ConfigUpdateAdminAction", "ServerInfoAdminAction"),
            ("AccessDenied", "InternalError"),
        ]:
            candidate = (read + write).strip().replace(before, after, 1)
            with self.subTest(before=before), self.assertRaisesRegex(inventory.InventoryError, "unsupported storage units"):
                units.permissions_prefix(candidate, inventory.fail)


class NativeMetadataTests(unittest.TestCase):
    def test_mfa_mutations_require_their_registered_action_and_caller_subject(self):
        module = "post_v3_account_mfa_enroll"
        authority = " ".join("""
            let caller_action = match request.operation {
                ops::post_v3_account_mfa_enroll::NAME => Some(ops::post_v3_account_mfa_enroll::AUTH.action),
                _ => None,
            };
            if let Some(action) = caller_action {
                if request.action == action && request.resource == ResourceShape::Service
                    && matches!(request.subject, Some(Subject::Caller))
                    && request.bucket.is_none() && request.route_bucket.is_none()
                    && request.key.is_none() && request.route_key.is_none() && request.version_id.is_none()
                    && request.copy_source_identity.is_none()
                { return Ok(Permission::Caller); }
                return Err(s3_error!(AccessDenied, "admin operation requires the caller subject"));
            }
            tail
        """.split())
        check = metadata.admin_v5.caller_permissions_prefix
        self.assertEqual(check(authority, (), [module], inventory.fail), "tail")
        for wrong in (
            authority.replace("::AUTH.action", "::AUTH.other_action"),
            authority.replace("matches!(request.subject, Some(Subject::Caller))", "request.subject.is_some()"),
        ):
            with self.assertRaisesRegex(inventory.InventoryError, "unsupported caller permission"):
                check(wrong, (), [module], inventory.fail)

    def test_replica_repair_requires_each_exact_route_floor(self):
        specs = {
            "get_v3_replication_legacy_metadata": ("Get", ("admin:ReplicationDiff",), "Service", False),
            "post_v3_replication_legacy_metadata": ("Repair", ("admin:RepairReplicationMetadata",), "Service", False),
            "post_v3_replication_replica_metadata_by_bucket": ("Metadata", ("admin:RepairReplicationMetadata",), "Bucket", False),
            "post_v3_replication_replica_tags_by_bucket": ("Tags", ("s3:ReplicateTags",), "Bucket", False),
        }
        arms = " ".join(
            f'ops::{module}::NAME => Some(("{actions[0]}", ResourceShape::{shape})),'
            for module, (_, actions, shape, _) in specs.items()
        )
        permission = " ".join(f"""
            let replica_repair = match request.operation {{ {arms} _ => None, }};
            if let Some((action, shape)) = replica_repair {{
                if request.action != action || request.resource != shape
                    || (shape == ResourceShape::Bucket && request.bucket.is_none()) || request.subject.is_some() {{
                    return Err(s3_error!(AccessDenied, "wrong replica repair requirement"));
                }}
                return Ok(Permission::ReplicaRepair);
            }}
            tail
        """.split())
        self.assertEqual(metadata.native_replica_repair_permissions(permission, specs, inventory.fail), ("tail", set(specs)))
        for replacement in (
            permission.replace("request.bucket.is_none()", "false"),
            permission.replace('"s3:ReplicateTags"', '"s3:PutObjectTagging"'),
            permission.replace("ResourceShape::Bucket", "ResourceShape::Service", 1),
            permission.replace("return Ok(Permission::ReplicaRepair);", "return Ok(Permission::Caller);"),
        ):
            with self.assertRaisesRegex(inventory.InventoryError, "replica repair"):
                metadata.native_replica_repair_permissions(replacement, specs, inventory.fail)
        partial = dict(specs)
        del partial["post_v3_replication_replica_tags_by_bucket"]
        with self.assertRaisesRegex(inventory.InventoryError, "replica repair"):
            metadata.native_replica_repair_permissions(permission, partial, inventory.fail)

    def test_published_tables_trace_executed_steps_to_their_typed_overlay(self):
        path = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/extensions.rs"
        source = inventory.strip_comments(path.read_text(encoding="utf-8"))

        def read(text, table):
            return metadata.published_table(text, table, inventory.matching_close, inventory.split_args, inventory.fail)

        s3 = read(source, "s3")
        control = read(source, "control_plane")
        self.assertEqual([kind for _, kind, _ in s3], ["ListObjectVersionsWithMetadata", "ListObjectsV2WithMetadata"])
        self.assertEqual(len(control), 8)
        self.assertTrue({kind for _, kind, _ in s3}.isdisjoint(kind for _, kind, _ in control))
        a, b = (row[0] for row in s3)
        rows = f"&[{a}::ROW, {b}::ROW]"
        for before, after in [
            (rows, f"&[{b}::ROW, {a}::ROW]"),
            (rows, f"&[{a}::ROW]"),
            (rows, f"&[{a}::ROW, {b}::ROW, {a}::ROW]"),
            (f"{a}::ROUTE,", f"{b}::ROUTE,"),
            (f"..ops::{a}::OVERLAY_ROW", f"..ops::{b}::OVERLAY_ROW"),
            (f"..ops::{a}::ROUTE", f"..ops::{b}::ROUTE"),
            ("precedence: ROW.precedence", "precedence: 0"),
            ("fold(&mut super::Declare, builder)", "super::control_plane::declare(builder)"),
            ("builder.declare::<O>(route)", "builder"),
            ('shadows("rustfs:ListObjectsV2WithMetadata",', 'shadows("rustfs:CheckReplication",'),
            ("winner: ROW.name,", "winner: shadowed,"),
            ("pub mod s3 {", "#[cfg(test)] pub mod s3 {"),
            ("use crate::ops;", "use crate::native::ops;"),
            (f"mod {a} {{", f"#[path = \"other.rs\"] mod {a} {{"),
        ]:
            with self.subTest(change=(before, after)):
                self.assertIn(before, source)
                with self.assertRaises(inventory.InventoryError):
                    read(source.replace(before, after, 1), "s3")

    def test_published_modules_must_be_direct_unconditional_declarations(self):
        pattern = r"\bpub mod extensions;"
        for text in ('mod other { pub mod extensions; }', '#[path = "elsewhere.rs"] pub mod extensions;',
                     'pub mod extensions; pub mod extensions;'):
            with self.subTest(text=text), self.assertRaises(inventory.InventoryError):
                metadata.direct_item(text, pattern, "native extensions", inventory.matching_close, inventory.fail)

    def test_control_declarations_require_the_same_live_registrations_and_overlay(self):
        dialect = ("for name in BORROWED { rows.push(OVERLAY.row(name).copied().ok_or(GatewayAssemblyError::AdminOverlayMissing)?); } "
                   "let record = RECORD.get_or_init(|| DialectOverlay { name: \"rustfs-control-plane\", vendor: OVERLAY.vendor, "
                   "claims: CLAIMS, operations: ROWS.get_or_init(|| rows), }); "
                   "Dialect::assemble(record) .declare_claimed::<ControlPlane>(ROUTE) "
                   ".declare_claimed::<PostV3SpeedtestClientDevnull>(ClaimedRoute { rows: rows(), }) "
                   ".declare_form::<StsForm>(STS_ROUTE) .declare::<Example>(Example::ROUTE) .build() "
                   ".map_err(GatewayAssemblyError::AdminDialect)")
        assembly = ("let service = builder .hand_caller_secret_to_every_operation_after_listing_in_the_posture_report() "
                    ".dialect(&dialect()?) .register::<ControlPlane, _>(Arc::clone(&host)) "
                    ".register::<PostV3SpeedtestClientDevnull, _>(Arc::clone(&host)) "
                    ".register::<StsForm, _>(Arc::clone(&host)) .register::<Example, _>(host) "
                    ".build() .map_err(GatewayAssemblyError::Service)?; "
                    "Ok(GatewayStack { service, keystone_auth: assembly.keystone_auth, control_plane: true, })")
        source = ("use rustfs_gateway_dialect_rustfs_admin::ops::{"
                  "post_v3_speedtest_client_devnull::PostV3SpeedtestClientDevnull, example::Example}; "
                  "const BORROWED: [&str; 2] = [PostV3SpeedtestClientDevnull::NAME, Example::NAME];")
        def bindings(src, dec, reg):
            return metadata.control_bindings(src, dec, reg, inventory.split_args, inventory.fail)
        self.assertEqual(bindings(source, dialect, assembly), [("example", "Example")])
        for src, dec, reg in [
            (source, dialect, assembly.replace(".register::<Example, _>(host)", "")),
            (source, dialect.replace("Example::ROUTE", "Other::ROUTE"), assembly),
            (source.replace("Example::NAME", "Other::NAME"), dialect, assembly),
            (source, dialect, assembly.replace("control_plane: true", "control_plane: false")),
            (source, dialect.replace(".declare::<Example>", ".declare::<Other>"), assembly),
            (source, dialect, assembly.replace(".dialect(&dialect()?)", ".dialect(&other()?)")),
            (source, dialect.replace("operations: ROWS.get_or_init(|| rows)", "operations: OTHER"), assembly),
        ]:
            with self.subTest(src=src, dec=dec, reg=reg), self.assertRaises(inventory.InventoryError):
                bindings(src, dec, reg)

    def test_extension_links_follow_the_locked_operation_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-C", tmp, "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                    text=True).strip()

            def change(path, content):
                (repo / path).write_text(content, encoding="utf-8")
                git("add", path)
                git("commit", "-qm", path)
                return git("rev-parse", "HEAD")

            git("init", "-q")
            change("listing.rs", "list")
            source = change("control.rs", "control")
            locked = change("unrelated.rs", "new admin routes")
            later = change("listing.rs", "new listing")

            def links(pin):
                return [{"source": f"{pin}:{path}"} for path in ("listing.rs", "control.rs")]

            rows = links(locked)
            inventory.record_extension_sources(repo, rows)
            self.assertEqual(rows, links(source))
            updated = links(later)
            inventory.record_extension_sources(repo, updated)
            self.assertEqual(updated, links(later))

            # The locked tree can take all operation files from the second parent.
            git("checkout", "-q", "--detach", locked)
            change("host.rs", "host")
            git("merge", "-q", "--no-ff", "-m", "merge operations", later)
            merged = links(git("rev-parse", "HEAD"))
            with self.subTest("merge"):
                inventory.record_extension_sources(repo, merged)
                self.assertEqual(merged, links(later))

            with self.subTest("missing pin"), self.assertRaisesRegex(inventory.InventoryError, "extension history"):
                inventory.record_extension_sources(repo, links("0" * 40))

            # A truncated history must not turn an unrelated commit into the operation source.
            (repo / ".git" / "shallow").write_text(locked + "\n", encoding="ascii")
            with self.assertRaisesRegex(inventory.InventoryError, "shallow"):
                inventory.record_extension_sources(repo, links(locked))

    def test_only_the_locked_dialect_commit_is_accepted(self):
        revision = "1" * 40
        lock = ('[[package]]\nname = "rustfs-gateway-dialect-rustfs-admin"\n'
                f'source = "git+https://github.com/rustfs/gateway.git?rev={revision}#{revision}"\n')
        self.assertEqual(metadata.locked_revision(lock, inventory.fail), revision)
        for other in ("", lock + lock, lock.replace("#" + revision, "#" + "2" * 40),
                      lock.replace("github.com/rustfs/", "github.com/other/")):
            with self.subTest(lock=other), self.assertRaises(inventory.InventoryError):
                metadata.locked_revision(other, inventory.fail)

    def test_runtime_predicates_and_host_authority_must_agree(self):
        source = r'''
            pub const NAME: &str = "rustfs:Example";
            pub const AUTH: AuthRequirement = AuthRequirement::new("s3:Read", ResourceShape::Bucket);
            static SPEC: OperationSpec = admin::spec(NAME, AUTH, false);
            static FLOOR: OperationFloor = admin::listing_floor(NAME);
            impl Operation for Example {
                const NAME: &'static str = NAME;
                fn spec() -> &'static OperationSpec { &SPEC }
                fn floor() -> &'static OperationFloor { &FLOOR }
            }
            pub static SELECTOR: &[Predicate] = &[Predicate::Method(http::Method::GET),
                Predicate::Target(TargetKind::Bucket), Predicate::QueryPresent("flag"),
                Predicate::QueryEquals("metadata", "true")];
            pub const ROUTE: DialectRoute = DialectRoute {
                precedence: 70, selector: SELECTOR, path_shape: "/{Bucket}", shadows: SHADOWS,
            };
            impl ExtensionOperation for Example { const ROUTE: DialectRoute = ROUTE; }
            pub const OVERLAY_ROW: OverlayRow = OverlayRow {
                name: NAME, precedence: 70, selector: "Method(GET) ∧ Target(Bucket) ∧ QueryPresent(\"flag\") ∧ QueryEquals(\"metadata\", \"true\")", action: "s3:Read",
                resource: ResourceShape::Bucket, success_status: 200, anonymous: false, evidence: &[],
            };
        '''
        def read(text):
            row = metadata.typed_route(text, "Example", inventory.fail, inventory.split_args)
            metadata.verify_listing(row, "s3:Read", inventory.fail)
            return row
        row = read(source)
        self.assertEqual((row["precedence"], row["query_discriminator"], row["query_requires"]),
                         (70, {"key": "flag", "rule": "present"}, [{"key": "metadata", "rule": "equals:true"}]))
        for old, new in (('Method::GET', 'Method::POST'), ('TargetKind::Bucket', 'TargetKind::Object'),
                         ('"s3:Read"', '"s3:Write"'), ('"metadata", "true"', '"metadata", "false"'),
                         ('selector: SELECTOR', 'selector: OTHER'), ('Method(GET) ∧', 'Method(HEAD) ∧'), (' = ROUTE;', ' = OTHER;'),
                         ('admin::listing_floor', 'admin::floor'), ('{ &SPEC }', '{ &OTHER }')):
            with self.subTest(change=new), self.assertRaises(inventory.InventoryError):
                read(source.replace(old, new))

    @staticmethod
    def _host_fixture_files(pin, with_native_routes=False, with_get_native_routes=False, with_lambda_fallback=False):
        if with_get_native_routes:
            with_native_routes = True
        http_host = """
            fn assemble_s3_stack() -> Result<S3StackService, Error> {
                let control_plane = GatewayEdgeService(GatewayStack::assemble_control_plane(assembly.clone(), Arc::new(router)).map_err(Error::other)?);
                let s3 = GatewayEdgeService(GatewayStack::assemble(assembly).map_err(Error::other)?);
                Ok(S3StackService::new(s3)
                    .with_control_plane(Some(control_plane)))
            }
        """
        stack_dispatch = """
            fn call(&mut self, request: Request<B>) -> Self::Future {
                let claimed = claims_route(request.method(), request.uri(), request.headers());
                if !claimed {
                    let mut request = request;
                    if let Some(path) = OriginalS3Path::from_uri(request.uri()) {
                        request.extensions_mut().insert(path);
                    }
                    return Box::pin(self.s3.call(request));
                }
                match &mut self.control_plane {
                    Some(control_plane) => Box::pin(control_plane.call(request)),
                    None => bare(http::StatusCode::NOT_IMPLEMENTED),
                }
            }
        """
        admin_router = """
            fn claims_route(method: &Method, uri: &Uri, headers: &HeaderMap) -> bool {
                s3_extension::route_key(method, uri).is_some()
                    || parse_object_lambda_request(method, uri).is_some()
                    || is_control_plane_route(method, uri, headers)
            }
            pub(crate) fn validate_notification_target_params(&self, method: &Method, uri: &Uri) -> S3Result<()> {
                let key = route_key_canonical(method, uri.path());
                let matched = self.table.at(&key).map_err(|_| S3Error::new(S3ErrorCode::NotImplemented))?;
                super::handlers::event::extract_target_params(&matched.params)?;
                Ok(())
            }
        """
        lambda_field = "\n                object_lambda_fallback: Option<rustfs_gateway::S3Service>," if with_lambda_fallback else ""
        assemble_with_lambda = "\n                        object_lambda_fallback: None," if with_lambda_fallback else ""
        stack_call = (
            """
                pub(crate) fn call<B>(&self, mut request: Request<B>) -> impl Future<Output = Response<rustfs_gateway::Body>> + Send + 'static
                where
                    B: http_body::Body + Send + 'static,
                {
                    if self.control_plane {
                        control_plane::attach_head(&mut request);
                    }
                    let service = match self.object_lambda_fallback.as_ref() {
                        Some(fallback) if crate::admin::router::object_lambda_target(request.method(), request.uri()).is_some() => {
                            fallback.clone()
                        }
                        _ => self.service.clone(),
                    };
                    async move {
                        let response = service.call(request).await;
                        response
                    }
                }
            """
            if with_lambda_fallback
            else ""
        )
        native_stack = f"""
            #[derive(Clone)]
            pub(crate) struct GatewayStack {{
                service: S3Service,
                keystone_auth: Option<Arc<KeystoneAuth>>,
                control_plane: bool,{lambda_field}
            }}
            impl GatewayStack {{
                fn assemble(assembly: GatewayAssembly) -> Result<Self, GatewayAssemblyError> {{
                    Self::assemble_with(assembly, iam, root, early_gate(OPERATIONS, server_ctx))
                }}
                fn assemble_control_plane(assembly: GatewayAssembly, router: Arc<S3Router<AdminOperation>>) -> Result<Self, GatewayAssemblyError> {{
                    control_plane::assemble(assembly, iam, root, router)
                }}
                fn assemble_with() -> Result<Self, GatewayAssemblyError> {{
                    let listings = metadata_listing::dialect().map_err(GatewayAssemblyError::MetadataListingDialect)?;
                    let builder = Self::configured_builder(&assembly, iam, root, authorizer, std::convert::identity)?
                        .answer_nul_torrent_keys_as_missing()
                        .dialect(&listings);
                    let backend = Arc::new(GatewayBackend::new(Arc::clone(&assembly.server_ctx)));
                    let builder = metadata_listing::register(register(OPERATIONS, builder, &backend), &assembly.server_ctx);
                    let service = builder.build().map_err(GatewayAssemblyError::Service)?;
                    Ok(Self {{
                        service,
                        keystone_auth: assembly.keystone_auth,
                        control_plane: false,{assemble_with_lambda}
                    }})
                }}{stack_call}
            }}
        """
        native_handler = """
            use rustfs_gateway_dialect_rustfs_admin::native::extensions::s3;
            use rustfs_gateway_dialect_rustfs_admin::ops::list_object_versions_with_metadata::{
                self as versions, ListObjectVersionsWithMetadata,
            };
            use rustfs_gateway_dialect_rustfs_admin::ops::list_objects_v2_with_metadata::{
                self as objects_v2, ListObjectsV2WithMetadata,
            };
            const NAMES: [&str; 2] = [versions::NAME, objects_v2::NAME];
            static RECORD: DialectOverlay = DialectOverlay {
                name: "rustfs-metadata-listings",
                vendor: "rustfs",
                operations: s3::ROWS,
                claims: &[],
            };
            fn dialect() -> Result<Dialect, DialectBuildError> {
                s3::declare(Dialect::assemble(&RECORD)).build()
            }
            fn register(builder: ServiceBuilder, server_ctx: &Arc<ServerContextSlot>) -> ServiceBuilder {
                let listings = Arc::new(Listings {
                    server_ctx: Arc::clone(server_ctx),
                });
                builder
                    .register::<ListObjectVersionsWithMetadata, _>(Arc::clone(&listings))
                    .register::<ListObjectsV2WithMetadata, _>(listings)
            }
            impl Listing for ListObjectVersionsWithMetadata {
                const LISTING: MetadataListing = MetadataListing::Versions;
            }
            impl Listing for ListObjectsV2WithMetadata {
                const LISTING: MetadataListing = MetadataListing::ObjectsV2;
            }
            impl<O: Listing> Handler<O> for Listings {
                async fn call(&self, request: Req<O>) -> HandlerResult<O> {
                    self.serve(request).await.map_err(handler_error)
                }
            }
            async fn serve(&self, request: Req<O>) -> S3Result<Resp<AdminResponse>> {
                let mut envelope = access::admit(&self.server_ctx, request.context()).await?;
                let bucket = request
                    .context()
                    .bucket()
                    .ok_or_else(|| s3_error!(InternalError, "missing bucket"))?
                    .as_str()
                    .to_owned();
                metadata_listing::authorize(&mut envelope, O::LISTING, &bucket).await?;
                let body = metadata_listing::answer(&envelope, O::LISTING, bucket).await?;
                Ok(Resp::new(AdminResponse::bytes("application/xml", body)))
            }
        """
        native_access = """
            impl MetadataListing {
                fn action(self) -> S3Action {
                    match self {
                        Self::Versions => S3Action::ListBucketVersionsAction,
                        Self::ObjectsV2 => S3Action::ListBucketAction,
                    }
                }
            }
            async fn authorize(req: &mut RequestEnvelope, listing: MetadataListing, bucket: &str) -> S3Result<()> {
                authorize_bucket_listing(req, bucket, listing.action()).await
            }
        """
        mod_header = "mod native_authority;\nmod native_routes;\n" if with_native_routes else ""
        append_rows = "\n    native_routes::append_rows(&mut rows);" if with_native_routes else ""
        declare_tail = (
            "let builder = control_plane::declare(builder);\n    native_routes::declare(builder)\n        .build()\n        .map_err(GatewayAssemblyError::AdminDialect)"
            if with_native_routes
            else "control_plane::declare(builder)\n        .build()\n        .map_err(GatewayAssemblyError::AdminDialect)"
        )
        register_native = "\n    let builder = native_routes::register(builder, &host);" if with_native_routes else ""
        served_body = (
            "[NAME, STS_NAME].contains(&operation) || BORROWED.contains(&operation) || native_routes::contains(operation)"
            if with_native_routes
            else "[NAME, STS_NAME].contains(&operation) || BORROWED.contains(&operation)"
        )
        if with_native_routes:
            admission_impl = """
                impl Admission {
                    async fn route(&self, context: &AuthzContext<'_>, request: &AuthzRequest<'_>) -> Result<Decision, HandlerError> {
                        if !served(request.operation) {
                            return Ok(routed(request));
                        }
                        let head = context
                            .server_extensions()
                            .get::<ClaimedHead>()
                            .ok_or_else(|| handler_error(s3_error!(InternalError, "the claimed request head was not attached")))?;
                        let signed = request.identity.is_some() && !head.repeated_authorization;
                        self.router
                            .admit(&head.method, &head.uri, &head.headers, signed)
                            .map_err(handler_error)?;
                        if head.repeated_authorization {
                            return Ok(Decision::Deny);
                        }
                        if native_routes::contains(request.operation) {
                            if request.operation
                                == rustfs_gateway_dialect_rustfs_admin::native::ops::delete_v3_target_by_target_type_by_target_name::NAME
                            {
                                self.router
                                    .validate_notification_target_params(&head.method, &head.uri)
                                    .map_err(handler_error)?;
                            }
                            if let Err(error) = native_authority::authorize(context, request, head).await {
                                if error.code() == &rustfs_s3_types::S3ErrorCode::AccessDenied {
                                    return Ok(Decision::Deny);
                                }
                                return Err(handler_error(error));
                            }
                        }
                        Ok(Decision::Allow)
                    }
                }
                impl Authorizer for Admission {
                    fn authorize_route<'a>(&'a self, context: &'a AuthzContext<'a>, request: &'a AuthzRequest<'a>) -> BoxFuture<'a, Decision> {
                        Box::pin(async move { self.route(context, request).await.unwrap_or(Decision::Deny) })
                    }
                    fn authorize_route_result<'a>(&'a self, context: &'a AuthzContext<'a>, request: &'a AuthzRequest<'a>) -> BoxFuture<'a, Result<Decision, HandlerError>> {
                        Box::pin(self.route(context, request))
                    }
                    fn authorize_input<'a>(&'a self, _context: &'a AuthzContext<'a>, request: &'a InputAuthzRequest<'a>) -> BoxFuture<'a, InputDecisions> {
                        let stage = routed(request.route());
                        let decisions = request.decide_all(stage, |_| stage);
                        Box::pin(async move { decisions })
                    }
                }
            """
        else:
            admission_impl = """
                impl Admission {
                    fn route(&self, context: &AuthzContext<'_>, request: &AuthzRequest<'_>) -> Result<Decision, HandlerError> {
                        if !served(request.operation) {
                            return Ok(routed(request));
                        }
                        let head = context
                            .server_extensions()
                            .get::<ClaimedHead>()
                            .ok_or_else(|| handler_error(s3_error!(InternalError, "the claimed request head was not attached")))?;
                        let signed = request.identity.is_some() && !head.repeated_authorization;
                        self.router
                            .admit(&head.method, &head.uri, &head.headers, signed)
                            .map_err(handler_error)?;
                        Ok(if head.repeated_authorization { Decision::Deny } else { Decision::Allow })
                    }
                }
                impl Authorizer for Admission {
                    fn authorize_route<'a>(&'a self, context: &'a AuthzContext<'a>, request: &'a AuthzRequest<'a>) -> BoxFuture<'a, Decision> {
                        let decision = self.route(context, request).unwrap_or(Decision::Deny);
                        Box::pin(async move { decision })
                    }
                    fn authorize_route_result<'a>(&'a self, context: &'a AuthzContext<'a>, request: &'a AuthzRequest<'a>) -> BoxFuture<'a, Result<Decision, HandlerError>> {
                        let decision = self.route(context, request);
                        Box::pin(async move { decision })
                    }
                    fn authorize_input<'a>(&'a self, _context: &'a AuthzContext<'a>, request: &'a InputAuthzRequest<'a>) -> BoxFuture<'a, InputDecisions> {
                        let stage = routed(request.route());
                        let decisions = request.decide_all(stage, |_| stage);
                        Box::pin(async move { decisions })
                    }
                }
            """
        lambda_helpers = (
            """
            fn object_lambda_dialect() -> Result<Dialect, GatewayAssemblyError> {
                static ROWS: OnceLock<Vec<OverlayRow>> = OnceLock::new();
                static SELECTOR: OnceLock<String> = OnceLock::new();
                static ACTION: OnceLock<String> = OnceLock::new();
                static STS_SELECTOR: OnceLock<String> = OnceLock::new();
                static STS_ACTION: OnceLock<String> = OnceLock::new();
                static RECORD: OnceLock<DialectOverlay> = OnceLock::new();
                let mut rows = vec![OverlayRow {
                    name: NAME,
                    precedence: ROUTE.precedence,
                    selector: SELECTOR.get_or_init(|| render_claimed_route(&ROUTE)),
                    action: ACTION.get_or_init(|| SPEC.auth.map(|auth| auth.render()).unwrap_or_default()),
                    resource: ResourceShape::Service,
                    success_status: 200,
                    anonymous: true,
                    evidence: &[ROUTER],
                }];
                rows.push(OverlayRow {
                    name: STS_NAME,
                    precedence: STS_ROUTE.precedence,
                    selector: STS_SELECTOR.get_or_init(|| STS_CLAIM.render()),
                    action: STS_ACTION.get_or_init(|| STS_SPEC.auth.map(|auth| auth.render()).unwrap_or_default()),
                    resource: ResourceShape::Service,
                    success_status: 200,
                    anonymous: true,
                    evidence: &[ROUTER],
                });
                rows.push(
                    OVERLAY
                        .row(PostV3SpeedtestClientDevnull::NAME)
                        .copied()
                        .ok_or(GatewayAssemblyError::AdminOverlayMissing)?,
                );
                rows.extend_from_slice(control_plane::ROWS);
                let record = RECORD.get_or_init(|| DialectOverlay {
                    name: "rustfs-control-plane-object-lambda",
                    vendor: OVERLAY.vendor,
                    claims: CLAIMS,
                    operations: ROWS.get_or_init(|| rows),
                });
                let builder = Dialect::assemble(record)
                    .declare_claimed::<ControlPlane>(ROUTE)
                    .declare_claimed::<PostV3SpeedtestClientDevnull>(ClaimedRoute {
                        precedence: PostV3SpeedtestClientDevnull::PRECEDENCE,
                        rows: PostV3SpeedtestClientDevnull::rows(),
                        shadows: SPEEDTEST_SHADOWS,
                        bucket_param: PostV3SpeedtestClientDevnull::BUCKET,
                    })
                    .declare_form::<StsForm>(STS_ROUTE);
                control_plane::declare(builder)
                    .build()
                    .map_err(GatewayAssemblyError::AdminDialect)
            }
            fn assemble_object_lambda_fallback(
                assembly: &GatewayAssembly,
                iam: Arc<dyn IamKeyLookup>,
                root: Arc<dyn RootSource>,
                router: Arc<S3Router<AdminOperation>>,
                host: Arc<Host>,
            ) -> Result<rustfs_gateway::S3Service, GatewayAssemblyError> {
                let gate = Admission { router };
                let authenticator = |authenticator: SigV4Authenticator| {
                    authenticator
                        .hand_caller_secret_to_handlers()
                        .verify_paths_double_encoded_under(TABLE_CATALOG_PREFIXES)
                };
                let (builder, _settings) = GatewayStack::configured_builder(assembly, iam, root, gate, authenticator)?
                    .config(super::service_config(assembly.body_read_timeout, CLAIMED_ROUTE_BODY_BYTES));
                builder
                    .hand_caller_secret_to_every_operation_after_listing_in_the_posture_report()
                    .dialect(&object_lambda_dialect()?)
                    .register::<ControlPlane, _>(Arc::clone(&host))
                    .register::<PostV3SpeedtestClientDevnull, _>(Arc::clone(&host))
                    .register::<StsForm, _>(Arc::clone(&host))
                    .register::<ResetBucketReplication, _>(Arc::clone(&host))
                    .register::<GetReplicationResetStatus, _>(Arc::clone(&host))
                    .register::<GetReplicationMetricsV2, _>(Arc::clone(&host))
                    .register::<GetReplicationMetrics, _>(Arc::clone(&host))
                    .register::<CheckReplication, _>(Arc::clone(&host))
                    .register::<InvokeObjectLambda, _>(Arc::clone(&host))
                    .register::<ListenNotification, _>(Arc::clone(&host))
                    .register::<ListenBucketNotification, _>(host)
                    .build()
                    .map_err(GatewayAssemblyError::Service)
            }
            """
            if with_lambda_fallback
            else ""
        )
        host_router_field = "router: Arc::clone(&router)" if with_lambda_fallback else "router"
        iam_arg = "Arc::clone(&iam)" if with_lambda_fallback else "iam"
        root_arg = "Arc::clone(&root)" if with_lambda_fallback else "root"
        last_host_arg = "Arc::clone(&host)" if with_lambda_fallback else "host"
        lambda_construct = (
            "\n                let object_lambda_fallback = assemble_object_lambda_fallback("
            "&assembly, Arc::clone(&iam), Arc::clone(&root), Arc::clone(&router), Arc::clone(&host))?;"
            if with_lambda_fallback
            else ""
        )
        control_return_lambda = "\n                    object_lambda_fallback: Some(object_lambda_fallback)," if with_lambda_fallback else ""
        control_host = f"""
            {mod_header}
            use rustfs_gateway_dialect_rustfs_admin::native::extensions::control_plane;
            use rustfs_gateway_dialect_rustfs_admin::ops::{{
                check_replication::CheckReplication, get_replication_metrics::GetReplicationMetrics,
                get_replication_metrics_v2::GetReplicationMetricsV2, get_replication_reset_status::GetReplicationResetStatus,
                invoke_object_lambda::InvokeObjectLambda, listen_bucket_notification::ListenBucketNotification,
                listen_notification::ListenNotification, post_v3_speedtest_client_devnull::PostV3SpeedtestClientDevnull,
                reset_bucket_replication::ResetBucketReplication,
            }};
            const BORROWED: [&str; 9] = [
                PostV3SpeedtestClientDevnull::NAME,
                ResetBucketReplication::NAME,
                GetReplicationResetStatus::NAME,
                GetReplicationMetricsV2::NAME,
                GetReplicationMetrics::NAME,
                CheckReplication::NAME,
                InvokeObjectLambda::NAME,
                ListenNotification::NAME,
                ListenBucketNotification::NAME,
            ];
            fn dialect() -> Result<Dialect, GatewayAssemblyError> {{
                static ROWS: OnceLock<Vec<OverlayRow>> = OnceLock::new();
                static SELECTOR: OnceLock<String> = OnceLock::new();
                static ACTION: OnceLock<String> = OnceLock::new();
                static STS_SELECTOR: OnceLock<String> = OnceLock::new();
                static STS_ACTION: OnceLock<String> = OnceLock::new();
                static RECORD: OnceLock<DialectOverlay> = OnceLock::new();
                let mut rows = vec![OverlayRow {{
                    name: NAME,
                    precedence: ROUTE.precedence,
                    selector: SELECTOR.get_or_init(|| render_claimed_route(&ROUTE)),
                    action: ACTION.get_or_init(|| SPEC.auth.map(|auth| auth.render()).unwrap_or_default()),
                    resource: ResourceShape::Service,
                    success_status: 200,
                    anonymous: true,
                    evidence: &[ROUTER],
                }}];
                rows.push(OverlayRow {{
                    name: STS_NAME,
                    precedence: STS_ROUTE.precedence,
                    selector: STS_SELECTOR.get_or_init(|| STS_CLAIM.render()),
                    action: STS_ACTION.get_or_init(|| STS_SPEC.auth.map(|auth| auth.render()).unwrap_or_default()),
                    resource: ResourceShape::Service,
                    success_status: 200,
                    anonymous: true,
                    evidence: &[ROUTER],
                }});
                rows.push(
                    OVERLAY
                        .row(PostV3SpeedtestClientDevnull::NAME)
                        .copied()
                        .ok_or(GatewayAssemblyError::AdminOverlayMissing)?,
                );
                rows.extend_from_slice(control_plane::ROWS);{append_rows}
                let record = RECORD.get_or_init(|| DialectOverlay {{
                    name: "rustfs-control-plane",
                    vendor: OVERLAY.vendor,
                    claims: CLAIMS,
                    operations: ROWS.get_or_init(|| rows),
                }});
                let builder = Dialect::assemble(record)
                    .declare_claimed::<ControlPlane>(ROUTE)
                    .declare_claimed::<PostV3SpeedtestClientDevnull>(ClaimedRoute {{
                        precedence: PostV3SpeedtestClientDevnull::PRECEDENCE,
                        rows: PostV3SpeedtestClientDevnull::rows(),
                        shadows: SPEEDTEST_SHADOWS,
                        bucket_param: PostV3SpeedtestClientDevnull::BUCKET,
                    }})
                    .declare_form::<StsForm>(STS_ROUTE);
                {declare_tail}
            }}{lambda_helpers}
            pub(super) fn assemble(
                assembly: GatewayAssembly,
                iam: Arc<dyn IamKeyLookup>,
                root: Arc<dyn RootSource>,
                router: Arc<S3Router<AdminOperation>>,
            ) -> Result<GatewayStack, GatewayAssemblyError> {{
                let gate = Admission {{
                    router: Arc::clone(&router),
                }};
                let authenticator = |authenticator: SigV4Authenticator| {{
                    authenticator
                        .hand_caller_secret_to_handlers()
                        .verify_paths_double_encoded_under(TABLE_CATALOG_PREFIXES)
                }};
                let host = Arc::new(Host {{
                    {host_router_field},
                    server_ctx: Arc::clone(&assembly.server_ctx),
                }});
                let (builder, _settings) = GatewayStack::configured_builder(&assembly, {iam_arg}, {root_arg}, gate, authenticator)?
                    .config(super::service_config(assembly.body_read_timeout, CLAIMED_ROUTE_BODY_BYTES));{register_native}
                let service = builder
                    .hand_caller_secret_to_every_operation_after_listing_in_the_posture_report()
                    .dialect(&dialect()?)
                    .register::<ControlPlane, _>(Arc::clone(&host))
                    .register::<PostV3SpeedtestClientDevnull, _>(Arc::clone(&host))
                    .register::<StsForm, _>(Arc::clone(&host))
                    .register::<ResetBucketReplication, _>(Arc::clone(&host))
                    .register::<GetReplicationResetStatus, _>(Arc::clone(&host))
                    .register::<GetReplicationMetricsV2, _>(Arc::clone(&host))
                    .register::<GetReplicationMetrics, _>(Arc::clone(&host))
                    .register::<CheckReplication, _>(Arc::clone(&host))
                    .register::<InvokeObjectLambda, _>(Arc::clone(&host))
                    .register::<ListenNotification, _>(Arc::clone(&host))
                    .register::<ListenBucketNotification, _>({last_host_arg})
                    .build()
                    .map_err(GatewayAssemblyError::Service)?;{lambda_construct}
                Ok(GatewayStack {{
                    service,
                    keystone_auth: assembly.keystone_auth,
                    control_plane: true,{control_return_lambda}
                }})
            }}
            fn served(operation: &str) -> bool {{
                {served_body}
            }}
            fn routed(request: &AuthzRequest<'_>) -> Decision {{
                if served(request.operation) || request.identity.is_some() {{ Decision::Allow }} else {{ Decision::Deny }}
            }}
            {admission_impl}
        """
        files = {
            "Cargo.lock": (
                '[[package]]\nname = "rustfs-gateway-dialect-rustfs-admin"\n'
                f'source = "git+https://github.com/rustfs/gateway.git?rev={pin}#{pin}"\n'
            ),
            metadata.HTTP_HOST: http_host,
            metadata.STACK_DISPATCH: stack_dispatch,
            metadata.ADMIN_ROUTER: admin_router,
            metadata.NATIVE_STACK: native_stack,
            metadata.NATIVE_HANDLER: native_handler,
            metadata.NATIVE_ACCESS: native_access,
            metadata.CONTROL_HOST: control_host,
        }
        if with_native_routes:
            if with_get_native_routes:
                native_route_entries = """
                    delete_v3_bucket_etag_by_bucket::DeleteV3BucketEtagByBucket,
                    delete_v3_target_by_target_type_by_target_name::DeleteV3TargetByTargetTypeByTargetName,
                    get_v3_bucket_etag_by_bucket::GetV3BucketEtagByBucket,
                    get_v3_site_replication_remove_v2_capabilities::GetV3SiteReplicationRemoveV2Capabilities,
                    get_v4_heal_mrf_cluster::GetV4HealMrfCluster,
                    get_v4_heal_mrf_cluster_responsibilities::GetV4HealMrfClusterResponsibilities,
                    get_v4_heal_mrf_cluster_responsibilities_by_node_id_by_id::GetV4HealMrfClusterResponsibilitiesByNodeIdById,
                    post_v4_account_permissions::PostV4AccountPermissions,
                    post_v4_heal_mrf_cluster_responsibilities_actions::PostV4HealMrfClusterResponsibilitiesActions,
                    put_v3_bucket_etag_by_bucket::PutV3BucketEtagByBucket,
                    put_v3_site_replication_peer_remove_v2::PutV3SiteReplicationPeerRemoveV2,
                    put_v3_site_replication_remove_v2::PutV3SiteReplicationRemoveV2,
                """
                permission_arms = """
                        ops::delete_v3_bucket_etag_by_bucket::NAME
                        | ops::get_v3_bucket_etag_by_bucket::NAME
                        | ops::put_v3_bucket_etag_by_bucket::NAME => (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket),
                        ops::get_v3_site_replication_remove_v2_capabilities::NAME
                        | ops::put_v3_site_replication_peer_remove_v2::NAME
                        | ops::put_v3_site_replication_remove_v2::NAME => (AdminAction::SiteReplicationRemoveAction, ResourceShape::Service),
                        ops::delete_v3_target_by_target_type_by_target_name::NAME => (AdminAction::SetBucketTargetAction, ResourceShape::Service),
                        ops::get_v4_heal_mrf_cluster::NAME
                        | ops::get_v4_heal_mrf_cluster_responsibilities::NAME
                        | ops::get_v4_heal_mrf_cluster_responsibilities_by_node_id_by_id::NAME
                        | ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME => (AdminAction::HealAdminAction, ResourceShape::Service),
                """
            else:
                native_route_entries = """
                    delete_v3_bucket_etag_by_bucket::DeleteV3BucketEtagByBucket,
                    delete_v3_target_by_target_type_by_target_name::DeleteV3TargetByTargetTypeByTargetName,
                    post_v4_account_permissions::PostV4AccountPermissions,
                    post_v4_heal_mrf_cluster_responsibilities_actions::PostV4HealMrfClusterResponsibilitiesActions,
                    put_v3_bucket_etag_by_bucket::PutV3BucketEtagByBucket,
                    put_v3_site_replication_peer_remove_v2::PutV3SiteReplicationPeerRemoveV2,
                    put_v3_site_replication_remove_v2::PutV3SiteReplicationRemoveV2,
                """
                permission_arms = """
                        ops::delete_v3_bucket_etag_by_bucket::NAME
                        | ops::put_v3_bucket_etag_by_bucket::NAME => (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket),
                        ops::put_v3_site_replication_peer_remove_v2::NAME
                        | ops::put_v3_site_replication_remove_v2::NAME => (AdminAction::SiteReplicationRemoveAction, ResourceShape::Service),
                        ops::delete_v3_target_by_target_type_by_target_name::NAME => (AdminAction::SetBucketTargetAction, ResourceShape::Service),
                        ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME => (AdminAction::HealAdminAction, ResourceShape::Service),
                """
            files[metadata.NATIVE_ROUTES] = f"""
                use super::{{Host, NAME, ROUTER}};
                use rustfs_gateway::ServiceBuilder;
                use rustfs_gateway_core::dialect::{{ClaimedRoute, DialectBuilder, OverlayRow}};
                use rustfs_gateway_core::route::ShadowingDecl;
                use rustfs_gateway_dialect_rustfs_admin::{{AdminOperation, native::ops}};
                use std::sync::Arc;

                const fn shadows_control_plane(winner: &'static str) -> ShadowingDecl {{
                    ShadowingDecl {{
                        winner,
                        shadowed: NAME,
                        reason: "The registered admin handler precedes the control-plane catch-all.",
                        evidence: &[ROUTER],
                    }}
                }}

                macro_rules! native_routes {{
                    ($($module:ident::$operation:ident),+ $(,)?) => {{
                        const ROWS: &[OverlayRow] = &[$(ops::$module::OVERLAY_ROW),+];

                        pub(super) fn declare(builder: DialectBuilder) -> DialectBuilder {{
                            $(
                                let builder = builder.declare_claimed::<ops::$module::$operation>(ClaimedRoute {{
                                    precedence: ops::$module::$operation::PRECEDENCE,
                                    rows: ops::$module::$operation::rows(),
                                    shadows: const {{ &[shadows_control_plane(ops::$module::NAME)] }},
                                    bucket_param: ops::$module::$operation::BUCKET,
                                }});
                            )+
                            builder
                        }}

                        pub(super) fn register(builder: ServiceBuilder, host: &Arc<Host>) -> ServiceBuilder {{
                            builder$(.register::<ops::$module::$operation, _>(Arc::clone(host)))+
                        }}
                    }};
                }}

                native_routes!({native_route_entries});

                pub(super) fn append_rows(rows: &mut Vec<OverlayRow>) {{
                    rows.extend_from_slice(ROWS);
                }}

                pub(super) fn contains(name: &str) -> bool {{
                    ROWS.iter().any(|row| row.name == name)
                }}
            """
            files[metadata.NATIVE_AUTHORITY] = f"""
                use super::ClaimedHead;
                use rustfs_gateway_dialect_rustfs_admin::native::ops;

                pub(super) async fn authorize(context: &RequestContext<'_>, request: &AuthzRequest<'_>, head: &ClaimedHead) -> S3Result<()> {{
                    let identity = request
                        .identity
                        .filter(|identity| context.auth_scheme() == AuthSchemeRef::SigV4Header && identity.origin() == IdentityOrigin::AccessKey)
                        .ok_or_else(|| s3_error!(AccessDenied, "header-signed admin identity required"))?;
                    let accepted = context
                        .headers()
                        .ok_or_else(|| s3_error!(InternalError, "accepted admin headers are unavailable"))?;
                    let mut headers = HeaderMap::new();
                    for (name, value) in accepted.iter_raw() {{
                        headers.append(name.clone(), value.clone());
                    }}
                    if !headers.contains_key(header::HOST)
                        && let Some(authority) = head.uri.authority()
                    {{
                        headers.insert(
                            header::HOST,
                            HeaderValue::from_str(authority.as_str())
                                .map_err(|_| s3_error!(InternalError, "invalid accepted admin authority"))?,
                        );
                    }}
                    let session = get_session_token(&head.uri, &headers).map(str::to_owned);
                    let credentials = RequestCredentials::without_secret_key(identity.access_key_id().to_owned(), session);
                    let (credentials, owner) = authenticate_envelope_credentials(&credentials).await?;
                    let Permission::Admin {{ action, bucket }} = permission(request)? else {{
                        return Ok(());
                    }};
                    let extensions = context.server_extensions();
                    let peer = extensions.get::<Option<RemoteAddr>>().copied().flatten().map(|peer| peer.0);
                    let source = RequestEnvelope::policy_source_addr_from(peer, extensions.get::<ClientInfo>());
                    match bucket {{
                        Some(bucket) => {{
                            validate_admin_request_with_bucket(&headers, &credentials, owner, false, vec![action], source, bucket).await?
                        }}
                        None => validate_admin_request(&headers, &credentials, owner, false, vec![action], source).await?,
                    }}
                    if request.operation == ops::put_v3_site_replication_remove_v2::NAME {{
                        reject_site_replicator_on_public_admin(&credentials)?;
                    }}
                    Ok(())
                }}

                fn permission<'a>(request: &AuthzRequest<'a>) -> S3Result<Permission<'a>> {{
                    if request.operation == ops::post_v4_account_permissions::NAME {{
                        if request.action == ops::post_v4_account_permissions::AUTH.action
                            && request.resource == ResourceShape::Service
                            && matches!(request.subject, Some(Subject::Caller))
                        {{
                            return Ok(Permission::Caller);
                        }}
                        return Err(s3_error!(AccessDenied, "permission queries require the caller subject"));
                    }}
                    let (action, shape) = match request.operation {{{permission_arms}
                        _ => return Err(s3_error!(InternalError, "unregistered native admin operation")),
                    }};
                    let action = Action::AdminAction(action);
                    if request.action != <&str>::from(&action) || request.resource != shape || request.subject.is_some() {{
                        return Err(s3_error!(AccessDenied, "unexpected admin authorization requirement"));
                    }}
                    let bucket = if shape == ResourceShape::Bucket {{
                        Some(
                            request
                                .bucket
                                .ok_or_else(|| s3_error!(AccessDenied, "admin bucket is unavailable"))?
                                .as_str(),
                        )
                    }} else {{
                        None
                    }};
                    Ok(Permission::Admin {{ action, bucket }})
                }}
            """
        return files

    @staticmethod
    def _run_extension_inventory(files):
        repo = Path(__file__).resolve().parents[1]
        names = {
            "S3Action": {
                "ListBucketVersionsAction": "s3:ListBucketVersions",
                "ListBucketAction": "s3:ListBucket",
            },
            "AdminAction": {
                "ConfigUpdateAdminAction": "admin:ConfigUpdate",
                "SiteReplicationRemoveAction": "admin:SiteReplicationRemove",
                "SetBucketTargetAction": "admin:SetBucketTarget",
                "HealAdminAction": "admin:Heal",
                "ServerInfoAdminAction": "admin:ServerInfo",
                "DecommissionAdminAction": "admin:Decommission",
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, content in files.items():
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
            return metadata.extension_inventory(
                root,
                repo,
                None,
                names,
                inventory.strip_comments,
                inventory.matching_close,
                inventory.split_args,
                inventory.wire_name,
                inventory.fail,
            )

    def test_counted_listing_rechecks_authorization_before_metrics_and_answer(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
        files = self._host_fixture_files(pin)
        host = files[metadata.NATIVE_HANDLER].split("impl<O: Listing> Handler<O> for Listings", 1)[0]
        for listing, metric in (("Versions", "ListObjectVersions"), ("ObjectsV2", "ListObjectsV2")):
            binding = f"const LISTING: MetadataListing = MetadataListing::{listing};"
            host = host.replace(binding, binding + f" const METRIC: S3Operation = S3Operation::{metric};")
        files[metadata.NATIVE_HANDLER] = host + """
            impl<O: Listing> Handler<O> for Listings {
                async fn call(&self, request: Req<O>) -> HandlerResult<O> { self.serve(request).await }
            }
            async fn serve(&self, request: Req<O>) -> HandlerResult<O> {
                let mut envelope = access::admit(&self.server_ctx, request.context()).await.map_err(handler_error)?;
                let bucket = request .context() .bucket()
                    .ok_or_else(|| handler_error(s3_error!(InternalError, "missing bucket")))?
                    .as_str() .to_owned();
                let authorized = metadata_listing::authorize(&mut envelope, O::LISTING, &bucket).await;
                let deferred = request.sse().deferred_refusal().map(|refusal| refusal.error().clone());
                super::authorized_then(authorized, deferred, || {
                    record_s3_op(O::METRIC);
                    async move {
                        let body = metadata_listing::answer(&envelope, O::LISTING, bucket).await?;
                        Ok(Resp::new(AdminResponse::bytes("application/xml", body)))
                    }
                }) .await
            }
        """
        helpers = "rustfs/src/server/gateway_handlers/mod.rs"
        files[helpers] = """
            async fn authorized_then<T, Fut: Future<Output = S3Result<T>>>(
                authorized: S3Result<()>, deferred: Option<HandlerError>, execute: impl FnOnce() -> Fut,
            ) -> Result<T, HandlerError> {
                authorized.map_err(handler_error)?;
                if let Some(refusal) = deferred { return Err(refusal); }
                execute().await.map_err(handler_error)
            }
        """
        dispatch = "return Box::pin(self.s3.call(request));"
        files[metadata.STACK_DISPATCH] = files[metadata.STACK_DISPATCH].replace(dispatch, """
            if let Some(authority) = request.uri().authority().cloned() {
                request.extensions_mut().insert(OriginalS3Authority(authority));
            }
        """ + dispatch)
        inventory_rows, authorities = self._run_extension_inventory(files)
        self.assertEqual(len(inventory_rows["extension_tables"]["s3"]), 2)
        self.assertIn(helpers, authorities)
        for path, before, after in (
            (helpers, "authorized.map_err(handler_error)?;", ""),
            (helpers, "return Err(refusal);", "drop(refusal);"),
            (helpers, "authorized.map_err(handler_error)?;\n                if let Some(refusal) = deferred { return Err(refusal); }",
             "if let Some(refusal) = deferred { return Err(refusal); } authorized.map_err(handler_error)?;"),
            (metadata.NATIVE_HANDLER, "authorized_then(authorized, deferred,", "authorized_then(authorized, None,"),
            (metadata.NATIVE_HANDLER, "S3Operation::ListObjectVersions;", "S3Operation::ListObjectsV2;"),
            (metadata.NATIVE_HANDLER, "record_s3_op(O::METRIC);", ""),
            (metadata.STACK_DISPATCH, "OriginalS3Authority(authority)", "UnrelatedAuthority(authority)"),
        ):
            with self.subTest(path=path, before=before):
                self.assertIn(before, files[path])
                with self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory({**files, path: files[path].replace(before, after)})

        # A directory-bucket refusal may precede this check, but may not replace it.
        listing = metadata.NATIVE_HANDLER
        before = "let authorized = metadata_listing::authorize"
        refusal = """
            let app_ctx = self.server_ctx.app_context();
            if crate::app::express_usecase::ExpressUsecase::resolve_directory_target(app_ctx.as_deref(), &bucket)
                .await .is_some() {
                return Err(handler_error(s3_error!(
                    NotImplemented, "Metadata listing is not supported on S3 Express One Zone directory buckets"
                )));
            }
        """
        guarded = files[listing].replace(before, refusal + before)
        self.assertIn("express_usecase::", guarded)
        self._run_extension_inventory({**files, listing: guarded})
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory({**files, listing: guarded.replace(".is_some()", ".is_none()")})

        # The bucket-engine dialect and handler must both be installed, and listings must
        # refuse an engine bucket after authorization and before reading the object layer.
        stack = metadata.NATIVE_STACK
        listing = metadata.NATIVE_HANDLER
        engine_dialect = (
            "let engine_operations = bucket_engine::dialect()"
            ".map_err(GatewayAssemblyError::BucketEngineOperationDialect)?;"
        )
        engine_install = ".dialect(&engine_operations)"
        engine_register = "let builder = bucket_engine::register(builder, &assembly.server_ctx);"
        engine_guard = "refuse_unrouted(&bucket, O::NAME)?;"
        files[stack] = (files[stack]
            .replace("let builder = Self::configured_builder", engine_dialect + " let builder = Self::configured_builder")
            .replace(".dialect(&listings);", ".dialect(&listings) " + engine_install + ";")
            .replace(
                "let builder = metadata_listing::register(register(OPERATIONS, builder, &backend), &assembly.server_ctx);",
                "let builder = register(OPERATIONS, builder, &backend); " + engine_register
                + " let builder = metadata_listing::register(builder, &assembly.server_ctx);",
            )
        )
        files[listing] = files[listing].replace(
            "let body = metadata_listing::answer", engine_guard + " let body = metadata_listing::answer",
        )
        self.assertEqual(self._run_extension_inventory(files)[0], inventory_rows)
        for wrong in ("refuse_unrouted(&bucket, O::NAME);", "refuse_unrouted(&other, O::NAME)?;"):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(inventory.InventoryError, "counted listing"):
                self._run_extension_inventory({**files, metadata.NATIVE_HANDLER: files[listing].replace(engine_guard, wrong)})
        for path, missing, error in (
            (stack, engine_dialect, "unsupported S3 service assembly"),
            (stack, engine_install, "unsupported S3 service assembly"),
            (stack, engine_register, "unsupported S3 service assembly"),
            (listing, engine_guard, "unsupported counted listing authorization order"),
        ):
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(inventory.InventoryError, error):
                    self._run_extension_inventory({**files, path: files[path].replace(missing, "")})

    def test_http_services_accepts_returned_stateless_stack(self):
        files = self._host_fixture_files("0" * 40)
        source = files[metadata.HTTP_HOST]
        start = source.index("{")
        edge = " ".join(source[start + 1:inventory.matching_close(source, start, "{", "}")].split())
        metadata.verify_http_services(edge, inventory.fail, shared_edge=False)
        stateless = edge.replace("Ok(S3StackService::new(s3)", "let stack = S3StackService::new(s3)").removesuffix(")")
        stateless += '; #[cfg(not(feature = "corpus-record"))] let stack = stack.with_stateless_ready(); Ok(stack)'
        metadata.verify_http_services(stateless, inventory.fail, shared_edge=True)

        for old, new in (
            (".with_control_plane(Some(control_plane))", ".with_control_plane(None)"),
            ("Ok(stack)", "Ok(S3StackService::new(s3))"),
        ):
            with self.subTest(replacement=new), self.assertRaisesRegex(inventory.InventoryError, "installed HTTP services"):
                metadata.verify_http_services(stateless.replace(old, new), inventory.fail, shared_edge=True)

    def test_shared_edge_keeps_claimed_routes_out_of_s3(self):
        source = """
            macro_rules! dispatch_gateway_route {
                ($self:ident, $req:ident, ($($ref_tok:tt)+), |$svc:ident, $call_req:ident| $invoke:expr) => {{
                    let claimed = claims_route($req.method(), $req.uri(), $req.headers());
                    if !claimed {
                        let $svc = $($ref_tok)+ $self.s3;
                        let $call_req = Self::attach_s3_request_extensions($req);
                        return $invoke;
                    }
                    match $($ref_tok)+ $self.control_plane {
                        Some($svc) => { let $call_req = $req; $invoke }
                        None => bare(http::StatusCode::NOT_IMPLEMENTED),
                    }
                }};
            }
            fn attach_s3_request_extensions<B>(mut request: Request<B>) -> Request<B> {
                if let Some(path) = OriginalS3Path::from_uri(request.uri()) {
                    request.extensions_mut().insert(path);
                }
                if let Some(authority) = request.uri().authority().cloned() {
                    request.extensions_mut().insert(OriginalS3Authority(authority));
                }
                request
            }
            fn call<B, R, E>(&mut self, request: Request<B>) -> Answer<R, E> {
                dispatch_gateway_route!(self, request, (&mut), |svc, req| Box::pin(svc.call(req)))
            }
            fn call_cloned<B, R, E>(&self, request: Request<B>) -> Answer<R, E> {
                dispatch_gateway_route!(self, request, (&), |svc, req| {
                    let mut svc = svc.clone(); Box::pin(svc.call(req))
                })
            }
            fn call(&mut self, request: Request<B>) -> Self::Future {
                if self.stateless_ready { return self.services.call_cloned(request); }
                Arc::make_mut(&mut self.services).call(request)
            }
        """

        def verify(text):
            metadata.verify_shared_edge_dispatch(" ".join(text.split()), inventory.matching_close, inventory.fail)

        verify(source)
        for old, new, label in (
            ("if !claimed", "if claimed", "shared exclusive edge dispatch"),
            ("$self.control_plane", "$self.s3", "shared exclusive edge dispatch"),
            ("let mut svc = svc.clone();", "let mut svc = self.s3.clone();", "cloned gateway dispatch"),
            ("self.services.call_cloned(request)", "self.services.call(request)", "gateway service entry point"),
        ):
            with self.subTest(replacement=new), self.assertRaisesRegex(inventory.InventoryError, label):
                verify(source.replace(old, new))

    def test_pre_native_routes_host_shape_still_passes(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        bindings, authorities = self._run_extension_inventory(self._host_fixture_files(pin, with_native_routes=False))
        self.assertEqual(len(bindings["extension_tables"]["s3"]), 2)
        self.assertEqual(len(bindings["extension_tables"]["control_plane"]), 8)
        self.assertNotIn(metadata.NATIVE_ROUTES, authorities)
        self.assertNotIn(metadata.NATIVE_AUTHORITY, authorities)

    def test_seven_non_get_native_routes_host_shape_passes_and_records_authorities(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        files = self._host_fixture_files(pin, with_native_routes=True)
        bindings, authorities = self._run_extension_inventory(files)
        self.assertEqual(len(bindings["extension_tables"]["s3"]), 2)
        self.assertEqual(len(bindings["extension_tables"]["control_plane"]), 8)
        self.assertIn(metadata.NATIVE_ROUTES, authorities)
        self.assertIn(metadata.NATIVE_AUTHORITY, authorities)

        # Rustfmt emits braced match arms without trailing commas; accept them and reject trailing garbage.
        braced = dict(files)
        braced[metadata.NATIVE_AUTHORITY] = braced[metadata.NATIVE_AUTHORITY].replace(
            "=> (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket),",
            "=> {\n                (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket)\n            }",
            1,
        )
        self._run_extension_inventory(braced)

        tampered = dict(braced)
        tampered[metadata.NATIVE_AUTHORITY] = tampered[metadata.NATIVE_AUTHORITY].replace(
            "=> {\n                (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket)\n            }",
            "=> {\n                (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket)\n            } extra_token",
            1,
        )
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(tampered)

    def test_native_admission_allows_only_the_compatibility_observation(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        files = self._host_fixture_files(pin, with_native_routes=True)
        signed = "let signed = request.identity.is_some() && !head.repeated_authorization;"
        observe = "super::compatibility::observe(context, Some(head.uri.path()));"
        host = files[metadata.CONTROL_HOST]
        self.assertEqual(host.count(signed), 1)
        for statement in (
            f"{observe} {observe}",
            f"{observe} return Ok(Decision::Allow);",
            observe.replace("head.uri.path()", "other"),
        ):
            with self.subTest(statement=statement):
                files[metadata.CONTROL_HOST] = host.replace(signed, f"{statement} {signed}")
                with self.assertRaisesRegex(inventory.InventoryError, "unsupported host admission"):
                    self._run_extension_inventory(files)
        files[metadata.CONTROL_HOST] = host.replace(signed, f"{observe} {signed}")
        self._run_extension_inventory(files)

    def test_native_upload_admission_maps_only_upload_errors(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        files = self._host_fixture_files(pin, with_native_routes=True)
        host = files[metadata.CONTROL_HOST]
        module = "put_media_v5_uploads_by_upload"
        alias = f"use rustfs_gateway_dialect_rustfs_admin::native::ops::{module} as write_upload;"
        marker = "if error.code() == &rustfs_s3_types::S3ErrorCode::AccessDenied {"
        upload = "if request.operation == write_upload::NAME { return Err(upload_handler_error(error)); }"
        mounted = {"delete_v3_target_by_target_type_by_target_name", module}
        with patch.object(metadata, "native_claimed_routes", return_value=mounted):
            files[metadata.CONTROL_HOST] = alias + host.replace(marker, f"{upload} {marker}", 1)
            self._run_extension_inventory(files)

            for branch in (
                "",
                upload.replace("write_upload::NAME", "NAME"),
                upload.replace("return Err(upload_handler_error(error));", "return Ok(Decision::Allow);"),
            ):
                with self.subTest(branch=branch), self.assertRaisesRegex(inventory.InventoryError, "unsupported host admission"):
                    files[metadata.CONTROL_HOST] = alias + host.replace(marker, f"{branch} {marker}", 1)
                    self._run_extension_inventory(files)

    def test_native_claimed_routes_fail_closed_on_tampered_or_get_shapes(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        base = self._host_fixture_files(pin, with_native_routes=True)
        self._run_extension_inventory(base)

        # Orphan native_routes.rs on pre-native_routes control_plane.rs must fail closed.
        orphan = self._host_fixture_files(pin, with_native_routes=False)
        orphan[metadata.NATIVE_ROUTES] = base[metadata.NATIVE_ROUTES]
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(orphan)

        mutations = [
            (metadata.CONTROL_HOST, "mod native_authority;", ""),
            (metadata.CONTROL_HOST, "mod native_routes;", "#[cfg(test)] mod native_routes;"),
            (metadata.CONTROL_HOST, "native_routes::append_rows(&mut rows);", ""),
            (metadata.CONTROL_HOST, "native_routes::declare(builder)", "builder"),
            (metadata.CONTROL_HOST, "let builder = native_routes::register(builder, &host);", ""),
            (metadata.CONTROL_HOST, "|| native_routes::contains(operation)", ""),
            (metadata.CONTROL_HOST, "async fn route(", "fn route("),
            (
                metadata.CONTROL_HOST,
                "self.router\n                                    .validate_notification_target_params(&head.method, &head.uri)\n                                    .map_err(handler_error)?;",
                "",
            ),
            (
                metadata.CONTROL_HOST,
                "native_authority::authorize(context, request, head).await",
                "Ok::<(), rustfs_s3_types::S3Error>(())",
            ),
            (metadata.CONTROL_HOST, "return Ok(Decision::Deny);", "return Ok(Decision::Allow);"),
            (metadata.CONTROL_HOST, "unwrap_or(Decision::Deny)", "unwrap_or(Decision::Allow)"),
            (metadata.NATIVE_ROUTES, "shadowed: NAME,", 'shadowed: "rustfs:AdminFallback",'),
            (metadata.NATIVE_ROUTES, "builder$(.register::<ops::$module::$operation, _>(Arc::clone(host)))+", "builder"),
            (
                metadata.NATIVE_ROUTES,
                "put_v3_bucket_etag_by_bucket::PutV3BucketEtagByBucket,",
                "put_v3_bucket_etag_by_bucket::PutV3BucketEtagByBucket,\n                    put_v3_bucket_etag_by_bucket::PutV3BucketEtagByBucket,",
            ),
            (
                metadata.NATIVE_ROUTES,
                "put_v3_bucket_etag_by_bucket::PutV3BucketEtagByBucket,",
                "missing_native_op::MissingNativeOp,",
            ),
            (metadata.NATIVE_AUTHORITY, "AuthSchemeRef::SigV4Header", "AuthSchemeRef::SigV4Query"),
            (metadata.NATIVE_AUTHORITY, "reject_site_replicator_on_public_admin(&credentials)?;", ""),
            (
                metadata.NATIVE_AUTHORITY,
                "| ops::put_v3_bucket_etag_by_bucket::NAME",
                "",
            ),
            (
                metadata.NATIVE_AUTHORITY,
                "ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME",
                "ops::get_v4_heal_mrf_cluster::NAME | ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME",
            ),
            (
                metadata.NATIVE_AUTHORITY,
                "AdminAction::ConfigUpdateAdminAction",
                "AdminAction::HealAdminAction",
            ),
        ]
        for path, old, new in mutations:
            with self.subTest(path=path, old=old, new=new):
                self.assertIn(old, base[path])
                mutated = dict(base)
                mutated[path] = mutated[path].replace(old, new, 1)
                with self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory(mutated)

        # Accidental GET op in native_routes! without GatewayStack Object Lambda fallback must fail closed.
        with_get = dict(base)
        with_get[metadata.NATIVE_ROUTES] = with_get[metadata.NATIVE_ROUTES].replace(
            "post_v4_heal_mrf_cluster_responsibilities_actions::PostV4HealMrfClusterResponsibilitiesActions,",
            "get_v4_heal_mrf_cluster::GetV4HealMrfCluster,\n                    post_v4_heal_mrf_cluster_responsibilities_actions::PostV4HealMrfClusterResponsibilitiesActions,",
            1,
        )
        with_get[metadata.NATIVE_AUTHORITY] = with_get[metadata.NATIVE_AUTHORITY].replace(
            "ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME",
            "ops::get_v4_heal_mrf_cluster::NAME | ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME",
            1,
        )
        with self.assertRaisesRegex(inventory.InventoryError, "GET native route requires GatewayStack Object Lambda fallback"):
            self._run_extension_inventory(with_get)

    def test_object_parts_require_a_signed_put_stream_in_both_dialects(self):
        self._stream_bindings(True)

    def test_speed_streams_require_both_dialects_and_both_handlers(self):
        self._stream_bindings(False)

    def test_console_streams_require_both_signed_post_routes_in_both_dialects(self):
        self._stream_bindings(True, console=True)

    def _stream_bindings(self, objects, *, console=False):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        files = self._host_fixture_files(pin, with_native_routes=True, with_get_native_routes=True, with_lambda_fallback=True)
        before, _ = self._run_extension_inventory(files)
        rows = "rows.extend([ClientSpeedTest::row(), PeerSpeedTest::row()]);"
        claims = ".declare_claimed::<ClientSpeedTest>(ClientSpeedTest::ROUTE) .declare_claimed::<PeerSpeedTest>(PeerSpeedTest::ROUTE)"
        handlers = ".register::<ClientSpeedTest, _>(Arc::clone(&host)) .register::<PeerSpeedTest, _>(Arc::clone(&host))"
        served = "[NAME, STS_NAME, ClientSpeedTest::NAME, PeerSpeedTest::NAME]"
        host = "mod speed_tests; use self::speed_tests::{ClientSpeedTest, PeerSpeedTest};\n" + files[metadata.CONTROL_HOST]
        host = host.replace("rows.extend_from_slice(control_plane::ROWS);", rows + " rows.extend_from_slice(control_plane::ROWS);")
        host = host.replace(".declare_form::<StsForm>(STS_ROUTE);", ".declare_form::<StsForm>(STS_ROUTE) " + claims + ";")
        host = host.replace(".register::<StsForm, _>", handlers + " .register::<StsForm, _>")
        files[metadata.CONTROL_HOST] = host = host.replace("[NAME, STS_NAME]", served)
        source = "rustfs/src/server/gateway_stack/control_plane/speed_tests.rs"
        files[source] = """
            macro_rules! speed_test {
                ($operation:ident, $name:literal, $path:literal, $action:literal, $status:literal, $precedence:literal) => {
                    impl $operation {
                        const ROUTE: ClaimedRoute = ClaimedRoute {
                            precedence: $precedence,
                            rows: &[ClaimedRow { template: $path, selector: &[Predicate::Method(Method::POST)], }],
                        };
                        pub(super) fn row() -> OverlayRow {
                            static SELECTOR: OnceLock<String> = OnceLock::new();
                            static ACTION: OnceLock<String> = OnceLock::new();
                            OverlayRow {
                                name: Self::NAME, precedence: Self::ROUTE.precedence,
                                selector: SELECTOR.get_or_init(|| render_claimed_route(&Self::ROUTE)),
                                action: ACTION.get_or_init(|| Self::spec().auth.map(|auth| auth.render()).unwrap_or_default()),
                                resource: ResourceShape::Service, success_status: $status,
                                anonymous: false, evidence: &[ROUTER],
                            }
                        }
                    }
                    impl Operation for $operation {
                        const NAME: &'static str = $name;
                        fn spec() -> &'static OperationSpec {
                            static SPEC: OperationSpec = OperationSpec::builder($name, $status, None)
                                .handler_deadline_class(HandlerDeadlineClass::Standard).required_params(&[])
                                .auth(AuthRequirement::new($action, ResourceShape::Service)).build();
                            &SPEC
                        }
                    }
                    impl OperationCodec for $operation {
                        const REQUEST_BODY: RequestBodyMode = RequestBodyMode::Streaming;
                    }
                };
            }
            speed_test!(ClientSpeedTest, "rustfs:ClientSpeedTest", "/rustfs/admin/media/v5/speedTest", "admin:OBDInfo", 200, 65533);
            speed_test!(PeerSpeedTest, "rustfs:PeerSpeedTest", "/rustfs/admin/peer/v5/siteReplication/speedTest", "admin:SiteReplicationOperation", 204, 65534);
        """
        if objects:
            extended = (
                rows.replace("]);", ", ObjectPart::row()]);"),
                claims + " .declare_claimed::<ObjectPart>(ObjectPart::ROUTE)",
                handlers + " .register::<ObjectPart, _>(Arc::clone(&host))",
                served.replace("]", ", ObjectPart::NAME]"),
            )
            for old, new in zip((rows, claims, handlers, served), extended):
                host = host.replace(old, new)
            rows, claims, handlers, served = extended
            files[metadata.CONTROL_HOST] = host = host.replace("speed_tests", "streams").replace(
                "{ClientSpeedTest, PeerSpeedTest}", "{ClientSpeedTest, ObjectPart, PeerSpeedTest}")
            body = files.pop(source).replace("speed_test", "streamed_admin").replace(
                "$path:literal", "$method:ident, $path:literal").replace("Method::POST", "Method::$method")
            source = source.replace("speed_tests", "streams")
            files[source] = body.replace('", "/rustfs/admin/', '", POST, "/rustfs/admin/') + """
                streamed_admin!(ObjectPart, "rustfs:WriteObjectUploadPart", PUT,
                    "/rustfs/admin/media/objectUploads/{upload}/parts/{part_number}", "s3:PutObject", 200, 65532);
            """
            for part in ("Method::$method", "PUT,", "s3:PutObject", "parts/{part_number}", "ObjectPart", "65532"):
                with self.subTest(part=part), self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory({**files, source: files[source].replace(part, "Other", 1)})
        if console:
            names = ("ConsoleKv", "ConsoleVectors")
            expanded = (
                rows.replace("rows.extend([", "rows.extend([ ").replace("]);", ", ConsoleKv::row(), ConsoleVectors::row(), ]);"),
                claims + "".join(f" .declare_claimed::<{name}>({name}::ROUTE)" for name in names),
                handlers + "".join(f" .register::<{name}, _>(Arc::clone(&host))" for name in names),
                served.replace("[NAME", "[ NAME").replace("]", ", ConsoleKv::NAME, ConsoleVectors::NAME, ]"),
            )
            for old, new in zip((rows, claims, handlers, served), expanded):
                host = host.replace(old, new)
            rows, claims, handlers, served = expanded
            files[metadata.CONTROL_HOST] = host = host.replace(
                "{ClientSpeedTest, ObjectPart, PeerSpeedTest}", "{ClientSpeedTest, ConsoleKv, ConsoleVectors, ObjectPart, PeerSpeedTest}"
            ).replace(served + ".contains", served + " .contains")
            files[source] += """
                streamed_admin!(ConsoleKv, "rustfs:ConsoleKv", POST, "/rustfs/admin/consoleKv/{bucket}", "rustfs:ConsoleKv", 200, 65530);
                streamed_admin!(ConsoleVectors, "rustfs:ConsoleVectors", POST, "/rustfs/admin/consoleVectors/{operation}", "rustfs:ConsoleVectors", 200, 65531);
            """
            for original, changed in (
                ("precedence: Self::ROUTE.precedence", "precedence: 0"),
                ("anonymous: false", "anonymous: true"),
                ("Self::spec().auth", "None"),
                ("success_status: $status", "success_status: 200"),
                ("render_claimed_route(&Self::ROUTE)", "String::new()"),
            ):
                altered = files[source].replace(original, changed, 1)
                self.assertNotEqual(altered, files[source])
                with self.subTest(original=original), self.assertRaises(inventory.InventoryError):
                    metadata.admin_streams(host, lambda _: altered, inventory.matching_close, inventory.fail)
            for part in ('"rustfs:ConsoleKv", POST', '"/rustfs/admin/consoleVectors/{operation}"', '"rustfs:ConsoleKv", 200', "65531"):
                with self.subTest(part=part), self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory({**files, source: files[source].replace(part, "Other", 1)})
            for part, replacement in (
                ("ConsoleKv::row(), ConsoleVectors::row()", "ConsoleVectors::row(), ConsoleKv::row()"),
                ("ConsoleVectors::ROUTE", "ConsoleKv::ROUTE"),
                ("ConsoleKv, _", "ConsoleVectors, _"),
                ("ConsoleVectors::NAME", "ObjectPart::NAME"),
            ):
                with self.subTest(part=part), self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory({**files, metadata.CONTROL_HOST: host.replace(part, replacement, 1)})
        after, _ = self._run_extension_inventory(files)
        self.assertEqual(before["extension_tables"], after["extension_tables"])
        for part in (rows, claims, handlers, served):
            self.assertEqual(host.count(part), 1 if part == served else 2)
            for pos in {host.find(part), host.rfind(part)}:
                with self.subTest(part=part, pos=pos), self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory({**files, metadata.CONTROL_HOST: host[:pos] + host[pos + len(part):]})
        for part in ("POST," if objects else "Method::POST", "RequestBodyMode::Streaming", "$action, ResourceShape::Service", "template: $path",
                     "admin:OBDInfo", "admin:SiteReplicationOperation", "media/v5/speedTest", "PeerSpeedTest"):
            with self.subTest(part=part), self.assertRaises(inventory.InventoryError):
                self._run_extension_inventory({**files, source: files[source].replace(part, "Other", 1)})

    def test_twelve_native_routes_with_object_lambda_fallback_pass_across_formatting_variants(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        base = self._host_fixture_files(pin, with_native_routes=True, with_get_native_routes=True, with_lambda_fallback=True)
        bindings, authorities = self._run_extension_inventory(base)
        self.assertEqual(len(bindings["extension_tables"]["s3"]), 2)
        self.assertEqual(len(bindings["extension_tables"]["control_plane"]), 8)
        self.assertIn(metadata.NATIVE_ROUTES, authorities)
        self.assertIn(metadata.NATIVE_AUTHORITY, authorities)

        # 4-field GatewayStack with valid fallback wiring is also accepted when only the 7 non-GET routes are mounted.
        seven_with_fallback = self._host_fixture_files(
            pin, with_native_routes=True, with_get_native_routes=False, with_lambda_fallback=True
        )
        self._run_extension_inventory(seven_with_fallback)

        # Short `S3Service` type, unbraced fallback arm, imported `object_lambda_target`, and sibling `TestGateway::call`.
        short_variant = dict(base)
        short_variant[metadata.NATIVE_STACK] = (
            "use crate::admin::router::object_lambda_target;\n"
            + short_variant[metadata.NATIVE_STACK]
            .replace("Option<rustfs_gateway::S3Service>", "Option<S3Service>", 1)
            .replace(
                "Some(fallback) if crate::admin::router::object_lambda_target(request.method(), request.uri()).is_some() => {\n"
                "                            fallback.clone()\n"
                "                        }",
                "Some(fallback) if object_lambda_target(request.method(), request.uri()).is_some() => fallback.clone(),",
                1,
            )
            + "\nimpl TestGateway { pub(crate) async fn call(&self, request: Request<Body>) -> Response<Body> { self.0.call(request).await } }\n"
        )
        short_variant[metadata.CONTROL_HOST] = short_variant[metadata.CONTROL_HOST].replace(
            "-> Result<rustfs_gateway::S3Service, GatewayAssemblyError>",
            "-> Result<S3Service, GatewayAssemblyError>",
            1,
        )
        self._run_extension_inventory(short_variant)

        # Rustfmt-wrapped `configured_builder`, fallback built before `let service`, moved `iam`/`root`/`host`,
        # single-line `object_lambda_dialect` build, `let service = ...; Ok(service)` in fallback builder,
        # and multiline wrapped tuple arms in `native_authority::permission`.
        before_service = dict(base)
        before_service[metadata.NATIVE_STACK] = before_service[metadata.NATIVE_STACK].replace(
            "crate::admin::router::object_lambda_target(request.method(), request.uri()).is_some()",
            "crate::admin::router::object_lambda_target(\n"
            "                            request.method(),\n"
            "                            request.uri(),\n"
            "                        )\n"
            "                        .is_some()",
            1,
        )
        before_service[metadata.CONTROL_HOST] = (
            before_service[metadata.CONTROL_HOST]
            .replace(
                "control_plane::declare(builder)\n"
                "                    .build()\n"
                "                    .map_err(GatewayAssemblyError::AdminDialect)",
                "control_plane::declare(builder).build().map_err(GatewayAssemblyError::AdminDialect)",
                1,
            )
            .replace(
                "builder\n"
                "                    .hand_caller_secret_to_every_operation_after_listing_in_the_posture_report()",
                "let service = builder\n"
                "                    .hand_caller_secret_to_every_operation_after_listing_in_the_posture_report()",
                1,
            )
            .replace(
                ".map_err(GatewayAssemblyError::Service)\n"
                "            }",
                ".map_err(GatewayAssemblyError::Service)?;\n"
                "                Ok(service)\n"
                "            }",
                1,
            )
            .replace(
                "let (builder, _settings) = GatewayStack::configured_builder(&assembly, Arc::clone(&iam), Arc::clone(&root), gate, authenticator)?",
                "let object_lambda_fallback = assemble_object_lambda_fallback(\n"
                "                    &assembly,\n"
                "                    Arc::clone(&iam),\n"
                "                    Arc::clone(&root),\n"
                "                    Arc::clone(&router),\n"
                "                    Arc::clone(&host),\n"
                "                )?;\n"
                "                let (builder, _settings) = GatewayStack::configured_builder(\n"
                "                    &assembly,\n"
                "                    iam,\n"
                "                    root,\n"
                "                    gate,\n"
                "                    authenticator,\n"
                "                )?",
                1,
            )
            .replace(
                ".register::<ListenBucketNotification, _>(Arc::clone(&host))",
                ".register::<ListenBucketNotification, _>(host)",
                1,
            )
            .replace(
                "\n                let object_lambda_fallback = assemble_object_lambda_fallback("
                "&assembly, Arc::clone(&iam), Arc::clone(&root), Arc::clone(&router), Arc::clone(&host))?;",
                "",
                1,
            )
        )
        before_service[metadata.NATIVE_AUTHORITY] = before_service[metadata.NATIVE_AUTHORITY].replace(
            "=> (AdminAction::SiteReplicationRemoveAction, ResourceShape::Service),",
            "=> (\n                            AdminAction::SiteReplicationRemoveAction,\n                            ResourceShape::Service,\n                        ),",
            1,
        )
        self._run_extension_inventory(before_service)

        # Inline `Some(assemble_object_lambda_fallback(...)?)` with moved final arguments.
        inline_fallback = dict(base)
        inline_fallback[metadata.CONTROL_HOST] = (
            inline_fallback[metadata.CONTROL_HOST]
            .replace(
                "\n                let object_lambda_fallback = assemble_object_lambda_fallback("
                "&assembly, Arc::clone(&iam), Arc::clone(&root), Arc::clone(&router), Arc::clone(&host))?;",
                "",
                1,
            )
            .replace(
                "object_lambda_fallback: Some(object_lambda_fallback),",
                "object_lambda_fallback: Some(assemble_object_lambda_fallback(&assembly, iam, root, router, host)?),",
                1,
            )
        )
        self._run_extension_inventory(inline_fallback)

    def test_s3_assembly_accepts_the_complete_configuration_delete_dialect(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        files = self._host_fixture_files(pin, with_native_routes=True)
        stack = files[metadata.NATIVE_STACK].replace(
            "let builder = Self::configured_builder(&assembly, iam, root, authorizer, std::convert::identity)?",
            "let config_deletes = bucket_config_delete::dialect().map_err(GatewayAssemblyError::BucketConfigurationDeleteDialect)?;\n"
            "let builder = Self::configured_builder(&assembly, iam, root, authorizer, std::convert::identity)?",
        ).replace(
            ".dialect(&listings);", ".dialect(&listings).dialect(&config_deletes);",
        ).replace(
            "let builder = metadata_listing::register(register(OPERATIONS, builder, &backend), &assembly.server_ctx);",
            "let builder = register(OPERATIONS, builder, &backend);\n"
            "let builder = bucket_config_delete::register(builder, &backend);\n"
            "let builder = metadata_listing::register(builder, &assembly.server_ctx);",
        )
        files[metadata.NATIVE_STACK] = stack
        self._run_extension_inventory(files)

        for missing in (".dialect(&config_deletes)", "let builder = bucket_config_delete::register(builder, &backend);"):
            with self.subTest(missing=missing):
                files[metadata.NATIVE_STACK] = stack.replace(missing, "")
                with self.assertRaisesRegex(inventory.InventoryError, "unsupported S3 service assembly"):
                    self._run_extension_inventory(files)

        engine = "let engine_operations = bucket_engine::dialect().map_err(GatewayAssemblyError::BucketEngineOperationDialect)?;"
        install = ".dialect(&engine_operations)"
        register = "let builder = bucket_engine::register(builder, &assembly.server_ctx);"
        stack = stack.replace("let builder = Self::configured_builder", engine + "\nlet builder = Self::configured_builder")
        stack = stack.replace(".dialect(&config_deletes);", ".dialect(&config_deletes) " + install + ";")
        stack = stack.replace("let builder = metadata_listing::register", register + "\nlet builder = metadata_listing::register")
        files[metadata.NATIVE_STACK] = stack
        files[metadata.NATIVE_HANDLER] = files[metadata.NATIVE_HANDLER].replace(
            "let body = metadata_listing::answer", "refuse_unrouted(&bucket, O::NAME)?; let body = metadata_listing::answer",
        )
        self._run_extension_inventory(files)
        for missing in (engine, install, register):
            with self.subTest(missing=missing):
                files[metadata.NATIVE_STACK] = stack.replace(missing, "")
                with self.assertRaisesRegex(inventory.InventoryError, "unsupported S3 service assembly"):
                    self._run_extension_inventory(files)

    def test_get_native_routes_and_object_lambda_fallback_fail_closed(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        base = self._host_fixture_files(pin, with_native_routes=True, with_get_native_routes=True, with_lambda_fallback=True)
        self._run_extension_inventory(base)

        # 5 GET routes with only an unused `object_lambda_fallback` field (missing `GatewayStack::call` dispatch) must fail.
        unused_field = self._host_fixture_files(
            pin, with_native_routes=True, with_get_native_routes=True, with_lambda_fallback=False
        )
        unused_field[metadata.NATIVE_STACK] = unused_field[metadata.NATIVE_STACK].replace(
            "control_plane: bool,",
            "control_plane: bool,\n                object_lambda_fallback: Option<rustfs_gateway::S3Service>,",
            1,
        )
        unused_field[metadata.NATIVE_STACK] = unused_field[metadata.NATIVE_STACK].replace(
            "control_plane: false,",
            "control_plane: false,\n                        object_lambda_fallback: None,",
            1,
        )
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(unused_field)

        # Unrelated struct naming `object_lambda_fallback` on a 3-field GatewayStack must fail closed on GET routes.
        decoy_struct = self._host_fixture_files(
            pin, with_native_routes=True, with_get_native_routes=True, with_lambda_fallback=False
        )
        decoy_struct[metadata.NATIVE_STACK] += "\nstruct Decoy { object_lambda_fallback: Option<rustfs_gateway::S3Service> }\n"
        with self.assertRaisesRegex(inventory.InventoryError, "GET native route requires GatewayStack Object Lambda fallback"):
            self._run_extension_inventory(decoy_struct)

        # Mismatch: 3-field GatewayStack cannot carry `object_lambda_fallback: None` in `assemble_with`.
        three_field_mismatch = self._host_fixture_files(pin, with_native_routes=True, with_lambda_fallback=False)
        three_field_mismatch[metadata.NATIVE_STACK] = three_field_mismatch[metadata.NATIVE_STACK].replace(
            "control_plane: false,",
            "control_plane: false,\n                        object_lambda_fallback: None,",
            1,
        )
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(three_field_mismatch)

        # Orphan fallback helpers in control_plane.rs on a 3-field GatewayStack must fail closed.
        orphan_helpers = self._host_fixture_files(pin, with_native_routes=True, with_lambda_fallback=False)
        orphan_helpers[metadata.CONTROL_HOST] += "\nfn object_lambda_dialect() -> Result<Dialect, GatewayAssemblyError> { dialect() }\n"
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(orphan_helpers)

        # Duplicate fallback construction (both before and after `let service`) must fail closed.
        double_fallback = dict(base)
        double_fallback[metadata.CONTROL_HOST] = double_fallback[metadata.CONTROL_HOST].replace(
            "let builder = native_routes::register(builder, &host);",
            "let builder = native_routes::register(builder, &host);\n"
            "                let object_lambda_fallback = assemble_object_lambda_fallback("
            "&assembly, Arc::clone(&iam), Arc::clone(&root), Arc::clone(&router), Arc::clone(&host))?;",
            1,
        )
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(double_fallback)

        mutations = [
            # Wrong `object_lambda_fallback` field type on `GatewayStack`.
            (metadata.NATIVE_STACK, "Option<rustfs_gateway::S3Service>", "Option<String>"),
            # Mismatch: 4-field `GatewayStack` missing `object_lambda_fallback: None` in `assemble_with`.
            (metadata.NATIVE_STACK, "object_lambda_fallback: None,", ""),
            # `assemble_with` setting `Some(...)` instead of `None`.
            (metadata.NATIVE_STACK, "object_lambda_fallback: None,", "object_lambda_fallback: Some(service.clone()),"),
            # Missing `object_lambda_target` check in `GatewayStack::call`.
            (
                metadata.NATIVE_STACK,
                "Some(fallback) if crate::admin::router::object_lambda_target(request.method(), request.uri()).is_some() => {",
                "Some(fallback) => {",
            ),
            # Inverted `object_lambda_target` guard in `GatewayStack::call`.
            (metadata.NATIVE_STACK, ".is_some() => {", ".is_none() => {"),
            # `GatewayStack::call` ignores fallback and always clones `self.service`.
            (metadata.NATIVE_STACK, "fallback.clone()", "self.service.clone()"),
            # `GatewayStack::call` overwrites `service` after dispatch.
            (
                metadata.NATIVE_STACK,
                "let response = service.call(request).await;",
                "let service = self.service.clone();\n                        let response = service.call(request).await;",
            ),
            # `GatewayStack::call` invokes `self.service` instead of selected `service`.
            (
                metadata.NATIVE_STACK,
                "let response = service.call(request).await;",
                "let response = self.service.call(request).await;",
            ),
            # `GatewayStack::call` missing `control_plane::attach_head` before fallback selection.
            (
                metadata.NATIVE_STACK,
                "if self.control_plane {\n                        control_plane::attach_head(&mut request);\n                    }",
                "",
            ),
            # Unqualified `object_lambda_target` without `use crate::admin::router::object_lambda_target`.
            (
                metadata.NATIVE_STACK,
                "crate::admin::router::object_lambda_target(",
                "object_lambda_target(",
            ),
            # `control_plane::assemble` returns `object_lambda_fallback: None`.
            (
                metadata.CONTROL_HOST,
                "object_lambda_fallback: Some(object_lambda_fallback),",
                "object_lambda_fallback: None,",
            ),
            # `control_plane::assemble` returns `Some(service.clone())` instead of fallback.
            (
                metadata.CONTROL_HOST,
                "object_lambda_fallback: Some(object_lambda_fallback),",
                "object_lambda_fallback: Some(service.clone()),",
            ),
            # `object_lambda_dialect` accidentally appends `native_routes` overlay rows.
            (
                metadata.CONTROL_HOST,
                "rows.extend_from_slice(control_plane::ROWS);\n"
                "                let record = RECORD.get_or_init(|| DialectOverlay {\n"
                '                    name: "rustfs-control-plane-object-lambda",',
                "rows.extend_from_slice(control_plane::ROWS);\n"
                "                native_routes::append_rows(&mut rows);\n"
                "                let record = RECORD.get_or_init(|| DialectOverlay {\n"
                '                    name: "rustfs-control-plane-object-lambda",',
            ),
            # `object_lambda_dialect` accidentally calls `native_routes::declare`.
            (
                metadata.CONTROL_HOST,
                "control_plane::declare(builder)\n"
                "                    .build()\n"
                "                    .map_err(GatewayAssemblyError::AdminDialect)",
                "let builder = control_plane::declare(builder);\n"
                "                native_routes::declare(builder)\n"
                "                    .build()\n"
                "                    .map_err(GatewayAssemblyError::AdminDialect)",
            ),
            # `assemble_object_lambda_fallback` accidentally calls `native_routes::register`.
            (
                metadata.CONTROL_HOST,
                "let (builder, _settings) = GatewayStack::configured_builder(assembly, iam, root, gate, authenticator)?\n"
                "                    .config(super::service_config(assembly.body_read_timeout, CLAIMED_ROUTE_BODY_BYTES));",
                "let (builder, _settings) = GatewayStack::configured_builder(assembly, iam, root, gate, authenticator)?\n"
                "                    .config(super::service_config(assembly.body_read_timeout, CLAIMED_ROUTE_BODY_BYTES));\n"
                "                let builder = native_routes::register(builder, &host);",
            ),
            # `assemble_object_lambda_fallback` uses `dialect()?` instead of `object_lambda_dialect()?`.
            (metadata.CONTROL_HOST, ".dialect(&object_lambda_dialect()?)", ".dialect(&dialect()?)"),
            # `assemble_object_lambda_fallback` omits a control-plane extension registration.
            (
                metadata.CONTROL_HOST,
                ".dialect(&object_lambda_dialect()?)\n"
                "                    .register::<ControlPlane, _>(Arc::clone(&host))\n"
                "                    .register::<PostV3SpeedtestClientDevnull, _>(Arc::clone(&host))\n"
                "                    .register::<StsForm, _>(Arc::clone(&host))\n"
                "                    .register::<ResetBucketReplication, _>(Arc::clone(&host))\n"
                "                    .register::<GetReplicationResetStatus, _>(Arc::clone(&host))\n"
                "                    .register::<GetReplicationMetricsV2, _>(Arc::clone(&host))\n"
                "                    .register::<GetReplicationMetrics, _>(Arc::clone(&host))\n"
                "                    .register::<CheckReplication, _>(Arc::clone(&host))\n"
                "                    .register::<InvokeObjectLambda, _>(Arc::clone(&host))",
                ".dialect(&object_lambda_dialect()?)\n"
                "                    .register::<ControlPlane, _>(Arc::clone(&host))\n"
                "                    .register::<PostV3SpeedtestClientDevnull, _>(Arc::clone(&host))\n"
                "                    .register::<StsForm, _>(Arc::clone(&host))\n"
                "                    .register::<ResetBucketReplication, _>(Arc::clone(&host))\n"
                "                    .register::<GetReplicationResetStatus, _>(Arc::clone(&host))\n"
                "                    .register::<GetReplicationMetricsV2, _>(Arc::clone(&host))\n"
                "                    .register::<GetReplicationMetrics, _>(Arc::clone(&host))\n"
                "                    .register::<CheckReplication, _>(Arc::clone(&host))",
            ),
            # `#[cfg(test)]` on `GatewayStack::call` or `object_lambda_fallback` field must fail closed.
            (metadata.NATIVE_STACK, "pub(crate) fn call<B>(", "#[cfg(test)] pub(crate) fn call<B>("),
            (
                metadata.NATIVE_STACK,
                "object_lambda_fallback: Option<rustfs_gateway::S3Service>,",
                "#[cfg(test)] object_lambda_fallback: Option<rustfs_gateway::S3Service>,",
            ),
            # `#[cfg(test)]` on `object_lambda_dialect` or `assemble_object_lambda_fallback`.
            (metadata.CONTROL_HOST, "fn object_lambda_dialect()", "#[cfg(test)] fn object_lambda_dialect()"),
            (metadata.CONTROL_HOST, "fn assemble_object_lambda_fallback(", "#[cfg(test)] fn assemble_object_lambda_fallback("),
            # `replicator_guard` must apply ONLY to `put_v3_site_replication_remove_v2`, not GET capabilities.
            (
                metadata.NATIVE_AUTHORITY,
                "if request.operation == ops::put_v3_site_replication_remove_v2::NAME {",
                "if matches!(request.operation, ops::put_v3_site_replication_remove_v2::NAME | ops::get_v3_site_replication_remove_v2_capabilities::NAME) {",
            ),
            # Missing one of the 5 GET ops in `native_authority::permission`.
            (metadata.NATIVE_AUTHORITY, "| ops::get_v3_bucket_etag_by_bucket::NAME", ""),
            # Wrong resource shape for `get_v3_bucket_etag_by_bucket` (must be Bucket, not Service).
            (
                metadata.NATIVE_AUTHORITY,
                "ops::delete_v3_bucket_etag_by_bucket::NAME\n"
                "                        | ops::get_v3_bucket_etag_by_bucket::NAME\n"
                "                        | ops::put_v3_bucket_etag_by_bucket::NAME => (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket),",
                "ops::delete_v3_bucket_etag_by_bucket::NAME\n"
                "                        | ops::put_v3_bucket_etag_by_bucket::NAME => (AdminAction::ConfigUpdateAdminAction, ResourceShape::Bucket),\n"
                "                        ops::get_v3_bucket_etag_by_bucket::NAME => (AdminAction::ConfigUpdateAdminAction, ResourceShape::Service),",
            ),
        ]
        for path, old, new in mutations:
            with self.subTest(path=path, old=old, new=new):
                self.assertIn(old, base[path])
                mutated = dict(base)
                mutated[path] = mutated[path].replace(old, new, 1)
                with self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory(mutated)

        # Local `fn object_lambda_target` even when `use crate::admin::router::object_lambda_target;` is present must fail.
        shadowed_target = dict(base)
        shadowed_target[metadata.NATIVE_STACK] = (
            "use crate::admin::router::object_lambda_target;\n"
            + shadowed_target[metadata.NATIVE_STACK].replace("crate::admin::router::object_lambda_target(", "object_lambda_target(", 1)
            + "\nfn object_lambda_target(_m: &Method, _u: &Uri) -> Option<()> { None }\n"
        )
        with self.assertRaises(inventory.InventoryError):
            self._run_extension_inventory(shadowed_target)

    def test_eighteen_native_routes_with_pool_maintenance_any_of_and_decommission_actions(self):
        repo = Path(__file__).resolve().parents[1]
        pin = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        base = self._host_fixture_files(pin, with_native_routes=True, with_get_native_routes=True, with_lambda_fallback=True)
        base[metadata.NATIVE_ROUTES] = base[metadata.NATIVE_ROUTES].replace(
            "put_v3_site_replication_remove_v2::PutV3SiteReplicationRemoveV2,",
            "put_v3_site_replication_remove_v2::PutV3SiteReplicationRemoveV2,\n"
            "                    get_v3_pools_maintenance_status::GetV3PoolsMaintenanceStatus,\n"
            "                    post_v3_pools_config_check::PostV3PoolsConfigCheck,\n"
            "                    post_v3_pools_maintenance_enter::PostV3PoolsMaintenanceEnter,\n"
            "                    post_v3_pools_maintenance_exit::PostV3PoolsMaintenanceExit,\n"
            "                    post_v3_pools_preflight::PostV3PoolsPreflight,\n"
            "                    post_v3_pools_reload::PostV3PoolsReload,",
            1,
        )
        pool_arms = (
            "ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME => (AdminAction::HealAdminAction, ResourceShape::Service),\n"
            "                        ops::get_v3_pools_maintenance_status::NAME => match request.action {\n"
            '                            "admin:ServerInfo" => (AdminAction::ServerInfoAdminAction, ResourceShape::Service),\n'
            '                            "admin:Decommission" => (AdminAction::DecommissionAdminAction, ResourceShape::Service),\n'
            '                            _ => return Err(s3_error!(AccessDenied, "unexpected pool maintenance status action")),\n'
            "                        },\n"
            "                        ops::post_v3_pools_config_check::NAME\n"
            "                        | ops::post_v3_pools_maintenance_enter::NAME\n"
            "                        | ops::post_v3_pools_maintenance_exit::NAME\n"
            "                        | ops::post_v3_pools_preflight::NAME\n"
            "                        | ops::post_v3_pools_reload::NAME => (AdminAction::DecommissionAdminAction, ResourceShape::Service),"
        )
        base[metadata.NATIVE_AUTHORITY] = base[metadata.NATIVE_AUTHORITY].replace(
            "ops::post_v4_heal_mrf_cluster_responsibilities_actions::NAME => (AdminAction::HealAdminAction, ResourceShape::Service),",
            pool_arms,
            1,
        )
        bindings, authorities = self._run_extension_inventory(base)
        self.assertEqual(len(bindings["extension_tables"]["s3"]), 2)
        self.assertEqual(len(bindings["extension_tables"]["control_plane"]), 8)
        self.assertIn(metadata.NATIVE_ROUTES, authorities)
        self.assertIn(metadata.NATIVE_AUTHORITY, authorities)

        # Longer rules such as the cluster snapshot use rustfmt's multiline any_of layout.
        def multiline_authority(actions):
            def blob(path):
                source = (repo / path).read_text(encoding="utf-8")
                if path.endswith("/get_v3_pools_maintenance_status.rs"):
                    return re.sub(r"AuthRequirement::any_of\(.*?\);",
                                  f"AuthRequirement::any_of(\n    &[{actions},],\n    ResourceShape::Service,\n);", source, count=1, flags=re.S)
                return source
            return metadata.native_claimed_routes(
                inventory.strip_comments(base[metadata.NATIVE_ROUTES]), inventory.strip_comments(base[metadata.NATIVE_AUTHORITY]),
                blob, True, {}, inventory.strip_comments, inventory.matching_close, inventory.split_args, inventory.fail,
            )

        valid = '"admin:ServerInfo", "admin:Decommission"'
        self.assertIn("get_v3_pools_maintenance_status", multiline_authority(valid))
        for actions in [valid + ', "admin:Heal"', valid + ', "admin:ServerInfo"', '"admin:ServerInfo"', valid + ', other()']:
            with self.subTest(actions=actions), self.assertRaises(inventory.InventoryError):
                multiline_authority(actions)

        for old, new in (
            # Dropping one of the two allowed actions must fail closed.
            ('"admin:ServerInfo" => (AdminAction::ServerInfoAdminAction, ResourceShape::Service),\n', ""),
            # Adding an unreviewed third action must fail closed.
            (
                '"admin:Decommission" => (AdminAction::DecommissionAdminAction, ResourceShape::Service),',
                '"admin:Decommission" => (AdminAction::DecommissionAdminAction, ResourceShape::Service),\n'
                '                            "admin:Heal" => (AdminAction::HealAdminAction, ResourceShape::Service),',
            ),
            # Mismatched wire-to-variant mapping must fail closed.
            ("AdminAction::ServerInfoAdminAction", "AdminAction::HealAdminAction"),
            # Wildcard returning InternalError instead of AccessDenied must fail closed.
            ('s3_error!(AccessDenied, "unexpected pool maintenance status action")', 's3_error!(InternalError, "bad")'),
            # Treating an any_of route as single-action must fail closed.
            (
                "ops::get_v3_pools_maintenance_status::NAME => match request.action {\n"
                '                            "admin:ServerInfo" => (AdminAction::ServerInfoAdminAction, ResourceShape::Service),\n'
                '                            "admin:Decommission" => (AdminAction::DecommissionAdminAction, ResourceShape::Service),\n'
                '                            _ => return Err(s3_error!(AccessDenied, "unexpected pool maintenance status action")),\n'
                "                        },",
                "ops::get_v3_pools_maintenance_status::NAME => (AdminAction::DecommissionAdminAction, ResourceShape::Service),",
            ),
        ):
            with self.subTest(old=old):
                self.assertIn(old, base[metadata.NATIVE_AUTHORITY])
                mutated = dict(base)
                mutated[metadata.NATIVE_AUTHORITY] = mutated[metadata.NATIVE_AUTHORITY].replace(old, new, 1)
                with self.assertRaises(inventory.InventoryError):
                    self._run_extension_inventory(mutated)


if __name__ == "__main__":
    unittest.main()
