# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Check native registrations against the V5 permission history."""

import unittest
from pathlib import Path

import gen_rustfs_admin_route_inventory as inventory


PROVISION_ACTIONS = ("s3:CreateBucket", "s3:PutBucketVersioning", "s3:PutBucketObjectLockConfiguration", "admin:SetBucketQuota")


class BucketProvisionRegistrationTests(unittest.TestCase):
    def test_bucket_provisioning_uses_full_signed_bodies_and_contextual_actions(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        for module, operation, suffix in [
            ("post_v5_buckets_provision", "PostV5BucketsProvision", "buckets:provision"),
            ("post_v5_bucket_setups_by_setup_resume", "PostV5BucketSetupsBySetupResume", "bucketSetups/{setup}:resume"),
        ]:
            with self.subTest(module=module):
                self.assertEqual(v5.ROUTES.get(operation), ("POST", "/rustfs/admin/v5/" + suffix))
                self.assertEqual(v5.OPS.get(module), (operation, PROVISION_ACTIONS, "Service", False))
                previous = v5.DIAGNOSTIC_READ_OPS
                self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**previous, module: v5.OPS[module]}, inventory.fail)
                for i in range(len(PROVISION_ACTIONS)):
                    wrong = (operation, PROVISION_ACTIONS[:i] + PROVISION_ACTIONS[i + 1:], "Service", False)
                    with self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: wrong}, inventory.fail)
                source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
                body = inventory.strip_comments(source.read_text(encoding="utf-8"))
                v5.check_route("POST", body, inventory.fail)
                for old, new in [(suffix, suffix.replace(":", "%3A")), ("RequestBodyMode::Full", "RequestBodyMode::None"),
                                 ("caller_secret: false", "caller_secret: true"), ("query: None", "query: Some(QUERY)")]:
                    with self.subTest(new=new), self.assertRaises(inventory.InventoryError):
                        v5.check_route("POST", body.replace(old, new), inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("GET", body, inventory.fail)


class GroupRegistrationTests(unittest.TestCase):
    def test_batch_membership_requires_both_handler_actions_and_a_literal_collection_path(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        module = "post_v5_groups_batch_modify_members"
        operation = "PostV5GroupsBatchModifyMembers"
        path = "/rustfs/admin/v5/groups:batchModifyMembers"
        actions = ("admin:AddUserToGroup", "admin:RemoveUserFromGroup")
        self.assertEqual(v5.ROUTES.get(operation), ("POST", path))
        self.assertEqual(v5.OPS.get(module), (operation, actions, "Service", False))
        previous = v5.GROUP_UPDATE_OPS
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        for wrong in [actions[:1], actions[1:], ("admin:GetGroup",), (*actions, "admin:EnableGroup")]:
            with self.subTest(wrong=wrong), self.assertRaises(inventory.InventoryError):
                v5.enabled({**v5.OPS, module: (operation, wrong, "Service", False)}, inventory.fail)
        with self.assertRaises(inventory.InventoryError):
            v5.enabled({**v5.CREATE_GROUP_OPS, module: v5.OPS[module]}, inventory.fail)
        source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
        body = inventory.strip_comments(source.read_text(encoding="utf-8"))
        v5.check_route("POST", body, inventory.fail)
        for old, new in [("groups:batchModifyMembers", "groups"), ("groups:", "groups%3A"),
                         ("groups:", "groups/{group}:"), ("RequestBodyMode::Full", "RequestBodyMode::None"),
                         ("caller_secret: false", "caller_secret: true")]:
            with self.subTest(new=new), self.assertRaises(inventory.InventoryError):
                v5.check_route("POST", body.replace(old, new), inventory.fail)

    def test_group_batch_receipts_require_each_permission_and_preserve_earlier_operation_kinds(self):
        v5 = inventory.metadata_listing.admin_v5
        for module in ("get_v5_operations", "get_v5_operations_by_operation", "post_v5_operations_by_operation_cancel",
                       "get_v5_operations_by_operation_results"):
            op, original, shape, caller = v5.GROUP_UPDATE_OPS[module]
            actions = (*original, "admin:AddUserToGroup", "admin:RemoveUserFromGroup")
            if module.endswith("_results"):
                actions += ("admin:GetGroup",)
            elif module in ("get_v5_operations", "get_v5_operations_by_operation"):
                actions += PROVISION_ACTIONS
            actions += ("s3:ListBucket", "s3:ListBucketVersions", "s3:DeleteObject", "s3:DeleteObjectVersion")
            if module in ("get_v5_operations", "get_v5_operations_by_operation"):
                actions += (
                    "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:GetObjectTagging",
                    "s3:GetObjectVersionTagging", "s3:PutObjectTagging", "s3:AbortMultipartUpload",
                    "kms:Decrypt", "kms:GenerateDataKey", "admin:GetBucketOnDemandMigration",
                    "admin:SiteReplicationOperation",
                )
                if module.endswith("_operation"):
                    actions += ("admin:ExportBucketMetadata",)
                actions += ("admin:ImportBucketMetadata", "admin:SetTier")
                if module.endswith("_operation"):
                    actions += ("admin:ReplicationDiff",)
                actions += ("admin:RepairReplicationMetadata", "admin:SiteReplicationAdd", "admin:SiteReplicationRemove")
                actions += ("admin:Decommission", "admin:ConfigUpdate")
                if module == "get_v5_operations":
                    actions += ("admin:Rebalance",)
                actions += ("admin:OBDInfo",)
            self.assertEqual(v5.SERVICE_ACCOUNT_AND_KMS_OPS[module], (op, actions, shape, caller))
            extra = ("admin:AttachUserOrGroupPolicy", "admin:DeleteUser", "admin:RemoveServiceAccount")
            if module == "get_v5_operations_by_operation":
                extra += ("kms:Backup", "kms:Restore")
            self.assertEqual(v5.IDENTITY_AND_RECOVERY_OPS[module], (op, actions + extra, shape, caller))
            if module != "post_v5_operations_by_operation_cancel":
                extra += ("admin:ImportIAM",)
            if module == "get_v5_operations_by_operation":
                extra += ("admin:TLSCertificatePublish", "admin:InspectData")
            self.assertEqual(v5.CONFIGURATION_AND_EXECUTION_OPS[module], (op, actions + extra, shape, caller))
            if module in ("get_v5_operations", "get_v5_operations_by_operation"):
                actions += ("admin:Profiling",)
            actions += extra
            with self.subTest(module=module):
                self.assertEqual(v5.OPS[module], (op, actions, shape, caller))
                for i in range(len(actions)):
                    wrong = (op, actions[:i] + actions[i + 1:], shape, caller)
                    with self.subTest(missing=actions[i]), self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: wrong}, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: v5.GROUP_UPDATE_OPS[module]}, inventory.fail)

    def test_create_group_has_its_own_service_action_and_buffered_body(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        module = "post_v5_groups"
        operation = "PostV5Groups"
        self.assertEqual(v5.ROUTES.get(operation), ("POST", "/rustfs/admin/v5/groups"))
        self.assertEqual(v5.OPS.get(module), (operation, ("admin:AddUserToGroup",), "Service", False))
        previous = v5.IAM_TRANSFER_OPS
        for mounted in [previous, v5.CREATE_GROUP_OPS, v5.OPS]:
            self.assertEqual(v5.enabled(mounted, inventory.fail), frozenset(mounted))
        for action in ["admin:ListGroups", "admin:GetGroup", "admin:RemoveUserFromGroup"]:
            with self.subTest(action=action), self.assertRaises(inventory.InventoryError):
                v5.enabled({**previous, module: (operation, (action,), "Service", False)}, inventory.fail)
        source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
        body = inventory.strip_comments(source.read_text(encoding="utf-8"))
        v5.check_route("POST", body, inventory.fail)
        for method, text in [("GET", body), ("POST", body.replace("RequestBodyMode::Full", "RequestBodyMode::None")),
                             ("POST", body.replace("/v5/groups", "/v5/groups/{group}"))]:
            with self.subTest(method=method), self.assertRaises(inventory.InventoryError):
                v5.check_route(method, text, inventory.fail)

    def test_group_actions_keep_the_literal_suffix_and_their_own_permissions(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        for stem, suffix, permission in [
            ("add_members", "addMembers", "AddUserToGroup"),
            ("remove_members", "removeMembers", "RemoveUserFromGroup"),
            ("enable", "enable", "EnableGroup"),
            ("disable", "disable", "DisableGroup"),
        ]:
            module = f"post_v5_groups_by_group_{stem}"
            op = "PostV5GroupsByGroup" + suffix[0].upper() + suffix[1:]
            path = "/rustfs/admin/v5/groups/{group}:" + suffix
            with self.subTest(module=module):
                self.assertEqual(v5.ROUTES.get(op), ("POST", path))
                self.assertEqual(v5.OPS.get(module), (op, ("admin:" + permission,), "Service", False))
                wrong = (op, ("admin:GetGroup",), "Service", False)
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.OPS, module: wrong}, inventory.fail)
                source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
                body = inventory.strip_comments(source.read_text(encoding="utf-8"))
                v5.check_route("POST", body, inventory.fail)
                for invalid in ["{+group}:" + suffix, "{group}%3A" + suffix, "{group}:other", "{group}"]:
                    changed = body.replace('template: "' + path, 'template: "/rustfs/admin/v5/groups/' + invalid)
                    with self.assertRaises(inventory.InventoryError):
                        v5.check_route("POST", changed, inventory.fail)



class ClientRegistrationTests(unittest.TestCase):
    def test_client_routes_require_the_full_set_and_exact_authority(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        clients = {
            "get_v5_oidc_runtime": ("GetV5OidcRuntime", "admin:ServerInfo"),
            "get_v5_delete_residue_inspection": ("GetV5DeleteResidueInspection", "admin:Heal"),
            "get_v5_configuration_directives": ("GetV5ConfigurationDirectives", "admin:ConfigUpdate"),
            "put_v5_configuration_directives": ("PutV5ConfigurationDirectives", "admin:ConfigUpdate"),
            "get_v5_site_replication_admin_endpoint": ("GetV5SiteReplicationAdminEndpoint", "admin:SiteReplicationAdd"),
            "put_v5_site_replication_admin_endpoint": ("PutV5SiteReplicationAdminEndpoint", "admin:SiteReplicationAdd"),
            "post_v5_kms_configure": ("PostV5KmsConfigure", "kms:Configure"),
            "post_v5_kms_reconfigure": ("PostV5KmsReconfigure", "kms:Configure"),
            "post_v5_buckets_by_bucket_integrity_jobs_create_from_manifest": (
                "PostV5BucketsByBucketIntegrityJobsCreateFromManifest", "admin:StartBatchJob",
            ),
        }
        previous = {key: spec for key, spec in v5.CLIENT_ROUTE_OPS.items() if key not in clients}
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        self.assertEqual(v5.enabled(v5.CLIENT_ROUTE_OPS, inventory.fail), frozenset(previous) | clients.keys())
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for module, (name, action) in clients.items():
            with self.subTest(module=module):
                scope, other = ("Bucket", "Service") if "by_bucket" in module else ("Service", "Bucket")
                self.assertEqual(v5.CLIENT_ROUTE_OPS[module], (name, (action,), scope, False))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({k: v for k, v in v5.CLIENT_ROUTE_OPS.items() if k != module}, inventory.fail)
                for wrong in [(name, ("admin:Other",), scope, False), (name, (action,), other, False),
                              (name, (action,), scope, True)]:
                    with self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.CLIENT_ROUTE_OPS, module: wrong}, inventory.fail)
                body = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
                method = module.split("_")[0].upper()
                v5.check_route(method, body, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("PATCH", body, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route(method, body.replace("/admin/v5/", "/admin/v5/other/"), inventory.fail)

    def test_client_puts_require_buffered_json(self):
        metadata = inventory.metadata_listing
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for module in ("put_v5_configuration_directives", "put_v5_site_replication_admin_endpoint", "put_v5_scanner_config"):
            with self.subTest(module=module):
                body = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
                check = metadata.admin_v5.check_route
                check("PUT", body, inventory.fail)
                for old, new in [("RequestBodyMode::Full", "RequestBodyMode::None"),
                                 ("BodyKind::Buffered", "BodyKind::NotRead"),
                                 ("admin::buffered(body)", "admin::streamed(body)")]:
                    self.assertIn(old, body)
                    with self.assertRaises(inventory.InventoryError):
                        check("PUT", body.replace(old, new), inventory.fail)

    def test_scanner_controls_require_both_reads_and_the_scoped_write(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        scanner = {
            "get_v5_scanner_config": ("GetV5ScannerConfig", ("admin:ServerInfo",), "Service", False),
            "get_v5_scanner_progress": ("GetV5ScannerProgress", ("admin:ServerInfo",), "Service", False),
            "put_v5_scanner_config": ("PutV5ScannerConfig", ("admin:ConfigUpdate",), "Service", False),
        }
        previous = {key: spec for key, spec in v5.SCANNER_OPS.items() if key not in scanner}
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        self.assertEqual(v5.enabled({**previous, **scanner}, inventory.fail), frozenset(v5.SCANNER_OPS))
        ops = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / "src/native/ops"
        for module, (name, actions, scope, caller) in scanner.items():
            with self.subTest(module=module):
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({k: v for k, v in v5.SCANNER_OPS.items() if k != module}, inventory.fail)
                wrong = ("admin:ServerInfo",) if module.startswith("put_") else ("admin:ConfigUpdate",)
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**v5.SCANNER_OPS, module: (name, wrong, scope, caller)}, inventory.fail)
                body = inventory.strip_comments((ops / f"{module}.rs").read_text(encoding="utf-8"))
                method = module.split("_")[0].upper()
                v5.check_route(method, body, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route(method, body.replace("/scanner/", "/other/"), inventory.fail)

    def test_local_kms_requires_the_complete_scoped_route_set(self):
        v5 = inventory.metadata_listing.admin_v5
        routes = {
            "get_v5_kms_local_backup_status": ("GetV5KmsLocalBackupStatus", "kms/localBackupStatus", "kms:Backup"),
            "post_v5_kms_local_backups": ("PostV5KmsLocalBackups", "kmsLocalBackups", "kms:Backup"),
            "post_v5_kms_local_restores_validate": ("PostV5KmsLocalRestoresValidate", "kmsLocalRestores:validate", "kms:Restore"),
            "post_v5_kms_local_restores": ("PostV5KmsLocalRestores", "kmsLocalRestores", "kms:Restore"),
            "post_v5_kms_local_restores_abort": ("PostV5KmsLocalRestoresAbort", "kmsLocalRestores:abort", "kms:Restore"),
        }
        previous = {key: spec for key, spec in v5.KMS_LOCAL_OPS.items() if key not in routes}
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        expected = {module: (name, (action,), "Service", False) for module, (name, _, action) in routes.items()}
        self.assertEqual(v5.enabled({**previous, **expected}, inventory.fail), frozenset(v5.KMS_LOCAL_OPS))
        for module, (name, suffix, action) in routes.items():
            with self.subTest(module=module):
                method = module.split("_")[0].upper()
                self.assertEqual(v5.ROUTES.get(name), (method, "/rustfs/admin/v5/" + suffix))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({k: v for k, v in v5.OPS.items() if k != module}, inventory.fail)
                other = "kms:Restore" if action == "kms:Backup" else "kms:Backup"
                for invalid in [(name, (other,), "Service", False), (name, (action,), "Bucket", False),
                                (name, (action,), "Service", True)]:
                    with self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: invalid}, inventory.fail)

    def test_top_locks_requires_the_service_lock_permission_and_canonical_get_route(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        module = "get_v5_top_locks"
        name = "GetV5TopLocks"
        action = "admin:TopLocksInfo"
        path = "/rustfs/admin/v5/topLocks"
        self.assertEqual(v5.ROUTES.get(name), ("GET", path))
        self.assertEqual(v5.OPS.get(module), (name, (action,), "Service", False))
        self.assertEqual(v5.enabled(v5.SERVER_LICENSE_OPS, inventory.fail), frozenset(v5.SERVER_LICENSE_OPS))
        self.assertEqual(v5.enabled(v5.OPS, inventory.fail), frozenset(v5.OPS))
        for invalid in [(name, ("admin:ServerInfo",), "Service", False), (name, (action,), "Bucket", False),
                        (name, (action,), "Service", True)]:
            with self.assertRaises(inventory.InventoryError):
                v5.enabled({**v5.OPS, module: invalid}, inventory.fail)
        source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
        body = inventory.strip_comments(source.read_text(encoding="utf-8"))
        v5.check_route("GET", body, inventory.fail)
        for old, new in [("/v5/topLocks", "/v5/locks"), ("RequestBodyMode::None", "RequestBodyMode::Full"),
                         ("BodyKind::NotRead", "BodyKind::Buffered"), ("caller_secret: false", "caller_secret: true")]:
            with self.subTest(new=new), self.assertRaises(inventory.InventoryError):
                v5.check_route("GET", body.replace(old, new), inventory.fail)
        with self.assertRaises(inventory.InventoryError):
            v5.check_route("POST", body, inventory.fail)

    def test_engine_reads_require_both_scopes_and_exact_get_routes(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        reads = {
            "get_v5_bucket_engines": ("GetV5BucketEngines", "bucketEngines", "Service",
                                      ("s3:ListAllMyBuckets", "s3:ListBucket", "s3:GetBucketLocation")),
            "get_v5_buckets_by_bucket_engine": ("GetV5BucketsByBucketEngine", "buckets/{bucket}/engine", "Bucket",
                                                ("s3:GetBucketLocation",)),
        }
        previous = {key: value for key, value in v5.OPS.items() if key not in reads}
        revoke = "post_v5_access_keys_revoke_sessions"
        self.assertEqual(previous.get(revoke), ("PostV5AccessKeysRevokeSessions", ("admin:RemoveServiceAccount",), "Service", False))
        with self.assertRaises(inventory.InventoryError):
            v5.enabled({key: value for key, value in v5.OPS.items() if key != revoke}, inventory.fail)
        self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
        for module, (name, suffix, scope, actions) in reads.items():
            with self.subTest(module=module):
                self.assertEqual(v5.ROUTES.get(name), ("GET", f"/rustfs/admin/v5/{suffix}"))
                self.assertEqual(v5.OPS.get(module), (name, actions, scope, False))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**previous, module: v5.OPS[module]}, inventory.fail)
                other = "Service" if scope == "Bucket" else "Bucket"
                for invalid in [(name, actions, other, False), (name, ("s3:GetObject",), scope, False),
                                (name, actions, scope, True)]:
                    with self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: invalid}, inventory.fail)
                source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
                body = inventory.strip_comments(source.read_text(encoding="utf-8"))
                v5.check_route("GET", body, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("POST", body, inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("GET", body.replace("/v5/", "/v4/"), inventory.fail)
