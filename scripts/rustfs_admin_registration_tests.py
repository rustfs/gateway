# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Check bucket provisioning and group registrations against the V5 permission history."""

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
