#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Verify the native v5 reads that defer serving-instance authorization to the handler."""

import re

OPS = {
    "get_v5_account": ("GetV5Account", ("rustfs:GetAccountV5",), "Service", True),
    "get_v5_api_capabilities": ("GetV5ApiCapabilities", ("rustfs:GetApiCapabilities",), "Service", True),
    "get_v5_storage_units": ("GetV5StorageUnits", ("rustfs:GetStorageUnitsV5",), "Service", True),
    "get_v5_buckets_by_bucket_quota": ("GetV5BucketsByBucketQuota", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
}


def check_route(method, source, fail):
    """Check the mounted row and the runtime specification as well as the inventory record."""
    normalized = " ".join(source.split())
    path = re.search(r'\bpath: "(/rustfs/admin/v5/[^"]+)", alias: None,', normalized)
    if method != "GET" or not path:
        fail("native authority: v5 requires a RustFS-only GET")
    template = path[1].replace("{bucket}", "{+bucket}")
    row = 'pub static ROWS: &[ClaimedRow] = &[ClaimedRow { template: "' + template + '", selector: SELECTOR, }];'
    if row not in normalized:
        fail("native authority: v5 requires one canonical route")
    if "static SPEC: OperationSpec = admin::spec(NAME, AUTH, false);" not in normalized or "caller_secret: false," not in normalized:
        fail("native authority: v5 must not request a caller secret")


def enabled(op_specs, fail):
    mounted = {module: spec for module, spec in op_specs.items() if re.match(r"[a-z]+_v5_", module)}
    if mounted and mounted != OPS:
        fail("native authority: unsupported v5 operations or authorization requirements")
    return bool(mounted)


def auth_read_branch():
    reads = " | ".join(f"ops::{module}::NAME" for module in ["get_v3_storage_units", *sorted(OPS)])
    return re.escape(f"if matches!( request.operation, {reads} ) {{ permission(request)?; return Ok(()); }}") + r"\s*"


def permissions_prefix(body, fail):
    arms = " ".join(f"ops::{module}::NAME => Some(ops::{module}::AUTH.action),"
                    for module, (_, _, _, caller) in OPS.items() if caller)
    prefix = "let v5_caller = match request.operation { " + arms + " _ => None, }; " + " ".join("""
        if let Some(action) = v5_caller {
            if request.action == action && request.resource == ResourceShape::Service
                && matches!(request.subject, Some(Subject::Caller))
                && request.bucket.is_none() && request.route_bucket.is_none()
                && request.key.is_none() && request.route_key.is_none() && request.version_id.is_none()
                && request.copy_source_identity.is_none()
            { return Ok(Permission::Caller); }
            return Err(s3_error!(AccessDenied, "v5 service reads require the caller subject"));
        }
        if request.operation == ops::get_v5_buckets_by_bucket_quota::NAME {
            if request.action == ops::get_v5_buckets_by_bucket_quota::AUTH.action
                && request.resource == ResourceShape::Bucket
                && request.bucket.is_some() && request.route_bucket == request.bucket
                && request.subject.is_none() && request.key.is_none() && request.route_key.is_none()
                && request.version_id.is_none() && request.copy_source_identity.is_none()
            { return Ok(Permission::BucketQuotaRead); }
            return Err(s3_error!(AccessDenied, "unexpected quota read authorization requirement"));
        }
    """.split())
    if not body.startswith(prefix + " "):
        fail("native authority: missing or unsupported v5 caller or bucket permission")
    return body[len(prefix):].lstrip()
