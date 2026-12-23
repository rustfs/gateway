#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Verify the native v5 reads that defer serving-instance authorization to the handler."""

import re

INITIAL_READS = {
    "get_v5_account": ("GetV5Account", ("rustfs:GetAccountV5",), "Service", True),
    "get_v5_api_capabilities": ("GetV5ApiCapabilities", ("rustfs:GetApiCapabilities",), "Service", True),
    "get_v5_storage_units": ("GetV5StorageUnits", ("rustfs:GetStorageUnitsV5",), "Service", True),
    "get_v5_buckets_by_bucket_quota": ("GetV5BucketsByBucketQuota", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
}
SERVER_READS = {
    "get_v5_release_info": ("GetV5ReleaseInfo", ("admin:ServerInfo",), "Service", False),
    "get_v5_runtime_capabilities": ("GetV5RuntimeCapabilities", ("admin:ServerInfo",), "Service", False),
}
OPS = {
    **INITIAL_READS,
    **SERVER_READS,
    "get_v5_buckets_by_bucket_kv_overview": ("GetV5BucketsByBucketKvOverview", ("s3:GetObject",), "Bucket", False),
    "get_v5_buckets_by_bucket_quota_stats": ("GetV5BucketsByBucketQuotaStats", ("s3:GetBucketQuota", "admin:SetBucketQuota"), "Bucket", False),
}


def check_route(method, source, fail):
    """Check the mounted row and the runtime specification as well as the inventory record."""
    normalized = " ".join(source.split())
    path = re.search(r'\bpath: "(/rustfs/admin/v5/[^"]+)", alias: None, query: None,', normalized)
    if method != "GET" or not path:
        fail("native authority: v5 requires a RustFS-only GET")
    template = path[1].replace("{bucket}", "{+bucket}")
    row = 'pub static ROWS: &[ClaimedRow] = &[ClaimedRow { template: "' + template + '", selector: SELECTOR, }];'
    if row not in normalized:
        fail("native authority: v5 requires one canonical route")
    if "{bucket}" in path[1] and not all(part in normalized for part in (
        'pub const BUCKET: BucketParam = BucketParam::Path("bucket");',
        "const BUCKET: Option<BucketParam> = Some(BUCKET);",
        "bucket: Some(BUCKET),",
    )):
        fail("native authority: v5 bucket reads must use the path bucket")
    if "const REQUEST_BODY: RequestBodyMode = RequestBodyMode::None;" not in normalized or "request_body: BodyKind::NotRead," not in normalized:
        fail("native authority: v5 reads must not consume a request body")
    if "static SPEC: OperationSpec = admin::spec(NAME, AUTH, false);" not in normalized or "caller_secret: false," not in normalized:
        fail("native authority: v5 must not request a caller secret")


def enabled(op_specs, fail):
    mounted = {module: spec for module, spec in op_specs.items() if re.match(r"[a-z]+_v5_", module)}
    if mounted and mounted not in (INITIAL_READS, OPS):
        fail("native authority: unsupported v5 operations or authorization requirements")
    return frozenset(mounted)


def auth_read_branch(mounted):
    reads = " | ".join(f"ops::{module}::NAME" for module in ["get_v3_storage_units", *sorted(mounted)])
    return re.escape(f"if matches!( request.operation, {reads} ) {{ permission(request)?; return Ok(()); }}") + r"\s*"


def permissions_prefix(body, mounted, fail):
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
    """.split())
    if "get_v5_buckets_by_bucket_quota_stats" in mounted:
        bucket_arms = " ".join(f"ops::{module}::NAME => Some(ops::{module}::AUTH),"
                               for module in sorted(mounted) if OPS[module][2] == "Bucket")
        prefix += " let v5_bucket = match request.operation { " + bucket_arms + " _ => None, };"
        prefix += " if let Some(auth) = v5_bucket { if auth.actions().contains(&request.action)"
        permission, error = "BucketRead", "unexpected v5 bucket read authorization requirement"
    else:
        prefix += " if request.operation == ops::get_v5_buckets_by_bucket_quota::NAME {"
        prefix += " if request.action == ops::get_v5_buckets_by_bucket_quota::AUTH.action"
        permission, error = "BucketQuotaRead", "unexpected quota read authorization requirement"
    prefix += " " + " ".join("""
        && request.resource == ResourceShape::Bucket
        && request.bucket.is_some() && request.route_bucket == request.bucket
        && request.subject.is_none() && request.key.is_none() && request.route_key.is_none()
        && request.version_id.is_none() && request.copy_source_identity.is_none()
    """.split())
    prefix += f' {{ return Ok(Permission::{permission}); }} return Err(s3_error!(AccessDenied, "{error}")); }}'
    if not body.startswith(prefix + " "):
        fail("native authority: missing or unsupported v5 caller or bucket permission")
    return body[len(prefix):].lstrip()
