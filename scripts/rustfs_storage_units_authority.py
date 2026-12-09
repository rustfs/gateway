#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Recognize the serving-instance admission contract of the two native storage-unit operations."""

import re

READ = "get_v3_storage_units"
WRITE = "put_v3_storage_units"
OPS = {READ, WRITE}


def enabled(modules, fail):
    present = OPS.intersection(modules)
    if present and present != OPS:
        fail("native authority: storage units requires both native operations")
    return bool(present)


def dialect_contract(op_specs, admin_actions, fail):
    expected = {
        READ: ("GetV3StorageUnits", ("rustfs:ReadStorageUnits",), "Service", True),
        WRITE: ("PutV3StorageUnits", ("admin:ConfigUpdate",), "Service", False),
    }
    if any(op_specs[module] != spec for module, spec in expected.items()):
        fail("native authority: unexpected storage units route requirements")
    if admin_actions and admin_actions.get("ConfigUpdateAdminAction") != "admin:ConfigUpdate":
        fail("native authority: storage units write requires ConfigUpdate")


def _pattern(source):
    # Whitespace and formatter line breaks are irrelevant; literals and tokens are not.
    return r"\s*".join(re.escape(token) for token in re.findall(r'"[^"]*"|\w+|[^\s]', source))


def auth_branch():
    return _pattern("""
        if request.operation == ops::get_v3_storage_units::NAME || request.operation == ops::put_v3_storage_units::NAME {
            let permission = permission(request)?;
            let transport = context.server_extensions();
            let mut extensions = Extensions::new();
            extensions.insert(Arc::clone(server_ctx));
            if let Some(peer) = transport.get::<Option<RemoteAddr>>() { extensions.insert(*peer); }
            if let Some(client) = transport.get::<ClientInfo>() { extensions.insert(client.clone()); }
            let envelope = RequestEnvelope::from_parts(
                RequestHead {
                    method: head.method.clone(), uri: head.uri.clone(), headers, credentials: Some(credentials),
                    region: None, service: Some("s3".to_owned()),
                },
                extensions,
            );
            match permission {
                Permission::StorageUnitsRead => {
                    authenticate_envelope_credentials_with_context(
                        envelope.credentials().ok_or_else(|| s3_error!(AccessDenied, "authentication required"))?,
                        &envelope,
                    ).await?;
                }
                Permission::Admin { action, bucket: None } => {
                    authorize_admin_envelope_with_context_and_scope(
                        &envelope, vec![action], AdminResourceScope::bucket_object("", ""),
                    ).await?;
                }
                _ => return Err(s3_error!(InternalError, "unexpected storage units authorization")),
            }
            return Ok(());
        }
    """) + r"\s*"


def permissions_prefix(body, fail):
    for module, subject, verdict, operation in [
        (READ, "matches!(request.subject, Some(Subject::Caller))", "Permission::StorageUnitsRead", "read"),
        (WRITE, "request.subject.is_none()", """
            Permission::Admin { action: Action::AdminAction(AdminAction::ConfigUpdateAdminAction), bucket: None, }
        """, "update"),
    ]:
        prefix = _pattern(f"""
            if request.operation == ops::{module}::NAME {{
                if request.action == ops::{module}::AUTH.action && request.resource == ResourceShape::Service
                    && {subject} && request.bucket.is_none() && request.key.is_none() && request.version_id.is_none()
                    && request.route_bucket.is_none() && request.route_key.is_none() && request.copy_source_identity.is_none()
                {{
                    return Ok({verdict});
                }}
                return Err(s3_error!(AccessDenied, "unexpected storage units {operation} authorization requirement"));
            }}
        """)
        match = re.match(prefix + r"\s*", body)
        if not match:
            fail(f"native authority: missing or unsupported storage units {operation} permission")
        body = body[match.end():]
    return body
