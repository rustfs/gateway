#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Recognize serving-instance admission for storage units and server licenses."""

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


def auth_read_branch():
    return _pattern("""
        if request.operation == ops::get_v3_storage_units::NAME {
            permission(request)?;
            return Ok(());
        }
    """) + r"\s*"


def licenses_enabled(op_specs, fail):
    expected = {
        "get_v3_license": ("GetV3License", ("admin:ServerInfo",), "Service", False),
        "put_v3_license": ("PutV3License", ("admin:ConfigUpdate",), "Service", False),
    }
    if not expected.keys() & op_specs.keys():
        return False
    if any(op_specs.get(module) != spec for module, spec in expected.items()):
        fail("native authority: both license operations must use their exact service permissions")
    return True


def auth_branch(licenses=False):
    condition = """
        if request.operation == ops::put_v3_storage_units::NAME {
            permission(request)?;
    """
    license_check = ""
    if licenses:
        condition = """
            if matches!(request.operation,
                ops::put_v3_storage_units::NAME | ops::get_v3_license::NAME | ops::put_v3_license::NAME
            ) {
                let required = permission(request)?;
        """
        license_check = """
            if request.operation != ops::put_v3_storage_units::NAME {
                let Permission::Admin { action, bucket: None } = required else {
                    return Err(s3_error!(AccessDenied));
                };
                authorize_admin_envelope_with_context_and_scope(
                    &envelope, vec![action], AdminResourceScope::bucket_object("", "")
                ).await?;
                return Ok(());
            }
        """
    return _pattern(condition + """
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
    """ + license_check + """
            let permit = AuthorizedStorageUnitsUpdate::authorize(&envelope).await?;
            return head.record_storage_units_update(permit);
        }
    """) + r"\s*"


def read_authority(source, block, close, fail):
    """Follow both read handlers to their common scoped credential check on a v5 host."""
    def handler(kind):
        return block(source, rf"#\[async_trait::async_trait\]\s*impl Operation for {kind}\s*\{{",
                     "storage units read handler", close, fail)

    legacy = handler("GetStorageUnitsHandler")
    if "GetStorageUnitsV5Handler" not in source:
        return legacy

    signature = "async fn call(&self, req: AdminRequest, _params: Params<'_, '_>) -> S3Result<AdminResponse> {"
    if not re.fullmatch(_pattern(signature + """
            let (preference, _) = read_preference(&req).await?;
            json_response(&preference, req.headers().get("x-request-id"))
        }"""), legacy):
        fail("native authority: unsupported legacy storage units read delegation")
    if not re.match(_pattern(signature + """
            if req.uri().query().is_some_and(|query| !query.is_empty()) {
                return Err(s3_error!(InvalidArgument, "storageUnits takes no query parameters"));
            }
            let (StorageUnitsResponse { mode, can_update }, etag) = read_preference(&req).await?;
        """), handler("GetStorageUnitsV5Handler")):
        fail("native authority: unsupported v5 storage units read delegation")
    shared = block(source, r"\basync fn read_preference\(req: &AdminRequest\) -> S3Result<\(StorageUnitsResponse, Option<String>\)> \{",
                   "storage units shared read", close, fail)
    if not re.match(_pattern("""
        let credentials = req.credentials().ok_or_else(|| s3_error!(AccessDenied, "authentication required"))?;
        let (caller, is_owner) = authenticate_envelope_credentials_with_context(credentials, req.envelope()).await?;
    """), shared):
        fail("native authority: unsupported storage units shared credentials")
    return shared


def handoff_contract(sources, fail):
    """Attest the scoped permit producer and the native handler that consumes it."""
    fragments = {
        "slot": """
            storage_units_update: (request.method() == Method::PUT
                && matches!(request.uri().path(), "/rustfs/admin/v3/storage-units" | "/minio/admin/v3/storage-units"))
            .then(|| Arc::new(OnceLock::new())),
        """,
        "record": """
            self.storage_units_update.as_deref()
                .ok_or_else(|| s3_error!(InternalError, "storage units admission was not attached"))?
                .set(Mutex::new(Some(permit)))
                .map_err(|_| s3_error!(InternalError, "storage units update was already admitted"))
        """,
        "take": """
            self.storage_units_update.as_deref().and_then(OnceLock::get)
                .ok_or_else(|| s3_error!(AccessDenied, "storage units update was not admitted"))?
                .lock().map_err(|_| s3_error!(InternalError, "storage units admission is unavailable"))?
                .take().ok_or_else(|| s3_error!(AccessDenied, "storage units update was not admitted"))
        """,
        "dispatch": """
            if O::NAME == rustfs_gateway_dialect_rustfs_admin::native::ops::put_v3_storage_units::NAME {
                let head = request.context().transport_extensions().get::<ClaimedHead>()
                    .ok_or_else(|| handler_error(s3_error!(InternalError, "storage units request head is unavailable")))?;
                let update = head.take_storage_units_update().map_err(handler_error)?;
                let response = update.apply(request.into_input().into_admin_body(), envelope.headers().get("x-request-id"))
                    .await.map_err(handler_error)?;
                return respond(response, false);
            }
        """,
        "read": """
            let (caller, is_owner) = authenticate_envelope_credentials_with_context(credentials, req.envelope()).await?;
            let can_update = match authorize_authenticated_admin_envelope_with_context_and_scope(
                req.envelope(), &caller, is_owner, vec![Action::AdminAction(AdminAction::ConfigUpdateAdminAction)],
                AdminResourceScope::bucket_object("", ""),
            ).await { Ok(_) => true, Err(error) if error.code() == &S3ErrorCode::AccessDenied => false,
                Err(error) => return Err(error), };
        """,
        "write": """
            let context = app_context_from_envelope(envelope);
            authorize_admin_envelope_with_context_and_scope(envelope,
                vec![Action::AdminAction(AdminAction::ConfigUpdateAdminAction)],
                AdminResourceScope::bucket_object("", ""),
            ).await?;
        """,
    }
    for name, expected in fragments.items():
        source = sources[name].strip()
        pattern = _pattern(expected)
        if name in ("record", "take"):
            valid = re.fullmatch(pattern, source) is not None
        else:
            valid = len(re.findall(pattern, source)) == 1
        if name == "read":
            valid = valid and source.count("authenticate_envelope_credentials_with_context(") == 1
        if name == "write" and not valid:
            # Hosts with replay receipts bind the scoped permit to the caller.
            bound = expected.replace("authorize_admin_envelope_", "let credential = authorize_admin_envelope_") + """
                let update = Self {
                    caller: super::operation_claims_v5::credential_digest(&credential),
                    context: context.ok_or_else(|| s3_error!(ServiceUnavailable, "storage layer not initialized"))?,
                    slot: envelope.server_context().cloned(),
                };
                update.active_store()?;
                Ok(update)
            """
            valid = re.fullmatch(_pattern(bound), source) is not None
        if not valid:
            fail(f"native authority: unsupported storage units {name} handoff")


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
