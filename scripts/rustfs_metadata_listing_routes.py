#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Read the legacy query extensions or the separate S3 and control-plane extension tables.

The legacy reader accepts exactly one shape:
a GET-only selector over a bucket, gated on the first `metadata` value being `true`, whose arms
each name one listing operation by one query rule, and an access check that maps each operation to
one `S3Action`. Anything else fails instead of producing a row. The inventory supplies its
literal-aware delimiter reader; no RustFS runtime is imported.
"""

import json
import os
import re
import subprocess
import tomllib

import rustfs_admin_v5_authority as admin_v5
import rustfs_listing_handler as listing_handler
import rustfs_storage_units_authority as storage_units

METADATA_ROUTE = "rustfs/src/app/metadata_route.rs"
SELECTOR = "metadata_operation"
ACCESS = "check_metadata_access"
ENUM = "MetadataOperation"
GATE = re.compile(r'if\s+query_value\(query,\s*"metadata"\)\.as_deref\(\)\s*!=\s*Some\("true"\)\s*\{\s*return\s+None;\s*\}')
ARM = re.compile(
    r'(?:if|else\s+if)\s+(?P<cond>[^{]*?)\s*\{\s*' + ENUM + r'::(?P<variant>\w+)\s*\}'
)
PRESENT = re.compile(r'^query_has\(query,\s*"([^"]+)"\)$')
EQUALS = re.compile(r'^query_value\(query,\s*"([^"]+)"\)\.as_deref\(\)\s*==\s*Some\("([^"]*)"\)$')


def body_of(text, function, relative, fail, close):
    match = re.search(rf"fn {function}\([^{{]*\{{", text)
    if not match:
        fail(f"{relative}: {function} not found")
    return text[match.end():close(text, match.end() - 1, "{", "}")]


def metadata_listing_routes(text, relative, fail, close):
    """The metadata listing rows, in the order the selector tries them."""
    body = body_of(text, SELECTOR, relative, fail, close)
    if not re.search(r"if\s+method\s*!=\s*Method::GET\s*\{\s*return\s+None;\s*\}", body):
        fail(f"{relative}: {SELECTOR} is not GET-only")
    if "bucket_from_request(" not in body:
        fail(f"{relative}: {SELECTOR} does not address a bucket through bucket_from_request")
    gate = GATE.search(body)
    if not gate:
        fail(f"{relative}: {SELECTOR} has no exact metadata=true gate")
    rows = []
    for arm in ARM.finditer(body, gate.end()):
        condition = re.sub(r"\s+", " ", arm.group("cond")).strip()
        present, equals = PRESENT.match(condition), EQUALS.match(condition)
        if present:
            discriminator = {"key": present.group(1), "rule": "present"}
        elif equals:
            discriminator = {"key": equals.group(1), "rule": f"equals:{equals.group(2)}"}
        else:
            fail(f"{relative}: unreadable {ENUM} arm condition {condition!r}")
        rows.append({
            "name": f"{ENUM}::{arm.group('variant')}",
            "method": "GET",
            "target": "bucket",
            "query_discriminator": discriminator,
            "query_requires": [{"key": "metadata", "rule": "equals:true"}],
            "claimed_by": METADATA_ROUTE,
            "auth_mode": "custom",
            "auth_detail": "SignedOrAnonymousThenBucketListing",
        })
    named = re.findall(rf"{ENUM}::(\w+)", body[gate.end():])
    if not rows or [row["name"] for row in rows] != [f"{ENUM}::{variant}" for variant in named]:
        fail(f"{relative}: unreadable {ENUM} arms {named}")
    access = body_of(text, ACCESS, relative, fail, close)
    actions = dict(re.findall(rf"{ENUM}::(\w+)\s*=>\s*S3Action::(\w+)", access))
    for row in rows:
        variant = row["name"].split("::", 1)[1]
        if variant not in actions:
            fail(f"{relative}: no authorisation action for {row['name']}")
        row["iam_action_enum"], row["iam_action"] = "S3Action", actions[variant]
    return rows


NATIVE_HANDLER = "rustfs/src/server/gateway_handlers/metadata_listing.rs"
NATIVE_STACK = "rustfs/src/server/gateway_stack.rs"
NATIVE_ACCESS = "rustfs/src/app/metadata_listing.rs"
DIALECT_PACKAGE = "rustfs-gateway-dialect-rustfs-admin"
DIALECT_DIR = "crates/dialect-rustfs-admin"


def locked_revision(text, fail):
    try:
        packages = [p for p in tomllib.loads(text).get("package", []) if p.get("name") == DIALECT_PACKAGE]
    except tomllib.TOMLDecodeError as error:
        fail(f"Cargo.lock: {error}")
    if len(packages) != 1:
        fail(f"Cargo.lock: expected one {DIALECT_PACKAGE}")
    pin = re.fullmatch(r"git\+https://github\.com/rustfs/gateway(?:\.git)?\?rev=([a-f0-9]{40})#\1",
                       packages[0].get("source", ""))
    if not pin:
        fail(f"Cargo.lock: {DIALECT_PACKAGE} must name one exact rustfs/gateway commit")
    return pin[1]


def one(pattern, text, label, fail):
    found = list(re.finditer(pattern, text, re.S))
    if len(found) != 1:
        fail(f"metadata listings: expected one {label}")
    return found[0]


def typed_route(text, kind, fail, split):
    """Read the executable route, checking its type bindings and its human-readable overlay."""
    def require(pattern, what):
        return one(pattern, text, f"{kind} {what}", fail)

    require(rf'pub const NAME: &str = "rustfs:{kind}";', "name")
    auth = require(r'pub const AUTH: AuthRequirement =\s*AuthRequirement::new\("([\w:-]+)", ResourceShape::(\w+)\)'
                   r'(?:\.with_version_requirement\(&([A-Z_]+)\))?;', "authorization")
    action, resource, version = auth.groups()
    version_action = None
    if version:
        version_action = require(rf'pub static {version}: AuthRequirement = AuthRequirement::new\("([\w:-]+)", '
                                 rf'ResourceShape::{resource}\);', "version authorization")[1]
    require(r"static SPEC: OperationSpec = admin::spec\(NAME, AUTH, false\);", "authorized spec")
    floor = require(r"static FLOOR: OperationFloor = admin::(listing_floor|floor|presigned_floor)\(NAME\)"
                    r"(\.with_signed_event_list\(\))?;", "operation floor")
    impl = require(rf"impl Operation for {kind}\s*\{{(.*?)\n\s*\}}\s*(?:impl|pub|$)", "operation implementation")[1]
    for pattern in (r"const NAME: &'static str = NAME;", r"fn spec\(\) -> &'static OperationSpec\s*\{\s*&SPEC\s*\}",
                    r"fn floor\(\) -> &'static OperationFloor\s*\{\s*&FLOOR\s*\}"):
        one(pattern, impl, f"{kind} operation binding", fail)
    require(rf"impl ExtensionOperation for {kind}\s*\{{\s*const ROUTE: DialectRoute = ROUTE;\s*\}}", "route binding")
    shapes = {"Service": "/", "Bucket": "/{Bucket}", "Object": "/{Bucket}/{Key+}"}
    if resource not in shapes:
        fail(f"{kind}: unsupported authorization target {resource}")
    route = require(r'pub const ROUTE: DialectRoute = DialectRoute\s*\{\s*precedence: (\d+),\s*'
                    rf'selector: SELECTOR,\s*path_shape: "{re.escape(shapes[resource])}",\s*shadows: SHADOWS,\s*\}};',
                    "route")
    precedence = int(route[1])
    overlay = require(r"pub const OVERLAY_ROW: OverlayRow = OverlayRow\s*\{(.*?)\};", "overlay")[1]
    displayed_action = action if version_action is None else f"{action}; versionId: {version_action}"
    for pattern in (r"\bname: NAME,", rf"\bprecedence: {precedence},", rf'\baction: "{re.escape(displayed_action)}",',
                    rf"\bresource: ResourceShape::{resource},", r"\banonymous: false,"):
        one(pattern, overlay, f"{kind} overlay binding", fail)
    preds = split(require(r"pub static SELECTOR: &\[Predicate\] = &\[(.*?)\];", "selector")[1])
    method = re.fullmatch(r"Predicate::Method\(http::Method::(GET|PUT)\)", preds[0]) if preds else None
    if len(preds) < 3 or not method or preds[1] != f"Predicate::Target(TargetKind::{resource})":
        fail(f"{kind}: unsupported route predicates")
    queries = []
    display = [f"Method({method[1]})", f"Target({resource})"]
    for pred in preds[2:]:
        rule = re.fullmatch(r'Predicate::QueryPresent\("([\w-]+)"\)|Predicate::QueryEquals\("([\w-]+)",\s*"([\w-]*)"\)', pred)
        if not rule:
            fail(f"{kind}: unsupported query predicate")
        key, verb = (rule[1], "present") if rule[1] else (rule[2], "equals:" + rule[3])
        queries.append({"key": key, "rule": verb})
        display.append(f'QueryPresent("{key}")' if verb == "present" else f'QueryEquals("{key}", "{verb[7:]}")')
    if f'selector: {json.dumps(" ∧ ".join(display), ensure_ascii=False)},' not in overlay:
        fail(f"{kind}: overlay and executable selector disagree")
    result = dict(name=f"rustfs:{kind}", method=method[1], target=resource.lower(), precedence=precedence,
                  query_discriminator=queries[0], query_requires=queries[1:], iam_action_wire=action,
                  floor=floor[1] + (floor[2] or ""))
    if version_action:
        result["version_iam_action_wire"] = version_action
    return result


def verify_listing(row, action, fail):
    if (row["method"], row["target"], row["floor"], row["iam_action_wire"]) != ("GET", "bucket", "listing_floor", action):
        fail(f"{row['name']}: route does not match the host's authorized bucket listing")
    if ("version_iam_action_wire" in row or row["query_requires"] != [{"key": "metadata", "rule": "equals:true"}]
            or row["query_discriminator"]["key"] == "metadata"):
        fail(f"{row['name']}: expected the additional metadata=true gate")


def direct_item(text, pattern, label, close, fail):
    """Locate one unconditional item in this Rust scope, ignoring the contents of nested items."""
    # Keep offsets intact so callers can recover the real body from the matched opening brace.
    top = list(text)
    for match in re.finditer(r'"(?:\\.|[^"\\])*"|\{', text):
        start = match.start()
        if top[start] == " ":
            continue
        if text[start] == '"':
            top[start:match.end()] = " " * (match.end() - start)
            continue
        end = close(text, start, "{", "}")
        top[start + 1:end] = " " * (end - start - 1)
    scope = "".join(top)
    item = one(pattern, scope, label, fail)
    if scope[:item.start()].rstrip().endswith("]"):
        fail(f"{label}: conditional or redirected Rust item")
    return item


def published_table(source, table, close, split, fail):
    """Read the executed typed fold, its parallel overlay and the placement of each operation."""
    def block(text, pattern, label):
        opening = direct_item(text, pattern, label, close, fail).end() - 1
        return text[opening + 1:close(text, opening, "{", "}")]

    reducer = block(source, r"\bimpl ExtensionRouteFold for Declare\s*\{", "native declare reducer")
    if not re.fullmatch(r"\s*type Carry = DialectBuilder;\s*fn step<O: ExtensionOperation>\("
                        r"&mut self, builder: DialectBuilder, route: DialectRoute\) -> DialectBuilder\s*\{"
                        r"\s*builder\.declare::<O>\(route\)\s*\}\s*", reducer):
        fail("native declare reducer does not install the operation and its route")
    listener = block(source, rf"\bpub mod {table}\s*\{{", table)
    declare = block(listener, r"\bpub fn declare\(builder: super::DialectBuilder\) -> super::DialectBuilder\s*\{", table + " declare")
    if not re.fullmatch(r"\s*fold\(&mut super::Declare, builder\)\s*", declare):
        fail(f"{table}: unsupported declare wrapper")
    fold = block(listener, r"\bpub fn fold<F: super::ExtensionRouteFold>\(fold: &mut F, carry: F::Carry\) -> F::Carry\s*\{",
                 table + " typed fold")
    names = split(direct_item(listener, r"\bpub static ROWS: &\[OverlayRow\] = &\[([^\]]+)\];",
                              table + " rows", close, fail)[1])
    direct_item(listener, r"\buse crate::ops;", table + " ops", close, fail)
    rows = []
    shadowed_extensions = []
    for i, name in enumerate(names):
        module = re.fullmatch(r"(\w+)::ROW", name)
        if not module:
            fail(f"{table}: unsupported overlay element")
        stem = module[1]
        # Consume each step from the front, including the final returned carry. Dead, repeated,
        # reordered or skipped steps therefore cannot contribute a declaration.
        step = (r"\s*let carry\s*=\s*" if i + 1 < len(names) else r"\s*") + (
            rf"fold\.step::<ops::{stem}::(\w+)>\(\s*carry,\s*{stem}::ROUTE,?\s*\)"
        ) + (";" if i + 1 < len(names) else "")
        call = re.match(step, fold)
        if not call:
            fail(f"{table}: typed fold disagrees with overlay at {stem}")
        fold = fold[call.end():]
        item = block(listener, rf"\bmod {stem}\s*\{{", table + "/" + stem)
        direct_item(item, r"\buse crate::ops;", stem + " ops", close, fail)
        row = block(item, r"pub\(super\) const ROW: OverlayRow = OverlayRow\s*\{", stem + " overlay row")
        route = block(item, r"pub\(super\) const ROUTE: DialectRoute = DialectRoute\s*\{", stem + " typed route")
        placement = re.fullmatch(r'\s*precedence: (\d+),\s*evidence: &\[\s*"[^"]+",?\s*\],\s*'
                                 + rf"\.\.ops::{stem}::OVERLAY_ROW\s*", row)
        overlap = r'shadows\("[^"]+",\s*REASON_\d+\)'
        if not placement or not re.fullmatch(r"\s*precedence: ROW\.precedence,\s*shadows: &\[\s*"
                                            + rf"(?:{overlap}(?:,\s*{overlap})*,?\s*)?\],\s*"
                                            + rf"\.\.ops::{stem}::ROUTE\s*", route):
            fail(f"{table}: {stem} does not inherit the matching typed route and row")
        targets = re.findall(r'shadows\("([^"]+)",', route)
        if targets:
            helper = block(item, r"const fn shadows\(shadowed: &'static str, reason: &'static str\) -> ShadowingDecl\s*\{",
                           stem + " shadow declaration")
            if " ".join(helper.split()) != "ShadowingDecl { winner: ROW.name, shadowed, reason, evidence: ROW.evidence, }":
                fail(f"{table}: {stem} does not declare its own shadows")
        shadowed_extensions.append({target for target in targets if target.startswith("rustfs:")})
        rows.append((stem, call[1], int(placement[1])))
    if fold.strip() or not rows or any(len({row[i] for row in rows}) != len(rows) for i in range(3)):
        fail(f"{table}: duplicate or unconsumed extension declarations")
    if [row[2] for row in rows] != sorted(row[2] for row in rows):
        fail(f"{table}: extension order disagrees with precedence")
    later = set()
    for (_, kind, _), shadows in zip(reversed(rows), reversed(shadowed_extensions)):
        if not shadows <= later:
            fail(f"{table}: {kind} shadows an extension outside or ahead of its own table")
        later.add(f"rustfs:{kind}")
    return rows


def top_block(text, pattern, label, close, fail):
    opening = direct_item(text, pattern, label, close, fail).end() - 1
    return " ".join(text[opening + 1:close(text, opening, "{", "}")].split())


def native_read_branch(mounted, authorize, authority, close, fail):
    """Accept service authorization only for the literal cross-bucket replication target read."""
    if "check_native_target" not in authorize:
        return admin_v5.auth_read_branch(mounted)
    if "get_v5_buckets_by_bucket_replication_targets" not in mounted:
        fail("native authority: missing replication target listing")
    selector = direct_item(authority, r"\bconst CROSS_BUCKET_TARGETS: &str = \s*;",
                           "native_authority::CROSS_BUCKET_TARGETS", close, fail)
    if authority[selector.start():selector.end()] != 'const CROSS_BUCKET_TARGETS: &str = "/rustfs/admin/v5/buckets/-/replicationTargets";':
        fail("native authority: unexpected replication target collection selector")
    target = top_block(
        authority,
        r"\bfn check_native_target\(request: &AuthzRequest<'_>, method: &http::Method, path: &str\) -> S3Result<\(\)>\s*\{",
        "native_authority::check_native_target", close, fail,
    )
    if target != " ".join("""
        if path == CROSS_BUCKET_TARGETS {
            if method == http::Method::GET
                && request.operation == ops::get_v5_buckets_by_bucket_replication_targets::NAME
                && request.action == "admin:GetBucketTarget"
                && request.route_action == request.action
                && request.resource == ResourceShape::Service
                && request.target_origin == rustfs_gateway::TargetOrigin::Path
                && request.subject.is_none()
                && request.bucket.is_none()
                && request.route_bucket.is_none()
                && request.key.is_none()
                && request.route_key.is_none()
                && request.version_id.is_none()
                && request.copy_source_identity.is_none()
            { return Ok(()); }
            return Err(s3_error!(AccessDenied, "unexpected cross-bucket target listing requirement"));
        }
        permission(request).map(|_| ())
    """.split()):
        fail("native authority: unsupported cross-bucket target listing requirement")
    return admin_v5.auth_read_branch(mounted, check_target=True)


def native_hourly_permissions(permissions, op_specs, fail):
    operations = {
        "get_v4_buckets_by_bucket_lifecycle_hourly": "s3:GetLifecycleConfiguration",
        "put_v4_buckets_by_bucket_lifecycle_hourly": "s3:PutLifecycleConfiguration",
    }
    if not operations.keys() & op_specs.keys():
        return permissions, set()

    arms = []
    for module, action in operations.items():
        spec = op_specs.get(module)
        if spec is None or spec[1:] != ((action,), "Bucket", False):
            fail(f"native authority: hourly lifecycle operation {module} must declare {action} on a bucket")
        arms.append(f'ops::{module}::NAME => Some("{action}"),')
    prefix = ' '.join(f'''
        let lifecycle_action = match request.operation {{ {' '.join(arms)} _ => None, }};
        if let Some(action) = lifecycle_action {{
            if request.action != action || request.resource != ResourceShape::Bucket
                || request.bucket.is_none() || request.subject.is_some() {{
                return Err(s3_error!(AccessDenied, "unexpected hourly lifecycle authorization requirement"));
            }}
            return Ok(Permission::HourlyLifecycle);
        }}
    '''.split())
    if not permissions.startswith(prefix + ' '):
        fail("native authority: missing or unsupported hourly lifecycle bucket permission check")
    return permissions[len(prefix):].lstrip(), set(operations)


def native_replica_repair_permissions(permissions, op_specs, fail):
    operations = {
        "get_v3_replication_legacy_metadata": ("admin:ReplicationDiff", "Service"),
        "post_v3_replication_legacy_metadata": ("admin:RepairReplicationMetadata", "Service"),
        "post_v3_replication_replica_metadata_by_bucket": ("admin:RepairReplicationMetadata", "Bucket"),
        "post_v3_replication_replica_tags_by_bucket": ("s3:ReplicateTags", "Bucket"),
    }
    if not operations.keys() & op_specs.keys():
        return permissions, set()

    for module, (action, shape) in operations.items():
        spec = op_specs.get(module)
        if spec is None or spec[1:] != ((action,), shape, False):
            fail(f"native authority: replica repair operation {module} must declare {action} on {shape}")

    permission = re.match(
        r'let replica_repair = match request\.operation \{ (.*?) _ => None,? \}; '
        r'if let Some\(\(action, shape\)\) = replica_repair \{ '
        r'if request\.action != action \|\| request\.resource != shape '
        r'\|\| \(shape == ResourceShape::Bucket && request\.bucket\.is_none\(\)\) '
        r'\|\| request\.subject\.is_some\(\) \{ '
        r'return Err\(s3_error!\(AccessDenied, "[^"]+"\)\); \} '
        r'return Ok\(Permission::ReplicaRepair\); \}\s*',
        permissions,
    )
    if not permission:
        fail("native authority: missing or unsupported replica repair permission check")
    arms = permission[1]
    arm = re.compile(
        r'ops::([a-z0-9_]+)::NAME => '
        r'(?:\{ Some\(\("([\w:-]+)", ResourceShape::(\w+)\)\) \},?'
        r'|Some\(\("([\w:-]+)", ResourceShape::(\w+)\)\),?)\s*'
    )
    declared = {}
    cursor = 0
    while cursor < len(arms):
        parsed = arm.match(arms, cursor)
        if not parsed or parsed[1] in declared:
            fail("native authority: unreadable or duplicate replica repair permission arm")
        declared[parsed[1]] = (parsed[2] or parsed[4], parsed[3] or parsed[5])
        cursor = parsed.end()
    if declared != operations:
        fail("native authority: replica repair requirements disagree with the declared operations")
    return permissions[permission.end():], set(operations)


def native_claimed_routes(routes_src, authority_src, blob, has_lambda_fallback, admin_actions, strip, close, split, fail):
    """Verify mounted native claimed control-plane routes and their pre-body IAM authority."""
    if split(top_block(routes_src, r"\buse super::\{", "native_routes host imports", close, fail)) != ["Host", "NAME", "ROUTER"]:
        fail("native routes: unsupported host imports")
    if split(top_block(routes_src, r"\buse rustfs_gateway_dialect_rustfs_admin::\{",
                       "native_routes dialect imports", close, fail)) != ["AdminOperation", "native::ops"]:
        fail("native routes: unsupported dialect imports")
    shadows_fn = top_block(routes_src, r"\bconst fn shadows_control_plane\(winner: &'static str\) -> ShadowingDecl\s*\{",
                           "shadows_control_plane", close, fail)
    if not re.fullmatch(r'ShadowingDecl \{ winner, shadowed: NAME, reason: "[^"]+", evidence: &\[ROUTER\],? \}', shadows_fn):
        fail("native routes: unsupported shadows_control_plane declaration")
    macro_body = top_block(routes_src, r"\bmacro_rules!\s+native_routes\s*\{", "native_routes macro", close, fail)
    expected_macro = " ".join("""
        ($($module:ident::$operation:ident),+ $(,)?) => {
            const ROWS: &[OverlayRow] = &[$(ops::$module::OVERLAY_ROW),+];
            pub(super) fn declare(builder: DialectBuilder) -> DialectBuilder {
                $(
                    let builder = builder.declare_claimed::<ops::$module::$operation>(ClaimedRoute {
                        precedence: ops::$module::$operation::PRECEDENCE,
                        rows: ops::$module::$operation::rows(),
                        shadows: const { &[shadows_control_plane(ops::$module::NAME)] },
                        bucket_param: ops::$module::$operation::BUCKET,
                    });
                )+
                builder
            }
            pub(super) fn register(builder: ServiceBuilder, host: &Arc<Host>) -> ServiceBuilder {
                builder$(.register::<ops::$module::$operation, _>(Arc::clone(host)))+
            }
        };
    """.split())
    if macro_body != expected_macro:
        fail("native routes: unsupported native_routes! macro expansion")
    if top_block(routes_src, r"\bpub\(super\) fn append_rows\(rows: &mut Vec<OverlayRow>\)\s*\{",
                 "native_routes append_rows", close, fail) != "rows.extend_from_slice(ROWS);":
        fail("native routes: unsupported append_rows")
    if top_block(routes_src, r"\bpub\(super\) fn contains\(name: &str\) -> bool\s*\{",
                 "native_routes contains", close, fail) != "ROWS.iter().any(|row| row.name == name)":
        fail("native routes: unsupported contains")
    invoc = direct_item(routes_src, r"\bnative_routes!\s*\(([^()]*)\)\s*;",
                        "native_routes invocation", close, fail)[1]
    items = split(invoc)
    if not items:
        fail("native routes: empty native_routes! invocation")
    pairs = []
    for item in items:
        pair = re.fullmatch(r"([a-z][a-z0-9_]*)::([A-Z][A-Za-z0-9]*)", item)
        if not pair:
            fail(f"native routes: unreadable operation entry {item!r}")
        pairs.append((pair[1], pair[2]))
    if len({m for m, _ in pairs}) != len(pairs) or len({k for _, k in pairs}) != len(pairs):
        fail("native routes: duplicate operation in native_routes!")

    direct_item(strip(blob(DIALECT_DIR + "/src/native.rs")), r"\bpub mod ops;", "native.rs/ops", close, fail)
    native_ops_mod = strip(blob(DIALECT_DIR + "/src/native/ops.rs"))
    op_specs = {}
    for module, kind in pairs:
        direct_item(native_ops_mod, rf"\bpub mod {module};", f"native/ops/{module}", close, fail)
        op_src = strip(blob(f"{DIALECT_DIR}/src/native/ops/{module}.rs"))
        one(rf'pub const NAME: &str = "rustfs:{kind}";', op_src, f"{kind} name", fail)
        one(rf"\bimpl Operation for {kind}\b", op_src, f"{kind} Operation impl", fail)
        one(rf"\bimpl AdminOperation for {kind}\b", op_src, f"{kind} AdminOperation impl", fail)
        one(r"\bstatic FLOOR: OperationFloor = admin::floor\(NAME\);", op_src, f"{kind} operation floor", fail)
        sel_method = one(r"static SELECTOR: &\[Predicate\] = &\[Predicate::Method\(http::Method::([A-Z]+)\)\];",
                         op_src, f"{kind} selector", fail)[1]
        rec_method = one(r'\bmethod:\s*"([A-Z]+)",', op_src, f"{kind} record method", fail)[1]
        if sel_method != rec_method:
            fail(f"{kind}: selector method {sel_method} disagrees with record method {rec_method}")
        if module in admin_v5.OPS:
            admin_v5.check_route(sel_method, op_src, fail)
        if sel_method == "GET" and not has_lambda_fallback:
            fail(f"{kind}: GET native route requires GatewayStack Object Lambda fallback")
        auth_single = list(re.finditer(
            r'pub const AUTH: AuthRequirement =\s*AuthRequirement::new\("([\w:-]+)",\s*ResourceShape::(\w+)\)'
            r'(?:\.about_subject\(([A-Z_]+)\))?;',
            op_src,
            re.S,
        ))
        auth_any = list(re.finditer(
            r'pub const AUTH: AuthRequirement =\s*AuthRequirement::any_of\(\s*&\[([^\]]+)\],\s*ResourceShape::(\w+),?\s*\);',
            op_src,
            re.S,
        ))
        if len(auth_single) + len(auth_any) != 1:
            fail(f"metadata listings: expected one {kind} authorization")
        if auth_single:
            action_wire, resource_shape, subject_const = auth_single[0].groups()
            if subject_const:
                one(rf"\bpub const {subject_const}: SubjectRule = SubjectRule::Caller;",
                    op_src, f"{kind} caller subject", fail)
            actions_wire = (action_wire,)
            has_caller_subject = bool(subject_const)
        else:
            raw_actions, resource_shape = auth_any[0].groups()
            parsed_actions = []
            for part in split(raw_actions):
                lit = re.fullmatch(r'"([\w:-]+)"', part)
                if not lit:
                    fail(f"{kind}: unreadable any_of action {part!r}")
                parsed_actions.append(lit[1])
            if len(parsed_actions) < 2 or len(set(parsed_actions)) != len(parsed_actions):
                fail(f"{kind}: any_of requires distinct multiple actions")
            actions_wire = tuple(parsed_actions)
            has_caller_subject = False
        op_specs[module] = (kind, actions_wire, resource_shape, has_caller_subject)

    scoped = storage_units.enabled(op_specs, fail)
    v5 = admin_v5.enabled(op_specs, fail)
    licenses = bool(v5.intersection(admin_v5.LICENSE_OPS))
    if v5 and not scoped:
        fail("native authority: v5 reads require the scoped storage units host")
    if scoped:
        storage_units.dialect_contract(op_specs, admin_actions, fail)
    slot_arg = r",\s*server_ctx: &Arc<ServerContextSlot>,?" if scoped else ""
    auth_fn = top_block(
        authority_src,
        r"\bpub\(super\) async fn authorize\(\s*context: &RequestContext<'_>,\s*"
        r"request: &AuthzRequest<'_>,\s*head: &ClaimedHead" + slot_arg + r"\s*\) -> S3Result<\(\)>\s*\{",
        "native_authority::authorize",
        close,
        fail,
    )
    replicator_guard = (
        r"if request\.operation == ops::put_v3_site_replication_remove_v2::NAME \{ "
        r"reject_site_replicator_on_public_admin\(&credentials\)\?; \} "
        if "put_v3_site_replication_remove_v2" in op_specs
        else r""
    )
    reads = native_read_branch(v5, auth_fn, authority_src, close, fail) if v5 else storage_units.auth_read_branch()
    auth_pattern = (
        r'let identity = request \.identity \.filter\(\|identity\| context\.auth_scheme\(\) == AuthSchemeRef::SigV4Header '
        r'&& identity\.origin\(\) == IdentityOrigin::AccessKey\) '
        r'\.ok_or_else\(\|\| s3_error!\(AccessDenied, "[^"]+"\)\)\?; '
        + (reads if scoped else "")
        + r'let accepted = context \.headers\(\) \.ok_or_else\(\|\| s3_error!\(InternalError, "[^"]+"\)\)\?; '
        r"let mut headers = HeaderMap::new\(\); "
        r"for \(name, value\) in accepted\.iter_raw\(\) \{ headers\.append\(name\.clone\(\), value\.clone\(\)\); \} "
        r"if !headers\.contains_key\(header::HOST\) && let Some\(authority\) = head\.uri\.authority\(\) \{ "
        r"headers\.insert\( header::HOST, HeaderValue::from_str\(authority\.as_str\(\)\) "
        r'\.map_err\(\|_\| s3_error!\(InternalError, "[^"]+"\)\)\?,? \); \} '
        r"let session = get_session_token\(&head\.uri, &headers\)\.map\(str::to_owned\); "
        r"let credentials = RequestCredentials::without_secret_key\(identity\.access_key_id\(\)\.to_owned\(\), session\); "
        + (storage_units.auth_branch(licenses) if scoped else "")
        + r"let \(credentials, owner\) = authenticate_envelope_credentials\(&credentials\)\.await\?; "
        r"let Permission::Admin \{ action, bucket \} = permission\(request\)\? else \{ return Ok\(\(\)\); \}; "
        r"let extensions = context\.server_extensions\(\); "
        r"let peer = extensions\.get::<Option<RemoteAddr>>\(\)\.copied\(\)\.flatten\(\)\.map\(\|peer\| peer\.0\); "
        r"let source = RequestEnvelope::policy_source_addr_from\(peer, extensions\.get::<ClientInfo>\(\)\); "
        r"match bucket \{ "
        r"(?:Some\(bucket\) => \{ validate_admin_request_with_bucket\(&headers, &credentials, owner, false, vec!\[action\], source, bucket\)\.await\? \}"
        r"|Some\(bucket\) => validate_admin_request_with_bucket\(&headers, &credentials, owner, false, vec!\[action\], source, bucket\)\.await\?,) "
        r"None => validate_admin_request\(&headers, &credentials, owner, false, vec!\[action\], source\)\.await\?,? \} "
        + replicator_guard
        + r"Ok\(\(\)\)"
    )
    if not re.fullmatch(auth_pattern, auth_fn):
        fail("native authority: unsupported authorize implementation")

    perm_fn = top_block(
        authority_src,
        r"\bfn permission<'a>\(request: &AuthzRequest<'a>\) -> S3Result<Permission<'a>>\s*\{",
        "native_authority::permission",
        close,
        fail,
    )
    covered = set()
    if scoped:
        perm_fn = storage_units.permissions_prefix(perm_fn, fail)
        covered.update(storage_units.OPS)
    if "post_v4_account_permissions" in op_specs:
        caller_match = re.match(
            r'if request\.operation == ops::post_v4_account_permissions::NAME \{ '
            r'if request\.action == ops::post_v4_account_permissions::AUTH\.action '
            r'&& request\.resource == ResourceShape::Service '
            r'&& matches!\(request\.subject, Some\(Subject::Caller\)\) \{ '
            r'return Ok\(Permission::Caller\); \} '
            r'return Err\(s3_error!\(AccessDenied, "[^"]+"\)\); \}\s*',
            perm_fn,
        )
        if not caller_match:
            fail("native authority: missing caller-subject check for post_v4_account_permissions")
        perm_fn = perm_fn[caller_match.end():]
        covered.add("post_v4_account_permissions")
    legacy_mfa = []
    for method, vendor_action in (
        ("activate", "Activate"),
        ("disable", "Disable"),
        ("enroll", "Enroll"),
        ("recovery_codes", "RecoveryCodes"),
    ):
        module = f"post_v3_account_mfa_{method}"
        if module not in op_specs:
            continue
        expected = (f"PostV3AccountMfa{vendor_action}", (f"rustfs:AccountMfa{vendor_action}",), "Service", True)
        if op_specs[module] != expected:
            fail(f"native authority: {module} requires the caller subject and its registered action")
        legacy_mfa.append(module)
    if v5 or legacy_mfa:
        perm_fn = admin_v5.caller_permissions_prefix(perm_fn, v5, legacy_mfa, fail)
        covered.update(legacy_mfa)
    if v5:
        perm_fn, v5_covered = admin_v5.permissions_prefix(perm_fn, v5, admin_actions, fail)
        covered.update(v5_covered)
    perm_fn, hourly_covered = native_hourly_permissions(perm_fn, op_specs, fail)
    covered.update(hourly_covered)
    perm_fn, replica_covered = native_replica_repair_permissions(perm_fn, op_specs, fail)
    covered.update(replica_covered)
    perm_match = re.fullmatch(
        r"let \(action, shape\) = match request\.operation \{ (.*?) "
        r'_ => return Err\(s3_error!\(InternalError, "[^"]+"\)\),? \}; '
        r"let action = Action::AdminAction\(action\); "
        r"if request\.action != <&str>::from\(&action\) \|\| request\.resource != shape \|\| request\.subject\.is_some\(\) \{ "
        r'return Err\(s3_error!\(AccessDenied, "[^"]+"\)\); \} '
        r"let bucket = if shape == ResourceShape::Bucket \{ "
        r'Some\( request \.bucket \.ok_or_else\(\|\| s3_error!\(AccessDenied, "[^"]+"\)\)\? \.as_str\(\),? \) '
        r"\} else \{ None \}; "
        r"Ok\(Permission::Admin \{ action, bucket \}\)",
        perm_fn,
    )
    if not perm_match:
        fail("native authority: unsupported permission match structure")
    arms_text = perm_match[1].strip()
    arm_pattern = re.compile(
        r"(ops::[a-z0-9_]+::NAME(?:\s*\|\s*ops::[a-z0-9_]+::NAME)*)\s*=>\s*"
        r"(?:\{\s*\(\s*AdminAction::(\w+),\s*ResourceShape::(\w+),?\s*\)\s*\}(?:\s*,)?"
        r"|\(\s*AdminAction::(\w+),\s*ResourceShape::(\w+),?\s*\)\s*,?)\s*"
    )
    any_of_head = re.compile(
        r"(ops::[a-z0-9_]+::NAME(?:\s*\|\s*ops::[a-z0-9_]+::NAME)*)\s*=>\s*(\{\s*)?match\s+request\.action\s*\{"
    )
    sub_arm_pattern = re.compile(
        r'"([\w:-]+)"\s*=>\s*'
        r"(?:\{\s*\(\s*AdminAction::(\w+),\s*ResourceShape::(\w+),?\s*\)\s*\}(?:\s*,)?"
        r"|\(\s*AdminAction::(\w+),\s*ResourceShape::(\w+),?\s*\)\s*,?)\s*"
    )
    cursor = 0
    while cursor < len(arms_text):
        parsed = arm_pattern.match(arms_text, cursor)
        if parsed:
            cursor = parsed.end()
            ops_pat = parsed.group(1)
            admin_variant = parsed.group(2) or parsed.group(4)
            shape = parsed.group(3) or parsed.group(5)
            for mod_name in re.findall(r"ops::([a-z0-9_]+)::NAME", ops_pat):
                if mod_name in covered or mod_name not in op_specs:
                    fail(f"native authority: duplicate or unmounted operation {mod_name} in permission")
                _, actions_wire, expected_shape, has_caller_subject = op_specs[mod_name]
                if has_caller_subject or len(actions_wire) != 1 or expected_shape != shape:
                    fail(f"native authority: {mod_name} resource or subject disagrees with dialect")
                if admin_actions and admin_actions.get(admin_variant) != actions_wire[0]:
                    fail(f"native authority: {mod_name} action {admin_variant} disagrees with {actions_wire[0]}")
                covered.add(mod_name)
            continue
        any_head = any_of_head.match(arms_text, cursor)
        if not any_head:
            fail(f"native authority: unreadable permission arm {arms_text[cursor:]!r}")
        ops_pat, outer_brace = any_head.group(1), bool(any_head.group(2))
        inner_open = any_head.end() - 1
        inner_close = close(arms_text, inner_open, "{", "}")
        inner_body = arms_text[inner_open + 1:inner_close].strip()
        after = inner_close + 1
        if outer_brace:
            outer_end = re.match(r"\s*\}(?:\s*,)?\s*", arms_text[after:])
            if not outer_end:
                fail("native authority: unclosed braced any_of permission arm")
            cursor = after + outer_end.end()
        else:
            comma_end = re.match(r"\s*,?\s*", arms_text[after:])
            cursor = after + comma_end.end()
        sub_cursor = 0
        sub_map = {}
        while True:
            sub = sub_arm_pattern.match(inner_body, sub_cursor)
            if not sub:
                break
            sub_cursor = sub.end()
            wire = sub.group(1)
            sub_variant = sub.group(2) or sub.group(4)
            sub_shape = sub.group(3) or sub.group(5)
            if wire in sub_map:
                fail(f"native authority: duplicate any_of action {wire} in permission")
            sub_map[wire] = (sub_variant, sub_shape)
        if not re.fullmatch(r'_ => return Err\(s3_error!\(AccessDenied, "[^"]+"\)\),?', inner_body[sub_cursor:].strip()):
            fail(f"native authority: any_of permission arm must fail closed with AccessDenied: {inner_body[sub_cursor:]!r}")
        for mod_name in re.findall(r"ops::([a-z0-9_]+)::NAME", ops_pat):
            if mod_name in covered or mod_name not in op_specs:
                fail(f"native authority: duplicate or unmounted operation {mod_name} in permission")
            _, actions_wire, expected_shape, has_caller_subject = op_specs[mod_name]
            if has_caller_subject or len(actions_wire) < 2 or set(sub_map) != set(actions_wire):
                fail(f"native authority: {mod_name} any_of action set disagrees with dialect")
            for wire, (sub_variant, sub_shape) in sub_map.items():
                if sub_shape != expected_shape:
                    fail(f"native authority: {mod_name} resource {sub_shape} disagrees with {expected_shape}")
                if admin_actions and admin_actions.get(sub_variant) != wire:
                    fail(f"native authority: {mod_name} action {sub_variant} disagrees with {wire}")
            covered.add(mod_name)
    if covered != set(op_specs):
        fail("native authority: permission does not cover every mounted native operation")
    return set(op_specs)


FALLBACK_CALL_RE = (
    r"assemble_object_lambda_fallback\(\s*"
    r"&assembly,\s*"
    r"(?:Arc::clone\(&iam\)|iam),\s*"
    r"(?:Arc::clone\(&root\)|root),\s*"
    r"(?:Arc::clone\(&router\)|router),\s*"
    r"(?:Arc::clone\(&host\)|&?host),?\s*"
    r"\)\?"
)
FALLBACK_BIND_RE = r"let object_lambda_fallback = " + FALLBACK_CALL_RE + r";"


def _registration_pattern(registered, allow_cloned_last=False, allow_borrowed_host=False):
    host_ref = r"&?host" if allow_borrowed_host else r"&host"
    parts = [rf"\.register::<{t},\s*_>\(Arc::clone\({host_ref}\)\)" for t in registered[:-1]]
    last_arg = rf"(?:Arc::clone\({host_ref}\)|host)" if allow_cloned_last else r"host"
    parts.append(rf"\.register::<{registered[-1]},\s*_>\({last_arg}\)")
    return r"\s*".join(parts)


def gateway_stack_lambda_field(stack, close, split, fail):
    """Return True iff `struct GatewayStack` declares `object_lambda_fallback: Option<S3Service>`."""
    match = one(r"\bstruct\s+GatewayStack\s*\{", stack, "GatewayStack struct", fail)
    body = stack[match.end():close(stack, match.end() - 1, "{", "}")]
    fields = split(body)
    lambda_fields = [field for field in fields if re.search(r"\bobject_lambda_fallback\b", field)]
    if not lambda_fields:
        return False
    if len(lambda_fields) != 1:
        fail("gateway stack: duplicate object_lambda_fallback field")
    if not re.fullmatch(
        r"(?:pub(?:\([^)]*\))?\s+)?object_lambda_fallback\s*:\s*Option<\s*(?:rustfs_gateway::)?S3Service\s*>",
        " ".join(lambda_fields[0].split()),
    ):
        fail("gateway stack: unsupported object_lambda_fallback field declaration")
    return True


def verify_gateway_stack_call_lambda_fallback(stack, close, split, fail, *, shared_edge):
    """Verify `GatewayStack::call` selects `object_lambda_fallback` on the router classifier."""
    impl_match = direct_item(stack, r"\bimpl\s+GatewayStack\s*\{", "GatewayStack impl", close, fail)
    impl_body = stack[impl_match.end():close(stack, impl_match.end() - 1, "{", "}")]
    call_match = direct_item(
        impl_body,
        r"(?:pub(?:\([^)]*\))?\s+)?fn\s+call\b[^;{}]*\{",
        "GatewayStack::call",
        close,
        fail,
    )
    call_start = call_match.end()
    call_body = " ".join(impl_body[call_start:close(impl_body, call_start - 1, "{", "}")].split())
    if re.search(r"\bfn\s+object_lambda_target\b|\bas\s+object_lambda_target\b", stack):
        fail("gateway stack: local object_lambda_target shadows admin router classifier")
    attach_pattern = r"if\s+self\.control_plane\s*\{\s*control_plane::attach_head\(\s*&mut\s+request,?\s*\);\s*\}"
    attach = re.search(attach_pattern, call_body)
    if not attach:
        fail("gateway stack: GatewayStack::call must attach control-plane head before dispatch")
    classifier = (
        r"(?P<prefix>crate::admin::router::)is_object_lambda_request"
        if shared_edge
        else r"(?P<prefix>crate::admin::router::)?object_lambda_target"
    )
    has_target = "" if shared_edge else r"\s*\.is_some\(\)"
    dispatch_pattern = (
        r"let\s+service\s*=\s*match\s+self\s*\.object_lambda_fallback\s*\.as_ref\(\)\s*\{\s*"
        r"Some\(fallback\)\s+if\s+" + classifier + r"\(\s*"
        r"request\s*\.method\(\),\s*request\s*\.uri\(\),?\s*\)" + has_target + r"\s*=>\s*"
        r"(?:\{\s*fallback\s*\.clone\(\)\s*\}\s*,?|fallback\s*\.clone\(\)\s*,)\s*"
        r"_\s*=>\s*(?:\{\s*self\s*\.service\s*\.clone\(\)\s*\}\s*,?|self\s*\.service\s*\.clone\(\)\s*,?)\s*"
        r"\};"
    )
    dispatches = list(re.finditer(dispatch_pattern, call_body))
    if len(dispatches) != 1:
        fail("gateway stack: GatewayStack::call must select object_lambda_fallback via the router classifier")
    dispatch = dispatches[0]
    if dispatch.start() < attach.end():
        fail("gateway stack: GatewayStack::call must attach control-plane head before selecting object_lambda_fallback")
    if not dispatch.group("prefix"):
        imported = bool(re.search(r"\buse\s+crate::admin::router::object_lambda_target\s*;", stack))
        if not imported:
            for use_match in re.finditer(r"\buse\s+crate::admin::router::\{([^{}]*)\}\s*;", stack):
                if "object_lambda_target" in split(use_match[1]):
                    imported = True
                    break
        if not imported:
            fail("gateway stack: unqualified object_lambda_target must be imported from crate::admin::router")
    after_dispatch = call_body[dispatch.end():]
    if re.search(r"\blet\s+service\b|\bservice\s*=|\bself\s*\.service\s*\.call\(", after_dispatch):
        fail("gateway stack: GatewayStack::call overwrites or bypasses selected service")
    if not re.search(r"(?<!\.)\bservice\s*\.call\(\s*request,?\s*\)\s*\.await\b", after_dispatch):
        fail("gateway stack: GatewayStack::call must invoke the selected service")


# Host streams precede the buffered control plane. Both dialects must
# declare, serve and register the same operations in the same order.
def render_stream_rows(streams, *, multiline=False):
    rows = ", ".join(name + "::row()" for name in streams)
    return "rows.extend([" + (f" {rows}, " if multiline else rows) + "]);"


def render_stream_claims(streams):
    return " ".join(f".declare_claimed::<{name}>({name}::ROUTE)" for name in streams)


def admin_streams(control, read, close, fail):
    objects = bool(re.search(r"\bmod\s+streams\s*;", control))
    if not objects and not re.search(r"\bspeed_tests\b", control):
        return ()
    module = "streams" if objects else "speed_tests"
    macro_name = "streamed_admin" if objects else "speed_test"
    direct_item(control, rf"\bmod\s+{module}\s*;", "streaming module", close, fail)
    source = read(f"rustfs/src/server/gateway_stack/control_plane/{module}.rs")
    macro = one(rf"\bmacro_rules!\s*{macro_name}\s*\{{", source, "stream macro", fail)
    parameter = "$method:ident," if objects else ""
    selector = "$method" if objects else "POST"
    body = "".join(source[macro.end():close(source, macro.end() - 1, "{", "}")].split())
    # Check the actual bindings as well as the macro invocations. An unchanged
    # call site alone says nothing about the HTTP method, admission or body mode.
    for required in (
        "($operation:ident,$name:literal," + parameter + "$path:literal,$action:literal,$status:literal,$precedence:literal)=>{",
        "precedence:$precedence,rows:&[ClaimedRow{template:$path,selector:&[Predicate::Method(Method::" + selector + ")],}],",
        "implOperationfor$operation{constNAME:&'staticstr=$name;",
        "OperationSpec::builder($name,$status,None).handler_deadline_class(HandlerDeadlineClass::Standard)"
        ".required_params(&[]).auth(AuthRequirement::new($action,ResourceShape::Service)).build();&SPEC}",
        "implOperationCodecfor$operation{constREQUEST_BODY:RequestBodyMode=RequestBodyMode::Streaming;",
    ):
        if body.count(required) != 1:
            fail("control plane: unsupported streaming binding")
    streams = re.findall(rf"\b{macro_name}!\s*\(([^()]+)\)\s*;", source)
    verb = ("POST",) if objects else ()
    expected = [
        ("ClientSpeedTest", '"rustfs:ClientSpeedTest"', *verb, '"/rustfs/admin/media/v5/speedTest"', '"admin:OBDInfo"', "200", "65533"),
        ("PeerSpeedTest", '"rustfs:PeerSpeedTest"', *verb, '"/rustfs/admin/peer/v5/siteReplication/speedTest"', '"admin:SiteReplicationOperation"', "204", "65534"),
    ]
    if objects:
        expected.append(("ObjectPart", '"rustfs:WriteObjectUploadPart"', "PUT",
                         '"/rustfs/admin/media/objectUploads/{upload}/parts/{part_number}"', '"s3:PutObject"', "200", "65532"))
        if len(streams) > len(expected):
            # The Console operations rely on this row for both dialects. A correct
            # route literal alone cannot establish the effective admission policy.
            row = (
                "fnrow()->OverlayRow{staticSELECTOR:OnceLock<String>=OnceLock::new();"
                "staticACTION:OnceLock<String>=OnceLock::new();OverlayRow{name:Self::NAME,"
                "precedence:Self::ROUTE.precedence,selector:SELECTOR.get_or_init(||render_claimed_route(&Self::ROUTE)),"
                "action:ACTION.get_or_init(||Self::spec().auth.map(|auth|auth.render()).unwrap_or_default()),"
                "resource:ResourceShape::Service,success_status:$status,anonymous:false,evidence:&[ROUTER],}}"
            )
            if body.count(row) != 1:
                fail("control plane: unsupported Console streaming overlay")
            expected.extend([
                ("ConsoleKv", '"rustfs:ConsoleKv"', "POST", '"/rustfs/admin/consoleKv/{bucket}"', '"rustfs:ConsoleKv"', "200", "65530"),
                ("ConsoleVectors", '"rustfs:ConsoleVectors"', "POST", '"/rustfs/admin/consoleVectors/{operation}"',
                 '"rustfs:ConsoleVectors"', "200", "65531"),
            ])
    imports = ", ".join(sorted(row[0] for row in expected))
    one(re.escape("use self::" + module + "::{" + imports + "};"), control, "streaming imports", fail)
    if [tuple(field.strip() for field in row.rstrip().rstrip(",").split(",")) for row in streams] != expected:
        fail("control plane: unsupported streaming routes")
    return tuple(row[0] for row in expected)


def verify_object_lambda_dialect(control, close, fail, streams=()):
    """Verify `control_plane::object_lambda_dialect` builds the base control-plane dialect without `native_routes`."""
    match = direct_item(
        control,
        r"(?:pub(?:\([^)]*\))?\s+)?fn\s+object_lambda_dialect\s*\(\s*\)\s*->\s*Result<Dialect,\s*GatewayAssemblyError>\s*\{",
        "object_lambda_dialect",
        close,
        fail,
    )
    body = " ".join(control[match.end():close(control, match.end() - 1, "{", "}")].split())
    if re.search(r"\bnative_routes\b", body):
        fail("control plane: object_lambda_dialect must not include native_routes")
    cache_decl = re.compile(r"static (\w+): OnceLock<(Vec<OverlayRow>|String|DialectOverlay)> = OnceLock::new\(\); ")
    cursor = 0
    caches = {"Vec<OverlayRow>": set(), "String": set(), "DialectOverlay": set()}
    for _ in range(6):
        found = cache_decl.match(body, cursor)
        if not found:
            fail("control plane: unsupported object_lambda_dialect declaration caches")
        caches[found[2]].add(found[1])
        cursor = found.end()
    if (len(caches["Vec<OverlayRow>"]) != 1
            or len(caches["String"]) != 4
            or len(caches["DialectOverlay"]) != 1):
        fail("control plane: object_lambda_dialect requires six distinct OnceLock caches")
    rest = body[cursor:]
    claimed_chain = (
        r"Dialect::assemble\(record\)\s*"
        r"\.declare_claimed::<ControlPlane>\(ROUTE\)\s*"
        r"\.declare_claimed::<PostV3SpeedtestClientDevnull>\(ClaimedRoute \{\s*"
        r"precedence: PostV3SpeedtestClientDevnull::PRECEDENCE,\s*"
        r"rows: PostV3SpeedtestClientDevnull::rows\(\),\s*"
        r"shadows: SPEEDTEST_SHADOWS,\s*"
        r"bucket_param: PostV3SpeedtestClientDevnull::BUCKET,?\s*"
        r"\}\)\s*"
        r"\.declare_form::<StsForm>\(STS_ROUTE\)"
    )
    if streams:
        claimed_chain += r"\s*" + re.escape(render_stream_claims(streams))
    if streams:
        rest = rest.replace(render_stream_rows(streams, multiline=True), render_stream_rows(streams))
    stream_rows = re.escape(render_stream_rows(streams)) + r"\s*" if streams else ""
    pattern = (
        r"let mut rows = vec!\[OverlayRow \{\s*"
        r"name: NAME,\s*"
        r"precedence: ROUTE\.precedence,\s*"
        r"selector: (\w+)\s*\.get_or_init\(\|\| render_claimed_route\(&ROUTE\)\),\s*"
        r"action: (\w+)\s*\.get_or_init\(\|\| SPEC\.auth\s*\.map\(\|auth\| auth\.render\(\)\)\s*\.unwrap_or_default\(\)\),\s*"
        r"resource: ResourceShape::Service,\s*"
        r"success_status: 200,\s*"
        r"anonymous: true,\s*"
        r"evidence: &\[ROUTER\],?\s*"
        r"\}\];\s*"
        r"rows\.push\(OverlayRow \{\s*"
        r"name: STS_NAME,\s*"
        r"precedence: STS_ROUTE\.precedence,\s*"
        r"selector: (\w+)\s*\.get_or_init\(\|\| STS_CLAIM\.render\(\)\),\s*"
        r"action: (\w+)\s*\.get_or_init\(\|\| STS_SPEC\.auth\s*\.map\(\|auth\| auth\.render\(\)\)\s*\.unwrap_or_default\(\)\),\s*"
        r"resource: ResourceShape::Service,\s*"
        r"success_status: 200,\s*"
        r"anonymous: true,\s*"
        r"evidence: &\[ROUTER\],?\s*"
        r"\}\);\s*"
        r"rows\.push\(\s*OVERLAY\s*\.row\(PostV3SpeedtestClientDevnull::NAME\)\s*\.copied\(\)\s*"
        r"\.ok_or\(GatewayAssemblyError::AdminOverlayMissing\)\?,?\s*\);\s*"
        + stream_rows
        + r"rows\.extend_from_slice\(control_plane::ROWS\);\s*"
        r"let record = (\w+)\s*\.get_or_init\(\|\| DialectOverlay \{\s*"
        r'name: "[^"]+",\s*'
        r"vendor: OVERLAY\.vendor,\s*"
        r"claims: CLAIMS,\s*"
        r"operations: (\w+)\s*\.get_or_init\(\|\| rows\),?\s*"
        r"\}\);\s*"
        r"(?:"
        r"let builder = " + claimed_chain + r";\s*"
        r"(?:control_plane::declare\(builder\)|let builder = control_plane::declare\(builder\);\s*builder)"
        r"|"
        r"control_plane::declare\(\s*" + claimed_chain + r",?\s*\)"
        r")\s*\.build\(\)\s*\.map_err\(GatewayAssemblyError::AdminDialect\)"
    )
    matched = re.fullmatch(pattern, rest)
    if not matched:
        fail("control plane: unsupported object_lambda_dialect installation")
    s1, s2, s3, s4, rec_cache, rows_cache = matched.groups()
    if ({s1, s2, s3, s4} != caches["String"]
            or {rec_cache} != caches["DialectOverlay"]
            or {rows_cache} != caches["Vec<OverlayRow>"]):
        fail("control plane: object_lambda_dialect cache bindings disagree")


def verify_assemble_object_lambda_fallback(control, registered, close, fail, *, scoped=False):
    """Verify `control_plane::assemble_object_lambda_fallback` builds the fallback service without `native_routes`."""
    match = direct_item(
        control,
        r"(?:pub(?:\([^)]*\))?\s+)?fn\s+assemble_object_lambda_fallback\s*\(\s*"
        r"assembly:\s*&?GatewayAssembly,\s*"
        r"iam:\s*Arc<dyn IamKeyLookup>,\s*"
        r"root:\s*Arc<dyn RootSource>,\s*"
        r"router:\s*Arc<(?:crate::admin::router::)?S3Router<(?:crate::admin::router::)?AdminOperation>>,\s*"
        r"host:\s*&?Arc<Host>,?\s*"
        r"\)\s*->\s*Result<(?:rustfs_gateway::)?S3Service,\s*GatewayAssemblyError>\s*\{",
        "assemble_object_lambda_fallback",
        close,
        fail,
    )
    body = " ".join(control[match.end():close(control, match.end() - 1, "{", "}")].split())
    if re.search(r"\bnative_routes\b", body):
        fail("control plane: assemble_object_lambda_fallback must not include native_routes")
    regs_pat = _registration_pattern(registered, allow_cloned_last=True, allow_borrowed_host=True)
    chain = (
        r"builder\s*\.hand_caller_secret_to_every_operation_after_listing_in_the_posture_report\(\)\s*"
        r"\.dialect\(&object_lambda_dialect\(\)\?\)\s*"
        + regs_pat
        + r"\s*\.build\(\)\s*\.map_err\(GatewayAssemblyError::Service\)"
    )
    pattern = (
        r"let gate = Admission \{\s*(?:router:\s*Arc::clone\(&router\)|router)"
        + (r",\s*server_ctx: Arc::clone\(&assembly\.server_ctx\)" if scoped else "")
        + r",?\s*\};\s*"
        r"let authenticator = \|authenticator: SigV4Authenticator\| \{\s*"
        r"authenticator\s*\.hand_caller_secret_to_handlers\(\)\s*"
        r"\.verify_paths_double_encoded_under\(TABLE_CATALOG_PREFIXES\)\s*"
        r"\};\s*"
        r"let \(builder, _settings\) = GatewayStack::configured_builder\(\s*"
        r"&?assembly,\s*iam,\s*root,\s*gate,\s*authenticator,?\s*\)\?\s*"
        r"\.config\(\s*super::service_config\(\s*assembly\.body_read_timeout,\s*CLAIMED_ROUTE_BODY_BYTES,?\s*\),?\s*\);\s*"
        r"(?:" + chain + r"|let service = " + chain + r"\?;\s*Ok\(service\))"
    )
    if not re.fullmatch(pattern, body):
        fail("control plane: unsupported assemble_object_lambda_fallback implementation")


def verify_control_assemble_prefix(assembly, has_native_routes, has_lambda_fallback, fail, *, scoped=False):
    """Verify the control-plane assembly prefix; return True iff `object_lambda_fallback` is bound before `let service`."""
    prefix_part = assembly.split("let service = builder", 1)[0].strip()
    if not has_lambda_fallback:
        prefix = """let gate = Admission { router: Arc::clone(&router), }; let authenticator = |authenticator: SigV4Authenticator| {
            authenticator .hand_caller_secret_to_handlers() .verify_paths_double_encoded_under(TABLE_CATALOG_PREFIXES) };
            let host = Arc::new(Host { router, server_ctx: Arc::clone(&assembly.server_ctx), });
            let (builder, _settings) = GatewayStack::configured_builder(&assembly, iam, root, gate, authenticator)?
            .config(super::service_config(assembly.body_read_timeout, CLAIMED_ROUTE_BODY_BYTES));"""
        if has_native_routes:
            prefix += " let builder = native_routes::register(builder, &host);"
        if prefix_part != " ".join(prefix.split()):
            fail("control plane: service must install the host admission and handlers")
        return False

    slot_init = r",\s*server_ctx: Arc::clone\(&assembly\.server_ctx\)" if scoped else ""
    gate_stmt = r"let gate = Admission \{\s*router: Arc::clone\(&router\)" + slot_init + r",?\s*\};"
    auth_stmt = (
        r"let authenticator = \|authenticator: SigV4Authenticator\| \{\s*"
        r"authenticator\s*\.hand_caller_secret_to_handlers\(\)\s*"
        r"\.verify_paths_double_encoded_under\(TABLE_CATALOG_PREFIXES\)\s*"
        r"\};"
    )
    host_stmt = (
        r"let host = Arc::new\(\s*Host \{\s*"
        r"(?:router: Arc::clone\(&router\)|router),\s*"
        r"server_ctx: Arc::clone\(&assembly\.server_ctx\),?\s*"
        r"\},?\s*\);"
    )
    builder_stmt = (
        r"let \(builder, _settings\) = GatewayStack::configured_builder\(\s*"
        r"&assembly,\s*(?:Arc::clone\(&iam\)|iam),\s*(?:Arc::clone\(&root\)|root),\s*gate,\s*authenticator,?\s*\)\?\s*"
        r"\.config\(\s*super::service_config\(\s*assembly\.body_read_timeout,\s*CLAIMED_ROUTE_BODY_BYTES,?\s*\),?\s*\);"
    )
    stmts = [gate_stmt, auth_stmt, host_stmt, builder_stmt]
    if has_native_routes:
        stmts.append(r"let builder = native_routes::register\(\s*builder,\s*&host,?\s*\);")
    if re.fullmatch(r"\s*".join(stmts), prefix_part):
        return False
    for index in range(3, len(stmts) + 1):
        with_fallback = [*stmts[:index], FALLBACK_BIND_RE, *stmts[index:]]
        if re.fullmatch(r"\s*".join(with_fallback), prefix_part):
            return True
    fail("control plane: service must install the host admission and handlers")


def control_bindings(
    host, dialect, assemble, split, fail, published=None, has_native_routes=False, has_lambda_fallback=False, fallback_in_prefix=False, streams=()
):
    """Match the extension types in the installed dialect, overlay, and returned service builder."""
    def exactly(pattern, text, label):
        return one(pattern, text, label, fail)

    imports = split(exactly(r"use rustfs_gateway_dialect_rustfs_admin::ops::\{([^{}]+)\};", host, "control imports")[1])
    modules = {}
    for item in imports:
        pair = re.fullmatch(r"(\w+)::(\w+)", item)
        if not pair or pair[2] in modules:
            fail("control plane: unsupported or duplicate operation import")
        modules[pair[2]] = pair[1]
    borrowed = exactly(r"const BORROWED: \[&str; (\d+)\] = \[([^\]]+)\];", host, "control overlay names")
    names = split(borrowed[2])
    if len(names) != int(borrowed[1]):
        fail("control plane: invalid overlay count")
    if published is not None:
        rows_tail = "rows.extend_from_slice(control_plane::ROWS);"
        if streams:
            rows_tail = render_stream_rows(streams) + " " + rows_tail
        stream_claims = " " + render_stream_claims(streams) if streams else ""
        declare_tail = "control_plane::declare(builder) .build() .map_err(GatewayAssemblyError::AdminDialect)"
        if has_native_routes:
            rows_tail += " native_routes::append_rows(&mut rows);"
            declare_tail = (
                "let builder = control_plane::declare(builder); "
                "native_routes::declare(builder) .build() .map_err(GatewayAssemblyError::AdminDialect)"
            )
        suffix = f"""rows.push( OVERLAY .row(PostV3SpeedtestClientDevnull::NAME) .copied()
            .ok_or(GatewayAssemblyError::AdminOverlayMissing)?, ); {rows_tail}
            let record = RECORD.get_or_init(|| DialectOverlay {{ name: "rustfs-control-plane", vendor: OVERLAY.vendor,
            claims: CLAIMS, operations: ROWS.get_or_init(|| rows), }}); let builder = Dialect::assemble(record)
            .declare_claimed::<ControlPlane>(ROUTE) .declare_claimed::<PostV3SpeedtestClientDevnull>(ClaimedRoute {{
            precedence: PostV3SpeedtestClientDevnull::PRECEDENCE, rows: PostV3SpeedtestClientDevnull::rows(),
            shadows: SPEEDTEST_SHADOWS, bucket_param: PostV3SpeedtestClientDevnull::BUCKET, }})
            .declare_form::<StsForm>(STS_ROUTE){stream_claims}; {declare_tail}"""
        # Strip only the six declaration caches. Then account for every row added to the record.
        caches = r"(?:static \w+: OnceLock<(?:Vec<OverlayRow>|String|DialectOverlay)> = OnceLock::new\(\); ){6}"
        prefix = """let mut rows = vec![OverlayRow { name: NAME, precedence: ROUTE.precedence,
            selector: SELECTOR.get_or_init(|| render_claimed_route(&ROUTE)),
            action: ACTION.get_or_init(|| SPEC.auth.map(|auth| auth.render()).unwrap_or_default()),
            resource: ResourceShape::Service, success_status: 200, anonymous: true, evidence: &[ROUTER], }];
            rows.push(OverlayRow { name: STS_NAME, precedence: STS_ROUTE.precedence,
            selector: STS_SELECTOR.get_or_init(|| STS_CLAIM.render()),
            action: STS_ACTION.get_or_init(|| STS_SPEC.auth.map(|auth| auth.render()).unwrap_or_default()),
            resource: ResourceShape::Service, success_status: 200, anonymous: true, evidence: &[ROUTER], });"""
        installation = re.sub("^" + caches, "", dialect)
        if streams:
            installation = installation.replace(render_stream_rows(streams, multiline=True), render_stream_rows(streams))
        if installation != " ".join((prefix + " " + suffix).split()):
            fail("control plane: unsupported published overlay installation")
        types = [kind for _, kind, _ in published]
        if any(modules.get(kind) != module for module, kind, _ in published):
            fail("control plane: imported types disagree with the published table")
    else:
        tail = exactly(r'for name in BORROWED \{ rows.push\(OVERLAY.row\(name\).copied\(\).ok_or\('
                       r'GatewayAssemblyError::AdminOverlayMissing\)\?\); \} let record = RECORD.get_or_init\(\|\| DialectOverlay \{ '
                       r'name: "rustfs-control-plane", vendor: OVERLAY.vendor, claims: CLAIMS, operations: ROWS.get_or_init\(\|\| rows\), '
                       r'\}\); Dialect::assemble\(record\) \.declare_claimed::<ControlPlane>\(ROUTE\) '
                       r'\.declare_claimed::<PostV3SpeedtestClientDevnull>\(ClaimedRoute \{ [^{}]+ \}\) '
                       r'\.declare_form::<StsForm>\(STS_ROUTE\) (.*?) \.build\(\) \.map_err\(GatewayAssemblyError::AdminDialect\)$',
                       dialect, "control dialect installation")[1]
        decl = r"\.declare::<(\w+)>\(\1::ROUTE\)"
        types = [m[1] for m in re.finditer(decl, tail)]
        if not types or " ".join(f".declare::<{t}>({t}::ROUTE)" for t in types) != tail or len(set(types)) != len(types):
            fail("control plane: unrecognized or duplicate extension declaration")
    all_borrowed = ["PostV3SpeedtestClientDevnull", *types]
    if names != [t + "::NAME" for t in all_borrowed] or set(all_borrowed) != modules.keys():
        fail("control plane: imported and borrowed operations disagree with the declarations")
    registered = ["ControlPlane", all_borrowed[0], *streams, "StsForm", *types]
    if has_lambda_fallback:
        if fallback_in_prefix:
            return_pat = (
                r"Ok\(GatewayStack \{\s*service,\s*keystone_auth: assembly\.keystone_auth,\s*control_plane: true,\s*"
                r"object_lambda_fallback: Some\(object_lambda_fallback\),?\s*\}\)$"
            )
        else:
            return_pat = (
                r"(?:"
                + FALLBACK_BIND_RE
                + r"\s*Ok\(GatewayStack \{\s*service,\s*keystone_auth: assembly\.keystone_auth,\s*control_plane: true,\s*"
                r"object_lambda_fallback: Some\(object_lambda_fallback\),?\s*\}\)"
                r"|Ok\(GatewayStack \{\s*service,\s*keystone_auth: assembly\.keystone_auth,\s*control_plane: true,\s*"
                r"object_lambda_fallback: Some\(\s*" + FALLBACK_CALL_RE + r"\s*\),?\s*\}\)"
                r")$"
            )
        regs = exactly(
            r"let service = builder\s*\.hand_caller_secret_to_every_operation_after_listing_in_the_posture_report\(\)\s*"
            r"\.dialect\(&dialect\(\)\?\)\s*(.*?)\s*\.build\(\)\s*\.map_err\(GatewayAssemblyError::Service\)\?;\s*"
            + return_pat,
            assemble,
            "returned control service",
        )[1]
        if not re.fullmatch(_registration_pattern(registered, allow_cloned_last=True, allow_borrowed_host=False), regs):
            fail("control plane: installed handlers disagree with the declarations")
    else:
        regs = exactly(r"let service = builder \.hand_caller_secret_to_every_operation_after_listing_in_the_posture_report\(\) "
                       r"\.dialect\(&dialect\(\)\?\) (.*?) \.build\(\) \.map_err\(GatewayAssemblyError::Service\)\?; "
                       r"Ok\(GatewayStack \{ service, keystone_auth: assembly.keystone_auth, control_plane: true, \}\)$",
                       assemble, "returned control service")[1]
        expected = [f".register::<{t}, _>(Arc::clone(&host))" for t in registered[:-1]]
        if regs != " ".join([*expected, f".register::<{registered[-1]}, _>(host)"]):
            fail("control plane: installed handlers disagree with the declarations")
    return [(modules[t], t) for t in types]


CONTROL_HOST = "rustfs/src/server/gateway_stack/control_plane.rs"
NATIVE_ROUTES = "rustfs/src/server/gateway_stack/control_plane/native_routes.rs"
NATIVE_AUTHORITY = "rustfs/src/server/gateway_stack/control_plane/native_authority.rs"
HTTP_HOST = "rustfs/src/server/http.rs"
STACK_DISPATCH = "rustfs/src/server/stack.rs"
ADMIN_ROUTER = "rustfs/src/admin/router.rs"


def verify_http_services(edge, fail, *, shared_edge):
    for assignment in ("let control_plane = GatewayEdgeService(GatewayStack::assemble_control_plane(assembly.clone(), Arc::new(router)).map_err(Error::other)?);",
                       "let s3 = GatewayEdgeService(GatewayStack::assemble(assembly).map_err(Error::other)?);"):
        if edge.count(assignment) != 1:
            fail("native tables: missing HTTP host assembly")
    installed = r"S3StackService::new\(s3\) [^;{}]*\.with_control_plane\(Some\(control_plane\)\)"
    if shared_edge:
        returned = (r"let stack = " + installed + r'; #\[cfg\(not\(feature = "corpus-record"\)\)\] '
                    r"let stack = stack\.with_stateless_ready\(\); Ok\(stack\)$")
    else:
        returned = r"Ok\(" + installed + r"\)$"
    one(returned, edge, "installed HTTP services", fail)


def verify_shared_edge_dispatch(dispatcher, close, fail):
    """Verify the shared route selection and both callers of the dispatcher."""
    def literal(source):
        return re.escape(" ".join(source.split()))

    def body_after(pattern, label):
        start = one(pattern, dispatcher, label, fail).end()
        return dispatcher[start:close(dispatcher, start - 1, "{", "}")].strip()

    dispatch = body_after(
        literal("macro_rules! dispatch_gateway_route { "
                "($self:ident, $req:ident, ($($ref_tok:tt)+), |$svc:ident, $call_req:ident| $invoke:expr) => {{"),
        "shared edge dispatcher",
    )
    one(r"\blet (?:mut )?claimed\b", dispatch, "edge claim binding", fail)
    one(literal("let claimed = claims_route($req.method(), $req.uri(), $req.headers());"),
        dispatch, "edge claim", fail)
    one(literal("""
        if !claimed {
            let $svc = $($ref_tok)+ $self.s3;
            let $call_req = Self::attach_s3_request_extensions($req);
            return $invoke;
        }
        match $($ref_tok)+ $self.control_plane {
            Some($svc) => { let $call_req = $req; $invoke }
            None => bare(http::StatusCode::NOT_IMPLEMENTED),
        }
        """) + r"$", dispatch, "shared exclusive edge dispatch", fail)
    one(literal("""
        fn attach_s3_request_extensions<B>(mut request: Request<B>) -> Request<B> {
            if let Some(path) = OriginalS3Path::from_uri(request.uri()) {
                request.extensions_mut().insert(path);
            }
            if let Some(authority) = request.uri().authority().cloned() {
                request.extensions_mut().insert(OriginalS3Authority(authority));
            }
            request
        }
        """), dispatcher, "S3 request extensions", fail)
    for signature, invoke, label in (
        (r"fn call<B, R, E>\(&mut self, request: Request<B>\)",
         "dispatch_gateway_route!(self, request, (&mut), |svc, req| Box::pin(svc.call(req)))", "mutable gateway dispatch"),
        (r"fn call_cloned<B, R, E>\(&self, request: Request<B>\)",
         "dispatch_gateway_route!(self, request, (&), |svc, req| { "
         "let mut svc = svc.clone(); Box::pin(svc.call(req)) })", "cloned gateway dispatch"),
    ):
        if body_after(signature + r"[^;{}]*\{", label) != invoke:
            fail(f"metadata listings: unsupported {label}")
    one(literal(
        "fn call(&mut self, request: Request<B>) -> Self::Future { "
        "if self.stateless_ready { return self.services.call_cloned(request); } "
        "Arc::make_mut(&mut self.services).call(request) }"
    ), dispatcher, "gateway service entry point", fail)


def native_tables(root, repository, actions, strip, close, split, fail, admin_actions=None):
    """Read each table from its host registrations and the dependency its Cargo.lock selects."""
    def read(path):
        if not (root / path).is_file():
            fail(f"RustFS source file {path} is missing")
        return strip((root / path).read_text(encoding="utf-8"))

    def function(text, name):
        start = one(rf"\bfn {name}\b[^;{{}}]*\{{", text, name, fail).end()
        return " ".join(text[start:close(text, start - 1, "{", "}")].split())

    def shapes(pattern, text, what):
        if not re.fullmatch(pattern, text):
            fail(f"metadata listings: unsupported {what}")

    if not (root / "Cargo.lock").is_file():
        fail("missing RustFS Cargo.lock for native metadata listings")
    pin = locked_revision((root / "Cargo.lock").read_text(encoding="utf-8"), fail)

    def git_object(*args):
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(repository), "cat-file", *args],
                                env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""},
                                capture_output=True, text=True, check=False)
        if result.returncode:
            fail(f"local gateway repository lacks the Cargo.lock object {args[-1]}")
        return result.stdout

    if git_object("-t", pin).strip() != "commit":
        fail(f"Cargo.lock revision {pin} is not a commit")

    def blob(path):
        return git_object("blob", f"{pin}:{path}")

    package = tomllib.loads(blob(DIALECT_DIR + "/Cargo.toml"))["package"]
    if package["name"] != DIALECT_PACKAGE:
        fail(f"{pin}:{DIALECT_DIR} is not the locked dialect package")
    host = read(NATIVE_HANDLER)
    # Only the fully assembled, returned S3 service establishes that these declarations are enabled.
    stack = read(NATIVE_STACK)
    stack_declares_lambda_fallback = gateway_stack_lambda_field(stack, close, split, fail)
    assembly = function(stack, "assemble_with")
    wrappers = (("assemble", "Self::assemble_with(assembly, iam, root, early_gate(OPERATIONS, server_ctx))"),
                ("assemble_control_plane", "control_plane::assemble(assembly, iam, root, router)"))
    for entry, result in wrappers:
        if not function(stack, entry).endswith(result):
            fail(f"native tables: unsupported GatewayStack::{entry} return")
    edge = function(read(HTTP_HOST), "assemble_s3_stack")
    dispatcher = " ".join(read(STACK_DISPATCH).split())
    shared_edge = "macro_rules! dispatch_gateway_route" in dispatcher
    verify_http_services(edge, fail, shared_edge=shared_edge)
    if shared_edge:
        verify_shared_edge_dispatch(dispatcher, close, fail)
    else:
        one(r"let claimed = claims_route\(request.method\(\), request.uri\(\), request.headers\(\)\);",
            dispatcher, "edge claim", fail)
        one(r"if !claimed \{ let mut request = request; if let Some\(path\) = OriginalS3Path::from_uri\(request.uri\(\)\) \{ "
            r"request.extensions_mut\(\).insert\(path\); \} "
            r"(?:if let Some\(authority\) = request\.uri\(\)\.authority\(\)\.cloned\(\) \{ "
            r"request.extensions_mut\(\).insert\(OriginalS3Authority\(authority\)\); \} )?"
            r"return Box::pin\(self.s3.call\(request\)\); \} "
            r"match &mut self.control_plane \{ Some\(control_plane\) => Box::pin\(control_plane.call\(request\)\), "
            r"None => bare\(http::StatusCode::NOT_IMPLEMENTED\), \}", dispatcher, "exclusive edge dispatch", fail)
    router_src = read(ADMIN_ROUTER)
    if shared_edge:
        shapes(r"method == Method::GET && has_lambda_arn_query_key\(uri\) && has_bucket_and_object_path\(uri.path\(\)\)",
               function(router_src, "is_object_lambda_request"), "object Lambda edge predicate")
        lambda_claim = r"is_object_lambda_request\(method, uri\)"
    else:
        lambda_claim = r"parse_object_lambda_request\(method, uri\)\.is_some\(\)"
    shapes(r"s3_extension::route_key\(method, uri\)\.is_some\(\) \|\| " + lambda_claim
           + r" \|\| is_control_plane_route\(method, uri, headers\)", function(router_src, "claims_route"), "edge claims")
    assemble_with_return = (
        r"Ok\(Self \{ service, keystone_auth: assembly\.keystone_auth, control_plane: false, object_lambda_fallback: None,? \}\)"
        if stack_declares_lambda_fallback
        else r"Ok\(Self \{ service, keystone_auth: assembly\.keystone_auth, control_plane: false, \}\)"
    )
    dialect_bindings, installed_dialects, extra_handlers = "", "", ""
    if "bucket_config_delete::" in assembly:
        dialect_bindings += (
            r"let config_deletes = bucket_config_delete::dialect\(\)"
            r"\.map_err\(GatewayAssemblyError::BucketConfigurationDeleteDialect\)\?; "
        )
        installed_dialects += r" ?\.dialect\(&config_deletes\)"
        extra_handlers += r"let builder = bucket_config_delete::register\(builder, &backend\); "
    with_bucket_engine = "bucket_engine::" in assembly
    if with_bucket_engine:
        dialect_bindings += (
            r"let engine_operations = bucket_engine::dialect\(\)"
            r"\.map_err\(GatewayAssemblyError::BucketEngineOperationDialect\)\?; "
        )
        installed_dialects += r" ?\.dialect\(&engine_operations\)"
        extra_handlers += r"let builder = bucket_engine::register\(builder, &assembly\.server_ctx\); "
    if extra_handlers:
        s3_registration = (
            r"let builder = register\(OPERATIONS, builder, &backend\); "
            + extra_handlers
            + r"let builder = metadata_listing::register\(builder, &assembly.server_ctx\); "
        )
    else:
        s3_registration = r"let builder = metadata_listing::register\(register\(OPERATIONS, builder, &backend\), &assembly.server_ctx\); "
    shapes(r"let listings = metadata_listing::dialect\(\)\.map_err\(GatewayAssemblyError::MetadataListingDialect\)\?; "
           + dialect_bindings
           + r"let builder = Self::configured_builder\(&assembly, iam, root, authorizer, std::convert::identity\)\? "
           r"\.answer_nul_torrent_keys_as_missing\(\) \.dialect\(&listings\)" + installed_dialects + r"; "
           r"let backend = Arc::new\(GatewayBackend::new\(Arc::clone\(&assembly.server_ctx\)\)\); "
           + s3_registration
           + r"let service = builder.build\(\).map_err\(GatewayAssemblyError::Service\)\?; "
           + assemble_with_return, assembly, "S3 service assembly")
    bindings = re.findall(r"use rustfs_gateway_dialect_rustfs_admin::ops::(\w+)::\{\s*self as (\w+),\s*(\w+),?\s*\};", host)
    if len(bindings) != 2 or any(len({b[i] for b in bindings}) != 2 for i in range(3)):
        fail("metadata listings: expected two distinct typed dialect imports")
    modules = {alias: (module, kind) for module, alias, kind in bindings}
    def array(name, field):
        elems = split(one(rf"\b{name}: \[[^;]+; 2\] = \[([^\]]+)\];", host, name, fail)[1])
        aliases = [v.split("::")[0] for v in elems if re.fullmatch(rf"\w+::{field}", v)]
        if len(elems) != 2 or set(aliases) != modules.keys():
            fail(f"metadata listings: {name} does not bind both imports")
        return aliases
    def active_table(text, table):
        if "native::extensions::" not in text:
            return None
        direct_item(text, rf"\buse rustfs_gateway_dialect_rustfs_admin::native::extensions::{table};",
                    table + " host import", close, fail)
        base = DIALECT_DIR + "/src/"
        for path, name in (("lib.rs", "native"), ("lib.rs", "ops"), ("native.rs", "extensions")):
            direct_item(strip(blob(base + path)), rf"\bpub mod {name};", path + "/" + name, close, fail)
        rows = published_table(strip(blob(base + "native/extensions.rs")), table, close, split, fail)
        mods = strip(blob(base + "ops/mod.rs"))
        for stem, _, _ in rows:
            direct_item(mods, rf"\bpub mod {stem};", "ops/" + stem, close, fail)
        return rows

    s3_table = active_table(host, "s3")
    if s3_table is not None:
        order = array("NAMES", "NAME")
        kinds = [modules[a][1] for a in order]
        if [modules[a] for a in order] != [(module, kind) for module, kind, _ in s3_table]:
            fail("metadata listings: NAMES and published S3 table disagree")
        one(r'static RECORD: DialectOverlay = DialectOverlay\s*\{\s*name: "rustfs-metadata-listings",\s*'
            r'vendor: "rustfs",\s*operations: s3::ROWS,\s*claims: &\[\],\s*\};', host, "published S3 overlay", fail)
        shapes(r"s3::declare\(Dialect::assemble\(&RECORD\)\)\.build\(\)", function(host, "dialect"), "published S3 builder")
    else:
        order = array("ROWS", "OVERLAY_ROW")
        if array("NAMES", "NAME") != order:
            fail("metadata listings: ROWS and NAMES disagree")
        one(r"static RECORD: DialectOverlay = DialectOverlay\s*\{\s*name: \"[^\"]+\",\s*vendor: \"rustfs\",\s*"
            r"operations: &ROWS,\s*claims: &\[\],\s*\};", host, "typed overlay", fail)
        kinds = [modules[a][1] for a in order]
        dialect = function(host, "dialect")
        caches = re.findall(r"static (\w+): OnceLock<Vec<ShadowingDecl>>", dialect)
        if len(caches) != 2 or len(set(caches)) != 2 or set(re.findall(r"::ROUTE, &(\w+)\)", dialect)) != set(caches):
            fail("metadata listings: declarations must have independent shadow caches")
        shapes(r"(?:static \w+: OnceLock<Vec<ShadowingDecl>> = OnceLock::new\(\); ){2}Dialect::assemble\(&RECORD\) "
               + " ".join(rf"\.declare::<{k}>\(on_the_s3_table\({k}::ROUTE, &\w+\)\)" for k in kinds)
               + r" \.build\(\)", dialect, "typed declarations")
        shapes(r"let shadows = shadows.get_or_init\(\|\| \{ route \.shadows \.iter\(\) "
               r'\.filter\(\|decl\| !decl.shadowed.starts_with\("rustfs:"\) \|\| NAMES.contains\(&decl.shadowed\)\) '
               r"\.copied\(\) \.collect\(\) \}\); DialectRoute \{ shadows, \.\.route \}", function(host, "on_the_s3_table"),
               "S3-table shadow projection")
    shapes(r"let listings = Arc::new\(Listings \{ server_ctx: Arc::clone\(server_ctx\), \}\); builder "
           + rf"\.register::<{kinds[0]}, _>\(Arc::clone\(&listings\)\) \.register::<{kinds[1]}, _>\(listings\)",
           function(host, "register"), "registered listing handlers")
    counted = listing_handler.verify(host, read, function, one, shapes, fail, with_bucket_engine=with_bucket_engine)
    app = read(NATIVE_ACCESS)
    shapes(r"authorize_bucket_listing\(req, bucket, listing.action\(\)\).await", function(app, "authorize"), "listing access")
    arms = re.fullmatch(r"match self \{ (.*?) \}", function(app, "action"))
    if not arms:
        fail("metadata listings: unreadable host S3 action match")
    mapping = {}
    for arm in split(arms[1]):
        row = re.fullmatch(r"Self::(\w+) => S3Action::(\w+)", arm)
        if not row or row[1] in mapping or row[2] not in actions:
            fail("metadata listings: unresolved host S3 action")
        mapping[row[1]] = row[2]
    rows = []
    variants = set()
    for index, alias in enumerate(order):
        module, kind = modules[alias]
        metric = rf"\s*const METRIC: S3Operation = S3Operation::{kind.removesuffix('WithMetadata')};" if counted else ""
        variant = one(rf"impl Listing for {kind}\s*\{{\s*const LISTING: MetadataListing = MetadataListing::(\w+);{metric}\s*\}}",
                      host, kind + " listing binding", fail)[1]
        if variant not in mapping or variant in variants:
            fail(f"metadata listings: no host action for {variant}")
        variants.add(variant)
        path = f"{DIALECT_DIR}/src/ops/{module}.rs"
        action = actions[mapping[variant]]
        row = typed_route(strip(blob(path)), kind, fail, split)
        if s3_table is not None:
            row["precedence"] = s3_table[index][2]
        verify_listing(row, action, fail)
        row["source"] = f"{pin}:{path}"
        rows.append(row)
    if len(mapping) != 2 or len(set(kinds)) != 2 or rows[0]["precedence"] >= rows[1]["precedence"]:
        fail("metadata listings: binding coverage or listing precedence disagrees")
    control = read(CONTROL_HOST)
    streams = admin_streams(control, read, close, fail)
    control_table = active_table(control, "control_plane")
    has_native_routes = (
        bool(re.search(r"\b(?:native_routes|native_authority)\b", control))
        or (root / NATIVE_ROUTES).is_file()
        or (root / NATIVE_AUTHORITY).is_file()
    )
    if has_native_routes and control_table is None:
        fail("control plane: native routes require the published control_plane table")
    routes_src = read(NATIVE_ROUTES) if has_native_routes else ""
    scoped = storage_units.enabled(re.findall(r"\b([a-z0-9_]+)::[A-Z][A-Za-z0-9]*", routes_src), fail)
    control_dialect = function(control, "dialect")
    control_assemble = function(control, "assemble")
    if stack_declares_lambda_fallback:
        if control_table is None:
            fail("control plane: object_lambda_fallback requires the published control_plane table")
        verify_gateway_stack_call_lambda_fallback(stack, close, split, fail, shared_edge=shared_edge)
        verify_object_lambda_dialect(control, close, fail, streams)
        fallback_in_prefix = verify_control_assemble_prefix(control_assemble, has_native_routes, True, fail, scoped=scoped)
        bindings = control_bindings(
            control,
            control_dialect,
            control_assemble,
            split,
            fail,
            control_table,
            has_native_routes,
            has_lambda_fallback=True,
            fallback_in_prefix=fallback_in_prefix,
            streams=streams,
        )
        registered = ["ControlPlane", "PostV3SpeedtestClientDevnull", *streams, "StsForm", *[kind for _, kind in bindings]]
        verify_assemble_object_lambda_fallback(control, registered, close, fail, scoped=scoped)
        has_lambda_fallback = True
    else:
        if streams:
            fail("control plane: speed streams require both dialects")
        if re.search(r"\b(?:object_lambda_dialect|assemble_object_lambda_fallback)\b", control):
            fail("control plane: unexpected object_lambda_fallback helper without GatewayStack field")
        if control_table is not None:
            verify_control_assemble_prefix(control_assemble, has_native_routes, False, fail)
        bindings = control_bindings(control, control_dialect, control_assemble, split, fail, control_table, has_native_routes)
        has_lambda_fallback = False

    if has_native_routes:
        direct_item(control, r"\bmod\s+native_authority\s*;", "control native_authority module", close, fail)
        direct_item(control, r"\bmod\s+native_routes\s*;", "control native_routes module", close, fail)
        authority_src = read(NATIVE_AUTHORITY)
        mounted_modules = native_claimed_routes(
            routes_src, authority_src, blob, has_lambda_fallback, admin_actions, strip, close, split, fail
        )
        if storage_units.enabled(mounted_modules, fail):
            storage_handler = read("rustfs/src/admin/handlers/storage_units.rs")
            storage_units.handoff_contract({
                "slot": function(control, "attach_head"),
                "record": function(control, "record_storage_units_update"),
                "take": function(control, "take_storage_units_update"),
                "dispatch": function(control, "call"),
                "read": storage_units.read_authority(storage_handler, top_block, close, fail),
                "write": function(storage_handler, "authorize"),
            }, fail)
        if "delete_v3_target_by_target_type_by_target_name" in mounted_modules:
            shapes(
                r"let key = route_key_canonical\(method, uri\.path\(\)\); "
                r"let matched = self\.table\.at\(&key\)\.map_err\(\|_\| S3Error::new\(S3ErrorCode::NotImplemented\)\)\?; "
                r"super::handlers::event::extract_target_params\(&matched\.params\)\?; Ok\(\(\)\)",
                function(router_src, "validate_notification_target_params"),
                "notification target parameter check",
            )
    if control_table is not None:
        if has_native_routes:
            admitted = ", ".join(["NAME", "STS_NAME", *(kind + "::NAME" for kind in streams)])
            shapes(
                rf"\[\s*{admitted},?\s*\]\s*\.contains\(&operation\) \|\| BORROWED\.contains\(&operation\) "
                r"\|\| native_routes::contains\(operation\)",
                function(control, "served"),
                "admitted control operation set",
            )
            one(r"\basync fn route\b[^;{}]*\{", control, "async Admission::route", fail)
            target_check = (
                r"if request\.operation == rustfs_gateway_dialect_rustfs_admin::native::ops::delete_v3_target_by_target_type_by_target_name::NAME \{ "
                r"self\.router \.validate_notification_target_params\(&head\.method, &head\.uri\) \.map_err\(handler_error\)\?; \} "
                if "delete_v3_target_by_target_type_by_target_name" in mounted_modules
                else r""
            )
            upload_error = ""
            if "put_media_v5_uploads_by_upload" in mounted_modules:
                direct_item(
                    control,
                    r"\buse rustfs_gateway_dialect_rustfs_admin::native::ops::put_media_v5_uploads_by_upload as write_upload;",
                    "upload operation import",
                    close,
                    fail,
                )
                upload_error = (
                    r"if request\.operation == write_upload::NAME \{ "
                    r"return Err\(upload_handler_error\(error\)\); \} "
                )
            shapes(
                r"if !served\(request\.operation\) \{ return Ok\(routed\(request\)\); \} "
                r"let head = context \.server_extensions\(\) \.get::<ClaimedHead>\(\) "
                r'\.ok_or_else\(\|\| handler_error\(s3_error!\(InternalError, "[^"]+"\)\)\)\?; '
                r"(?:super::compatibility::observe\(context, Some\(head\.uri\.path\(\)\)\); )?"
                r"let signed = request\.identity\.is_some\(\) && !head\.repeated_authorization; "
                r"self\.router \.admit\(&head\.method, &head\.uri, &head\.headers, signed\) \.map_err\(handler_error\)\?; "
                r"if head\.repeated_authorization \{ return Ok\(Decision::Deny\); \} "
                r"if native_routes::contains\(request\.operation\) \{ "
                + target_check
                + r"if let Err\(error\) = native_authority::authorize\(context, request, head"
                + (r", &self\.server_ctx" if scoped else "")
                + r"\)\.await \{ "
                + upload_error
                + r"if error\.code\(\) == &rustfs_s3_types::S3ErrorCode::AccessDenied \{ return Ok\(Decision::Deny\); \} "
                r"return Err\(handler_error\(error\)\); \} \} "
                r"Ok\(Decision::Allow\)",
                function(control, "route"),
                "host admission",
            )
            shapes(
                r"(?:Box::pin\(self\.route\(context, request\)\)|Box::pin\(async move \{ self\.route\(context, request\)\.await \}\))",
                function(control, "authorize_route_result"),
                "active control admission",
            )
            shapes(
                r"Box::pin\(async move \{ self\.route\(context, request\)\.await\.unwrap_or\(Decision::Deny\) \}\)",
                function(control, "authorize_route"),
                "control admission decision",
            )
        else:
            if re.search(r"\basync fn route\b", control):
                fail("control plane: unexpected async Admission::route without native_routes")
            shapes(r"\[NAME, STS_NAME\]\.contains\(&operation\) \|\| BORROWED\.contains\(&operation\)",
                   function(control, "served"), "admitted control operation set")
            admission = function(control, "route")
            shapes(r"if !served\(request.operation\) \{ return Ok\(routed\(request\)\); \} let head = context "
                   r"\.server_extensions\(\) \.get::<ClaimedHead>\(\) "
                   r'\.ok_or_else\(\|\| handler_error\(s3_error!\(InternalError, "[^"]+"\)\)\)\?; '
                   r"let signed = request.identity.is_some\(\) && !head.repeated_authorization; self.router "
                   r"\.admit\(&head.method, &head.uri, &head.headers, signed\) \.map_err\(handler_error\)\?; "
                   r"Ok\(if head.repeated_authorization \{ Decision::Deny \} else \{ Decision::Allow \}\)", admission, "host admission")
            shapes(r"let decision = self.route\(context, request\); Box::pin\(async move \{ decision \}\)",
                   function(control, "authorize_route_result"), "active control admission")
            shapes(r"let decision = self.route\(context, request\)\.unwrap_or\(Decision::Deny\); Box::pin\(async move \{ decision \}\)",
                   function(control, "authorize_route"), "control admission decision")
        shapes(r"if served\(request.operation\) \|\| request.identity.is_some\(\) \{ Decision::Allow \} else \{ Decision::Deny \}",
               function(control, "routed"), "admitted control inputs")
        shapes(r"let stage = routed\(request.route\(\)\); let decisions = request.decide_all\(stage, \|_\| stage\); "
               r"Box::pin\(async move \{ decisions \}\)", function(control, "authorize_input"), "control input decisions")
    control_rows = []
    for index, (module, kind) in enumerate(bindings):
        path = f"{DIALECT_DIR}/src/ops/{module}.rs"
        row = typed_route(strip(blob(path)), kind, fail, split)
        if control_table is not None:
            row["precedence"] = control_table[index][2]
        if row["query_requires"]:
            fail(f"{kind}: unexpected additional control-plane predicate")
        row["source"] = f"{pin}:{path}"
        control_rows.append(row)
    if len({row["precedence"] for row in control_rows}) != len(control_rows):
        fail("control plane: extension precedence is ambiguous")
    return {"s3": rows, "control_plane": sorted(control_rows, key=lambda row: row["precedence"])}, counted


def legacy_admin_extensions(source, matching_close, fail):
    def squash(text):
        return re.sub(r"\s+", " ", text)

    relative = "rustfs/src/admin/router.rs"
    text = source.text(relative)
    rows = []
    for function, enum, target_rule in (
        ("parse_replication_extension_request", "ReplicationExtRoute", "bucket"),
        ("parse_misc_extension_request", "MiscExtRoute", None),
    ):
        match = re.search(rf"fn {function}\([^)]*\)\s*->[^{{]*\{{", text)
        if not match:
            fail(f"{relative}: {function} not found")
        body = text[match.end():matching_close(text, match.end() - 1, "{", "}")]
        methods = [(m.start(), m.group(1)) for m in re.finditer(r"method\s*[!=]=\s*Method::(\w+)", body)]
        for variant in re.finditer(rf"{enum}::(\w+)(\s*\{{[^}}]*\}})?", body):
            before = body[:variant.start()]
            keys = re.findall(r'query_value_exact\(uri,\s*"([^"]+)"\)', before)
            if not keys:
                fail(f"{relative}: {enum}::{variant.group(1)} has no preceding query key")
            key = keys[-1]
            conditions = [c for c in re.findall(r"\bif\s+(.*?)\{", before, re.S) if f'"{key}"' in c or "value" in c]
            if not conditions:
                fail(f"{relative}: {enum}::{variant.group(1)} has no condition naming {key}")
            condition = conditions[-1]
            equals = re.search(r'value\s*==\s*"([^"]*)"|as_deref\(\)\s*==\s*Some\("([^"]*)"\)', condition)
            if equals:
                value_rule = f"equals:{equals.group(1) if equals.group(1) is not None else equals.group(2)}"
            elif "value.is_empty()" in condition:
                value_rule = "equals:"
            elif ".is_some()" in condition:
                value_rule = "present"
            else:
                fail(f"{relative}: unreadable discriminator condition {squash(condition)!r}")
            method = [name for start, name in methods if start < variant.start() and "!=" not in body[start:start + 12]]
            negated = [name for start, name in methods if "!=" in body[start:start + 12]]
            method_name = (method[-1] if method else negated[0] if negated else None)
            if method_name is None:
                fail(f"{relative}: {enum}::{variant.group(1)} has no method")
            fields = variant.group(2) or ""
            if target_rule:
                target = target_rule
            elif "object" in fields:
                target = "object"
            elif "None" in fields:
                target = "service"
            else:
                target = "bucket"
            rows.append({
                "name": f"{enum}::{variant.group(1)}" + ("" if not fields else f"[{target}]"),
                "variant": variant.group(1),
                "fields": fields,
                "method": method_name,
                "target": target,
                "query_discriminator": {"key": key, "rule": value_rule},
                "auth_mode": "custom",
                "auth_detail": "SignatureRequiredThenHandlerCheck",
            })
    actions = {}
    for function in ("replication_extension_policy_action", "authorize_misc_extension_request"):
        match = re.search(rf"fn {function}\([^)]*\)[^{{]*\{{", text)
        if not match:
            fail(f"{relative}: {function} not found")
        body = text[match.end():matching_close(text, match.end() - 1, "{", "}")]
        for arm in re.finditer(r"((?:\w+Route::\w+(?:\s*\{[^}]*\})?\s*\|?\s*)+)=>(.*?)(?=\w+Route::\w+(?:\s*\{[^}]*\})?\s*(?:\||=>)|\Z)", body, re.S):
            action = re.search(r"Action::\w+\((\w+)::(\w+)\)", arm.group(2))
            if not action:
                continue
            for route in re.finditer(r"(\w+)Route::(\w+)(\s*\{[^}]*\})?", arm.group(1)):
                actions.setdefault((route.group(2), squash(route.group(3) or "")), (action.group(1), action.group(2)))
    for row in rows:
        variant, fields = row.pop("variant"), squash(row.pop("fields"))
        found = actions.get((variant, fields)) or actions.get((variant, ""))
        if found is None:
            candidates = [a for (v, f), a in actions.items() if v == variant and (("None" in f) == ("None" in fields))]
            found = candidates[0] if len(candidates) == 1 else None
        if found is None:
            fail(f"{relative}: no authorisation action for {row['name']}")
        row["iam_action_enum"], row["iam_action"] = found
    return rows

def extension_inventory(root, repository, source, names, strip, close, split, wire_name, fail):
    legacy = root / METADATA_ROUTE
    if (root / NATIVE_HANDLER).is_file():
        if legacy.is_file():
            fail("both legacy and native metadata listing selectors are present; cannot establish the active host")
        tables, counted = native_tables(
            root, repository, names.get("S3Action", {}), strip, close, split, fail, names.get("AdminAction", {})
        )
        authorities = [HTTP_HOST, STACK_DISPATCH, ADMIN_ROUTER, NATIVE_STACK, NATIVE_HANDLER, NATIVE_ACCESS, CONTROL_HOST]
        if counted:
            authorities.append(listing_handler.HELPERS)
        if (root / NATIVE_ROUTES).is_file():
            authorities.extend([NATIVE_ROUTES, NATIVE_AUTHORITY])
        authorities.append("Cargo.lock")
        return {"extension_tables": tables}, authorities
    if not legacy.is_file():
        fail(f"RustFS source file {METADATA_ROUTE} is missing")
    rows = metadata_listing_routes(strip(legacy.read_text(encoding="utf-8")), METADATA_ROUTE, fail, close)
    rows.extend(legacy_admin_extensions(source, close, fail))
    for row in rows:
        row["iam_action_wire"] = wire_name(row["iam_action"], names, row.pop("iam_action_enum"))
    return {"extension_routes": rows}, ["rustfs/src/admin/router.rs extension parsers", f"{METADATA_ROUTE} metadata listing selector"]
