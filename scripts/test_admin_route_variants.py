#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Refuse ambiguous registrations and measure only the selected handler variant."""

import unittest
from pathlib import Path

import gen_rustfs_admin_route_inventory as inventory


FILE = "rustfs/src/admin/handlers/example.rs"
FIXTURE = '''
const ADMIN_PREFIX: &str = "/admin";
enum Kind { Probe, Read, Write, Inspect, Update }
struct Handler(Kind);
fn register_example_routes(router: &mut Router) {
    for (method, path, handler) in [
        (Method::GET, "/probe", &Handler(Kind::Probe)),
        (Method::POST, "/write", &Handler(Kind::Write)),
    ] {
        router.insert(method, &format!("{ADMIN_PREFIX}{path}"), AdminOperation(handler))?;
    }
}
impl Operation for Handler {
    async fn call(&self, req: Request) -> Result<Response> {
        authorize(permission(self.0))?;
        if matches!(self.0, Kind::Probe) {
            return json_response("ready");
        }
        match self.0 {
            Kind::Read => json_response("read"),
            Kind::Write => {
                let body = read_compatible_admin_body(req.input);
                json_response(body)
            }
            Kind::Inspect | Kind::Update => {
                let result = if matches!(self.0, Kind::Inspect) {
                    json_response("inspect")
                } else {
                    read_compatible_admin_body(req.input)
                };
                json_response(result)
            }
            Kind::Probe => json_response("ready"),
        }
    }
}
'''


SHARED = "rustfs/src/admin/handlers/mod.rs"
SEALING_HELPER = '''
pub(crate) fn owned_admin_json_response<T: Serialize>(path: &str, secret_key: &str, payload: &T) -> S3Result<AdminResponse> {
    let (body, content_type) = crate::admin::utils::encode_compatible_admin_payload(path, secret_key, to_vec(payload)?)?;
    Ok(AdminResponse::new(body, content_type))
}
'''


class Source:
    def __init__(self, text=FIXTURE, shared=None):
        self.files = {FILE: inventory.strip_comments(text)}
        if shared is not None:
            self.files[SHARED] = inventory.strip_comments(shared)

    def text(self, relative):
        return self.files[relative]

    def const(self, name, relative):
        if name != "ADMIN_PREFIX" or relative != FILE:
            raise inventory.InventoryError("unknown fixture constant")
        return "/admin"


def array_source(old="", new=""):
    registration = '''
    mod choices;
    use choices::{ITEMS, Kind};
    fn register_example_routes(router: &mut S3Router<AdminOperation>) {
        for item in &ITEMS {
            let key = item.kind();
            router.insert(key.verb(), &format!("?{}/{{item}}", key.selector()), AdminOperation(item))?;
        }
    }
    '''
    definitions = '''
    static ITEMS: [Handler; 3] = [
        Handler(Kind::Update), Handler(Kind::Inspect), Handler(Kind::Probe),
    ];
    enum Kind { Probe, Update, Inspect }
    struct Handler(Kind);
    impl Handler {
        fn kind(&self) -> Kind { self.0 }
    }
    impl Kind {
        fn verb(self) -> Method {
            match self { Self::Probe | Self::Inspect => Method::GET, Self::Update => Method::PATCH, }
        }
        fn selector(self) -> &'static str {
            match self { Self::Probe | Self::Update => "first", Self::Inspect => "second=2", }
        }
    }
    '''
    source = Source(registration.replace(old, new) if old else registration)
    source.files[FILE.replace("example.rs", "example/choices.rs")] = definitions.replace(old, new) if old else definitions
    return source


def facts(variant, text=FIXTURE, shared=None):
    _, body, streams = inventory.handler_body(Source(text, shared), "Handler", ("Kind", variant))
    return inventory.body_facts(body, streams)


def read_with(call):
    return FIXTURE.replace('Kind::Read => json_response("read"),', f"Kind::Read => {call},")


class VariantTests(unittest.TestCase):
    def test_v5_control_and_media_share_the_rustfs_only_surface(self):
        class Prefixes:
            @staticmethod
            def const(name, relative):
                return {"ADMIN_PREFIX": "/rustfs/admin", "TABLE_CATALOG_COMPAT_PREFIX": "/_iceberg/v1",
                        "TABLE_CATALOG_PREFIX": "/iceberg/v1"}[name]

        for path, surface in (
            ("/rustfs/admin/v5", "admin-v5"),
            ("/rustfs/admin/media/v5", "admin-v5"),
            ("/rustfs/admin/v50", "admin-v3"),
            ("/rustfs/admin/media/v50", "admin-v3"),
            ("/rustfs/admin/v5/apiCapabilities", "admin-v5"),
            ("/rustfs/admin/media/v5/uploads/{upload}", "admin-v5"),
            ("/rustfs/admin/v4/account/permissions", "admin-v4"),
            ("/rustfs/admin/v3/account/info", "admin-v3"),
            ("/minio/admin/v5/apiCapabilities", "root"),
        ):
            self.assertEqual(inventory.surface(path, Prefixes()), surface, path)

    def test_alias_only_sealing_cannot_pass_a_caller_secret_to_a_rustfs_only_handler(self):
        for code in [
            "encode_compatible_admin_payload(path, secret, body)",
            "read_compatible_admin_body(req.take_body(), 1024, path, secret)",
            "read_compatible_admin_body(req.take_body(), 1024, path, secret); encode_config_payload(body)",
        ]:
            with self.subTest(code=code):
                sealed, request, response = inventory.body_facts(code, set(), minio_alias=True)
                self.assertNotEqual(sealed, "none")
                self.assertEqual(inventory.body_facts(code, set(), minio_alias=False), ("none", request, response))

    def test_both_storage_unit_read_handlers_must_use_the_scoped_preference(self):
        source = """
            async fn read_preference(req: &AdminRequest) -> S3Result<(StorageUnitsResponse, Option<String>)> {
                let credentials = req.credentials().ok_or_else(|| s3_error!(AccessDenied, "authentication required"))?;
                let (caller, is_owner) = authenticate_envelope_credentials_with_context(credentials, req.envelope()).await?;
            }
            #[async_trait::async_trait]
            impl Operation for GetStorageUnitsHandler {
                async fn call(&self, req: AdminRequest, _params: Params<'_, '_>) -> S3Result<AdminResponse> {
                    let (preference, _) = read_preference(&req).await?;
                    json_response(&preference, req.headers().get("x-request-id"))
                }
            }
            #[async_trait::async_trait]
            impl Operation for GetStorageUnitsV5Handler {
                async fn call(&self, req: AdminRequest, _params: Params<'_, '_>) -> S3Result<AdminResponse> {
                    if req.uri().query().is_some_and(|query| !query.is_empty()) {
                        return Err(s3_error!(InvalidArgument, "storageUnits takes no query parameters"));
                    }
                    let (StorageUnitsResponse { mode, can_update }, etag) = read_preference(&req).await?;
                    answer(mode, can_update, etag)
                }
            }
        """
        def authority(text):
            metadata = inventory.metadata_listing
            return metadata.storage_units.read_authority(text, metadata.top_block, inventory.matching_close, inventory.fail)

        self.assertIn("authenticate_envelope_credentials_with_context", authority(source))
        for original, replacement in [
            ("(preference, _) = read_preference", "(preference, _) = unchecked"),
            ("}, etag) = read_preference", "}, etag) = unchecked"),
            ("read_preference(&req)", "read_preference(&other)"),
            ("let credentials =", "return Ok(defaults()); let credentials ="),
            ("async fn read_preference", "#[cfg(test)] async fn read_preference"),
        ]:
            with self.subTest(original=original), self.assertRaises(inventory.InventoryError):
                authority(source.replace(original, replacement, 1))

    def test_limited_json_with_an_explicit_request_type_is_buffered(self):
        for call in ("read_limited_json_body", "read_limited_json_body::<Request>"):
            self.assertEqual(inventory.body_facts(f"{call}(&mut req, MAX_BODY).await?", set()),
                             ("none", "buffered", "buffered"))
        self.assertEqual(inventory.body_facts("use admin_v5::read_limited_json_body;", set()),
                         ("none", "not-read", "buffered"))

    def test_optional_compatible_body_is_buffered_like_the_required_body(self):
        for helper in ("read_optional_compatible_admin_body", "read_compatible_admin_body"):
            self.assertEqual(inventory.body_facts(f"{helper}(req.take_body())", set()),
                             ("request-on-minio-alias", "buffered", "buffered"))

    def test_storage_unit_update_follows_only_the_permit_consumed_by_the_handler(self):
        source = """
        impl Operation for UpdateStorageUnitsHandler {
            async fn call() {
                let update = AuthorizedStorageUnitsUpdate::authorize(req.envelope()).await?;
                let body = req.take_body();
                update.apply(body, req.headers().get("x-request-id")).await
            }
        }
        impl AuthorizedStorageUnitsUpdate {
            async fn apply(self, mut body: Body) { body.store_all_limited(MAX_BODY_SIZE).await?; }
        }
        impl Other { async fn apply(self) { read_compatible_admin_body(req.take_body()); } }
        """
        def facts(text):
            _, body, streams = inventory.handler_body(Source(text), "UpdateStorageUnitsHandler")
            return inventory.body_facts(body, streams)

        self.assertEqual(facts(source), ("none", "buffered", "buffered"))
        self.assertEqual(facts(source.replace("store_all_limited", "unrelated")), ("none", "handed-on", "buffered"))
        self.assertEqual(facts(source.replace("update.apply", "other.apply")), ("none", "handed-on", "buffered"))
        self.assertEqual(facts(source.replace("AuthorizedStorageUnitsUpdate::", "Other::")), ("none", "handed-on", "buffered"))

    def test_pool_json_helpers_are_buffered_without_secret_handoff(self):
        for helper in ("parse_optional_json_body", "parse_required_json_body"):
            with self.subTest(helper=helper):
                self.assertEqual(
                    inventory.body_facts(f'{helper}(&mut req, "maintenance").await?', set()),
                    ("none", "buffered", "buffered"),
                )
        self.assertEqual(inventory.body_facts("return ready();", set()), ("none", "not-read", "buffered"))

    def test_direct_unit_variant_preserves_only_its_body_contract(self):
        source = Source('''
enum Handler { Read, Write }
fn register_example_routes(router: &mut Router) {
    router.insert(Method::GET, "/probe", AdminOperation(&Handler::Read))?;
    router.insert(Method::POST, "/write", AdminOperation(&Handler::Write))?;
}
impl Operation for Handler {
    async fn call(&self, req: Request) -> Result<Response> {
        match self {
            Self::Read => json_response("read"),
            Self::Write => {
                let body = read_compatible_admin_body(req.input);
                json_response(body)
            }
        }
    }
}
''')
        sites = inventory.insert_sites(source)
        self.assertEqual([site["variant"] for site in sites], [("Handler", "Read"), ("Handler", "Write")])
        for site, expected in zip(sites, ("not-read", "buffered")):
            _, body, streams = inventory.handler_body(source, site["handler"], site["variant"])
            self.assertEqual(inventory.body_facts(body, streams, minio_alias=False)[1], expected)

    def test_loop_records_each_constructor_binding(self):
        sites = inventory.insert_sites(Source())
        self.assertEqual(
            [(row["method"], row["path"], row["handler"], row["variant"]) for row in sites],
            [("GET", "/admin/probe", "Handler", ("Kind", "Probe")),
             ("POST", "/admin/write", "Handler", ("Kind", "Write"))],
        )

    def test_registration_groups_follow_each_called_module_file(self):
        root = inventory.ADMIN.as_posix() + "/"
        source = Source()
        source.files = {
            root + "mod.rs": "mod first; mod second; fn register_admin_routes(r: R) -> R {"
                             "first::register_routes(r)?; second::register_v2(r)?; }",
            root + "first.rs": "mod shared; mod unused; fn register_routes(r: R) { shared::register(r)?; }",
            root + "second/mod.rs": "mod shared; fn register_v2(r: R) { shared::register(r)?; }",
            root + "first/shared.rs": "fn register(r: R) {}",
            root + "second/shared/mod.rs": "fn register(r: R) {}",
            root + "first/unused.rs": "fn register(r: R) {}",
        }
        _, owners = inventory.register_graph(source)
        self.assertEqual(owners[(root + "first/shared.rs", "register")], "first")
        self.assertEqual(owners[(root + "second/shared/mod.rs", "register")], "second")
        self.assertNotIn((root + "first/unused.rs", "register"), owners)
        original = source.files[root + "first.rs"]
        for declaration in ("", '#[path = "other.rs"] mod shared;', "#[cfg(test)] mod shared;"):
            with self.subTest(declaration=declaration), self.assertRaises(inventory.InventoryError):
                source.files[root + "first.rs"] = original.replace("mod shared;", declaration)
                inventory.register_graph(source)
        source.files[root + "first.rs"] = original
        source.files[root + "mod.rs"] = source.files[root + "mod.rs"].replace(
            "mod first;", "mod first; use first::{shared as another};"
        ).replace("second::register_v2(r)?;", "another::register(r)?;")
        with self.assertRaisesRegex(inventory.InventoryError, "reached from both"):
            inventory.register_graph(source)

    def test_array_registration_follows_the_bound_methods_and_paths(self):
        sites = inventory.insert_sites(array_source())
        self.assertEqual(
            [(s["method"], s["path"], s["handler"], s["variant"], s["function"]) for s in sites],
            [("PATCH", "?first/{item}", "Handler", ("Kind", "Update"), "register_example_routes"),
             ("GET", "?second=2/{item}", "Handler", ("Kind", "Inspect"), "register_example_routes"),
             ("GET", "?first/{item}", "Handler", ("Kind", "Probe"), "register_example_routes")],
        )

    def test_array_handlers_use_only_their_defining_module(self):
        source = array_source()
        site = inventory.insert_sites(source)[0]
        defining = FILE.replace("example.rs", "example/choices.rs")
        operation = "impl Operation for Handler { fn call(&self) { RESPONSE } }"
        source.files = {FILE.replace("example.rs", "another.rs"): FIXTURE, **source.files}
        source.files[defining] += operation.replace("RESPONSE", 'json_response("ready")')

        def read():
            return inventory.handler_body(source, site["handler"], site["variant"], site.get("defining_file"))

        _, other, other_streams = inventory.handler_body(source, site["handler"], site["variant"])
        self.assertEqual(inventory.body_facts(other, other_streams), ("request-on-minio-alias", "buffered", "buffered"))
        relative, body, streams = read()
        self.assertEqual(relative, defining)
        self.assertEqual(inventory.body_facts(body, streams), ("none", "not-read", "buffered"))
        source.files[defining] += operation.replace("RESPONSE", "read_compatible_admin_body(req.input)")
        with self.assertRaisesRegex(inventory.InventoryError, "impl Operation"):
            read()
        source.files[defining] = source.files[defining].split("impl Operation", 1)[0]
        with self.assertRaisesRegex(inventory.InventoryError, "impl Operation"):
            read()

    def test_array_registration_rejects_unproven_bindings(self):
        for old, new in (
            ("router.insert(", "scratch.insert("),
            ("for item in &ITEMS {", "let router = scratch(); for item in &ITEMS {"),
            ("AdminOperation(item)", "AdminOperation(other)"),
            ("let key = item.kind();", "if enabled { continue; } let key = item.kind();"),
            ("use choices::{ITEMS, Kind};", "use other::ITEMS;"),
            ("mod choices;", '#[path = "elsewhere.rs"] mod choices;'),
            ("Handler(Kind::Update),", "different(),"),
            ("struct Handler(Kind);", "struct Handler(Elsewhere);"),
            ("enum Kind { Probe, Update, Inspect }", "enum Kind { Probe, Update, Extra }"),
            ("{ self.0 }", "{ Kind::Probe }"),
            ("Self::Probe | Self::Inspect => Method::GET", "_ => Method::GET"),
            ('Self::Inspect => "second=2"', 'Self::Inspect if enabled() => "second=2"'),
            ('Self::Inspect => "second=2",', ''),
        ):
            with self.subTest(change=new), self.assertRaises(inventory.InventoryError):
                inventory.insert_sites(array_source(old, new))

    def test_a_conditional_array_loop_is_not_an_unconditional_registration(self):
        source = array_source()
        source.files[FILE] = source.files[FILE].replace("for item in &ITEMS", "if false { for item in &ITEMS")
        source.files[FILE] = source.files[FILE].replace("AdminOperation(item))?;", "AdminOperation(item))?; }")
        with self.assertRaises(inventory.InventoryError):
            inventory.insert_sites(source)

    def test_an_immutable_alias_keeps_only_its_registered_match_arm(self):
        text = FIXTURE.replace("authorize(permission(self.0))?;", "let choice = self.0; authorize(permission(choice))?;")
        text = text.replace("match self.0 {", "match choice {")
        for variant in ("Read", "Probe", "Inspect"):
            self.assertEqual(facts(variant, text), ("none", "not-read", "buffered"))
        for variant in ("Write", "Update"):
            self.assertEqual(facts(variant, text), ("request-on-minio-alias", "buffered", "buffered"))

    def test_unproven_dispatch_aliases_are_refused(self):
        text = FIXTURE.replace("authorize(permission(self.0))?;", "let choice = self.0;")
        text = text.replace("match self.0 {", "match choice {")
        for binding in ("let mut choice = self.0;", "let choice = &self.0;", "let choice = copy_kind(self.0);",
                        "let choice = self.0; let choice = other();", "let choice = self.0; let alias = choice;",
                        "let choice = self.0; let (marker, choice) = other();"):
            with self.subTest(binding=binding), self.assertRaises(inventory.InventoryError):
                facts("Read", text.replace("let choice = self.0;", binding))
        with self.assertRaises(inventory.InventoryError):
            facts("Read", text.replace("match choice {", "match transform(choice) {"))

    def test_selected_writes_read_the_sealed_body(self):
        for variant in ("Write", "Update"):
            with self.subTest(variant=variant):
                self.assertEqual(facts(variant), ("request-on-minio-alias", "buffered", "buffered"))

    def test_read_variants_never_inherit_a_writes_secret_or_body(self):
        for variant in ("Probe", "Read", "Inspect"):
            with self.subTest(variant=variant):
                self.assertEqual(facts(variant), ("none", "not-read", "buffered"))

    def test_a_common_body_read_is_not_discarded(self):
        text = FIXTURE.replace("authorize(permission(self.0))?;", "read_compatible_admin_body(req.input);")
        self.assertEqual(facts("Probe", text), ("request-on-minio-alias", "buffered", "buffered"))

    def test_path_qualified_operation_impl_is_read(self):
        for path in ("crate::admin::router::", "super::", "router::"):
            with self.subTest(path=path):
                text = FIXTURE.replace("impl Operation for Handler", f"impl {path}Operation for Handler")
                self.assertEqual(facts("Write", text), ("request-on-minio-alias", "buffered", "buffered"))

    def test_another_trait_named_like_operation_is_not_read(self):
        for spelling in ("OwnedOperation", "crate::admin::OperationExt", "Operation2"):
            with self.subTest(spelling=spelling):
                text = FIXTURE.replace("impl Operation for Handler", f"impl {spelling} for Handler")
                with self.assertRaisesRegex(inventory.InventoryError, "no `impl Operation for Handler`"):
                    facts("Write", text)

    def test_path_qualified_stream_impl_marks_the_response_streamed(self):
        read = FIXTURE.replace('Kind::Read => json_response("read"),', 'Kind::Read => json_response(Feed),')
        for path in ("futures::", "futures_core::", "futures::stream::", "rustfs_s3_types::"):
            with self.subTest(path=path):
                text = read + f"struct Feed;\nimpl {path}Stream for Feed {{}}\n"
                self.assertEqual(facts("Read", text), ("none", "not-read", "streamed"))

    def test_a_stream_impl_the_handler_never_names_leaves_it_buffered(self):
        text = FIXTURE + "struct Feed;\nimpl futures_core::Stream for Feed {}\n"
        self.assertEqual(facts("Read", text), ("none", "not-read", "buffered"))

    def test_owned_stream_body_marks_the_response_streamed(self):
        for spelling in ("Body::from_stream(ReceiverStream::new(rx))", "rustfs_s3_types::Body::from_stream(feed)"):
            with self.subTest(spelling=spelling):
                text = FIXTURE.replace('Kind::Read => json_response("read"),', f"Kind::Read => json_response({spelling}),")
                self.assertEqual(facts("Read", text), ("none", "not-read", "streamed"))

    def test_only_the_invoked_request_type_lends_its_body_reader(self):
        text = read_with("Create::read(&mut req).await") + """
impl Create {
    async fn read(req: &mut AdminRequest) -> S3Result<Self> {
        read_json_body_with_validated_query(req, BODY_LIMIT).await
    }
    fn other(&self) { Body::from_stream(rx); }
}
impl Cancel {
    async fn read(req: &mut AdminRequest) -> S3Result<Self> { Ok(Self) }
}
"""
        self.assertEqual(facts("Read", text), ("none", "buffered", "buffered"))
        self.assertEqual(facts("Probe", text), ("none", "not-read", "buffered"))
        self.assertEqual(facts("Read", text.replace("Create::read", "Cancel::read")), ("none", "not-read", "buffered"))
        with self.assertRaisesRegex(inventory.InventoryError, "Create::read"):
            facts("Read", text.replace("impl Create", "impl Other"))

    def test_notification_response_follows_its_admission_wrapper(self):
        text = read_with("build_response(req).await") + """
async fn build_response(req: Request) -> S3Result<AdminResponse> {
    with_admission(req, &ADMISSION).await
}
async fn with_admission(req: Request, permit: &Permit) -> S3Result<AdminResponse> {
    Ok(AdminResponse::new(Body::from_stream(rx)))
}
"""
        self.assertEqual(facts("Read", text), ("none", "not-read", "streamed"))
        self.assertEqual(facts("Probe", text), ("none", "not-read", "buffered"))
        self.assertEqual(facts("Read", text.replace("with_admission(req,", "other.with_admission(req,")),
                         ("none", "not-read", "buffered"))

    def test_owned_body_from_bytes_stays_buffered(self):
        for spelling in ("Body::from(bytes)", "Body::empty()", "Body::from_streamed_len(n)"):
            with self.subTest(spelling=spelling):
                text = FIXTURE.replace('Kind::Read => json_response("read"),', f"Kind::Read => json_response({spelling}),")
                self.assertEqual(facts("Read", text), ("none", "not-read", "buffered"))

    def test_owned_request_body_taken_and_passed_on_is_handed_on(self):
        for spelling in ("req.take_body()", "req.into_body()", "s3s_req.take_body()"):
            with self.subTest(spelling=spelling):
                text = FIXTURE.replace('Kind::Read => json_response("read"),', f"Kind::Read => decode_elsewhere({spelling}),")
                self.assertEqual(facts("Read", text), ("none", "handed-on", "buffered"))

    def test_owned_request_body_taken_and_buffered_is_buffered(self):
        text = FIXTURE.replace('Kind::Read => json_response("read"),',
                               "Kind::Read => json_response(req.take_body().store_all_limited(64)),")
        self.assertEqual(facts("Read", text), ("none", "buffered", "buffered"))

    def test_a_body_method_on_something_else_is_not_a_request_read(self):
        for spelling in ("response.into_body()", "self.take_bodyguard()", "req.take_body_size"):
            with self.subTest(spelling=spelling):
                text = FIXTURE.replace('Kind::Read => json_response("read"),', f"Kind::Read => json_response({spelling}),")
                self.assertEqual(facts("Read", text), ("none", "not-read", "buffered"))

    def test_path_qualified_static_handler_type_is_read(self):
        source = Source(FIXTURE + "static EXAMPLE_HANDLER: crate::admin::handlers::example::Handler = Handler(Kind::Read);\n")
        self.assertEqual(inventory.handler_type(source, "EXAMPLE_HANDLER", FILE), "Handler")

    def test_site_replication_child_handlers_read_plain_body_via_parent(self):
        parent = "rustfs/src/admin/handlers/site_replication.rs"
        child = parent[:-3] + "/removal.rs"
        call = 'read_site_replication_json(req, "", false).await?'
        reader = """
mod removal;
async fn read_site_replication_json<T>(req: AdminRequest, secret_key: &str, compat_encrypted: bool) -> Result<T> {
    let body = read_site_replication_body(req, secret_key, compat_encrypted).await?;
    parse_site_replication_json(&body)
}
async fn read_site_replication_body(mut req: AdminRequest, secret_key: &str, compat_encrypted: bool) -> Result<Vec<u8>> {
    let body = if compat_encrypted {
        read_compatible_admin_body(req.take_body(), LIMIT, req.uri().path(), secret_key).await?
    } else {
        read_plain_admin_body(req.take_body()).await?
    };
    Ok(body)
}
async fn read_plain_admin_body(mut input: Body) -> Result<Vec<u8>> {
    let body = input.store_all_limited(LIMIT).await?;
    Ok(body.to_vec())
}
"""
        def facts(body, definitions, module=child, imports="use super::*;"):
            source = Source()
            source.files = {parent: definitions, module: imports + "\nimpl Operation for Removal { "
                            "async fn call(&self, req: AdminRequest) { " + body + "; } }"}
            _, code, streams = inventory.handler_body(source, "Removal")
            return inventory.body_facts(code, streams)
        self.assertEqual(facts(call, reader), ("none", "buffered", "buffered"))
        self.assertEqual(facts("answer()", reader), ("none", "not-read", "buffered"))
        for body, definitions in ((call.replace("false", "condition"), reader),
                                  (call, reader.replace("read_plain_admin_body(req.take_body())", "drop_body(req)")),
                                  (call, reader.replace("input.store_all_limited", "other.store_all_limited")),
                                  (call, reader.replace("mod removal;", ""))):
            with self.subTest(body=body, definitions=definitions), self.assertRaises(inventory.InventoryError):
                facts(body, definitions)

        registration = parent[:-3] + "/admin_endpoint.rs"
        registration_reader = reader.replace("mod removal;", "mod admin_endpoint;")
        imports = "use super::{AdminRequest,\n    read_site_replication_json,};"
        self.assertEqual(facts(call, registration_reader, registration, imports), ("none", "buffered", "buffered"))
        for invalid_imports in ("use super::{AdminRequest};",
                                "use super::{AdminRequest, read_site_replication_json as another_name};"):
            with self.subTest(imports=invalid_imports), self.assertRaises(inventory.InventoryError):
                facts(call, registration_reader, registration, invalid_imports)

    def test_a_shared_sealing_helper_seals_the_response(self):
        for call in ("super::owned_admin_json_response(path, &secret, &payload)",
                     "crate::admin::handlers::owned_admin_json_response(path, &secret, &payload)",
                     "owned_admin_json_response(path, &secret, &payload)"):
            with self.subTest(call=call):
                self.assertEqual(facts("Read", read_with(call), SEALING_HELPER), ("response-on-minio-alias", "not-read", "buffered"))

    def test_a_shared_helper_reached_through_a_same_file_helper_seals_the_response(self):
        text = read_with("answer(&payload)") + "\nfn answer(payload: &P) -> R { super::owned_admin_json_response(p, s, payload) }\n"
        self.assertEqual(facts("Read", text, SEALING_HELPER), ("response-on-minio-alias", "not-read", "buffered"))

    def test_an_uncalled_sealing_helper_seals_nothing(self):
        self.assertEqual(facts("Read", FIXTURE, SEALING_HELPER), ("none", "not-read", "buffered"))

    def test_a_shared_helper_that_does_not_seal_seals_nothing(self):
        plain = SEALING_HELPER.replace("encode_compatible_admin_payload", "encode_plain_payload")
        self.assertEqual(facts("Read", read_with("super::owned_admin_json_response(p, s, x)"), plain),
                         ("none", "not-read", "buffered"))

    def test_a_sealing_helper_only_in_the_shared_test_module_seals_nothing(self):
        shared = "#[cfg(test)]\nmod tests {\n" + SEALING_HELPER + "}\n"
        self.assertEqual(facts("Read", read_with("owned_admin_json_response(p, s, x)"), shared),
                         ("none", "not-read", "buffered"))

    def test_a_similarly_named_call_does_not_follow_the_helper(self):
        for call in ("owned_admin_json_response_plain(p)", "x.owned_admin_json_response(p)"):
            with self.subTest(call=call):
                self.assertEqual(facts("Read", read_with(call), SEALING_HELPER), ("none", "not-read", "buffered"))

    def test_the_shared_helper_lends_no_body_facts_but_its_seal(self):
        reading = SEALING_HELPER.replace("Ok(AdminResponse::new(body, content_type))",
                                         "store_all_limited(req.input); Ok(StreamingBlob::wrap(body))")
        self.assertEqual(facts("Read", read_with("owned_admin_json_response(p, s, x)"), reading),
                         ("response-on-minio-alias", "not-read", "buffered"))

    def test_plain_text_markers_stay_literal(self):
        saved = inventory.STREAMED_RESPONSES, inventory.BUFFERED_READS
        try:
            inventory.STREAMED_RESPONSES = ("Stream.Body(",)
            inventory.BUFFERED_READS = ("read.body(",)
            for text, expected in (("StreamxBody(", "buffered"), ("Stream.Body(", "streamed")):
                with self.subTest(text=text):
                    self.assertEqual(inventory.body_facts(text, set())[2], expected)
            for text, expected in (("readxbody(", "not-read"), ("read.body(", "buffered")):
                with self.subTest(text=text):
                    self.assertEqual(inventory.body_facts(text, set())[1], expected)
        finally:
            inventory.STREAMED_RESPONSES, inventory.BUFFERED_READS = saved

    def test_owned_stream_pattern_is_a_pattern_not_a_marker(self):
        self.assertTrue(all("\\" not in marker for marker in inventory.STREAMED_RESPONSES))
        self.assertEqual(inventory.body_facts("Body::from_stream(s)", set())[2], "streamed")
        self.assertEqual(inventory.body_facts("OwnedBody::from_stream(s)", set())[2], "buffered")

    def test_unknown_variant_is_refused(self):
        with self.assertRaisesRegex(inventory.InventoryError, "variant"):
            facts("Missing")

    def test_a_constructor_with_another_tuple_type_is_refused(self):
        with self.assertRaisesRegex(inventory.InventoryError, "tuple"):
            facts("Probe", FIXTURE.replace("struct Handler(Kind)", "struct Handler(Other)"))

    def test_unreadable_variant_condition_is_refused(self):
        text = FIXTURE.replace("matches!(self.0, Kind::Probe)", "self.0 == Kind::Probe")
        with self.assertRaisesRegex(inventory.InventoryError, "condition"):
            facts("Probe", text)

    def test_guarded_match_arm_is_refused(self):
        text = FIXTURE.replace("Kind::Read =>", "Kind::Read if enabled() =>")
        with self.assertRaisesRegex(inventory.InventoryError, "arm"):
            facts("Read", text)

    def test_borrowed_variant_dispatch_is_refused(self):
        text = FIXTURE.replace("match self.0", "match &self.0")
        with self.assertRaisesRegex(inventory.InventoryError, "dispatch"):
            facts("Read", text)

    def test_returning_match_arm_does_not_inherit_unreachable_body_reads(self):
        text = FIXTURE.replace('Kind::Read => json_response("read"),', 'Kind::Read => { return json_response("read"); },')
        text = text.replace('Kind::Probe => json_response("ready"),\n        }',
                            'Kind::Probe => json_response("ready"),\n        }\n        read_compatible_admin_body(req.input);')
        self.assertEqual(facts("Read", text), ("none", "not-read", "buffered"))

    def test_return_match_expression_is_refused(self):
        text = FIXTURE.replace("match self.0 {", "return match self.0 {")
        text = text.replace('Kind::Probe => json_response("ready"),\n        }',
                            'Kind::Probe => json_response("ready"),\n        };\n        read_compatible_admin_body(req.input);')
        with self.assertRaisesRegex(inventory.InventoryError, "return"):
            facts("Read", text)

    def test_registration_using_an_unbound_handler_is_refused(self):
        text = FIXTURE.replace("AdminOperation(handler)", "AdminOperation(other)")
        with self.assertRaisesRegex(inventory.InventoryError, "bind"):
            inventory.insert_sites(Source(text))

    def test_a_two_argument_map_insert_among_registration_loops_is_not_a_route(self):
        data_loop = """
        for (arn, name, id) in [("peer", "photos", "run"), ("other", "logs", "old")] {
            live.targets_map.insert(arn.into(), Status { bucket: name.into(), resync_id: id.into() });
        }
        """
        text = FIXTURE.replace("    for (method, path, handler)", data_loop + "    for (method, path, handler)")
        self.assertEqual(inventory.insert_sites(Source(text)), inventory.insert_sites(Source()))

    def test_a_malformed_route_loop_insert_is_refused_even_with_two_arguments(self):
        call = 'router.insert(method, &format!("{ADMIN_PREFIX}{path}"), AdminOperation(handler))'
        self.assertIn(call, FIXTURE)
        for replacement in ["router.insert()", "router.insert(method)", "router.insert(method, path)",
                            "table.insert(method, path)", "router.insert(method, path, handler, extra)"]:
            with self.subTest(replacement=replacement), self.assertRaisesRegex(inventory.InventoryError, "insert"):
                inventory.insert_sites(Source(FIXTURE.replace(call, replacement)))
        for replacement in ["router.insert(method, path)", "table.insert(method, AdminOperation(handler))"]:
            text = FIXTURE.replace("Method::", "Verb::").replace(call, replacement)
            with self.subTest(replacement=replacement), self.assertRaisesRegex(inventory.InventoryError, "insert"):
                inventory.insert_sites(Source(text))

    def test_multiple_insert_sites_in_one_loop_are_refused(self):
        text = FIXTURE.replace(
            "router.insert(method,",
            'router.insert(method, &format!("{ADMIN_PREFIX}{path}"), AdminOperation(handler))?; router.insert(method,',
        )
        with self.assertRaisesRegex(inventory.InventoryError, "insert"):
            inventory.insert_sites(Source(text))


class ServiceReadRegistrationTests(unittest.TestCase):
    def test_service_reads_are_bound_to_their_exact_action_and_route(self):
        metadata = inventory.metadata_listing
        v5 = metadata.admin_v5
        for module, operation, path, action in [
            ("get_v5_kms", "GetV5Kms", "/rustfs/admin/v5/kms", "kms:ServiceControl"),
            ("get_v5_kms_status", "GetV5KmsStatus", "/rustfs/admin/v5/kms/status", "kms:ServiceControl"),
            ("get_v5_kms_config", "GetV5KmsConfig", "/rustfs/admin/v5/kms/config", "kms:Configure"),
            ("get_v5_kms_backup_status", "GetV5KmsBackupStatus", "/rustfs/admin/v5/kms/backupStatus", "kms:Backup"),
            ("get_v5_tls_certificate", "GetV5TlsCertificate", "/rustfs/admin/v5/tlsCertificate", "admin:TLSCertificateStatus"),
            ("get_v5_heal_summary", "GetV5HealSummary", "/rustfs/admin/v5/healSummary", "admin:Heal"),
            ("get_v5_replacement_recovery", "GetV5ReplacementRecovery", "/rustfs/admin/v5/replacementRecovery", "admin:Heal"),
            ("get_v5_object_data_cache", "GetV5ObjectDataCache", "/rustfs/admin/v5/objectDataCache", "admin:ServerInfo"),
            ("get_v5_profiling_status", "GetV5ProfilingStatus", "/rustfs/admin/v5/profilingStatus", "admin:Profiling"),
            ("get_v5_tls_diagnostics", "GetV5TlsDiagnostics", "/rustfs/admin/v5/tlsDiagnostics", "admin:Profiling"),
            ("get_v5_scanner", "GetV5Scanner", "/rustfs/admin/v5/scanner", "admin:ServerInfo"),
            ("get_v5_expiry_status", "GetV5ExpiryStatus", "/rustfs/admin/v5/expiryStatus", "admin:ServerInfo"),
            ("get_v5_usage_recovery_intents_by_intent", "GetV5UsageRecoveryIntentsByIntent",
             "/rustfs/admin/v5/usageRecoveryIntents/{intent}", "admin:ConfigUpdate"),
            ("get_v5_background_heal", "GetV5BackgroundHeal", "/rustfs/admin/v5/backgroundHeal", "admin:Heal"),
            ("get_v5_site_replication", "GetV5SiteReplication",
             "/rustfs/admin/v5/siteReplication", "admin:SiteReplicationInfo"),
            ("get_v5_site_replication_status", "GetV5SiteReplicationStatus",
             "/rustfs/admin/v5/siteReplication/status", "admin:SiteReplicationInfo"),
            ("get_v5_site_resyncs_by_resync", "GetV5SiteResyncsByResync",
             "/rustfs/admin/v5/siteResyncs/{resync}", "admin:SiteReplicationResync"),
        ]:
            with self.subTest(module=module):
                self.assertEqual(v5.ROUTES.get(operation), ("GET", path))
                self.assertEqual(v5.OPS.get(module), (operation, (action,), "Service", False))
                previous = next(group for group in (
                    v5.SCANNER_READ_OPS, v5.KMS_AND_TLS_READ_OPS, v5.MAINTENANCE_READ_OPS, v5.KMS_READ_OPS, v5.GROUP_BATCH_OPS,
                ) if module not in group)
                self.assertEqual(v5.enabled(previous, inventory.fail), frozenset(previous))
                with self.assertRaises(inventory.InventoryError):
                    v5.enabled({**previous, module: v5.OPS[module]}, inventory.fail)
                for wrong in [("kms:Configure",), ("kms:Rekey",), ("kms:ServiceControl", "kms:Configure"),
                              ("kms:Backup",), ("kms:ServiceControl",), ("admin:TLSCertificatePublish",),
                              ("admin:Heal",), ("admin:SiteReplicationResync",), ("admin:ServerInfo",), ("admin:ConfigUpdate",),
                              ("admin:Profiling",), ("admin:SiteReplicationInfo",)]:
                    if wrong == (action,):
                        continue
                    with self.subTest(wrong=wrong), self.assertRaises(inventory.InventoryError):
                        v5.enabled({**v5.OPS, module: (operation, wrong, "Service", False)}, inventory.fail)
                source = Path(__file__).resolve().parents[1] / metadata.DIALECT_DIR / f"src/native/ops/{module}.rs"
                body = inventory.strip_comments(source.read_text(encoding="utf-8"))
                v5.check_route("GET", body, inventory.fail)
                for old, new in [(path, path + "/extra"), ("alias: None", "alias: Some(alias)"),
                                 ("query: None", "query: Some(selector)"), ("RequestBodyMode::None", "RequestBodyMode::Full")]:
                    self.assertIn(old, body)
                    with self.subTest(new=new), self.assertRaises(inventory.InventoryError):
                        v5.check_route("GET", body.replace(old, new), inventory.fail)
                with self.assertRaises(inventory.InventoryError):
                    v5.check_route("PUT", body, inventory.fail)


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
            actions += ("admin:AttachUserOrGroupPolicy", "admin:DeleteUser", "admin:RemoveServiceAccount")
            if module == "get_v5_operations_by_operation":
                actions += ("kms:Backup", "kms:Restore")
            self.assertEqual(v5.IDENTITY_AND_RECOVERY_OPS[module], (op, actions, shape, caller))
            if module != "post_v5_operations_by_operation_cancel":
                actions += ("admin:ImportIAM",)
            if module == "get_v5_operations_by_operation":
                actions += ("admin:TLSCertificatePublish", "admin:InspectData")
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


if __name__ == "__main__":
    unittest.main()
