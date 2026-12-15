# rustfs-gateway-core crate map

Agent entry point for operations, routing, codecs, authorization state and handler registration.

| File | Responsibility | Read it when |
|---|---|---|
| `src/contracts.rs` | Closed runtime vocabulary plus generated typed contract data. | A shared runtime module must consume a protected protocol decision. |
| `src/contracts/precondition.rs` | Closed conditional and byte-range runtime policy types. | A precondition contract needs a new typed consumer input. |
| `src/contracts/cors.rs` | Closed bucket-CORS runtime policy types and predicates. | A CORS parser, matcher or response path must consume a protected decision. |
| `src/contracts/select_restore.rs` | Closed select, event-stream and restore runtime policy types. | A select/restore protocol decision needs a typed runtime consumer. |
| `src/lib.rs`, `src/facade_internal.rs` | Module wiring, public re-exports, and ADR-0056 `#[doc(hidden)]` facade-sealed signed-bearer context bridge (`FacadeSeal`). | Start here for a core task or token-sealing boundaries. |
| `src/op.rs` | Operation identity, origin and authorization requirements. | Add an operation or inspect standard-name rules. |
| `src/ops/*.rs` | Exactly one `impl Operation` per AWS operation. | Change one operation's static contract. |
| `src/ops/delete_object_annotation.rs` | Reserves annotation deletion independently of destructive object deletion. | An annotation DELETE routes to DeleteObject or declares the wrong authorization floor. |
| `src/ops/get_object_annotation.rs` | Reserves a named annotation read independently of the parent object body. | A named annotation GET routes to GetObject or declares the wrong authorization floor. |
| `src/ops/put_object_annotation.rs` | Reserves annotation payload writes independently of parent object replacement. | An annotation PUT routes to PutObject or loses its required streaming body. |
| `src/ops/get_object_torrent.rs` | Reserves a torrent descriptor read independently of the parent object body. | A torrent GET routes to GetObject or declares the wrong authorization floor. |
| `src/ops/get_bucket_ownership_controls.rs` | Reserves an ownership-controls read independently of bucket object listing. | An ownership-controls GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_abac.rs` | Reserves an ABAC status read independently of bucket object listing. | An ABAC GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_analytics_configuration.rs` | Reserves one named analytics-configuration read independently of bucket object listing. | An id-bearing analytics GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_intelligent_tiering_configuration.rs` | Reserves one named tiering-configuration read independently of bucket object listing. | An id-bearing intelligent-tiering GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_inventory_configuration.rs` | Reserves one named inventory-configuration read independently of bucket object listing. | An id-bearing inventory GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_metadata_configuration.rs` | Reserves the V2 S3 Metadata read independently of bucket object listing. | A metadata-configuration GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_metadata_table_configuration.rs` | Reserves the legacy S3 Metadata table read independently of bucket object listing. | A metadata-table GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/get_bucket_metrics_configuration.rs` | Reserves one named metrics-configuration read independently of bucket object listing. | An id-bearing metrics GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/list_bucket_intelligent_tiering_configurations.rs` | Reserves tiering-configuration listing independently of bucket object listing. | A bare intelligent-tiering GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/list_bucket_inventory_configurations.rs` | Reserves inventory-configuration listing independently of bucket object listing. | A bare inventory GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/list_bucket_metrics_configurations.rs` | Reserves metrics-configuration listing independently of bucket object listing. | A bare metrics GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/list_directory_buckets.rs` | Reserves directory-bucket listing independently of ordinary account bucket listing. | An S3 Express control GET routes to ListBuckets or uses the S3 signature floor. |
| `src/ops/list_object_annotations.rs` | Reserves annotation metadata listing independently of the parent object body. | An annotation listing routes to GetObject or declares the wrong authorization floor. |
| `src/ops/list_bucket_analytics_configurations.rs` | Reserves analytics-configuration listing independently of bucket object listing. | A bare analytics GET routes to ListObjects or declares the wrong authorization floor. |
| `src/ops/rename_object.rs` | Reserves the S3 Express directory-bucket rename contract, validates `x-amz-rename-source` once, and seals the derived source behind `AuthorizedRead`. | A rename request routes to PutObject, skips source validation or authorization, or uses the wrong signing floor. |
| `src/ops/update_object_encryption.rs` | Reserves an object encryption update independently of destructive object replacement. | An encryption update routes to PutObject or declares the wrong authorization floor. |
| `src/ops/shared/` (including `copy_source/value.rs` for decoded Copy inputs), `src/ops/shared/event_stream/select.rs` | Shared protocol logic and lazy framing of typed Select events. | A shared rule changes, or Select event bytes, polling, and cancellation need inspection. |
| `src/ops/shared/rule_filter.rs` | The one rule `<Filter>`/`<And>` grammar lifecycle and replication both call, with each family's member set. | Either family's Filter or And acceptance changes. |
| `src/ops/shared/trailer_checksum.rs` | `request_checksum`: the checksum a streaming body claimed, from its header or from the trailer it ended with, under the header decoder's field rule. | A backend stores a part or object checksum, or a trailer-carried checksum goes missing. |
| `src/route/mod.rs` | Routing module map and pre-auth invariant. | Start a routing task. |
| `src/route/selector.rs` | Route predicates and entries. | Add or interpret a predicate. |
| `src/route/lattice.rs` | Selector overlap/refinement decision. | A conflict or shadowing decision is wrong. |
| `src/route/table.rs` | Ordered table construction and resolution. | A request selects the wrong operation. |
| `src/route/legacy_rustfs.rs` | Legacy RustFS's `x-id` and operation-key order, for a router built with `Selection::RustfsLegacy` (#1127). | A RustFS-profile request selects another operation than legacy RustFS. |
| `src/route/claim.rs`, `src/route/claim_values.rs` | A dialect's path-prefix claims, path templates (trailing catch-alls and opaque segments, ADR-0036/0040) and their typed values (ADR-0024). | A claim or template refuses, matches or extracts the wrong thing. |
| `src/route/claimed.rs`, `src/route/form_claim.rs` | Claimed rows and installed form claims, and the table the router asks before the S3 table; `form_claim.rs` is a dialect's form claim (ADR-0041): a `POST` of one exact path whose first `Content-Type` names the form media type, on every host. | A claimed request reaches the wrong row or reaches S3, or a form `POST` is taken or left wrongly. |
| `src/route/shadowing.rs` | Declaration types; mounts the generated record from `model/overlays/route.toml`. | A route intentionally stands before another. |
| `src/route/compiled.rs` | Fast lookup equivalent to the readable table. | Routing performance or equivalence fails. |
| `src/route/explain.rs` | Route explanation data. | `cargo xtask route explain` omits a reason. |
| `src/codec/mod.rs` | Per-operation wire codec contract. | Add a decode/encode binding. |
| `src/codec/view.rs`, `src/codec/view/**`, `src/codec/tests/view_authenticated_location.rs`, `tests/copy_source_input.rs` | Normalized metadata, static lookup names, authenticated credential facts and framed copies; `view/lifecycle_dates.rs` and `view/retention_date.rs` carry RustFS lifecycle source dates and validated object retention offsets. | Header/query/path decoding, credential location, or RustFS date preservation changes. |
| `src/codec/legacy_path.rs` | Legacy RustFS's path split (#1115): the whole path decoded once, the bucket ended at the first decoded `/`, and the refusals it makes before routing. | A RustFS-profile request reaches the wrong bucket, key or refusal. |
| `src/codec/document.rs`, `src/codec/document_tests.rs` | `DocumentReading` and `request_document`: under the RustFS profile a request document is read through `rustfs_gateway_xml::bound` with legacy RustFS's scalar grammars (`rustfs_scalar`), a refusal answered `MalformedXML` and a value the gateway cannot carry `InvalidArgument` (rustfs/gateway#1078); the tests hold each grammar and refusal code at its edges. | A request document is read differently under the RustFS profile, or a scalar grammar changes. |
| `src/codec/value.rs`, `src/codec/value_ext.rs`, `src/codec/body_literal.rs` | IR scalar conversions, extended range/omission helpers and strict wire forms; the MinIO body literals a marked view reads as their documents (RustFS profile, rustfs/backlog#1677 R6). | A scalar is accepted, rejected or rendered wrongly, an XML `omit_when` predicate misbehaves, or a body literal reads differently from legacy RustFS. |
| `src/codec/rustfs_listing.rs` | Legacy RustFS's `encoding-type=url` rule for a listing under the RustFS profile: which members, `/` literal, the echo. | A RustFS-profile listing encodes the wrong members or echoes the wrong value. |
| `src/codec/strict_date.rs` | The one HTTP-date spelling legacy RustFS reads a conditional date in (RustFS profile, rustfs/backlog#1677 R14). | A RustFS-profile date condition reads differently from legacy RustFS. |
| `src/codec/response.rs` | Encoded response/body allowance. | A response has the wrong body/status shape. |
| `src/codec/extra_headers.rs` | A handler's extra response headers and the gateway-owned names they may not use (rustfs/gateway#1018). | A backend header is refused, dropped or allowed to override the encoder. |
| `src/codec/tests/metadata_and_url.rs`, `src/codec/tests/entry_capacity.rs` | Metadata symmetry, CompleteMultipartUpload headers, listing encoding and decoded list capacity. | A list retains excess space or RFC 2047 or `encoding-type=url` behavior changes. |
| `src/authz.rs` | Authorization type-state and derived resources. | A handler can run without the intended proof. |
| `src/authz/rule.rs` | ADR-0025's action rules (any-of, all-of, fail-closed combination) and subject rules, and ADR-0026's set rule (strict single and set extraction into `Subjects`). | Several actions or named accounts decide an operation. |
| `src/authz/plan.rs` | The route-stage questions for a requirement and its subjects (one per action and account, plus every account's broader action), and their fail-closed settling. | A set, or every account, is authorised wrongly. |
| `src/authz/query.rs` | The strict one-parameter query reader subjects and a query-bound bucket share. | A query parameter authorisation depends on is read twice or leniently. |
| `src/registry/reject_rule_tests.rs` | Every registration refusal of an action or subject rule, and the overlay reading the rendered rule. | A rule is refused or admitted wrongly. |
| `src/cancellation.rs` | Runtime-independent handler cancellation signal and waiter registry. | A handler deadline or rollback signal is lost or amplified. |
| `src/request_context.rs`, `src/request_context/tests.rs` | The read-only handler request context (ADR-0022): principal, verified scope, routed target, raw target and header lines, transport values, POST success-control verdicts, and the explicitly named caller secret and verified form session token; the unit tests: no context for a rejected verdict, nothing for an anonymous one, every line copied, `Debug` redaction. | A handler needs to know who called, a context value is wrong or leaks, or a context unit guarantee changes. |
| `src/committed.rs` | Typed frozen response heads and statusless detached work for the generated deferred-operation set. | A permitted operation, early header, or committed outcome is wrong. |
| `src/handler.rs`, `src/handler/tests.rs`, `src/external_payload.rs` | Typed handlers, `Req` `Debug` redaction and unit tests, external-data execution interfaces and explicit producer error conversion. | Implement a handler, change `Req` `Debug`, represent a committed failure, or name an external-data capability. |
| `src/static_dispatch.rs` | Sealed generic codec and concrete-handler entry. | Build or audit the monomorphic facade path. |
| `src/dialect/error.rs` | `DialectError`, every dialect refusal as one enum. | A dialect refusal's wording or variant changes. |
| `src/dialect/claimed.rs`, `src/dialect/form.rs` | Operations a dialect serves inside its own claims (rows, aliases, the overlay cross-check) and behind a form claim (ADR-0041: one per claim, the claim as the overlay selector). | A claimed or form-claimed route is refused, or its record is not reviewed. |
| `src/registry/` | Handler/codec registration and erasure. | Registration, completeness or dynamic dispatch fails. |
| `src/dispatch.rs` | Route, registration and parameter refusal order. | A request fails in the wrong stage. |
| `src/error.rs` | Closed pre-authentication errors. | A refusal before authentication has the wrong status. |
| `src/error_resolution.rs`, `src/error_resolution/legacy.rs` | Closed contextual error resolution and body policy; `legacy.rs` is the RustFS profile's refusal (`LegacyRustfsRefusal`, rustfs/gateway#1148), a legacy RustFS error's code, message and fact headers exactly. | A contextual refusal has the wrong code, status, extras or body policy, or a RustFS-profile error answer differs from the legacy one. |
| `src/error_resolution/validate.rs` | Admission checks for an ordinary refusal: code, message and detail bounds, contextual codes, and which headers and details a code may carry. | A handler refusal is admitted or refused bare when it should not be. |
| `src/fault.rs` | Closed error headers/details. | An error document needs a reviewed field. |
| `src/cors/` | CORS rule and response primitives. | CORS semantics change. |
| `src/sse/` | Server-side encryption proof, bounded KMS context JSON validation and rejection types. | SSE headers or key handling change. |
| `tests/route_table.rs` | Route-table positive/negative matrix. | Any route row changes. |
| `tests/selector_required_params.rs` | c-param-1003 on `GetBucketAnalyticsConfiguration`: `id` routes to the read (listing without it) and the read decoded without it is a static 400. | A parameter is both a route discriminator and a required member. |
| `tests/dialect_claims.rs` | Claim capture, templates, aliases, typed values, the secret default, all-method filtering and overlaps. | A claim captures too much or too little, or a methodless row changes. |
| `tests/dialect_claims_refusals.rs`, `tests/dialect_form_claims.rs` | Every claim, template and claimed-row refusal, one variant each; form claims (ADR-0041): coverage on every host and query, media-type spellings, near misses, dispatch and every refusal. | A claimed-route or form-claim refusal changes, or a form claim covers too much or too little. |
| `tests/route_sizes.rs` | Independent compile-time size ceiling for the copied hot-path bucket. | The compiled router's bucket layout changes. |
| `benches/route.rs` | Allocation gate and non-blocking timing record for compiled route lookup. | Routing hot-path cost changes. |
| `benches/codec.rs` | Allocation ceilings and timing records for ListObjectsV2 encode, DeleteObjects decode and the GetObject head. | A codec change moves an allocation ceiling. |
| `tests/params_and_dispatch.rs` | Dispatch and required-parameter matrix. | Registry or dispatch changes. |
| `tests/pre_auth_errors.rs` | Static pre-authentication constructors and allowed statuses. | A pre-authentication constructor or status changes. |
| `tests/configuration_error_declarations.rs` | Static unconfigured-error declarations for operation triples. | A configuration operation's missing-state error changes. |
| `tests/registration.rs` | Registration rejection matrix. | Handler registration changes. |
| `tests/static_dispatch.rs` | Static dispatch order and identity mismatch. | Change the monomorphic core boundary. |
| `tests/precondition_range.rs` | Conditional/range behavior matrix. | Precondition logic changes. |
| `tests/range_part_table.rs` | Part-number window resolution and its refusals. | A `partNumber` read serves the wrong bytes or the wrong count. |
| `tests/error_resolution.rs`, `tests/legacy_rustfs_refusal.rs` | P1-04 contextual error outcome matrix; the RustFS profile's refusal: each legacy shape, every constructor refusal, masking and the copy-source restriction. | Change error masking, status, extras or body suppression, or a legacy refusal. |
| `tests/rule_filter_boundaries.rs` | Filter boundaries both consumers of the shared grammar still answer, side by side. | A lifecycle or replication Filter refusal changes. |
| `tests/security_request_policy.rs` | Unknown-element refusal for every security configuration PUT (allow-registered write policy). | A security PUT starts accepting, or stops refusing, an unregistered element. |
| `tests/purity_guard.rs` | Source-shape guards for pre-auth code. | Add public/core routing code. |
| `tests/xml_parse_replay.rs` | Replays `fuzz/seeds/xml_parse/` and 40,000 fixed-seed samples through the `xml_parse` property over `rustfs-gateway-xml`'s bounded reader. | Change an XML ceiling or refusal, or add a minimised fuzz regression seed. |
| `tests/select_records_framing.rs` | `EventSequence::records` splitting a payload past the one-message ceiling into consecutive frames, still refused out of phase. | Change `EventSequence::records` or `MAX_PAYLOAD_BYTES`. |
| `tests/event_stream_frame_replay.rs` | Replays `fuzz/seeds/event_stream_frame/`, every four-call sequence script and fixed-seed scripts through the `event_stream_frame` property: production framing and `EventSequence` held to an independent CRC, frame reader and sequence model. | Change event-stream framing, a header or payload ceiling, or the sequence order. |
| `tests/policy_json_replay.rs` | Replays `fuzz/seeds/policy_json/` and 20,000 fixed-seed samples through the `policy_json` property: the `PutBucketPolicy` codec and `validate_policy` held to a strict duplicate-aware JSON reader. | Change a bucket policy check or ceiling, or add a minimised fuzz regression seed. |
| `tests/restore_header_replay.rs` | Replays the Restore header grammar and calendar boundaries fuzz property on stable. | Restore header parsing or formatting changes. |
| `tests/golden/route-table.txt` | Protected ordered route table. | Never edit without the Breaking Change process. |
