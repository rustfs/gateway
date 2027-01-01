# Architecture guard scripts

Every file here named `check_<topic>.sh` is a deterministic guard: it takes no
arguments, prints a diagnostic to stderr when something is wrong, and **its
exit code is the verdict**. Each one can be run on its own:

```bash
scripts/check_layer_dependencies.sh
scripts/test_guard_scripts.sh          # runs the main guard suite and its negative cases
scripts/test_test_target_consolidation.sh # runs target-consolidation mutations in a parallel CI job
scripts/test_handlers_facade_fixture.sh # compiles the facade-only downstream macro fixture
GATEWAY_GUARD_QUIRK_LEDGER_ONLY=1 scripts/test_guard_scripts.sh # runs quirk-ledger mutations in a parallel CI job
GATEWAY_GUARD_JOBS=1 scripts/test_guard_scripts.sh # runs every case in one process, for debugging
```

`test_guard_scripts.sh` is split over four CI runners by `GATEWAY_GUARD_SHARD_GROUPS` /
`GATEWAY_GUARD_SHARD_GROUP`, and each runner splits its quarter again across worker
processes (one per core, capped at eight; `GATEWAY_GUARD_JOBS` overrides it). Each runner
proves afterwards that its workers executed exactly its own quarter, once each. It also watches its own clock against the
480-second budget CI gives it and stops with an explicit diagnosis rather than letting the
`timeout` wrapper kill it with an unexplained exit 124.

`run_gateway_tsan.sh` is the pinned-nightly a-asm-0024 execution command; it is a CI test rather
than a stable architecture guard.

`ci_budget.sh` runs one CI command under its wall-clock budget and reports the margin left over
**every run**, not only when the budget is blown:

```sh
scripts/ci_budget.sh 120 "target consolidation self-test" bash scripts/test_test_target_consolidation.sh
```

It exists because rustfs/gateway#188 and #217 were the same failure twice. A job grows with every
merge — AGENTS.md requires a mutation per new assertion, so case counts only go up — until it
crosses its hard `timeout`, and CI then prints `exit code 124` after every case has said `ok`. There
is no failing assertion to read and nothing names the clock, so the failure gets attributed to
whichever branch was next through the gate. #188 cost four pull requests a cycle each and one author
concluded their own work was broken; #217 sat red on main across three merges. Both times the margin
had been shrinking for weeks and nothing reported it.

So the wrapper prints `<label> completed in Ns of its Ms budget (P%)`, raises a `::warning::`
annotation past 80% of budget — visible on the pull-request checks UI, one PR early rather than on
the PR that crosses the line — and turns an overrun into an explicit `OUT OF TIME` diagnosis naming
the budget. `check_ci_test_split.sh` requires every timed command behind the `Test` aggregate to go
through it, so a new gate job cannot be added without a reported margin. A suite that can also watch
its own clock should still do so — `test_guard_scripts.sh` names the case in flight, which this
outer layer cannot — but the wrapper works for `cargo test` and everything else that will never
instrument itself.

## Conventions

These are binding for every script added here (rustfs/backlog#1723).

1. **Location and name.** `scripts/check_<topic>.sh`, executable, `#!/usr/bin/env bash`
   plus `set -euo pipefail`.
2. **Exit code is the verdict.** `0` = clean, non-zero = violation. No script
   may require a wrapper to interpret its output.
3. **Header comment is mandatory** and states three things:
   *what* it checks, *why* (with the issue or ADR that decided it), and
   *how to exempt* a case.
4. **Exemptions use the allowance-list pattern** borrowed from the rustfs/rustfs
   main repository (`check_unsafe_code_allowances.sh`): a plain-text file under
   `scripts/allowances/`, one entry per line, `#` for comments, each entry
   carrying a reason. Allowance files are hand-maintained and reviewed — there is
   deliberately no `--update-baseline` style regeneration flag, because a
   violation should cost a review, not one command. A guard treats a missing
   allowance file as an empty one, so none of them exist until they are needed.
5. **Root override.** Every guard honours `GATEWAY_CHECK_ROOT` so it can be run
   against a sandbox copy; this is what `test_guard_scripts.sh` uses.
6. **Only deterministic scripts may block CI.** LLM judgement (the expert roles
   in `.claude/skills/gateway-adversarial/`) produces verdicts, never a red
   build. See rustfs/backlog#1724.

`lib/cargo_deps.awk` is a shared helper, not a guard: it extracts declared
dependency names from a `Cargo.toml` so the three manifest-scanning guards agree
on what a "dependency" is.

## Registry

The full set of guards planned for this repository, with the phase each one
lands in. **Registration is not implementation** — names, scope and location are
fixed now so that the same check does not get written twice under two names.

### Implemented

| Script | Checks | Phase |
|---|---|---|
| `check_layer_dependencies.sh` | Internal crate dependency direction is one-way; the allow matrix is a DAG; `rustfs-gateway-conformance` may only use the facade; the stream kernel's normal/build dependencies stay on its reviewed external whitelist | P0 (Week-1, before P1) |
| `check_no_shared_trailers.sh` | Stream trailers are never stored behind a shared mutable optional slot; only EOF owns them | P1-05 |
| `check_no_trailer_mutex.sh` | P3-04 acceptance alias for the stronger workspace-wide shared-trailer guard | P3-04 |
| `check_checksum_case_coverage.sh` | All 38 P3-04 checksum and trailer ids map to active tests, a mutation-tested guard, trybuild, or the live range case | P3-04 |
| `check_response_encoding_ledger.sh` | All 39 P3-06 response-encoding ids map to enabled tests, conformance assertions, deterministic guards, or an explicit owning block | P3-06 |
| `check_no_as_any.sh` | Stream payloads expose no `as_any` or runtime downcast escape hatch | P1-05 |
| `check_stream_vocabulary.sh` | The stream kernel contains no S3 protocol vocabulary in source or comments | P1-05 |
| `check_pipeline_stage_shape.sh` | The real `RequestConfig` carrier owns its state and every state in its transition closure is a lifetime-free marker | P1-05 |
| `check_scalar_case_coverage.sh` | All 71 corrected P1-04 acceptance ids map to one atomic executable test or deterministic guard; the collided header-render case uses `c-etag-0101` | P1-04 |
| `check_etag_render.sh` | `ETag` has one contextual `render` entry and no `Display`, `From<ETag> for String` or `Into<String>` escape | P1-04 |
| `check_opaque_string.sh` | `OpaqueString` exposes no date/timestamp parsing convenience | P1-04 |
| `check_checksum_dependencies.sh` | `crc-fast` keeps default features off, enables only `std`, and is inherited by the types crate | P1-04 |
| `check_unsafe_code_allowances.sh` | The external crc-fast unsafe boundary has a reason/removal trigger and local Rust contains no unsafe token | P1-04 |
| `check_error_resolution_surface.sh` | ADR-0008 keeps one contextual HandlerError carrier, one ErrorResolution-to-S3Error bridge, no pre-resolution status writer, and HandlerError-only StageFilter seams | P1-04 |
| `check_scope_rejection_surface.sh` | ADR-0009 keeps configured scope remediation typed, canonically ordered, facade-private and separate from custom authenticator verdicts | P1-04 |
| `check_token_sealing_surface.sh` | ADR-0056 keeps bearer and header-token verdict, receipt, floor-claim, and context construction sealed behind `__facade_internal`, unexported by `rustfs-gateway`, and paired with run-time `from_own_admission` checks and trybuild fixtures | P2 |
| `check_assembly_case_coverage.sh` | All 24 P7-01 acceptance ids map in order to a named executable test or deterministic guard | P7-01 |
| `check_ring_boundaries.sh` | Ring 0/1 (`rustfs-gateway*`) depends on no `rustfs-*` crate and no ring-2 `rustfs-gateway-*` crate; `s3s` only via `rustfs-gateway-types`' `compat-s3s` feature, which must keep its `# DELETE BY` marker | P0 (Week-1) |
| `check_no_planning_docs.sh` | Agent notes and planning documents are not tracked by git (closes the `git add -f` hole that `.gitignore` leaves open) | P0 |
| `check_protected_files.sh` | Existing contract paths, `rust-version`, and deleted conformance cases require a literal `BREAKING` declaration in the PR body; new ADRs and cases remain unrestricted | P0-09 |
| `check_no_global_registry_deps.sh` | No `inventory` / `linkme` / `ctor` dependency in any `Cargo.toml` (ADR-0003) | P0-07 |
| `check_no_bundle_trait.sh` | No multi-operation `Handler` bundle supertrait; completeness stays a one-line registry check | P4-06 |
| `check_dyn_policy.sh` | Only core `Operation` and `Handler` may use AFIT/RPITIT; extension traits use `BoxFuture` | P4-06 |
| `check_macro_governance.sh` | The handler macro keeps adjacent macro-free docs, no link magic, no minted public types, unchanged method bodies, and registry equivalence | P4-07 |
| `check_ct_eq.sh` | Secret-bearing types (`Signature`, `Secret`, `SigningKey`, …) derive no `PartialEq` / `Eq` / `Debug`; every hand-written `PartialEq` calls `::subtle::ConstantTimeEq::ct_eq`; aliases and look-alike helpers cannot restore ordinary equality | P0 (before P2) |
| `check_expired_token_construction.sh` | `AuthError::ExpiredToken` is constructed in production only inside `PendingSessionRefusal::answer(&SignatureMatch)` in `crates/gateway/src/ext/session_answer.rs` (`rustfs/gateway#1584`) | P2 |
| `check_role_verdicts.sh` | PR bodies record each path-triggered advisory role with substantive evidence; deterministic presence is enforced but verdict judgement never blocks CI | P0-10 |
| `check_license_headers.sh` | Every tracked `.rs` file opens with the Apache-2.0 licence header (ADR-0001 provenance boundary) | P0 |
| `check_governance_attribution.sh` | The s3s relationship statement and adapted aws-sigv4 helpers retain their reviewed source, revision, licence, and copied-code registry entry | P0-01 |
| `check_smithy_timestamp_corpus.sh` | The vendored Smithy timestamp corpus matches its pinned bytes, case counts, license attribution, and format mapping | P1-04 |
| `check_has_operation_coverage.sh` | Every code-generated standard operation name has exactly one matching per-operation `HasOperation` reverse mapping | P1-07 |
| `check_op_file_shape.sh` | One `impl Operation` per `ops/<snake_name>.rs` and none outside it; the file name and the operation name agree; `ops/mod.rs` mounts every module; the `//! Shares:` declaration agrees with both the `shared::` use graph and the `//! Members:` list on the other end, in both directions for both; 800 lines over the ops tree with no allowance escape | P1 (rustfs/backlog#1895) |
| `check_copy_source_classifiers.sh` | Both standard Copy operations retain their executable classifier overrides and shared classifier wiring | ADR-0045 |
| `check_shared_members.sh` | Every `ops/shared/*.rs` module's `//! Members:` line agrees with the operations that actually reach it, in both directions | P1 |
| `check_shared_reachable.sh` | Every `pub` item under `ops/shared/` is re-exported by the `rustfs-gateway` facade, so a backend cannot be forced to reimplement a shared contract | P1 |
| `check_guard_grep_pipelines.sh` | The license and secret-hygiene guards contain no quiet grep option token, including in comments or strings; their grep checks must read input fully under `pipefail` | P0 |
| `check_english_only.sh` | No tracked file contains CJK text. `rustfs/backlog` is the one repository in the organisation where Chinese is allowed; this is not it. Matches by codepoint in Python — a grep bracket range is read by locale collation and flags an em dash | P0 |
| `check_ci_time_gate.sh` | Every PR job has a timeout, every dependency path stays within ten minutes, and Static checks / Clippy / Test retain their exact branch-protected contract | P0-04 |
| `check_no_github_hosted_runners.sh` | Exact workflow/job pairs in CI, Maintenance (repository, MSRV, target consolidation, quirk ledger, DTO compiler and error status), known-diffs review and model drift require `ubuntu-latest`; other jobs use org runners. Jobs declare timeouts and install host tools where needed, and pull-request workflows cancel superseded runs | ci |
| `ci_install_host_tools.sh` | Installs the host tools a GitHub-hosted image used to preinstall (`cc`, Ruby, Python, GNU `time` at `/usr/bin/time`, `ps`, `ss`, and `gh` or a C++ compiler when asked) and no-ops when they are already present | ci |
| `check_ci_annotation_integrity.sh` | No author-controlled webhook text reaches the CI log unencoded, where the runner would read a leading `::` as a workflow command; the pull-request body is exported through `toJSON(...)`, both consumers refuse a body that is not one JSON line, and the guard proves both directions against a control that renders the same fixtures the vulnerable way | rustfs/gateway#224 |
| `check_template_contract.sh` | Four issue templates, their enabled contact configuration and the PR template retain structured headings, stable gate anchors and byte-matched AGENTS checklist items | P0-05 |
| `check_adr_contract.sh` | ADR names, continuous numbering, metadata, five-section shape, supersession backlinks and the hand-maintained README index form one structured record | P0-06 |
| `check_generated_dto_packaged.sh` | ADR-0005 DTO package boundary. The mount symlink and `cargo package --list` tree are audited; `cargo xtask check-dto-packaged-paths` runs isolated rustc dep-info probes over every Cargo target, unmounted tracked source, and generated mount source with a probe exit-status + JSON diagnostic gate, full `include!`-closure rewriting, cfg/target worlds, and static-vs-probe witness coverage; `cargo xtask check-dto-build-depinfo` audits real Cargo build/test/example/build-script dep-info with expected-unit integrity, authenticated build-script/fingerprint/profile/rustflags facts, and missing dependency checks; `cargo xtask check-dto-packaged-invariants` audits the mount symlink, tracked symlinks, and package list; `cargo xtask check-dto-cargo-oracle` is a dedicated full-matrix compiler oracle gate that is not part of the default CI and adds authoritative per-command Cargo JSON build-script facts, `--fresh`, and observed-unit cross-checks; `cargo xtask check-dto-all` is the single-observation primary gate (isolated fresh Cargo compile plus dep-info/static/graph/invariants audits); `cargo xtask check-dto-graph-oracle` cross-checks resolved Cargo metadata and the unit graph; `cargo xtask check-dto-expansion-oracle` is a manual `-Zunpretty=expanded` oracle; `scripts/check_dto_guard_class_coverage.py` enforces the executed-fixture class ledger, module ownership and mounting, ≤800-line limits including the parent module and `tests.rs`, real-command suite wiring, uncommented test registrations, and fixture-helper self-tests. PR CI runs build-dep-info and invariants in the workspace-test jobs and packaged-paths in its dedicated `dto-packaged-paths` job through `scripts/guard_cargo.sh`; the differential and round fixture suites and the class ledger run in the scheduled maintenance DTO compiler self-test. See [DTO package-boundary guard](#dto-package-boundary-guard). | P1-06 |
| `check_no_dto_non_exhaustive.sh` | No generated dto struct carries `#[non_exhaustive]`; it forbids `..Default::default()` (E0639), which is the very syntax that keeps a new field minor (ADR-0004 P1) | P1-06 |
| `check_no_exhaustive_destructuring.sh` | No hand-written code destructures a dto without a trailing `..`; that is the one pattern a new field breaks (ADR-0004 P3) | P1-06 |
| `check_dto_fields.sh` | DTO public field count only grows (the `non_exhaustive` and destructuring halves are now implemented separately, see above) | P0-08 |
| `check_operation_spec_builder.sh` | `OperationSpec` construction stays on its additive builder — only the E0639 compile-fail fixture uses a literal — and inside `crates/core/src/ops/**` it uses `OperationSpec::standard`, so a standard operation cannot restate a status or an unconfigured code the overlay declares | P1-06 |
| `check_version_metadata.sh` | The types crate version carries a valid `+aws.YYYY-MM-DD` model date and keeps the workspace numeric version | P1-06 |
| `check_resolver_pure.sh` | `HostResolver::resolve` is synchronous and awaits nothing, no implementation holds a store handle, `HostQuery` declares exactly `host`/`path`/`method`, and no resolver code names a forwarded header. The resolver answers before authentication, so all four are amplification and enumeration properties rather than tidiness | P6-04 |
| `check_no_minio_source.sh` | Clean-room provenance: no AGPL licence text outside `scripts/allowances/clean-room-allowances.txt`, no comment claiming a port from MinIO or Garage, no vendored server tree or Go source, no `minio/minio` submodule or dependency. Rules 2-4 are not exemptable; the guard self-test caps scanner process counts and rejects literal absolute scanner paths so repository scans stay batched | P6-08 |
| `check_codec_policy.sh` | The bucket configuration family keeps its write grading: `PutPublicAccessBlock` refuses unregistered elements (`q-pab-0005`, generated guard) and `PutBucketPolicy` is gated on the strict duplicate-aware JSON check, while their persisted reads stay lenient and the six persisted switch configurations stay lenient on write. Lifecycle keeps its selected/unselected XML policy split: the generic HTTP codec stays dialect-neutral and lenient, while the explicit MinIO persisted policy registers `DelMarkerExpiration` at the exact slot and blocks incomplete rewrites | P5-09, P5-13 |
| `check_sse_key_never_leaks.sh` | The SSE-C customer key never leaves: no operation *output* binds a key header, the response invariant still strips both spellings, `KeyText::expose` has one call site, the SSE module has one `subtle::Choice`-to-`bool` conversion, and no formatting or logging macro names a customer key | P6-06 |
| `check_authz_consumption.sh` | Dispatch accepts only `Authorized<O>`; the authorization proof types have no public constructor; every operation explicitly declares derived resources | P4-05 |
| `check_authz_fail_closed.sh` | Authorization has exactly three decisions; only core settles them; denial is always AccessDenied; audit sinks cannot answer; examples contain no allow-all shortcut | P6-02 |
| `check_policy_snapshot_once.sh` | The service reads policy exactly once before either mandatory authorization stage | P6-02 |
| `check_authz_no_default_impl.sh` | Both `Authorizer` stages exist and neither has a default method body | P6-02 |
| `check_no_allow_all_in_examples.sh` | Rust examples contain no unconditional allow authorizer | P6-02 |
| `check_preauth_static_msg.sh` | `PreAuthError` retains a compile-time-only message field, formats no message at runtime, and has no string-leak laundering path in core source | P4-02 |
| `check_no_scaffold_on_main.sh` | No tracked or untracked `new-op` artefact retains the `SCAFFOLD: implement before merge` marker | P7-06 |
| `check_verify_map_generated.sh` | The operation-to-test map is codegen-owned and byte-for-byte current, never hand-maintained | P7-06 |
| `check_tool_versions_pinned.sh` | Six CI Cargo tools have one central exact version pin; no moving `latest` or `cargo-binstall` installer | P7-06 |
| `check_rust_toolchain_msrv.sh` | Cargo MSRV, `rdma/Cargo.toml`, `scripts/build-rdma.sh`, exact development toolchain, documentation, every workflow's Rust toolchain pin, and cross-workflow GitHub Action SHA pins agree on one compiler and one SHA per action; no workflow installs a moving channel | P0-02, #1634 |
| `check_rustfs_profile_registered.sh` | Every switch applied by `ServiceBuilder::rustfs_profile` and `SigV4Authenticator::rustfs_profile` is registered in `docs/rustfs-profile.md` and `rustfs_profile.rs` rustdoc with a concrete tracking reference and retirement/exit condition (zero `unregistered` entries) | #1634 |
| `check_xtask_codegen_surface.sh` | Codegen and facade crate verification use a bounded light dependency surface while other exact crate requests reuse the full runner | #60 |
| `check_map_files.sh` | Every workspace package has a bounded three-column MAP, docs.rs metadata and README-backed crate docs; maps never recommend forbidden inputs | P7-05 |
| `check_module_doc.sh` | Every hand-written Rust file answers responsibility, non-responsibility and upstream/downstream in its opening docs | P7-05 |
| `check_file_size.sh` | Hand-written Rust files stay within 800 lines or a reasoned, issue-linked allowance | P7-05 |
| `check_agents_forbidden_list.sh` | The three context-budget prohibitions each retain a reason and safe alternative | P7-05 |
| `check_agents_context_contract.sh` | The root task-start context budget remains bounded at 8 files and 40k tokens | P0-03 |
| `check_agents_layering.sh` | Scoped AGENTS files wait for the five-rule trigger and duplicate checker | P7-05 |
| `check_config_load_once.sh` | `c-lim-0005` binds one request to one hot-config snapshot; `c-lim-0041` freezes every `.load()` / `.load_full()` / `.rcu()` call site, each anchored by file, enclosing item and line text rather than line number, and every partial ConfigStore write to an `rcu` | P3-05, P7-01 |
| `check_chunk_limits.sh` | `c-lim-0042` binds a four-GiB chunk to header-time refusal and an instrumented peak-RSS increase below eight MiB; `c-lim-0064` repeats the attack across 100 concurrent one-byte feeders while keeping peak RSS and healthy p99 bounded | P3-05 |
| `check_missing_content_length.sh` | `c-lim-0020` / `c-lim-0022` bind an unframed non-streaming PutObject to 411 `MissingContentLength`, zero trailing bytes sent before the answer, and an observed socket close | P3-05 |
| `check_declared_body_limit.sh` | `c-lim-0021` binds an oversized declared body to an immediate 400 `EntityTooLarge` and an observed socket close without sending the body | P3-05 |
| `check_governor_fast_path.sh` | `c-lim-0004` binds the Governor boundary to the synchronous decision path and structurally rejects allocation operations there | P3-05 |
| `check_default_doc.sh` | Every public extension `Default` implementation states its security consequence; derived subjects are discovered rather than listed by hand | P7-01 |
| `check_minimal_assembly_lines.sh` | The complete assembly in the minimal example stays within twenty effective Rust lines | P7-01 |
| `check_example_contracts.sh` | Every Rust example is an explicit Cargo target and propagates recoverable errors instead of teaching panic-shaped handling | P7-04 |
| `run_minimal_listener_smoke.sh` | Runs the minimal example as a process, exercises its real TCP allow/refuse paths, and proves SIGINT reaches a clean shutdown | P7-04 |
| `check_gateway_tsan_wiring.sh` | The TSAN job keeps sanitizer/build-std flags, runs in required CI, and drives exactly 100 completed OS threads | P7-01 |
| `check_monomorphic_dispatch.sh` | The public static assembly emits direct operation codec and concrete handler calls, with no erased dispatch callback in that call chain | P7-01 |
| `check_handler_context_migration.sh` | Reviewed handlers keep legacy `call` beside an explicit `call_with_context`; core wrappers also retain the framework cancellation source through delegation | P3-03 |
| `check_handler_deadline_class.sh` | Every standard operation has one explicit closed handler-deadline class; unknown operations receive no implicit class | P3-05 |
| `check_transport_shared.sh` | Conformance and the facade consume one shared two-path transport vocabulary | P7-03 |
| `check_caps_have_impl.sh` | Every kernel-transfer capability advertised by response planning has a compiled production implementation | P7-03 |
| `check_schema_dimensions.sh` | The frozen conformance schema retains all nine P8-01 day-one expression dimensions | P8-01 |
| `check_evidence_shape.sh` | Every case has compact HTTPS/URN-plus-summary evidence and cannot carry pasted upstream prose | P8-01 |
| `check_baseline_ratchet.sh` | The conformance baseline failure set only shrinks | P8-01 |
| `check_conformance_rulings.sh` | `conformance/rulings/rustfs-profile.toml` is schema-valid, free of expired rulings, bound to existing corpus cases, and rules no `IN_PROCESS_ONLY` case | P9 |
| `check_runner_raw_bytes.sh` | Case requests retain a raw TCP byte path and acquire no normalizing client dependency | P8-01 |
| `check_xfail_ratchet.sh` | The Ceph s3-tests tolerated set only shrinks, unless the same change raises the file's generation by exactly one | P8-05 |
| `check_s3tests_filter.sh` | The s3-tests marker filter never grows an exclusion, never excludes `fails_on_rgw`, and always excludes `fails_on_aws` | P8-05 |
| `check_suites_pinned.sh` | External suites are reached at an exact commit or image digest, never a branch or a moving tag, and every suite workflow is cron-only; the s3-tests client is installed from the hash-locked `ci/s3tests/requirements.lock` (never tox) and its SUT serves the main, alt and tenant identities; the mint runner is complete, pinned to a linux/amd64 digest, launches through `ci/lib/sut.sh`, names every SDK, copies and redacts `/mint/log` before judging it, and uploads only its aggregate | P8-05 |
| `check_mint_baseline.sh` | Each per-SDK count in `ci/mint/baseline.txt` only goes down, unless the same change raises the generation by exactly one, and the SDK set is exactly `MINT_SDKS` in `ci/mint/pins.env` | P8-05 |
| `check_mint_report.sh` | Not a policy guard: proves the mint report fails on a count above the baseline, reports KNOWN and IMPROVED counts, keeps NA apart from failures, refuses incomplete or malformed runs, proposes generation +1 only from a complete run, names each failure by the class of its record's error and never its text, and redacts signing material | P8-05 |
| `check_no_vendored_suites.sh` | No external suite's source is committed here, detected by both path and content fingerprint | P8-05 |
| `check_third_party_doc.sh` | Every external suite's licence review records the upstream, the SPDX id, the vendoring decision, a re-runnable verification command, and the pin the runner actually uses | P8-05 |
| `check_s3tests_report.sh` | Not a policy guard: proves the baseline-aware report fails on an unlisted failure, tolerates a listed one, reports fixed and stale entries, and refuses a run that measured nothing | P8-05 |
| `check_sut_launcher.sh` | Not a policy guard: proves `ci/lib/sut.sh` reports ready only when a port is really bound and exits 3 with a diagnosis on every other path | P8-05 |
| `check_guard_sandbox_archive.sh` | Guard sandboxes use a temporary archive file; archive creation and extraction fail closed and clean partial state | P0 |
| `check_guard_suite_tail_reachable.sh` | The last mode gate in `test_guard_scripts.sh` is one the default run enters, so a case written at the end of the suite is not swallowed by a mode-scoped shard | P0 |
| `check_sig_case_coverage.sh` | All 163 P2-01 through P2-05 signature cases map to named executable evidence | P2-01 through P2-05 |
| `check_test_target_consolidation.sh` | Core, gateway and conformance integration sources each remain one explicit Cargo target, beside conformance's allocation target and gateway's socket-timing target, each exactly named; gateway compile-fail fixtures share one trybuild batch | P0-04 |
| `check_xtask_test_target_consolidation.sh` | All four xtask integration sources remain active and unique in one explicit Cargo target | P0 |
| `check_sig_test_target_consolidation.sh` | All nine sig integration sources remain active and unique in one explicit Cargo target | P0 |
| `check_server_test_target_consolidation.sh` | All six server integration sources remain active and unique in one explicit Cargo target | P0 |
| `check_test_target_coverage.sh` | Every workspace member shipping integration tests is either held in one target by a named consolidation guard or carries an exception row with its target count, a tracking issue and a reason; the counts are a ratchet | P0-04 |
| `check_no_host_normalize.sh` | Ring-1 server source never mutates Host or URI authority | P7-02 |
| `check_timeout_layer_ownership.sh` | Server owns three of six idle-timeout layers; `c-lim-0032` binds the ten-second slow-header close; `c-lim-0037` holds per-IP rejection and other-IP p99 under ten thousand half-open attempts; connection lifetime remains a separate safety valve; `c-lim-0061` keeps the write-progress layer's thousand-slow-reader closure, healthy p99 and resident-memory evidence executable | P3-05, P7-02 |
| `check_tuning_doc.sh` | Every server tuning field documents both directions of its tradeoff | P7-02 |
| `check_fuzz_targets_registered.sh` | Every `fuzz/fuzz_targets/*.rs` has a matching `[[bin]]`, every `[[bin]]` names a file that exists, and every target still declares `#![no_main]` and invokes `fuzz_target!` | P4-01 |
| `check_baseline_provenance.sh` | `benches/baseline.json` was written by `scripts/bench_baseline.py` from a named perf-evidence run and commit, and its digest still matches its contents | P8-07 |
| `check_fuzz_nightly.sh` | `fuzz-nightly.yml` fuzzes exactly the targets `fuzz/Cargo.toml` registers, on the cargo-fuzz and nightly pins `ci.yml` names, never on a pull request or push, and runs the out-of-process RustFS candidate `--endpoint` replay for `decode_diff` and `encode_diff` with crash artifact upload | P8-07, T3.10 |
| `check_no_duplicate_fuzz_targets.sh` | No two fuzz targets have the same body, and only `credential_header_parse` fuzzes `SigV4Authorization::parse` | P8-07 |
| `check_no_time_gate_on_shared_runner.sh` | AGENTS.md states that no wall-clock number blocks CI on the shared runners; wall-clock baselines are non-blocking; no bench assertion names a timing quantity; the PR gate runs no bench or release evidence, and the evidence and fuzz lanes run on neither pull requests nor pushes | P8-07 |
| `check_operations_json_fields.sh` | `generated/OPERATIONS.json` carries all seven wire fields per operation in order, one reverse index per field, each index exactly the inverse of the forward table in both directions, and the same operation set as `OPERATIONS.md` | P4-01 |
| `check_route_shadowing_authority.sh` | `model/overlays/route.toml` is the only source of cross-precedence route shadowing: every pair carries a reason and evidence, no `ShadowingDecl` is hand-written under `crates/core/src`, and the generated record matches the overlay pair for pair | P4-01 |
| `test_test_target_coverage.sh` | Not a guard: mutates the workspace skeleton and the coverage tables and asserts `check_test_target_coverage.sh` goes red on each | P0-04 |
| `test_guard_scripts.sh` | Not a guard: runs every guard on the tree and asserts each one fails on an injected violation | P0 |
| `test_handlers_facade_fixture.sh` | Not a guard: compiles a downstream Cargo fixture whose only dependency is `rustfs-gateway` | P4-01 |
| `test_sig_case_coverage.sh` | Not a guard: isolates the P2-02 and P2-05 signature coverage mutations from the central guard self-test | P2-02, P2-05 |

### Registered, not yet implemented (TODO)

| Script | Checks | Phase |
|---|---|---|
| `check_ci_time_gate.sh` | Total PR gate wall time stays inside the 10-minute budget | P0-04 |
| `check_role_verdicts.sh` | High-risk PR descriptions carry the required expert-role verdicts (PR-only job; needs the `## Role Verdicts` anchor from the PR template) | P0-10 |
| `check_quirks_evidence.sh` | Every quirk has ≥1 evidence and ≥1 case referencing it, consistent in both directions | P1 |
| `check_quirk_ledger.sh` | Every typed quirk joins its generated constant to one production consumer and bilateral executable case evidence. For a **mutable** rule the join is a claim by an operation overlay, not proof that running code reads the lowered value — `cargo xtask conformance mutate` is the half that can answer that | P1, P2 |
| `check_error_status_total.sh` | The error code to HTTP status mapping has one hand-written authority, covers every code an operation can produce, keeps the 5xx band to an explicit allowlist in both directions, and carries no row nothing reaches | P4-02 |
| `check_error_codes_json_fields.sh` | `generated/error_codes.json` carries all three fields per code in order, one reverse index per field, each index exactly the inverse of the forward table in both directions, the same codes and values as `generated/ERROR_CODES.md`, and a `server_fault` set equal to the 5xx band | P4-02 |
| `check_error_contract_ledger.sh` | Every one of the 24 acceptance ids in rustfs/backlog#1694 §7 maps to a resolved assertion in a case, a Rust test or a replayed guard mutation, or to a block with the issue that owns it; the 9/15 polarity split and each named case's declared polarity are pinned with it | P4-02 |
| `check_error_has_rule_ref.sh` | Diagnostic errors carry a rule reference (quirk id / RFC section / spec field path) | P2 |
| `check_wire_boundary.sh` | Wire-layer boundary constraints | P3 |
| `check_form_limits.sh` | The six POST Object form cases each name one active test; `FileReader` has one door and it takes a byte ceiling, composed with the deployment maximum by `min`; `FormLimits` grows no unlimited constructor | P3-05 |
| `check_governor_position.sh` | `c-lim-0039` fixes `Governor::try_acquire` after routing and before body reads; `c-lim-0040` observes a 503 with zero body reads | P3-05 |
| `check_no_header_unwrap.sh` | Header parsing never `unwrap`s | P3 |
| `check_no_duplicate_fuzz_targets.sh` | Fuzz targets are not duplicated between P2-07 and P8-07 | P8-07 |
| `check_agents_no_dup.sh` | Scoped `AGENTS.md` files do not restate root rules | Deferred until layered `AGENTS.md` files exist |


## DTO package-boundary guard

The detailed contract behind the `check_generated_dto_packaged.sh` registry row:

- **Probe path gate (`check-dto-packaged-paths`).** Runs `rustc --emit=dep-info` probes (with
  `--error-format=json`) over every Cargo target, unmounted tracked source, and generated mount
  source. A nonzero rustc exit is accepted only when every error is a narrow probe-mirror
  unresolved dependency-root import/module, missing-module, or post-expansion name-resolution
  artifact; missing include files, ambiguous imports, and other compiler errors fail closed
  instead of trusting a partial `.d`.
  The mirror rewrites the whole transitive code-`include!` splice closure, not only the target
  source, so dependency-use and alias rewrites reach included fragments. A static-vs-probe witness
  coverage check rejects any statically visible out-of-crate code `include!` or `#[path]` target
  that no probe world's dep-info witnessed.
- **Cfg and target worlds.** Source overlays widen every static `cfg`/`cfg_attr` branch (features
  including partial default and pair combinations, `debug_assertions`, `test` polarity, custom and
  build-script cfgs, target/dead cfg, and target-cfg atoms). Target-cfg-gated `macro_rules!`
  shadows, out-of-line `mod` declarations (including `#[path]`/`#[cfg_attr(..., path = ...)]`
  selection), and `include!` fragments are disabled in a conservative non-host probe world so a
  shadow that disappears on another target fails closed; the same target-cfg module/fragment
  shadow families are exercised by fixtures. `cfg_attr` path alternatives are probed separately,
  multiple/path-synthesized attributes fail closed, and referenced `tracked` non-`.rs` module
  sources are probed too.
- **Build-script facts.** A bounded build-script evaluator follows `mod`/`include!` closures and
  reachable functions, folds `let`/`const` values, string/byte literals, `concat!`, `format!`,
  split `print!`/`println!`/stdout writes, and `cargo:rustc-cfg`/`cargo:rustc-env` directives only
  from executed stdout output. Dead string literals are ignored; format placeholders are never
  passed as `--cfg`; dynamic/unknown output marks cfg/env facts dynamic and fails closed instead
  of guessing. Literal `cargo:rustc-env` values feed probe paths (dynamic env keys are given
  placeholders only while probing, and unresolved includes still fail closed). Probes also supply
  Cargo-provided `CARGO_PKG_*`, `CARGO_CRATE_NAME`, `CARGO_BIN_NAME`, `CARGO_MANIFEST_PATH`,
  `CARGO_CFG_*`, and `CARGO_FEATURE_*` values. Cargo's authoritative per-command
  `build-script-executed` env/OUT_DIR facts and authenticated `build/<pkg>-<hash>/output` facts
  (requiring a real build script and the matching `run-build-script` fingerprint) are materialized
  into a containment-checked mirror stub with symlink refusal and file/byte/nesting limits;
  unknown or unauthenticated OUT_DIR references fail closed.
- **Dependencies and macros.** Dependency macro facts use the consumer-selected feature set
  (`features`, `default-features = false`, optional features) and resolve transitive `pub use`
  re-exports to a fixed point across inline/out-of-line modules, globs, aliases,
  `self`/`crate`/`super`, `std`/`core` include macros, and nested module-qualified macro paths.
  Nested dependency macro calls in `include!` arguments are fail-closed, as is `$crate::<alias>!`
  include synthesis inside a dependency `macro_rules!` body. Local macro shadows, macro bodies,
  qualified/aliased builtin includes, and proc-macro synthesis markers remain fail-closed with the
  reviewed allowlist and static synthesis scanner.
- **Rustflags, profile, and target-cpu facts.** Rustflags are parsed token-wise from fingerprint
  argv arrays and shell-split string values, preserving `--cfg` values with spaces and honoring
  `CARGO_ENCODED_RUSTFLAGS`/`RUSTFLAGS`/matching `[target.*]` config entries/`[build]` rustflags
  precedence; only config target selectors matching the effective target apply. `-C target-cpu`
  replaces baseline `target_feature` values before explicit toggles; `-C`/`--codegen` opt-level
  (`-O`), debug-assertions, and signed target-feature facts are modeled. Profile package-override
  specs match Cargo exactly (`name`, `name@version`, `name:version` prefix, `*` for non-workspace
  packages; hyphens and underscores are not interchangeable), and package/env opt-level,
  build-override/env debug assertions, config-vs-manifest profile precedence, and custom profile
  inheritance are resolved.
- **Build dep-info (`check-dto-build-depinfo`).** Audits real Cargo dep-info and fingerprint facts
  for lib/bin/test/example/bench/proc-macro/build-script units, including profile/test-unit
  inference, target-cpu/target-feature/debug-assertion worlds, config/build rustflags, `--cfg test`
  polarity, data vs Rust-source data targets, and build-script cfgs. Expected dep-info files are
  derived from `.fingerprint` units so a self-deleted/missing build-script or test dep-info fails
  closed; statically active code-include targets are cross-checked against observed dep-info so a
  rewritten `.d` cannot hide an escape. Stale dep-info, missing dependencies, spoofed build-script
  `output` directories, and unauthenticated OUT_DIR generated code fail closed.
- **Compiler oracle (`check-dto-cargo-oracle`).** Runs Cargo offline across the metadata target
  matrix (default workspace all-targets plus every required-features target), audits emitted
  dep-info with the filtered build-depinfo engine, and cross-checks static/probe analysis. It
  binds Cargo `compiler-artifact` and `build-script-executed` facts (package, profile, features,
  target kind, build-script cfgs/env/OUT_DIR) to the Cargo command that produced them, uses
  fingerprint facts for fresh cached units, and rejects `RUSTC_WRAPPER` records with missing/null/
  empty `dep_file`, conflicting facts, or a dep-info file whose content digest no longer matches
  the digest captured immediately after rustc exited. Cargo runs with sanitized compiler/wrapper
  environment and the pinned toolchain, and passes `--locked` when `Cargo.lock` exists. `--fresh`
  rejects any unit Cargo marked fresh and, when no target directory is given, uses an isolated
  temporary target directory; `--all-features`, `--graph`, and an explicit target directory are
  supported. It is a dedicated full-matrix compiler oracle gate that is not part of the default CI
  budget because it compiles every workspace target; run it manually or periodically (its
  differential and round fixture scripts run in the scheduled maintenance DTO compiler self-test,
  not on pull requests).
- **Unified observation (`check-dto-all`).** The primary next-generation gate: one isolated,
  fresh Cargo observation per invocation (temporary target directory by default with `--fresh`
  enforced there, sanitized environment, `--locked` when the lockfile exists) whose emitted dep-info,
  wrapper facts, build-script facts, and artifacts are reused by the build-dep-info audit,
  static/probe cross-check, resolved-graph audit, and packaged-invariants audit instead of running
  separate Cargo compilations per gate. `--no-graph` / `--no-invariants` tune the auxiliary
  audits; `--all-features` and an explicit target directory remain available.
- **Graph oracle (`check-dto-graph-oracle`).** Runs `cargo metadata --offline --locked
  --all-features` and `cargo check --unit-graph -Z unstable-options --workspace --all-targets
  --all-features` behind `RUSTC_BOOTSTRAP=1` and compares the authoritative resolved graph with
  the guard's package scan: workspace package versions and targets, resolved feature sets,
  observed artifact features and target kinds, unit coverage of every scanned target
  (name/source path/kind), build-script custom-build units, default features, and declared extern
  dependencies. It requires a lockfile and fails closed on metadata/unit-graph parse errors. The
  same audit runs inside `check-dto-all` and `check-dto-cargo-oracle --graph`.
- **Expansion oracle (`check-dto-expansion-oracle`).** Runs the pinned compiler with
  `cargo rustc ... -- -Zunpretty=expanded` behind `RUSTC_BOOTSTRAP=1` for every expandable
  workspace target (skipping build scripts), scans the real expanded token stream for escaping
  `#[path]`/`cfg_attr(..., path = ...)` attributes, code `include!` arguments, and Rust-like data
  include targets (external non-Rust `include_str!`/`include_bytes!` data files keep the main
  guard's data-only exemption), and snapshots dep-info after each command so Rust-like files
  loaded from outside the crate and its allowed dependency mounts are reported. `--fresh` rejects
  cached artifacts; manual and differential oracle, not a default CI gate.
- **Cargo config and build guard.** Repository `.cargo/config`/`config.toml` compiler overrides
  (`build.rustc`, `rustc-wrapper`, `rustc-workspace-wrapper`, compiler `[env]` entries),
  `build.target-dir`, and non-host `build.target` fail closed in the oracle, build-dep-info, and
  packaged-paths guards. `xtask/build.rs` refuses those build keys before the xtask binary is
  linked. Guard-building cargo commands in CI and scripts go through `scripts/guard_cargo.sh`,
  which overrides repository and ambient compiler/wrapper selection with Cargo `--config` and
  `RUSTC`/`CARGO_BUILD_RUSTC*` environment sanitization while leaving rustflags intact.
- **Fixtures, class ledger, and fuzz harness.** Fail-closed regressions live in
  `scripts/test_dto_packaged_guard_review_cases.py`, `scripts/test_dto_packaged_guard_round2_cases.py`
  through `scripts/test_dto_packaged_guard_round21_cases.py`, and
  `scripts/test_dto_packaged_guard_differential.py`; `scripts/test_dto_guard_fixture_selftest.py`
  pins the fixture helper verdict contract (pass rc=0, finding exact rc=1; panic/usage rcs are
  rejected). `scripts/check_dto_guard_class_coverage.py` enforces module ownership and mounting,
  ≤800-line limits for guard modules, `dto_path_guard.rs`, `tests.rs`, and test modules, markers
  in string literals of executed fixture code (not dead functions/branches/docstrings), real
  command invocations in `test_guard_scripts.sh` (rejecting comments, echo/printf, heredocs,
  statically false branches, and function bodies), uncommented `mod` test registrations,
  non-stub modules, the fixture helper self-tests, and xtask/README oracle wiring.
  `scripts/test_dto_guard_fuzz.py [--seeds N]` is a manual deterministic differential fuzz
  harness: escape seeds require exact rc=1 and benign seeds exact rc=0; generated worlds cover
  feature, debug-assertions, test, and target-cfg predicates (target cfg sets from
  `rustc --print cfg --target`), inline and out-of-line module shadows, and cfg-gated path
  attributes against real rustc dep-info; witness-backed semantic cases cover the round-20
  target-cfg module, build-script dead/live/dynamic cfg, target-restricted/build config rustflags,
  dependency reexport/nested-macro/`$crate`/feature cases, `--cfg test`, and example polarity;
  weird-filename dep-info parsing is also exercised.
  `scripts/test_dto_guard_nextgen_cases.py` exercises the next-generation commands end to end
  (`check-dto-all` isolated fresh target and escape verdicts, graph oracle lockfile requirement and
  resolved-graph acceptance, fresh cargo-oracle temporary target, and expansion-oracle benign and
  synthesized-path verdicts).
  `scripts/test_dto_guard_workspace_fuzz.py [--seed-list ...] [--shrink] [--promote-dir DIR]` is
  a workspace-level real-Cargo differential fuzzer over 14 scenario classes (safe, includes,
  macro/module shadows, feature and target-cfg shadows, build-script dead/live/dynamic cfgs,
  dependency reexport chains, include-spliced dependency uses, benign/synthesized proc macros,
  example/test targets); it computes the expected verdict from default and
  `--no-default-features` Cargo dep-info witnesses, requires exact guard rc equality, and
  shrinks decorators and promotes minimal fixtures on mismatch. Manual/nightly harness, not part
  of the default PR gate.

## Scalar fuzz entry points

P1-04 registers `etag_parse` and `range_parse` in `fuzz/Cargo.toml`. Their acceptance run is
`cargo fuzz run <target> -- -runs=200000`; registration alone is not recorded as a completed run.
