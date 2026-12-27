# rustfs-gateway-sig crate map

Agent entry point for SigV2/SigV4 parsing, canonicalization and verification.

| File | Responsibility | Read it when |
|---|---|---|
| `src/lib.rs`, `src/facade_internal.rs`, `src/facade_internal_tests.rs` | Public signature state machine, generated policy wiring, and ADR-0056 `#[doc(hidden)]` facade-sealed token bridge (`FacadeSeal`) with unit tests. | Start here for an authentication task, a missing signature-policy consumer, or token-sealing boundaries. |
| `src/canonical.rs` | Canonical request construction, including the explicit RustFS path constructor (#1314, #1315; `tests/legacy_paths.rs`). | A signature differs despite the same request. |
| `src/canonical_tests.rs` | The canonical request's own unit suite, split out at the 800-line limit. | A canonical-request rule decidable from the module's private items changes. |
| `src/clock.rs` | Single request-time snapshot, skew policy, and why a presigned URL's past bound is its lifetime. | Header, query, and POST-policy paths disagree about time. |
| `src/codec.rs` | Authorization wire parsing and rendering helpers. | Header authentication syntax is decoded incorrectly. |
| `src/derive.rs` | Verified scope and signing-key derivation. | An unchecked credential scope reaches HMAC derivation. |
| `src/floor.rs`, `src/floor_bearer.rs` | H1-H6 unconditional admission checks, the SigV2 admission branch, and bearer admission. | A verifier or authentication scheme appears able to bypass the security floor. |
| `src/header_token.rs`, `src/floor_header_token.rs` | The host-verified header token claim (ADR-0054): the claim's grammar and refused aliases, the sealed admission and receipt with their compile-fail probes, the host verifier's contract and the typed slot its identity is read from, and the floor branch that decides every request presenting the claimed header (`admits_header_token` is the one predicate). | A header token is admitted beside another credential, on an operation that should refuse it, or becomes forgeable. |
| `src/floor_tests.rs` | The floor's own unit suite, split out at the 800-line limit. | A floor rule decidable from a `WireView` alone changes. |
| `src/floor_anonymous.rs` | Service-level anonymous delegation and the one anonymous-admission predicate (ADR-0021). | An anonymous request reaches, or fails to reach, an operation's authorizer. |
| `src/floor_presigned.rs` | Service-level presigned widening and the one presigned-admission predicate (ADR-0035). | A presigned URL is admitted to, or refused on, an operation that did not opt in. |
| `src/floor_recognition.rs` | The sealing predicate's RustFS-profile reading: a query string or form is signed only when it carries its signature (rustfs/gateway#1130). | A request carrying presigned parameters without a signature is refused, or served anonymously. |
| `src/mode.rs` | Authenticated payload-mode selection. | HTTP framing receives the wrong mode. |
| `src/operation.rs` | Per-operation authentication-scheme policy. | Presigned or anonymous access reaches the wrong operation. |
| `src/parse.rs` | Credential and authorization parsing. | Date, region, service, or credential fields parse incorrectly. |
| `src/post_policy.rs` | Browser POST-policy parsing, field enforcement, and bounded SigV2 proof before JSON interpretation. | A POST form condition, filename, size range, or proof changes. |
| `src/post_policy_reading.rs` | Explicit operator and expiration readings with legacy UTC-offset normalization. | A RustFS SigV2 expiration spelling differs from the generic reader. |
| `src/post_policy_unrouted.rs` | Bounded credential material for an unrouted RustFS form, without upload enforcement. | An object-path form is refused in the wrong phase. |
| `src/post_policy_unsigned.rs` | A form policy no signature covers, read as legacy RustFS reads one, and the refusal naming the failed condition. | A RustFS-profile anonymous form's policy is enforced differently from legacy RustFS. |
| `src/post_policy_conditions.rs` | Condition shapes and opt-in ASCII operator case folding. | A condition operator or document member is accepted differently. |
| `src/post_policy_tests.rs` | Focused unit tests for POST-policy parsing and enforcement. | A POST-policy parser control or proof changes. |
| `src/post_policy_json.rs` | Bounded duplicate-free JSON parsing for POST policies. | JSON shape, string escaping, nesting, or element limits change. |
| `src/post_policy_redirect.rs` | The `success_action_redirect` builder: scheme, authority grammar, host allowlist, and parameter placement. | A redirect URL is accepted or refused wrongly, or the `Location` shape changes. |
| `src/presigned_expiry.rs` | How a presigned lifetime is read: the strict AWS `X-Amz-Expires` reader, and the RustFS profile's legacy readings of `X-Amz-Expires` and SigV2's `Expires` (`PresignedExpiryRule`). | A presigned URL is accepted or refused as expired or malformed, or the RustFS-profile lifetime rule changes. |
| `src/query.rs` | Presigned-query constraints and duplicate detection. | Query authentication, expiry, or duplicate handling fails. |
| `src/scheme.rs` | Closed authentication-scheme dimensions. | Header, query, POST, or SigV2 dispatch changes. |
| `src/scope.rs` | H5 scope cross-checks. | Credential date, region, service, or terminator validation changes. |
| `src/secret.rs` | Secret byte ownership, redaction, and constant-time boundaries. | Credential material leaks or becomes comparable. |
| `src/sig_v2/mod.rs` | SigV2's `Authorization` grammar, 20-byte signature decode, `Expires` rules and the `SigV2Policy` switch. | A legacy SigV2 client fails to authenticate, or SigV2 presigned needs turning on. |
| `src/sig_v2/sealed.rs` | `SealedSigV2`: the post-floor SigV2 request, which has no route to `SealedAws`. | A SigV2 request appears able to reach the SigV4 verifier. |
| `src/sig_v2/signer.rs` | The client half: the `Authorization` value and the presigned `Signature` a SigV2 SDK sends. | A test or the conformance suite has to produce a real SigV2 signature. |
| `src/sig_v2/timestamp.rs` | The timestamp grammars SigV2 and SigV4 read: `parse_sigv2_date` for `Date` headers and SigV4's `Date` fallback (rustfs/gateway#809; ISO basic or RFC 1123 with `GMT`/`+0000`/`-0000`), and `parse_sigv2_x_amz_date` for SigV2 `x-amz-date`, which also applies RFC 2822 numeric `±HHMM` offsets and normalises them to UTC. | A SigV2 client is refused as skewed when its clock is right. |
| `src/sig_v2/string_to_sign.rs` | SigV2's six-line string-to-sign and the 35 sub-resources it covers. | A SigV2 signature differs despite the same request, or a new S3 sub-resource must be signed. |
| `src/signature.rs` | Secret-bearing signature types and constant-time comparison. | Verification or redaction changes. |
| `src/sigv4a.rs` | SigV4a (`AWS4-ECDSA-P256-SHA256`) 4-field scope, `x-amz-region-set`, DER signature container, header/presigned parsers, and H5 `enforce_sigv4a_scope`. | SigV4a parsing, region-set rules, or scope validation changes. |
| `src/sigv4a_derive.rs` | SigV4a NIST SP 800-108 + FIPS 186-4 B.4.2 P-256 keypair derivation and ECDSA DER verification minting `SignatureMatch`. | SigV4a KDF, high-S normalization, or public verifying key export changes. |
| `src/sigv4a_signer.rs` | Client-side SigV4a header, presigned, and streaming (`aws-chunked`) signer for tests and facade consumers. | SigV4a signing fixtures or CRT `'*'`-padding encoding changes. |
| `src/signer.rs` | Test/client request signing, dated by `x-amz-date` or, on request, by the HTTP `Date` header. | Conformance requests are signed wrongly. |
| `src/signed_headers.rs` | Signed-header parsing and canonical selection, including the rule that a `Date` supplying the timestamp is signed, and the RustFS profile's verbatim reading of a list AWS would call malformed. | Header coverage differs between signer and verifier. |
| `src/signed_headers_legacy.rs` | The canonical headers and signed-headers line of a list read verbatim, as legacy RustFS writes them (rustfs/gateway#1130). | A RustFS client's uppercase, unsorted or repeated `SignedHeaders` is verified differently from legacy RustFS. |
| `src/timing.rs` | Constant-time comparison helpers. | Signature comparison timing changes. |
| `src/verdict.rs` | Proof-carrying authentication outcomes and errors. | Authenticated or anonymous outcomes become forgeable. |
| `src/verdict_tests.rs` | The verdict's own unit suite, split out at the 800-line limit. | A rule decidable from a `Verdict`, an `Identity` or an `AuthError` alone changes. |
| `src/verifier.rs` | Sealed AWS markers, custom verifier boundary, replay hook, and danger acknowledgement. | A custom or replacement verifier crosses its permitted boundary. |
| `tests/integration.rs` | Single Cargo target registering all integration-test modules. | Integration tests duplicate compile or disappear. |
| `tests/sig_v2.rs` | P2-06 evidence: sub-resource census, string-to-sign shape, `Authorization` grammar, `Expires` bounds. | Change any SigV2 contract. |
| `tests/post_object_form.rs` | `c-lim-0002`: the POST form's policy is proved before its file is read, and the file is read under `content-length-range`. | The POST Object ordering or its ceiling composition changes. |
| `tests/post_form_replay.rs` | Replays `fuzz/seeds/post_form/` and 20,000 seed mutations through the `post_form` property: both form grammars, every form ceiling, and the POST policy parsers' invariants. | Change a form grammar rule or a POST policy key rule, or add a minimised fuzz regression seed. |
| `tests/header_token.rs`, `tests/header_token_binding.rs` | The header token claim at the floor: grammar, exclusivity against every credential surface, value shape, which operations admit it, and what a verification yields; `_binding.rs`: refused aliases, the identity read from the request's own state, and the origin marked on the reported name. | Change what `SecurityFloor::admit` does with a claimed header, or the verifier's contract. |
| `tests/sig_v2_admission.rs` | P2-06 wiring evidence at the floor: SigV2 is never sealed for SigV4 and never anonymous. | Change what `SecurityFloor::admit` does with a SigV2 request. |
| `tests/sigv2_refused_floor.rs` | ADR-0052 evidence: `refuse_sigv2_under_every_policy` refuses every SigV2 shape before the parse, and leaves SigV4, anonymous, bearer and custom admissions alone. | Change the SigV2 refusal or how it composes with another floor rule. |
| `tests/compile_fail.rs` | Trybuild harness for compile-time proof boundaries. | A private witness or verified type becomes constructible. |
| `tests/security_floor*.rs`, `tests/hardening_regressions.rs` | P2-04 H1-H7 runtime evidence and rustfs/gateway#1628 security-hardening regressions. | Security-floor admission, POST policy, or scheme policy changes. |
| `tests/*.rs` | Remaining public verification and negative matrices. | Change any signature contract. |
| `benches/verify.rs` | Timing records for one header verification and one 64 KiB chunk-chain link. | Verification or chunk-signing cost changes. |
