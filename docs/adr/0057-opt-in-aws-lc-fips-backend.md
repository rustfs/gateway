# ADR-0057: An opt-in AWS-LC FIPS backend for request authentication

- Status: Accepted
- Date: 2026-12-05
- Trigger: licensing/dependency policy and crate boundary; an optional `aws-lc-rs` dependency and one shared crypto module consumed across rustfs-gateway-http, rustfs-gateway-sig, and rustfs-gateway.
- Supersedes / Superseded by: none

## Context

RustFS links this workspace as its inbound S3 stack and ships a `fips` build in which TLS, outbound
SigV4 signing and its other cryptography run on the AWS-LC FIPS module
([rustfs/rustfs#9215](https://github.com/rustfs/rustfs/issues/9215),
[rustfs/rustfs#9219](https://github.com/rustfs/rustfs/pull/9219)). Inbound authentication is not
covered: with RustFS's `fips` feature on, every primitive that authenticates a request here is
still computed by the RustCrypto crates, which are not a validated module.

Those primitives are SHA-256, HMAC-SHA256, HMAC-SHA1 and NIST P-256 ECDSA. Before this decision
they were named directly in seven runtime files across three crates: the SigV4 derivation and
signature (`crates/sig/src/derive.rs`), the canonical-request digest (`canonical.rs`), the POST
policy HMAC (`post_policy.rs`), SigV2 (`sig_v2/string_to_sign.rs`), the SigV4a KDF and verification
(`sigv4a_derive.rs`), the presigned replay fingerprint (`verifier.rs`), the streaming chunk chain
(`crates/http/src/ingest/signer.rs`, `signer_ecdsa.rs`) and the signed-body digest
(`crates/gateway/src/wire_read.rs`, `gate_pre_verification.rs`).

ADR-0055 rejected `ring` and `aws-lc-rs` for P-256 because their C code sits outside
`forbid(unsafe_code)` and adds a native toolchain to every build. Both reasons hold for a
**default** build. Neither answers a deployment that must run on a validated module.

The S3 `x-amz-checksum-*` algorithms in `rustfs-gateway-types` and the SSE-C key MD5 in
`rustfs-gateway-core` are keyless integrity checks the protocol mandates; they authenticate nothing.

## Decision

Add a `fips` Cargo feature to `rustfs-gateway-http`, `rustfs-gateway-sig` and `rustfs-gateway`,
off by default. Put every request-authentication primitive behind one public module,
`rustfs_gateway_http::crypto`, and select its backend there and nowhere else: RustCrypto (`sha2`,
`hmac`, `sha1`, `p256`) by default, and `aws-lc-rs` with its `fips` feature when `fips` is on.
`rustfs-gateway-sig` and `rustfs-gateway` name no hash, MAC or curve crate in runtime code; their
`fips` features only forward to `rustfs-gateway-http/fips`. Under `fips`, SigV4a derives its public
point and verifies its signatures inside AWS-LC, and SigV2 uses AWS-LC's
`HMAC_SHA1_FOR_LEGACY_USE_ONLY`, matching RustFS's own `rustfs-utils` crypto. Declare `aws-lc-rs`
with `default-features = false` at `1.19`, so a RustFS build resolves the single AWS-LC it already
links. We will NOT change any default-build behaviour, NOT add a non-FIPS AWS-LC backend, and NOT
move the keyless checksum algorithms behind the feature.

## Evidence

- The module lives in the lowest crate all its users already depend on; no edge is added to
  `scripts/check_layer_dependencies.sh` (`rustfs-gateway-sig` and `rustfs-gateway` both depend on
  `rustfs-gateway-http`).
- Known-answer vectors from FIPS 180-4, RFC 4231, RFC 2202 and RFC 6979 A.2.5 pass unchanged in
  both builds (`crates/http/src/crypto_tests.rs`); the RFC 6979 vector is itself high-S, so both
  backends are shown to accept AWS's non-normalised signatures.
- AWS-LC reports its module active under `fips`: `aws_lc_rs::try_fips_mode()` succeeds and
  `crypto::fips_mode_active()` asserts it in the same suite.
- `cargo tree -e normal -i aws-lc-rs -p rustfs-gateway-http -p rustfs-gateway-sig` and
  `cargo tree -e normal -i aws-lc-fips-sys --workspace` print nothing for a default build.
- `aws-lc-fips-sys` 0.14.4 is licensed `ISC AND (Apache-2.0 OR ISC) AND OpenSSL`; `cargo deny`
  admits it through one crate-scoped `OpenSSL` exception, mirroring the RustFS `deny.toml`.
- ECDSA signatures are randomised under AWS-LC and RFC 6979 deterministic under RustCrypto; every
  verifier in this workspace verifies rather than compares, so both are accepted by both
  [inferred from the suites passing in both builds].

## Rejected alternatives

- **A `cfg(feature = "fips")` at each call site.** Seven files in three crates, each a chance to miss
  one; a miss is silent because the request still authenticates on the unvalidated path.
- **A new `rustfs-gateway-crypto` crate.** A cleaner name, but a new node in the AGENTS.md layer
  matrix and in every guard that enumerates crates, for a module of one file that
  `rustfs-gateway-http` can already host without a new edge.
- **Host it in `rustfs-gateway-sig`.** `rustfs-gateway-http` verifies the streaming chunk chain and
  cannot depend on `rustfs-gateway-sig` (sig depends on http).
- **Use `aws-lc-rs` by default.** Restores both costs ADR-0055 rejected for every build that has no
  FIPS requirement.
- **Swap the verifier through `dangerous-replace-signature-verifier`.** Replaces the computation
  wholesale and moves SigV4 into the host; the chunk chain and signed-body digest would still run
  on RustCrypto.

## Consequences

A `fips` build needs the AWS-LC FIPS toolchain (CMake, Go, a C compiler) and links C code; the
default build does not change. Downstream users enable `rustfs-gateway/fips` (and
`rustfs-gateway-http/fips` where they depend on it directly). A new authentication primitive must
be added to `rustfs_gateway_http::crypto` with a known-answer test in `crypto_tests.rs`, never
called from its crate directly; `crypto::BACKEND` and `crypto::fips_mode_active()` let a host
assert which backend it linked. `deny.toml` carries the one `aws-lc-fips-sys` licence exception.
The PR gate does not build the FIPS backend; its suite is run on demand with `--features fips`.
