# Changelog

## Pin AWS models to 68103743b (2026-12-10) (types 0.49.0+aws.2026-12-10, codegen 0.28.0, core 0.74.0, gateway 0.76.0, difftest 0.6.0)

BREAKING: re-pins `model/s3.json`, `model/sts.json`, their `.sha256` sidecars, and
`model/PROVENANCE.md` to upstream `aws/api-models-aws` commit
`68103743b5414b42acddfd52fc0ea0fc250d2883` (2026-12-10). The semantic diff is 1
wire-affecting change, 0 breaking: sts makes `AssumeRoleWithWebIdentityRequest.RoleSessionName`
optional (`required -> optional`), impacting `AssumeRoleWithWebIdentity`. The s3 model is
byte-identical to the previous pin; STS is not consumed by codegen, so no generated artifact,
DTO, route or field count changes.

Additive / migration: bump the git revision and `Cargo.lock` together. No DTO struct gained or
lost a member, no generated output changed, and no stored data changes. No ADR is required: the
diff reports 0 breaking changes.

## Refuse deferred subresources (core 0.72.0, codegen 0.27.0)

BREAKING: the standard route table refuses bucket `default-storage-class` reads/writes and object
`part` reads instead of handing them to ListObjects, CreateBucket, GetObject or ListParts. These
operations remain unimplemented; a caller receives NotImplemented until their handlers ship.
Migration: update the git revision and lockfile together. Do not use these subresource requests
as aliases for ordinary listing, bucket creation, object reads or multipart manifests. Remove the
subresource query key when the ordinary operation is intended. The explicit RustFS legacy selector
policy is unchanged. No DTO fields or stored data change.

## Pin AWS models to 81e275e75 (2026-12-04) (types 0.47.0+aws.2026-12-04, codegen 0.26.0, core 0.71.0, gateway 0.74.0, difftest 0.5.0)

BREAKING: re-pins `model/s3.json`, `model/sts.json`, their `.sha256` sidecars, and
`model/PROVENANCE.md` to upstream `aws/api-models-aws` commit
`81e275e7532ce51dbbd1af7b0c15491dc4d39b16` (2026-12-04). The generated changes are the four new
`Event` constants, the two bucket-notification IR files and `generated/subresource_bits.rs` (the
`part` and `default-storage-class` query keys); no DTO struct or `generated/dto/field_counts.txt`
changes. The semantic diff is 14 wire-affecting changes, 0 breaking: s3 adds the `GetPart`,
`GetBucketDefaultStorageClass` and `PutBucketDefaultStorageClass` operations and four `Event`
values (`s3:MultipartUpload:*`, `Aborted`, `PartCopied`, `PartUploaded`) across 7 changes; sts
adds `GetCertificate`, `GetTrustBundles` and `IssueWorkloadIdentityContext`, optional
`GetWebIdentityTokenRequest.TokenType`, the `webIdentityTokenTypeType` enum and two
`GetWebIdentityToken` errors across 7 changes.

Additive / migration: the generated surface is additive. The three new operations are deferred, so
they generate no DTO types yet; no existing DTO struct gained or lost a member; and the four `Event`
values are new constants on the string-wrapper type, so no struct literals or match arms need
changing. The generated routing data gains the `part` and `default-storage-class` query keys, but no
route is added until the operations are implemented. Bump the git revision and `Cargo.lock` together.
`GetPart` implementation is tracked by rustfs/gateway#1716; the bucket default-storage-class
operations are re-pinned only. STS is not consumed by codegen, so its additions do not change
generated output. No ADR is required: the diff reports 0 breaking changes.

## Pin AWS models to 3678d8a26 (2026-11-21) (types 0.45.0+aws.2026-11-21, codegen 0.23.0, core 0.68.0, gateway 0.71.0, difftest 0.3.0)

BREAKING: re-pins `model/s3.json`, `model/sts.json`, their `.sha256` sidecars, and
`model/PROVENANCE.md` to upstream `aws/api-models-aws` commit
`3678d8a26e38bf4855aff5bae7be447ca52e63a0` (2026-11-21, rustfs/gateway#1623), updating
`generated/dto/field_counts.txt` and generated DTO/codec/seam artifacts for 8 S3 operations.
Because generated DTO structs carry no `#[non_exhaustive]` (ADR-0004), exhaustive struct literals
constructing `AbortMultipartUploadOutput`, `CreateMultipartUploadOutput`, `ListPartsOutput`,
`MultipartUpload`, `UploadPartOutput`, `UploadPartCopyOutput`, `EncryptionConfiguration`,
`ReplicationRuleAndOperator`, or `ReplicationRuleFilter` must add the new optional fields
(`version_id: None`, `use_source_multi_region_key: None`, or `not: None`, or `..Default::default()`).
Migration: update the git revision and `Cargo.lock` together, and add the new `None` fields (or
`..Default::default()`) to any exhaustive struct literals of those nine DTO types; no wire break or
data migration is required. Existing persisted replication XML remains readable (`not` and
`use_source_multi_region_key` decode as `None`), and `serialize_replication_dto` fails closed with
`PersistenceBridgeError::UnsupportedMember` if a caller attempts to serialize a present
`UseSourceMultiRegionKey`, `Filter.Not`, or `Filter.And.Not` into the historical persistence format.
The `compat-s3s` seam similarly fails closed on those three replication request members (`sd-0059`,
`sd-0060`) and leaves the six new multipart output `version_id` members absent when converting from
legacy `s3s`.

Additive / validation: `rule_filter::replication` counts `Filter.Not` as a direct filter child and
`And.Not` as a condition inside `<And>`. `model/tools/drift.py` classifies the previously
unclassified Smithy traits (`aws.protocols#awsQueryError`, `aws.protocols#awsQuery`,
`aws.auth#sigv4a`, `smithy.api#eventPayload`, and `smithy.api#sensitive` in `WIRE_TRAITS`, with
`aws.protocols#awsQueryError` in `HTTP_TRAITS`; `smithy.api#input` and `smithy.api#output` in
`IGNORED_TRAITS`), verified by `model/tools/verify.py` and `model/tools/test_drift.py`. The two
breaking-flagged STS length widenings (`contextAssertionType` 2048->3072, `sourceIdentityType`
64->256) strictly relax upper bounds and `model/sts.json` is not yet consumed by codegen, so no new
ADR is needed.

## Seal bearer and header-token verdict and receipt construction (sig 0.18.0, core 0.67.0, dialect-rustfs-admin 0.15.0, gateway 0.70.0)

BREAKING: removes the public inherent methods `BearerAdmission::verify`,
`BearerAdmission::verify_alongside`, `SecurityFloor::bearer_alongside_signature`,
`HeaderTokenAdmission::verify`, `OperationFloor::with_query_bearer_claim`,
`RequestContextView::with_bearer_receipt`, and `RequestContextView::without_bearer_token`, and
narrows `rustfs_gateway_dialect_rustfs_admin::admin::zip_token_floor` to `pub(crate)` (ADR-0056,
rustfs/gateway#1574). Migration: hosts installing verifiers through
`ServiceBuilder::bearer_token_verifier` and `ServiceBuilder::host_verified_header_token` and
reading `RequestContextView::bearer()` or `RequestContextView::header_token_principal()` require no
source changes; direct callers of the removed methods must route requests through `S3Service` and
install the RustFS admin dialect via `rustfs_admin_dialect()`.

Additive / hardening: `BearerReceipt::claim()` exposes the read-only `QueryBearerClaim` descriptor
(name and suffix only; never the token); `RequestContextView::from_pipeline` strips the bearer
query parameter automatically for `Verdict::Bearer`; cross-crate calls move behind
`#[doc(hidden)]` `__facade_internal` modules gated by `FacadeSeal` (never re-exported by
`rustfs-gateway`), merging `bearer_alongside_signature` + `verify_alongside` into an atomic
`Verdict::Authenticated`-gated helper and replacing `with_bearer_receipt`/`without_bearer_token`
with an invariant-checking atomic `attach_signed_bearer_receipt` helper; `scripts/check_token_sealing_surface.sh`
polices the boundary while retaining run-time `from_own_admission` (`bearer_admitted` /
`header_token_admitted`) checks.

## Host-verified header token claim (sig 0.15.0, core 0.60.0, gateway 0.62.0)

BREAKING: `AuthSchemeRef` gains `HeaderToken`, the scheme of a request admitted by the service's
header token claim, whose principal the host's verifier reported (ADR-0054, rustfs/gateway#1586).
Migration: a `match` on `AuthSchemeRef` adds an explicit `HeaderToken` arm; do not fold it into a
signed arm or into `Bearer`. A handler that serves such requests reads the principal through
`RequestContextView::header_token_principal()`; `principal()` stays the signed principal and is
`None` for them.

Additive: `ServiceBuilder::host_verified_header_token(claim, verifier)`, `HeaderTokenClaim` with
`refusing_aliases`, `InvalidHeaderTokenClaim`, the `HeaderTokenVerifier` host trait with its
`Established` slot type and `HeaderTokenRefused`, `HeaderTokenAdmission`, `HeaderTokenReceipt`,
`Identity::origin` and `IdentityOrigin` (part of `Identity`'s equality; every identity built before
this change is `AccessKey`), `AssemblyError::HeaderTokenClaimWithoutVerifier`,
`Admission::HeaderToken`,
`Verdict::HeaderToken` with `Verdict::header_token_receipt()`,
`SecurityFloor::with_header_token_claim`, `header_token_claim` and `admits_header_token`, and the
`HEADER_TOKEN_POSTURE` start-up line with its `gateway_header_token_posture` event. Nothing is
installed by default, and without the opt-in a request carrying the header is served exactly as
before.

With the opt-in: a request whose only credential is the claimed header is served as the identity
the verifier reports, on every standard S3 operation. A privileged operation, one of the STS
service, one that takes a browser form, one that declares a query bearer claim and one that
requires SigV4 under every policy refuse it. A claim names an `x-` extension header outside
`x-amz-`. The header beside any other credential surface is
refused `403` before any verifier runs. A refusal, a panic or a missing verifier is `403`, never an
anonymous request. The verifier is not given the token, and the claimed header is removed from the
request before acceptance, so no authorization or handler context holds it. The request is
unsigned and its body is held to what an anonymous body is. The recorded-request corpus redacts
`x-auth-token` and `x-storage-token`.

## Zip-download bearer claim (sig 0.14.0, core 0.59.0, gateway 0.61.0, dialect-rustfs-admin 0.13.0)

BREAKING: `AuthSchemeRef` gains `Bearer`, the scheme of a request admitted by an operation's query
bearer claim and verified by the host (ADR-0042, rustfs/gateway#1400). Migration: a `match` on
`AuthSchemeRef` adds an explicit `Bearer` arm; do not fold it into a signed arm. Additive:
`OperationFloor::with_query_bearer_claim`, `QueryBearerClaim`, `Admission::Bearer`,
`Verdict::Bearer`, the `BearerTokenVerifier` host trait with `BearerTokenRequest`, `BearerGrant`
and `BearerRefused`, `ServiceBuilder::bearer_token_verifier`, and
`RequestContextView::bearer()` returning a `BearerContext`. The RustFS admin dialect's zip
download now declares the `token` claim. Without an installed verifier its token-only URL stays
`403`, and a header-signed download is unchanged. With a verifier, the token is verified on the
signed path too and must name the signed principal; a handler reads the host's verified state
through `RequestContextView::bearer()`, and no authorization or handler context holds the token.

`BearerGrant::new(identity, resource, expires_at_unix_seconds, state)` carries the resource and
expiry the token itself names, and the kernel compares both with the request (`expires_at <= now`
refuses), so a verifier that only decrypts cannot admit a token for another download or a lapsed
one. `BearerAdmission::verify` returns the `Verdict`; `Verdict::Bearer` is matched as
`Verdict::Bearer { .. }` and cannot be constructed outside `rustfs-gateway-sig`. A token beside any
AWS credential surface — including one the RustFS profile's legacy recognition would read as
anonymous — is refused. A panicking verifier refuses the request with `403`. The recorded-request
corpus redacts a `token` query parameter.

## Required Copy inputs (types 0.40.0, core 0.56.0, gateway 0.59.0, codegen 0.20.0)

BREAKING: `CopyObjectInput.copy_source` and `UploadPartCopyInput.copy_source` now hold
`CopySourceValue`. Both inputs and their builders no longer implement `Default`.
Migration: construct a decoded Bucket, AccessPoint or Outpost variant and pass it to
`Input::builder(source)`, then set the remaining fields and call `build()`. Complete
struct literals remain supported. Existing decoded legacy inputs cross through
`input_from_s3s` without parsing or validating their source fields. Handlers continue
to resolve the source with `request.read_proof()`; the pipeline erases every source
component from the input before input authorization and dispatch. See ADR-0043.

## rustfs-gateway-types 0.32.0+aws.2026-10-02

BREAKING: `PostObjectFields` gains `object_lock_legal_hold_status`, `object_lock_mode`,
`object_lock_retain_until_date`, `sse_customer_algorithm`, `sse_customer_key` and
`sse_customer_key_md5`, and no longer implements `Clone` (an `SseCustomerKey` cannot be copied);
`PostObjectInput` gains `content_length`. Migration: a struct literal adds the new members or ends
in `..Default::default()`; code that cloned `PostObjectFields` reads the members it needs instead.
A `PostObject` handler applies the six new members or refuses the upload, as for every other
member it is handed. The model snapshot and storage formats are unchanged.

## rustfs-gateway-types 0.31.0+aws.2026-10-02

The model snapshot moves to AWS api-models-aws commit `7eb6ab98cd5f1e5dc6dd90ea1bdc625f9ae308ba`.
It adds `IntelligentTieringReferenceDate` to the inventory optional-field model; STS is unchanged.
The public `OptionalFields` open string type recognizes the new value. No operation is enabled
by this update, and storage formats are unchanged.
