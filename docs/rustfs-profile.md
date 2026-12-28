# The RustFS profile

The RustFS profile selects the compatibility behavior of a gateway in front of RustFS. It is one reviewable entity
(rustfs/backlog#2751): two preset methods apply it, one start-up line names what it applied, and
one golden pins the whole of it.

| What | Where |
| --- | --- |
| The builder half | `ServiceBuilder::rustfs_profile` (`crates/gateway/src/builder/rustfs_profile.rs`) |
| The authenticator half | `SigV4Authenticator::rustfs_profile` (same file) |
| The observation | the `PROFILE_POSTURE` start-up line, read back from the assembled state by `ServiceBuilder::legacy_switches`, never from whether the preset was called; the floor, the lifetime rule, the naming rules and the governor keep their own lines |
| The whole report | `S3Service::startup_posture`, the text of every posture line as logged |
| The golden | `crates/gateway/tests/golden/rustfs-profile-posture.txt`, rendered from the preset over the reference filesystem backend (`crates/gateway/tests/rustfs_profile.rs`) |
| The launcher held to it | `compat/sut/src/service.rs` calls the two halves and nothing else of the profile; `compat/sut/src/service/tests/rustfs_profile_tests.rs` compares its posture to the golden byte for byte |

A re-pin of the gateway changes what the profile does only through the preset and the modules it
names. The diff of the preset is the diff of the profile, and the golden goes red when the
assembled result moves. Regenerate it deliberately and say why in the pull request:

```bash
UPDATE_GOLDEN=1 cargo test -p rustfs-gateway --test integration rustfs_profile::
```

On an independently assembled non-S3 service (`ServiceBuilder::for_service(SigService::S3Vectors)`),
`ServiceBuilder::rustfs_profile` applies only the service-agnostic switches (bounded governor
rates, legacy header-signature/credential/denial/body refusals, unread-body drain, empty-header
reading, and request-id headers without `x-amz-id-2`) and omits S3-only path addressing, operation
selection, 1 MiB admin / 20 MiB XML body caps, bucket CORS, SSE-C, checksum, listing, and
POST-form switches.

## What stays the host's

The preset applies readings; it installs no instance and takes no deployment choice. These stay
with the assembly that calls it, before or after the call:

- the credential provider, regions, authorizer, bucket-owner source and CORS source;
- the host resolver (`LegacyRustfsVirtualHosts` in front of RustFS) and the trace source (a host
  hands its own identifier over through `HostRequestId`);
- `sse_config`: whether a customer key over cleartext is refused at all is
  `RUSTFS_SSE_C_REQUIRE_TLS`'s decision; the profile only fixes where and how the refusal is
  answered;
- `answer_nul_torrent_keys_as_missing` lets a host that serves no torrents answer a NUL key on `GetObjectTorrent` with `404 NoSuchKey`. The naming floor still refuses the key before authorization and dispatch.
- `defer_encryption_header_refusals_to_handlers`: whether a value refusal of the SSE headers is
  handed to the handler instead of answered before it. Legacy RustFS asks its bucket policy before
  it judges an SSE header, and the RustFS bridge authorizes inside its handlers, so the bridge sets
  it; the reference launcher's authorizer decides before the body is read and does not. A host that
  sets it owes the call below in every handler, after its own authorization and before any effect;
  `PROFILE_POSTURE` names the switch when it is set. The cleartext refusal and a POST Object form's
  fields are never deferred:

  ```rust
  if let Some(refusal) = request.sse().deferred_refusal() {
      return Err(refusal.error().clone());
  }
  ```
- the CORS cache lifetime, the limits and the deadlines (`ServiceConfig`), which the bridge takes
  from RustFS configuration;
- the fallback CORS origins, the unread-body drain and the governor rates: the preset installs
  RustFS's defaults (no fallback origins; a 300-second idle drain; bounded rates for unverified requests), and a
  call to `answer_cors_as_legacy_rustfs`, `drain_unread_request_bodies` or
  `framework_governor_rates` after the preset replaces them — one before it is replaced by it.

## Retiring individual compatibility exceptions

The unmodified profile preserves upgrade behavior. Pass the same slice of `RustfsStrictCheck` values to `ServiceBuilder::rustfs_profile_with_checks` and `SigV4Authenticator::rustfs_profile_with_checks` on fresh instances. Each choice is independent.

| Check | Effect |
| --- | --- |
| `PayloadSha256` | Concrete SigV4 payload declarations must be lowercase hexadecimal. Streaming markers, unsigned payloads and Base64 checksum headers retain their own rules. |
| `CatalogService` | Only header signatures scoped to `s3tables` are accepted on claimed catalog routes configured for both services. Ordinary S3 and STS keep their own scopes. |
| `Region` | Empty SigV4 regions fail before credential lookup. Nonempty custom regions keep the existing grammar. |
| `Paths` | Split the raw path before decoding. Validate bucket creation under AWS naming rules, retain existing bucket access, refuse ambiguous operation hints and reject keys with an initial slash or empty internal segment before storage. Pair this with `LegacyRustfsVirtualHosts::configured_domains_only` on the host. |

Check old presigned URLs, client signing names, persisted keys and configured hostnames before switching. No option rewrites stored names.

## The switches

Every switch below is tracked either by its heading in `rustfs/backlog#2684` (which has no item
numbers) or, for the 28 switches introduced outside `#2684`, registered under `rustfs/gateway#1634`
alongside its verified origin issue, ADR, or advisory. The exit condition states the intended
behaviour to reach before removing the switch, or notes when the switch is a permanent deployment
choice. High-priority security and DoS weakenings (`authorize_versions_as_legacy_rustfs`,
`authorize_header_permissions_as_legacy_rustfs`, `enforce_unsigned_post_policies_as_legacy_rustfs`,
`framework_governor_rates`, `bound_buffered_bodies_as_legacy_rustfs`,
`read_aws_chunks_as_legacy_rustfs`, and `drain_unread_request_bodies`) are flagged explicitly for
prioritized retirement under `rustfs/gateway#1634`.

### Builder half: `ServiceBuilder::rustfs_profile`

| Switch | Legacy RustFS behaviour kept | Tracking entry | Exit condition |
| --- | --- | --- | --- |
| `accept_rustfs_checksum_omissions` | only header-only canned ACLs may omit a required checksum | rustfs/backlog#2684 | retain for clients sending empty canned ACLs |
| `accept_an_empty_line_before_aws_chunk_trailers` | one CRLF between the terminal chunk line and the first trailer field read as part of the trailer section, in both trailer modes | `rustfs/gateway#1634` (origin: `rustfs/backlog#2734`) | enforce the core's trailer section, which that CRLF ends |
| `accept_empty_uploads_without_content_length` | an upload the transport ended empty without `Content-Length` is an empty object | "empty upload without Content-Length stored" | `411 MissingContentLength` (`q-length-0007`) |
| `accept_legacy_rustfs_object_keys_after_listing_in_the_posture_report` | every key up to 1024 bytes without a NUL reaches storage, which judges it | "paths, keys and addressing as legacy" (`key_floor.rs`) | the AWS key floor; only behind a backend that validates keys itself |
| `address_paths_as_legacy_rustfs` | the path decoded whole before the bucket split, judged before routing, `GET //` as `GET /` | "paths, keys and addressing as legacy" (`addressing.rs`, `legacy_addressing.rs`) | split the path as it arrived; refuse an escaped bucket label |
| `answer_aws_chunk_refusals_as_legacy_rustfs` | a malformed aws-chunked body `400 IncompleteBody`, a chunk or a size line past its ceiling `400 EntityTooLarge`, a size line read up to 1 KiB, a body too short for its decoded length refused by the decoder | `rustfs/gateway#1634` (origin: `rustfs/backlog#2734`) | return the core's refusal codes and head-time length check |
| `answer_body_refusals_with_legacy_rustfs_sentences` | non-S3 only, historical body refusal text | rustfs/backlog#2684 | remove when non-S3 clients accept specific errors |
| `answer_cors_as_legacy_rustfs` | CORS answered in a layer in front of the stack, every `OPTIONS` before routing, no fallback origins | `rustfs/gateway#1634` (origin: `rustfs/gateway#1120`) | use the core's CORS runtime |
| `answer_credential_refusals_with_legacy_rustfs_sentences` | the two credential refusals in RustFS's words | `rustfs/gateway#1634` (origin: `rustfs/gateway#1120`) | use the core's credential refusal sentences |
| `answer_customer_key_refusals_as_legacy_rustfs` | a refused customer key, on either position, `400 InvalidRequest` with RustFS's sentence for its rule: an incomplete trio, an algorithm other than `AES256`, a key that is not base64, a key of the wrong width (naming the width, never a key byte or a digest), a digest that is not the key's | `rustfs/gateway#1634` (origin: `rustfs/backlog#2734`) | use the core's `InvalidArgument` and one sentence for every key fault |
| `answer_denials_with_legacy_rustfs_sentence` | every authorization denial is `Access Denied` | `rustfs/gateway#1634` (origin: `rustfs/gateway#1349`) | use the core's per-stage sentence |
| `answer_head_refusals_without_content_length` | a refused `HEAD` carries no `Content-Length` | `rustfs/gateway#1634` (origin: `rustfs/gateway#1120`) | use the core's framed refusal |
| `answer_header_signatures_as_legacy_rustfs` | header-signature refusals before the credential lookup, naming the field | "signature verification as legacy" (GW-SIG, item 4) | strict SigV4 semantics |
| `answer_heads_as_rustfs` | `HeadBucket` without a region, a policy write `204`, restore status from the backend, a policy read as JSON | "response heads and statuses as legacy" | the model's heads, which the core writes by default |
| `answer_not_modified_with_legacy_rustfs_headers` | a `304` retaining stored validators, caching fields and evaluated version id on `GET` and `HEAD` | "RustFS errors answered as legacy" | the model's `304` headers |
| `answer_presigned_urls_as_legacy_rustfs` | presigned refusals before the credential lookup, naming the parameter | "signature verification as legacy" (GW-SIG, item 5) | strict SigV4 semantics |
| `authorize_header_permissions_as_legacy_rustfs` | a tagging or ACL header asks the base permission only | `rustfs/gateway#1634` (security; origin: `GHSA-3ppv`-adjacent) | ask `s3:PutObjectTagging` / `s3:PutObjectAcl` as AWS does (high-priority security retirement) |
| `authorize_versions_as_legacy_rustfs` | `HEAD`, tag and ACL reads of a version ask the unversioned action | `rustfs/gateway#1634` (security; origin: `GHSA-3ppv`) | ask the versioned action for every version read (high-priority security retirement) |
| `bound_aws_chunk_trailers_as_legacy_rustfs` | a trailer section of up to 16 KiB and a hundred fields; a field the head did not declare is bounded, covered by the trailer signature and dropped | `rustfs/gateway#1634` (origin: `rustfs/backlog#2734`) | enforce the core's 1 KiB ceiling and two declared trailer fields |
| `bound_buffered_bodies_as_legacy_rustfs` | buffered bodies read up to 20 MiB with no XML bound below it | `rustfs/gateway#1634` (DoS; origin: `rustfs/gateway#1173`) | restore the core's buffered-body and XML ceilings (high-priority DoS retirement) |
| `bound_claimed_route_bodies_as_legacy_rustfs` | a claimed route's body over 1 MiB refused before its access check | `rustfs/gateway#1634` (origin: `rustfs/gateway#1173`) | use each claimed route's own ceiling |
| `drain_unread_request_bodies` (300 s idle) | an unread HTTP/1 body drained behind the answer, then the connection closed | `rustfs/gateway#1634` (DoS; origin: `rustfs/gateway#1120`, `rustfs/rustfs#7019`) | enforce bounded total-duration, byte, and concurrency limits from RustFS configuration (high-priority DoS retirement) |
| `enforce_unsigned_post_policies_as_legacy_rustfs` | a form policy no signature covers parsed and enforced, the request still anonymous; its refusals in RustFS's codes (`400 InvalidPolicyDocument`, `403 AccessDenied`, `400 EntityTooLarge`/`EntityTooSmall`) and sentences, naming the field and the form's own `bucket` value, never a policy value (an exception to rustfs/gateway#1444's no-echo rule); a repeated `key` or `bucket` field `400 InvalidPolicyDocument`; a `starts-with` condition over a field the form lacks read as the empty string, so an empty prefix passes (`eq` and a non-empty prefix still fail) | `rustfs/gateway#1634` (security; origin: `rustfs/backlog#2734`) | refuse any unsigned policy, as the core does (high-priority security retirement) |
| `identify_requests_as_legacy_rustfs` | non-S3 services keep the two request ID aliases without an extended ID | `rustfs/gateway#1634` (origin: ruling R10) | drop the `x-request-id` alias when RustFS clients use `x-amz-request-id` alone |
| `identify_s3_requests_as_rustfs` | one request ID in both aliases and an extended S3 request ID | `rustfs/gateway#1634` (origin: ruling R10) | drop the `x-request-id` alias when RustFS clients use `x-amz-request-id` alone |
| `leave_bodies_of_bodyless_operations_unread` | a body on a bodyless operation is never polled | `rustfs/gateway#1634` (origin: `rustfs/gateway#1173`) | use the core default |
| `read_aws_chunks_as_legacy_rustfs` | aws-chunked framing with no bound on chunk count or framing share; unsigned chunks stream without a per-chunk size ceiling (signed chunks still capped at 16 MiB) | `rustfs/gateway#1634` (DoS; origin: `rustfs/gateway#1173`) | restore the core's chunk limits (high-priority DoS retirement) |
| `read_checksum_declarations_as_legacy_rustfs` | a doubled `x-amz-checksum-algorithm` and a two-checksum trailer refused with RustFS's codes | `rustfs/gateway#1634` (origin: `rustfs/gateway#1349`) | use the core's checksum declaration refusal codes |
| `read_empty_headers_as_absent` | non-S3 only, empty optional headers treated as absent | rustfs/backlog#2684 | remove after non-S3 client verification |
| `read_rustfs_profile_documents` | S3 model for PutBucketCors, strict root members for PutPublicAccessBlock and all three Object Lock writes, RustFS shape checks otherwise | `rustfs/gateway#1634` (origin: `rustfs/gateway#1078`) | use the core's document reading |
| `refuse_copy_source_arns_as_not_implemented` | an access-point or Outposts ARN copy source `501` before input authorization (ADR-0045) | `rustfs/gateway#1634` (origin: `ADR-0045`, `rustfs/gateway#1609`) | serve ARN sources once access points and Outposts are implemented |
| `refuse_plaintext_customer_keys_before_routing` | a customer key over cleartext refused before routing, copy source included, in RustFS's words | "SSE-C TLS gate" (R11) | the core's gate after routing |
| `refuse_unsigned_amz_headers_before_routing` | a swapped algorithm token, an unreadable SigV4 header or an unsigned `x-amz-*` header refused before routing | "signature verification as legacy" (GW-SIG) | strict SigV4 semantics |
| `require_sized_buffered_bodies` | check framed and decoded sizes independently for buffered writes | rustfs/backlog#2684 | retain the outer length requirement until unsized clients are verified |
| `select_operations_as_legacy_rustfs` | `x-id` first, two operation keys ordered by RustFS's table | "paths, keys and addressing as legacy" (`route/legacy_rustfs.rs`) | `Selection::Table`; a query naming two operations refused |
| `sign_base64_payload_digests_as_hex` | a base64 payload digest signed as its hex | "signature verification as legacy" (GW-SIG, item 3) | the value as sent |
| `sign_presigned_payloads_as_unsigned` | every presigned request signed over `UNSIGNED-PAYLOAD` | "presigned payload digest not covered by the signature" | the declared digest covered by the signature |
| `slash_policy(SlashPolicy::RustfsLegacy)` | the leading slashes of a key folded | "paths, keys and addressing as legacy" (`slash.rs`) | AWS slash semantics (persistence-affecting: it renames keys) |
| `url_encode_listings_like_rustfs` | `encoding-type=url` echoed as sent, only some members encoded | "listing echoes `encoding-type`, encodes some members" | the core's encoding |
| `write_rustfs_profile_responses` | S3 XML for the six configuration reads listed below, RustFS layout otherwise, a listing entry's `LastModified` or `StorageClass` the host does not hold written as no element | `rustfs/gateway#1634` (origin: `rustfs/gateway#1078`, `#1613`) | use the core's layout and the model's required entry members |
| `framework_governor_rates` | bounded pre-authentication layers with refunds for verified requests | rustfs/backlog#2684 | hosts tune rates after the preset |
| floor: `delegate_anonymous_to_authorizer_after_listing_in_the_posture_report` | every request decided by policy, anonymous ones included | `rustfs/gateway#1634` (deployment choice; origin: `ADR-0021`) | stays while RustFS decides every request by policy |
| floor: `enable_sigv2_presigned_compatibility` | SigV2 presigned URLs accepted | `rustfs/gateway#1634` (origin: `rustfs/gateway#913`) | drop when SigV2 clients are no longer served |
| floor: `with_presigned_expiry_rule(Rustfs)` | SigV4 accepts 1 to 604800 decimal seconds, SigV2 uses absolute time | rustfs/backlog#2684 | retain while serving SigV2 links |
| floor: `admit_presigned_on_every_standard_operation_after_listing_in_the_posture_report` | a presigned URL verified on every standard operation, never on a privileged one | `rustfs/gateway#1634` (origin: `rustfs/gateway#1052`) | enforce per-operation presigned floors |

The floor's four switches and the governor are not on the `PROFILE_POSTURE` line: `SECURITY_POSTURE`
names the delegation (every non-privileged operation anonymously reachable), the presigned widening
and the SigV2 policy, `PRESIGNED_EXPIRY_POSTURE` names the lifetime rule, and `S3Service::security_posture`
names every lifted governor layer. Incomplete authentication is rejected before anonymous access is considered.

### Authenticator half: `SigV4Authenticator::rustfs_profile`

These are not on any posture line: an authenticator is the host's instance, and the builder reports
only what it holds. The preset's unit suite pins the half against the explicit chain, switch for
switch, through the authenticator's own `Debug` posture.

| Switch | Legacy RustFS behaviour kept | Tracking entry | Exit condition |
| --- | --- | --- | --- |
| `accept_any_signing_region` | any region of the grammar verified | `rustfs/gateway#1634` (deployment choice; origin: `ADR-0023`) | a deployment choice; stays |
| `with_rustfs_route_scopes` | signed catalog routes explicitly configured for both S3 and S3 Tables accept either service | rustfs/backlog#2684 | retain until catalog clients use a single service |
| `accept_empty_signing_region` | an empty scope region verified | "empty signing region verified" | delete once the replication client signs with a real region |
| `verify_paths_as_legacy_rustfs` | the path decoded once for signing, malformed percent literal, the raw candidate by the native rule | `rustfs/gateway#1634` (origin: `rustfs/gateway#1314`, `#1315`) | use the core's path signing |
| `answer_credential_scope_refusals_as_legacy_rustfs` | a scope date or region refusal in RustFS's code and words | "signature verification as legacy" (GW-SIG, item 6) | strict SigV4 semantics |
| `accept_unsigned_cloudfront_id_as_legacy_rustfs` | a request with an `x-amz-cf-id` header its signature does not name served, header-signed or presigned | `rustfs/gateway#1634` (origin: `rustfs/backlog#2684`) | AWS's rule: refuse an unsigned `x-amz-*` header |
| `answer_credential_store_faults_as_unavailable` | a credential-store fault answered `500 InternalError`, which SDKs retry | R-068 (rustfs/gateway#1585, ADR-0051) | a deployment choice; stays while hosts want a retryable answer to a store outage |

## Reading the posture

An assembly running the profile writes six lines at start-up, in this order, and
`S3Service::startup_posture` returns the first five as one text:

1. `SECURITY_POSTURE` — every registered operation under `anonymous_reachable_ops` and
   `presigned_allowed_ops`, `sigv2_policy=HeaderAndPresigned`;
2. `DIALECT_POSTURE` — whatever dialects the host installed; the launcher installs none;
3. `PRESIGNED_EXPIRY_POSTURE rule=rustfs`;
4. `NAMING_POSTURE slash_policy=rustfs-legacy … key_floor=rustfs-legacy … path_split=rustfs-legacy`;
5. `PROFILE_POSTURE switches=[…]` — the builder- and router-held readings above, sorted;
6. the host’s `SecurityPosture` line with any explicit rate overrides.

A line that reads otherwise is an assembly that is not running the profile whole.

## CORS, public access block and Object Lock request XML

`rustfs_profile()` now reads `PutBucketCors` with the S3 model. Unknown XML members are skipped and unreadable max ages return `InvalidArgument`. Handlers must call `rustfs_gateway::validate_cors` before persisting the decoded rules. CORS preflight is unchanged.

`PutPublicAccessBlock` rejects unregistered settings with `400 MalformedXML` before dispatch. Send only [the four modeled switches](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PublicAccessBlockConfiguration.html). The RustFS reader still checks duplicate settings and boolean values and returns `MissingRequestBodyError` for an empty body.

The three Object Lock writes reject unknown root elements with `400 MalformedXML` before the handler runs. For `PutObjectLockConfiguration`, send only `ObjectLockEnabled` and `Rule` at the root. For `PutObjectRetention`, use `Mode` and `RetainUntilDate`. For `PutObjectLegalHold`, use `Status`. Existing stored configurations are unaffected.

To replay the old shape checks on all documents, call `read_request_documents_as_rustfs()` after the preset. The startup report shows the selected reader.

## Bucket policy response headers

Successful `GetBucketPolicy` responses keep `Content-Type: application/json` and the original document bytes. Policy writes still return an empty `204` and errors still use XML. To omit the JSON header for older clients, call `answer_heads_as_legacy_rustfs()` after `rustfs_profile()`. The startup report names the last selection.

## Versioning and Object Lock request bodies

The RustFS preset requires XML for [PutBucketVersioning](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketVersioning.html) and [PutObjectLockConfiguration](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectLockConfiguration.html). A bare `Enabled` now returns `400 MalformedXML` before the handler runs. Send a `VersioningConfiguration` or `ObjectLockConfiguration` document. For clients that still send the bare word, call `accept_minio_body_literals()` after `rustfs_profile()`.

## Configuration response XML

The profile uses the S3 model's XML namespace and member order for `GetBucketEncryption`, `GetBucketPolicyStatus`, `GetPublicAccessBlock`, `GetObjectLockConfiguration`, `GetObjectLegalHold` and `GetObjectRetention`. Namespace-aware clients can now find these elements by their qualified names. Other operations retain their previous layout.

For byte-for-byte legacy output, call `write_responses_as_rustfs()` after `rustfs_profile()`. The startup report identifies this override as `write_responses_as_rustfs` and the preset as `write_rustfs_profile_responses`.

## S3 request IDs

The S3 preset keeps the host's ID in `x-amz-request-id` and `x-request-id` and sends an opaque extended ID in `x-amz-id-2`. XML errors carry the matching `RequestId` and `HostId`. [AWS describes the pair](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/get-request-ids.html) used by SDK diagnostics. Claimed paths remain host-owned. For the former S3 format, call `identify_requests_as_legacy_rustfs()` after `rustfs_profile()`.

## S3 request validation

SigV4 scopes follow the route's configured service. Only header-signed catalog requests configured for both services may use either `s3` or `s3tables`. Existing clients may still use an empty region. Nonempty regions must meet the configured name grammar and the 64-byte limit. The profile preserves the existing path mapping to keep stored keys reachable.

Unsigned payloads are supported. A concrete SHA-256 declaration must match the body, including an empty body. Anonymous chunked uploads still require policy authorization. Checksum errors distinguish missing or unsupported declarations (`InvalidRequest`) and malformed `Content-MD5` (`InvalidDigest`) from malformed or mismatched `x-amz-checksum-*` values (`BadDigest`).

POST uploads count the entire envelope excluding file bytes against 20 KiB. The file comes last. Duplicate fields and incomplete authentication are rejected. A policy may allow an empty file. The filename variable uses the final path component. A form whose policy binds another bucket or key is refused before authorization or handler dispatch. Bounded SigV2 policy parse errors use the same contract as its file-time policy errors: malformed policies are `400 InvalidPolicyDocument`, and failed conditions are `403 AccessDenied` "Invalid according to Policy".

## Configuration write checksums

The S3 preset returns `400 InvalidRequest` before decoding the body when any of the
following writes lacks an integrity claim.

- `DeleteObjects`, `PutObjectTagging`, `PutObjectLegalHold`, `PutObjectRetention`
- `PutObjectAcl` and `PutBucketAcl` unless the transport confirms an empty body with a canned ACL
- `PutBucketCors`, `PutBucketEncryption`, `PutBucketLifecycleConfiguration`
- `PutBucketLogging`, `PutBucketReplication`, `PutBucketRequestPayment`
- [`PutBucketPolicy`](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketPolicy.html) and [`PutBucketVersioning`](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketVersioning.html)
- [`PutBucketTagging`](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketTagging.html)
- `PutBucketWebsite`, `PutObjectLockConfiguration`, `PutPublicAccessBlock`

Send `Content-MD5` or a supported `x-amz-checksum-*` value for the request body.
For streaming requests, declare and send the checksum in the trailer.
[The SDK algorithm header](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketLifecycleConfiguration.html)
alone does not carry a checksum.

For older MinIO clients such as `mc anonymous set` and minio-js 8.0.6, call
`accept_minio_client_checksum_omissions()` before or after `rustfs_profile()`.
This lets any client omit the checksum on policy and versioning writes only.
The preset still verifies supplied checksums.

Hosts that still need checksum-less writes for all configurations can call
`accept_all_checksum_omissions()` alongside `rustfs_profile()`. This restores the old
waiver in either order. Supplied checksums are still verified.
