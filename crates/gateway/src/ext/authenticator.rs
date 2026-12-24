// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Who the caller is, decided for a request the security floor has already admitted.
//!
//! Responsible for: [`Authenticator`] — the extension point that turns an admitted request into an
//! [`AuthenticationOutcome`] — the request it is handed ([`Authentication`]), the one unavailable
//! outcome ([`Unavailable`]), and [`SigV4Authenticator`], the implementation assembled from
//! `rustfs-gateway-sig`'s public primitives.
//! NOT responsible for: any rule the security floor enforces. H1 to H6 have already run in
//! `SecurityFloor::admit` before this is called, and nothing here can skip them. It is also not
//! responsible for authorisation (`super::authorizer`) or for holding a secret
//! (`super::credentials`).
//! Upstream: `rustfs-gateway-sig`, `rustfs-gateway-http`. Downstream: `crate::service`.
//!
//! # Why the framework does not simply do this itself
//!
//! It largely does — [`SigV4Authenticator`] is a composition of `rustfs-gateway-sig`'s public
//! functions and adds no rule of its own. The seam exists because a deployment that authenticates
//! with something other than SigV4 needs one, and because leaving it implicit would mean the only
//! way to change authentication is to fork the pipeline. What the seam deliberately cannot do is
//! remove a check: it receives a [`SealedAws`], which cannot be constructed outside
//! `rustfs-gateway-sig` and cannot be obtained except from `SecurityFloor::admit`.
//!
//! # Why an unknown access key still runs the full derivation
//!
//! Every credential failure has one wire answer. An unknown key would otherwise also answer before
//! any HMAC ran, so [`SigV4Authenticator`] derives from
//! [`rustfs_gateway_sig::timing::placeholder_secret`] and completes the comparison before
//! answering. The mitigation is parity work, not a proof; row `T1` of
//! [`rustfs_gateway_sig::timing::SIDE_CHANNELS`] is the full reasoning.
//!
//! # Why a session rule is decided early and answered late
//!
//! A temporary credential can fail for reasons the signature knows nothing about: its lifetime has
//! ended, it was presented without the token it is bound to, or the access key is long-term and a
//! token came anyway. Each of those is a single comparison, and each is therefore tempting to
//! answer the moment it is noticed — which would make an expired token answer before any HMAC ran,
//! reopening exactly the enumeration channel `T1` closes for unknown keys.
//!
//! So [`SigV4Authenticator`] computes the session verdict where the credential arrives and
//! consumes it after the comparison, and every one of those refusals is answered
//! `InvalidAccessKeyId` — the same bytes an unknown key gets — except an expiry presented with the
//! issued token under a matching signature, which is `ExpiredToken` (rustfs/gateway#1575).
//!
//! # Why a store outage is not a verdict
//!
//! A credential store that cannot answer has not authenticated the caller and is never treated
//! as anonymous; the guarded provider counts the fault. By default the client gets the closed
//! `403` of every other credential failure. Under
//! [`SigV4Authenticator::answer_credential_store_faults_as_unavailable`] (ADR-0051) it gets
//! [`Unavailable`], a `500`, where an unknown key is answered: after the placeholder derivation
//! and comparison (skipping only the pre-auth body read on legacy `sts` and `s3vectors`
//! body-digest paths without `x-amz-content-sha256`, row `T11` of
//! [`rustfs_gateway_sig::timing::SIDE_CHANNELS`]). Opt-in: it can reveal a record an unknown
//! key's answer hides (ADR-0051 lists how).

use std::sync::Arc;

use http::Method;
use rustfs_gateway_core::{BoxFuture, HostClass};
use rustfs_gateway_sig::{
    AuthError, AuthScheme, CanonicalRequestSpec, ExpectedScope, PayloadMode, RawHost, RawPathFallback, RegionSet, ScopeRejection,
    SealedAws, SigFamily, SigIdentity, SigLocation, SigService, Unimplemented, Verdict, calculate_signature, enforce_scope,
    signing_key, timing,
};

use super::credential_guard::{CredentialGuardConfig, GuardedCredentialProvider};
use super::credentials::{CredentialLookup, CredentialLookupContext, CredentialProvider};
use super::legacy_refusal::LegacyRefusal;
use super::sigv2::SigV2Authentication;

/// The credential store could not answer.
///
/// Distinct from every [`AuthError`] on purpose: those are statements about the request, and this
/// is a statement about the deployment.
///
/// # Security
///
/// The default is the same opaque provider-failure marker; it carries no request text and cannot
/// be interpreted as an authenticated identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unavailable;

impl core::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the credential store could not answer")
    }
}

impl std::error::Error for Unavailable {}

/// The authentication verdict and any framework-owned proof needed to render its rejection.
///
/// Custom authenticators construct only ordinary outcomes. Scope rejection proofs remain private
/// to the built-in verifier and cannot be paired with a caller-selected verdict.
///
/// ```compile_fail,E0451
/// use rustfs_gateway::AuthenticationOutcome;
/// use rustfs_gateway_sig::{AuthError, Verdict};
/// let verdict = Verdict::reject(AuthError::AuthorizationHeaderMalformed);
/// let _ = AuthenticationOutcome { verdict, scope_rejection: None };
/// ```
///
/// ```compile_fail,E0624
/// use rustfs_gateway::AuthenticationOutcome;
/// use rustfs_gateway_sig::ScopeRejection;
/// fn attach(rejection: ScopeRejection) {
///     let _ = AuthenticationOutcome::scope_rejected(rejection);
/// }
/// ```
///
/// ```compile_fail,E0624
/// use rustfs_gateway::AuthenticationOutcome;
/// fn consume(outcome: AuthenticationOutcome) {
///     let _ = outcome.into_parts();
/// }
/// ```
pub struct AuthenticationOutcome {
    verdict: Verdict,
    scope_rejection: Option<ScopeRejection>,
    caller_secret: Option<rustfs_gateway_sig::SecretBytes>,
}

impl AuthenticationOutcome {
    /// Wraps an existing verdict without contextual response authority.
    #[must_use]
    pub const fn ordinary(verdict: Verdict) -> Self {
        Self {
            verdict,
            scope_rejection: None,
            caller_secret: None,
        }
    }

    /// Attaches the secret this authenticator's own lookup returned for the principal it authenticated
    /// (ADR-0022), only when asked, as [`SigV4Authenticator::hand_caller_secret_to_handlers`] does.
    /// **Obligation:** attaching it asserts the verdict verified a signature over
    /// `Authentication::payload()`; a signed-body opt-in receives it whenever that payload is a digest
    /// or signed chunks (ADR-0053), so a verdict that did not verify one must never attach a secret.
    #[must_use]
    pub fn with_caller_secret(mut self, secret: rustfs_gateway_sig::SecretBytes) -> Self {
        self.caller_secret = Some(secret);
        self
    }

    /// Borrows the exact verdict produced by the authenticator.
    #[must_use]
    pub const fn verdict(&self) -> &Verdict {
        &self.verdict
    }

    fn scope_rejected(scope_rejection: ScopeRejection) -> Self {
        Self {
            verdict: Verdict::reject(AuthError::AuthorizationHeaderMalformed),
            scope_rejection: Some(scope_rejection),
            caller_secret: None,
        }
    }

    /// An authenticated outcome, carrying the looked-up secret when the authenticator hands it on.
    pub(super) fn authenticated(verdict: Verdict, caller_secret: Option<rustfs_gateway_sig::SecretBytes>) -> Self {
        Self {
            caller_secret,
            ..Self::ordinary(verdict)
        }
    }

    pub(crate) fn into_parts(self) -> (Verdict, Option<ScopeRejection>, Option<rustfs_gateway_sig::SecretBytes>) {
        (self.verdict, self.scope_rejection, self.caller_secret)
    }
}

#[path = "authenticator_chunk.rs"]
mod chunk;
pub use chunk::{ChunkSink, ChunkVerification};

/// One request the security floor has admitted, with everything an authenticator needs to
/// reconstruct what was signed.
///
/// The path and the host are the *raw* spellings. Handing over a normalised value would be the
/// defect the one-host invariant exists to prevent: normalisation is many-to-one, so several
/// distinct spellings would share one valid signature.
pub struct Authentication<'a> {
    sealed: &'a SealedAws<'a>,
    method: &'a Method,
    raw_path: &'a str,
    host: &'a RawHost,
    payload: &'a PayloadMode,
    declared_content_length: Option<u64>,
    chunks: Option<&'a ChunkSink>,
    unrouted_post_policy: Option<&'a rustfs_gateway_sig::UnroutedPostPolicy>,
    post_form: presented::PostAuthentication<'a>,
    signature_mismatch: std::sync::OnceLock<rustfs_gateway_sig::SignatureMismatchDetail>,
    /// Legacy RustFS's words for a refusal under a RustFS-profile reading; only the built-in
    /// authenticator publishes one, and only on a refusal.
    legacy_refusal: std::sync::OnceLock<LegacyRefusal>,
    sts_body: Option<sts_body::StsBodyReading<'a>>,
    implicit_payload_services: &'static [rustfs_gateway_sig::SigService],
    body_refusal: std::sync::OnceLock<crate::render::S3Error>,
    /// Whether routing placed the request inside a dialect's claim (`with_claimed_route`).
    pub(super) claimed: bool,
    /// Only allocate and retain `SignatureMismatchDetail` when verbose errors are enabled.
    pub(super) verbose_signature_errors: bool,
    /// Normalized bucket name (or access point alias) addressed by this request, when known.
    bucket: Option<&'a str>,
    /// Endpoint family classified by the `HostResolver`.
    host_class: HostClass,
    /// Routed operation name when known to the pipeline.
    operation: Option<&'static str>,
}

impl core::fmt::Debug for Authentication<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Authentication")
            .field("sealed", &self.sealed)
            .field("method", &self.method)
            .field("raw_path", &self.raw_path)
            .field("host", &self.host)
            .field("payload", &self.payload)
            .field("declared_content_length", &self.declared_content_length)
            .field("chunks", &self.chunks)
            .field("signature_mismatch_published", &self.signature_mismatch.get().is_some())
            .field("legacy_refusal_published", &self.legacy_refusal.get().is_some())
            .field("claimed", &self.claimed)
            .finish()
    }
}

impl<'a> Authentication<'a> {
    /// Assembles the request an authenticator is asked about.
    #[must_use]
    pub const fn new(
        sealed: &'a SealedAws<'a>,
        method: &'a Method,
        raw_path: &'a str,
        host: &'a RawHost,
        payload: &'a PayloadMode,
        declared_content_length: Option<u64>,
    ) -> Self {
        Self {
            sealed,
            method,
            raw_path,
            host,
            payload,
            declared_content_length,
            chunks: None,
            unrouted_post_policy: None,
            post_form: presented::PostAuthentication::EMPTY,
            signature_mismatch: std::sync::OnceLock::new(),
            legacy_refusal: std::sync::OnceLock::new(),
            sts_body: None,
            implicit_payload_services: &[],
            body_refusal: std::sync::OnceLock::new(),
            claimed: false,
            verbose_signature_errors: false,
            bucket: None,
            host_class: HostClass::Standard,
            operation: None,
        }
    }

    pub(crate) const fn with_operation(mut self, operation: &'static str) -> Self {
        self.operation = Some(operation);
        self
    }

    /// Attaches the normalized bucket name (or access point alias) addressed by the request.
    #[must_use]
    pub const fn with_bucket(mut self, bucket: Option<&'a str>) -> Self {
        self.bucket = bucket;
        self
    }

    /// Attaches the endpoint family classified by the [`crate::HostResolver`].
    #[must_use]
    pub const fn with_host_class(mut self, host_class: HostClass) -> Self {
        self.host_class = host_class;
        self
    }

    /// The normalized bucket name (or access point alias) addressed by the request, when known.
    #[must_use]
    pub const fn bucket(&self) -> Option<&'a str> {
        self.bucket
    }

    /// The endpoint family classified by the [`crate::HostResolver`].
    #[must_use]
    pub const fn host_class(&self) -> HostClass {
        self.host_class
    }

    /// Attaches the sink an authenticator may publish chunk-verification material into.
    ///
    /// A builder method rather than a seventh constructor parameter, so that adding it did not
    /// break every caller of [`Authentication::new`].
    #[must_use]
    pub const fn with_chunk_sink(mut self, chunks: &'a ChunkSink) -> Self {
        self.chunks = Some(chunks);
        self
    }

    pub(crate) const fn with_unrouted_post_policy(mut self, policy: &'a rustfs_gateway_sig::UnroutedPostPolicy) -> Self {
        self.unrouted_post_policy = Some(policy);
        self
    }

    /// The sink, when the pipeline offered one.
    ///
    /// `None` means the caller has no use for chunk material — a request whose payload mode is not
    /// framed, or a consumer that assembled an [`Authentication`] itself. An implementation must
    /// treat it as "not asked for" and not as "publish it somewhere else".
    #[must_use]
    pub const fn chunk_sink(&self) -> Option<&'a ChunkSink> {
        self.chunks
    }

    /// What the built-in authenticator published beside its verdict: the mismatch detail of a
    /// signature that did not match, legacy RustFS's words, or a private STS body-read refusal.
    pub(crate) fn into_published(
        self,
    ) -> (
        Option<rustfs_gateway_sig::SignatureMismatchDetail>,
        Option<LegacyRefusal>,
        Option<crate::render::S3Error>,
    ) {
        (
            self.signature_mismatch.into_inner(),
            self.legacy_refusal.into_inner(),
            self.body_refusal.into_inner(),
        )
    }

    /// The admitted request. Holding one is proof the floor has run.
    #[must_use]
    pub const fn sealed(&self) -> &'a SealedAws<'a> {
        self.sealed
    }

    /// The request method.
    #[must_use]
    pub const fn method(&self) -> &'a Method {
        self.method
    }

    /// The path exactly as it arrived, still percent-encoded.
    #[must_use]
    pub const fn raw_path(&self) -> &'a str {
        self.raw_path
    }

    /// The host as it arrived, which is the only spelling a signature may be built from.
    #[must_use]
    pub const fn host(&self) -> &'a RawHost {
        self.host
    }

    /// What `x-amz-content-sha256` said about the body.
    #[must_use]
    pub const fn payload(&self) -> &'a PayloadMode {
        self.payload
    }

    /// The `Content-Length` HTTP framing gave, when it gave one.
    #[must_use]
    pub const fn declared_content_length(&self) -> Option<u64> {
        self.declared_content_length
    }
}

/// Decides one admitted request.
///
/// Held as `Arc<dyn Authenticator>`, so the async method is a hand-written [`BoxFuture`]
/// (ADR-0002). There is no default implementation and [`crate::ServiceBuilder::build`] refuses
/// without one: the two things a default could do are authenticate everything and authenticate
/// nothing, and a deployment that got the wrong one discovers it in production either way.
pub trait Authenticator: Send + Sync + 'static {
    /// Produces an authentication outcome for one admitted request.
    ///
    /// [`Verdict`]'s widening variants each require a receipt this trait cannot manufacture:
    /// `Authenticated` needs a `SignatureMatch` that only a constant-time comparison produces, and
    /// `Anonymous` needs an `AnonymousAck` that only a request which presented nothing can yield.
    /// So an implementation can decide, and cannot invent. Custom implementations wrap that
    /// verdict with [`AuthenticationOutcome::ordinary`].
    fn authenticate<'a>(&'a self, request: &'a Authentication<'a>) -> BoxFuture<'a, Result<AuthenticationOutcome, Unavailable>>;

    /// Produces an authentication outcome for one admitted **SigV2** request.
    ///
    /// **The default refuses.** A SigV2 request is a distinct [`rustfs_gateway_sig::Admission`]
    /// variant carrying a [`rustfs_gateway_sig::SealedSigV2`], which has no route to the [`SealedAws`] the method
    /// above takes — so an authenticator written before SigV2 existed cannot be handed one by
    /// accident, keeps compiling, and answers `501 NotImplemented`. That is the fail-closed half
    /// of P2-06's wiring: the alternative to a refusing default is a trait method every existing
    /// implementation is forced to write, and the value most of them would write is the one that
    /// makes the request anonymous.
    fn authenticate_sigv2<'a>(
        &'a self,
        request: &'a SigV2Authentication<'a>,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, Unavailable>> {
        let _ = request;
        super::sigv2::refuse_sigv2()
    }

    /// The credential-lookup protection this authenticator contributes to the assembled service.
    ///
    /// `None` means the authenticator has no credential-provider lookup. The built-in SigV4
    /// implementation always returns `Some`; this hook exists so the start-up posture report can
    /// name a deliberately disabled negative cache without inspecting a trait object.
    fn credential_guard_config(&self) -> Option<CredentialGuardConfig> {
        None
    }
}

impl<T: Authenticator + ?Sized> Authenticator for Arc<T> {
    fn authenticate<'a>(&'a self, request: &'a Authentication<'a>) -> BoxFuture<'a, Result<AuthenticationOutcome, Unavailable>> {
        (**self).authenticate(request)
    }

    fn authenticate_sigv2<'a>(
        &'a self,
        request: &'a SigV2Authentication<'a>,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, Unavailable>> {
        (**self).authenticate_sigv2(request)
    }

    fn credential_guard_config(&self) -> Option<CredentialGuardConfig> {
        (**self).credential_guard_config()
    }
}

/// SigV4 verification, assembled from `rustfs-gateway-sig`'s public primitives.
///
/// It contributes no rule of its own. Every step below is a call into the signature crate, in the
/// order that crate's own end-to-end cases use: cross-check the credential scope, resolve the
/// secret, enforce the signed-header list, canonicalise every path spelling, derive, and compare
/// in constant time.
pub struct SigV4Authenticator {
    /// `pub(super)` so the SigV2 half in `super::sigv2` reaches the same credential source. One
    /// store, one negative cache, one timing posture — a second authenticator holding its own
    /// would be two of each, kept in step by hand.
    pub(super) credentials: Arc<GuardedCredentialProvider>,
    pub(super) regions: RegionSet,
    /// Whether a successful lookup's secret is handed to the handler (ADR-0022). Off by default;
    /// `pub(super)` so the SigV2 half honours the same switch.
    pub(super) hand_secret: bool,
    /// Which scope regions outside `regions` are verified (ADR-0023's grammar, the empty region),
    /// and which scope services beside the routed operation's own (the RustFS profile). All off by
    /// default; `pub(super)` so the switches in `super::authenticator_switches` set them.
    pub(super) scope_policy: super::authenticator_switches::ScopePolicy,
    /// When the wire spelling of the request path is verified, after the decoded one failed.
    pub(super) raw_path: RawPathFallback,
    /// Whether canonical paths and raw fallback follow legacy RustFS (#1314, #1315).
    pub(super) legacy_paths: bool,
    /// The path prefixes signed as generic AWS SigV4 signs a non-S3 path (rustfs/gateway#1232).
    pub(super) double_encoded_prefixes: &'static [&'static str],
    /// How `SignedHeaders` is read and held to coverage, as legacy RustFS does it
    /// (rustfs/gateway#1130, rustfs/backlog#2684).
    pub(super) signed_headers: super::authenticator_switches::SignedHeaderPolicy,
    /// Whether a provider fault is answered [`Unavailable`], not the closed 403 (#1585).
    pub(super) store_faults_unavailable: bool,
    /// Optional single-use presigned-URL replay protection store (H7).
    pub(super) replay_nonce_store: Option<Arc<dyn rustfs_gateway_sig::ReplayNonceStore + Send + Sync>>,
}

/// An authenticated verdict, and the looked-up secret when the authenticator hands it on.
pub(super) type VerifiedWithSecret = (Verdict, Option<rustfs_gateway_sig::SecretBytes>);

impl SigV4Authenticator {
    /// Builds the verifier over a credential source and the regions this deployment serves.
    ///
    /// The region set is not a display value: it is cross-checked against the region the client
    /// put in its credential scope, and that string is part of what was signed. A deployment that
    /// listed a region it does not serve would accept a signature minted for another endpoint.
    #[must_use]
    pub fn new(credentials: Arc<dyn CredentialProvider>, regions: RegionSet) -> Self {
        Self::with_guard_config(credentials, regions, CredentialGuardConfig::default())
    }

    /// Builds the verifier with an explicit credential lookup posture.
    #[must_use]
    pub fn with_guard_config(
        credentials: Arc<dyn CredentialProvider>,
        regions: RegionSet,
        config: CredentialGuardConfig,
    ) -> Self {
        Self {
            credentials: Arc::new(GuardedCredentialProvider::with_config(credentials, config)),
            regions,
            hand_secret: false,
            scope_policy: super::authenticator_switches::ScopePolicy::default(),
            raw_path: RawPathFallback::WhenRespelled,
            legacy_paths: false,
            double_encoded_prefixes: &[],
            signed_headers: super::authenticator_switches::SignedHeaderPolicy::default(),
            store_faults_unavailable: false,
            replay_nonce_store: None,
        }
    }

    /// A verdict, a rejection, or (under the switch) the store outage `VerificationFailure::Unavailable`.
    async fn try_verify(&self, request: &Authentication<'_>) -> Result<VerifiedWithSecret, VerificationFailure> {
        let sealed = request.sealed();
        if sealed.marker().family() == SigFamily::V4a {
            return self.try_verify_sigv4a(request).await;
        }
        // Cross-algorithm refusal: SigV4 HMAC cannot pair with ECDSA P-256 streaming chunks.
        if request.payload().is_ecdsa_streaming() {
            return Err(AuthError::AuthorizationHeaderMalformed.into());
        }
        let view = sealed.view();
        let location = sealed.marker().location();
        let service = sealed.expected_service();
        // Once a credential surface is present, parsing failure is still a credential failure.
        // Normalising it here keeps malformed material on the same 403 path and prevents a caller
        // from learning how far parsing got before an access key could be recovered.
        let Ok(presented) = Presented::read(
            sealed,
            location,
            self.scope_policy.region_rule(),
            request.unrouted_post_policy,
            &request.post_form,
        ) else {
            if let Some((error, refusal)) = self.scope_policy.unreadable_scope_refusal(sealed, location) {
                if error != AuthError::AuthorizationHeaderMalformed {
                    let _ = request.legacy_refusal.set(refusal);
                }
                return Err(error.into());
            }
            return Err(AuthError::InvalidAccessKeyId.into());
        };
        // A form credential can parse before the region's deployment grammar is applied.
        // Refuse malformed names without suggesting a different configured region.
        let region = presented.scope().region();
        if self.scope_policy.rustfs_route_scopes
            && !(RegionSet::is_region_name(region) || region.is_empty() && self.scope_policy.empty_region)
        {
            return Err(if location == SigLocation::Query {
                AuthError::AuthorizationQueryParametersError
            } else {
                AuthError::AuthorizationHeaderMalformed
            }
            .into());
        }
        // Legacy RustFS refuses a presigned URL's or a form's scope date before its service; a
        // header signature's service comes first, and the header refusals answer both earlier.
        // Read only under the switch, so the default path does no more work than before.
        if self.scope_policy.legacy_scope_refusals {
            let signed_day = presented.signed_at(sealed).day();
            if let Some((error, refusal)) = self
                .scope_policy
                .scope_date_refusal(presented.scope().date().as_str(), signed_day.as_str())
            {
                let _ = request.legacy_refusal.set(refusal);
                return Err(error.into());
            }
        }
        if let Some(refusal) = self.scope_policy.service_refusal(presented.scope(), service) {
            let _ = request.legacy_refusal.set(refusal);
            return Err(AuthError::NotImplemented(Unimplemented::ScopeService).into());
        }

        // H5, and the only public producer of the `VerifiedScope` the derivation takes. A scope
        // the client chose therefore cannot seed a signing key.
        // The S3 admin dialect also claims Iceberg REST routes. A catalog alias
        // requires both a claimed prefix and the host's explicit signing-service list.
        let catalog = self.scope_policy.rustfs_route_scopes
            && service == SigService::S3
            && request.claimed
            && request.implicit_payload_services.contains(&SigService::S3)
            && request.implicit_payload_services.contains(&SigService::S3Tables);
        if service == SigService::S3Express && !is_express_signing_target(request) {
            return Err(if location == SigLocation::Query {
                AuthError::AuthorizationQueryParametersError
            } else {
                AuthError::AuthorizationHeaderMalformed
            }
            .into());
        }
        let base_expected = if sealed.also_accepts_s3_express() && is_express_signing_target(request) {
            ExpectedScope::new(service, &self.regions).also_accepting_s3_express()
        } else {
            ExpectedScope::new(service, &self.regions)
        };
        let expected = self.scope_policy.apply(base_expected);
        let expected = if catalog && self.scope_policy.require_catalog_service {
            if location != SigLocation::Header {
                return Err(AuthError::AuthorizationQueryParametersError.into());
            }
            expected.accepting_services(&["s3tables"])
        } else if catalog && location == SigLocation::Header {
            expected.accepting_services(&["s3", "s3tables"])
        } else {
            expected
        };
        let verified = enforce_scope(presented.scope(), sealed.clock(), &expected).map_err(|rejection| {
            if self.scope_policy.rustfs_route_scopes && location == SigLocation::Query {
                VerificationFailure::Ordinary(AuthError::AuthorizationQueryParametersError)
            } else {
                VerificationFailure::Scope(rejection)
            }
        })?;
        let verified_service = SigService::parse(verified.service()).unwrap_or(service);
        let (session_token, session_surface) = presented.presented_session(sealed, location);
        let lookup_ctx = CredentialLookupContext {
            access_key_id: presented.scope().access_key_id().access_key_id(),
            session_token: session_token.as_deref(),
            session_surface,
            sig_service: verified_service,
            bucket: request.bucket(),
            host_class: request.host_class(),
        };

        let resolved = self.credentials.lookup_with_context(&lookup_ctx).await;
        // An unknown key derives from a static placeholder rather than returning early or
        // allocating per request, preserving T1 work parity with the borrowed found-key path.
        static PLACEHOLDER_SECRET: std::sync::LazyLock<rustfs_gateway_sig::SecretBytes> =
            std::sync::LazyLock::new(timing::placeholder_secret);
        let secret = match &resolved {
            Ok(CredentialLookup::Found(credentials)) => credentials.secret(),
            Ok(CredentialLookup::NotFound) | Err(_) => &*PLACEHOLDER_SECRET,
        };

        // Decided here, answered at the bottom. The session rules — expiry, and the binding
        // between the access key and the token — are cheap enough to be tempting as an early
        // return, and an early return is exactly what makes an expired token distinguishable from
        // a wrong secret by the clock. Holding the verdict until after the derivation is also what
        // keeps cheap session checks from introducing a shorter rejection path.
        // An unknown key is admitted against a placeholder session and the result discarded, so the
        // token comparison or query scan a known session pays is paid here too.
        let session_refusal = match &resolved {
            Ok(CredentialLookup::Found(credentials)) => presented.session_refusal(credentials, sealed, location),
            Ok(CredentialLookup::NotFound) | Err(_) => {
                let _ = super::session_answer::placeholder_session()
                    .map(|placeholder| presented.session_refusal(placeholder, sealed, location));
                None
            }
        };

        let sts_payload = match self
            .sts_payload(request, &presented, &resolved, session_refusal.as_ref())
            .await
        {
            Ok(payload) => payload,
            Err(failure) => {
                // Without a readable body the signature cannot verify, so a pending session
                // refusal (an expired session presenting its token) stays the uniform refusal
                // rather than leaking a body-length refusal that an unknown key never sees
                // (rustfs/gateway#1581).
                if let Some(pending) = session_refusal {
                    return Err(pending.uniform().into());
                }
                return Err(failure);
            }
        };
        let payload = sts_payload.as_ref().unwrap_or_else(|| request.payload());
        let key = signing_key(secret, &verified);
        let date = presented.signed_at(sealed);
        let (mut proof, mismatch_detail) = match &presented {
            Presented::Form(policy) => (policy.verify(&key).ok(), None),
            Presented::UnroutedForm(policy) => (policy.verify(&key).ok(), None),
            Presented::Header(_, _) | Presented::Query(_, _) => {
                let (signed_headers, signature) = presented.canonical_parts().ok_or(AuthError::AuthorizationHeaderMalformed)?;
                let legacy_answer = |error: AuthError| {
                    if let Some(refusal) = self.signed_headers_refusal(signed_headers, view.headers(), location, &error) {
                        let _ = request.legacy_refusal.set(refusal);
                    }
                    error
                };
                let signed = self
                    .read_signed_headers(signed_headers, view.headers(), request.declared_content_length(), location)
                    .map_err(legacy_answer)?;
                let paths = self.path_candidates(request.raw_path(), request.claimed, verified_service)?;
                let query = view.query();
                let mut spec = CanonicalRequestSpec::new(
                    request.method(),
                    &paths,
                    &query,
                    view.headers(),
                    &signed,
                    request.host(),
                    payload.canonical_payload_token(),
                )
                .for_service(verified_service);
                if location.is_presigned() {
                    spec = spec.presigned();
                }
                let mut matched = None;
                let mut detail = None;
                spec.for_each_candidate(|candidate| {
                    let string_to_sign = candidate.string_to_sign(&date, presented.scope());
                    let derived = calculate_signature(&key, &string_to_sign);
                    if request.verbose_signature_errors {
                        detail = Some(rustfs_gateway_sig::SignatureMismatchDetail::new(candidate, &string_to_sign));
                    }
                    // Every candidate is derived and compared even after one has matched:
                    // returning early would make the number of HMAC rounds observable.
                    if let Ok(equal) = signature.ct_verify(&derived) {
                        matched.get_or_insert(equal);
                    }
                })
                .map_err(legacy_answer)?;
                (matched, detail)
            }
        };

        // The unknown-key branch has now paid for the same derivation a known key does. Only after
        // that is the uniform credential rejection — or, under the switch, a fault — answered.
        let Ok(CredentialLookup::Found(credentials)) = resolved else {
            return Err(self.unresolved_lookup(&resolved));
        };
        let Some(proof) = proof.take() else {
            if let Some(pending) = session_refusal {
                return Err(pending.uniform().into());
            }
            if let Some(detail) = mismatch_detail {
                let _ = request.signature_mismatch.set(detail);
            }
            return Err(AuthError::SignatureDoesNotMatch.into());
        };
        // A credential that exists, is correctly signed for, and is still not usable: switched
        // off, expired, or presented without the token it is bound to. Answered as
        // `InvalidAccessKeyId` — the same code, the same message and the same bytes an unknown key
        // gets — because "this key exists but you may not use it this way" confirms the key exists
        // to whoever is guessing. GHSA-3p3x-734c-h5vx is the FTPS version of that confirmation.
        // The one exception, an expiry presented with the issued token, needs `proof` to be told
        // `ExpiredToken` (`PendingSessionRefusal::answer`, rustfs/gateway#1575).
        if let Some(pending) = session_refusal {
            return Err(pending.answer(&proof).into());
        }
        if self.scope_policy.refuses_after_verification(presented.scope().region()) {
            if let Some(refusal) = self.scope_policy.verified_region_refusal(presented.scope().region()) {
                let _ = request.legacy_refusal.set(refusal);
            }
            return Err(AuthError::InvalidCredentialRegion.into());
        }

        // H7: optional single-use presigned-URL replay check, strictly after cryptographic
        // signature verification succeeds and before publishing chunk-verification material.
        if let Some(store) = self.replay_nonce_store.as_ref()
            && let Some(fingerprint) = sealed.replay_fingerprint()
        {
            let decision = crate::panic_boundary::contain_decision(|| store.record_first_use(fingerprint))
                .unwrap_or(rustfs_gateway_sig::ReplayDecision::Unavailable);
            if decision != rustfs_gateway_sig::ReplayDecision::FirstUse {
                return Err(AuthError::AccessDenied.into());
            }
        }

        let identity_axis = match credentials.session_token() {
            Some(token) => SigIdentity::Session {
                token: token.clone_secret(),
            },
            None => SigIdentity::LongTerm,
        };
        let scheme = match location {
            SigLocation::Query => AuthScheme::sigv4_presigned(identity_axis, verified_service),
            SigLocation::FormField => AuthScheme::post_policy(SigFamily::V4, identity_axis, verified_service),
            SigLocation::Header => AuthScheme::sigv4_header(identity_axis, verified_service),
            _ => return Err(AuthError::AuthorizationHeaderMalformed.into()),
        };

        // Publish chunk verification material only after both lookup and signature match succeeded,
        // and only when `x-amz-content-sha256` frames the body (never from `Content-Encoding`).
        if request.payload().has_chunk_signatures()
            && let Some(sink) = request.chunk_sink()
            && let Some(seed) = presented.chunk_seed()
        {
            sink.publish(ChunkVerification::new(
                key,
                presented.scope().scope_string(),
                date.as_str().to_owned(),
                seed,
            ));
        }
        // The scope published is the one `enforce_scope` produced above and the signing key was
        // derived from — not a re-parse of the header and not a configured region, so a verdict
        // cannot name a region other than the one the signature is valid under (ADR-0020).
        // The secret is the one this lookup returned and the signature was just verified with,
        // copied only when the deployment asked for the hand-off (ADR-0022).
        let secret = self.hand_secret.then(|| credentials.secret().clone_secret());
        let verdict = Verdict::authenticated_in_scope(credentials.identity().clone(), scheme, verified, proof);
        Ok((verdict, secret))
    }
}

impl Authenticator for SigV4Authenticator {
    fn authenticate<'a>(&'a self, request: &'a Authentication<'a>) -> BoxFuture<'a, Result<AuthenticationOutcome, Unavailable>> {
        Box::pin(self.verify(request))
    }

    /// The one override in this crate. `SigV4Authenticator` is named for the algorithm it was
    /// written around, and it answers SigV2 too because it is the type that holds the credential
    /// source — a second authenticator would mean a second credential store, a second negative
    /// cache and a second timing posture to keep in step.
    fn authenticate_sigv2<'a>(
        &'a self,
        request: &'a SigV2Authentication<'a>,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, Unavailable>> {
        Box::pin(self.verify_sigv2(request))
    }

    fn credential_guard_config(&self) -> Option<CredentialGuardConfig> {
        Some(*self.credentials.config())
    }
}

/// Whether a request targets an S3 Express resource eligible for non-session `s3express` signing.
/// Whenever a bucket is addressed it must be a syntactically valid directory bucket (`--<az>--x-s3`)
/// or directory access-point alias (`--<az>--xa-s3`); bucketless requests are eligible on
/// [`HostClass::S3Express`] endpoints or when custom-endpoint routing selected `ListDirectoryBuckets`.
pub(super) fn is_express_signing_target(request: &Authentication<'_>) -> bool {
    match request.bucket() {
        Some(bucket) => {
            rustfs_gateway_types::is_valid_directory_bucket_name(bucket)
                || rustfs_gateway_types::is_valid_directory_access_point_alias(bucket)
        }
        None => {
            request.host_class() == rustfs_gateway_core::HostClass::S3Express || request.operation == Some("ListDirectoryBuckets")
        }
    }
}

pub(super) enum VerificationFailure {
    Ordinary(AuthError),
    Scope(ScopeRejection),
    Body(crate::render::S3Error),
    Unavailable,
}

impl From<AuthError> for VerificationFailure {
    fn from(error: AuthError) -> Self {
        Self::Ordinary(error)
    }
}

#[path = "authenticator_presented.rs"]
mod presented;
use presented::Presented;
#[path = "authenticator_sigv4a.rs"]
mod sigv4a;
#[path = "authenticator_sts_body.rs"]
mod sts_body;

#[cfg(test)]
#[path = "authenticator_tests.rs"]
mod tests;
