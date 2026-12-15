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

//! The typed, read-only request context a handler reaches through [`crate::Req::context`]
//! (ADR-0022).
//!
//! Responsible for: [`RequestContextView`] — what the pipeline verified and routed about one
//! request, owned so it can cross every await into a handler — and the values it hands out: the
//! authenticated [`RequestPrincipal`] with its [`AuthenticatedScheme`] and verified scope, the
//! routed [`Addressed`] target and its [`AddressingStyle`], a read-only header view, and the
//! explicitly named [`CallerSecretKey`].
//! NOT responsible for: deciding any of those facts. The verdict is `rustfs-gateway-sig`'s and the
//! facade authenticator's; the effective host, the raw target and the accepted header lines are
//! `rustfs-gateway-http`'s; the bucket and key are the facade's single normalisation. This file
//! copies their answers and derives nothing again. Nor for any s3s shape: `rustfs-gateway-types`'
//! `compat` module turns these values into an `s3s::S3Request` context.
//! Upstream: `rustfs-gateway-http` (the accepted request), `rustfs-gateway-sig` (the verdict).
//! Downstream: [`crate::Req`], and the facade pipeline that builds one context per request.
//!
//! # Why the header lines are owned, and still not a header map anyone can reach
//!
//! `Req<O>` is pipeline stage state and must be owned and `'static`, while the accepted request
//! lives on the facade's stack and is still read after the handler returns. So the context holds
//! its own copy of every accepted line, taken with `HeaderView::iter_raw` after both
//! authorization stages allowed the request. The copy is private: the only way to it is
//! [`RequestContextView::headers`], the same borrowed [`HeaderView`] every other layer reads, whose
//! values are shared references. There is no `&mut`, no owned map and no `into_` accessor, so the
//! rustfs/backlog#1752 ruling — no raw `HeaderMap` or `Extensions` on `Req` — holds: a handler
//! can read every line and rewrite none.
//!
//! # Why a principal needs a verdict
//!
//! [`RequestContextView::from_pipeline`] is the only constructor that attaches a principal, and it
//! takes the `rustfs_gateway_sig::Verdict` itself. An authenticated verdict cannot exist without a
//! constant-time `SignatureMatch` and an anonymous one without an `AnonymousAck`, and a rejected
//! one builds no context at all. So a context that names a principal names one some signature was
//! verified for, and the scope it reports is the one `enforce_scope` produced (ADR-0020).
//!
//! # Why the secret has its own name
//!
//! s3s's `Credentials` carries the caller's secret key beside the access key, and some RustFS
//! handlers read it (the admin API decrypts request bodies with it). So a handler may need it; but
//! most never do, and a value that is merely *there* ends up in a log line. The secret therefore
//! reaches a context only when the authenticator that looked it up was explicitly told to hand it
//! over *and* the routed operation opted in (ADR-0024), only for an authenticated verdict, only
//! through
//! [`RequestPrincipal::secret_key_from_authenticator_lookup`], and only as a [`CallerSecretKey`]:
//! zeroized on drop, no `Clone`, no `PartialEq`, a `Debug` that prints `<redacted>`.

use core::fmt;
use std::any::Any;
use std::sync::Arc;

use http::{HeaderMap, Method, Version};
use rustfs_gateway_http::{HeaderView, TransportExtensions, WireRequest};
use rustfs_gateway_sig::{
    BearerReceipt, Identity, SecretBytes, SessionToken, SigFamily, SigIdentity, SigLocation, SigService, Verdict, VerifiedScope,
};
use rustfs_gateway_types::{BucketName, ObjectKey};

use crate::authz::{Subject, Subjects};
use crate::codec::view::LifecycleRequestDates;
use crate::route::PathParams;

#[path = "request_context_post.rs"]
mod post;

/// How the request named its bucket, as the facade's host resolver decided it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressingStyle {
    /// The bucket, if any, was the first path segment.
    Path,
    /// The host named the bucket.
    VirtualHosted {
        /// The region label the host carried, when it carried one. Not a verified region: the
        /// verified one is [`RequestContextView::verified_scope`]'s.
        host_region: Option<Box<str>>,
    },
}

impl AddressingStyle {
    /// The region label a virtual host carried, when there was one.
    #[must_use]
    pub fn host_region(&self) -> Option<&str> {
        match self {
            Self::VirtualHosted { host_region } => host_region.as_deref(),
            Self::Path => None,
        }
    }
}

/// The routed target: the addressing style, and the bucket and key the pipeline decided.
///
/// The values are the ones both authorization stages were asked about, so a handler that reads
/// them reads the resource that was allowed rather than a second parse of the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addressed {
    /// Where the bucket came from.
    pub style: AddressingStyle,
    /// The bucket, when the request names one.
    pub bucket: Option<BucketName>,
    /// The object key, when the request names one. For a POST Object upload, the form's key.
    pub key: Option<ObjectKey>,
}

/// How an authenticated request was signed: the parts of the verdict's scheme a handler may
/// branch on, and never the session token the scheme carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuthenticatedScheme {
    family: SigFamily,
    location: SigLocation,
    service: SigService,
    temporary: bool,
}

impl AuthenticatedScheme {
    /// Which algorithm family signed the request.
    #[must_use]
    pub const fn family(self) -> SigFamily {
        self.family
    }

    /// Where the signature was carried: header, presigned query or POST form.
    #[must_use]
    pub const fn location(self) -> SigLocation {
        self.location
    }

    /// The credential-scope service the routed operation was checked against.
    #[must_use]
    pub const fn service(self) -> SigService {
        self.service
    }

    /// Whether the credential was a temporary (session) one. The token itself is not here.
    #[must_use]
    pub const fn is_temporary(self) -> bool {
        self.temporary
    }
}

/// The caller's secret key, exactly as the authenticator's credential lookup returned it.
///
/// Zeroized on drop; no `Clone`, no `PartialEq`, and a `Debug` that prints `<redacted>`:
///
/// ```compile_fail,E0599
/// fn copy(secret: rustfs_gateway_core::CallerSecretKey) {
///     let _ = secret.clone(); // no Clone: a second copy of a secret is not a derive
/// }
/// ```
pub struct CallerSecretKey(SecretBytes);

impl CallerSecretKey {
    /// Borrows the secret bytes.
    ///
    /// The name is the warning: every call site is a place where key material leaves its
    /// container, and should head straight into the one computation that needs it.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        self.0.expose()
    }
}

impl fmt::Debug for CallerSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallerSecretKey(<redacted>)")
    }
}

/// Who an authenticated request runs as.
///
/// Only [`RequestContextView::from_pipeline`] builds one, from an authenticated verdict:
///
/// ```compile_fail,E0451
/// use rustfs_gateway_core::RequestPrincipal;
/// fn forge() -> RequestPrincipal {
///     RequestPrincipal {
///         identity: todo!(), scheme: todo!(), scope: None, secret: None,
///         verified_form_session_token: None,
///     }
/// }
/// ```
pub struct RequestPrincipal {
    identity: Identity,
    scheme: AuthenticatedScheme,
    scope: Option<VerifiedScope>,
    secret: Option<CallerSecretKey>,
    verified_form_session_token: Option<SessionToken>,
}

impl RequestPrincipal {
    /// The principal the signature was verified for, including any session binding.
    #[must_use]
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The access key id the signature named. A public identifier.
    #[must_use]
    pub fn access_key_id(&self) -> &str {
        self.identity.access_key_id()
    }

    /// How the request was signed.
    #[must_use]
    pub const fn scheme(&self) -> AuthenticatedScheme {
        self.scheme
    }

    /// The credential scope the signature was verified under. `None` for SigV2 and custom schemes,
    /// never a configured default (ADR-0020).
    #[must_use]
    pub const fn verified_scope(&self) -> Option<&VerifiedScope> {
        self.scope.as_ref()
    }

    /// The session token verified by the SigV4 or SigV2 authenticator for a PostObject form.
    ///
    /// This is credential material. It is absent for long-term credentials and other auth
    /// locations, and is dropped from copies made with [`RequestContextView::clone_without_caller_secret`].
    #[must_use]
    pub const fn verified_form_session_token(&self) -> Option<&SessionToken> {
        self.verified_form_session_token.as_ref()
    }

    /// The caller's secret key, when the authenticator that looked it up was told to hand it over.
    ///
    /// `None` by default. It is `Some` only when two opt-ins agree: the deployment called the built-in
    /// `SigV4Authenticator`'s `hand_caller_secret_to_handlers` (or a custom authenticator attached
    /// it), and the routed operation's spec called
    /// [`crate::OperationSpec::hand_caller_secret_to_handler`] (ADR-0024). A handler that needs the
    /// secret — to open a payload the client sealed with it — reads it here and nowhere else
    /// (ADR-0022).
    #[must_use]
    pub const fn secret_key_from_authenticator_lookup(&self) -> Option<&CallerSecretKey> {
        self.secret.as_ref()
    }
}

impl fmt::Debug for RequestPrincipal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestPrincipal")
            .field("identity", &self.identity)
            .field("scheme", &self.scheme)
            .field("scope", &self.scope)
            .field("secret", &self.secret.as_ref().map_or("<not handed over>", |_| "<redacted>"))
            .finish()
    }
}

/// What a host's bearer verifier established about one request (ADR-0042): the principal the
/// token was issued to and read-only access to the host's own verified state.
///
/// Built only from a [`rustfs_gateway_sig::BearerReceipt`], which only a verification produces.
/// It never holds the token.
pub struct BearerContext {
    identity: Identity,
    state: rustfs_gateway_sig::VerifiedBearerState,
}

impl BearerContext {
    fn of(receipt: &BearerReceipt) -> Self {
        Self {
            identity: receipt.identity().clone(),
            state: receipt.state().clone(),
        }
    }

    /// The principal the verified token was issued to.
    #[must_use]
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The host's verified state, when it is a `T`: the same value the verifier returned, never a
    /// second decode of the token.
    #[must_use]
    pub fn state<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.state.get::<T>()
    }
}

impl fmt::Debug for BearerContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerContext")
            .field("identity", &self.identity)
            .field("state", &"<opaque>")
            .finish()
    }
}

/// Own the immutable target strings in one allocation. Each offset is a UTF-8 boundary
/// between complete input strings. The query stays separate because it can be replaced.
#[derive(Clone)]
struct TargetText {
    text: Box<str>,
    path_end: usize,
    host_end: usize,
    scheme_end: Option<usize>,
    authority_start: Option<usize>,
}

impl TargetText {
    fn new(path: &str, host: &str, scheme: Option<&str>, authority: Option<&str>) -> Self {
        let host_end = path.len() + host.len();
        let scheme_end = scheme.map(|value| host_end + value.len());
        Self {
            text: [path, host, scheme.unwrap_or_default(), authority.unwrap_or_default()]
                .concat()
                .into_boxed_str(),
            path_end: path.len(),
            host_end,
            scheme_end,
            authority_start: authority.map(|_| scheme_end.unwrap_or(host_end)),
        }
    }
}

/// The parsed pre-storage success-control verdict for one PostObject form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PostObjectSuccessCheck {
    /// No success control requires a pre-storage refusal.
    Valid,
    /// The form named an unsupported success status.
    InvalidStatus,
    /// The form named a redirect that did not parse as an absolute URL.
    InvalidRedirect,
}

/// What the pipeline verified and routed about one request, as its handler may read it.
///
/// A borrowed [`HeaderView`] gives the handler read-only access to header lines.
///
/// ```compile_fail,E0594
/// use http::HeaderValue;
/// use rustfs_gateway_core::RequestContextView;
/// fn rewrite(context: &RequestContextView) {
///     for (_, value) in context.headers().iter_raw() {
///         *value = HeaderValue::from_static("rewritten"); // a shared reference: does not compile
///     }
/// }
/// ```
///
/// and a handler cannot reach the context mutably, or replace it:
///
/// ```compile_fail,E0599
/// use rustfs_gateway_core::Req;
/// use rustfs_gateway_types::dto::ListBuckets;
/// fn swap(request: &mut Req<ListBuckets>) {
///     let _ = request.context_mut();
/// }
/// ```
pub struct RequestContextView(Box<RequestFacts>);

struct RequestFacts {
    operation: &'static str,
    method: Method,
    version: Version,
    target: TargetText,
    raw_query: Box<str>,
    addressed: Addressed,
    headers: HeaderMap,
    transport_extensions: TransportExtensions,
    principal: Option<RequestPrincipal>,
    bearer: Option<BearerContext>,
    /// The principal a host-verified header token established (ADR-0054).
    header_token: Option<Identity>,
    path_params: PathParams,
    subjects: Option<Subjects>,
    lifecycle_request_dates: Option<Arc<LifecycleRequestDates>>,
    object_lock_retain_until_offset_seconds: Option<i32>,
    post_object_success_check: Option<PostObjectSuccessCheck>,
    post_object_key_constraints: Option<Arc<rustfs_gateway_sig::post_policy::PostKeyConstraints>>,
}

impl RequestContextView {
    /// Copies verified request facts, excluding both the caller secret obtained from credential
    /// lookup and the verified PostObject session token.
    ///
    /// Transport extensions retain their original shared identity. This is suitable for a trusted
    /// secondary data consumer that needs the already-authorized request without another credential lookup.
    #[must_use]
    pub fn clone_without_caller_secret(&self) -> Self {
        Self(Box::new(RequestFacts {
            operation: self.0.operation,
            method: self.0.method.clone(),
            version: self.0.version,
            target: self.0.target.clone(),
            raw_query: self.0.raw_query.clone(),
            addressed: self.0.addressed.clone(),
            headers: self.0.headers.clone(),
            transport_extensions: self.0.transport_extensions.clone(),
            principal: self.0.principal.as_ref().map(|principal| RequestPrincipal {
                identity: principal.identity.clone(),
                scheme: principal.scheme,
                scope: principal.scope.clone(),
                secret: None,
                verified_form_session_token: None,
            }),
            bearer: self.0.bearer.as_ref().map(|bearer| BearerContext {
                identity: bearer.identity.clone(),
                state: bearer.state.clone(),
            }),
            header_token: self.0.header_token.clone(),
            path_params: self.0.path_params.clone(),
            subjects: self.0.subjects.clone(),
            lifecycle_request_dates: self.0.lifecycle_request_dates.clone(),
            object_lock_retain_until_offset_seconds: self.0.object_lock_retain_until_offset_seconds,
            post_object_success_check: self.0.post_object_success_check,
            post_object_key_constraints: self.0.post_object_key_constraints.clone(),
        }))
    }

    /// Builds the context of one request the pipeline has accepted, routed and authenticated.
    ///
    /// Every fact is copied from the stage that decided it: the method, raw target, effective host
    /// and every accepted header line from `wire`; the principal, its scheme and its scope from
    /// `verdict`. `caller_secret` is attached only to an authenticated principal and dropped for
    /// an anonymous request.
    ///
    /// `None` for a rejected verdict, and for any verdict variant added later: a request nobody
    /// authenticated or confirmed anonymous has no context a handler could be handed.
    #[must_use]
    pub fn from_pipeline<B>(
        operation: &'static str,
        wire: &WireRequest<B>,
        addressed: Addressed,
        verdict: &Verdict,
        caller_secret: Option<SecretBytes>,
    ) -> Option<Self> {
        Self::from_pipeline_inner(operation, wire, addressed, verdict, caller_secret, None)
    }

    pub(crate) fn from_pipeline_inner<B>(
        op: &'static str,
        wire: &WireRequest<B>,
        addressed: Addressed,
        verdict: &Verdict,
        secret: Option<SecretBytes>,
        accepted_headers: Option<HeaderMap>,
    ) -> Option<Self> {
        let principal = match verdict {
            Verdict::Authenticated {
                identity, scheme, scope, ..
            } => {
                let verified_form_session_token = match (op, scheme.family, scheme.location, &scheme.identity) {
                    ("PostObject", SigFamily::V4 | SigFamily::V2, SigLocation::FormField, SigIdentity::Session { token }) => {
                        Some(token.clone_secret())
                    }
                    _ => None,
                };
                Some(RequestPrincipal {
                    identity: identity.clone(),
                    scheme: AuthenticatedScheme {
                        family: scheme.family,
                        location: scheme.location,
                        service: scheme.service,
                        temporary: matches!(scheme.identity, SigIdentity::Session { .. }),
                    },
                    scope: scope.clone(),
                    secret: secret.map(CallerSecretKey),
                    verified_form_session_token,
                })
            }
            Verdict::Anonymous(_) | Verdict::Bearer { .. } | Verdict::HeaderToken { .. } => None,
            _ => return None,
        };
        let bearer = verdict.bearer_receipt().map(BearerContext::of);
        let header_token = verdict.header_token_receipt().map(|r| r.identity().clone());
        let raw_query = match verdict.bearer_receipt() {
            Some(r) => Box::from(r.claim().strip_from(wire.query().as_str())),
            None => Box::from(wire.query().as_str()),
        };
        let headers = accepted_headers.unwrap_or_else(|| {
            let mut h = HeaderMap::with_capacity(wire.headers().iter_raw().size_hint().0);
            wire.headers().iter_raw().for_each(|(n, v)| {
                h.append(n.clone(), v.clone());
            });
            h
        });
        Some(Self(Box::new(RequestFacts {
            operation: op,
            method: wire.method().clone(),
            version: wire.version(),
            target: TargetText::new(
                wire.raw_path().as_str(),
                wire.host().as_str(),
                wire.target_scheme(),
                wire.target_authority(),
            ),
            raw_query,
            addressed,
            headers,
            transport_extensions: wire.transport_extensions().clone(),
            principal,
            bearer,
            header_token,
            path_params: PathParams::none(),
            subjects: None,
            lifecycle_request_dates: None,
            object_lock_retain_until_offset_seconds: None,
            post_object_success_check: None,
            post_object_key_constraints: None,
        })))
    }

    /// This context, with the values the routed claimed row's template extracted (ADR-0024).
    ///
    /// The facade calls it once, with what `PathTemplate::extract` produced for the row that
    /// accepted the request; a context outside a claim keeps [`PathParams::none`].
    #[must_use]
    pub fn with_path_params(mut self, path_params: PathParams) -> Self {
        self.0.path_params = path_params;
        self
    }

    /// Attaches a verified signed-path bearer receipt and strips its query token atomically
    /// (ADR-0042, ADR-0056). Crate-private; reached from the facade only through the sealed
    /// internal bridge. Rejects detached, anonymous, duplicate-bearer, cross-operation, and
    /// cross-principal attachments fail-closed.
    pub(crate) fn attach_signed_bearer_receipt_inner(mut self, receipt: &BearerReceipt) -> Self {
        let Some(principal) = self.0.principal.as_ref() else {
            return self;
        };
        if self.0.bearer.is_some()
            || receipt.operation() != self.0.operation
            || receipt.identity().access_key_id() != principal.access_key_id()
        {
            return self;
        }
        self.0.bearer = Some(BearerContext::of(receipt));
        self.0.raw_query = Box::from(receipt.claim().strip_from(&self.0.raw_query));
        self
    }

    /// This context, with the accounts both authorizer stages judged (ADR-0025, ADR-0026). The
    /// facade calls it once, for an operation whose requirement declares a subject rule.
    #[must_use]
    pub fn with_subjects(mut self, subjects: Option<Subjects>) -> Self {
        self.0.subjects = subjects;
        self
    }

    /// The context of a request built outside the pipeline, by [`crate::Req::new`] or a direct
    /// registry call.
    ///
    /// Anonymous, with no header line, no bucket and no key. The method is `GET` and the target
    /// `/` only because a context has to name some; nothing about a real request is known.
    #[must_use]
    pub fn detached(operation: &'static str) -> Self {
        Self(Box::new(RequestFacts {
            operation,
            method: Method::GET,
            version: Version::HTTP_11,
            target: TargetText::new("/", "", None, None),
            raw_query: Box::from(""),
            addressed: Addressed {
                style: AddressingStyle::Path,
                bucket: None,
                key: None,
            },
            headers: HeaderMap::new(),
            transport_extensions: TransportExtensions::default(),
            principal: None,
            bearer: None,
            header_token: None,
            path_params: PathParams::none(),
            subjects: None,
            lifecycle_request_dates: None,
            object_lock_retain_until_offset_seconds: None,
            post_object_success_check: None,
            post_object_key_constraints: None,
        }))
    }

    /// Installs the form success-control verdict when the facade defers its enforcement.
    #[must_use]
    pub fn with_post_object_success_check(mut self, check: Option<PostObjectSuccessCheck>) -> Self {
        self.0.post_object_success_check = check;
        self
    }

    /// The POST form's deferred success-control verdict, when one was installed by the facade.
    #[must_use]
    pub const fn post_object_success_check(&self) -> Option<PostObjectSuccessCheck> {
        self.0.post_object_success_check
    }

    /// The source dates preserved from this RustFS-profile lifecycle request, if captured.
    ///
    /// The shared reference may be cloned to retain the facts when taking ownership of the DTO.
    #[must_use]
    pub const fn lifecycle_request_dates(&self) -> Option<&Arc<LifecycleRequestDates>> {
        self.0.lifecycle_request_dates.as_ref()
    }

    /// Installs the source retention date offset already decoded by the POST form parser.
    #[doc(hidden)]
    #[must_use]
    pub fn with_post_object_retain_until_offset_seconds(mut self, offset_seconds: Option<i32>) -> Self {
        if self.0.operation == "PostObject" {
            self.0.object_lock_retain_until_offset_seconds = offset_seconds;
        }
        self
    }

    pub(crate) fn with_request_dates(
        mut self,
        dates: Option<Arc<LifecycleRequestDates>>,
        retention_offset_seconds: Option<i32>,
    ) -> Self {
        self.0.lifecycle_request_dates = dates;
        // POST forms are decoded by the facade before core attaches its request dates.
        if self.0.operation != "PostObject" {
            self.0.object_lock_retain_until_offset_seconds = retention_offset_seconds;
        }
        self
    }

    /// The source UTC offset in seconds east of UTC for a RustFS-profile
    /// `PutObjectRetention`, `PutObject`, `PostObject`, `CopyObject`, or `CreateMultipartUpload` retention date.
    ///
    /// Zero represents an explicitly supplied UTC date. The decoded input carries the instant
    /// and its precision. `None` means the date is absent or the operation or profile is different.
    #[must_use]
    pub const fn object_lock_retain_until_offset_seconds(&self) -> Option<i32> {
        self.0.object_lock_retain_until_offset_seconds
    }

    /// The routed operation's name.
    #[must_use]
    pub const fn operation(&self) -> &'static str {
        self.0.operation
    }

    /// The request method.
    #[must_use]
    pub const fn method(&self) -> &Method {
        &self.0.method
    }

    /// The request path exactly as it arrived, still percent-encoded.
    #[must_use]
    pub fn raw_path(&self) -> &str {
        &self.0.target.text[..self.0.target.path_end]
    }

    /// The query exactly as it arrived, without its `?`; empty when there is none.
    #[must_use]
    pub fn raw_query(&self) -> &str {
        &self.0.raw_query
    }

    /// The effective host `rustfs-gateway-http` decided once at acceptance.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.0.target.text[self.0.target.path_end..self.0.target.host_end]
    }

    /// The HTTP version the request arrived on; `HTTP/1.1` for a detached context.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.0.version
    }

    /// The request target's scheme as the transport handed it over: present for an absolute-form
    /// HTTP/1.1 target and for an HTTP/2 request, absent for an origin-form target and for a
    /// detached context.
    ///
    /// For a handler that must rebuild the target it was sent — the RustFS adapter hands it to the
    /// legacy request URI (rustfs/gateway#1148). The host the request was routed and authorized by
    /// is [`Self::host`].
    #[must_use]
    pub fn target_scheme(&self) -> Option<&str> {
        let target = &self.0.target;
        target.scheme_end.map(|end| &target.text[target.host_end..end])
    }

    /// The request target's authority as the transport handed it over, for the reason
    /// [`Self::target_scheme`] is: present for an absolute-form HTTP/1.1 target and for an HTTP/2
    /// request with `:authority`, which carries no `Host` line.
    #[must_use]
    pub fn target_authority(&self) -> Option<&str> {
        self.0.target.authority_start.map(|start| &self.0.target.text[start..])
    }

    /// How the request named its bucket.
    #[must_use]
    pub const fn addressing(&self) -> &AddressingStyle {
        &self.0.addressed.style
    }

    /// The bucket the pipeline routed and authorized, when there is one.
    #[must_use]
    pub const fn bucket(&self) -> Option<&BucketName> {
        self.0.addressed.bucket.as_ref()
    }

    /// The object key the pipeline routed and authorized, when there is one.
    #[must_use]
    pub const fn key(&self) -> Option<&ObjectKey> {
        self.0.addressed.key.as_ref()
    }

    /// Every accepted header line, read-only: [`HeaderView::iter_raw`] yields each one in map
    /// order with its value exactly as it arrived, unreadable unrelated values included.
    #[must_use]
    pub fn headers(&self) -> HeaderView<'_> {
        HeaderView::new(&self.0.headers)
    }

    /// Transport-installed values, shared with the accepted wire request without exposing bag mutation.
    ///
    /// These are transport facts, not authentication or authorization receipts. A detached context
    /// has no transport values. The values are never formatted by this context's `Debug`.
    #[must_use]
    pub fn transport_extensions(&self) -> &TransportExtensions {
        &self.0.transport_extensions
    }

    /// The authenticated principal. `None` for an anonymous request.
    #[must_use]
    pub const fn principal(&self) -> Option<&RequestPrincipal> {
        self.0.principal.as_ref()
    }

    /// The credential scope the signature was verified under. `None` for an anonymous request and
    /// for an authenticated scheme that has no scope; an anonymous request cannot have one.
    #[must_use]
    pub fn verified_scope(&self) -> Option<&VerifiedScope> {
        self.0.principal.as_ref().and_then(RequestPrincipal::verified_scope)
    }

    /// What a host bearer verifier established, when the request was admitted by a query bearer
    /// token: alone, with [`Self::principal`] `None`, or beside a verified signature (ADR-0042).
    #[must_use]
    pub const fn bearer(&self) -> Option<&BearerContext> {
        self.0.bearer.as_ref()
    }

    /// The principal the host's verifier reported for a request admitted by the floor's header
    /// token claim (ADR-0054): the identity the host's outer layer established. `None` for every
    /// other admission. No signature was compared, so [`Self::principal`] is `None` beside it, and
    /// the context never holds the token or its header.
    #[must_use]
    pub const fn header_token_principal(&self) -> Option<&Identity> {
        self.0.header_token.as_ref()
    }

    /// Whether the request presented no credentials and was confirmed anonymous.
    #[must_use]
    pub const fn is_anonymous(&self) -> bool {
        self.0.principal.is_none() && self.0.bearer.is_none() && self.0.header_token.is_none()
    }

    /// The path parameters of the claimed row that accepted the request, decoded once and
    /// readable as typed values through [`PathParams::parse`]. Empty outside a claim (ADR-0024).
    #[must_use]
    pub const fn path_params(&self) -> &PathParams {
        &self.0.path_params
    }

    /// The one account the request acts on, exactly as both authorizer stages were asked about
    /// it; `None` for an operation that declares no subject rule (ADR-0025), and for a set rule's
    /// request, whose accounts are [`Self::subjects`]. A handler acts on this value and never
    /// parses the query for it a second time.
    #[must_use]
    pub const fn subject(&self) -> Option<&Subject> {
        match &self.0.subjects {
            Some(subjects) => subjects.one(),
            None => None,
        }
    }

    /// Every account the request acts on, exactly as the route stage was asked about them: one
    /// subject, each account a set rule named, or every account (ADR-0026); `None` for an
    /// operation that declares no subject rule. A handler of a set rule acts on exactly these and
    /// never parses the query for them a second time.
    #[must_use]
    pub const fn subjects(&self) -> Option<&Subjects> {
        self.0.subjects.as_ref()
    }
}

mod debug;

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests;
