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

//! Where the operation type disappears, and the only file in this crate that is generic over one.
//!
//! Responsible for: [`OperationDispatch`] — the codec-aware erasure of one `(O, B)` pair — and
//! [`DispatchTable`], the per-operation lookup the service performs after routing.
//! NOT responsible for: deciding which operation a request names (`rustfs_gateway_core::route`),
//! whether a registration is allowed (`rustfs_gateway_core::registry`), or anything a codec does.
//! Upstream: `rustfs-gateway-core`'s `OperationCodec` and `Handler`. Downstream: `crate::service`.
//!
//! # Why this is not `rustfs_gateway_core::registry`'s erasure
//!
//! That one erases the *backend* and stops there: its closure takes an already-decoded `Req<O>` in
//! a `Box<dyn Any>`, which means a caller must know `O` to build the argument. The facade never
//! knows `O` — it has a name from the route table — so it needs a closure that starts one step
//! earlier, at the wire. `crate::registry`'s own module documentation says as much: the payload is
//! `Any` "for one reason and it is temporary", until the generated codecs exist. They exist now,
//! and this is the shape that consumes them. Registration still goes through `RouterBuilder`, so
//! every registration-time refusal is unchanged; this table is what the request actually reaches.
//!
//! # The request body
//!
//! The operation's codec declares its request-body mode. Typed input decoding runs before
//! invocation and fails closed even when the registered host chooses a different wire error.
//!
//! # Where `OpLayer<O>` joins, and what it costs when nobody registered one
//!
//! The layer chain is built here because this is the last place `O` exists. The layers arrive as
//! `Option<Arc<[Arc<dyn OpLayer<O>>]>>`, and the `None` is load-bearing: with no layer registered
//! the invocation calls `backend.call(..)` directly, so there is no continuation, no `Terminal`
//! closure and no second `Box::pin`. `GET /b/key` is the overwhelming majority of data-plane
//! traffic and pays nothing for a level it does not use.
//!
//! That property is asserted rather than described. [`layered_invocations`] counts the times the
//! chain was entered, and the unit tests below drive one invocation with no layers and one with a
//! layer: the first must not move the counter and the second must. It is a count of *chain
//! entries*, not of allocations — a counting allocator needs `unsafe impl GlobalAlloc` and the
//! workspace forbids `unsafe` — so what it proves is that the code path holding the allocations was
//! not taken.

#[cfg(feature = "external-payload")]
mod external_payload;
pub(crate) mod post_object_handler;
mod typed;

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustfs_gateway_core::registry::invoke_erased_typed;
use rustfs_gateway_core::{
    AuthRequirement, BoxFuture, CodecError, Decision, Denied, ErasedCodec, ErasedDecoded, ErasedRequest, Handler,
    HandlerCancellationSource, HandlerContext, HandlerError, MetaView, OperationCodec, OwnedResource, Req, RequestBody,
    RequestBodyMode, RequestContextView, Resp, StaticDispatchOutcome,
};
use rustfs_gateway_sig::OperationFloor;

use self::typed::finalize_typed_response;
pub(crate) use self::typed::target_of;
use crate::ext::{Next, OpLayer, Terminal};
use crate::request_config::{Authorized, RequestConfig};
use crate::request_deadline::{HandlerCancellationOutcome, handler_with_request_cancellation};

/// A handler or codec refusal produced inside a fused erased invocation.
#[derive(Debug)]
pub(crate) enum DispatchInvokeError {
    Handler(HandlerError),
    Codec(CodecError),
}

/// The answer a fused invocation produced.
type Answer = Result<StaticDispatchOutcome, DispatchInvokeError>;

/// A backend call in flight and the framework-owned half of its cancellation signal.
pub(crate) struct Invocation<'a> {
    inner: BoxFuture<'a, Answer>,
    _cancellation: HandlerCancellationSource,
}

impl Invocation<'_> {
    /// Signals this handler invocation once.
    #[cfg(test)]
    pub(crate) fn cancel(&self, reason: rustfs_gateway_core::HandlerCancellation) -> bool {
        self._cancellation.cancel(reason)
    }

    pub(crate) fn cancellation_source(&self) -> HandlerCancellationSource {
        self._cancellation.clone()
    }
}

impl Future for Invocation<'_> {
    type Output = Answer;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().inner.as_mut().poll(context)
    }
}

/// Calls the backend with authorized input, runs deadline/cancellation monitoring, and encodes any
/// settled output directly on the stack without boxing intermediate `Resp<O>` or `O::Output`.
type Invoke = Arc<
    dyn for<'a> Fn(
            ErasedRequest,
            RequestConfig<Authorized>,
            RequestContextView,
            &'a MetaView<'a>,
            bool,
        ) -> Result<Invocation<'a>, HandlerError>
        + Send
        + Sync,
>;

/// Everything the service needs about one registered operation, with `O` erased.
#[derive(Clone)]
pub(crate) struct OperationDispatch {
    #[cfg(feature = "external-payload")]
    external_payload: external_payload::Registration,
    codec: ErasedCodec,
    pub(crate) decode_error_mapping: Option<Arc<(CodecError, CodecError)>>,
    invoke: Invoke,
    floor: &'static OperationFloor,
    auth: Option<AuthRequirement>,
    extra_permissions: &'static [rustfs_gateway_core::ExtraPermission],
    defer_post_object_success_check: bool,
}

impl OperationDispatch {
    /// Erases one `(O, B)` pair with no middleware around it.
    #[cfg(test)]
    pub(crate) fn of<O, B>(backend: Arc<B>) -> Self
    where
        O: OperationCodec,
        B: Handler<O>,
    {
        Self::layered::<O, B>(backend, Vec::new())
    }

    /// Erases one `(O, B)` pair and its layers in registration order, outermost first.
    /// The only generic function in this crate's request path.
    pub(crate) fn layered<O, B>(backend: Arc<B>, layers: Vec<Arc<dyn OpLayer<O>>>) -> Self
    where
        O: OperationCodec,
        B: Handler<O>,
    {
        // `None` rather than an empty slice, so the hot path's test is a discriminant check and the
        // per-request work for an unlayered operation is exactly what it was before this level
        // existed.
        let layers: Option<Arc<[Arc<dyn OpLayer<O>>]>> = (!layers.is_empty()).then(|| Arc::from(layers));

        let codec = ErasedCodec::for_operation::<O>();

        let layered = Arc::new(LayeredBackend {
            backend,
            layers,
            operation: core::marker::PhantomData,
        });
        let invoke: Invoke = Arc::new(
            move |request: ErasedRequest,
                  request_config: RequestConfig<Authorized>,
                  request_context: RequestContextView,
                  meta: &MetaView<'_>,
                  has_body_monitor: bool| {
                let deadline_class = O::spec()
                    .deadline_class()
                    .ok_or_else(|| HandlerError::internal_error("registered operation is missing its handler deadline class"))?;
                let deadline = request_config.config().handler_deadline(deadline_class);
                let cleanup_grace = request_config.config().handler_cleanup_grace();
                let commit_progress = request_config.config().commit_progress_deadline();
                let request_cancellation = request_config.request_cancellation();
                let sse = request_config.sse()?.clone();
                let (cancellation, context) =
                    if deadline == crate::NO_DEADLINE && request_cancellation.is_none() && !has_body_monitor {
                        HandlerCancellationSource::inactive_pair()
                    } else {
                        HandlerCancellationSource::pair()
                    };
                let deadline_cancellation = cancellation.clone();
                let layered = Arc::clone(&layered);
                let inner: BoxFuture<'_, Answer> = if deadline == crate::NO_DEADLINE && request_cancellation.is_none() {
                    // Separate future without deadline/abort/grace state shrinks the boxed frame
                    // when deadlines are lifted (ADR-0034).
                    Box::pin(async move {
                        // Keep the governor lease in the async move capture through the call.
                        let _keep_alive = &request_config;
                        let response = invoke_erased_typed::<O, _>(layered.as_ref(), request, context, sse, request_context)
                            .await
                            .map_err(DispatchInvokeError::Handler)?;
                        finalize_typed_response::<O>(response, meta, commit_progress)
                    })
                } else {
                    Box::pin(async move {
                        // Keep the request's one configuration snapshot alive through the backend call.
                        // No dispatch implementation can load or substitute another snapshot.
                        let call = invoke_erased_typed::<O, _>(layered.as_ref(), request, context, sse, request_context);
                        // Keep one typed call in this frame. The cancellation race only borrows it.
                        let outcome = handler_with_request_cancellation(
                            std::pin::pin!(call),
                            deadline_cancellation,
                            deadline,
                            cleanup_grace,
                            request_cancellation,
                        )
                        .await;
                        let response = match outcome {
                            HandlerCancellationOutcome::Completed(response) => response.map_err(DispatchInvokeError::Handler)?,
                            HandlerCancellationOutcome::Expired { cleanup_completed: true } => {
                                request_config.record_handler_deadline(true);
                                return Err(DispatchInvokeError::Handler(HandlerError::internal_error(
                                    "handler deadline exceeded after cleanup completed",
                                )));
                            }
                            HandlerCancellationOutcome::Expired {
                                cleanup_completed: false,
                            } => {
                                request_config.record_handler_deadline(false);
                                return Err(DispatchInvokeError::Handler(HandlerError::internal_error(
                                    "handler deadline exceeded before cleanup completed",
                                )));
                            }
                            HandlerCancellationOutcome::RequestAborted { cleanup_completed } => {
                                let message = if cleanup_completed {
                                    "request ended after handler cleanup completed"
                                } else {
                                    "request ended before handler cleanup completed"
                                };
                                return Err(DispatchInvokeError::Handler(HandlerError::internal_error(message)));
                            }
                        };
                        finalize_typed_response::<O>(response, meta, commit_progress)
                    })
                };
                Ok(Invocation {
                    _cancellation: cancellation,
                    inner,
                })
            },
        );

        Self {
            #[cfg(feature = "external-payload")]
            external_payload: external_payload::Registration::new(O::spec().deadline_class()),
            codec,
            decode_error_mapping: None,
            invoke,
            floor: O::floor(),
            auth: O::spec().auth,
            extra_permissions: O::spec().extra_permission_set(),
            defer_post_object_success_check: false,
        }
    }

    /// What this operation tells the security floor about itself.
    pub(crate) const fn floor(&self) -> &'static OperationFloor {
        self.floor
    }

    /// The action this operation is authorised against.
    ///
    /// `Option` because `OperationSpec` carries it as one; registration has already refused every
    /// operation whose value is `None`, so the service treats a `None` reaching it as a refusal
    /// rather than as permission.
    pub(crate) const fn auth(&self) -> Option<AuthRequirement> {
        self.auth
    }

    /// The header-conditional extra permissions this operation requires.
    pub(crate) const fn extra_permissions(&self) -> &'static [rustfs_gateway_core::ExtraPermission] {
        self.extra_permissions
    }

    /// How the generated decoder receives this operation's request body.
    pub(crate) const fn request_body_mode(&self) -> RequestBodyMode {
        self.codec.request_body_mode()
    }

    /// Decodes the request without making it dispatchable.
    ///
    /// # Errors
    ///
    /// [`CodecError`] when the request could not be read. A handler failure is inside the future.
    pub(crate) fn decode(&self, meta: &MetaView<'_>, body: RequestBody) -> Result<ErasedDecoded, CodecError> {
        self.codec
            .decode(meta, body)
            .map_err(|error| match self.decode_error_mapping.as_deref() {
                Some((original, replacement)) if *original == error => replacement.clone(),
                _ => error,
            })
    }

    /// The normalized resources that require the second authorization stage.
    pub(crate) fn resources(&self, decoded: &ErasedDecoded) -> Result<Vec<OwnedResource>, CodecError> {
        self.codec.derived_resources(decoded)
    }

    /// Consumes decoded input and produces the only payload dispatch accepts.
    pub(crate) fn authorize(&self, decoded: ErasedDecoded, decisions: &[Decision]) -> Result<ErasedRequest, Denied> {
        self.codec.authorize(decoded, decisions)
    }

    /// Calls the backend with authorized input and encodes any settled response directly.
    pub(crate) fn invoke_and_encode<'a>(
        &self,
        request: ErasedRequest,
        config: RequestConfig<Authorized>,
        context: RequestContextView,
        meta: &'a MetaView<'a>,
        has_body_monitor: bool,
    ) -> Result<Invocation<'a>, HandlerError> {
        (self.invoke)(request, config, context, meta, has_body_monitor)
    }
}

impl core::fmt::Debug for OperationDispatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OperationDispatch")
            .field("action", &self.auth.map(|auth| auth.action))
            .finish_non_exhaustive()
    }
}

// How many times the layer chain has been entered on this thread.
//
// Test-only, and the whole of the zero-registration assertion: an invocation with no layer must
// not move it. See the module documentation for what this measures and what it does not.
//
// Thread-local rather than a process-wide atomic, because the test harness runs test functions
// concurrently and a `#[tokio::test]` drives its future on the thread that started it. A shared
// counter made the two assertions below observe each other's invocations, which is a flake in
// exactly the direction that reads like a real defect.
#[cfg(test)]
thread_local! {
    static LAYERED_INVOCATIONS: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// The current value of the chain-entry counter, for this thread.
#[cfg(test)]
pub(crate) fn layered_invocations() -> u64 {
    LAYERED_INVOCATIONS.with(core::cell::Cell::get)
}

/// The typed backend registered behind core's opaque authorized dispatch.
struct LayeredBackend<O, B>
where
    O: OperationCodec,
    B: Handler<O>,
{
    backend: Arc<B>,
    layers: Option<Arc<[Arc<dyn OpLayer<O>>]>>,
    operation: core::marker::PhantomData<fn() -> O>,
}

impl<O, B> Handler<O> for LayeredBackend<O, B>
where
    O: OperationCodec,
    B: Handler<O>,
{
    async fn call(&self, request: Req<O>) -> rustfs_gateway_core::HandlerResult<O> {
        match &self.layers {
            None => self.backend.call(request).await,
            Some(layers) => {
                let (_source, context) = HandlerCancellationSource::pair();
                run_layered::<O, B>(&self.backend, layers, request, context).await
            }
        }
    }

    fn call_with_context(
        &self,
        request: Req<O>,
        context: HandlerContext,
    ) -> impl Future<Output = rustfs_gateway_core::HandlerResult<O>> + Send {
        use futures_util::future::Either;

        // Select the future before suspending so only the chosen path owns the request.
        match &self.layers {
            None => Either::Left(self.backend.call_with_context(request, context)),
            Some(layers) => Either::Right(run_layered::<O, B>(&self.backend, layers, request, context)),
        }
    }
}

/// Runs one operation's layer chain, outermost first, with the backend as the terminal.
async fn run_layered<O, B>(
    backend: &B,
    layers: &[Arc<dyn OpLayer<O>>],
    request: Req<O>,
    context: HandlerContext,
) -> Result<Resp<O>, HandlerError>
where
    O: OperationCodec,
    B: Handler<O>,
{
    #[cfg(test)]
    LAYERED_INVOCATIONS.with(|entries| entries.set(entries.get().saturating_add(1)));
    let terminal = BackendTerminal::<O, B> {
        backend,
        context,
        operation: core::marker::PhantomData,
    };
    Next::new(layers, &terminal).run(request).await
}

/// The innermost link of a chain: the registered backend, in the shape `Next` calls.
struct BackendTerminal<'a, O, B> {
    backend: &'a B,
    context: HandlerContext,
    operation: core::marker::PhantomData<fn() -> O>,
}

impl<O, B> Terminal<O> for BackendTerminal<'_, O, B>
where
    O: OperationCodec,
    B: Handler<O>,
{
    fn call(&self, request: Req<O>) -> BoxFuture<'_, rustfs_gateway_core::HandlerResult<O>> {
        Box::pin(self.backend.call_with_context(request, self.context.clone()))
    }
}

/// The registered operations, by name.
#[derive(Clone, Debug, Default)]
pub(crate) struct DispatchTable {
    entries: BTreeMap<&'static str, OperationDispatch>,
}

impl DispatchTable {
    /// Stores one erased operation; refuses duplicate names rather than overwriting.
    pub(crate) fn insert(&mut self, name: &'static str, dispatch: OperationDispatch) -> bool {
        if self.entries.contains_key(name) {
            return false;
        }
        self.entries.insert(name, dispatch);
        true
    }

    pub(crate) fn get(&self, name: &str) -> Option<&OperationDispatch> {
        self.entries.get(name)
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &'static str> {
        self.entries.keys().copied().collect::<Vec<_>>().into_iter()
    }

    pub(crate) fn floors(&self) -> impl Iterator<Item = &'static OperationFloor> + '_ {
        self.entries.values().map(OperationDispatch::floor)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use rustfs_gateway_core::{Predicate, RouteEntry, RouteSelector, TargetKind};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    fn entry(predicates: &'static [Predicate], path_shape: &'static str) -> RouteEntry {
        RouteEntry {
            precedence: 100,
            selector: RouteSelector::new(predicates),
            op_name: "vendor:Probe",
            path_shape,
        }
    }

    /// Positive — the selector is the source, so an entry that declares its target is read rather
    /// than guessed at.
    #[test]
    fn the_target_comes_from_the_selector() {
        static PREDICATES: &[Predicate] = &[Predicate::Target(TargetKind::Object)];
        assert_eq!(target_of(&entry(PREDICATES, "/")), TargetKind::Object);
    }

    /// Negative — an entry with no target predicate falls back to its path shape rather than
    /// defaulting to `Object`, which would make every service-level path decode a bucket label out
    /// of nothing.
    #[test]
    fn an_entry_without_a_target_predicate_falls_back_to_its_shape() {
        static NONE: &[Predicate] = &[];
        assert_eq!(target_of(&entry(NONE, "/")), TargetKind::Service);
        assert_eq!(target_of(&entry(NONE, "/{Bucket}")), TargetKind::Bucket);
        assert_eq!(target_of(&entry(NONE, "/{Bucket}/{Key+}")), TargetKind::Object);
    }

    /// Negative — a second registration under one name is refused, never an overwrite. An
    /// overwrite would let a later `register` call silently take over an operation.
    #[test]
    fn a_duplicate_name_is_refused_rather_than_overwritten() {
        let mut table = DispatchTable::default();
        let dispatch = OperationDispatch::of::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(NoBackend));
        assert!(table.insert("ListBuckets", dispatch.clone()));
        assert!(!table.insert("ListBuckets", dispatch));
        assert_eq!(table.len(), 1);
    }

    /// Negative — a name nobody registered is absent, which is what the service turns into a 501.
    #[test]
    fn an_unregistered_name_is_absent() {
        let table = DispatchTable::default();
        assert!(!table.contains("GetObject"));
        assert!(table.get("GetObject").is_none());
        assert_eq!(table.names().count(), 0);
    }

    /// Negative — with no layer registered the chain is never entered, so nothing on the hot path
    /// builds a continuation, a terminal or a second boxed future.
    ///
    /// This is a count of chain entries and not of allocations: a counting global allocator needs
    /// `unsafe impl GlobalAlloc` and the workspace forbids `unsafe`. What it proves is that the
    /// branch holding those allocations was not taken — break `layered` so that it always chooses
    /// the chain and this goes red, which is the mutation that says the assertion is worth having.
    #[tokio::test]
    async fn an_unlayered_operation_never_enters_the_chain() {
        let before = layered_invocations();
        let dispatch = OperationDispatch::layered::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(NoBackend), Vec::new());
        let _ = invoke_once(&dispatch).await;
        assert_eq!(layered_invocations(), before, "an unlayered operation entered the layer chain");
    }

    /// Positive — the erased dynamic path must preserve the handler context rather than silently
    /// falling back to the legacy one-argument call. The deadline owner cannot signal a context
    /// that disappears at registration-time erasure.
    #[tokio::test]
    async fn dynamic_dispatch_reaches_the_context_aware_handler_entry() {
        let observed = Arc::new(AtomicBool::new(false));
        let backend = Arc::new(ContextAwareBackend {
            observed: Arc::clone(&observed),
            behavior: ContextBehavior::ObserveCancellation,
        });
        let wire = service_wire();
        let meta = MetaView::of(&wire, TargetKind::Service).expect("a service-level view");

        let dispatch = OperationDispatch::of::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::clone(&backend));
        let invocation = invocation_once(&dispatch, &meta).expect("dispatchable");
        assert!(invocation.cancel(rustfs_gateway_core::HandlerCancellation::Deadline));
        let _ = invocation.await;
        assert!(observed.swap(false, Ordering::AcqRel), "the erased path discarded HandlerContext");

        let layer: Arc<dyn OpLayer<rustfs_gateway_types::dto::ListBuckets>> =
            Arc::new(crate::ext::op_layer(|request, next: Next<'_, rustfs_gateway_types::dto::ListBuckets>| {
                next.run(request)
            }));
        let dispatch = OperationDispatch::layered::<rustfs_gateway_types::dto::ListBuckets, _>(backend, vec![layer]);
        let invocation = invocation_once(&dispatch, &meta).expect("dispatchable");
        assert!(invocation.cancel(rustfs_gateway_core::HandlerCancellation::Deadline));
        let _ = invocation.await;
        assert!(observed.swap(false, Ordering::AcqRel), "the operation layer discarded HandlerContext");
    }

    /// Negative — a handler that cooperates with the deadline may finish cleanup, but its late
    /// success must never become the response.
    #[tokio::test]
    async fn handler_deadline_signals_cleanup_and_discards_the_late_result() {
        let cleaned = Arc::new(AtomicBool::new(false));
        let dispatch = OperationDispatch::of::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(ContextAwareBackend {
            observed: Arc::clone(&cleaned),
            behavior: ContextBehavior::Cleanup,
        }));
        let wire = service_wire();
        let meta = MetaView::of(&wire, TargetKind::Service).expect("a service-level view");
        let invocation = invocation_with_deadline(&dispatch, &meta, Duration::from_millis(20), Duration::from_millis(100))
            .expect("dispatchable");

        let result = tokio::time::timeout(Duration::from_secs(1), invocation)
            .await
            .expect("the handler deadline is bounded");
        let Err(DispatchInvokeError::Handler(error)) = result else {
            panic!("a success completed after the deadline");
        };
        assert_eq!(error.message(), "handler deadline exceeded after cleanup completed");
        assert!(cleaned.load(Ordering::Acquire), "the handler did not observe the deadline signal");
    }

    /// Negative — an uncooperative handler remains pending through the cleanup grace, then the
    /// invocation returns without waiting for the backend forever.
    #[tokio::test]
    async fn handler_deadline_bounds_an_uncooperative_handler() {
        let dispatch = OperationDispatch::of::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(ContextAwareBackend {
            observed: Arc::new(AtomicBool::new(false)),
            behavior: ContextBehavior::NeverCompletes,
        }));
        let wire = service_wire();
        let meta = MetaView::of(&wire, TargetKind::Service).expect("a service-level view");
        let invocation = invocation_with_deadline(&dispatch, &meta, Duration::from_millis(20), Duration::from_millis(40))
            .expect("dispatchable");

        let result = tokio::time::timeout(Duration::from_secs(1), invocation)
            .await
            .expect("deadline plus cleanup grace is bounded");
        let Err(DispatchInvokeError::Handler(error)) = result else {
            panic!("an uncooperative handler produced a response");
        };
        assert_eq!(error.message(), "handler deadline exceeded before cleanup completed");
    }

    #[test]
    fn choosing_the_layer_path_does_not_retain_an_extra_request() {
        use rustfs_gateway_types::dto::ListBuckets;

        fn frame<F: Future>(_: impl FnOnce(Req<ListBuckets>, HandlerContext) -> F) -> usize {
            size_of::<F>()
        }
        let registered = LayeredBackend {
            backend: Arc::new(NoBackend),
            layers: None,
            operation: core::marker::PhantomData,
        };
        let direct = frame(|req, ctx| registered.backend.call_with_context(req, ctx));
        let layered = frame(|req, ctx| run_layered(registered.backend.as_ref(), &[], req, ctx));
        let selected = frame(|req, ctx| registered.call_with_context(req, ctx));
        let larger = direct.max(layered);
        assert!(
            selected <= larger + size_of::<usize>(),
            "choosing between {direct} and {layered} bytes took {selected}"
        );
    }

    /// Adding the cancellation race should only cost its control state, not another typed call.
    #[test]
    fn deadline_dispatch_borrows_the_pinned_backend_call() {
        let dispatch = OperationDispatch::of::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(NoBackend));
        let wire = service_wire();
        let meta = MetaView::of(&wire, TargetKind::Service).expect("service view");
        let frame_bytes = |deadline| {
            let invocation =
                invocation_with_deadline(&dispatch, &meta, deadline, Duration::from_millis(100)).expect("dispatchable");
            size_of_val(invocation.inner.as_ref().get_ref())
        };
        let direct = frame_bytes(crate::NO_DEADLINE);
        let managed = frame_bytes(Duration::from_secs(1));
        assert!(managed <= direct + 512, "managed dispatch grew from {direct} to {managed} bytes");
        // A second slot for the request config pushed this small operation over both budgets.
        assert!(direct <= 768, "direct dispatch took {direct} bytes");
        assert!(managed <= 1024, "managed dispatch took {managed} bytes");
    }

    /// Positive — a handler that completes before its class deadline keeps its ordinary response.
    #[tokio::test]
    async fn handler_result_before_deadline_is_preserved() {
        let dispatch = OperationDispatch::of::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(ContextAwareBackend {
            observed: Arc::new(AtomicBool::new(false)),
            behavior: ContextBehavior::Immediate,
        }));
        let wire = service_wire();
        let meta = MetaView::of(&wire, TargetKind::Service).expect("a service-level view");
        let invocation = invocation_with_deadline(&dispatch, &meta, Duration::from_millis(100), Duration::from_millis(20))
            .expect("dispatchable");

        let result = invocation.await;
        assert!(matches!(result, Ok(StaticDispatchOutcome::Settled(encoded)) if encoded.status == http::StatusCode::OK));
    }

    /// Positive — the other direction. One registered layer does enter the chain, so the counter
    /// above is a measurement of the branch rather than of a code path nothing ever reaches.
    #[tokio::test]
    async fn a_layered_operation_enters_the_chain_exactly_once() {
        let layer: Arc<dyn OpLayer<rustfs_gateway_types::dto::ListBuckets>> =
            Arc::new(crate::ext::op_layer(|request, next: Next<'_, rustfs_gateway_types::dto::ListBuckets>| {
                next.run(request)
            }));
        let dispatch = OperationDispatch::layered::<rustfs_gateway_types::dto::ListBuckets, _>(Arc::new(NoBackend), vec![layer]);
        let before = layered_invocations();
        let _ = invoke_once(&dispatch).await;
        assert_eq!(layered_invocations(), before + 1);
    }

    fn service_wire() -> rustfs_gateway_http::WireRequest<Bytes> {
        let req = http::Request::builder()
            .uri("/")
            .header("host", "s3.example.com")
            .body(Bytes::new())
            .expect("valid");
        rustfs_gateway_http::WireRequest::accept(req, &rustfs_gateway_http::Limits::default()).expect("acceptable")
    }

    async fn invoke_once(dispatch: &OperationDispatch) -> Result<StaticDispatchOutcome, DispatchInvokeError> {
        let wire = service_wire();
        let meta = MetaView::of(&wire, TargetKind::Service).expect("service view");
        invocation_once(dispatch, &meta).map_err(DispatchInvokeError::Handler)?.await
    }

    fn invocation_once<'a>(dispatch: &OperationDispatch, meta: &'a MetaView<'a>) -> Result<Invocation<'a>, HandlerError> {
        invocation_with_config(dispatch, meta, crate::ServiceConfig::new(1))
    }

    fn invocation_with_deadline<'a>(
        dispatch: &OperationDispatch,
        meta: &'a MetaView<'a>,
        deadline: Duration,
        grace: Duration,
    ) -> Result<Invocation<'a>, HandlerError> {
        let d = crate::HandlerDeadlineConfig::new(deadline, deadline)
            .expect("nz")
            .try_with_cleanup_grace(grace)
            .expect("nz");
        invocation_with_config(dispatch, meta, crate::ServiceConfig::new(1).with_handler_deadlines(d))
    }

    fn invocation_with_config<'a>(
        dispatch: &OperationDispatch,
        meta: &'a MetaView<'a>,
        config: crate::ServiceConfig,
    ) -> Result<Invocation<'a>, HandlerError> {
        let decoded = dispatch.decode(meta, RequestBody::Buffered(Bytes::new())).expect("decode");
        let resources = dispatch.resources(&decoded).expect("resources");
        let authorized = dispatch
            .authorize(decoded, &vec![Decision::Allow; resources.len()])
            .expect("authz");
        let snapshot = Arc::new(config);
        let cfg = RequestConfig::enter(Arc::clone(&snapshot))
            .wire()
            .targeted()
            .routed()
            .governed(crate::Lease::admit())
            .meta_auth()
            .route_authorized()
            .guarded(crate::request_config::sse_proof_for_test())
            .decoded()
            .authorized();
        let invocation = dispatch.invoke_and_encode(authorized, cfg, RequestContextView::detached("ListBuckets"), meta, false)?;
        assert!(
            Arc::strong_count(&snapshot) > 1,
            "dispatch released the request snapshot before polling the handler"
        );
        Ok(invocation)
    }

    struct NoBackend;

    struct ContextAwareBackend {
        observed: Arc<AtomicBool>,
        behavior: ContextBehavior,
    }

    enum ContextBehavior {
        ObserveCancellation,
        Cleanup,
        NeverCompletes,
        Immediate,
    }

    impl Handler<rustfs_gateway_types::dto::ListBuckets> for ContextAwareBackend {
        async fn call(
            &self,
            _request: Req<rustfs_gateway_types::dto::ListBuckets>,
        ) -> rustfs_gateway_core::HandlerResult<rustfs_gateway_types::dto::ListBuckets> {
            Err(HandlerError::internal_error("the legacy handler entry was used"))
        }

        async fn call_with_context(
            &self,
            _request: Req<rustfs_gateway_types::dto::ListBuckets>,
            context: rustfs_gateway_core::HandlerContext,
        ) -> rustfs_gateway_core::HandlerResult<rustfs_gateway_types::dto::ListBuckets> {
            match &self.behavior {
                ContextBehavior::NeverCompletes => return std::future::pending().await,
                ContextBehavior::Immediate => return Ok(Resp::new(Default::default())),
                ContextBehavior::ObserveCancellation | ContextBehavior::Cleanup => {
                    assert_eq!(context.cancelled().await, rustfs_gateway_core::HandlerCancellation::Deadline);
                }
            }
            self.observed.store(true, Ordering::Release);
            match self.behavior {
                ContextBehavior::ObserveCancellation => {
                    Err(HandlerError::not_implemented("the context-aware handler entry was used"))
                }
                ContextBehavior::Cleanup => Ok(Resp::new(Default::default())),
                ContextBehavior::NeverCompletes | ContextBehavior::Immediate => {
                    Err(HandlerError::internal_error("the context-aware test backend used the wrong behavior"))
                }
            }
        }
    }

    impl Handler<rustfs_gateway_types::dto::ListBuckets> for NoBackend {
        async fn call(
            &self,
            _request: Req<rustfs_gateway_types::dto::ListBuckets>,
        ) -> rustfs_gateway_core::HandlerResult<rustfs_gateway_types::dto::ListBuckets> {
            Err(HandlerError::not_implemented("this backend answers nothing"))
        }

        async fn call_with_context(
            &self,
            _request: Req<rustfs_gateway_types::dto::ListBuckets>,
            _context: rustfs_gateway_core::HandlerContext,
        ) -> rustfs_gateway_core::HandlerResult<rustfs_gateway_types::dto::ListBuckets> {
            Err(HandlerError::not_implemented("this backend answers nothing"))
        }
    }
}
