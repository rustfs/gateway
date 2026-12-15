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

//! Operation selection behind the common request pipeline.
//!
//! Responsible for: adapting either the existing erased table or a type-level operation set to
//! the one internal dispatch interface consumed by `service`.
//! NOT responsible for: routing, authorization policy, body gates or response rendering.
//! Upstream: `dispatch` and `monomorphic`. Downstream: `service`.

use core::future::Future;
use std::sync::Arc;

use futures_util::future::Either;
use rustfs_gateway_core::{
    AuthRequirement, BoxFuture, Decision, MetaView, OwnedResource, RequestBody, RequestBodyMode, StaticDispatchError,
    StaticDispatchOutcome,
};

use crate::dispatch::{DispatchTable, OperationDispatch};
use crate::monomorphic::sealed::Set as StaticSet;
use crate::render::S3Error;
use crate::request_config::{Authorized, RequestConfig};
use crate::request_deadline::{BodyMonitoredOutcome, dropped_body_answer, handler_with_body_monitor, response_kind_of};

pub(crate) trait OperationMode {
    type Entry: Send;

    fn entry(&self, operation: &str) -> Option<Self::Entry>;

    fn floor(entry: &Self::Entry) -> &'static rustfs_gateway_sig::OperationFloor;

    fn auth(entry: &Self::Entry) -> Option<AuthRequirement>;

    fn extra_permissions(entry: &Self::Entry) -> &'static [rustfs_gateway_core::ExtraPermission];

    fn request_body_mode(entry: &Self::Entry) -> RequestBodyMode;

    fn defers_post_object_success_check(_entry: &Self::Entry) -> bool {
        false
    }

    #[cfg(feature = "external-payload")]
    fn supports_external_payload(_entry: &Self::Entry) -> bool {
        false
    }

    fn try_dynamic_entry(&self, entry: Self::Entry) -> Result<&OperationDispatch, Self::Entry> {
        Err(entry)
    }

    fn dispatch<'a, S, T, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
        &'a self,
        _entry: Self::Entry,
        operation: &'a str,
        meta: &'a MetaView<'a>,
        authorize_route: Route,
        read_body: Read,
        authorize_input: Input,
    ) -> BoxFuture<'a, Result<StaticDispatchOutcome, StaticDispatchError<E>>>
    where
        S: Send + 'a,
        T: Send + 'a,
        E: From<S3Error> + Send + 'a,
        Route: FnOnce() -> RouteFuture + Send + 'a,
        RouteFuture: Future<Output = Result<S, E>> + Send + 'a,
        Read: FnOnce(S) -> ReadFuture + Send + 'a,
        ReadFuture: Future<Output = Result<(T, RequestBody), E>> + Send + 'a,
        Input: FnOnce(T, Vec<OwnedResource>) -> InputFuture + Send + 'a,
        InputFuture: Future<
                Output = Result<
                    (
                        Vec<Decision>,
                        RequestConfig<Authorized>,
                        rustfs_gateway_core::SseEnforced,
                        rustfs_gateway_core::RequestContextView,
                    ),
                    E,
                >,
            > + Send
            + 'a;
}

pub(crate) struct DynamicMode<'a> {
    pub(crate) dispatch: &'a DispatchTable,
}

impl<'table> OperationMode for DynamicMode<'table> {
    #[cfg(feature = "external-payload")]
    fn supports_external_payload(entry: &Self::Entry) -> bool {
        entry.supports_external_payload()
    }

    // The request keeps its dispatch table alive through response encoding.
    type Entry = &'table OperationDispatch;

    fn try_dynamic_entry(&self, entry: Self::Entry) -> Result<&OperationDispatch, Self::Entry> {
        Ok(entry)
    }

    fn entry(&self, operation: &str) -> Option<Self::Entry> {
        self.dispatch.get(operation)
    }

    fn floor(entry: &Self::Entry) -> &'static rustfs_gateway_sig::OperationFloor {
        entry.floor()
    }

    fn auth(entry: &Self::Entry) -> Option<AuthRequirement> {
        entry.auth()
    }

    fn extra_permissions(entry: &Self::Entry) -> &'static [rustfs_gateway_core::ExtraPermission] {
        entry.extra_permissions()
    }

    fn request_body_mode(entry: &Self::Entry) -> RequestBodyMode {
        entry.request_body_mode()
    }

    fn defers_post_object_success_check(entry: &Self::Entry) -> bool {
        entry.defers_post_object_success_check()
    }

    fn dispatch<'a, S, T, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
        &'a self,
        entry: Self::Entry,
        _operation: &'a str,
        meta: &'a MetaView<'a>,
        authorize_route: Route,
        read_body: Read,
        authorize_input_callback: Input,
    ) -> BoxFuture<'a, Result<StaticDispatchOutcome, StaticDispatchError<E>>>
    where
        S: Send + 'a,
        T: Send + 'a,
        E: From<S3Error> + Send + 'a,
        Route: FnOnce() -> RouteFuture + Send + 'a,
        RouteFuture: Future<Output = Result<S, E>> + Send + 'a,
        Read: FnOnce(S) -> ReadFuture + Send + 'a,
        ReadFuture: Future<Output = Result<(T, RequestBody), E>> + Send + 'a,
        Input: FnOnce(T, Vec<OwnedResource>) -> InputFuture + Send + 'a,
        InputFuture: Future<
                Output = Result<
                    (
                        Vec<Decision>,
                        RequestConfig<Authorized>,
                        rustfs_gateway_core::SseEnforced,
                        rustfs_gateway_core::RequestContextView,
                    ),
                    E,
                >,
            > + Send
            + 'a,
    {
        Box::pin(dispatch_dynamic(entry, meta, authorize_route, read_body, authorize_input_callback))
    }
}

/// Runs the dynamic-dispatch operation pipeline without boxing the outer pipeline future.
pub(crate) async fn dispatch_dynamic<S, T, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
    entry: &OperationDispatch,
    meta: &MetaView<'_>,
    authorize_route: Route,
    read_body: Read,
    authorize_input_callback: Input,
) -> Result<StaticDispatchOutcome, StaticDispatchError<E>>
where
    E: From<S3Error>,
    Route: FnOnce() -> RouteFuture,
    RouteFuture: Future<Output = Result<S, E>>,
    Read: FnOnce(S) -> ReadFuture,
    ReadFuture: Future<Output = Result<(T, RequestBody), E>>,
    Input: FnOnce(T, Vec<OwnedResource>) -> InputFuture,
    InputFuture: Future<
        Output = Result<
            (
                Vec<Decision>,
                RequestConfig<Authorized>,
                rustfs_gateway_core::SseEnforced,
                rustfs_gateway_core::RequestContextView,
            ),
            E,
        >,
    >,
{
    let route_state = authorize_route().await.map_err(StaticDispatchError::Route)?;
    let (body_state, body) = read_body(route_state).await.map_err(StaticDispatchError::Body)?;
    let decoded = entry.decode(meta, body).map_err(StaticDispatchError::Codec)?;
    let resources = entry.resources(&decoded).map_err(StaticDispatchError::Codec)?;
    let (decisions, mut request_config, _sse, request_context) = authorize_input_callback(body_state, resources)
        .await
        .map_err(StaticDispatchError::Input)?;
    let authorized = entry.authorize(decoded, &decisions).map_err(StaticDispatchError::Denied)?;
    #[cfg(feature = "external-payload")]
    if let Some(query) =
        crate::external_payload::dispatch_control(&request_context, &request_config, entry.control_deadline_class())
    {
        let response = query.await;
        drop(authorized);
        return response
            .map(StaticDispatchOutcome::Settled)
            .map_err(StaticDispatchError::Handler);
    }
    let hide_missing_object = request_config.hide_missing_object();
    let body_monitor = request_config.take_body_monitor();
    let cleanup_grace = request_config.config().handler_cleanup_grace();
    let has_body_monitor = body_monitor.is_some();
    let invocation = entry
        .invoke_and_encode(authorized, request_config, request_context, meta, has_body_monitor)
        .map_err(StaticDispatchError::Handler)?;
    let body_cancellation = invocation.cancellation_source();
    let hide = |error: rustfs_gateway_core::HandlerError| {
        if hide_missing_object {
            error.hide_missing_object()
        } else {
            error
        }
    };
    let answer = match handler_with_body_monitor(invocation, body_cancellation, cleanup_grace, body_monitor).await {
        BodyMonitoredOutcome::Completed(answer) => answer,
        BodyMonitoredOutcome::Dropped {
            output,
            body_unfinished,
            partially_read,
        } => {
            let handler_result = match output {
                Ok(_) | Err(crate::dispatch::DispatchInvokeError::Codec(_)) => Ok(()),
                Err(crate::dispatch::DispatchInvokeError::Handler(error)) => Err(hide(error)),
            };
            let settled = dropped_body_answer(handler_result, response_kind_of(meta.method()), body_unfinished, partially_read);
            return Err(StaticDispatchError::Body(E::from(settled)));
        }
        BodyMonitoredOutcome::Incomplete {
            output: Err(crate::dispatch::DispatchInvokeError::Handler(refusal)),
            error,
        } if refusal.code() == &rustfs_gateway_types::ErrorCode::SERVICE_UNAVAILABLE => {
            let settled =
                dropped_body_answer::<()>(Err(hide(refusal)), response_kind_of(meta.method()), error.body_unfinished, true);
            return Err(StaticDispatchError::Body(E::from(settled)));
        }
        BodyMonitoredOutcome::Incomplete { error, .. } | BodyMonitoredOutcome::Failed(error) => {
            return Err(StaticDispatchError::Body(E::from(error)));
        }
    };
    answer.map_err(|error| match error {
        crate::dispatch::DispatchInvokeError::Handler(error) => StaticDispatchError::Handler(hide(error)),
        crate::dispatch::DispatchInvokeError::Codec(error) => StaticDispatchError::Codec(error),
    })
}

/// Runs one operation mode inside the service panic boundary, avoiding an outer `Box::pin` on
/// dynamic dispatch while keeping monomorphic dispatch on its boxed `StaticSet` entry.
pub(crate) fn execute_mode<'a, M, S, T, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
    mode: &'a M,
    op: M::Entry,
    operation: &'a str,
    meta: &'a MetaView<'a>,
    authorize_route: Route,
    read_body: Read,
    authorize_input: Input,
) -> impl Future<Output = Result<Result<StaticDispatchOutcome, StaticDispatchError<E>>, ()>>
where
    M: OperationMode,
    S: Send + 'a,
    T: Send + 'a,
    E: From<S3Error> + Send + 'a,
    Route: FnOnce() -> RouteFuture + Send + 'a,
    RouteFuture: Future<Output = Result<S, E>> + Send + 'a,
    Read: FnOnce(S) -> ReadFuture + Send + 'a,
    ReadFuture: Future<Output = Result<(T, RequestBody), E>> + Send + 'a,
    Input: FnOnce(T, Vec<OwnedResource>) -> InputFuture + Send + 'a,
    InputFuture: Future<
            Output = Result<
                (
                    Vec<Decision>,
                    RequestConfig<Authorized>,
                    rustfs_gateway_core::SseEnforced,
                    rustfs_gateway_core::RequestContextView,
                ),
                E,
            >,
        > + Send
        + 'a,
{
    match mode.try_dynamic_entry(op) {
        Ok(dynamic_op) => Either::Left(crate::panic_boundary::catch_future(|| {
            dispatch_dynamic(dynamic_op, meta, authorize_route, read_body, authorize_input)
        })),
        Err(op) => Either::Right(crate::panic_boundary::catch_future(|| {
            mode.dispatch(op, operation, meta, authorize_route, read_body, authorize_input)
        })),
    }
}

pub(crate) struct MonomorphicMode<H, Operations> {
    pub(crate) backend: Arc<H>,
    pub(crate) operations: core::marker::PhantomData<fn() -> Operations>,
}

pub(crate) struct MonomorphicEntry {
    floor: &'static rustfs_gateway_sig::OperationFloor,
    auth: Option<AuthRequirement>,
    extra_permissions: &'static [rustfs_gateway_core::ExtraPermission],
    request_body: RequestBodyMode,
}

impl<H, Operations> OperationMode for MonomorphicMode<H, Operations>
where
    H: Send + Sync + 'static,
    Operations: StaticSet<H>,
{
    type Entry = MonomorphicEntry;

    fn entry(&self, operation: &str) -> Option<Self::Entry> {
        Some(MonomorphicEntry {
            floor: Operations::floor(operation)?,
            auth: Operations::auth(operation)?,
            extra_permissions: Operations::extra_permissions(operation)?,
            request_body: Operations::request_body_mode(operation)?,
        })
    }

    fn floor(entry: &Self::Entry) -> &'static rustfs_gateway_sig::OperationFloor {
        entry.floor
    }

    fn auth(entry: &Self::Entry) -> Option<AuthRequirement> {
        entry.auth
    }

    fn extra_permissions(entry: &Self::Entry) -> &'static [rustfs_gateway_core::ExtraPermission] {
        entry.extra_permissions
    }

    fn request_body_mode(entry: &Self::Entry) -> RequestBodyMode {
        entry.request_body
    }

    fn dispatch<'a, S, T, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
        &'a self,
        _entry: Self::Entry,
        operation: &'a str,
        meta: &'a MetaView<'a>,
        authorize_route: Route,
        read_body: Read,
        authorize_input: Input,
    ) -> BoxFuture<'a, Result<StaticDispatchOutcome, StaticDispatchError<E>>>
    where
        S: Send + 'a,
        T: Send + 'a,
        E: From<S3Error> + Send + 'a,
        Route: FnOnce() -> RouteFuture + Send + 'a,
        RouteFuture: Future<Output = Result<S, E>> + Send + 'a,
        Read: FnOnce(S) -> ReadFuture + Send + 'a,
        ReadFuture: Future<Output = Result<(T, RequestBody), E>> + Send + 'a,
        Input: FnOnce(T, Vec<OwnedResource>) -> InputFuture + Send + 'a,
        InputFuture: Future<
                Output = Result<
                    (
                        Vec<Decision>,
                        RequestConfig<Authorized>,
                        rustfs_gateway_core::SseEnforced,
                        rustfs_gateway_core::RequestContextView,
                    ),
                    E,
                >,
            > + Send
            + 'a,
    {
        Operations::dispatch(operation, meta, Arc::clone(&self.backend), authorize_route, read_body, authorize_input)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use rustfs_gateway_core::{StaticDispatchError, TargetKind};
    use rustfs_gateway_http::{Limits, WireRequest};

    use super::*;

    type Operations = crate::OperationSetNode<crate::dto::ListBuckets, crate::OperationSetEnd>;

    fn meta() -> MetaView<'static> {
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri("/")
            .header("host", "s3.example.com")
            .body(Bytes::new())
            .expect("a valid request");
        let wire = Box::leak(Box::new(WireRequest::accept(request, &Limits::default()).expect("an accepted request")));
        MetaView::of(wire, TargetKind::Service).expect("service metadata")
    }

    #[test]
    fn dynamic_dispatch_carries_one_pointer_to_the_registered_operation() {
        let mut dispatch = DispatchTable::default();
        let registered = OperationDispatch::of::<crate::dto::ListBuckets, _>(Arc::new(crate::tests::NoBackend));
        assert!(dispatch.insert("ListBuckets", registered));
        let mode = DynamicMode { dispatch: &dispatch };
        let entry = mode.entry("ListBuckets").expect("registered operation");
        let registered = dispatch.get("ListBuckets").expect("dispatch slot");
        assert!(core::ptr::eq(entry, registered));
        assert!(mode.entry("GetObject").is_none());
    }

    /// a-asm-0007. Even if an internal cache hands dispatch metadata selected for ListBuckets to
    /// a different routed identity, the facade refuses before route, body or input callbacks.
    #[tokio::test]
    async fn selected_entry_and_runtime_route_mismatch_is_fail_closed() {
        let mode = MonomorphicMode::<_, Operations> {
            backend: Arc::new(crate::tests::NoBackend),
            operations: core::marker::PhantomData,
        };
        let selected = mode.entry("ListBuckets").expect("the selected static entry");
        let callbacks = Arc::new(AtomicUsize::new(0));
        let route_callbacks = Arc::clone(&callbacks);
        let body_callbacks = Arc::clone(&callbacks);
        let input_callbacks = Arc::clone(&callbacks);

        let result = mode
            .dispatch(
                selected,
                "GetObject",
                &meta(),
                move || {
                    route_callbacks.fetch_add(1, Ordering::SeqCst);
                    async { Ok::<_, S3Error>(()) }
                },
                move |()| {
                    body_callbacks.fetch_add(1, Ordering::SeqCst);
                    async { Ok::<_, S3Error>(((), RequestBody::None)) }
                },
                move |(), _| {
                    input_callbacks.fetch_add(1, Ordering::SeqCst);
                    async {
                        let sse = crate::request_config::sse_proof_for_test();
                        let config = RequestConfig::enter(Arc::new(crate::ServiceConfig::new(1)))
                            .wire()
                            .targeted()
                            .routed()
                            .governed(crate::Lease::admit())
                            .meta_auth()
                            .route_authorized()
                            .guarded(sse.clone())
                            .decoded()
                            .authorized();
                        let context = rustfs_gateway_core::RequestContextView::detached("ListBuckets");
                        Ok::<_, S3Error>((Vec::new(), config, sse, context))
                    }
                },
            )
            .await;

        assert!(matches!(result, Err(StaticDispatchError::OperationMismatch { .. })));
        assert_eq!(callbacks.load(Ordering::SeqCst), 0, "a callback ran before identity refusal");
    }
}
