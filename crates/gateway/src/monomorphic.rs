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

//! The concrete-backend service and its explicit type-level operation set.
//!
//! Responsible for: selecting one operation type without stored codec or handler callbacks.
//! NOT responsible for: any protocol stage; [`rustfs_gateway_core::StaticOperation`] owns their
//! fixed order and [`crate::S3Service`] owns the surrounding request pipeline.
//! Upstream: [`crate::ServiceBuilder`]. Downstream: deployments choosing static dispatch.

use core::marker::PhantomData;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response};
use rustfs_gateway_stream::Body;

use crate::S3Service;

/// The end of a monomorphic operation list.
#[derive(Clone, Copy, Debug, Default)]
pub struct OperationSetEnd;

/// One operation followed by the rest of a monomorphic operation list.
#[derive(Clone, Copy, Debug, Default)]
pub struct OperationSetNode<O, Tail>(PhantomData<fn() -> (O, Tail)>);

/// A sealed type-level set whose every operation is handled by one concrete backend type.
pub trait MonomorphicOperationSet<H>: sealed::Set<H> {}

impl<H, T> MonomorphicOperationSet<H> for T where T: sealed::Set<H> {}

/// An assembled service whose operation codec and handler selection are statically dispatched.
pub struct MonomorphicService<H, Operations> {
    pub(crate) service: S3Service,
    pub(crate) backend: Arc<H>,
    pub(crate) operations: PhantomData<fn() -> Operations>,
}

impl<H, Operations> Clone for MonomorphicService<H, Operations> {
    fn clone(&self) -> Self {
        Self {
            service: self.service.clone(),
            backend: Arc::clone(&self.backend),
            operations: PhantomData,
        }
    }
}

impl<H, Operations> core::fmt::Debug for MonomorphicService<H, Operations> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MonomorphicService")
            .field("operations", &self.service.operations().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl<H, Operations> MonomorphicService<H, Operations>
where
    H: Send + Sync + 'static,
    Operations: MonomorphicOperationSet<H>,
{
    /// Answers one request through the sealed static operation entry.
    pub async fn call<B>(&self, request: Request<B>) -> Response<Body>
    where
        B: http_body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        self.service
            .call_monomorphic::<B, H, Operations>(request, Arc::clone(&self.backend))
            .await
    }

    /// Answers one request whose body is already in memory.
    pub async fn call_bytes(&self, request: Request<Bytes>) -> Response<Body> {
        let (parts, body) = request.into_parts();
        self.call(Request::from_parts(parts, http_body_util::Full::new(body))).await
    }

    /// Receives an external exchange using the same explicit refusal as the dynamic facade.
    ///
    /// External wire registration is not connected in this revision; the exchange is never
    /// prepared, and the existing monomorphic pipeline refuses it before invoking a handler.
    #[cfg(feature = "external-payload")]
    pub async fn call_with_external_payload<B>(
        &self,
        mut request: Request<B>,
        exchange: crate::external_payload::ExternalPayloadExchange,
    ) -> Response<Body>
    where
        B: http_body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        drop(exchange);
        request.extensions_mut().insert(crate::external_marker::ExternalEntry);
        self.call(request).await
    }

    /// The operations this service answers, sorted.
    pub fn operations(&self) -> impl Iterator<Item = &'static str> {
        self.service.operations()
    }
}

pub(crate) mod sealed {
    use core::future::Future;
    use std::time::Duration;

    use rustfs_gateway_core::{
        AuthRequirement, BoxFuture, Decision, Handler, HandlerCancellationSource, HandlerError, MetaView, OperationCodec,
        OwnedResource, RequestBody, RequestBodyMode, StaticDispatchError, StaticDispatchOutcome, StaticOperation,
    };
    use rustfs_gateway_sig::OperationFloor;

    use super::*;
    use crate::render::S3Error;
    use crate::request_config::{Authorized, RequestConfig};
    use crate::request_deadline::{
        BodyMonitoredOutcome, HandlerCancellationOutcome, commit_with_progress_deadline, dropped_body_answer,
        handler_with_body_monitor, handler_with_request_cancellation, response_kind_of,
    };

    pub trait HandlerDeadlinePolicy: Send {
        fn handler_deadline(&self, class: rustfs_gateway_core::HandlerDeadlineClass) -> Duration;

        fn handler_cleanup_grace(&self) -> Duration;

        fn commit_progress_deadline(&self) -> Duration;

        fn record_handler_deadline(&self, cleanup_completed: bool);

        fn request_cancellation(&self) -> Option<tokio::sync::watch::Receiver<bool>>;

        fn take_body_monitor(&mut self) -> Option<crate::request_body::BodyMonitor>;

        fn hide_missing_object(&self) -> bool;
    }

    impl HandlerDeadlinePolicy for RequestConfig<Authorized> {
        fn handler_deadline(&self, class: rustfs_gateway_core::HandlerDeadlineClass) -> Duration {
            self.config().handler_deadline(class)
        }

        fn handler_cleanup_grace(&self) -> Duration {
            self.config().handler_cleanup_grace()
        }

        fn commit_progress_deadline(&self) -> Duration {
            self.config().commit_progress_deadline()
        }

        fn record_handler_deadline(&self, cleanup_completed: bool) {
            RequestConfig::record_handler_deadline(self, cleanup_completed);
        }

        fn request_cancellation(&self) -> Option<tokio::sync::watch::Receiver<bool>> {
            RequestConfig::request_cancellation(self)
        }

        fn take_body_monitor(&mut self) -> Option<crate::request_body::BodyMonitor> {
            RequestConfig::take_body_monitor(self)
        }

        fn hide_missing_object(&self) -> bool {
            RequestConfig::hide_missing_object(self)
        }
    }

    pub trait Set<H>: Send + Sync + 'static {
        fn names(output: &mut Vec<&'static str>);

        fn floor(operation: &str) -> Option<&'static OperationFloor>;

        fn auth(operation: &str) -> Option<Option<AuthRequirement>>;

        fn extra_permissions(operation: &str) -> Option<&'static [rustfs_gateway_core::ExtraPermission]>;

        fn request_body_mode(operation: &str) -> Option<RequestBodyMode>;

        fn dispatch<'a, S, T, G, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
            operation: &'a str,
            meta: &'a MetaView<'a>,
            backend: Arc<H>,
            authorize_route: Route,
            read_body: Read,
            authorize_input: Input,
        ) -> BoxFuture<'a, Result<StaticDispatchOutcome, StaticDispatchError<E>>>
        where
            S: Send + 'a,
            T: Send + 'a,
            G: HandlerDeadlinePolicy + Send + 'a,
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
                            G,
                            rustfs_gateway_core::SseEnforced,
                            rustfs_gateway_core::RequestContextView,
                        ),
                        E,
                    >,
                > + Send
                + 'a;
    }

    impl<H> Set<H> for OperationSetEnd
    where
        H: Send + Sync + 'static,
    {
        fn names(_output: &mut Vec<&'static str>) {}

        fn floor(_operation: &str) -> Option<&'static OperationFloor> {
            None
        }

        fn auth(_operation: &str) -> Option<Option<AuthRequirement>> {
            None
        }

        fn extra_permissions(_operation: &str) -> Option<&'static [rustfs_gateway_core::ExtraPermission]> {
            None
        }

        fn request_body_mode(_operation: &str) -> Option<RequestBodyMode> {
            None
        }

        fn dispatch<'a, S, T, G, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
            operation: &'a str,
            _meta: &'a MetaView<'a>,
            _backend: Arc<H>,
            _authorize_route: Route,
            _read_body: Read,
            _authorize_input: Input,
        ) -> BoxFuture<'a, Result<StaticDispatchOutcome, StaticDispatchError<E>>>
        where
            S: Send + 'a,
            T: Send + 'a,
            G: HandlerDeadlinePolicy + Send + 'a,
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
                            G,
                            rustfs_gateway_core::SseEnforced,
                            rustfs_gateway_core::RequestContextView,
                        ),
                        E,
                    >,
                > + Send
                + 'a,
        {
            Box::pin(async move {
                Err(StaticDispatchError::OperationMismatch {
                    routed: operation.to_owned(),
                    expected: "<operation-set-end>",
                })
            })
        }
    }

    impl<H, O, Tail> Set<H> for OperationSetNode<O, Tail>
    where
        H: Handler<O>,
        O: OperationCodec,
        Tail: Set<H>,
    {
        fn names(output: &mut Vec<&'static str>) {
            output.push(O::NAME);
            Tail::names(output);
        }

        fn floor(operation: &str) -> Option<&'static OperationFloor> {
            if operation == O::NAME {
                Some(O::floor())
            } else {
                Tail::floor(operation)
            }
        }

        fn auth(operation: &str) -> Option<Option<AuthRequirement>> {
            if operation == O::NAME {
                Some(O::spec().auth)
            } else {
                Tail::auth(operation)
            }
        }

        fn extra_permissions(operation: &str) -> Option<&'static [rustfs_gateway_core::ExtraPermission]> {
            if operation == O::NAME {
                Some(O::spec().extra_permission_set())
            } else {
                Tail::extra_permissions(operation)
            }
        }

        fn request_body_mode(operation: &str) -> Option<RequestBodyMode> {
            if operation == O::NAME {
                Some(O::REQUEST_BODY)
            } else {
                Tail::request_body_mode(operation)
            }
        }

        fn dispatch<'a, S, T, G, E, Route, RouteFuture, Read, ReadFuture, Input, InputFuture>(
            operation: &'a str,
            meta: &'a MetaView<'a>,
            backend: Arc<H>,
            authorize_route: Route,
            read_body: Read,
            authorize_input: Input,
        ) -> BoxFuture<'a, Result<StaticDispatchOutcome, StaticDispatchError<E>>>
        where
            S: Send + 'a,
            T: Send + 'a,
            G: HandlerDeadlinePolicy + Send + 'a,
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
                            G,
                            rustfs_gateway_core::SseEnforced,
                            rustfs_gateway_core::RequestContextView,
                        ),
                        E,
                    >,
                > + Send
                + 'a,
        {
            if operation == O::NAME {
                let response_kind = response_kind_of(meta.method());
                Box::pin(StaticOperation::<O>::dispatch_with_handler(
                    operation,
                    meta,
                    backend,
                    authorize_route,
                    read_body,
                    authorize_input,
                    move |backend, request, mut request_config| async move {
                        let Some(deadline_class) = O::spec().deadline_class() else {
                            return Err(StaticDispatchError::Handler(HandlerError::internal_error(
                                "handler deadline class is missing",
                            )));
                        };
                        let deadline = request_config.handler_deadline(deadline_class);
                        let cleanup_grace = request_config.handler_cleanup_grace();
                        let commit_progress = request_config.commit_progress_deadline();
                        let hide_missing_object = request_config.hide_missing_object();
                        let request_cancellation = request_config.request_cancellation();
                        let body_monitor = request_config.take_body_monitor();
                        let (deadline_cancellation, context) = HandlerCancellationSource::pair();
                        let call: BoxFuture<'static, _> =
                            Box::pin(async move { backend.call_with_context(request, context).await });
                        let body_cancellation = deadline_cancellation.clone();
                        let managed: BoxFuture<'static, _> = Box::pin(async move {
                            handler_with_request_cancellation(
                                call,
                                deadline_cancellation,
                                deadline,
                                cleanup_grace,
                                request_cancellation,
                            )
                            .await
                        });
                        let (managed, dropped) =
                            match handler_with_body_monitor(managed, body_cancellation, cleanup_grace, body_monitor).await {
                                BodyMonitoredOutcome::Completed(outcome) => (outcome, None),
                                BodyMonitoredOutcome::Dropped {
                                    output,
                                    body_unfinished,
                                    partially_read,
                                } => (output, Some((body_unfinished, partially_read))),
                                BodyMonitoredOutcome::Incomplete {
                                    output: HandlerCancellationOutcome::Completed(Err(refusal)),
                                    error,
                                } if refusal.code() == &rustfs_gateway_types::ErrorCode::SERVICE_UNAVAILABLE => {
                                    let settled = dropped_body_answer::<()>(
                                        Err(refusal),
                                        response_kind,
                                        error.body_unfinished,
                                        false,
                                    );
                                    return Err(StaticDispatchError::Body(E::from(settled)));
                                }
                                BodyMonitoredOutcome::Incomplete { error, .. } => {
                                    return Err(StaticDispatchError::Body(E::from(error)));
                                }
                                BodyMonitoredOutcome::Failed(error) => {
                                    return Err(StaticDispatchError::Body(E::from(error)));
                                }
                            };
                        let response = match managed {
                            HandlerCancellationOutcome::Completed(response) => response,
                            HandlerCancellationOutcome::Expired { cleanup_completed: true } => {
                                request_config.record_handler_deadline(true);
                                Err(HandlerError::internal_error("handler deadline exceeded after cleanup completed"))
                            }
                            HandlerCancellationOutcome::Expired {
                                cleanup_completed: false,
                            } => {
                                request_config.record_handler_deadline(false);
                                Err(HandlerError::internal_error("handler deadline exceeded before cleanup completed"))
                            }
                            HandlerCancellationOutcome::RequestAborted { cleanup_completed } => {
                                let message = if cleanup_completed {
                                    "request ended after handler cleanup completed"
                                } else {
                                    "request ended before handler cleanup completed"
                                };
                                Err(HandlerError::internal_error(message))
                            }
                        };
                        let response = response.map_err(|error| {
                            if hide_missing_object {
                                error.hide_missing_object()
                            } else {
                                error
                            }
                        });
                        if let Some((body_unfinished, partially_read)) = dropped {
                            let settled = dropped_body_answer(response, response_kind, body_unfinished, partially_read);
                            return Err(StaticDispatchError::Body(E::from(settled)));
                        }
                        response
                            .map(|response| response.map_commit_work(|work| commit_with_progress_deadline(work, commit_progress)))
                            .map_err(StaticDispatchError::Handler)
                    },
                ))
            } else {
                Tail::dispatch(operation, meta, backend, authorize_route, read_body, authorize_input)
            }
        }
    }
}
