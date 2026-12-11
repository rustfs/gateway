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

//! The panic boundary around deployment-provided work.
//!
//! Responsible for: catching both future construction and polling panics, and panics in the
//! synchronous report callbacks that run after an answer is settled — the authorization audit sink
//! and the request observer — so that neither can change what the caller receives; and panics in
//! the host's synchronous bearer and header token verifiers, which refuse the request.
//! NOT responsible for: deciding which failures permit or refuse a request.
//! Upstream: a boxed deployment future, or a report callback. Downstream: `crate::service` failure
//! settlement, `crate::ext::authz_audit`, `crate::ext::observer`.

use core::future::Future;
use core::pin::Pin;
use std::panic::AssertUnwindSafe;
use std::task::{Context, Poll};

use pin_project_lite::pin_project;
use rustfs_gateway_core::BoxFuture;

use crate::logging::Throttle;

pin_project! {
    struct CatchFuture<Fut> {
        #[pin]
        inner: Fut,
    }
}

impl<Fut: Future> Future for CatchFuture<Fut> {
    type Output = Result<Fut::Output, ()>;

    fn poll(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let inner = self.project().inner;
        match std::panic::catch_unwind(AssertUnwindSafe(|| inner.poll(context))) {
            Ok(Poll::Ready(value)) => Poll::Ready(Ok(value)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => {
                drop_payload_safely(payload);
                Poll::Ready(Err(()))
            }
        }
    }
}

pub(crate) async fn catch_boxed_future<'a, T, F>(build: F) -> Result<T, ()>
where
    F: FnOnce() -> BoxFuture<'a, T>,
{
    catch_future(build).await
}

pub(crate) async fn catch_future<T, Fut, F>(build: F) -> Result<T, ()>
where
    Fut: Future<Output = T>,
    F: FnOnce() -> Fut,
{
    let future = match std::panic::catch_unwind(AssertUnwindSafe(build)) {
        Ok(future) => future,
        Err(payload) => {
            drop_payload_safely(payload);
            return Err(());
        }
    };
    CatchFuture { inner: future }.await
}

fn drop_payload_safely(payload: Box<dyn std::any::Any + Send>) {
    if let Err(secondary) = std::panic::catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(secondary);
    }
}

/// Runs one report callback so that a panic in it cannot reach the answer it reports on.
///
/// A panic is reported as one fixed line naming `callback`, and nothing from the payload, which
/// is deployment text; at most one line per `throttle` interval, carrying how many it stood for,
/// since a callback that panics on every request would otherwise write one per request. The
/// payload is then released under a second boundary: a payload whose destructor panics would
/// otherwise unwind out of here after all. That second payload is leaked rather than dropped,
/// because its destructor may panic too and nothing bounds how often.
pub(crate) fn contain_report(callback: &'static str, throttle: &'static Throttle, report: impl FnOnce()) {
    let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(report)) else {
        return;
    };
    if tracing::enabled!(target: crate::logging::TARGET, tracing::Level::ERROR)
        && let Some(suppressed) = throttle.claim()
    {
        tracing::error!(
            target: crate::logging::TARGET,
            event = crate::logging::EVENT_REPORT_PANICKED,
            component = crate::logging::COMPONENT,
            subsystem = crate::logging::SUBSYSTEM_REPORT,
            result = "contained",
            callback,
            suppressed,
            "{callback} panicked; the response was not changed"
        );
    }
    if let Err(secondary) = std::panic::catch_unwind(AssertUnwindSafe(move || drop(payload))) {
        std::mem::forget(secondary);
    }
}

/// Runs a synchronous deployment callback that decides admission — a host's token verifier —
/// and turns a panic into `Err(())`, which the caller answers by refusing the request. The payload
/// is released under a second boundary, as [`contain_report`] releases one: a payload whose
/// destructor panics would otherwise unwind out of the refusal. Nothing the callback borrowed is
/// shared with another request.
pub(crate) fn contain_decision<T>(decide: impl FnOnce() -> T) -> Result<T, ()> {
    std::panic::catch_unwind(AssertUnwindSafe(decide)).map_err(|payload| {
        if let Err(secondary) = std::panic::catch_unwind(AssertUnwindSafe(move || drop(payload))) {
            std::mem::forget(secondary);
        }
    })
}
