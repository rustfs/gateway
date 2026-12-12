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

//! Typed response finalization and route-target resolution for `dispatch`.
//!
//! Responsible for: encoding concrete `Resp<O>` values without intermediate boxing and `target_of`
//! route-target lookup.
//! NOT responsible for: `DispatchTable`, handler trait implementations (`super::LayeredBackend`),
//! or operation erasure.
//! Upstream: `rustfs-gateway-core`, `crate::request_deadline`. Downstream: `super::OperationDispatch`, `crate::service`.

use std::time::Duration;

use rustfs_gateway_core::{
    Answer as CoreAnswer, HandlerError, MetaView, OperationCodec, Resp, RouteEntry, StaticCommittedResponse,
    StaticDispatchOutcome, TargetKind,
};

use super::{Answer, DispatchInvokeError};
use crate::request_deadline::commit_with_progress_deadline;

pub(super) fn finalize_typed_response<O: OperationCodec>(
    response: Resp<O>,
    meta: &MetaView<'_>,
    commit_progress: Duration,
) -> Answer {
    let response = response.map_commit_work(|work| commit_with_progress_deadline(work, commit_progress));
    let (answer, status, extra_headers, positions) = response.into_encoding_parts();
    if !extra_headers.is_empty() && !matches!(answer, CoreAnswer::Settled(_)) {
        return Err(DispatchInvokeError::Handler(HandlerError::internal_error(
            "extra response headers apply only to a settled answer",
        )));
    }
    match answer {
        CoreAnswer::Settled(output) => {
            let mut encoded =
                O::encode_with_order(output, meta, status, positions.as_deref()).map_err(DispatchInvokeError::Codec)?;
            encoded.apply_response_overrides(meta, O::RESPONSE_OVERRIDES);
            encoded
                .append_extra_headers(extra_headers)
                .map_err(DispatchInvokeError::Codec)?;
            encoded.enforce_http_invariants(meta.method());
            Ok(StaticDispatchOutcome::Settled(encoded))
        }
        CoreAnswer::Committed(committed) => Ok(StaticDispatchOutcome::Committed {
            status,
            response: StaticCommittedResponse::erase(committed),
        }),
        CoreAnswer::EventStream(stream) => Ok(StaticDispatchOutcome::EventStream { status, stream }),
    }
}

/// What the path of a routed request addresses.
///
/// Read from the entry's own selector, which is where the route table records it, with the path
/// shape as the fallback for a hand-written entry that omitted the predicate. Deriving it from the
/// path a second time would be a second component answering the [`crate::HostResolver`]'s
/// question.
pub(crate) fn target_of(entry: &RouteEntry) -> TargetKind {
    for predicate in entry.selector.predicates() {
        if let rustfs_gateway_core::Predicate::Target(kind) = predicate {
            return *kind;
        }
    }
    match entry.path_shape.matches('/').count() {
        0 => TargetKind::Service,
        1 if entry.path_shape == "/" => TargetKind::Service,
        1 => TargetKind::Bucket,
        _ => TargetKind::Object,
    }
}
