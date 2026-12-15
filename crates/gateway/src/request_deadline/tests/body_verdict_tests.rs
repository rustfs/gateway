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

//! Responsible for: terminal body verdicts, handler refusals, and dropped uploads.
//! NOT responsible for: HTTP framing, covered by socket tests.
//! Upstream: the request body monitor and handler result.
//! Downstream: response selection in `request_deadline`.

use super::*;
use rustfs_gateway_core::HandlerError;
use rustfs_gateway_types::ErrorCode;

#[test]
fn a_dropped_partial_body_only_preserves_quorum_or_explicit_refusals() {
    for (answer, expected) in [
        (Ok(()), ErrorCode::INCOMPLETE_BODY),
        (Err(HandlerError::internal_error("ordinary refusal")), ErrorCode::INCOMPLETE_BODY),
        (
            Err(HandlerError::new(ErrorCode::SERVICE_UNAVAILABLE, "write quorum unavailable")),
            ErrorCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let error = dropped_body_answer(answer, ResponseKind::Other, None, true);
        assert_eq!(error.code(), Some(&expected));
        assert_eq!(error.connection_intent(), ConnectionIntent::Close);
    }
}

#[tokio::test]
async fn short_body_preserves_a_completed_backend_refusal() {
    let timeouts =
        crate::gate::BodyTimeouts::new(Duration::from_secs(1), Duration::from_secs(1)).expect("non-zero body deadlines");
    let (monitor, terminal, _progress) = crate::request_body::BodyMonitor::pending_for_test(timeouts);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (answer_tx, answer_rx) = tokio::sync::oneshot::channel();
    let handler: BoxFuture<'static, Result<(), HandlerError>> = Box::pin(async move {
        let _ = started_tx.send(());
        answer_rx.await.expect("the test supplies the answer")
    });
    let task = tokio::spawn(handler_with_body_monitor(
        handler,
        HandlerCancellationSource::pair().0,
        Duration::ZERO,
        Some(monitor),
    ));
    started_rx
        .await
        .expect("the handler was polled before the short body verdict");
    answer_tx
        .send(Err(HandlerError::new(ErrorCode::SERVICE_UNAVAILABLE, "write quorum unavailable")))
        .expect("the handler answer is waiting");
    assert!(
        terminal
            .send(crate::request_body::BodyTerminal::Complete(Err(crate::gate::incomplete())))
            .is_ok()
    );
    let outcome = task.await.expect("the monitor task completes");

    let BodyMonitoredOutcome::Incomplete { output, error } = outcome else {
        panic!("a completed backend refusal must accompany the incomplete-body verdict");
    };
    assert_eq!(output.expect_err("backend refusal survives").message(), "write quorum unavailable");
    assert_eq!(error.code(), Some(&ErrorCode::INCOMPLETE_BODY));
}

#[tokio::test]
async fn short_body_still_rejects_a_completed_handler_success() {
    let timeouts =
        crate::gate::BodyTimeouts::new(Duration::from_secs(1), Duration::from_secs(1)).expect("non-zero body deadlines");
    let (monitor, terminal, _progress) = crate::request_body::BodyMonitor::pending_for_test(timeouts);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (answer_tx, answer_rx) = tokio::sync::oneshot::channel();
    let handler: BoxFuture<'static, Result<(), HandlerError>> = Box::pin(async move {
        let _ = started_tx.send(());
        answer_rx.await.expect("the test supplies the answer")
    });
    let task = tokio::spawn(handler_with_body_monitor(
        handler,
        HandlerCancellationSource::pair().0,
        Duration::ZERO,
        Some(monitor),
    ));
    started_rx
        .await
        .expect("the handler was polled before the short body verdict");
    answer_tx.send(Ok(())).expect("the handler answer is waiting");
    assert!(
        terminal
            .send(crate::request_body::BodyTerminal::Complete(Err(crate::gate::incomplete())))
            .is_ok()
    );
    let outcome = task.await.expect("the monitor task completes");

    let BodyMonitoredOutcome::Incomplete { output, error } = outcome else {
        panic!("success cannot hide an incomplete body");
    };
    assert!(output.is_ok());
    assert_eq!(error.code(), Some(&ErrorCode::INCOMPLETE_BODY));
}

#[tokio::test]
async fn checksum_failure_is_not_replaced_by_a_backend_refusal() {
    let timeouts =
        crate::gate::BodyTimeouts::new(Duration::from_secs(1), Duration::from_secs(1)).expect("non-zero body deadlines");
    let (monitor, terminal, _progress) = crate::request_body::BodyMonitor::pending_for_test(timeouts);
    let checksum_failure = crate::render::from_handler(
        HandlerError::new(ErrorCode::BAD_DIGEST, "checksum mismatch"),
        ResponseKind::Other,
        ConnectionIntent::MayKeepAlive,
    );
    assert!(
        terminal
            .send(crate::request_body::BodyTerminal::Complete(Err(checksum_failure)))
            .is_ok()
    );
    let handler: BoxFuture<'static, Result<(), HandlerError>> =
        Box::pin(async { Err(HandlerError::new(ErrorCode::SERVICE_UNAVAILABLE, "write quorum unavailable")) });

    let outcome = handler_with_body_monitor(handler, HandlerCancellationSource::pair().0, Duration::ZERO, Some(monitor)).await;

    let BodyMonitoredOutcome::Failed(error) = outcome else {
        panic!("body integrity failures keep precedence");
    };
    assert_eq!(error.code(), Some(&ErrorCode::BAD_DIGEST));
}

#[tokio::test]
async fn terminal_body_quota_and_digest_refusals_take_precedence_over_handler_opt_in() {
    use crate::request_body::BodyTerminal;

    let bad_digest = crate::render::from_handler(
        HandlerError::new(ErrorCode::BAD_DIGEST, "the body digest did not match"),
        ResponseKind::Other,
        ConnectionIntent::Close,
    );
    for (verdict, expected) in [
        (BodyTerminal::Quota, ErrorCode::SLOW_DOWN),
        (BodyTerminal::Complete(Err(bad_digest)), ErrorCode::BAD_DIGEST),
    ] {
        let timeouts =
            crate::gate::BodyTimeouts::new(Duration::from_secs(1), Duration::from_secs(1)).expect("non-zero body deadlines");
        let (monitor, terminal, _progress) = BodyMonitor::pending_for_test(timeouts);
        let (cancellation, _) = HandlerCancellationSource::pair();
        let handler = Box::pin(async move {
            assert!(terminal.send(verdict).is_ok());
            Err::<(), _>(HandlerError::internal_error("the handler abandoned the body").with_partial_body_refusal())
        });
        let outcome = handler_with_body_monitor(handler, cancellation, Duration::from_millis(100), Some(monitor)).await;
        let BodyMonitoredOutcome::Failed(error) = outcome else {
            panic!("the terminal verdict must take precedence");
        };
        assert_eq!(error.code(), Some(&expected));
    }
}

/// Negative — cleanup can consume the final wire frame after the idle event fired, so the
/// response must consult the shared EOF observation instead of retaining the event's snapshot.
#[tokio::test]
async fn cleanup_rechecks_body_completion_before_marking_the_refusal() {
    struct FinalFrameBody(Option<bytes::Bytes>);

    impl http_body::Body for FinalFrameBody {
        type Data = bytes::Bytes;
        type Error = core::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _context: &mut core::task::Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.get_mut().0.take().map(http_body::Frame::data).map(Ok))
        }

        fn is_end_stream(&self) -> bool {
            self.0.is_none()
        }
    }

    let timeouts =
        crate::gate::BodyTimeouts::new(Duration::from_millis(20), Duration::from_millis(20)).expect("non-zero body deadlines");
    let body = FinalFrameBody(Some(bytes::Bytes::from_static(b"last")));
    let wire_progress = crate::wire_read::WireProgress::for_body(crate::gate::BodyDigestObligation::None, Some(&body));
    let mut frames = crate::wire_read::WireFrames::new(
        body,
        wire_progress.clone(),
        crate::gate::BodyCeilings::of("PutObject", 1024),
        timeouts,
    );
    let (monitor, _terminal, _progress) =
        crate::request_body::BodyMonitor::pending_with_wire_progress_for_test(timeouts, wire_progress);
    let (cancellation, context) = HandlerCancellationSource::pair();
    let handler = Box::pin(async move {
        assert_eq!(context.cancelled().await, HandlerCancellation::BodyIdle);
        let frame = poll_fn(|poll_context| frames.poll_next(poll_context)).await;
        assert!(matches!(frame, Ok(Some(_))), "cleanup consumes the final frame");
    });

    let outcome = handler_with_body_monitor(handler, cancellation, Duration::from_millis(100), Some(monitor)).await;
    let BodyMonitoredOutcome::Failed(error) = outcome else {
        panic!("the idle policy must still refuse the request");
    };
    assert!(error.body_unfinished.is_none(), "cleanup reached EOF before the response was rendered");
}
