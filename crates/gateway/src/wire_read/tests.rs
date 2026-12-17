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

//! Responsible for: exercising frame progress, deadline and terminal notification behavior.
//! NOT responsible for: reading production request bodies.
//! Upstream: wire readers and the body monitor. Downstream: Gateway regression tests.

use super::*;

#[test]
fn a_successful_read_reserves_at_most_one_word_for_a_failure() {
    let progress = WireProgress::new(BodyDigestObligation::None, false);
    let reserved = size_of_val(&progress.state().refusal);
    assert!(reserved <= size_of::<usize>(), "unused refusal reserved {reserved} bytes");
    assert!(progress.take_refusal().is_none());
}

#[test]
fn a_later_read_error_cannot_replace_the_first_or_consume_its_eof_evidence() -> Result<(), &'static str> {
    let progress = WireProgress::new(BodyDigestObligation::None, false);
    let reader = progress.clone();
    reader.record_test_frame(b"part");
    let first = crate::gate::body_idle_timeout(reader.request_body_unfinished());
    let message = first.message.clone();
    assert_eq!(reader.refuse(first).bytes_before_error(), 4);
    assert_eq!(reader.refuse(crate::gate::incomplete()).bytes_before_error(), 4);
    drop(reader);

    let refusal = progress.take_refusal().ok_or("first failure did not survive the reader")?;
    assert_eq!(refusal.message, message);
    assert!(refusal.body_unfinished.is_some());
    assert!(progress.take_refusal().is_none());
    Ok(())
}

#[test]
fn each_frame_reader_keeps_only_one_handle_to_the_body_state() {
    let progress = WireProgress::new(BodyDigestObligation::None, false);
    let handle = size_of_val(&progress);
    assert_eq!(handle, size_of::<usize>(), "body state should share one allocation");
    progress.record_test_frame(b"data");
    assert_eq!(progress.signal().delivered(), 0, "unmonitored reads have no listener");
}

#[test]
fn a_ready_verdict_does_not_wait_for_the_frame_digest_lock() -> Result<(), &'static str> {
    use crate::request_body::{BodyEvent, BodyMonitor, BodyTerminal};
    use std::sync::mpsc;
    use std::task::Waker;

    let (mut monitor, terminal, progress) = BodyMonitor::pending_for_test(BodyTimeouts::S3);
    terminal.send(BodyTerminal::Quota).map_err(|_| "monitor closed")?;
    let (tx, rx) = mpsc::channel();
    // The reader may still be hashing on a different task. A poll must
    // be able to observe the terminal channel independently.
    let hashing = progress.state();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let mut cx = Context::from_waker(Waker::noop());
            let mut event = core::pin::pin!(monitor.next_event());
            let _ = tx.send(matches!(event.as_mut().poll(&mut cx), Poll::Ready(BodyEvent::Quota(_))));
        });
        let ready = rx.recv_timeout(Duration::from_secs(5));
        drop(hashing);
        assert_eq!(ready, Ok(true), "the monitor blocked on the reader");
    });
    Ok(())
}

/// A body whose next frame never arrives.
struct Stalled;

impl http_body::Body for Stalled {
    type Data = Bytes;
    type Error = core::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        Poll::Pending
    }
}

fn frames(timeouts: BodyTimeouts) -> WireFrames<Stalled> {
    WireFrames::new(
        Stalled,
        WireProgress::new(BodyDigestObligation::None, false),
        BodyCeilings::streaming(None),
        timeouts,
    )
}

#[test]
fn a_host_timer_fusing_its_body_does_not_prove_wire_eof() {
    use http_body_util::{BodyExt as _, Empty};

    let fused = Empty::<Bytes>::new().map_err(|never| -> HostBodyReadTimeout { match never {} });
    let mut frames = WireFrames::new(
        fused,
        WireProgress::new(BodyDigestObligation::None, false),
        BodyCeilings::streaming(None),
        BodyTimeouts::S3,
    );
    assert!(matches!(frames.settle(Some(Err(HostBodyReadTimeout))), Err(refusal) if refusal.body_unfinished.is_some()));
}

/// Negative — while a frame is awaited, a lifted idle deadline arms no timer, on the first
/// poll or any later one; the shipped deadline arms one.
#[test]
fn a_lifted_idle_deadline_arms_no_timer_while_a_frame_is_awaited() {
    let mut context = Context::from_waker(std::task::Waker::noop());
    let mut bounded = frames(BodyTimeouts::S3);
    assert!(bounded.poll_frame(&mut context).is_pending());
    assert!(bounded.delay.is_some(), "the control armed nothing");
    let mut lifted = frames(BodyTimeouts::S3.without_idle_deadlines());
    for _ in 0..3 {
        assert!(lifted.poll_frame(&mut context).is_pending());
        assert!(lifted.delay.is_none(), "a lifted idle deadline armed a timer");
    }
}

/// A previous frame's wake may arrive while the next frame still has time left.
#[tokio::test]
async fn n_previous_wake_cannot_expire_a_fresh_wait() {
    let budget = Duration::from_secs(60);
    let mut delay = Delay::new(Duration::ZERO);
    (&mut delay).await;
    let mut timer = Some(IdleDeadline {
        delay,
        interval: budget,
        renewed: None,
    });
    IdleDeadline::restart(&mut timer, budget);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(timer.as_mut().is_some_and(|active| !active.expired(&mut cx)));
}

/// Switching from first-byte to read-idle may lift the deadline or shorten the budget.
#[test]
fn n_idle_wait_does_not_inherit_a_different_first_byte_budget() {
    let mut timer = IdleDeadline::new(Duration::from_secs(60));
    let shorter = Duration::from_secs(1);
    IdleDeadline::restart(&mut timer, shorter);
    assert!(timer.as_ref().is_some_and(|t| t.interval == shorter && t.renewed.is_none()));
    IdleDeadline::restart(&mut timer, crate::NO_DEADLINE);
    assert!(timer.is_none());
    IdleDeadline::restart(&mut timer, shorter);
    assert!(timer.is_some());
}
