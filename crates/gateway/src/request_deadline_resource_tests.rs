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

//! Responsible for: measuring operating-system threads retained or spawned by deadline timers and
//! verifying lazy deadline registration and tie-break semantics.
//! NOT responsible for: elapsed-time performance or a gateway-owned resource counter.
//! Upstream: `request_deadline` and `GuardedCredentialProvider`. Downstream: isolated libtest
//! subprocesses and unit tests.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::future::Future;
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use super::{PolicySnapshotOutcome, policy_snapshot_with_timeout};
use crate::clock::{MonotonicClock, SystemMonotonic};
use crate::ext::{PolicyError, PolicySnapshot, PolicySource};
use rustfs_gateway_core::BoxFuture;
use rustfs_gateway_sig::Identity;

const CHILD: &str = "GATEWAY_POLICY_TIMER_RESOURCE_CHILD";
const READS: usize = 16;
// The private helper accepts any duration. A long timer keeps the resource observer independent
// of scheduling noise; the public PolicyTimeout still limits deployments to five seconds.
const TIMEOUT: Duration = Duration::from_secs(60);

enum Read {
    Ready,
    YieldOnce,
    Pending,
}

impl PolicySource for Read {
    fn snapshot<'a>(&'a self, _: Option<&'a Identity>) -> BoxFuture<'a, Result<PolicySnapshot, PolicyError>> {
        let mut yielded = false;
        Box::pin(std::future::poll_fn(move |context| match self {
            Self::Ready => Poll::Ready(Ok(PolicySnapshot::empty())),
            Self::YieldOnce if yielded => Poll::Ready(Ok(PolicySnapshot::empty())),
            Self::YieldOnce => {
                yielded = true;
                context.waker().wake_by_ref();
                Poll::Pending
            }
            Self::Pending => Poll::Pending,
        }))
    }
}

fn isolated(name: &str, run: impl FnOnce()) {
    if std::env::var(CHILD).as_deref() == Ok(name) {
        run();
        return;
    }
    let test = format!("request_deadline::resource_tests::{name}");
    let output = Command::new(std::env::current_exe().expect("the test executable exists"))
        .args(["--exact", &test, "--nocapture", "--test-threads=1"])
        .env(CHILD, name)
        .output()
        .expect("the isolated test process starts");
    assert!(
        output.status.success(),
        "isolated resource observation failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let observed = String::from_utf8_lossy(&output.stdout);
    assert!(
        observed.contains(&format!("test {test} ... ok")),
        "the isolated process did not run {test}: {observed}"
    );
    print!("{observed}");
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
}

fn threads() -> Option<usize> {
    #[cfg(target_os = "linux")]
    let count = std::fs::read_dir("/proc/self/task")
        .expect("Linux exposes the current process's tasks")
        .inspect(|entry| {
            entry.as_ref().expect("a task entry is readable");
        })
        .count();
    #[cfg(target_os = "macos")]
    let count = {
        let output = Command::new("ps")
            .args(["-M", "-p", &std::process::id().to_string()])
            .output()
            .expect("macOS provides ps");
        assert!(output.status.success(), "ps could not observe the current process");
        String::from_utf8(output.stdout)
            .expect("ps emits UTF-8 task rows")
            .lines()
            .skip(1)
            .count()
    };
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        assert!(count > 0, "the resource observer must see the process's own threads");
        Some(count)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        println!("SKIP: an operating-system thread observer is available only on Linux and macOS");
        None
    }
}

fn baseline(context: &mut Context<'_>) -> Option<usize> {
    // Warm the existing shared timer before counting. Its one process-wide worker belongs in
    // both controls; only workers retained by individual completed reads are a regression.
    let mut warm = Box::pin(futures_timer::Delay::new(TIMEOUT));
    assert!(warm.as_mut().poll(context).is_pending());
    drop(warm);
    threads()
}

fn wait_for_thread_count(
    expected: usize,
    mut observe: impl FnMut() -> Option<usize>,
    mut retry: impl FnMut() -> bool,
) -> Option<usize> {
    loop {
        let observed = observe();
        if observed == Some(expected) || observed.is_none() || !retry() {
            return observed;
        }
    }
}

/// Positive — an already matching observation needs no settling delay.
#[test]
fn thread_wait_returns_an_immediate_match_without_retrying() {
    assert_eq!(
        wait_for_thread_count(3, || Some(3), || panic!("a matching observation must not wait")),
        Some(3)
    );
}

/// Positive — joined workers can remain visible until the kernel finishes removing their tasks.
#[test]
fn thread_wait_observes_late_task_removal() {
    let mut samples = [Some(7), Some(4), Some(3)].into_iter();
    let mut retries = 0;
    let observed = wait_for_thread_count(
        3,
        || samples.next().expect("stop at the matching observation"),
        || {
            retries += 1;
            assert!(retries <= 2, "the observer wait did not stop at its match");
            true
        },
    );
    assert_eq!((observed, retries), (Some(3), 2));
}

/// Negative — a worker that stays visible must not become an invented baseline on expiry.
#[test]
fn thread_wait_preserves_a_stuck_high_count_at_expiry() {
    let mut retries = 0;
    let observed = wait_for_thread_count(
        3,
        || Some(4),
        || {
            retries += 1;
            assert!(retries <= 3, "the observer wait ignored expiry");
            retries < 3
        },
    );
    assert_eq!((observed, retries), (Some(4), 3));
}

/// Negative — fewer threads than the baseline is not an exact match either.
#[test]
fn thread_wait_preserves_a_stuck_low_count_at_expiry() {
    let mut retries = 0;
    let observed = wait_for_thread_count(
        3,
        || Some(2),
        || {
            retries += 1;
            assert!(retries <= 1, "the observer wait ignored expiry");
            false
        },
    );
    assert_eq!((observed, retries), (Some(2), 1));
}

/// Negative — loss of the measurement is neither a match nor a reason to keep polling.
#[test]
fn thread_wait_preserves_an_unavailable_observer() {
    assert_eq!(
        wait_for_thread_count(3, || None, || panic!("an unavailable observation must stay unavailable")),
        None
    );
}

/// Negative — a later unavailable measurement cannot fall back to an earlier count.
#[test]
fn thread_wait_does_not_reuse_a_count_after_observation_is_lost() {
    let mut samples = [Some(4), None].into_iter();
    let mut retries = 0;
    let observed = wait_for_thread_count(
        3,
        || samples.next().expect("stop when the observer is lost"),
        || {
            retries += 1;
            assert!(retries <= 1, "the observer wait retried an unavailable measurement");
            true
        },
    );
    assert_eq!((observed, retries), (None, 1));
}

/// Negative — a positive but stuck observer must fail to see both held workers and their exit.
#[test]
fn thread_observer_tracks_held_workers_and_their_release() {
    isolated("thread_observer_tracks_held_workers_and_their_release", || {
        const COHORT: usize = 4;
        let mut context = Context::from_waker(Waker::noop());
        let Some(before) = baseline(&mut context) else { return };
        let entered = Arc::new(Barrier::new(COHORT + 1));
        let release = Arc::new(Barrier::new(COHORT + 1));
        let workers: Vec<_> = (0..COHORT)
            .map(|_| {
                let entered = Arc::clone(&entered);
                let release = Arc::clone(&release);
                std::thread::spawn(move || {
                    entered.wait();
                    release.wait();
                })
            })
            .collect();
        entered.wait();
        let held = threads();
        release.wait();
        for worker in workers {
            worker.join().expect("the held worker exits after release");
        }
        // Linux clears the TID that wakes joiners before removing the task from the thread list:
        // <https://github.com/torvalds/linux/blob/v6.12/kernel/exit.c#L926-L959>.
        // Wait for the OS observation itself; a retained worker still fails the exact count below.
        let wait_clock = SystemMonotonic::new();
        let joined = wait_for_thread_count(before, threads, || {
            if wait_clock.monotonic().millis() >= 1_000 {
                return false;
            }
            std::thread::sleep(Duration::from_millis(1));
            true
        });
        eprintln!("thread observer: baseline={before}, held={held:?}, joined={joined:?}");
        assert_eq!(held, Some(before + COHORT), "the observer did not see the synchronized held workers");
        assert_eq!(joined, Some(before), "the observer did not see the joined workers exit");
    });
}

/// Positive control — a snapshot already in hand does not arm the policy timer.
#[test]
fn immediately_ready_policy_reads_do_not_accumulate_threads() {
    isolated("immediately_ready_policy_reads_do_not_accumulate_threads", || {
        let mut context = Context::from_waker(Waker::noop());
        let Some(before) = baseline(&mut context) else { return };
        for _ in 0..READS {
            let mut read = Box::pin(policy_snapshot_with_timeout(&Read::Ready, None, TIMEOUT));
            assert!(matches!(
                read.as_mut().poll(&mut context),
                Poll::Ready(PolicySnapshotOutcome::Ready(Ok(_)))
            ));
        }
        assert_eq!(threads(), Some(before), "immediately ready policy reads retained timer threads");
    });
}

/// Negative — a successful snapshot after one pending poll cannot retain a per-read worker.
#[test]
fn completed_policy_reads_do_not_accumulate_threads() {
    isolated("completed_policy_reads_do_not_accumulate_threads", || {
        let mut context = Context::from_waker(Waker::noop());
        let Some(before) = baseline(&mut context) else { return };
        for _ in 0..READS {
            let mut read = Box::pin(policy_snapshot_with_timeout(&Read::YieldOnce, None, TIMEOUT));
            assert!(read.as_mut().poll(&mut context).is_pending());
            assert!(matches!(
                read.as_mut().poll(&mut context),
                Poll::Ready(PolicySnapshotOutcome::Ready(Ok(_)))
            ));
        }
        assert_eq!(threads(), Some(before), "completed policy reads retained timer threads");
    });
}

/// Negative — dropping a still-pending policy read cannot retain a per-read worker either.
#[test]
fn dropping_pending_policy_reads_does_not_accumulate_threads() {
    isolated("dropping_pending_policy_reads_does_not_accumulate_threads", || {
        let mut context = Context::from_waker(Waker::noop());
        let Some(before) = baseline(&mut context) else { return };
        for _ in 0..READS {
            let mut read = Box::pin(policy_snapshot_with_timeout(&Read::Pending, None, TIMEOUT));
            assert!(read.as_mut().poll(&mut context).is_pending());
            drop(read);
        }
        assert_eq!(threads(), Some(before), "dropped policy reads retained timer threads");
    });
}

/// Negative — an immediately ready future must complete without arming a deadline timer.
#[tokio::test]
async fn n_ready_future_does_not_arm_lazy_deadline() {
    use std::cell::Cell;
    use std::rc::Rc;

    let armed = Rc::new(Cell::new(0_usize));
    let armed_ref = Rc::clone(&armed);
    let fut = std::pin::pin!(async { 42_u32 });
    let result = super::race_after_first_poll(fut, Duration::from_secs(1), move |_| {
        armed_ref.set(armed_ref.get() + 1);
        std::future::pending::<()>()
    })
    .await;
    assert_eq!(result, Ok(42));
    assert_eq!(armed.get(), 0, "ready future must not arm a deadline timer on first poll");
}

/// Negative — a zero timeout fails closed without polling the inner future or arming a timer.
#[tokio::test]
async fn n_zero_timeout_rejects_without_polling_or_arming_lazy_deadline() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct CountedReady(Rc<Cell<usize>>);
    impl Future for CountedReady {
        type Output = u32;
        fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.0.set(self.0.get() + 1);
            Poll::Ready(7)
        }
    }

    let polled = Rc::new(Cell::new(0_usize));
    let armed = Rc::new(Cell::new(0_usize));
    let fut = std::pin::pin!(CountedReady(Rc::clone(&polled)));
    let armed_ref = Rc::clone(&armed);
    let result = super::race_after_first_poll(fut, Duration::ZERO, move |_| {
        armed_ref.set(armed_ref.get() + 1);
        std::future::ready(())
    })
    .await;
    assert_eq!(result, Err(()));
    assert_eq!(polled.get(), 0, "zero timeout must not poll inner future");
    assert_eq!(armed.get(), 0, "zero timeout must not arm deadline timer");
}

/// Negative — a pending future arms the deadline timer once across repeated `Pending` polls and
/// times out once the deadline resolves.
#[tokio::test]
async fn n_pending_future_arms_lazy_deadline_once_and_times_out() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct CountdownDeadline {
        polls_until_ready: usize,
    }
    impl Future for CountdownDeadline {
        type Output = ();
        fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
            if self.polls_until_ready == 0 {
                return Poll::Ready(());
            }
            self.polls_until_ready -= 1;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }

    let armed = Rc::new(Cell::new(0_usize));
    let armed_ref = Rc::clone(&armed);
    let fut = std::pin::pin!(std::future::pending::<u32>());
    let result = super::race_after_first_poll(fut, Duration::from_secs(1), move |_| {
        let prior = armed_ref.get();
        armed_ref.set(prior + 1);
        assert_eq!(prior, 0, "pending future must not re-arm the deadline timer on subsequent polls");
        CountdownDeadline { polls_until_ready: 2 }
    })
    .await;
    assert_eq!(result, Err(()));
    assert_eq!(armed.get(), 1, "pending future must arm the deadline timer exactly once across polls");
}

/// Positive — a future that yields once and completes before the deadline arms once and returns
/// its value.
#[tokio::test]
async fn pending_future_completing_before_deadline_returns_value_and_arms_once() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct ReadyOnSecondPoll(usize);
    impl Future for ReadyOnSecondPoll {
        type Output = u32;
        fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.0 += 1;
            if self.0 == 1 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(99)
        }
    }

    let armed = Rc::new(Cell::new(0_usize));
    let armed_ref = Rc::clone(&armed);
    let fut = std::pin::pin!(ReadyOnSecondPoll(0));
    let result = super::race_after_first_poll(fut, Duration::from_secs(1), move |_| {
        armed_ref.set(armed_ref.get() + 1);
        std::future::pending::<()>()
    })
    .await;
    assert_eq!(result, Ok(99));
    assert_eq!(armed.get(), 1);
}

/// Positive — when both the inner future and the armed deadline become ready on a subsequent poll,
/// the completed work outcome wins over expiry.
#[tokio::test]
async fn work_outcome_wins_tie_against_ready_deadline_on_subsequent_poll() {
    struct ReadyOnPoll(usize);
    impl Future for ReadyOnPoll {
        type Output = u32;
        fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            self.0 += 1;
            if self.0 == 1 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(123)
        }
    }
    struct ReadyOnSecondDeadlinePoll(usize);
    impl Future for ReadyOnSecondDeadlinePoll {
        type Output = ();
        fn poll(mut self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
            self.0 += 1;
            if self.0 == 1 { Poll::Pending } else { Poll::Ready(()) }
        }
    }

    let fut = std::pin::pin!(ReadyOnPoll(0));
    let result = super::race_after_first_poll(fut, Duration::from_secs(1), |_| ReadyOnSecondDeadlinePoll(0)).await;
    assert_eq!(result, Ok(123), "ready work must outrank an expired deadline on poll tie");
}

/// Pending on every poll after blocking the poller for `first_poll` on the first one: the time a
/// slow provider spends inside its first poll.
struct SlowFirstPoll {
    first_poll: Duration,
    polled: bool,
}

impl Future for SlowFirstPoll {
    type Output = u32;
    fn poll(mut self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if !self.polled {
            self.polled = true;
            std::thread::sleep(self.first_poll);
        }
        Poll::Pending
    }
}

/// Negative — time spent inside the first poll counts against the timeout: a first poll that
/// uses the whole budget fails on that poll and never arms a timer.
#[test]
fn n_first_poll_that_uses_the_budget_times_out_without_arming() {
    use std::cell::Cell;
    use std::rc::Rc;

    let armed = Rc::new(Cell::new(0_usize));
    let armed_ref = Rc::clone(&armed);
    let fut = std::pin::pin!(SlowFirstPoll {
        first_poll: Duration::from_millis(20),
        polled: false,
    });
    let race = std::pin::pin!(super::race_after_first_poll(fut, Duration::from_millis(10), move |_| {
        armed_ref.set(armed_ref.get() + 1);
        std::future::pending::<()>()
    }));
    let mut context = Context::from_waker(Waker::noop());
    assert_eq!(race.poll(&mut context), Poll::Ready(Err(())));
    assert_eq!(armed.get(), 0, "an exhausted budget must not arm a deadline timer");
}

/// Negative — the lazily armed deadline is only what is left of the timeout after the first poll,
/// not the full timeout again.
#[test]
fn n_lazy_deadline_is_armed_for_the_remaining_budget() {
    use std::cell::Cell;
    use std::rc::Rc;

    let timeout = Duration::from_secs(10);
    let first_poll = Duration::from_millis(20);
    let armed_for = Rc::new(Cell::new(None));
    let armed_ref = Rc::clone(&armed_for);
    let fut = std::pin::pin!(SlowFirstPoll {
        first_poll,
        polled: false
    });
    let race = std::pin::pin!(super::race_after_first_poll(fut, timeout, move |remaining| {
        armed_ref.set(Some(remaining));
        std::future::pending::<()>()
    }));
    let mut context = Context::from_waker(Waker::noop());
    assert!(race.poll(&mut context).is_pending());
    let remaining = armed_for.get().expect("a pending first poll arms the deadline");
    assert!(
        remaining <= timeout - first_poll,
        "armed for {remaining:?} after a {first_poll:?} first poll"
    );
}

/// Negative — synchronous `GuardedCredentialProvider::lookup` completions do not register a
/// `futures-timer` delay or spawn the process-wide timer thread in a fresh process.
#[test]
fn n_immediate_credential_lookup_does_not_spawn_timer_thread() {
    use crate::ext::{CredentialLookup, CredentialProvider, Credentials, GuardedCredentialProvider, ProviderError};

    struct ImmediateFound;
    impl CredentialProvider for ImmediateFound {
        fn lookup<'a>(&'a self, access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
            let creds = Credentials::new(access_key_id, b"secret-key-fixture").expect("valid credentials fixture");
            Box::pin(async move { Ok(CredentialLookup::Found(creds)) })
        }
    }

    isolated("n_immediate_credential_lookup_does_not_spawn_timer_thread", || {
        let mut context = Context::from_waker(Waker::noop());
        let Some(before) = threads() else { return };
        let guarded = GuardedCredentialProvider::new(Arc::new(ImmediateFound));
        for _ in 0..32 {
            let mut lookup = guarded.lookup("AKIDREADY");
            assert!(matches!(lookup.as_mut().poll(&mut context), Poll::Ready(Ok(CredentialLookup::Found(_)))));
        }
        assert_eq!(
            threads(),
            Some(before),
            "immediately ready credential lookup must not spawn the futures-timer helper thread"
        );
        // Two-directional control: arming a real Delay in this fresh process must increase the
        // observed OS thread count, proving the assertion above would fail on eager registration.
        let mut control = Box::pin(futures_timer::Delay::new(TIMEOUT));
        assert!(control.as_mut().poll(&mut context).is_pending());
        drop(control);
        assert!(
            threads().is_some_and(|after| after > before),
            "control Delay::new must spawn the futures-timer helper thread"
        );
    });
}

/// Negative — an immediately ready committed continuation with a finite progress deadline does not
/// register a `futures-timer` delay or spawn the helper thread in a fresh process.
#[test]
fn n_immediate_commit_continuation_does_not_spawn_timer_thread() {
    isolated("n_immediate_commit_continuation_does_not_spawn_timer_thread", || {
        let mut context = Context::from_waker(Waker::noop());
        let Some(before) = threads() else { return };
        for _ in 0..32 {
            let mut commit = super::commit_with_progress_deadline(Box::pin(async { Ok(1_u8) }), TIMEOUT);
            assert!(matches!(commit.as_mut().poll(&mut context), Poll::Ready(Ok(1_u8))));
        }
        assert_eq!(
            threads(),
            Some(before),
            "immediately ready commit continuation must not spawn the futures-timer helper thread"
        );
        let mut control = Box::pin(futures_timer::Delay::new(TIMEOUT));
        assert!(control.as_mut().poll(&mut context).is_pending());
        drop(control);
        assert!(
            threads().is_some_and(|after| after > before),
            "control Delay::new must spawn the futures-timer helper thread"
        );
    });
}

/// Cleanup runs after a cancellation, so its frame has no response to retain.
#[test]
fn cleanup_does_not_reserve_a_completed_response() {
    fn frame<const N: usize>() -> usize {
        let handler = std::future::pending::<([u8; N], String)>();
        let (source, _context) = rustfs_gateway_core::HandlerCancellationSource::pair();
        size_of_val(&super::handler_with_request_cancellation(handler, source, TIMEOUT, TIMEOUT, None))
    }

    assert_eq!(frame::<4096>(), frame::<0>());
}

/// The direct await and the deadline race must share the same pinned handler slot.
#[tokio::test]
async fn the_lifted_deadline_does_not_reserve_another_handler() {
    fn call<const N: usize>() -> impl Future<Output = super::HandlerCancellationOutcome<usize>> {
        let payload = [1_u8; N];
        let handler = async move { payload.iter().map(|byte| usize::from(*byte)).sum() };
        let (source, _context) = rustfs_gateway_core::HandlerCancellationSource::pair();
        super::handler_with_request_cancellation(handler, source, crate::NO_DEADLINE, TIMEOUT, None)
    }

    // Account for the initial capture and its pinned slot, independent of the timer state.
    let large = call::<4096>();
    let limit = size_of_val(&call::<0>()) + 2 * 4096;
    assert!(size_of_val(&large) <= limit, "handler frame {} bytes, limit {limit}", size_of_val(&large));
    assert!(matches!(large.await, super::HandlerCancellationOutcome::Completed(4096)));
}

/// A ready handler needs no timer, even when the host also watches for a disconnect.
#[test]
fn n_immediate_handler_does_not_spawn_timer_thread() {
    isolated("n_immediate_handler_does_not_spawn_timer_thread", || {
        let mut cx = Context::from_waker(Waker::noop());
        let Some(before) = threads() else { return };
        let (_sender, receiver) = tokio::sync::watch::channel(false);
        for request in [None, Some(receiver)] {
            let (source, _context) = rustfs_gateway_core::HandlerCancellationSource::pair();
            let mut call = Box::pin(super::handler_with_request_cancellation(
                async { 7_u8 },
                source,
                TIMEOUT,
                TIMEOUT,
                request,
            ));
            assert!(matches!(
                call.as_mut().poll(&mut cx),
                Poll::Ready(super::HandlerCancellationOutcome::Completed(7))
            ));
        }
        assert_eq!(threads(), Some(before), "ready handler registered a timer");

        let (source, _context) = rustfs_gateway_core::HandlerCancellationSource::pair();
        let mut pending = Box::pin(super::handler_with_request_cancellation(
            std::future::pending::<()>(),
            source,
            TIMEOUT,
            TIMEOUT,
            None,
        ));
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert!(
            threads().is_some_and(|after| after > before),
            "pending handler failed to arm its deadline"
        );
    });
}

/// A disconnect already observed on entry wins over an immediately ready handler.
#[tokio::test]
async fn n_ready_handler_does_not_win_over_disconnect() {
    let (_sender, receiver) = tokio::sync::watch::channel(true);
    let (source, context) = rustfs_gateway_core::HandlerCancellationSource::pair();
    let result = super::handler_with_request_cancellation(async { 7_u8 }, source, TIMEOUT, TIMEOUT, Some(receiver)).await;
    assert!(matches!(
        result,
        super::HandlerCancellationOutcome::RequestAborted { cleanup_completed: true }
    ));
    assert_eq!(context.cancelled().await, rustfs_gateway_core::HandlerCancellation::RequestAborted);
}

/// A first poll that yields after the deadline must enter cleanup without a second budget.
#[test]
fn n_pending_handler_cannot_restart_the_deadline_after_first_poll() {
    let (source, context) = rustfs_gateway_core::HandlerCancellationSource::pair();
    let mut cx = Context::from_waker(Waker::noop());
    let handler = SlowFirstPoll {
        first_poll: Duration::from_millis(20),
        polled: false,
    };
    let mut call = Box::pin(super::handler_with_request_cancellation(
        handler,
        source,
        Duration::from_millis(10),
        TIMEOUT,
        None,
    ));
    assert!(call.as_mut().poll(&mut cx).is_pending());
    assert_eq!(
        std::pin::pin!(context.cancelled()).poll(&mut cx),
        Poll::Ready(rustfs_gateway_core::HandlerCancellation::Deadline)
    );
}
