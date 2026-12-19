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

//! Responsible for: deterministic `MonotonicClock::sleep` controls for `hold_failure_floor`,
//! including preemption between sleep creation and first poll at the 25 ms quantized boundary.
//! NOT responsible for: CORS rule matching or body-monitor verdicts.
//! Upstream: `crate::clock::MonotonicClock` and `super::hold_failure_floor`.
//! Downstream: authentication and CORS failure-floor enforcement.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rustfs_gateway_sig::timing::FailureFloor;

use super::hold_failure_floor;
use crate::clock::{MonotonicClock, MonotonicNow};

struct ControlledState {
    millis: u64,
    pause_on_sleep: Duration,
    sleeps: Vec<Duration>,
    next_id: u64,
    waiters: Vec<(u64, u64, Option<Waker>)>,
}

#[derive(Clone)]
pub(super) struct ControlledMonotonic(Arc<Mutex<ControlledState>>);

impl ControlledMonotonic {
    pub(super) fn at_millis(millis: u64) -> Self {
        Self(Arc::new(Mutex::new(ControlledState {
            millis,
            pause_on_sleep: Duration::ZERO,
            sleeps: Vec::new(),
            next_id: 0,
            waiters: Vec::new(),
        })))
    }

    fn with_pause_on_sleep(self, pause: Duration) -> Self {
        self.0.lock().expect("controlled clock lock").pause_on_sleep = pause;
        self
    }

    pub(super) fn advance_millis(&self, by: u64) {
        let ready: Vec<Waker> = {
            let mut state = self.0.lock().expect("controlled clock lock");
            state.millis = state.millis.saturating_add(by);
            let now = state.millis;
            let mut ready = Vec::new();
            for (_, wake_at, waker) in &mut state.waiters {
                if now >= *wake_at
                    && let Some(waker) = waker.take()
                {
                    ready.push(waker);
                }
            }
            ready
        };
        for waker in ready {
            waker.wake();
        }
    }

    fn sleeps(&self) -> Vec<Duration> {
        self.0.lock().expect("controlled clock lock").sleeps.clone()
    }
}

struct ControlledSleep {
    state: Arc<Mutex<ControlledState>>,
    id: u64,
    wake_at: u64,
}

impl Future for ControlledSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut state = self.state.lock().expect("controlled clock lock");
        if state.millis >= self.wake_at {
            state.waiters.retain(|(id, _, _)| *id != self.id);
            return Poll::Ready(());
        }
        if let Some((_, _, slot)) = state.waiters.iter_mut().find(|(id, _, _)| *id == self.id) {
            *slot = Some(cx.waker().clone());
        } else {
            state.waiters.push((self.id, self.wake_at, Some(cx.waker().clone())));
        }
        Poll::Pending
    }
}

impl Drop for ControlledSleep {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
            state.waiters.retain(|(id, _, _)| *id != self.id);
        }
    }
}

impl MonotonicClock for ControlledMonotonic {
    fn monotonic(&self) -> MonotonicNow {
        MonotonicNow::from_millis(self.0.lock().expect("controlled clock lock").millis)
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let (id, wake_at, pause) = {
            let mut state = self.0.lock().expect("controlled clock lock");
            state.sleeps.push(duration);
            let id = state.next_id;
            state.next_id = state.next_id.saturating_add(1);
            let add_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
            let wake_at = state.millis.saturating_add(add_ms);
            (id, wake_at, state.pause_on_sleep)
        };
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
        Box::pin(ControlledSleep {
            state: Arc::clone(&self.0),
            id,
            wake_at,
        })
    }
}

/// Negative — reproduces the #1580 scheduler-preemption window between constructing the 1 ms
/// quantized-boundary sleep and polling it: a 20 ms OS thread pause during `sleep(1 ms)` creation
/// must not let poll 1 return `Poll::Ready(())`, and advancing by 1 ms completes it.
#[tokio::test]
async fn n_hold_failure_floor_stays_pending_across_preemption_at_twenty_five_ms_boundary() {
    let clock = ControlledMonotonic::at_millis(0).with_pause_on_sleep(Duration::from_millis(20));
    let started = clock.monotonic();
    clock.advance_millis(25);

    let mut context = Context::from_waker(Waker::noop());
    let mut boundary = Box::pin(hold_failure_floor(FailureFloor::DEFAULT, &clock, started));
    assert!(
        matches!(boundary.as_mut().poll(&mut context), Poll::Pending),
        "1 ms quantized floor wait completed on poll 1 during creation-to-poll preemption"
    );
    assert_eq!(clock.sleeps(), [Duration::from_millis(1)]);
    assert!(
        matches!(boundary.as_mut().poll(&mut context), Poll::Pending),
        "floor wait completed before monotonic clock advanced by the owed 1 ms"
    );

    clock.advance_millis(1);
    assert!(
        matches!(boundary.as_mut().poll(&mut context), Poll::Ready(())),
        "floor wait remained pending after monotonic clock advanced past 26 ms"
    );
}

/// Negative — through `Arc<ControlledMonotonic>` (`impl MonotonicClock for Arc<T>` forwarding),
/// a frozen clock owes the full 25 ms, remains pending at 24 ms, and wakes at 25 ms.
#[tokio::test]
async fn n_hold_failure_floor_requires_full_twenty_five_ms_and_forwards_sleep_through_arc() {
    let raw = Arc::new(ControlledMonotonic::at_millis(0));
    let erased: Arc<dyn MonotonicClock> = Arc::new(Arc::clone(&raw));
    let started = erased.monotonic();
    let mut context = Context::from_waker(Waker::noop());

    let mut floor_wait = Box::pin(hold_failure_floor(FailureFloor::DEFAULT, erased.as_ref(), started));
    assert!(matches!(floor_wait.as_mut().poll(&mut context), Poll::Pending));
    assert_eq!(raw.sleeps(), [Duration::from_millis(25)]);

    raw.advance_millis(24);
    assert!(
        matches!(floor_wait.as_mut().poll(&mut context), Poll::Pending),
        "floor wait completed at 24 ms before the 25 ms floor elapsed"
    );

    raw.advance_millis(1);
    floor_wait.await;
}

/// Negative (two-directional control) — 26 ms elapsed and a zero floor invoke `sleep` zero times
/// and complete on poll 1.
#[test]
fn n_hold_failure_floor_skips_sleep_at_twenty_six_ms_and_zero_floor() {
    let clock = ControlledMonotonic::at_millis(0);
    let started = clock.monotonic();
    let mut context = Context::from_waker(Waker::noop());

    let mut zero = Box::pin(hold_failure_floor(FailureFloor::new(Duration::ZERO), &clock, started));
    assert!(matches!(zero.as_mut().poll(&mut context), Poll::Ready(())));

    clock.advance_millis(26);
    let mut elapsed = Box::pin(hold_failure_floor(FailureFloor::DEFAULT, &clock, started));
    assert!(matches!(elapsed.as_mut().poll(&mut context), Poll::Ready(())));
    assert!(clock.sleeps().is_empty(), "no sleep should be armed once the floor is satisfied");
}

/// Positive — default `MonotonicClock::sleep` on `ManualMonotonic` still resolves through the
/// runtime-independent OS timer when awaited to completion (preserving fail-closed deployment
/// behavior when a frozen `ManualMonotonic` is installed without overriding `sleep`).
#[tokio::test]
async fn default_monotonic_sleep_resolves_to_completion_on_manual_monotonic() {
    let clock = crate::clock::ManualMonotonic::at_millis(0);
    let started = clock.monotonic();
    hold_failure_floor(FailureFloor::new(Duration::from_millis(5)), &clock, started).await;
}
