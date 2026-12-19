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

//! Deterministic monotonic-clock controls for CORS preflight failure-floor enforcement (#1580).
//!
//! Responsible for: the counting [`ManualMonotonic`] spy used by `cors_runtime` to prove every
//! preflight refusal enters `hold_failure_floor` without real-clock scheduler sensitivity, plus
//! two-directional boundary controls proving both pending and ready outcomes.
//! NOT responsible for: CORS rule matching, cache eviction, or headerless OPTIONS wire shape.
//! Upstream: `super` (`cors_runtime`). Downstream: `rustfs_gateway::S3Service`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rustfs_gateway::{ManualMonotonic, MonotonicClock, MonotonicNow};

use super::*;

struct SleepControl {
    pause_on_sleep: Duration,
    sleeps: Vec<Duration>,
    next_id: u64,
    waiters: Vec<(u64, u64, Option<Waker>)>,
}

/// A [`MonotonicClock`] backed by [`ManualMonotonic`] that counts every reading and drives
/// [`MonotonicClock::sleep`] deterministically from [`Self::advance_millis`].
///
/// Keeping both elapsed readings and sleeps on the same manual clock eliminates the 1 ms real-timer
/// race where `futures_timer::Delay::new(1 ms)` wakes its OS helper thread before poll 1 inspects
/// the timer state (#1580). Counting reads distinguishes entering `hold_failure_floor` (2 reads:
/// entry timestamp + floor evaluation) from suspending on an earlier future such as `NeverSource`
/// (1 read until timeout, then 2 reads once `hold_failure_floor` runs).
#[derive(Clone)]
pub(super) struct CountingMonotonic {
    inner: Arc<ManualMonotonic>,
    reads: Arc<AtomicUsize>,
    sleep_control: Arc<Mutex<SleepControl>>,
}

impl CountingMonotonic {
    pub(super) fn at_millis(millis: u64) -> Self {
        Self {
            inner: Arc::new(ManualMonotonic::at_millis(millis)),
            reads: Arc::new(AtomicUsize::new(0)),
            sleep_control: Arc::new(Mutex::new(SleepControl {
                pause_on_sleep: Duration::ZERO,
                sleeps: Vec::new(),
                next_id: 0,
                waiters: Vec::new(),
            })),
        }
    }

    pub(super) fn with_pause_on_sleep(self, pause: Duration) -> Self {
        self.sleep_control.lock().expect("sleep control lock").pause_on_sleep = pause;
        self
    }

    pub(super) fn readings(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    pub(super) fn sleeps(&self) -> Vec<Duration> {
        self.sleep_control.lock().expect("sleep control lock").sleeps.clone()
    }

    pub(super) fn reset_observations(&self) {
        self.reads.store(0, Ordering::SeqCst);
        self.sleep_control.lock().expect("sleep control lock").sleeps.clear();
    }

    pub(super) fn advance_millis(&self, by: u64) {
        self.inner.advance_millis(by);
        let now = self.inner.monotonic().millis();
        let ready: Vec<Waker> = {
            let mut control = self.sleep_control.lock().expect("sleep control lock");
            let mut ready = Vec::new();
            for (_, wake_at, waker) in &mut control.waiters {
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
}

struct ManualSleep {
    inner: Arc<ManualMonotonic>,
    sleep_control: Arc<Mutex<SleepControl>>,
    id: u64,
    wake_at: u64,
}

impl Future for ManualSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let now = self.inner.monotonic().millis();
        let mut control = self.sleep_control.lock().expect("sleep control lock");
        if now >= self.wake_at {
            control.waiters.retain(|(id, _, _)| *id != self.id);
            return Poll::Ready(());
        }
        if let Some((_, _, slot)) = control.waiters.iter_mut().find(|(id, _, _)| *id == self.id) {
            *slot = Some(cx.waker().clone());
        } else {
            control.waiters.push((self.id, self.wake_at, Some(cx.waker().clone())));
        }
        Poll::Pending
    }
}

impl Drop for ManualSleep {
    fn drop(&mut self) {
        if let Ok(mut control) = self.sleep_control.lock() {
            control.waiters.retain(|(id, _, _)| *id != self.id);
        }
    }
}

impl MonotonicClock for CountingMonotonic {
    fn monotonic(&self) -> MonotonicNow {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.monotonic()
    }

    fn sleep(&self, duration: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
        let now = self.inner.monotonic().millis();
        let (id, wake_at, pause) = {
            let mut control = self.sleep_control.lock().expect("sleep control lock");
            control.sleeps.push(duration);
            let id = control.next_id;
            control.next_id = control.next_id.saturating_add(1);
            let add_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
            (id, now.saturating_add(add_ms), control.pause_on_sleep)
        };
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
        Box::pin(ManualSleep {
            inner: Arc::clone(&self.inner),
            sleep_control: Arc::clone(&self.sleep_control),
            id,
            wake_at,
        })
    }
}

/// Asserts that an immediate preflight refusal enters `hold_failure_floor` on its first poll,
/// requests `expected_sleep`, stays pending until `clock` advances by `expected_sleep`, and
/// returns the uniform `403` + `Vary: origin` refusal.
pub(super) async fn assert_immediate_refusal_enters_failure_floor(
    label: &str,
    clock: &CountingMonotonic,
    future: impl Future<Output = WireResponse>,
) {
    assert_immediate_refusal_waits_exact_floor(label, clock, Duration::from_millis(25), future).await;
}

pub(super) async fn assert_immediate_refusal_waits_exact_floor(
    label: &str,
    clock: &CountingMonotonic,
    expected_sleep: Duration,
    future: impl Future<Output = WireResponse>,
) {
    clock.reset_observations();
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    if matches!(future.as_mut().poll(&mut context), Poll::Ready(_)) {
        let readings = clock.readings();
        if readings < 2 {
            panic!("{label}: preflight refusal completed before entering the shared failure floor (clock readings={readings})");
        }
        panic!(
            "{label}: preflight refusal entered the shared failure floor (clock readings={readings}), but its wait completed on poll 1"
        );
    }
    assert_eq!(
        clock.readings(),
        2,
        "{label}: expected 2 monotonic clock reads (entry + hold_failure_floor) on poll 1"
    );
    assert_eq!(
        clock.sleeps(),
        [expected_sleep],
        "{label}: expected hold_failure_floor to request {expected_sleep:?}"
    );
    let owed_ms = u64::try_from(expected_sleep.as_millis()).expect("millisecond test floor");
    if owed_ms > 1 {
        clock.advance_millis(owed_ms - 1);
        assert!(
            matches!(future.as_mut().poll(&mut context), Poll::Pending),
            "{label}: preflight refusal completed 1 ms before its {owed_ms} ms floor wait elapsed"
        );
        clock.advance_millis(1);
    } else {
        assert!(
            matches!(future.as_mut().poll(&mut context), Poll::Pending),
            "{label}: preflight refusal completed before advancing its 1 ms quantized floor wait"
        );
        clock.advance_millis(owed_ms);
    }
    let response = future.await;
    assert_eq!(response.status().as_u16(), 403, "{label}: expected uniform 403 refusal");
    assert_eq!(header(&response, "vary").as_deref(), Some("origin"), "{label}: expected Vary: origin");
    assert_eq!(clock.readings(), 2, "{label}: unexpected extra monotonic clock reads on completion");
}

/// Asserts that a source-timeout preflight refusal suspends on the source first (1 clock reading)
/// and then enters `hold_failure_floor` once the source times out (2nd clock reading) before
/// returning the uniform `403` + `Vary: origin` refusal.
pub(super) async fn assert_timeout_refusal_enters_failure_floor(
    label: &str,
    clock: &CountingMonotonic,
    future: impl Future<Output = WireResponse>,
) {
    clock.reset_observations();
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(Waker::noop());
    assert!(
        matches!(future.as_mut().poll(&mut context), Poll::Pending),
        "{label}: source-timeout refusal completed immediately on poll 1"
    );
    assert_eq!(
        clock.readings(),
        1,
        "{label}: poll 1 should suspend on NeverSource before hold_failure_floor runs"
    );
    assert!(
        clock.sleeps().is_empty(),
        "{label}: poll 1 must not arm hold_failure_floor before NeverSource times out"
    );
    let clock_driver = clock.clone();
    let unblocker = std::thread::spawn(move || {
        while clock_driver.sleeps().is_empty() {
            std::thread::sleep(Duration::from_millis(5));
        }
        clock_driver.advance_millis(25);
    });
    let response = future.await;
    unblocker.join().expect("floor unblocker joins");
    assert_eq!(response.status().as_u16(), 403, "{label}: expected uniform 403 refusal");
    assert_eq!(header(&response, "vary").as_deref(), Some("origin"), "{label}: expected Vary: origin");
    assert_eq!(
        clock.readings(),
        2,
        "{label}: post-timeout refusal never entered hold_failure_floor to evaluate elapsed time"
    );
    assert_eq!(
        clock.sleeps(),
        [Duration::from_millis(25)],
        "{label}: post-timeout refusal on frozen clock must wait the full 25 ms floor"
    );
}

/// A `CorsSource` that advances the test's deterministic monotonic clock during `load` and returns
/// `Ok(None)` (`MissingDocument`), modelling a source read whose elapsed time is controlled exactly.
struct AdvancingSource {
    clock: CountingMonotonic,
    advance_ms: u64,
}

impl CorsSource for AdvancingSource {
    fn load<'a>(&'a self, _bucket: &'a BucketName) -> BoxFuture<'a, Result<Option<CorsConfiguration>, CorsSourceError>> {
        self.clock.advance_millis(self.advance_ms);
        Box::pin(async { Ok(None) })
    }
}

/// A `CorsSource` that stalls the thread on wall time beyond the 25 ms default floor while leaving
/// the injected [`CountingMonotonic`] frozen, reproducing the CI scheduler pause from #1580.
struct StalledSyncSource;

impl CorsSource for StalledSyncSource {
    fn load<'a>(&'a self, _bucket: &'a BucketName) -> BoxFuture<'a, Result<Option<CorsConfiguration>, CorsSourceError>> {
        std::thread::sleep(Duration::from_millis(35));
        Box::pin(async { Ok(None) })
    }
}

/// Negative — with a 25 ms monotonic advance during the source read, millisecond quantization
/// (`(25 - 1) = 24 ms < 25 ms`) still owes 1 ms of floor wait, so poll 1 must remain `Pending`
/// and request a 1 ms sleep.
#[tokio::test]
async fn n_preflight_refusal_still_pends_at_twenty_five_ms_quantized_boundary() {
    let clock = CountingMonotonic::at_millis(0);
    let built = build_with_source_and_clock(
        AdvancingSource {
            clock: clock.clone(),
            advance_ms: 25,
        },
        Arc::new(AtomicUsize::new(0)),
        CorsPolicy::default(),
        None,
        clock.clone(),
    );
    assert_immediate_refusal_waits_exact_floor(
        "25ms-quantized-boundary",
        &clock,
        Duration::from_millis(1),
        send(
            &built.service,
            "OPTIONS",
            PREFLIGHT,
            &[("origin", NAMED), ("access-control-request-method", "PUT")],
        ),
    )
    .await;
}

/// Negative — controlled reproduction for the #1580 CI flake on main `9a90d2e7`: even when an OS
/// scheduler pause of 20 ms lands inside `sleep(1 ms)` creation right before poll 1 inspects the
/// sleep future, the 25 ms quantized boundary still pends on poll 1 and completes only when the
/// monotonic clock advances by the owed 1 ms.
#[tokio::test]
async fn n_twenty_five_ms_boundary_stays_pending_across_sleep_creation_preemption() {
    let clock = CountingMonotonic::at_millis(0).with_pause_on_sleep(Duration::from_millis(20));
    let built = build_with_source_and_clock(
        AdvancingSource {
            clock: clock.clone(),
            advance_ms: 25,
        },
        Arc::new(AtomicUsize::new(0)),
        CorsPolicy::default(),
        None,
        clock.clone(),
    );
    assert_immediate_refusal_waits_exact_floor(
        "25ms-boundary-preempted",
        &clock,
        Duration::from_millis(1),
        send(
            &built.service,
            "OPTIONS",
            PREFLIGHT,
            &[("origin", NAMED), ("access-control-request-method", "PUT")],
        ),
    )
    .await;
}

/// Negative (two-directional control) — once elapsed time reaches 26 ms (`(26 - 1) = 25 ms >= 25 ms`),
/// `failure_floor_remaining` returns `None` and poll 1 completes immediately with `Poll::Ready`.
/// This proves the `Poll::Pending` asserted for every refusal case comes from `hold_failure_floor`
/// and not from an unrelated async yield in the pipeline.
#[tokio::test]
async fn n_preflight_refusal_completes_on_first_poll_when_elapsed_reaches_twenty_six_ms() {
    let clock = CountingMonotonic::at_millis(0);
    let built = build_with_source_and_clock(
        AdvancingSource {
            clock: clock.clone(),
            advance_ms: 26,
        },
        Arc::new(AtomicUsize::new(0)),
        CorsPolicy::default(),
        None,
        clock.clone(),
    );
    clock.reset_observations();
    let mut future = Box::pin(send(
        &built.service,
        "OPTIONS",
        PREFLIGHT,
        &[("origin", NAMED), ("access-control-request-method", "PUT")],
    ));
    let mut context = Context::from_waker(Waker::noop());
    let response = match future.as_mut().poll(&mut context) {
        Poll::Ready(response) => response,
        Poll::Pending => panic!("preflight refusal waited past a 26ms elapsed reading"),
    };
    assert_eq!(response.status().as_u16(), 403);
    assert_eq!(header(&response, "vary").as_deref(), Some("origin"));
    assert_eq!(clock.readings(), 2, "hold_failure_floor must still read the monotonic clock");
    assert!(clock.sleeps().is_empty(), "satisfied floor must not arm a sleep");
}

/// Negative — reproduces the CI scheduler pause from #1580: even when the thread is stalled for
/// 35 ms (exceeding the 25 ms default floor) between `started` and `hold_failure_floor`, a frozen
/// deterministic clock keeps elapsed time at 0 ms so poll 1 still enters the floor cleanly.
#[tokio::test]
async fn n_frozen_monotonic_clock_holds_failure_floor_even_after_host_pause() {
    let clock = CountingMonotonic::at_millis(0);
    let built = build_with_source_and_clock(
        StalledSyncSource,
        Arc::new(AtomicUsize::new(0)),
        CorsPolicy::default(),
        None,
        clock.clone(),
    );
    assert_immediate_refusal_enters_failure_floor(
        "host-pause-35ms",
        &clock,
        send(
            &built.service,
            "OPTIONS",
            PREFLIGHT,
            &[("origin", NAMED), ("access-control-request-method", "PUT")],
        ),
    )
    .await;
}

/// Positive — an allowed preflight does not enter `hold_failure_floor`: poll 1 completes
/// immediately with `200` and reads the monotonic clock only once (at `serve_preflight` entry).
#[tokio::test]
async fn an_allowed_preflight_completes_on_first_poll_without_entering_failure_floor() {
    let clock = CountingMonotonic::at_millis(0);
    let reads = Arc::new(AtomicUsize::new(0));
    let built = build_with_source_and_clock(
        CountingSource::new(&reads, &[NAMED], &["PUT"]),
        reads,
        CorsPolicy::default(),
        None,
        clock.clone(),
    );
    clock.reset_observations();
    let mut future = Box::pin(send(
        &built.service,
        "OPTIONS",
        PREFLIGHT,
        &[("origin", NAMED), ("access-control-request-method", "PUT")],
    ));
    let mut context = Context::from_waker(Waker::noop());
    let response = match future.as_mut().poll(&mut context) {
        Poll::Ready(response) => response,
        Poll::Pending => panic!("an allowed preflight unexpectedly entered a pending wait"),
    };
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(clock.readings(), 1, "an allowed preflight must not evaluate hold_failure_floor");
    assert!(clock.sleeps().is_empty(), "an allowed preflight must not arm a floor sleep");
}
