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

//! The mandatory boundary around an unauthenticated credential lookup.
//!
//! Responsible for: the hard deadline, provider panic isolation, bounded jittered negative cache,
//! and outcome counters. NOT responsible for: credential values and provider semantics
//! (`super::credentials`), signature verification (`super::authenticator`), or per-IP quotas
//! (`super::governor`). Upstream: a deployment's [`CredentialProvider`]. Downstream:
//! [`super::SigV4Authenticator`].

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_timer::Delay;
use rustfs_gateway_core::BoxFuture;
use rustfs_gateway_http::crypto::Sha256;
use rustfs_gateway_sig::timing::LookupBudget;

use crate::clock::{MonotonicClock, MonotonicNow, SystemMonotonic};

use super::credentials::{CredentialLookup, CredentialLookupContext, CredentialProvider, ProviderError, SessionSurface};

/// Framework defaults for the hard timeout and bounded negative cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredentialGuardConfig {
    /// Timeout and jittered negative-cache lifetime shared with the signature timing contract.
    pub budget: LookupBudget,
    /// Maximum negative entries. Zero disables negative caching.
    pub negative_entries: usize,
}

/// # Security
///
/// Lookup timeout and bounded negative caching are enabled so forged identities cannot amplify
/// provider work without limit.
impl Default for CredentialGuardConfig {
    /// One-second timeout, 30-second negative TTL, 0–30-second deterministic jitter, 4096 entries.
    fn default() -> Self {
        Self {
            budget: LookupBudget::DEFAULT,
            negative_entries: 4096,
        }
    }
}

/// A snapshot of provider outcomes useful to metrics exporters.
///
/// # Security
///
/// The default is an all-zero observation only. It neither resets the live counters nor changes
/// lookup admission, caching, or timeout behaviour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProviderMetrics {
    /// Backend errors observed.
    pub backend_errors: u64,
    /// Hard timeouts observed.
    pub timeouts: u64,
    /// Provider panics isolated.
    pub panics: u64,
    /// Lookups served by the negative cache.
    pub negative_cache_hits: u64,
}

#[derive(Default)]
struct GuardMetrics {
    backend_errors: AtomicU64,
    timeouts: AtomicU64,
    panics: AtomicU64,
    negative_cache_hits: AtomicU64,
}

/// Missing keys and when each stops being served, with their insertion order for eviction.
///
/// Every operation is O(1) amortised under the lock, because every request's credential lookup
/// takes it before its signature is checked, and forged keys keep the cache full
/// (rustfs/gateway#1221). An expired entry stays until its key is cached again or its turn to be
/// evicted comes; nothing scans the cache.
#[derive(Default)]
struct NegativeCache {
    entries: HashMap<String, NegativeEntry>,
    /// Insertion order, oldest first. A slot whose generation no longer matches its key's entry is
    /// stale — the key was dropped or cached again since — and is skipped, never evicted by.
    order: VecDeque<(String, u64)>,
    next_generation: u64,
}

#[derive(Clone, Copy)]
struct NegativeEntry {
    expiry: MonotonicNow,
    generation: u64,
}

impl NegativeCache {
    fn fresh(&self, access_key_id: &str, now: MonotonicNow) -> bool {
        self.entries.get(access_key_id).is_some_and(|entry| entry.expiry > now)
    }

    fn insert(&mut self, access_key_id: &str, expiry: MonotonicNow, capacity: usize) {
        let generation = self.next_generation;
        self.next_generation = self.next_generation.wrapping_add(1);
        self.entries
            .insert(access_key_id.to_owned(), NegativeEntry { expiry, generation });
        self.order.push_back((access_key_id.to_owned(), generation));
        while self.entries.len() > capacity {
            let Some((oldest, generation)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&oldest).is_some_and(|entry| entry.generation == generation) {
                self.entries.remove(&oldest);
            }
        }
        // Stale slots accumulate when keys are cached again or dropped on lookup. Compacting only
        // once they outnumber the live entries keeps the order bounded at twice the capacity for
        // O(1) amortised cost.
        if self.order.len() > capacity.saturating_mul(2) {
            let entries = &self.entries;
            self.order
                .retain(|(key, generation)| entries.get(key).is_some_and(|entry| entry.generation == *generation));
        }
    }
}

/// Mandatory protection for an unauthenticated credential lookup: deadline, panic boundary and
/// a bounded, jittered `NotFound` cache. Provider errors are never cached; positive caching is
/// intentionally absent so key rotation is visible on the next request.
pub struct GuardedCredentialProvider {
    inner: Arc<dyn CredentialProvider>,
    config: CredentialGuardConfig,
    clock: Arc<dyn MonotonicClock>,
    /// One-way latch flipped `true` once the first negative entry is stored in `cache`.
    /// Avoids `cache` lock contention and monotonic clock reads before the negative cache has ever
    /// been populated (and permanently when negative caching is disabled).
    has_negative_entries: AtomicBool,
    cache: Mutex<NegativeCache>,
    metrics: GuardMetrics,
}

impl core::fmt::Debug for GuardedCredentialProvider {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GuardedCredentialProvider")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GuardedCredentialProvider {
    /// Wraps a provider with [`CredentialGuardConfig::default`].
    #[must_use]
    pub fn new(inner: Arc<dyn CredentialProvider>) -> Self {
        Self::with_config(inner, CredentialGuardConfig::default())
    }

    /// Wraps a provider with an explicit posture.
    #[must_use]
    pub fn with_config(inner: Arc<dyn CredentialProvider>, config: CredentialGuardConfig) -> Self {
        Self {
            inner,
            config,
            clock: Arc::new(SystemMonotonic::new()),
            has_negative_entries: AtomicBool::new(false),
            cache: Mutex::new(NegativeCache::default()),
            metrics: GuardMetrics::default(),
        }
    }

    /// The protection settings in force.
    #[must_use]
    pub const fn config(&self) -> &CredentialGuardConfig {
        &self.config
    }

    /// Current metric counters.
    #[must_use]
    pub fn metrics(&self) -> ProviderMetrics {
        ProviderMetrics {
            backend_errors: self.metrics.backend_errors.load(Ordering::Relaxed),
            timeouts: self.metrics.timeouts.load(Ordering::Relaxed),
            panics: self.metrics.panics.load(Ordering::Relaxed),
            negative_cache_hits: self.metrics.negative_cache_hits.load(Ordering::Relaxed),
        }
    }

    fn caches_negatives(&self) -> bool {
        self.config.negative_entries > 0 && !self.config.budget.negative_ttl().is_zero()
    }

    fn is_fresh_negative(&self, access_key_id: &str) -> bool {
        if !self.has_negative_entries.load(Ordering::Acquire) {
            return false;
        }
        let now = self.clock.monotonic();
        let Ok(cache) = self.cache.lock() else {
            return false;
        };
        cache.fresh(access_key_id, now)
    }

    fn store_negative(&self, access_key_id: &str) {
        if !self.caches_negatives() {
            return;
        }
        let now = self.clock.monotonic();
        let Ok(mut cache) = self.cache.lock() else {
            return;
        };
        let lifetime_millis = u64::try_from(self.negative_lifetime(access_key_id).as_millis()).unwrap_or(u64::MAX);
        let expiry = MonotonicNow::from_millis(now.millis().saturating_add(lifetime_millis));
        cache.insert(access_key_id, expiry, self.config.negative_entries);
        self.has_negative_entries.store(true, Ordering::Release);
    }

    /// Effective lifetime for one missing key, including deterministic jitter.
    #[must_use]
    pub fn negative_lifetime(&self, access_key_id: &str) -> Duration {
        let width = self.config.budget.negative_ttl_jitter().as_nanos();
        if width == 0 {
            return self.config.budget.negative_ttl();
        }
        let spread = u128::from(fnv1a(access_key_id.as_bytes())) % width;
        self.config
            .budget
            .negative_ttl()
            .saturating_add(Duration::from_nanos(u64::try_from(spread).unwrap_or(u64::MAX)))
    }

    fn record_error(&self, error: ProviderError) {
        match error {
            ProviderError::Timeout => self.metrics.timeouts.fetch_add(1, Ordering::Relaxed),
            ProviderError::Panicked => self.metrics.panics.fetch_add(1, Ordering::Relaxed),
            ProviderError::Backend | ProviderError::Unavailable => self.metrics.backend_errors.fetch_add(1, Ordering::Relaxed),
        };
    }
}

impl CredentialProvider for GuardedCredentialProvider {
    fn lookup<'a>(&'a self, access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        if self.is_fresh_negative(access_key_id) {
            self.metrics.negative_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Box::pin(async { Ok(CredentialLookup::NotFound) });
        }

        let started = catch_unwind(AssertUnwindSafe(|| self.inner.lookup(access_key_id)));
        Box::pin(async move {
            let result = match started {
                Ok(future) => lookup_before_deadline(future, self.config.budget.timeout()).await,
                Err(_) => Err(ProviderError::Panicked),
            };
            match result {
                Ok(CredentialLookup::NotFound) => {
                    self.store_negative(access_key_id);
                    Ok(CredentialLookup::NotFound)
                }
                Ok(found @ CredentialLookup::Found(_)) => Ok(found),
                Err(error) => {
                    self.record_error(error);
                    Err(error)
                }
            }
        })
    }

    fn lookup_with_context<'a>(
        &'a self,
        ctx: &'a CredentialLookupContext<'a>,
    ) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
        // Negative caching stays enabled on every wire surface (including S3 Express) so forged
        // `x-amz-s3session-token` requests cannot bypass the guard. S3 Express entries are keyed
        // by a digest of `(access_key_id, session_surface, bucket, session_token)` so a wrong-
        // bucket or tampered-token miss cannot poison a legitimate token under the same key.
        let cache_key = negative_cache_key(ctx);
        if self.is_fresh_negative(&cache_key) {
            self.metrics.negative_cache_hits.fetch_add(1, Ordering::Relaxed);
            return Box::pin(async { Ok(CredentialLookup::NotFound) });
        }

        let started = catch_unwind(AssertUnwindSafe(|| self.inner.lookup_with_context(ctx)));
        Box::pin(async move {
            let result = match started {
                Ok(future) => lookup_before_deadline(future, self.config.budget.timeout()).await,
                Err(_) => Err(ProviderError::Panicked),
            };
            match result {
                Ok(CredentialLookup::NotFound) => {
                    self.store_negative(&cache_key);
                    Ok(CredentialLookup::NotFound)
                }
                Ok(found @ CredentialLookup::Found(_)) => Ok(found),
                Err(error) => {
                    self.record_error(error);
                    Err(error)
                }
            }
        })
    }
}

struct PanicBoundary<'a> {
    inner: BoxFuture<'a, Result<CredentialLookup, ProviderError>>,
}

impl Future for PanicBoundary<'_> {
    type Output = Result<CredentialLookup, ProviderError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        catch_unwind(AssertUnwindSafe(|| self.inner.as_mut().poll(cx))).unwrap_or(Poll::Ready(Err(ProviderError::Panicked)))
    }
}

async fn lookup_before_deadline(
    future: BoxFuture<'_, Result<CredentialLookup, ProviderError>>,
    timeout: Duration,
) -> Result<CredentialLookup, ProviderError> {
    let lookup = std::pin::pin!(PanicBoundary { inner: future });
    crate::request_deadline::race_after_first_poll(lookup, timeout, Delay::new)
        .await
        .unwrap_or(Err(ProviderError::Timeout))
}

fn negative_cache_key<'a>(ctx: &'a CredentialLookupContext<'a>) -> Cow<'a, str> {
    if ctx.session_surface != Some(SessionSurface::S3Express) {
        return Cow::Borrowed(ctx.access_key_id);
    }
    let mut hasher = Sha256::new();
    let feed = |hasher: &mut Sha256, field: &[u8]| {
        hasher.update(&(field.len() as u64).to_be_bytes());
        hasher.update(field);
    };
    let feed_opt = |hasher: &mut Sha256, field: Option<&str>| match field {
        Some(value) => {
            hasher.update(&[1]);
            feed(hasher, value.as_bytes());
        }
        None => hasher.update(&[0]),
    };
    feed(&mut hasher, b"s3express");
    feed(&mut hasher, ctx.access_key_id.as_bytes());
    feed(&mut hasher, ctx.host_class.as_str().as_bytes());
    feed(&mut hasher, ctx.sig_service.as_str().as_bytes());
    feed_opt(&mut hasher, ctx.bucket);
    feed_opt(&mut hasher, ctx.session_token);
    let digest = hasher.finalize();
    // Leading NUL cannot appear in a valid AWS AccessKeyId, keeping namespaces disjoint.
    let mut key = String::with_capacity(5 + 64);
    key.push_str("\0s3e:");
    for byte in digest {
        let _ = write!(&mut key, "{byte:02x}");
    }
    Cow::Owned(key)
}

fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct CountingMiss(AtomicUsize);

    impl CredentialProvider for CountingMiss {
        fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(CredentialLookup::NotFound) })
        }
    }

    /// Positive — one missing key is loaded once and then served from the default negative cache.
    #[tokio::test]
    async fn a_repeated_missing_key_does_not_amplify_to_the_backend() {
        let inner = Arc::new(CountingMiss(AtomicUsize::new(0)));
        let guarded = GuardedCredentialProvider::new(Arc::clone(&inner) as Arc<dyn CredentialProvider>);
        for _ in 0..100 {
            assert!(matches!(guarded.lookup("AKIDMISSING").await, Ok(CredentialLookup::NotFound)));
        }
        assert_eq!(inner.0.load(Ordering::SeqCst), 1);
        assert_eq!(guarded.metrics().negative_cache_hits, 99);
    }

    struct Broken(AtomicUsize);

    impl CredentialProvider for Broken {
        fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(ProviderError::Backend) })
        }
    }

    /// Negative — backend errors are never inserted into the negative cache.
    #[tokio::test]
    async fn n_provider_errors_are_not_cached() {
        let inner = Arc::new(Broken(AtomicUsize::new(0)));
        let guarded = GuardedCredentialProvider::new(Arc::clone(&inner) as Arc<dyn CredentialProvider>);
        assert!(matches!(guarded.lookup("AKID").await, Err(ProviderError::Backend)));
        assert!(matches!(guarded.lookup("AKID").await, Err(ProviderError::Backend)));
        assert_eq!(inner.0.load(Ordering::SeqCst), 2);
        assert_eq!(guarded.metrics().backend_errors, 2);
    }

    struct Panics;

    impl CredentialProvider for Panics {
        fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
            Box::pin(async { panic!("provider panic fixture") })
        }
    }

    /// Negative — a provider panic becomes a closed provider error.
    #[tokio::test]
    async fn n_provider_panics_are_isolated() {
        let guarded = GuardedCredentialProvider::new(Arc::new(Panics));
        assert!(matches!(guarded.lookup("AKID").await, Err(ProviderError::Panicked)));
        assert_eq!(guarded.metrics().panics, 1);
    }

    struct Never;

    impl CredentialProvider for Never {
        fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
            Box::pin(std::future::pending())
        }
    }

    /// Negative — a provider that never wakes is cut off by the hard timeout.
    #[tokio::test]
    async fn n_a_stalled_provider_is_timed_out() {
        let guarded = GuardedCredentialProvider::with_config(
            Arc::new(Never),
            CredentialGuardConfig {
                budget: LookupBudget::new(Duration::from_millis(5), Duration::from_secs(30), Duration::from_secs(30)),
                ..CredentialGuardConfig::default()
            },
        );
        assert!(matches!(guarded.lookup("AKID").await, Err(ProviderError::Timeout)));
        assert_eq!(guarded.metrics().timeouts, 1);
    }

    /// A guard over `CountingMiss` on a clock the test drives, with a fixed 30-second negative
    /// lifetime (no jitter) and room for `entries` keys.
    fn manual(entries: usize) -> (GuardedCredentialProvider, Arc<CountingMiss>, Arc<crate::clock::ManualMonotonic>) {
        let inner = Arc::new(CountingMiss(AtomicUsize::new(0)));
        let clock = Arc::new(crate::clock::ManualMonotonic::at_millis(0));
        let guarded = GuardedCredentialProvider {
            inner: Arc::clone(&inner) as Arc<dyn CredentialProvider>,
            config: CredentialGuardConfig {
                budget: LookupBudget::new(Duration::from_secs(1), Duration::from_secs(30), Duration::ZERO),
                negative_entries: entries,
            },
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            has_negative_entries: AtomicBool::new(false),
            cache: Mutex::new(NegativeCache::default()),
            metrics: GuardMetrics::default(),
        };
        (guarded, inner, clock)
    }

    /// How many times the backend was asked.
    fn calls(inner: &CountingMiss) -> usize {
        inner.0.load(Ordering::SeqCst)
    }

    async fn miss(guarded: &GuardedCredentialProvider, key: &str) {
        assert!(matches!(guarded.lookup(key).await, Ok(CredentialLookup::NotFound)));
    }

    /// Negative — an entry past its lifetime is not served: the backend is asked again.
    #[tokio::test]
    async fn an_expired_negative_entry_is_not_served() {
        let (guarded, inner, clock) = manual(4);
        miss(&guarded, "AKIDGONE").await;
        clock.advance_seconds(29);
        miss(&guarded, "AKIDGONE").await;
        assert_eq!(calls(&inner), 1, "a live entry was not served");
        clock.advance_seconds(1);
        miss(&guarded, "AKIDGONE").await;
        assert_eq!(calls(&inner), 2, "an expired entry was served");
    }

    /// Negative — at capacity the oldest key is the one evicted, and only it.
    #[tokio::test]
    async fn the_oldest_negative_entry_is_evicted_first() {
        let (guarded, inner, _clock) = manual(2);
        for key in ["AKIDA", "AKIDB", "AKIDC"] {
            miss(&guarded, key).await;
        }
        assert_eq!(calls(&inner), 3);
        miss(&guarded, "AKIDB").await;
        miss(&guarded, "AKIDC").await;
        assert_eq!(calls(&inner), 3, "a younger key was evicted");
        miss(&guarded, "AKIDA").await;
        assert_eq!(calls(&inner), 4, "the oldest key outlived the capacity");
    }

    /// Negative — a key cached again after it expired is not evicted by the slot its first entry
    /// left behind: with room for two keys and only two cached, both are served.
    #[tokio::test]
    async fn a_key_cached_again_after_expiry_is_not_evicted_by_its_old_slot() {
        let (guarded, inner, clock) = manual(2);
        miss(&guarded, "AKIDAGAIN").await;
        clock.advance_seconds(30);
        miss(&guarded, "AKIDAGAIN").await;
        miss(&guarded, "AKIDOTHER").await;
        assert_eq!(calls(&inner), 3);
        miss(&guarded, "AKIDAGAIN").await;
        miss(&guarded, "AKIDOTHER").await;
        assert_eq!(calls(&inner), 3, "a live entry was evicted under capacity");
    }

    /// Negative — eviction skips a slot its key has outlived: A was cached, expired and was cached
    /// again after B, so B is the oldest live key and the one a third key evicts, not A.
    #[tokio::test]
    async fn a_stale_slot_is_skipped_so_the_oldest_live_key_is_evicted() {
        let (guarded, inner, clock) = manual(2);
        miss(&guarded, "AKIDA").await;
        clock.advance_seconds(20);
        miss(&guarded, "AKIDB").await;
        clock.advance_seconds(10);
        miss(&guarded, "AKIDA").await;
        miss(&guarded, "AKIDC").await;
        assert_eq!(calls(&inner), 4);
        miss(&guarded, "AKIDA").await;
        miss(&guarded, "AKIDC").await;
        assert_eq!(calls(&inner), 4, "the key cached last but one was evicted");
        miss(&guarded, "AKIDB").await;
        assert_eq!(calls(&inner), 5, "the oldest live key outlived the capacity");
    }

    /// Negative — a stream of distinct forged keys leaves the cache at its capacity, however long
    /// the stream runs.
    #[tokio::test]
    async fn distinct_forged_keys_leave_the_cache_at_its_capacity() {
        let (guarded, _inner, _clock) = manual(8);
        for round in 0..4_000_u64 {
            miss(&guarded, &format!("AKIDFORGED{round}")).await;
        }
        let cache = guarded.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cache.entries.len(), 8);
        assert_eq!(cache.order.len(), 8, "eviction left order slots behind");
    }

    /// Negative — keys cached again and again after they expire leave the eviction bookkeeping
    /// bounded by twice the capacity, although nothing is evicted: every stale slot is dropped.
    #[tokio::test]
    async fn keys_cached_again_leave_the_eviction_order_bounded() {
        let (guarded, inner, clock) = manual(8);
        for round in 0..1_000_u64 {
            miss(&guarded, &format!("AKIDAGAIN{}", round % 3)).await;
            clock.advance_seconds(31);
        }
        assert_eq!(calls(&inner), 1_000, "an expired entry was served");
        let cache = guarded.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(cache.entries.len(), 3);
        assert!(cache.order.len() <= 16, "{} order slots kept for a capacity of 8", cache.order.len());
    }

    struct CountingClock {
        inner: crate::clock::ManualMonotonic,
        reads: Mutex<usize>,
    }

    impl CountingClock {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                inner: crate::clock::ManualMonotonic::at_millis(0),
                reads: Mutex::new(0),
            })
        }

        fn reads(&self) -> usize {
            *self.reads.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    impl MonotonicClock for CountingClock {
        fn monotonic(&self) -> MonotonicNow {
            *self.reads.lock().unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
            self.inner.monotonic()
        }
    }

    struct ImmediateFound;

    impl CredentialProvider for ImmediateFound {
        fn lookup<'a>(&'a self, access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
            let creds = crate::ext::Credentials::new(access_key_id, b"secret-key-fixture")
                .unwrap_or_else(|err| panic!("valid credentials fixture: {err}"));
            Box::pin(async move { Ok(CredentialLookup::Found(creds)) })
        }
    }

    /// Negative — an empty negative cache skips the monotonic clock and cache lock on `Found`.
    #[tokio::test]
    async fn n_empty_negative_cache_skips_clock_on_found() {
        let clock = CountingClock::new();
        let guarded = GuardedCredentialProvider {
            inner: Arc::new(ImmediateFound),
            config: CredentialGuardConfig::default(),
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            has_negative_entries: AtomicBool::new(false),
            cache: Mutex::new(NegativeCache::default()),
            metrics: GuardMetrics::default(),
        };
        for _ in 0..8 {
            assert!(matches!(guarded.lookup("AKIDVALID").await, Ok(CredentialLookup::Found(_))));
        }
        assert_eq!(
            clock.reads(),
            0,
            "empty negative cache must not read the monotonic clock on Found lookups"
        );
    }

    /// Negative — a disabled negative cache (`negative_entries == 0`) never reads the clock even
    /// after `NotFound` responses.
    #[tokio::test]
    async fn n_disabled_negative_cache_skips_clock_even_after_miss() {
        let inner = Arc::new(CountingMiss(AtomicUsize::new(0)));
        let clock = CountingClock::new();
        let guarded = GuardedCredentialProvider {
            inner: Arc::clone(&inner) as Arc<dyn CredentialProvider>,
            config: CredentialGuardConfig {
                budget: LookupBudget::DEFAULT,
                negative_entries: 0,
            },
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            has_negative_entries: AtomicBool::new(false),
            cache: Mutex::new(NegativeCache::default()),
            metrics: GuardMetrics::default(),
        };
        miss(&guarded, "AKIDDISABLED").await;
        miss(&guarded, "AKIDDISABLED").await;
        assert_eq!(calls(&inner), 2);
        assert_eq!(clock.reads(), 0, "disabled negative cache must not read the monotonic clock");
    }

    /// Negative — a zero negative-cache TTL never reads the clock or activates the latch after a
    /// miss.
    #[tokio::test]
    async fn n_zero_negative_ttl_skips_clock_even_after_miss() {
        let inner = Arc::new(CountingMiss(AtomicUsize::new(0)));
        let clock = CountingClock::new();
        let guarded = GuardedCredentialProvider {
            inner: Arc::clone(&inner) as Arc<dyn CredentialProvider>,
            config: CredentialGuardConfig {
                budget: LookupBudget::new(Duration::from_secs(1), Duration::ZERO, Duration::ZERO),
                negative_entries: 16,
            },
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            has_negative_entries: AtomicBool::new(false),
            cache: Mutex::new(NegativeCache::default()),
            metrics: GuardMetrics::default(),
        };
        miss(&guarded, "AKIDZEROTTL").await;
        miss(&guarded, "AKIDZEROTTL").await;
        assert_eq!(calls(&inner), 2);
        assert_eq!(clock.reads(), 0, "zero negative TTL must not read the monotonic clock");
    }

    /// Positive — after skipping the clock while empty, the first miss activates the negative
    /// cache, serves subsequent misses from cache, and re-queries after TTL expiry.
    #[tokio::test]
    async fn negative_cache_activates_after_first_miss_and_expires() {
        struct ToggleProvider(Mutex<usize>);
        impl ToggleProvider {
            fn calls(&self) -> usize {
                *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            }
        }
        impl CredentialProvider for ToggleProvider {
            fn lookup<'a>(&'a self, access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
                *self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
                if access_key_id == "AKIDVALID" {
                    let creds = crate::ext::Credentials::new(access_key_id, b"secret-key-fixture")
                        .unwrap_or_else(|err| panic!("valid credentials fixture: {err}"));
                    Box::pin(async move { Ok(CredentialLookup::Found(creds)) })
                } else {
                    Box::pin(async { Ok(CredentialLookup::NotFound) })
                }
            }
        }

        let inner = Arc::new(ToggleProvider(Mutex::new(0)));
        let clock = CountingClock::new();
        let guarded = GuardedCredentialProvider {
            inner: Arc::clone(&inner) as Arc<dyn CredentialProvider>,
            config: CredentialGuardConfig {
                budget: LookupBudget::new(Duration::from_secs(1), Duration::from_secs(30), Duration::ZERO),
                negative_entries: 4,
            },
            clock: Arc::clone(&clock) as Arc<dyn MonotonicClock>,
            has_negative_entries: AtomicBool::new(false),
            cache: Mutex::new(NegativeCache::default()),
            metrics: GuardMetrics::default(),
        };

        assert!(matches!(guarded.lookup("AKIDVALID").await, Ok(CredentialLookup::Found(_))));
        assert_eq!(clock.reads(), 0, "pre-miss Found lookup must skip monotonic clock");

        miss(&guarded, "AKIDMISS").await;
        miss(&guarded, "AKIDMISS").await;
        assert_eq!(inner.calls(), 2, "second miss must hit negative cache");
        assert_eq!(guarded.metrics().negative_cache_hits, 1);

        clock.inner.advance_seconds(30);
        miss(&guarded, "AKIDMISS").await;
        assert_eq!(inner.calls(), 3, "expired miss must re-query backend");
    }

    /// Positive — jitter spreads keys while remaining inside the configured interval.
    #[test]
    fn negative_expiry_is_spread() {
        let guarded = GuardedCredentialProvider::new(Arc::new(CountingMiss(AtomicUsize::new(0))));
        let lifetimes: std::collections::BTreeSet<_> = ["alpha", "beta", "gamma", "delta"]
            .into_iter()
            .map(|key| guarded.negative_lifetime(key))
            .collect();
        assert!(lifetimes.len() > 1);
        assert!(
            lifetimes
                .iter()
                .all(|value| *value >= Duration::from_secs(30) && *value < Duration::from_secs(60))
        );
    }

    /// Positive & negative — S3 Express `NotFound` results ARE negatively cached by a digest of
    /// `(access_key_id, host_class, sig_service, bucket, session_token)` (with explicit `Option`
    /// presence tags) so forged tokens cannot bypass the guard, while a wrong-bucket,
    /// wrong-`HostClass`, wrong-`SigService`, or tampered-token miss cannot poison a legitimate
    /// token under the same key.
    #[tokio::test]
    async fn s3_express_negative_cache_blocks_replay_without_cross_bucket_or_host_class_poisoning() {
        use rustfs_gateway_core::HostClass;
        use rustfs_gateway_sig::SigService;

        struct ExpressSelectiveProvider(AtomicUsize);
        impl CredentialProvider for ExpressSelectiveProvider {
            fn lookup<'a>(&'a self, _access_key_id: &'a str) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(CredentialLookup::NotFound) })
            }
            fn lookup_with_context<'a>(
                &'a self,
                ctx: &'a CredentialLookupContext<'a>,
            ) -> BoxFuture<'a, Result<CredentialLookup, ProviderError>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                if ctx.session_surface == Some(SessionSurface::S3Express)
                    && ctx.host_class == HostClass::S3Express
                    && ctx.sig_service == SigService::S3Express
                    && ctx.access_key_id == "ASIAEXPRESS1"
                    && ctx.bucket == Some("good--use1-az1--x-s3")
                    && ctx.session_token == Some("valid-token")
                {
                    let creds = crate::ext::Credentials::new("ASIAEXPRESS1", b"secret-key-fixture")
                        .unwrap_or_else(|err| panic!("valid credentials fixture: {err}"));
                    Box::pin(async move { Ok(CredentialLookup::Found(creds)) })
                } else {
                    Box::pin(async { Ok(CredentialLookup::NotFound) })
                }
            }
        }

        let inner = Arc::new(ExpressSelectiveProvider(AtomicUsize::new(0)));
        let guarded = GuardedCredentialProvider::new(Arc::clone(&inner) as Arc<dyn CredentialProvider>);

        let forged_ctx = CredentialLookupContext {
            access_key_id: "ASIAEXPRESS1",
            session_token: Some("forged-token"),
            session_surface: Some(SessionSurface::S3Express),
            sig_service: SigService::S3Express,
            bucket: Some("wrong--use1-az1--x-s3"),
            host_class: HostClass::S3Express,
        };
        for _ in 0..50 {
            assert!(matches!(guarded.lookup_with_context(&forged_ctx).await, Ok(CredentialLookup::NotFound)));
        }
        assert_eq!(inner.0.load(Ordering::SeqCst), 1, "repeated forged Express token must hit negative cache");
        assert_eq!(guarded.metrics().negative_cache_hits, 49);

        // Misaddressed request carrying the EXACT valid token + bucket against HostClass::Standard
        // returns NotFound and gets negatively cached ONLY for HostClass::Standard, never poisoning
        // HostClass::S3Express.
        let wrong_host_class_ctx = CredentialLookupContext {
            access_key_id: "ASIAEXPRESS1",
            session_token: Some("valid-token"),
            session_surface: Some(SessionSurface::S3Express),
            sig_service: SigService::S3Express,
            bucket: Some("good--use1-az1--x-s3"),
            host_class: HostClass::Standard,
        };
        assert!(matches!(
            guarded.lookup_with_context(&wrong_host_class_ctx).await,
            Ok(CredentialLookup::NotFound)
        ));
        assert!(matches!(
            guarded.lookup_with_context(&wrong_host_class_ctx).await,
            Ok(CredentialLookup::NotFound)
        ));
        assert_eq!(inner.0.load(Ordering::SeqCst), 2, "repeated wrong-HostClass miss hits negative cache");

        // Same access_key_id/bucket/token with wrong SigService also cannot poison SigService::S3Express.
        let wrong_service_ctx = CredentialLookupContext {
            access_key_id: "ASIAEXPRESS1",
            session_token: Some("valid-token"),
            session_surface: Some(SessionSurface::S3Express),
            sig_service: SigService::S3,
            bucket: Some("good--use1-az1--x-s3"),
            host_class: HostClass::S3Express,
        };
        assert!(matches!(
            guarded.lookup_with_context(&wrong_service_ctx).await,
            Ok(CredentialLookup::NotFound)
        ));
        assert_eq!(inner.0.load(Ordering::SeqCst), 3);

        // Explicit Option presence tags: None vs Some("") must produce distinct negative cache keys.
        let none_bucket = CredentialLookupContext {
            access_key_id: "ASIAEXPRESS1",
            session_token: None,
            session_surface: Some(SessionSurface::S3Express),
            sig_service: SigService::S3Express,
            bucket: None,
            host_class: HostClass::S3Express,
        };
        let empty_bucket = CredentialLookupContext {
            bucket: Some(""),
            ..none_bucket
        };
        assert_ne!(negative_cache_key(&none_bucket), negative_cache_key(&empty_bucket));
        let empty_token = CredentialLookupContext {
            session_token: Some(""),
            ..none_bucket
        };
        assert_ne!(negative_cache_key(&none_bucket), negative_cache_key(&empty_token));

        // Legitimate HostClass::S3Express + SigService::S3Express request must NOT be poisoned!
        let valid_ctx = CredentialLookupContext {
            access_key_id: "ASIAEXPRESS1",
            session_token: Some("valid-token"),
            session_surface: Some(SessionSurface::S3Express),
            sig_service: SigService::S3Express,
            bucket: Some("good--use1-az1--x-s3"),
            host_class: HostClass::S3Express,
        };
        assert!(matches!(guarded.lookup_with_context(&valid_ctx).await, Ok(CredentialLookup::Found(_))));
        assert_eq!(inner.0.load(Ordering::SeqCst), 4);
    }
}
