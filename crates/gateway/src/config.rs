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

//! Hot configuration and immutable request snapshots. Responsible for: atomic replacement and snapshot lifetime.
//! NOT responsible for: applying policy inside pipeline stages.
//! Upstream: [`crate::ServiceBuilder`]. Downstream: [`crate::S3Service`].

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustfs_gateway_core::HandlerDeadlineClass;

/// Default deadline for ordinary handler execution.
pub const DEFAULT_STANDARD_HANDLER_DEADLINE: Duration = Duration::from_secs(30);
/// Default deadline for operations whose declared work is legitimately longer.
pub const DEFAULT_EXTENDED_HANDLER_DEADLINE: Duration = Duration::from_secs(15 * 60);
const DEFAULT_HANDLER_CLEANUP_GRACE: Duration = Duration::from_secs(1);

/// The length of a deadline a host has lifted: the framework arms no timer for it, so it never
/// fires (ADR-0034).
///
/// Legacy RustFS runs a handler until it finishes or its connection goes away, and reads the body
/// of every operation the gateway serves with no deadline of its own. A host that must behave the
/// same sets it with [`HandlerDeadlineConfig::without_deadline`],
/// [`HandlerDeadlineConfig::without_commit_progress_deadline`],
/// [`RequestBodyDeadlineConfig::without_idle_deadlines`] and
/// [`RequestBodyDeadlineConfig::without_throughput_floor`]. It is `Duration::MAX` so that every
/// accessor keeps answering a `Duration`; it is not a long timer, it is none.
pub const NO_DEADLINE: Duration = Duration::MAX;

/// Validated idle deadlines and windowed throughput floor for a request body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestBodyDeadlineConfig {
    first_byte: Duration,
    read_idle: Duration,
    minimum_throughput_bytes: u64,
    throughput_window: Duration,
}

impl RequestBodyDeadlineConfig {
    /// The S3-compatible defaults used by [`ServiceConfig`].
    pub const S3: Self = Self {
        first_byte: Duration::from_secs(20),
        read_idle: Duration::from_secs(30),
        minimum_throughput_bytes: 1024,
        throughput_window: Duration::from_secs(10),
    };

    /// Builds non-zero first-byte and between-read deadlines with the shipped throughput floor.
    ///
    /// Returns `None` when either duration is zero. Zero is never an alias for unlimited. A host
    /// that wants no framework deadline on a body says so with [`Self::without_idle_deadlines`]
    /// and [`Self::without_throughput_floor`]; a duration of [`NO_DEADLINE`] passed here means the
    /// same, and arms no timer.
    #[must_use]
    pub const fn new(first_byte: Duration, read_idle: Duration) -> Option<Self> {
        if first_byte.is_zero() || read_idle.is_zero() {
            return None;
        }
        Some(Self {
            first_byte,
            read_idle,
            minimum_throughput_bytes: Self::S3.minimum_throughput_bytes,
            throughput_window: Self::S3.throughput_window,
        })
    }

    /// Replaces the minimum body progress required in each fixed window.
    ///
    /// Returns `None` when either value is zero. Zero is never an alias for disabling the floor.
    #[must_use]
    pub const fn try_with_throughput_floor(mut self, minimum_bytes: u64, window: Duration) -> Option<Self> {
        if minimum_bytes == 0 || window.is_zero() {
            return None;
        }
        self.minimum_throughput_bytes = minimum_bytes;
        self.throughput_window = window;
        Some(self)
    }

    /// Lifts the first-byte and between-read deadlines: no timer is armed while a body is
    /// awaited, so a body may pause for as long as its connection lasts, as legacy RustFS lets it.
    #[must_use]
    pub const fn without_idle_deadlines(mut self) -> Self {
        self.first_byte = NO_DEADLINE;
        self.read_idle = NO_DEADLINE;
        self
    }

    /// Lifts the throughput floor: the window that measures it is never armed, so a body that
    /// keeps arriving, however slowly, is never refused for its rate.
    #[must_use]
    pub const fn without_throughput_floor(mut self) -> Self {
        self.throughput_window = NO_DEADLINE;
        self
    }

    /// Returns the maximum silence before the first body byte.
    #[must_use]
    pub const fn first_byte(self) -> Duration {
        self.first_byte
    }

    /// Returns the maximum silence between adjacent body reads.
    #[must_use]
    pub const fn read_idle(self) -> Duration {
        self.read_idle
    }

    /// Returns the minimum body bytes required in each throughput window.
    #[must_use]
    pub const fn minimum_throughput_bytes(self) -> u64 {
        self.minimum_throughput_bytes
    }

    /// Returns the fixed window used to measure minimum body throughput.
    #[must_use]
    pub const fn throughput_window(self) -> Duration {
        self.throughput_window
    }

    pub(crate) const fn waiting_for(self, body_byte_seen: bool) -> Duration {
        if body_byte_seen { self.read_idle } else { self.first_byte }
    }
}

impl Default for RequestBodyDeadlineConfig {
    fn default() -> Self {
        Self::S3
    }
}

/// How many keep-alive intervals may pass with no outcome before a committed response is ended.
///
/// The quantum is [`crate::commit::KEEPALIVE_INTERVAL_SECONDS`] rather than a number of seconds of
/// its own, because the two are the same clock seen from either side. That interval is how often a
/// committed response says "still working" to a client that has been told `200` and cannot see
/// anything else; this is how many of those a client may be told before the framework concludes
/// that nothing is working and stops saying it. A bound expressed in seconds would let the two
/// drift, and a deployment whose keep-alive cadence was slower than its own progress bound would
/// terminate every committed response before it ever wrote a second byte.
pub const KEEPALIVE_INTERVALS_WITHOUT_PROGRESS: u64 = 12;

/// Default bound on the time a committed continuation may go without producing its outcome.
///
/// A committed response has spent its status line: `200` is already on the wire and the only thing
/// left that can carry a verdict is the body. Nothing below the framework bounds how long that
/// takes — `crates/server`'s connection-idle deadline resets while a request is in flight, and its
/// write-progress deadline arms only when a write returns `Pending`, which a continuation that
/// writes nothing never does. So without this, a continuation that stops making progress holds the
/// request until the client's own timeout, and the retry that follows starts another one.
pub const DEFAULT_COMMIT_PROGRESS_DEADLINE: Duration =
    Duration::from_secs(crate::commit::KEEPALIVE_INTERVAL_SECONDS * KEEPALIVE_INTERVALS_WITHOUT_PROGRESS);

/// Validated durations for the closed handler deadline classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandlerDeadlineConfig {
    standard: Duration,
    extended: Duration,
    cleanup_grace: Duration,
    commit_progress: Duration,
}

impl HandlerDeadlineConfig {
    /// Validates explicit non-zero durations for both handler deadline classes.
    ///
    /// A host that bounds handler work itself, or deliberately not at all — RustFS embedding the
    /// gateway, whose legacy stack runs every handler until it finishes or its connection goes
    /// away — lifts a class with [`Self::without_deadline`]; a duration of [`NO_DEADLINE`] passed
    /// here means the same. No timer is armed for a lifted class, so the framework never cancels
    /// one of its handlers for time. `tests/host_deadlines.rs` pins that in both directions.
    ///
    /// # Errors
    ///
    /// Returns [`HandlerDeadlineConfigError`] when either duration is zero. Zero is never an
    /// alias for an unlimited handler execution.
    pub const fn new(standard: Duration, extended: Duration) -> Result<Self, HandlerDeadlineConfigError> {
        if standard.is_zero() {
            return Err(HandlerDeadlineConfigError::ZeroStandard);
        }
        if extended.is_zero() {
            return Err(HandlerDeadlineConfigError::ZeroExtended);
        }
        Ok(Self {
            standard,
            extended,
            cleanup_grace: DEFAULT_HANDLER_CLEANUP_GRACE,
            commit_progress: DEFAULT_COMMIT_PROGRESS_DEADLINE,
        })
    }

    /// Replaces the bounded cleanup grace after the framework signals a handler deadline.
    ///
    /// Returns `None` when `cleanup_grace` is zero.
    #[must_use]
    pub const fn try_with_cleanup_grace(mut self, cleanup_grace: Duration) -> Option<Self> {
        if cleanup_grace.is_zero() {
            return None;
        }
        self.cleanup_grace = cleanup_grace;
        Some(self)
    }

    /// Runs `class` with no handler deadline: the framework arms no timer for its handlers and
    /// never cancels one for time. A request the transport abandons is still cancelled.
    #[must_use]
    pub const fn without_deadline(mut self, class: HandlerDeadlineClass) -> Self {
        match class {
            HandlerDeadlineClass::Standard => self.standard = NO_DEADLINE,
            HandlerDeadlineClass::Extended => self.extended = NO_DEADLINE,
        }
        self
    }

    /// Runs committed continuations with no progress bound: no timer is armed, and a continuation
    /// is never dropped mid-write for time.
    #[must_use]
    pub const fn without_commit_progress_deadline(mut self) -> Self {
        self.commit_progress = NO_DEADLINE;
        self
    }

    /// Returns the bounded cleanup grace after a handler deadline is signalled.
    #[must_use]
    pub const fn cleanup_grace(self) -> Duration {
        self.cleanup_grace
    }

    /// Replaces the bound on time between progress inside a committed continuation.
    ///
    /// Returns `None` when `commit_progress` is zero, for the same reason as the two class
    /// durations: zero is never an alias for unlimited. A deployment that wanted no bound would be
    /// asking for the behaviour this value exists to remove — unless its host must not have a
    /// continuation dropped mid-write at all, as with RustFS, whose legacy stack bounds nothing.
    /// Such a host calls [`Self::without_commit_progress_deadline`]; [`NO_DEADLINE`] passed here
    /// means the same, and wraps the continuation in nothing.
    #[must_use]
    pub const fn try_with_commit_progress(mut self, commit_progress: Duration) -> Option<Self> {
        if commit_progress.is_zero() {
            return None;
        }
        self.commit_progress = commit_progress;
        Some(self)
    }

    /// Returns the bound on time between progress inside a committed continuation.
    #[must_use]
    pub const fn commit_progress(self) -> Duration {
        self.commit_progress
    }

    /// Returns the configured duration for one closed operation class.
    #[must_use]
    pub const fn duration_for(self, class: HandlerDeadlineClass) -> Duration {
        match class {
            HandlerDeadlineClass::Standard => self.standard,
            HandlerDeadlineClass::Extended => self.extended,
        }
    }
}

impl Default for HandlerDeadlineConfig {
    fn default() -> Self {
        Self {
            standard: DEFAULT_STANDARD_HANDLER_DEADLINE,
            extended: DEFAULT_EXTENDED_HANDLER_DEADLINE,
            cleanup_grace: DEFAULT_HANDLER_CLEANUP_GRACE,
            commit_progress: DEFAULT_COMMIT_PROGRESS_DEADLINE,
        }
    }
}

/// Why handler deadline configuration was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerDeadlineConfigError {
    /// The ordinary-operation deadline was zero.
    ZeroStandard,
    /// The extended-operation deadline was zero.
    ZeroExtended,
}

impl core::fmt::Display for HandlerDeadlineConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ZeroStandard => f.write_str("standard handler deadline must be non-zero"),
            Self::ZeroExtended => f.write_str("extended handler deadline must be non-zero"),
        }
    }
}

impl std::error::Error for HandlerDeadlineConfigError {}

/// Replaceable request settings; no `Default` leaves the memory ceiling explicit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceConfig {
    implicit_payload_prefixes: &'static [&'static str],
    implicit_payload_services: &'static [rustfs_gateway_sig::SigService],
    max_buffered_body_bytes: u64,
    signed_admin_json_body_ceiling: Option<u64>,
    verbose_signature_errors: bool,
    handler_deadlines: HandlerDeadlineConfig,
    request_body_deadlines: RequestBodyDeadlineConfig,
    upload_object_ceiling: Option<u64>,
}

impl ServiceConfig {
    /// Creates configuration with an explicit in-memory request-body ceiling.
    #[must_use]
    pub const fn new(max_buffered_body_bytes: u64) -> Self {
        Self {
            max_buffered_body_bytes,
            signed_admin_json_body_ceiling: None,
            implicit_payload_prefixes: &[],
            implicit_payload_services: &[],
            verbose_signature_errors: false,
            handler_deadlines: HandlerDeadlineConfig {
                standard: DEFAULT_STANDARD_HANDLER_DEADLINE,
                extended: DEFAULT_EXTENDED_HANDLER_DEADLINE,
                cleanup_grace: DEFAULT_HANDLER_CLEANUP_GRACE,
                commit_progress: DEFAULT_COMMIT_PROGRESS_DEADLINE,
            },
            request_body_deadlines: RequestBodyDeadlineConfig::S3,
            upload_object_ceiling: None,
        }
    }

    /// Verifies header SigV4 signatures over the received body when a dialect claims a path
    /// under one of these prefixes and the client omits the payload hash header. The body is
    /// read within the configured deadlines and buffer limit after credential lookup.
    /// Prefixes match a complete path segment. Only the named signing services qualify, and
    /// credential scope checks still apply. No claimed paths opt in by default.
    #[must_use]
    pub const fn with_implicit_sigv4_payload_under(
        mut self,
        prefixes: &'static [&'static str],
        services: &'static [rustfs_gateway_sig::SigService],
    ) -> Self {
        self.implicit_payload_prefixes = prefixes;
        self.implicit_payload_services = services;
        self
    }

    pub(crate) fn implicit_payload_services(&self, claimed: bool, raw_path: &str) -> &'static [rustfs_gateway_sig::SigService] {
        if claimed && crate::ext::under_any(self.implicit_payload_prefixes, raw_path) {
            self.implicit_payload_services
        } else {
            &[]
        }
    }

    /// The default limit on wire-body bytes one request may retain in memory.
    #[must_use]
    pub const fn max_buffered_body_bytes(&self) -> u64 {
        self.max_buffered_body_bytes
    }

    /// Reads recognized, signed RustFS Admin JSON requests under this ceiling and the
    /// individual operation's ceiling. These requests use the v5 body limit response.
    #[must_use]
    pub const fn with_signed_admin_json_body_ceiling(mut self, bytes: u64) -> Self {
        self.signed_admin_json_body_ceiling = Some(bytes);
        self
    }

    pub(crate) fn signed_admin_json_body_override(&self, claimed: bool, operation: &str) -> Option<u64> {
        self.signed_admin_json_body_ceiling
            .filter(|_| claimed && crate::gate::signed_admin_json_limit(operation).is_some())
    }
}

/// One request's immutable configuration.
pub type ConfigSnapshot = Arc<ServiceConfig>;

/// Request settings and replaceable middleware published by one atomic store.
pub(crate) struct AssemblySnapshot {
    pub(crate) config: ConfigSnapshot,
    pub(crate) runtime: Option<Arc<crate::routing::RuntimeAssembly>>,
}

impl AssemblySnapshot {
    pub(crate) fn unassembled(config: ServiceConfig) -> Self {
        Self {
            config: Arc::new(config),
            runtime: None,
        }
    }

    #[allow(clippy::expect_used)] // Runtime reads are only reachable after validated service construction.
    pub(crate) fn runtime(&self) -> &Arc<crate::routing::RuntimeAssembly> {
        self.runtime.as_ref().expect("service assembly is installed") // Only a successfully built S3Service calls this.
    }
}

pub(crate) type ConfigStore = Arc<ArcSwap<AssemblySnapshot>>;

/// Replaces configuration between requests; in-flight requests retain their snapshot.
#[derive(Clone)]
pub struct ConfigHandle {
    store: ConfigStore,
}

impl ConfigHandle {
    pub(crate) fn new(store: &ConfigStore) -> Self {
        Self {
            store: Arc::clone(store),
        }
    }

    /// Replaces request settings for requests that have not started.
    ///
    /// The installed registry and middleware are retained, including concurrent updates to them.
    pub fn store(&self, config: ServiceConfig) {
        let config = Arc::new(config);
        self.store.rcu(|current| {
            Arc::new(AssemblySnapshot {
                config: Arc::clone(&config),
                runtime: current.runtime.clone(),
            })
        });
    }
}

impl core::fmt::Debug for ConfigHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConfigHandle").finish_non_exhaustive()
    }
}

impl ServiceConfig {
    /// Permits redacted mismatch details. Default: off.
    #[must_use]
    pub const fn with_verbose_signature_errors(mut self, enabled: bool) -> Self {
        self.verbose_signature_errors = enabled;
        self
    }

    /// Whether mismatch responses may carry redacted details.
    #[must_use]
    pub const fn verbose_signature_errors(&self) -> bool {
        self.verbose_signature_errors
    }

    /// Replaces both validated handler deadline durations.
    #[must_use]
    pub const fn with_handler_deadlines(mut self, handler_deadlines: HandlerDeadlineConfig) -> Self {
        self.handler_deadlines = handler_deadlines;
        self
    }

    /// Replaces the request body's idle deadlines and windowed throughput floor.
    #[must_use]
    pub const fn with_request_body_deadlines(mut self, deadlines: RequestBodyDeadlineConfig) -> Self {
        self.request_body_deadlines = deadlines;
        self
    }

    /// Returns the request-body progress policy held by this snapshot.
    #[must_use]
    pub const fn request_body_deadlines(&self) -> RequestBodyDeadlineConfig {
        self.request_body_deadlines
    }

    /// Refuses a `PutObject` or `UploadPart` whose object — the decoded length of an aws-chunked
    /// body, the `Content-Length` of any other — is larger than `ceiling`, with `400
    /// EntityTooLarge`, after authentication and before a body byte is read.
    ///
    /// Unset by default: an upload is bounded by the wire's `Limits::max_body_bytes` alone, which
    /// counts an aws-chunked body's framing too. The RustFS profile sets RustFS's 5 GiB
    /// single-request ceiling here, as RustFS applies it to the object and not the wire
    /// (rustfs/rustfs#7635), and widens the wire limit with [`crate::max_framed_upload_bytes`] so an
    /// upload whose object fits is not refused for its framing.
    #[must_use]
    pub const fn with_upload_object_ceiling(mut self, ceiling: u64) -> Self {
        self.upload_object_ceiling = Some(ceiling);
        self
    }

    /// The largest object a single upload may declare, when this snapshot sets one.
    #[must_use]
    pub const fn upload_object_ceiling(&self) -> Option<u64> {
        self.upload_object_ceiling
    }

    /// Returns the duration mapped to an operation's closed handler deadline class.
    #[must_use]
    pub const fn handler_deadline(&self, class: HandlerDeadlineClass) -> Duration {
        self.handler_deadlines.duration_for(class)
    }

    /// Returns the bounded cleanup grace after a handler deadline is signalled.
    #[must_use]
    pub const fn handler_cleanup_grace(&self) -> Duration {
        self.handler_deadlines.cleanup_grace()
    }

    /// Returns the bound on time between progress inside a committed continuation.
    #[must_use]
    pub const fn commit_progress_deadline(&self) -> Duration {
        self.handler_deadlines.commit_progress()
    }
}

#[cfg(test)]
fn load_entry(store: &ConfigStore) -> ConfigSnapshot {
    Arc::clone(&store.load_full().config)
}

#[cfg(test)]
fn load_replacement(store: &ConfigStore) -> Arc<AssemblySnapshot> {
    // A distinct helper keeps both allowlisted test loads explicit.
    // Production still performs its sole load at request entry.
    // The allowlist tracks these calls as guard fixtures.
    // Keeping both calls visible makes a second load detectable.

    store.load_full()
}

// Explicit loads let the guard detect new hot loads; production loads once at entry.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::request_config::RequestConfig;
    use rustfs_gateway_core::HandlerDeadlineClass;

    #[test]
    fn handler_deadline_configuration_maps_each_closed_class() {
        let defaults = HandlerDeadlineConfig::default();
        assert_eq!(defaults.duration_for(HandlerDeadlineClass::Standard), std::time::Duration::from_secs(30));
        assert_eq!(
            defaults.duration_for(HandlerDeadlineClass::Extended),
            std::time::Duration::from_secs(15 * 60)
        );

        let configured = HandlerDeadlineConfig {
            standard: std::time::Duration::from_secs(3),
            extended: std::time::Duration::from_secs(90),
            cleanup_grace: DEFAULT_HANDLER_CLEANUP_GRACE,
            commit_progress: DEFAULT_COMMIT_PROGRESS_DEADLINE,
        };
        assert_eq!(
            HandlerDeadlineConfig::new(std::time::Duration::from_secs(3), std::time::Duration::from_secs(90)),
            Ok(configured),
        );
        let service = ServiceConfig::new(8).with_handler_deadlines(configured);
        assert_eq!(
            service.handler_deadline(HandlerDeadlineClass::Standard),
            std::time::Duration::from_secs(3)
        );
        assert_eq!(
            service.handler_deadline(HandlerDeadlineClass::Extended),
            std::time::Duration::from_secs(90)
        );
    }

    #[test]
    fn zero_standard_handler_deadline_is_refused() {
        assert_eq!(
            HandlerDeadlineConfig::new(std::time::Duration::ZERO, std::time::Duration::from_secs(1)),
            Err(HandlerDeadlineConfigError::ZeroStandard),
        );
    }

    #[test]
    fn zero_extended_handler_deadline_is_refused() {
        assert_eq!(
            HandlerDeadlineConfig::new(std::time::Duration::from_secs(1), std::time::Duration::ZERO),
            Err(HandlerDeadlineConfigError::ZeroExtended),
        );
    }

    /// Negative — neither half of the body-throughput floor can be disabled with zero.
    #[test]
    fn request_body_throughput_floor_is_non_zero_and_configurable() {
        let defaults = RequestBodyDeadlineConfig::S3;
        assert_eq!(defaults.minimum_throughput_bytes(), 1024);
        assert_eq!(defaults.throughput_window(), Duration::from_secs(10));
        assert_eq!(defaults.try_with_throughput_floor(0, Duration::from_secs(1)), None);
        assert_eq!(defaults.try_with_throughput_floor(1, Duration::ZERO), None);

        let configured = defaults.try_with_throughput_floor(4096, Duration::from_secs(2));
        assert!(configured.is_some(), "the non-zero floor is accepted");
        let configured = configured.unwrap_or(defaults);
        assert_eq!(configured.minimum_throughput_bytes(), 4096);
        assert_eq!(configured.throughput_window(), Duration::from_secs(2));
    }

    #[test]
    fn handler_cleanup_grace_is_non_zero_and_configurable() {
        let defaults = HandlerDeadlineConfig::default();
        assert_eq!(defaults.cleanup_grace(), std::time::Duration::from_secs(1));

        let configured = defaults.try_with_cleanup_grace(std::time::Duration::from_millis(75));
        assert!(configured.is_some());
        let configured = configured.unwrap_or(defaults);
        assert_eq!(configured.cleanup_grace(), std::time::Duration::from_millis(75));
        assert_eq!(configured.try_with_cleanup_grace(std::time::Duration::ZERO), None,);

        let service = ServiceConfig::new(8).with_handler_deadlines(configured);
        assert_eq!(service.handler_cleanup_grace(), std::time::Duration::from_millis(75));
    }

    /// Positive — the shipped bound is the keep-alive cadence counted, and it reaches a service.
    ///
    /// Written as the product of the two published constants rather than as `60`, so a change to
    /// either is a change to the relationship: how often a client is told "still working" and how
    /// many times it may be told are the same question read from either end.
    #[test]
    fn the_commit_progress_bound_is_the_keepalive_cadence_counted() {
        assert_eq!(
            DEFAULT_COMMIT_PROGRESS_DEADLINE,
            Duration::from_secs(crate::commit::KEEPALIVE_INTERVAL_SECONDS * KEEPALIVE_INTERVALS_WITHOUT_PROGRESS)
        );
        assert_eq!(HandlerDeadlineConfig::default().commit_progress(), DEFAULT_COMMIT_PROGRESS_DEADLINE);
        assert_eq!(
            ServiceConfig::new(8).commit_progress_deadline(),
            DEFAULT_COMMIT_PROGRESS_DEADLINE,
            "a configuration built without naming the bound did not get the default"
        );
    }

    /// Negative — a replaced bound reaches the service, and zero is refused.
    ///
    /// Zero is not an alias for unlimited here any more than it is for the two class durations: a
    /// deployment that set it would be asking for exactly the behaviour the bound removes, and
    /// would get it silently.
    #[test]
    fn a_replaced_commit_progress_bound_reaches_the_service_and_zero_is_refused() {
        let replaced = HandlerDeadlineConfig::default().try_with_commit_progress(Duration::from_millis(250));
        assert!(replaced.is_some(), "a non-zero bound was refused");
        let configured = replaced.unwrap_or_default();
        assert_eq!(configured.commit_progress(), Duration::from_millis(250));
        assert_eq!(
            ServiceConfig::new(8)
                .with_handler_deadlines(configured)
                .commit_progress_deadline(),
            Duration::from_millis(250)
        );
        assert_eq!(HandlerDeadlineConfig::default().try_with_commit_progress(Duration::ZERO), None);
        // The other three durations are untouched by naming this one. A builder that reset them
        // would silently shorten every handler in the deployment.
        assert_eq!(configured.duration_for(HandlerDeadlineClass::Standard), DEFAULT_STANDARD_HANDLER_DEADLINE);
        assert_eq!(configured.duration_for(HandlerDeadlineClass::Extended), DEFAULT_EXTENDED_HANDLER_DEADLINE);
        assert_eq!(configured.cleanup_grace(), DEFAULT_HANDLER_CLEANUP_GRACE);
    }

    // a-asm-0006: stable load anchors prove replacement cannot split the entry snapshot.
    #[test]
    fn all_ten_pipeline_stages_share_one_arc() {
        let store = Arc::new(ArcSwap::from_pointee(AssemblySnapshot::unassembled(ServiceConfig::new(8))));
        let handle = ConfigHandle::new(&store);
        let entry = load_entry(&store);
        let mut seen = Vec::new();

        let entered = RequestConfig::enter(Arc::clone(&entry));
        seen.push(Arc::clone(entered.config()));
        let wire = entered.wire();
        seen.push(Arc::clone(wire.config()));
        let targeted = wire.targeted();
        seen.push(Arc::clone(targeted.config()));
        let routed = targeted.routed();
        seen.push(Arc::clone(routed.config()));
        let governed = routed.governed(crate::Lease::admit());
        seen.push(Arc::clone(governed.config()));
        handle.store(ServiceConfig::new(16));
        let replacement = load_replacement(&store);
        assert!(!Arc::ptr_eq(&entry, &replacement.config), "the mid-request replacement did not happen");
        let meta_auth = governed.meta_auth();
        seen.push(Arc::clone(meta_auth.config()));
        let route_authorized = meta_auth.route_authorized();
        seen.push(Arc::clone(route_authorized.config()));
        let guarded = route_authorized.guarded(crate::request_config::sse_proof_for_test());
        seen.push(Arc::clone(guarded.config()));
        let decoded = guarded.decoded();
        seen.push(Arc::clone(decoded.config()));
        let authorized = decoded.authorized();
        seen.push(Arc::clone(authorized.config()));

        assert_eq!(seen.len(), 10);
        for snapshot in seen {
            assert!(Arc::ptr_eq(&entry, &snapshot));
        }
    }

    /// Positive control: detaching a handle from its builder keeps the original settings store.
    #[test]
    fn a_detached_handle_keeps_accepting_request_settings() {
        let (builder, handle) = crate::ServiceBuilder::new().config(ServiceConfig::new(8));
        drop(builder);
        handle.store(ServiceConfig::new(64));
        assert_eq!(load_replacement(&handle.store).config.max_buffered_body_bytes(), 64);
    }

    /// Negative: a settings update during runtime destruction cannot restore the removed runtime.
    #[test]
    #[allow(clippy::expect_used)] // Fixed in-memory assembly and bounded synchronization for the drop control.
    fn a_partial_update_cannot_resurrect_a_dropped_runtime() {
        use std::sync::{Mutex, mpsc};

        struct DroppingFilter {
            _handle: ConfigHandle,
            entered: mpsc::SyncSender<()>,
            release: Mutex<mpsc::Receiver<()>>,
        }
        impl crate::StageFilter for DroppingFilter {}
        impl Drop for DroppingFilter {
            fn drop(&mut self) {
                let _ = self.entered.send(());
                let _ = self
                    .release
                    .lock()
                    .expect("drop control is not poisoned")
                    .recv_timeout(Duration::from_secs(3));
            }
        }

        let (entered_send, entered_receive) = mpsc::sync_channel(1);
        let (release_send, release_receive) = mpsc::sync_channel(1);
        let (builder, handle) = crate::ServiceBuilder::new().config(ServiceConfig::new(8));
        let service = builder
            .register::<crate::dto::ListBuckets, _>(Arc::new(crate::tests::NoBackend))
            .authorizer(crate::allow_when(|_| true))
            .authenticator(crate::SigV4Authenticator::new(
                Arc::new(crate::StaticCredentials::new()),
                crate::RegionSet::new(["us-east-1"]).expect("the region set is nonempty"),
            ))
            .stage_filter(DroppingFilter {
                _handle: handle.clone(),
                entered: entered_send,
                release: Mutex::new(release_receive),
            })
            .build()
            .expect("a valid service assembly");
        let dropper = std::thread::spawn(move || drop(service));
        entered_receive
            .recv_timeout(Duration::from_secs(3))
            .expect("runtime destruction started");
        let before = load_replacement(&handle.store);
        let before = (before.config.max_buffered_body_bytes(), before.runtime.is_some());
        handle.store(ServiceConfig::new(64));
        let after = load_replacement(&handle.store);
        let after = (after.config.max_buffered_body_bytes(), after.runtime.is_some());
        release_send.send(()).expect("runtime destruction is still waiting");
        dropper.join().expect("runtime destruction completed");
        assert_eq!((before, after), ((8, false), (64, false)));
    }
}
