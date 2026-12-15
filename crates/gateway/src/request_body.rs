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

//! The owned producer for a verified streaming request body.
//!
//! Responsible for: moving the sole transport owner into a protocol-neutral `ByteStream`,
//! publishing decoded runs only after their per-run verification, and settling one gateway-owned
//! terminal verdict at EOF, failure, or drop, and publishing wire progress to the body monitor.
//! NOT responsible for: choosing which operations stream, invoking handlers, or rendering the
//! terminal refusal. Upstream: `crate::gate` after
//! authentication. Downstream: generated streaming request fields and the handler wrapper.

use core::future::{Future, poll_fn};
use core::panic::AssertUnwindSafe;
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::panic::catch_unwind;
use std::sync::Arc;

use bytes::Bytes;
use rustfs_gateway_http::{BodyDigests, IngestPipeline};
use rustfs_gateway_stream::{
    AsyncPayloadRead, ByteStream, PayloadCaps, PayloadRead, PayloadStream, ReadProgress, StreamError, TrailingHeaders,
};
use tokio::sync::oneshot;

use crate::chunked::ChunkIngest;
use crate::clock::Stopwatch;
use crate::ext::{BodyQuota, VerifiedBodyProgress};
use crate::gate::{BodyCeilings, BodyDigestObligation, BodyTimeouts};
use crate::integrity::{Integrity, IntegrityCodes};
use crate::render::S3Error;
use crate::request_deadline::{armed, is_incomplete_body};
use crate::wire_read::{IdleDeadline, ProgressSignal, WireFrames, WireProgress, WireReader, transport_refusal};

const DELIVERY_BYTES: usize = 64 * 1024;

enum Source<B: http_body::Body> {
    Empty,
    Plain(WireFrames<B>),
    Framed(Box<IngestPipeline<WireReader<B>>>),
}

/// The live stream plus the gateway-owned verdict that must permit a response.
pub(crate) struct StreamingRead {
    stream: ByteStream,
    terminal: BodyMonitor,
}

impl StreamingRead {
    pub(crate) fn new<B>(
        body: Option<B>,
        (declared_length, object_ceiling): (Option<u64>, Option<u64>),
        body_plan: (BodyCeilings, BodyTimeouts, Option<std::sync::Arc<dyn BodyQuota>>),
        ingest: Option<ChunkIngest>,
        digest: BodyDigestObligation,
        integrity: impl Into<Integrity>,
    ) -> Result<Self, S3Error>
    where
        B: http_body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        Self::new_with_refusal(
            body,
            (declared_length, object_ceiling),
            body_plan,
            ingest,
            digest,
            integrity,
            transport_refusal,
        )
    }

    /// Preserves a local body adapter's typed refusal outside the protocol-neutral stream.
    pub(crate) fn new_with_refusal<B>(
        body: Option<B>,
        (declared_length, object_ceiling): (Option<u64>, Option<u64>),
        body_plan: (BodyCeilings, BodyTimeouts, Option<std::sync::Arc<dyn BodyQuota>>),
        ingest: Option<ChunkIngest>,
        digest: BodyDigestObligation,
        integrity: impl Into<Integrity>,
        refusal: fn(B::Error, &WireProgress) -> S3Error,
    ) -> Result<Self, S3Error>
    where
        B: http_body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (ceilings, timeouts, body_quota) = body_plan;
        let Integrity { claims, codes } = integrity.into();
        let progress_signal = Arc::new(ProgressSignal::default());
        let progress = WireProgress::for_body(digest, body.as_ref()).with_observer(Arc::clone(&progress_signal));
        if let Some(cap) = ceilings.declared
            && declared_length.is_some_and(|length| length > cap)
        {
            return Err(crate::gate::past_declared_cap(progress.request_body_unfinished()));
        }
        if ceilings.whole_body && declared_length.is_some_and(|length| length > ceilings.buffered) {
            return Err(crate::gate::past_buffered_ceiling(progress.request_body_unfinished()));
        }
        let decoded_length = ingest.as_ref().map(ChunkIngest::decoded_length).or(declared_length);
        if let Some(ceiling) = object_ceiling
            && decoded_length.is_some_and(|length| length > ceiling)
        {
            return Err(crate::gate::past_object_ceiling(progress.request_body_unfinished()));
        }
        if ingest.is_none() && body.as_ref().is_none_or(http_body::Body::is_end_stream) {
            let verdict = if !progress.digest_matches() {
                Err(crate::gate::content_sha256_mismatch())
            } else {
                let refuse = move |reject| codes.refusal(reject);
                claims.begin().verify().map(|_| BodyVerified).map_err(refuse)
            };
            let (terminal_tx, terminal_rx) = oneshot::channel();
            let _ = terminal_tx.send(BodyTerminal::Complete(verdict));
            return Ok(Self {
                stream: ByteStream::from_bytes(Bytes::new()),
                terminal: BodyMonitor {
                    terminal: terminal_rx,
                    progress: progress_signal,
                    wire_progress: progress,
                    timeouts,
                },
            });
        }
        let source = match (body, ingest) {
            (None, _) => Source::Empty,
            (Some(body), None) => {
                Source::Plain(WireFrames::new(body, progress.clone(), ceilings, timeouts).with_refusal(refusal))
            }
            (Some(body), Some(ingest)) => {
                let frames = WireFrames::new(body, progress.clone(), ceilings, timeouts).with_refusal(refusal);
                Source::Framed(Box::new(ingest.into_pipeline(WireReader::new(frames))?))
            }
        };
        let (terminal_tx, terminal_rx) = oneshot::channel();
        let producer = VerifiedRequestBody {
            source,
            progress: progress.clone(),
            digests: Some(claims.begin()),
            codes,
            terminal: Some(terminal_tx),
            body_quota,
            decoded_length,
            delivered: 0,
            ended: false,
        };
        let stream = ByteStream::new(Box::pin(producer)).map_err(|_| crate::gate::incomplete())?;
        Ok(Self {
            stream,
            terminal: BodyMonitor {
                terminal: terminal_rx,
                progress: progress_signal,
                wire_progress: progress,
                timeouts,
            },
        })
    }

    pub(crate) fn into_parts(self) -> (ByteStream, BodyMonitor) {
        (self.stream, self.terminal)
    }
}

/// The exact terminal body verdict retained outside the protocol-neutral stream.
pub struct BodyMonitor {
    terminal: oneshot::Receiver<BodyTerminal>,
    // A single permit is enough for any burst of completed frames. Each
    // wake observes a cumulative count, even when it precedes the wait.
    progress: Arc<ProgressSignal>,
    wire_progress: WireProgress,
    pub(crate) timeouts: BodyTimeouts,
}

#[derive(Debug)]
pub(crate) struct BodyVerified;

pub(crate) enum BodyEvent {
    Complete(Result<BodyVerified, S3Error>),
    /// The handler dropped the stream before the body verifier settled.
    Dropped {
        progress: WireProgress,
        partially_read: bool,
    },
    Quota(WireProgress),
    Idle(WireProgress),
    Throughput(WireProgress),
}

pub(crate) enum BodyTerminal {
    Complete(Result<BodyVerified, S3Error>),
    Dropped { partially_read: bool },
    Quota,
}

impl BodyMonitor {
    /// A handler reply can arrive first, but cannot be returned until the body is accounted for.
    pub(crate) async fn watch_handler<F: Future>(
        &mut self,
        mut handler: Pin<&mut F>,
        output: &mut Option<F::Output>,
    ) -> BodyEvent {
        enum Wake {
            Terminal(Option<BodyTerminal>),
            Progress,
            Idle,
            Throughput,
        }

        let mut body_started = self.progress.delivered() != 0;
        // Charge the first poll, but only register a timer if we have to wait.
        let interval = self.timeouts.waiting_for(body_started);
        let mut first_wait = (!body_started && !interval.is_zero() && interval != crate::NO_DEADLINE).then(Stopwatch::start);
        let mut idle_deadline = if first_wait.is_none() {
            IdleDeadline::new(interval)
        } else {
            None
        };
        let mut throughput_deadline = if body_started {
            armed(self.timeouts.throughput_window())
        } else {
            None
        };
        let mut handler_was_pending = false;
        let mut window_start_bytes = 0_u64;
        let mut try_inline = first_wait.is_some() && output.is_none();
        loop {
            let wake = {
                let mut changed = pin!(self.progress.changed.notified());
                poll_fn(|context| {
                    // The first poll often produces both progress and a terminal
                    // verdict. Check for an earlier verdict before starting work,
                    // then register for both channels before returning Pending.
                    let polled_inline = core::mem::take(&mut try_inline);
                    if polled_inline {
                        match self.terminal.try_recv() {
                            Ok(verdict) => return Poll::Ready(Wake::Terminal(Some(verdict))),
                            Err(oneshot::error::TryRecvError::Closed) => return Poll::Ready(Wake::Terminal(None)),
                            Err(oneshot::error::TryRecvError::Empty) => {}
                        }
                        match handler.as_mut().poll(context) {
                            Poll::Ready(value) => *output = Some(value),
                            Poll::Pending => handler_was_pending = true,
                        }
                    }
                    let mut first_idle_expired = false;
                    loop {
                        // A terminal verdict wins a shared wake, including a verdict
                        // the handler just produced while draining the whole body.
                        if let Poll::Ready(verdict) = Pin::new(&mut self.terminal).poll(context) {
                            // A pending handler may have finished a retryable refusal on this
                            // same wake. Never start or wait for one after a short body.
                            if handler_was_pending
                                && output.is_none()
                                && let Ok(BodyTerminal::Complete(Err(error))) = &verdict
                                && is_incomplete_body(error)
                                && let Poll::Ready(value) = handler.as_mut().poll(context)
                            {
                                *output = Some(value);
                            }
                            return Poll::Ready(Wake::Terminal(verdict.ok()));
                        }
                        if changed.as_mut().poll(context).is_ready() {
                            return Poll::Ready(Wake::Progress);
                        }
                        if throughput_deadline
                            .as_mut()
                            .is_some_and(|deadline| Pin::new(deadline).poll(context).is_ready())
                        {
                            return Poll::Ready(Wake::Throughput);
                        }
                        if first_idle_expired || idle_deadline.as_mut().is_some_and(|timer| timer.expired(context)) {
                            return Poll::Ready(Wake::Idle);
                        }
                        if !polled_inline && output.is_none() {
                            if let Poll::Ready(value) = handler.as_mut().poll(context) {
                                *output = Some(value);
                                continue;
                            }
                            handler_was_pending = true;
                        }
                        if let Some(started) = first_wait.take() {
                            // A handler can drain the body and then yield. The
                            // terminal poll above registered our waker already.
                            if !self.terminal.is_empty() {
                                return Poll::Pending;
                            }
                            let remaining = interval.saturating_sub(started.elapsed());
                            idle_deadline = IdleDeadline::new(remaining);
                            if remaining.is_zero() || idle_deadline.as_mut().is_some_and(|timer| timer.expired(context)) {
                                first_idle_expired = true;
                                continue;
                            }
                        }
                        return Poll::Pending;
                    }
                })
                .await
            };
            match wake {
                Wake::Terminal(Some(BodyTerminal::Complete(verdict))) => return BodyEvent::Complete(verdict),
                Wake::Terminal(Some(BodyTerminal::Dropped { partially_read })) => {
                    return BodyEvent::Dropped {
                        progress: self.wire_progress.clone(),
                        partially_read,
                    };
                }
                Wake::Terminal(Some(BodyTerminal::Quota)) => return BodyEvent::Quota(self.wire_progress.clone()),
                Wake::Terminal(None) => {
                    return BodyEvent::Complete(Err(crate::gate::incomplete()));
                }
                Wake::Progress => {
                    let delivered = self.progress.delivered();
                    if delivered != 0 {
                        first_wait = None;
                        if !body_started {
                            body_started = true;
                            throughput_deadline = armed(self.timeouts.throughput_window());
                        }
                        IdleDeadline::restart(&mut idle_deadline, self.timeouts.waiting_for(true));
                    }
                }
                Wake::Idle => {
                    return BodyEvent::Idle(self.wire_progress.clone());
                }
                Wake::Throughput => {
                    let delivered = self.progress.delivered();
                    if delivered.saturating_sub(window_start_bytes) < self.timeouts.minimum_throughput_bytes() {
                        return BodyEvent::Throughput(self.wire_progress.clone());
                    }
                    window_start_bytes = delivered;
                    throughput_deadline = armed(self.timeouts.throughput_window());
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn next_event(&mut self) -> BodyEvent {
        self.watch_handler(pin!(core::future::pending::<()>()), &mut None).await
    }

    #[cfg(test)]
    pub(crate) async fn wait(mut self) -> Result<BodyVerified, S3Error> {
        match self.next_event().await {
            BodyEvent::Complete(verdict) => verdict,
            BodyEvent::Dropped { .. } => Err(crate::gate::incomplete()),
            BodyEvent::Quota(progress) => Err(crate::gate::body_quota_refusal(progress.request_body_unfinished())),
            BodyEvent::Idle(progress) => Err(crate::gate::body_idle_timeout(progress.request_body_unfinished())),
            BodyEvent::Throughput(progress) => Err(crate::gate::body_throughput_timeout(progress.request_body_unfinished())),
        }
    }

    #[cfg(test)]
    pub(crate) fn pending_for_test(timeouts: BodyTimeouts) -> (Self, oneshot::Sender<BodyTerminal>, WireProgress) {
        struct PendingBody;

        impl http_body::Body for PendingBody {
            type Data = Bytes;
            type Error = core::convert::Infallible;

            fn poll_frame(
                self: Pin<&mut Self>,
                _context: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
                Poll::Pending
            }
        }

        let pending_body = PendingBody;
        let wire_progress = WireProgress::for_body(BodyDigestObligation::None, Some(&pending_body));
        Self::pending_with_wire_progress_for_test(timeouts, wire_progress)
    }

    #[cfg(test)]
    pub(crate) fn pending_with_wire_progress_for_test(
        timeouts: BodyTimeouts,
        wire_progress: WireProgress,
    ) -> (Self, oneshot::Sender<BodyTerminal>, WireProgress) {
        let (terminal_tx, terminal) = oneshot::channel();
        let progress = Arc::new(ProgressSignal::default());
        let wire_progress = wire_progress.with_observer(Arc::clone(&progress));
        (
            Self {
                terminal,
                progress,
                wire_progress: wire_progress.clone(),
                timeouts,
            },
            terminal_tx,
            wire_progress,
        )
    }
}

struct VerifiedRequestBody<B: http_body::Body> {
    source: Source<B>,
    progress: WireProgress,
    digests: Option<BodyDigests>,
    /// The codes a verification refusal of this body is answered with.
    codes: IntegrityCodes,
    terminal: Option<oneshot::Sender<BodyTerminal>>,
    body_quota: Option<std::sync::Arc<dyn BodyQuota>>,
    decoded_length: Option<u64>,
    delivered: u64,
    ended: bool,
}

impl<B: http_body::Body> VerifiedRequestBody<B> {
    fn settle(&mut self, verdict: Result<BodyVerified, S3Error>) {
        if let Some(terminal) = self.terminal.take() {
            let _ = terminal.send(BodyTerminal::Complete(verdict));
        }
        self.ended = true;
    }

    fn fail(&mut self, refusal: S3Error) -> Poll<Result<PayloadRead, StreamError>> {
        self.settle(Err(refusal));
        Poll::Ready(Err(StreamError::incomplete_body().with_bytes_before_error(self.delivered)))
    }

    fn deliver(&mut self, bytes: Bytes) -> Poll<Result<PayloadRead, StreamError>> {
        let newly_verified_bytes = bytes.len() as u64;
        let verified_bytes = self.delivered.saturating_add(newly_verified_bytes);
        if self.body_quota.as_ref().is_some_and(|quota| {
            catch_unwind(AssertUnwindSafe(|| {
                quota.check(VerifiedBodyProgress::new(verified_bytes, newly_verified_bytes))
            }))
            .map_or(true, |decision| decision.is_err())
        }) {
            if let Some(terminal) = self.terminal.take() {
                let _ = terminal.send(BodyTerminal::Quota);
            }
            self.ended = true;
            return Poll::Ready(Err(StreamError::incomplete_body().with_bytes_before_error(self.delivered)));
        }
        if let Some(digests) = self.digests.as_mut() {
            digests.update(&bytes);
        }
        self.delivered = verified_bytes;
        Poll::Ready(Ok(PayloadRead::Chunk(bytes)))
    }

    fn finish(
        &mut self,
        parser_commit_allowed: bool,
        trailer_section_complete: bool,
        trailer_signature_satisfied: bool,
        trailers: TrailingHeaders,
    ) -> Poll<Result<PayloadRead, StreamError>> {
        if let Some(refusal) = self.progress.take_refusal() {
            return self.fail(refusal);
        }
        if !self.progress.digest_matches() {
            return self.fail(crate::gate::content_sha256_mismatch());
        }
        let Some(digests) = self.digests.take() else {
            return self.fail(crate::gate::incomplete());
        };
        let verified = match digests.verify_with_trailers(&trailers) {
            Ok(verified) => verified,
            Err(rejection) => return self.fail(self.codes.refusal(rejection)),
        };
        if !parser_commit_allowed && !(trailer_section_complete && trailer_signature_satisfied && verified.checksum().is_some()) {
            return self.fail(crate::chunked::trailers_not_verified());
        }
        self.settle(Ok(BodyVerified));
        Poll::Ready(Ok(PayloadRead::Eof { trailers }))
    }
}

impl<B> PayloadStream for VerifiedRequestBody<B>
where
    B: http_body::Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn poll_read(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Result<PayloadRead, StreamError>> {
        let this = self.as_mut().get_mut();
        if this.ended {
            return Poll::Ready(Err(StreamError::polled_after_eof().with_bytes_before_error(this.delivered)));
        }
        match &mut this.source {
            Source::Empty => this.finish(true, false, true, TrailingHeaders::empty()),
            Source::Plain(frames) => match frames.poll_next(context) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Err(refusal)) => this.fail(refusal),
                Poll::Ready(Ok(Some(bytes))) => this.deliver(bytes),
                Poll::Ready(Ok(None)) => this.finish(true, false, true, TrailingHeaders::empty()),
            },
            Source::Framed(pipeline) => {
                match Pin::new(pipeline.as_mut()).poll_ready_deliverable(context) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(_)) => {
                        let refusal = this
                            .progress
                            .take_refusal()
                            .unwrap_or_else(|| this.progress.mark_refusal_if_unfinished(this.codes.chunk_refusal(pipeline)));
                        this.fail(refusal)
                    }
                    Poll::Ready(Ok(0)) => {
                        let mut dummy = [0_u8; 1];
                        match Pin::new(pipeline.as_mut()).poll_fill(context, &mut dummy) {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Err(_)) => {
                                let refusal = this.progress.take_refusal().unwrap_or_else(|| {
                                    this.progress.mark_refusal_if_unfinished(this.codes.chunk_refusal(pipeline))
                                });
                                this.fail(refusal)
                            }
                            Poll::Ready(Ok(ReadProgress::Eof { trailers })) => {
                                let commit_allowed = pipeline.commit_allowed();
                                let trailer_section_complete = pipeline.trailer_section_complete();
                                let trailer_signature_satisfied = pipeline.trailer_signature_satisfied();
                                this.finish(commit_allowed, trailer_section_complete, trailer_signature_satisfied, trailers)
                            }
                            Poll::Ready(Ok(ReadProgress::Filled(_))) => this.fail(crate::gate::incomplete()),
                        }
                    }
                    Poll::Ready(Ok(ready)) => {
                        let want = ready.min(DELIVERY_BYTES);
                        let mut buffer = vec![0_u8; want];
                        match Pin::new(pipeline.as_mut()).poll_fill(context, &mut buffer) {
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Err(_)) => {
                                let refusal = this.progress.take_refusal().unwrap_or_else(|| {
                                    this.progress.mark_refusal_if_unfinished(this.codes.chunk_refusal(pipeline))
                                });
                                this.fail(refusal)
                            }
                            Poll::Ready(Ok(ReadProgress::Filled(0))) => this.fail(crate::gate::incomplete()),
                            Poll::Ready(Ok(ReadProgress::Filled(written))) => {
                                buffer.truncate(written);
                                this.deliver(Bytes::from(buffer))
                            }
                            Poll::Ready(Ok(ReadProgress::Eof { trailers })) => {
                                let commit_allowed = pipeline.commit_allowed();
                                let trailer_section_complete = pipeline.trailer_section_complete();
                                let trailer_signature_satisfied = pipeline.trailer_signature_satisfied();
                                this.finish(commit_allowed, trailer_section_complete, trailer_signature_satisfied, trailers)
                            }
                        }
                    }
                }
            }
        }
    }

    fn caps(&self) -> PayloadCaps {
        let caps = PayloadCaps::PUSH;
        if self.decoded_length.is_some() {
            caps | PayloadCaps::KNOWN_LENGTH
        } else {
            caps
        }
    }

    fn len_hint(&self) -> Option<u64> {
        self.decoded_length.map(|length| length.saturating_sub(self.delivered))
    }
}

impl<B: http_body::Body> Drop for VerifiedRequestBody<B> {
    fn drop(&mut self) {
        if let Some(terminal) = self.terminal.take() {
            let _ = terminal.send(BodyTerminal::Dropped {
                partially_read: self.progress.seen() != 0,
            });
        }
    }
}

#[cfg(test)]
#[path = "request_body_tests.rs"]
mod tests;
