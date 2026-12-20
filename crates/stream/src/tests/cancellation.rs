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

//! Producer lifetimes on cancellation and completion.
//!
//! Responsible for: proving no hidden task or producer survives a cancelled or finished body.
//! NOT responsible for: back-pressure or scheduling policy, which belongs to the driver.
//! Upstream: the pull-to-push adapter. Downstream: nothing.

use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use std::sync::Arc;

use http_body::Body as _;

use super::support::{ScriptedReader, Step, trailers};
use crate::{
    AsyncPayloadRead, Body, Payload, PayloadCaps, ReadProgress, StreamError, StreamErrorKind, StreamMetrics, TrailingHeaders,
};

struct DropReader {
    inner: ScriptedReader,
    drops: Arc<AtomicUsize>,
    polls: Arc<AtomicUsize>,
}

impl Drop for DropReader {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

impl AsyncPayloadRead for DropReader {
    fn poll_fill(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<ReadProgress, StreamError>> {
        let this = self.get_mut();
        this.polls.fetch_add(1, Ordering::SeqCst);
        Pin::new(&mut this.inner).poll_fill(cx, buf)
    }

    fn caps(&self) -> PayloadCaps {
        self.inner.caps()
    }

    fn len_hint(&self) -> Option<u64> {
        self.inner.len_hint()
    }
}

#[test]
fn dropping_an_adapter_drops_its_producer_exactly_once() {
    let drops = Arc::new(AtomicUsize::new(0));
    let polls = Arc::new(AtomicUsize::new(0));
    let payload = Payload::from_reader(DropReader {
        inner: ScriptedReader::new([Step::Pending]),
        drops: Arc::clone(&drops),
        polls: Arc::clone(&polls),
    })
    .expect("the reader declares consistent capabilities");
    let (mut stream, _) = payload
        .try_into_stream(&StreamMetrics::new())
        .expect("a reader adapts to the push model");

    let mut context = Context::from_waker(Waker::noop());
    assert!(matches!(stream.as_mut().poll_read(&mut context), Poll::Pending));
    assert_eq!(polls.load(Ordering::SeqCst), 1, "the adapted reader was polled before cancellation");
    assert_eq!(drops.load(Ordering::SeqCst), 0, "the producer remains owned until cancellation");
    drop(stream);
    assert_eq!(drops.load(Ordering::SeqCst), 1, "cancellation drops the producer once");
}

fn finish(terminal: Step) -> Option<Result<http_body::Frame<bytes::Bytes>, StreamError>> {
    let drops = Arc::new(AtomicUsize::new(0));
    let mut body = Body::from_reader(DropReader {
        inner: ScriptedReader::new([Step::Pending, Step::Chunk("data"), terminal]),
        polls: Arc::default(),
        drops: Arc::clone(&drops),
    })
    .expect("unknown length reader");
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut body).poll_frame(&mut cx).is_pending());
    assert!(matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Ready(Some(Ok(frame))) if frame.is_data()));
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    let Poll::Ready(outcome) = Pin::new(&mut body).poll_frame(&mut cx) else {
        panic!("expected a terminal result")
    };
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(body.len_hint(), Some(0));
    assert!(matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Ready(None)));
    outcome
}

#[test]
fn finished_bodies_release_the_producer_before_the_body_is_dropped() {
    assert!(finish(Step::Eof(TrailingHeaders::empty())).is_none());
    let frame = finish(Step::Eof(trailers(&[("x-end", "yes")])))
        .expect("trailer frame")
        .expect("valid trailers");
    assert_eq!(frame.into_trailers().expect("trailers")["x-end"], "yes");
    let error = finish(Step::Fail(StreamErrorKind::IncompleteBody))
        .expect("error frame")
        .expect_err("short read");
    assert!(matches!(error.kind(), StreamErrorKind::IncompleteBody));
    assert_eq!(error.bytes_before_error(), 4);
}

#[test]
fn byte_stream_releases_the_producer_on_eof_failure_and_overrun() {
    use crate::{ByteStream, PayloadRead, PayloadStream, ReaderToStream};

    for last in [
        Step::Eof(TrailingHeaders::empty()),
        Step::Fail(StreamErrorKind::IncompleteBody),
        Step::Chunk("b"),
    ] {
        let drops = Arc::new(AtomicUsize::new(0));
        let reader = DropReader {
            inner: ScriptedReader::new([Step::Pending, Step::Chunk("a"), last])
                .with_caps(PayloadCaps::PULL | PayloadCaps::KNOWN_LENGTH)
                .with_len_hint(Some(1)),
            polls: Arc::default(),
            drops: Arc::clone(&drops),
        };
        let mut stream = ByteStream::new(Box::pin(ReaderToStream::new(Box::pin(reader)))).expect("one declared byte");
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut stream).poll_read(&mut cx).is_pending());
        assert!(matches!(Pin::new(&mut stream).poll_read(&mut cx), Poll::Ready(Ok(PayloadRead::Chunk(_)))));
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx),
            Poll::Ready(Ok(PayloadRead::Eof { .. }) | Err(_))
        ));
        assert_eq!(drops.load(Ordering::SeqCst), 1);
        assert!(matches!(Pin::new(&mut stream).poll_read(&mut cx), Poll::Ready(Err(err))
            if matches!(err.kind(), StreamErrorKind::PolledAfterEof) && err.bytes_before_error() == 1));
    }
}
