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

//! Buffered bodies for which the transport already reports end of stream.
//!
//! Responsible for: the polling contract, declared limits and verification of empty bytes.
//! NOT responsible for: the streaming or framed readers. Upstream: the sealed body gate.
//! Downstream: the crate test harness.

use core::pin::Pin;
use core::task::{Context, Poll};

use super::*;
use rustfs_gateway_http::crypto::Sha256;

struct Complete(Arc<AtomicUsize>);

impl http_body::Body for Complete {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn an_already_complete_body_needs_no_frame_poll() {
    for length in [None, Some(0)] {
        let polls = Arc::new(AtomicUsize::new(0));
        let proof = MetadataAdmission::granted_for_test();
        let digest = BodyDigestObligation::Sha256(Sha256::new().finalize());
        let result = SealedBody::seal(Some(Complete(polls.clone())), length)
            .read(&proof, roomy(), BodyTimeouts::S3, None, digest, BodyIntegrity::NONE)
            .await;
        assert!(matches!(result, Ok(bytes) if bytes.is_empty()));
        assert_eq!(polls.load(Ordering::Relaxed), 0, "already at EOF");
    }
}

#[tokio::test]
async fn a_complete_body_still_checks_the_promised_digest() {
    let proof = MetadataAdmission::granted_for_test();
    let digest = BodyDigestObligation::Sha256([0; 32]);
    let result = SealedBody::seal(Some(Complete(Arc::default())), None)
        .read(&proof, roomy(), BodyTimeouts::S3, None, digest, BodyIntegrity::NONE)
        .await;
    assert!(matches!(result, Err(error) if error.code() == Some(&ErrorCode::X_AMZ_CONTENT_SHA256_MISMATCH)));
}

#[tokio::test]
async fn completion_does_not_cancel_an_announced_length() {
    let proof = MetadataAdmission::granted_for_test();
    let ceilings = BodyCeilings {
        declared: Some(0),
        ..roomy()
    };
    let result = SealedBody::seal(Some(Complete(Arc::default())), Some(1))
        .read(&proof, ceilings, BodyTimeouts::S3, None, BodyDigestObligation::None, BodyIntegrity::NONE)
        .await;
    assert!(matches!(result, Err(error) if error.code() == Some(&ErrorCode::INVALID_REQUEST)));
}
