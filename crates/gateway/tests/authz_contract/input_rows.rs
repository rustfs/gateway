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

//! Responsible for: checking how CopyObject shares its input resource rows with the audit event.
//! NOT responsible for: the authorization decision or the full event, covered by the parent module.
//! Upstream: signed requests and public callbacks. Downstream: the authorization contract tests.

use super::*;

#[derive(Default)]
struct AuditedSource(AtomicUsize);

impl AuthzAuditSink for AuditedSource {
    fn on_decision(&self, event: &AuthzAuditEvent<'_>) {
        if let (AuthzStage::Input, [_, source]) = (event.stage, event.resources) {
            self.0.store(std::ptr::from_ref(source).addr(), Ordering::Relaxed);
        }
    }
}

/// Both views are live while the input event is delivered. A second vector of
/// copied questions would give its source row a different address.
#[tokio::test]
async fn input_audit_borrows_the_same_source_row_as_the_authorizer() {
    let decided = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&decided);
    let audited = Arc::new(AuditedSource::default());
    let service = base()
        .register::<rustfs_gateway::dto::CopyObject, _>(Arc::new(Copying))
        .authorizer(allow_when(move |request| {
            if request.action == "s3:GetObject" {
                seen.store(std::ptr::from_ref(request).addr(), Ordering::Relaxed);
            }
            true
        }))
        .authz_audit(Arc::clone(&audited))
        .build()
        .expect("complete assembly");
    let request = support::signed_with(http::Method::PUT, "/destination/object", &[("x-amz-copy-source", "/source/original")]);
    let (status, body) = exchange(&service, request).await;
    assert_eq!(status, http::StatusCode::OK, "{body}");
    let source = decided.load(Ordering::Relaxed);
    assert_ne!(source, 0, "the source must be authorized");
    assert_eq!(audited.0.load(Ordering::Relaxed), source, "the source row was copied");
}
