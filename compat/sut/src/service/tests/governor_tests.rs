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

//! The profile limits failed authentication and anonymous bursts while refunding verified requests.

use super::*;

const BURST: usize = 300;

async fn statuses(request: impl Fn() -> http::Request<Bytes>) -> Vec<u16> {
    let root = TestRoot::new();
    let (_backend, service) = assembled(&two_identity_options(&root, &[]));
    let mut burst = tokio::task::JoinSet::new();
    for _ in 0..BURST {
        let service = service.clone();
        let request = request();
        burst.spawn(async move { exchange(&service, request).await.status().as_u16() });
    }
    burst.join_all().await
}

#[tokio::test]
async fn n_an_anonymous_burst_is_bounded() {
    let anonymous = || {
        http::Request::builder()
            .uri("/")
            .header(http::header::HOST, "s3.example.com")
            .body(Bytes::new())
            .expect("an anonymous request")
    };
    let statuses = statuses(anonymous).await;
    assert!(statuses.contains(&403), "{statuses:?}");
    assert!(statuses.contains(&503), "{statuses:?}");
    assert!(statuses.iter().all(|status| matches!(status, 403 | 503)), "{statuses:?}");
}

#[tokio::test]
async fn n_a_wrongly_signed_burst_is_bounded() {
    let statuses = statuses(|| signed(MAIN_KEY, ALT_SECRET, http::Method::GET, "/", Bytes::new(), &[])).await;
    assert!(statuses.contains(&403), "{statuses:?}");
    assert!(statuses.contains(&503), "{statuses:?}");
    assert!(statuses.iter().all(|status| matches!(status, 403 | 503)), "{statuses:?}");
}

#[tokio::test]
async fn a_signed_burst_is_served() {
    let statuses = statuses(|| as_main(http::Method::GET, "/", Bytes::new())).await;
    assert!(statuses.iter().all(|status| *status == 200), "{statuses:?}");
}

#[test]
fn framework_governors_are_bounded() {
    let root = TestRoot::new();
    let (_backend, service) = assembled(&two_identity_options(&root, &[]));
    let report = service.security_posture().to_string();
    assert!(report.contains("per-IP bucket: bounded"), "{report}");
    assert!(!report.contains("unlimited pre-authentication layers: aggregate"), "{report}");
    assert!(!report.contains("closed pre-authentication layers: aggregate"), "{report}");
}
