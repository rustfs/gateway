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

//! Responsible for: keeping the paused clock still until real socket I/O is ready.
//! NOT responsible for: pausing the runtime or changing transport deadlines.
//! Upstream: unit and integration socket fixtures. Downstream: Tokio's task scheduler.

use std::time::Duration;

/// Poll socket work under an already-paused clock, leaving clock advancement to the caller.
pub(crate) async fn poll_without_auto_advance<T>(future: impl std::future::Future<Output = T>) -> T {
    let started = std::time::Instant::now();
    tokio::pin!(future);
    loop {
        tokio::select! {
            result = &mut future => break result,
            () = tokio::task::yield_now() => {
                assert!(started.elapsed() < Duration::from_secs(10), "socket admission or healthy request stalled");
            }
        }
    }
}
