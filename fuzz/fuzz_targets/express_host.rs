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

//! Fuzzes S3 Express regional control, zonal data, access point, and legacy host resolution.
//!
//! Responsible for: the libFuzzer entry point for the `express_host` property (FUZZ-01).
//! NOT responsible for: the property itself, or the fixed-seed replay that runs it on stable.
//! Upstream: libFuzzer bytes; seed from `fuzz/seeds/express_host/`.
//! Downstream: `VirtualHostStyle`, `LegacyRustfsVirtualHosts`, `RouteTable`, and naming validators
//! through `crates/gateway/tests/s3_express_runtime/properties/express_host.rs`.

#![no_main]

#[path = "../../crates/gateway/tests/s3_express_runtime/properties/express_host.rs"]
mod express_host;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    let _ = express_host::check(input);
});
