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

//! Responsible for: refusing newly modeled subresources before unrelated fallback operations.
//! NOT responsible for: implementing deferred operations or choosing the legacy selector policy.
//! Upstream: generated standard routes. Downstream: core integration tests.

use crate::support::Req;
use rustfs_gateway_core::RouterBuilder;

fn refused(request: &str) {
    let router = RouterBuilder::new().build().expect("standard router");
    let request = Req::new(request);
    let parts = request.parts();
    assert!(router.resolve(&parts).is_none(), "compiled fallback claimed the deferred selector");
    assert!(
        router.resolve_readable(&parts).is_none(),
        "readable fallback claimed the deferred selector"
    );
    let error = router.dispatch(&parts).expect_err("deferred operation must be refused");
    assert_eq!(error.code().as_str(), "NotImplemented");
}

#[test]
fn n_default_storage_read_is_not_a_key_listing() {
    refused("GET /bucket?default-storage-class");
}

#[test]
fn n_default_storage_write_is_not_bucket_creation() {
    refused("PUT /bucket?default-storage-class");
}

/// A part read is GetPart's own row now (rustfs/gateway#1716): never an object read or a part
/// listing, and still refused while no backend registers GetPart.
#[test]
fn n_part_read_is_not_an_object_read() {
    let router = RouterBuilder::new().build().expect("standard router");
    let request = Req::new("GET /bucket/key?part&partNumber=1&uploadId=example");
    let parts = request.parts();
    assert_eq!(router.resolve(&parts).map(|entry| entry.op_name), Some("GetPart"));
    assert_eq!(router.resolve_readable(&parts).map(|entry| entry.op_name), Some("GetPart"));
    let error = router.dispatch(&parts).expect_err("an unregistered GetPart must be refused");
    assert_eq!(error.code().as_str(), "NotImplemented");
}

#[test]
fn ordinary_fallbacks_keep_their_operations() {
    let router = RouterBuilder::new().build().expect("standard router");
    for (request, operation) in [
        ("GET /bucket", "ListObjects"),
        ("PUT /bucket", "CreateBucket"),
        ("GET /bucket/key", "GetObject"),
    ] {
        let request = Req::new(request);
        assert_eq!(router.resolve(&request.parts()).expect("ordinary route").op_name, operation);
        assert_eq!(router.resolve_readable(&request.parts()).expect("ordinary route").op_name, operation);
    }
}
