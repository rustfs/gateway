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

//! Route, dispatch and request-codec contracts for `GetPart` (rustfs/gateway#1716).
//!
//! Responsible for: proving a part read selects its own row ahead of `ListParts` and `GetObject`,
//! that a backend without a handler refuses it by name instead of answering with a part listing
//! or the committed object, that each missing discriminator leaves the row, and that the request
//! codec keeps a `Range` as bytes within the part.
//! NOT responsible for: reading parts or reporting the upload's status (a backend's), or the
//! `s3:GetIncompleteUpload` decision for uploads still in progress (also a backend's).
//! Upstream: `rustfs-gateway-core`, `rustfs-gateway-types`, `support`. Downstream: nothing.
//!
//! Evidence: <https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html> — a part read is
//! an object GET carrying `part`, `partNumber` and `uploadId`, and an optional `Range` selects
//! bytes inside that part.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use http::{Request, StatusCode};
use rustfs_gateway_core::codec::{MetaView, OperationCodec, RequestBody};
use rustfs_gateway_core::dispatch::{NOT_REGISTERED_MESSAGE, Router};
use rustfs_gateway_core::op::{Operation, ResourceShape};
use rustfs_gateway_core::registry::Registry;
use rustfs_gateway_core::route::{RouteTable, TargetKind, generated_entries};
use rustfs_gateway_http::{Limits, WireRequest};
use rustfs_gateway_sig::SigService;
use rustfs_gateway_types::{ErrorCode, dto};

use crate::support::Req;

const PART_READ: &str = "GET /bucket/key?part&partNumber=2&uploadId=upload-1";

fn generated_table() -> RouteTable {
    let entries = generated_entries().expect("the generated rows parse");
    RouteTable::build(entries, &rustfs_gateway_core::route::SHADOWING).expect("the generated table builds")
}

fn routed(table: &RouteTable, line: &str) -> Option<&'static str> {
    table.resolve(&Req::new(line).parts()).map(|entry| entry.op_name)
}

/// A backend that serves the two neighbours a part read would otherwise reach.
fn neighbours_only() -> Registry {
    let mut registry = Registry::new();
    for spec in [<dto::ListParts as Operation>::spec(), <dto::GetObject as Operation>::spec()] {
        registry.register(spec).expect("a registrable spec");
    }
    registry
}

fn accepted(target: &str, headers: &[(&str, &str)]) -> WireRequest<()> {
    let mut builder = Request::builder()
        .method("GET")
        .uri(format!("http://host.invalid{target}"))
        .header("host", "host.invalid");
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(()).expect("valid fixture request");
    WireRequest::accept(request, &Limits::default()).expect("acceptable fixture request")
}

// ── positive ─────────────────────────────────────────────────────────────────────────────────

/// A part read selects GetPart ahead of the ListParts listing and the GetObject fallback.
#[test]
fn a_part_read_routes_to_get_part() {
    assert_eq!(routed(&generated_table(), PART_READ), Some("GetPart"));
}

/// The contract a registered backend inherits: object-scoped `s3:GetObject`, S3 signing.
#[test]
fn get_part_declares_an_object_read_under_s3_signing() {
    let spec = <dto::GetPart as Operation>::spec();
    let auth = spec.auth.expect("GetPart declares an action");
    assert_eq!(auth.actions(), ["s3:GetObject"]);
    assert_eq!(auth.resource, ResourceShape::Object);
    assert_eq!(<dto::GetPart as Operation>::floor().service(), SigService::S3);

    let mut registry = Registry::new();
    registry.register(spec).expect("a registrable spec");
    let router = Router::from_generated(registry).expect("the generated table builds");
    let dispatch = router.dispatch(&Req::new(PART_READ).parts()).expect("GetPart is served");
    assert_eq!(dispatch.entry.op_name, "GetPart");
}

/// The codec keeps `Range` as bytes inside the part: no `Range`-with-`partNumber` refusal here,
/// unlike GetObject, where the same pair is a conflict.
#[test]
fn the_codec_keeps_a_range_within_the_part() {
    let request = accepted("/bucket/key?part&partNumber=2&uploadId=upload-1", &[("range", "bytes=0-3")]);
    let view = MetaView::of(&request, TargetKind::Object).expect("view");
    let input = dto::GetPart::decode(&view, RequestBody::None).expect("a ranged part read decodes");
    assert_eq!(input.part_number, 2);
    assert_eq!(input.upload_id, "upload-1");
    assert_eq!(input.range.as_ref().map(|range| range.as_str()), Some("bytes=0-3"));
}

// ── negative ─────────────────────────────────────────────────────────────────────────────────

/// Without a handler the part read is refused by name — never a part listing, never the
/// committed object's bytes.
#[test]
fn n_an_unhandled_part_read_is_refused_instead_of_reaching_a_neighbour() {
    let router = Router::from_generated(neighbours_only()).expect("the generated table builds");
    let error = router
        .dispatch(&Req::new(PART_READ).parts())
        .expect_err("this registry has no GetPart handler");
    assert_eq!(error.status(), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(*error.code(), ErrorCode::NOT_IMPLEMENTED);
    assert_eq!(error.message(), NOT_REGISTERED_MESSAGE);
    assert_eq!(error.operation(), Some("GetPart"));
}

/// The neighbours keep their own requests once GetPart has a row.
#[test]
fn n_neighbour_requests_stay_with_their_own_operations() {
    let router = Router::from_generated(neighbours_only()).expect("the generated table builds");
    for (line, expected) in [
        ("GET /bucket/key?uploadId=upload-1", "ListParts"),
        ("GET /bucket/key?uploadId=upload-1&partNumber=2", "ListParts"),
        ("GET /bucket/key?partNumber=2", "GetObject"),
        ("GET /bucket/key", "GetObject"),
    ] {
        let dispatch = router.dispatch(&Req::new(line).parts()).expect("a neighbour serves it");
        assert_eq!(dispatch.entry.op_name, expected, "{line}");
    }
}

/// Each discriminator is required: drop any one and the request is not a part read.
#[test]
fn n_a_missing_discriminator_leaves_the_part_row() {
    let table = generated_table();
    for line in [
        "GET /bucket/key?partNumber=2&uploadId=upload-1",
        "GET /bucket/key?part&uploadId=upload-1",
        "GET /bucket/key?part&partNumber=2",
        "GET /bucket/key?part",
    ] {
        assert_ne!(routed(&table, line), Some("GetPart"), "{line}");
    }
}

/// Only an object GET is a part read: other methods and the bucket target never select it.
#[test]
fn n_other_methods_and_the_bucket_target_do_not_select_get_part() {
    let table = generated_table();
    for line in [
        "HEAD /bucket/key?part&partNumber=2&uploadId=upload-1",
        "PUT /bucket/key?part&partNumber=2&uploadId=upload-1",
        "POST /bucket/key?part&partNumber=2&uploadId=upload-1",
        "DELETE /bucket/key?part&partNumber=2&uploadId=upload-1",
        "GET /bucket?part&partNumber=2&uploadId=upload-1",
    ] {
        assert_ne!(routed(&table, line), Some("GetPart"), "{line}");
    }
}

/// An object subresource that ListParts already outranks is not claimed by the part row.
#[test]
fn n_an_object_subresource_alongside_the_part_keys_is_not_a_part_read() {
    let table = generated_table();
    for key in ["acl", "attributes", "legal-hold", "retention", "tagging"] {
        let line = format!("{PART_READ}&{key}");
        assert_ne!(routed(&table, &line), Some("GetPart"), "{line}");
    }
}

/// A part number the wire cannot carry as an integer is refused by the codec.
#[test]
fn n_a_non_numeric_part_number_is_refused_by_the_codec() {
    let request = accepted("/bucket/key?part&partNumber=two&uploadId=upload-1", &[]);
    let view = MetaView::of(&request, TargetKind::Object).expect("view");
    let error = dto::GetPart::decode(&view, RequestBody::None).expect_err("partNumber must be an integer");
    assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{error}");
}
