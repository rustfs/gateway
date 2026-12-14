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
//! NOT responsible for: reading parts or reporting the upload's status (a backend's).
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
use rustfs_gateway_core::route::{RouteTable, Selection, TargetKind, generated_entries};
use rustfs_gateway_core::{ActionRule, Decision};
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

/// Every action a part read can need, granted together.
const ALL_THREE: [&str; 3] = ["s3:GetObject", "s3:GetIncompleteUpload", "s3:GetObjectVersion"];

/// The decision GetPart's rule reaches when only `granted` actions are allowed.
fn decided(granted: &[&str]) -> Decision {
    let auth = <dto::GetPart as Operation>::spec().auth.expect("GetPart declares an action");
    let decisions: Vec<Decision> = auth
        .actions()
        .iter()
        .map(|action| {
            if granted.contains(action) {
                Decision::Allow
            } else {
                Decision::Deny
            }
        })
        .collect();
    auth.rule().combine(&decisions).decision
}

/// All three actions are required, on the object; SigV2 is refused; a registered backend is
/// reached.
#[test]
fn get_part_requires_all_three_actions_and_refuses_sigv2() {
    let spec = <dto::GetPart as Operation>::spec();
    let auth = spec.auth.expect("GetPart declares an action");
    assert!(matches!(auth.rule(), ActionRule::AllOf(_)));
    assert_eq!(auth.actions(), ALL_THREE);
    assert_eq!(decided(&ALL_THREE), Decision::Allow);
    assert_eq!(auth.resource, ResourceShape::Object);
    let floor = <dto::GetPart as Operation>::floor();
    assert_eq!(floor.service(), SigService::S3);
    assert!(floor.refuses_sigv2_under_every_policy());

    let mut registry = Registry::new();
    registry.register(spec).expect("a registrable spec");
    let router = Router::from_generated(registry).expect("the generated table builds");
    let dispatch = router.dispatch(&Req::new(PART_READ).parts()).expect("GetPart is served");
    assert_eq!(dispatch.entry.op_name, "GetPart");
}

/// `Range` stays bytes inside the part (no GetObject-style conflict with `partNumber`), and the
/// upload id is a capability claim, not a plain string.
#[test]
fn the_codec_keeps_a_range_within_the_part() {
    let request = accepted("/bucket/key?part&partNumber=2&uploadId=upload-1", &[("range", "bytes=0-3")]);
    let view = MetaView::of(&request, TargetKind::Object).expect("view");
    let input = dto::GetPart::decode(&view, RequestBody::None).expect("a ranged part read decodes");
    assert_eq!(input.part_number, 2);
    assert!(!input.upload_id.is_explicitly_empty());
    assert_eq!(input.range.as_ref().map(|range| range.as_str()), Some("bytes=0-3"));
}

/// Both ends of the part-number range decode.
#[test]
fn part_numbers_one_and_ten_thousand_decode() {
    for number in [1, 10_000] {
        let request = accepted(&format!("/bucket/key?part&partNumber={number}&uploadId=u"), &[]);
        let view = MetaView::of(&request, TargetKind::Object).expect("view");
        let input = dto::GetPart::decode(&view, RequestBody::None).expect("an in-range part number");
        assert_eq!(input.part_number, number);
    }
}

// ── negative ─────────────────────────────────────────────────────────────────────────────────

/// Without a handler the part read is refused by name: never a listing, never the object.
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

/// Each line resolves to exactly its own operation once GetPart has a row.
#[test]
fn n_requests_that_are_not_part_reads_keep_their_operation() {
    let table = generated_table();
    for (line, expected) in [
        ("GET /bucket/key?uploadId=u", Some("ListParts")),
        ("GET /bucket/key?partNumber=2&uploadId=u", Some("ListParts")),
        ("GET /bucket/key?part&uploadId=u", None),
        ("GET /bucket/key?part&partNumber=2", None),
        ("GET /bucket/key?part", None),
        ("GET /bucket/key?partNumber=2", Some("GetObject")),
        ("HEAD /bucket/key?part&partNumber=2&uploadId=u", Some("HeadObject")),
        ("PUT /bucket/key?part&partNumber=2&uploadId=u", Some("UploadPart")),
        ("POST /bucket/key?part&partNumber=2&uploadId=u", Some("CompleteMultipartUpload")),
        ("DELETE /bucket/key?part&partNumber=2&uploadId=u", Some("AbortMultipartUpload")),
        ("GET /bucket?part&partNumber=2&uploadId=u", Some("ListObjects")),
    ] {
        assert_eq!(routed(&table, line), expected, "{line}");
    }
}

/// An object subresource next to the three keys is that subresource's request, or no row, never a
/// part read.
#[test]
fn n_an_object_subresource_alongside_the_part_keys_is_not_a_part_read() {
    let table = generated_table();
    for (key, expected) in [
        ("acl", Some("GetObjectAcl")),
        ("attributes", Some("GetObjectAttributes")),
        ("legal-hold", Some("GetObjectLegalHold")),
        ("retention", Some("GetObjectRetention")),
        ("tagging", Some("GetObjectTagging")),
        ("torrent", None),
        ("annotation&annotationName=a", None),
    ] {
        let line = format!("{PART_READ}&{key}");
        assert_eq!(routed(&table, &line), expected, "{line}");
    }
}

/// Part numbers outside one to ten thousand are refused by the codec, naming the member.
#[test]
fn n_an_out_of_range_part_number_is_refused_by_the_codec() {
    for number in ["0", "-1", "10001", "two"] {
        let request = accepted(&format!("/bucket/key?part&partNumber={number}&uploadId=u"), &[]);
        let view = MetaView::of(&request, TargetKind::Object).expect("view");
        let error = dto::GetPart::decode(&view, RequestBody::None).expect_err("an out-of-range part number");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{number}: {error}");
        assert_eq!(error.code(), &ErrorCode::INVALID_ARGUMENT, "{number}: {error}");
        assert_eq!(error.member(), Some("PartNumber"), "{number}: {error}");
    }
}

/// A request that reaches GetPart without one of its required keys (only possible through the
/// legacy `x-id`) is refused by the codec, not served with a default.
#[test]
fn n_a_missing_part_number_or_upload_id_is_refused_by_the_codec() {
    for (target, member) in [
        ("/bucket/key?part&uploadId=u", "PartNumber"),
        ("/bucket/key?part&partNumber=2", "UploadId"),
    ] {
        let request = accepted(target, &[]);
        let view = MetaView::of(&request, TargetKind::Object).expect("view");
        let error = dto::GetPart::decode(&view, RequestBody::None).expect_err("a required key is missing");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{target}: {error}");
        assert_eq!(error.member(), Some(member), "{target}: {error}");
    }
}

/// Under `Selection::RustfsLegacy` a part read stays ListParts until the backend registers
/// GetPart (rustfs/gateway#1729); the table selector routes it to GetPart either way.
#[test]
fn legacy_selection_offers_get_part_only_once_registered() {
    let legacy_op = |registry: Registry| {
        let router = Router::from_generated(registry)
            .expect("the generated router builds")
            .selecting(Selection::RustfsLegacy);
        router.resolve(&Req::new(PART_READ).parts()).map(|entry| entry.op_name)
    };
    assert_eq!(legacy_op(neighbours_only()), Some("ListParts"));
    let mut with_get_part = neighbours_only();
    with_get_part
        .register(<dto::GetPart as Operation>::spec())
        .expect("a registrable spec");
    assert_eq!(legacy_op(with_get_part), Some("GetPart"));
    let table = Router::from_generated(neighbours_only()).expect("the generated router builds");
    assert_eq!(table.resolve(&Req::new(PART_READ).parts()).map(|entry| entry.op_name), Some("GetPart"));
}

/// A versioned part read needs `s3:GetObjectVersion` (AWS GetPart permissions): the two other
/// actions alone are denied before any bytes are read, and so is each pair missing one.
#[test]
fn n_a_part_read_without_get_object_version_is_denied() {
    assert_eq!(decided(&["s3:GetObject", "s3:GetIncompleteUpload"]), Decision::Deny);
    assert_eq!(decided(&["s3:GetObject", "s3:GetObjectVersion"]), Decision::Deny);
    assert_eq!(decided(&["s3:GetIncompleteUpload", "s3:GetObjectVersion"]), Decision::Deny);
}
