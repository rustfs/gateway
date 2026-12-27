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

//! Unit controls for route predicate matching on `selector.rs`.
//!
//! Responsible for: verifying ASCII case-insensitive `Predicate::HeaderPrefix` matching and
//! single-value form-decoded `Predicate::QueryDecodedEquals` matching against accepted
//! `WireRequest` heads.
//! NOT responsible for: full route-table resolution (`crates/core/tests/route_table.rs`) or
//! lattice overlap checks (`lattice.rs`).
//! Upstream: the parent `selector` module. Downstream: nothing; this is a leaf test module.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use super::*;
use http::Request;
use rustfs_gateway_http::{Limits, WireRequest};

fn accept_with_content_type(content_type: Option<&str>) -> WireRequest<()> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("http://host.invalid/bucket")
        .header("host", "host.invalid");
    if let Some(value) = content_type {
        builder = builder.header("content-type", value);
    }
    WireRequest::accept(builder.body(()).expect("valid request"), &Limits::default()).expect("accepted")
}

fn parts_of(wire: &WireRequest<()>) -> RouteRequestParts<'_> {
    RouteRequestParts {
        method: wire.method(),
        path: wire.raw_path().as_str(),
        target: TargetKind::Bucket,
        host_class: HostClass::Standard,
        arn_form: None,
        query: wire.query(),
        headers: wire.headers(),
        host_named_bucket: false,
    }
}

#[test]
fn n_header_prefix_matches_ascii_case_insensitively() {
    let predicate = Predicate::HeaderPrefix("content-type", "multipart/form-data");
    for matching in [
        "multipart/form-data; boundary=x",
        "Multipart/Form-Data; boundary=x",
        "MULTIPART/FORM-DATA; boundary=x",
        "mUlTiPaRt/FoRm-DaTa",
    ] {
        let wire = accept_with_content_type(Some(matching));
        assert!(predicate.matches(&parts_of(&wire)), "failed for {matching}");
    }
    for non_matching in ["text/plain", "multipart/mixed; boundary=x", "multipart/form", ""] {
        let wire = accept_with_content_type(Some(non_matching));
        assert!(!predicate.matches(&parts_of(&wire)), "unexpectedly matched {non_matching}");
    }
    let absent = accept_with_content_type(None);
    assert!(!predicate.matches(&parts_of(&absent)));
}

fn accept_with_query(query: &str) -> WireRequest<()> {
    let uri = if query.is_empty() {
        "http://host.invalid/rustfs/admin/v3/set-group-status".to_owned()
    } else {
        format!("http://host.invalid/rustfs/admin/v3/set-group-status?{query}")
    };
    let request = Request::builder()
        .method("PUT")
        .uri(uri)
        .header("host", "host.invalid")
        .body(())
        .expect("valid request");
    WireRequest::accept(request, &Limits::default()).expect("accepted")
}

#[test]
fn query_decoded_equals_matches_single_form_decoded_values_without_changing_raw_query_equals() {
    let decoded = Predicate::QueryDecodedEquals("status", "enabled");
    let raw = Predicate::QueryEquals("status", "enabled");
    for encoded in [
        "group=ops&status=%65nabled",
        "group=ops&status=en%61bl%65%64",
        "group=ops&status=%65%6E%61%62%6C%65%64",
    ] {
        let wire = accept_with_query(encoded);
        let parts = parts_of(&wire);
        assert!(decoded.matches(&parts), "decoded predicate missed {encoded}");
        assert!(!raw.matches(&parts), "raw predicate unexpectedly matched {encoded}");
    }
    let literal = accept_with_query("group=ops&status=enabled");
    assert!(decoded.matches(&parts_of(&literal)));
    assert!(raw.matches(&parts_of(&literal)));

    for rejected in [
        "",
        "group=ops",
        "group=ops&status=disabled",
        "group=ops&status=%64isabled",
        "group=ops&status=enabled+",
        "group=ops&status=enabled%20",
        "group=ops&status=%2565nabled",
        "group=ops&status=enabled&status=disabled",
        "group=ops&status=enabled&status=enabled",
    ] {
        let wire = accept_with_query(rejected);
        assert!(!decoded.matches(&parts_of(&wire)), "unexpectedly matched {rejected}");
    }

    let spaced = Predicate::QueryDecodedEquals("note", "a b%c");
    for matching in ["note=a+b%25c", "note=a%20b%c", "note=%61+b%25%63"] {
        let wire = accept_with_query(matching);
        assert!(spaced.matches(&parts_of(&wire)), "failed for {matching}");
    }
}
