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

//! `ListObjectsV2` `fetch-owner` boolean parsing as the generated codec sees it.
//!
//! Responsible for: proving only the exact lowercase `true` asks for owners, while every other
//! value is accepted as false.
//! NOT responsible for: the response writer itself, which the listing tests cover.
//! Upstream: the generated `ListObjectsV2` decoder and encoder. Downstream: nothing.

use super::*;

fn v2_with_owner() -> dto::ListObjectsV2Output {
    let mut output = one_entry_listing("a.txt", "b28354b543375bfa94dabaeda722927f");
    if let Some(first) = output.contents.first_mut() {
        first.owner = Some(dto::Owner {
            id: Some("owner-id".to_owned()),
            display_name: Some("owner-name".to_owned()),
        });
    }
    output
}

#[test]
fn fetch_owner_is_true_only_for_exact_lowercase_true() {
    let request = accepted("GET", "/conf-list?list-type=2&fetch-owner=true", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let input = dto::ListObjectsV2::decode(&view, RequestBody::None).expect("decodes");
    assert_eq!(input.fetch_owner, Some(true), "exact lowercase true");

    for raw in ["false", "TRUE", "True", "yes", "bogus", "1"] {
        let request = accepted("GET", &format!("/conf-list?list-type=2&fetch-owner={raw}"), &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let input = dto::ListObjectsV2::decode(&view, RequestBody::None)
            .unwrap_or_else(|error| panic!("fetch-owner={raw} must be accepted as false: {error}"));
        assert_eq!(input.fetch_owner, Some(false), "fetch-owner={raw}");
    }
}

#[test]
fn only_exact_lowercase_true_includes_the_owner() {
    let request = accepted("GET", "/conf-list?list-type=2&fetch-owner=true", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let body = body_text(&dto::ListObjectsV2::encode(v2_with_owner(), &view, 200).expect("encodes").body);
    assert!(body.contains("<Owner><ID>owner-id</ID>"), "fetch-owner=true must include Owner: {body}");

    for raw in ["false", "TRUE", "True", "yes", "bogus", "1"] {
        let request = accepted("GET", &format!("/conf-list?list-type=2&fetch-owner={raw}"), &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let body = body_text(&dto::ListObjectsV2::encode(v2_with_owner(), &view, 200).expect("encodes").body);
        assert!(!body.contains("<Owner>"), "fetch-owner={raw} must omit Owner: {body}");
    }
}
