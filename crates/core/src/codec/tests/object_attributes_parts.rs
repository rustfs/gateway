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

//! `GetObjectAttributes` `ObjectParts` serialization for count-only and paged answers
//! (rustfs/rustfs#10716).
//!
//! Responsible for: proving a count-only `ObjectParts` omits `MaxParts` and `IsTruncated`, while a
//! paged answer writes both even when `IsTruncated` is false.
//! NOT responsible for: how a backend computes part counts or validates page bounds.
//! Upstream: the generated `GetObjectAttributes` encoder. Downstream: nothing.

use super::*;

fn encode_parts(parts: dto::GetObjectAttributesParts) -> String {
    let request = accepted("GET", "/bucket/key?attributes", &[("x-amz-object-attributes", "ObjectParts")]);
    let view = MetaView::of(&request, TargetKind::Object).expect("view");
    let output = dto::GetObjectAttributesOutput {
        object_parts: Some(parts),
        ..Default::default()
    };
    let response = dto::GetObjectAttributes::encode(output, &view, 200).expect("encodes");
    body_text(&response.body)
}

#[test]
fn count_only_object_parts_omits_the_page_fields() {
    let body = encode_parts(dto::GetObjectAttributesParts {
        total_parts_count: 2,
        ..Default::default()
    });
    assert!(body.contains("<PartsCount>2</PartsCount>"), "{body}");
    assert!(!body.contains("<MaxParts>"), "{body}");
    assert!(!body.contains("<IsTruncated>"), "{body}");
    assert!(!body.contains("<Part>"), "{body}");
}

#[test]
fn paged_object_parts_emits_max_parts_and_explicit_false_truncation() {
    let body = encode_parts(dto::GetObjectAttributesParts {
        total_parts_count: 2,
        max_parts: Some(1),
        is_truncated: Some(false),
        ..Default::default()
    });
    assert!(body.contains("<MaxParts>1</MaxParts>"), "{body}");
    assert!(body.contains("<IsTruncated>false</IsTruncated>"), "{body}");
}
