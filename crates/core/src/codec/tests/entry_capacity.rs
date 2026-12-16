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

//! Checks how much space a decoded DeleteObjects list retains for its entries.
//!
//! Responsible for: repeated elements and unrelated siblings in flattened request lists.
//! NOT responsible for: request integrity checks or the XML parser's own allocations.
//! Upstream: the codec test harness. Downstream: DeleteObjects decoding and its DTO.

use bytes::Bytes;
use rustfs_gateway_types::dto;

use super::{DELETE_INTEGRITY, accepted};
use crate::codec::{MetaView, OperationCodec, RequestBody};
use crate::route::TargetKind;

fn decoded_list(entries: usize, others: usize) -> (usize, usize) {
    let request = accepted("POST", "/photos?delete", DELETE_INTEGRITY);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let rows = "<s:Object><s:Key>sample</s:Key></s:Object>".repeat(entries);
    let extra = "<s:Other/>".repeat(others);
    let xml = format!(r#"<s:Delete xmlns:s="urn:x">{rows}{extra}<s:Quiet>true</s:Quiet></s:Delete>"#);
    let input = dto::DeleteObjects::decode(&view, RequestBody::Buffered(Bytes::from(xml))).expect("valid list");
    let objects = input.delete.objects;
    (objects.len(), objects.capacity())
}

#[test]
fn reserves_the_number_of_matching_entries() {
    for count in [100, 1_000] {
        assert_eq!(decoded_list(count, 2), (count, count));
    }
}

#[test]
fn n_ignores_non_entry_siblings_when_sizing_a_list() {
    let (len, capacity) = decoded_list(1, 128);
    assert_eq!(len, 1);
    assert!(capacity <= 4, "only one entry, got room for {capacity}");
}

#[test]
fn n_the_reservation_limit_does_not_truncate_the_list() {
    let children = vec![
        rustfs_gateway_xml::XmlNode {
            name: "Object".into(),
            ..Default::default()
        };
        1_025
    ];
    assert_eq!(crate::codec::document::entry_capacity(&children, "Object"), 1_024);
    assert_eq!(decoded_list(1_025, 0).0, 1_025);
}
