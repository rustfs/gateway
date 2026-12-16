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

//! Responsible for: pinning the ListParts/GetObjectRetention overlap and its registration scope.
//! NOT responsible for: deciding AWS selector precedence or altering either decoder.
//! Upstream: captured nightly inputs and the differential register.
//! Downstream: the decode fuzz property and matrix tests.

use crate::known::Kind;
use crate::{Finding, Item, KnownDiffs, Priority, RawRequest};

fn route() -> Finding {
    Finding {
        kind: Kind::Decode,
        operation: "ListParts".to_owned(),
        priority: Priority::Route,
        item: Item::Route,
        gateway: "ListParts".to_owned(),
        s3s: "GetObjectRetention".to_owned(),
    }
}

fn outcome() -> Finding {
    Finding {
        item: Item::Outcome,
        priority: Priority::Fail,
        gateway: "handled".to_owned(),
        s3s: "501 NotImplemented: GetObjectRetention is not implemented yet".to_owned(),
        ..route()
    }
}

#[test]
fn captured_inputs_remain_compared_and_registered() {
    for input in [
        &include_bytes!("../../../../fuzz/seeds/decode_diff/retention-list-parts-original")[..],
        &include_bytes!("../../../../fuzz/seeds/decode_diff/retention-list-parts-minimal")[..],
    ] {
        let request = crate::fuzz::request_of(input).expect("the input stays in the compared domain");
        let diff = crate::decode_diff(&request).expect("both stacks run");
        assert!(diff.findings().contains(&route()), "{diff:?}");
        assert_eq!(crate::fuzz::check_decode(input), Ok(()), "{diff:?}");
    }
}

#[test]
fn missing_disguised_and_fragment_only_selectors_stay_unregistered() {
    let register = KnownDiffs::checked_in().expect("the register parses");
    for finding in [route(), outcome()] {
        for target in [
            "/bkt/k",
            "/bkt/k?uploadId=u",
            "/bkt/k?retention",
            "/bkt/k?uploadId=u&prefix=retention",
            "/bkt/k?retention&prefix=uploadId",
            "/bkt/k?Retention&uploadId=u",
            "/bkt/k?retention&UploadId=u",
            "/bkt/k?%72etention&uploadId=u",
            "/bkt/k?retention&%75ploadId=u",
            "/bkt/k?uploadId=u#&retention",
            "/bkt/k?retention#&uploadId=u",
        ] {
            let request = RawRequest::get(target);
            assert!(!register.verdict_for(&request, vec![finding.clone()]).passed(), "{target}");
        }
    }
}

#[test]
fn other_operations_values_kinds_and_items_stay_unregistered() {
    let register = KnownDiffs::checked_in().expect("the register parses");
    let request = RawRequest::get("/bkt/k?retention&uploadId=u");
    for base in [route(), outcome()] {
        assert!(!register.verdict(vec![base.clone()]).passed());
        for change in ["operation", "gateway", "s3s", "kind", "item"] {
            let mut finding = base.clone();
            match change {
                "operation" => finding.operation = "GetObject".to_owned(),
                "gateway" => finding.gateway = "GetObject".to_owned(),
                "s3s" => finding.s3s = "GetObject".to_owned(),
                "kind" => finding.kind = Kind::Encode,
                _ => {
                    finding.item = if finding.item == Item::Route {
                        Item::Outcome
                    } else {
                        Item::Route
                    };
                }
            }
            assert!(!register.verdict_for(&request, vec![finding.clone()]).passed(), "{finding:?}");
        }
    }
}

#[test]
fn malformed_list_parts_outcomes_stay_unregistered() {
    let register = KnownDiffs::checked_in().expect("the register parses");
    let request = RawRequest::get("/bkt/k?retention&uploadId=u&max-parts=invalid");
    let diff = crate::decode_diff(&request).expect("both stacks run");
    assert!(diff.findings().contains(&route()), "{diff:?}");
    assert!(register.verdict_for(&request, vec![route()]).passed());
    assert!(!register.verdict_for(&request, diff.findings()).passed(), "{diff:?}");
}
