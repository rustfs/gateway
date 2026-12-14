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

//! Responsible for: replaying the encryption/multipart overlap and bounding its registration.
//! NOT responsible for: AWS selector precedence or changes to either runtime router.
//! Upstream: nightly crash inputs and the differential register. Downstream: stable fuzz replay.

use crate::known::Kind;
use crate::{Finding, Item, KnownDiffs, Priority, RawRequest};

fn route() -> Finding {
    Finding {
        kind: Kind::Decode,
        operation: "UploadPart".to_owned(),
        priority: Priority::Route,
        item: Item::Route,
        gateway: "UploadPart".to_owned(),
        s3s: "UpdateObjectEncryption".to_owned(),
    }
}

fn outcome() -> Finding {
    Finding {
        item: Item::Outcome,
        priority: Priority::Fail,
        gateway: "handled".to_owned(),
        s3s: "501 NotImplemented: UpdateObjectEncryption is not implemented yet".to_owned(),
        ..route()
    }
}

#[test]
fn captured_inputs_remain_compared_and_registered() {
    for input in [
        &include_bytes!("../../../../fuzz/seeds/decode_diff/encryption-upload-part-original")[..],
        &include_bytes!("../../../../fuzz/seeds/decode_diff/encryption-upload-part-minimal")[..],
    ] {
        let request = crate::fuzz::request_of(input).expect("the captured input stays compared");
        let diff = crate::decode_diff(&request).expect("both stacks run");
        assert!(diff.findings().contains(&route()), "{diff:?}");
        assert_eq!(crate::fuzz::check_decode(input), Ok(()), "{diff:?}");
    }
}

#[test]
fn missing_disguised_and_fragment_only_selectors_stay_unregistered() {
    let register = KnownDiffs::checked_in().expect("the register parses");
    for target in [
        "/bkt/k?encryption&uploadId=u",
        "/bkt/k?encryption&partNumber=1",
        "/bkt/k?uploadId=u&partNumber=1",
        "/bkt/k?prefix=encryption&uploadId=u&partNumber=1",
        "/bkt/k?Encryption&uploadId=u&partNumber=1",
        "/bkt/k?encryption&UploadId=u&partNumber=1",
        "/bkt/k?encryption&uploadId=u&PartNumber=1",
        "/bkt/k?%65ncryption&uploadId=u&partNumber=1",
        "/bkt/k?encryption&%75ploadId=u&partNumber=1",
        "/bkt/k?encryption&uploadId=u&%70artNumber=1",
        "/bkt/k?uploadId=u&partNumber=1#&encryption",
        "/bkt/k?encryption&partNumber=1#&uploadId=u",
        "/bkt/k?encryption&uploadId=u#&partNumber=1",
    ] {
        let request = RawRequest::put(target, b"");
        for finding in [route(), outcome()] {
            assert!(!register.verdict_for(&request, vec![finding]).passed(), "{target}");
        }
    }
}

#[test]
fn other_operations_values_kinds_and_items_stay_unregistered() {
    let register = KnownDiffs::checked_in().expect("the register parses");
    let request = RawRequest::put("/bkt/k?encryption&uploadId=u&partNumber=1", b"");
    for base in [route(), outcome()] {
        assert!(!register.verdict(vec![base.clone()]).passed());
        for change in ["operation", "gateway", "s3s", "kind", "item"] {
            let mut finding = base.clone();
            match change {
                "operation" => finding.operation = "GetObject".to_owned(),
                "gateway" => finding.gateway = "GetObject".to_owned(),
                "s3s" => finding.s3s = "PutObjectRetention".to_owned(),
                "kind" => finding.kind = Kind::Encode,
                _ => {
                    finding.item = if finding.item == Item::Route {
                        Item::Outcome
                    } else {
                        Item::Route
                    }
                }
            }
            assert!(!register.verdict_for(&request, vec![finding.clone()]).passed(), "{finding:?}");
        }
    }
}

#[test]
fn malformed_upload_part_outcomes_stay_unregistered() {
    let register = KnownDiffs::checked_in().expect("the register parses");
    for (part, body) in [
        (
            "invalid",
            &b"<ObjectEncryption><SSE-KMS><KMSKeyArn>key</KMSKeyArn></SSE-KMS></ObjectEncryption>"[..],
        ),
        ("1", &b"<ObjectEncryption>"[..]),
        ("1", &b""[..]),
    ] {
        let target = format!("/bkt/k?encryption&uploadId=u&partNumber={part}");
        let request = RawRequest::put(&target, body);
        let diff = crate::decode_diff(&request).expect("both stacks run");
        assert!(diff.findings().contains(&route()), "{diff:?}");
        assert!(register.verdict_for(&request, vec![route()]).passed());
        assert!(!register.verdict_for(&request, diff.findings()).passed(), "{diff:?}");
    }
}
