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

//! The operation-specific wire text for a negative `max-keys`.
//!
//! Responsible for: the three listing families' below-floor message and the parse-failure control.
//! NOT responsible for: parsing the parameter or the range itself (`super`'s max-keys tests).
//! Upstream: the generated listing decoders. Downstream: nothing.

use super::*;

#[test]
fn n_negative_max_keys_reports_the_aws_operation_message() {
    let request = accepted("GET", "/photos?max-keys=-1", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let error = dto::ListObjects::decode(&view, RequestBody::None).expect_err("a page cannot have fewer than no keys");
    assert_eq!(error.message(), "Argument maxKeys must be an integer between 0 and 2147483647");

    let request = accepted("GET", "/photos?list-type=2&max-keys=-1", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let error = dto::ListObjectsV2::decode(&view, RequestBody::None).expect_err("a page cannot have fewer than no keys");
    assert_eq!(error.message(), "Argument maxKeys must be an integer between 0 and 2147483647");

    let request = accepted("GET", "/photos?versions&max-keys=-1", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let error = dto::ListObjectVersions::decode(&view, RequestBody::None).expect_err("a page cannot have fewer than no keys");
    assert_eq!(error.message(), "max-keys cannot be negative");

    // The operation wording is for the below-floor refusal only; non-integer and overflowing
    // values have their own live-S3 text (the L24 contract) and keep the generic refusal.
    let request = accepted("GET", "/photos?max-keys=abc", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let error = dto::ListObjects::decode(&view, RequestBody::None).expect_err("a non-integer page size is unusable");
    assert_eq!(error.message(), "the request carries a value this member cannot hold");
}
