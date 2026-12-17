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

//! Checks the integrity claim required before decoding a buffered document.
//!
//! Responsible for: how the codec recognizes checksum headers and trailer declarations.
//! NOT responsible for: verifying digest bytes, which the wire layer handles.
//! Upstream: the parent module's request fixtures. Downstream: nothing.

use super::{MetaView, TargetKind, accepted};
use crate::codec::value::require_integrity;

#[test]
fn n_checksum_metadata_is_not_a_digest() {
    for header in [
        ("x-amz-checksum-algorithm", "CRC32"),
        ("x-amz-checksum-type", "FULL_OBJECT"),
        ("x-amz-checksum-mode", "ENABLED"),
        ("x-amz-trailer", "x-amz-checksum-mode"),
        ("x-amz-trailer", "x-amz-checksum-unknown"),
    ] {
        let request = accepted("PUT", "/bucket?lifecycle", &[header]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let error = require_integrity(&view).expect_err(header.0);
        assert_eq!(error.code().as_str(), "InvalidRequest", "{header:?}");
    }
}

#[test]
fn a_known_checksum_trailer_satisfies_the_claim() {
    let request = accepted("PUT", "/bucket?lifecycle", &[("x-amz-trailer", "X-Amz-Checksum-CRC32")]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    require_integrity(&view).expect("checksum trailer");
}
