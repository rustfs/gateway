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

//! Responsible for: round trips and refusals for the lifecycle transition minimum in bucket metadata.
//! NOT responsible for: HTTP requests or tier evaluation.
//! Upstream: the lifecycle persistence codecs. Downstream: bucket metadata regression tests.

use super::*;

fn document(setting: &str) -> String {
    format!("<LifecycleConfiguration>{setting}<Rule><Status>Enabled</Status></Rule></LifecycleConfiguration>")
}

#[test]
fn transition_minimum_survives_every_metadata_writer() {
    let policy = CodecPolicy::security_relevant();
    for setting in [
        "",
        "<TransitionDefaultMinimumObjectSize>all_storage_classes_128K</TransitionDefaultMinimumObjectSize>",
        "<TransitionDefaultMinimumObjectSize>varies_by_storage_class</TransitionDefaultMinimumObjectSize>",
    ] {
        let xml = document(setting);
        let input = xml.as_bytes();
        let config = parse_lifecycle(input).expect("canonical metadata");
        assert_eq!(serialize_lifecycle(&config).expect("canonical output"), input);
        let legacy = parse_lifecycle_legacy_dates(input).expect("RustFS metadata");
        assert_eq!(serialize_lifecycle_legacy_dates(&legacy).expect("RustFS output"), input);
        let extended = parse_lifecycle_with_policy(input, &policy);
        assert_eq!(
            serialize_lifecycle_with_policy(extended.value().expect("policy metadata"), &policy).expect("policy output"),
            input
        );
    }
}

#[test]
fn invalid_transition_minimum_never_falls_back_to_the_legacy_policy() {
    let policy = CodecPolicy::security_relevant();
    for value in [
        "",
        "all_storage_classes_128k",
        "varies_by_storage_class ",
        "future",
        "varies_by_storage_class<Nested/>",
        "all_storage_classes_128K</TransitionDefaultMinimumObjectSize><TransitionDefaultMinimumObjectSize>varies_by_storage_class",
    ] {
        let xml = document(&format!(
            "<TransitionDefaultMinimumObjectSize>{value}</TransitionDefaultMinimumObjectSize>"
        ));
        let input = xml.as_bytes();
        assert!(parse_lifecycle(input).is_err(), "{value}");
        assert!(parse_lifecycle_legacy_dates(input).is_err(), "{value}");
        assert!(parse_lifecycle_with_policy(input, &policy).value().is_err(), "{value}");
    }
}

#[test]
fn a_body_only_projection_cannot_discard_the_header() {
    use crate::persistence::{PersistenceBridgeError, parse_lifecycle_dto};
    let xml = document("<TransitionDefaultMinimumObjectSize>all_storage_classes_128K</TransitionDefaultMinimumObjectSize>");
    assert!(matches!(
        parse_lifecycle_dto(xml.as_bytes()),
        Err(PersistenceBridgeError::UnsupportedPersistedMember("TransitionDefaultMinimumObjectSize"))
    ));
}

#[cfg(feature = "compat-s3s")]
#[test]
fn an_old_writer_cannot_drop_the_transition_minimum() {
    let xml = document("<TransitionDefaultMinimumObjectSize>varies_by_storage_class</TransitionDefaultMinimumObjectSize>");
    let configuration = parse_lifecycle(xml.as_bytes()).expect("valid transition minimum");
    assert!(crate::compat::serialize_s3s_lifecycle(&configuration).is_err());
}
