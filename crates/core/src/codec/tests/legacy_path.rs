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

//! Legacy RustFS's path split (rustfs/gateway#1115): the pre-routing classification and the
//! bucket and key a view then reads, agreeing with each other and with legacy RustFS.
//!
//! Responsible for: pinning [`legacy_rustfs_target`] and the view's reading under
//! [`rustfs_gateway_types::PathSplit::RustfsLegacy`] to legacy RustFS's answers on a legacy build:
//! `GET /bkt%2Fsrc` read `src` in `bkt`, `GET //bkt` was `400 InvalidBucketName`, `GET /bkt/a%FFb`
//! was `400 InvalidURI`.
//! NOT responsible for: where the pipeline applies the split (the gateway's `legacy_addressing`),
//! or the bucket rules themselves (`rustfs-gateway-types`).
//! Upstream: the parent codec test helpers. Downstream: nothing; this is a leaf test module.

use std::sync::Arc;

use rustfs_gateway_types::{ErrorCode, LegacyRustfsNameValidator, NamePolicy, SlashPolicy};

use crate::codec::tests::accepted;
use crate::codec::{CodecError, MetaView, legacy_rustfs_decodable, legacy_rustfs_target};
use crate::route::TargetKind;

fn legacy() -> NamePolicy {
    NamePolicy::default()
        .with_slash_policy(SlashPolicy::RustfsLegacy)
        .with_legacy_rustfs_key_floor()
        .with_validator(Arc::new(LegacyRustfsNameValidator))
        .with_legacy_rustfs_path_split()
}

fn code(error: CodecError) -> ErrorCode {
    error.code().clone()
}

/// The pre-routing target, and, when there is one, the bucket and key the view reads under it.
fn addressed(target: &str) -> Result<(TargetKind, Option<String>, Option<String>), ErrorCode> {
    let request = accepted("GET", target, &[]);
    let kind = legacy_rustfs_target(request.raw_path().as_str(), false, &legacy()).map_err(code)?;
    let view = MetaView::of_with(&request, kind, &legacy()).map_err(code)?;
    Ok((
        kind,
        view.bucket().map(|bucket| bucket.as_str().to_owned()),
        view.key().map(|key| key.as_str().to_owned()),
    ))
}

fn object(bucket: &str, key: &str) -> Result<(TargetKind, Option<String>, Option<String>), ErrorCode> {
    Ok((TargetKind::Object, Some(bucket.to_owned()), Some(key.to_owned())))
}

fn bucket(name: &str) -> Result<(TargetKind, Option<String>, Option<String>), ErrorCode> {
    Ok((TargetKind::Bucket, Some(name.to_owned()), None))
}

#[test]
fn path_validation_skips_the_literal_suffix_after_the_last_escape() {
    let suffix = "\u{96ea}".repeat(300);
    for span in ["%20", "%E9%9B%AA", "%20in%2Fbetween%25"] {
        let path = format!("/photos/{span}{suffix}");
        assert_eq!(super::utf8::escaped_span(&path), Some(span));
    }
}

#[test]
fn path_validation_keeps_bad_bytes_and_incomplete_escapes_at_the_boundary() {
    for tail in [
        "%FF",
        "%C3",
        "%E9%9B",
        "%F0%9F%93",
        "%%80",
        "%2%FF",
        "%FF%",
        "%FF%a",
        "%C0%AF",
        "%ED%A0%80",
        "%80%\u{96ea}",
    ] {
        let path = format!("/photos/%20{tail}\u{96ea}.txt");
        assert_eq!(legacy_rustfs_decodable(&path).map_err(code), Err(ErrorCode::INVALID_URI), "{tail}");
    }
    for tail in ["%", "%a", "%\u{96ea}", "%a\u{96ea}", "%%", "%%20"] {
        assert!(legacy_rustfs_decodable(&format!("/photos/{tail}")).is_ok(), "{tail}");
    }
}

#[test]
fn path_validation_accepts_utf8_across_buffer_boundaries_and_decodes_only_once() {
    for pad in 0..4 {
        let path = format!("/\u{96ea}/%25FF%20{}{}%F0%9F%93%B7.jpg", "%E7%8C%AB".repeat(42), "a".repeat(pad));
        assert!(legacy_rustfs_decodable(&path).is_ok(), "{pad}");
    }
}

#[test]
fn path_validation_checks_each_escape_in_mixed_literal_runs() {
    for len in [185, 186, 187, 251, 252, 253, 1021, 1022, 1023] {
        let prefix = format!("/photos/%20{}", "a".repeat(len));
        for tail in ["%7F", "%25ff", "%0%", "%7z", "\u{96ea}%2F", "%C3%A9"] {
            assert!(legacy_rustfs_decodable(&format!("{prefix}{tail}")).is_ok(), "{len}/{tail}");
        }
        for tail in [
            "%80",
            "%8f%20",
            "%FF",
            "%fF%2F",
            "%7%80",
            "%0%ff",
            "%C3%20",
            "\u{96ea}%a9",
            "%E7%8C",
            "%F0%9F%93",
        ] {
            let path = format!("{prefix}{tail}");
            assert_eq!(legacy_rustfs_decodable(&path).map_err(code), Err(ErrorCode::INVALID_URI), "{len}/{tail}");
        }
    }
}

#[test]
fn path_validation_keeps_escaped_characters_separate_across_literals() {
    let prefix = format!("/photos/{}", "%E9%9B%AA".repeat(22));
    for gap in ["a", "/", "\u{96ea}", "📷/abc", "%zz", "%0"] {
        for tail in ["%C3%A9", "%F0%9F%93%B7"] {
            let path = format!("{prefix}{gap}{tail}");
            assert!(legacy_rustfs_decodable(&path).is_ok(), "{gap}/{tail}");
        }
        for (left, right) in [("%C3", "%A9"), ("%F0%9F", "%93%B7"), ("", "%FF"), ("%E9", "%20")] {
            let path = format!("{prefix}{left}{gap}{right}");
            assert_eq!(
                legacy_rustfs_decodable(&path).map_err(code),
                Err(ErrorCode::INVALID_URI),
                "{gap}/{left}/{right}"
            );
        }
    }
}

#[test]
fn path_validation_checks_bytes_beyond_the_escape_buffer() {
    let prefix = "%C3%A9/".repeat(341);
    for tail in ["%20%FF", "%C3%A9%80", "%20/%C3"] {
        let path = format!("/photos/{prefix}{tail}");
        assert_eq!(legacy_rustfs_decodable(&path).map_err(code), Err(ErrorCode::INVALID_URI), "{tail}");
    }
}

#[test]
fn path_validation_checks_the_last_triplet_even_when_the_buffer_fills() {
    for len in [63, 64, 65, 1023, 1024, 1025] {
        let prefix = "%20".repeat(len - 1);
        for tail in ["%7F", "%25", "%2z", "xFF%20", "%e9%9B%aA"] {
            assert!(legacy_rustfs_decodable(&format!("/photos/{prefix}{tail}")).is_ok(), "{len}/{tail}");
        }
        for tail in [
            "%FF",
            "%8c",
            "%c0",
            "%F0",
            "%e9%9b",
            "%f0%9F%93",
            "%ed%a0%80",
            "%FE%2z",
            "%zz%FF",
        ] {
            let path = format!("/photos/{prefix}{tail}");
            assert_eq!(legacy_rustfs_decodable(&path).map_err(code), Err(ErrorCode::INVALID_URI), "{len}/{tail}");
        }
    }
}

#[test]
fn path_validation_carries_partial_characters_but_rejects_bad_continuations() {
    for width in [64, 128, 256, 512, 1024, 2048] {
        for split in 1..=3 {
            let prefix = format!("/photos/%C3%A9{}", "x".repeat(width - split - 2));
            let path = format!("{prefix}%F0%9F%93%B7%E9%9B%AA");
            assert!(legacy_rustfs_decodable(&path).is_ok(), "{width}/{split}");
            for tail in ["%F0", "%F0%9F", "%F0%9F%93", "%F0%9F%93%FF", "%F4%90%80%80", "%FF%E9%9B%AA"] {
                let path = format!("{prefix}{tail}");
                assert_eq!(
                    legacy_rustfs_decodable(&path).map_err(code),
                    Err(ErrorCode::INVALID_URI),
                    "{width}/{split}: {tail}"
                );
            }
        }
    }
}

#[test]
fn path_validation_rejects_invalid_utf8_after_ascii_and_across_buffers() {
    for tail in ["%80", "%C0%AF", "%ED%A0%80", "%F4%90%80%80", "%E7%8C", "%F0%9F%93x"] {
        for prefix in ["a%20".repeat(300), "%E7%8C%AB".repeat(42), "%E7%8C%AB".repeat(90)] {
            let path = format!("/photos/{prefix}{tail}");
            assert_eq!(legacy_rustfs_decodable(&path).map_err(code), Err(ErrorCode::INVALID_URI), "{tail}");
        }
    }
}

// ---------------------------------------------------------------------------
// Positive: the decoded path is split at its first `/`.
// ---------------------------------------------------------------------------

#[test]
fn an_escaped_separator_ends_the_bucket() {
    assert_eq!(addressed("/bkt%2Fsrc"), object("bkt", "src"));
    assert_eq!(addressed("/bkt%2fsrc/more"), object("bkt", "src/more"));
    assert_eq!(
        addressed("/bkt/a%2Fb"),
        object("bkt", "a/b"),
        "an escaped slash in the key is a slash, as before"
    );
    assert_eq!(addressed("/bkt%2F%2Fsrc"), object("bkt", "src"), "the key then meets the slash rule");
    assert_eq!(addressed("/bkt%2F"), bucket("bkt"));
}

#[test]
fn an_escaped_bucket_label_is_decoded() {
    assert_eq!(addressed("/b%6Bt/src"), object("bkt", "src"));
    assert_eq!(addressed("/b%6Bt"), bucket("bkt"));
}

#[test]
fn the_shapes_the_literal_split_already_reads_are_unchanged() {
    assert_eq!(addressed("/"), Ok((TargetKind::Service, None, None)));
    assert_eq!(addressed("/bkt"), bucket("bkt"));
    assert_eq!(addressed("/bkt/"), bucket("bkt"));
    assert_eq!(addressed("/bkt/dir/key"), object("bkt", "dir/key"));
    assert_eq!(addressed("/bkt//key"), object("bkt", "key"));
    assert_eq!(addressed("/bkt//"), object("bkt", "/"));
}

// ---------------------------------------------------------------------------
// Negative: what legacy RustFS refuses before routing, and with what.
// ---------------------------------------------------------------------------

#[test]
fn n_an_empty_bucket_segment_is_an_invalid_bucket_name() {
    for target in ["//", "///", "//bkt", "//bkt/src", "/%2Fbkt/src", "/%2F", "/%2F%2F"] {
        assert_eq!(addressed(target), Err(ErrorCode::INVALID_BUCKET_NAME), "{target}");
    }
}

#[test]
fn n_an_undecodable_path_is_an_invalid_uri_before_anything_else() {
    assert_eq!(addressed("/bkt/a%FFb"), Err(ErrorCode::INVALID_URI));
    assert_eq!(addressed("/b%FFt/src"), Err(ErrorCode::INVALID_URI));
    // The decode is judged before the bucket: a bad bucket with a bad key is still InvalidURI.
    assert_eq!(addressed("/Bad_Bucket/a%FFb"), Err(ErrorCode::INVALID_URI));
}

#[test]
fn n_a_bucket_legacy_rustfs_refuses_is_refused_before_routing() {
    for target in [
        "/Bad_Bucket/src",
        "/KEYB/src",
        "/1.2.3.4/src",
        "/xn--abc",
        "/b%25t/src",
        "/ab",
    ] {
        assert_eq!(addressed(target), Err(ErrorCode::INVALID_BUCKET_NAME), "{target}");
    }
}

#[test]
fn n_the_bucket_is_judged_before_the_key() {
    let overlong = format!("/Bad_Bucket/{}", "k".repeat(1025));
    assert_eq!(addressed(&overlong), Err(ErrorCode::INVALID_BUCKET_NAME));
    let overlong = format!("/bkt/{}", "k".repeat(1025));
    assert_eq!(addressed(&overlong), Err(ErrorCode::KEY_TOO_LONG));
}

#[test]
fn n_a_host_named_bucket_reads_the_whole_path_as_the_key() {
    let host = |target: &str| legacy_rustfs_target(target, true, &legacy()).map_err(code);
    assert_eq!(host("/"), Ok(TargetKind::Bucket));
    assert_eq!(host("/bkt%2Fsrc"), Ok(TargetKind::Object));
    assert_eq!(host("//"), Ok(TargetKind::Object), "the key `/`");
    assert_eq!(host("/a%FF"), Err(ErrorCode::INVALID_URI));
    assert_eq!(host(&format!("/{}", "k".repeat(1025))), Err(ErrorCode::KEY_TOO_LONG));
}

#[test]
fn path_labels_check_decoding_before_bucket_and_key_policy() {
    use rustfs_gateway_types::{NameRejection, NameValidator, Stricter};
    use std::sync::Mutex;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<String>>);
    impl Recorder {
        fn calls(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
            self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
        }
    }

    impl NameValidator for Recorder {
        fn check_bucket(&self, bucket: &str) -> Stricter {
            self.calls().push(bucket.into());
            if bucket == "refused" {
                return Stricter::Reject(NameRejection::InvalidUtf8);
            }
            Stricter::NoOpinion
        }

        fn check_key(&self, key: &str) -> Stricter {
            self.calls().push(key.into());
            Stricter::Reject(NameRejection::InvalidUtf8)
        }
    }

    let log = Arc::new(Recorder::default());
    let names = legacy().with_validator(log.clone());
    let classify = |path| {
        let result = legacy_rustfs_target(path, false, &names).map_err(code);
        (result, std::mem::take(&mut *log.calls()))
    };
    for path in ["/refused/%FF", "/bkt%2F%C3x%A9", "/b%FFt/key", "/bkt/%00%80"] {
        assert_eq!(classify(path), (Err(ErrorCode::INVALID_URI), vec![]), "{path}");
    }
    assert_eq!(
        classify("/refused/%E9%9B%AA"),
        (Err(ErrorCode::INVALID_BUCKET_NAME), vec!["refused".into()])
    );
    assert_eq!(
        classify("/b%6Bt%2f%E9%9B%AA%252F"),
        (Ok(TargetKind::Object), vec!["bkt".into(), "\u{96ea}%2F".into()])
    );
}

#[test]
fn virtual_host_distinguishes_key_policy_from_malformed_utf8() {
    use rustfs_gateway_types::{NameRejection, NameValidator, Stricter};

    struct RejectKey;
    impl NameValidator for RejectKey {
        fn check_bucket(&self, _: &str) -> Stricter {
            Stricter::NoOpinion
        }

        fn check_key(&self, _: &str) -> Stricter {
            Stricter::Reject(NameRejection::InvalidUtf8)
        }
    }

    let names = legacy().with_validator(Arc::new(RejectKey));
    let target = |path: &str| legacy_rustfs_target(path, true, &names).map_err(code);
    // A validator can give valid text the same rejection as the decoder.
    // Only the decoder's refusal belongs before routing.
    assert_eq!(target("/%E9%9B%AA%252F"), Ok(TargetKind::Object));
    for path in ["/%C3x%A9", "/%0%FF", "/%2F%F0%9F%93"] {
        assert_eq!(target(path), Err(ErrorCode::INVALID_URI), "{path}");
    }
    let long = "%20".repeat(1025);
    assert_eq!(target(&format!("/{long}")), Err(ErrorCode::KEY_TOO_LONG));
    assert_eq!(target(&format!("/{long}%80")), Err(ErrorCode::INVALID_URI));
}

#[test]
fn n_the_literal_split_is_untouched() {
    // Without the legacy split the view reads the path as it always has: an escaped separator is
    // part of the bucket label, which no rule admits.
    let request = accepted("GET", "/bkt%2Fsrc", &[]);
    let refused = MetaView::of_with(&request, TargetKind::Bucket, &NamePolicy::default()).map_err(code);
    assert_eq!(refused.map(|_| ()), Err(ErrorCode::INVALID_BUCKET_NAME));
}

#[test]
fn n_a_key_rule_other_than_its_length_is_not_judged_before_routing() {
    // Legacy RustFS routes a NUL key and its storage refuses it after authorization; the view still
    // refuses it after routing, as an ObjectKey cannot hold it.
    assert_eq!(legacy_rustfs_target("/bkt/a%00b", false, &legacy()).map_err(code), Ok(TargetKind::Object));
    assert_eq!(addressed("/bkt/a%00b"), Err(ErrorCode::INVALID_ARGUMENT));
}

#[test]
fn the_first_separator_wins_after_an_unrelated_escape() {
    for separator in ["/", "%2F", "%2f"] {
        let path = format!("/b%6Bt{separator}a%2Fb/c%2fd");
        assert_eq!(addressed(&path), object("bkt", "a/b/c/d"), "{path}");
    }
}

#[test]
fn n_near_misses_do_not_split_a_bucket() {
    for label in ["bkt%", "bkt%2", "bkt%2e", "bkt%252F", "bkt%2\u{ff26}", "bkt%3F"] {
        assert!(
            matches!(super::legacy_split(label), super::LegacySplit::Bucket(name) if name == label),
            "{label}"
        );
    }
}

#[test]
fn n_later_separators_never_replace_the_bucket_boundary() {
    for separator in ["/", "%2f", "%2F"] {
        let path = format!("/bkt{separator}a%2Fb/c%2fd");
        assert!(
            matches!(super::legacy_split(&path), super::LegacySplit::Object("bkt", "a%2Fb/c%2fd")),
            "{path}"
        );
    }
}
