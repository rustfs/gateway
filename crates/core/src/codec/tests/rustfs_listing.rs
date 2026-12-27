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

//! Legacy RustFS listing encoding and optional entity tags, seen through the generated encoders.
//!
//! Responsible for: a view carrying a [`RustFsListing`] encoding exactly the members it names,
//! with `/` kept literal, only for exactly `url`, and echoing `encoding-type` as legacy RustFS
//! does — while a view without one, and a value XML cannot carry, keep the AWS-model encoding.
//! Also verifies that a missing entity tag does not erase or shift a listing entry; a missing
//! `LastModified` or `StorageClass` is `absent_members`.
//! NOT responsible for: which listing uses which table (`rustfs-gateway`'s RustFS profile).
//! Upstream: `crate::codec::rustfs_listing`. Downstream: nothing.

use std::borrow::Cow;

use super::*;
use crate::codec::value::{RustFsListing, UrlEncoding, url_encoded, url_encoded_key};

mod absent_members;

/// The tables legacy RustFS applies; the assembly carries its own copy of these facts, and the
/// launcher's end-to-end suite holds the two together.
const V2: RustFsListing = RustFsListing::new(&["Object.Key", "CommonPrefix.Prefix"], true);
const V1: RustFsListing = RustFsListing::new(&["Object.Key", "CommonPrefix.Prefix", "NextMarker"], true);
/// A table that encodes and echoes nothing, as ListParts' does.
const NOTHING: RustFsListing = RustFsListing::new(&[], false);

#[test]
fn n_unchanged_listing_members_do_not_allocate_a_copy() {
    let mode = UrlEncoding::RustFsMember;
    for text in ["photos-2026_09.01~", "/photos//2026/09/file.jpg/"] {
        let key = ObjectKey::new(text.to_owned()).expect("a key");
        assert!(matches!(url_encoded(text, mode), Cow::Borrowed(v) if v == text), "{text}");
        assert!(matches!(url_encoded_key(&key, mode), Cow::Borrowed(v) if v == text), "{text}");
    }
}

#[test]
fn n_escaping_never_rewrites_or_collapses_path_separators_in_the_rustfs_profile() {
    let text = "/a +%2F//\u{6d4b}/";
    let key = ObjectKey::new(text.to_owned()).expect("a key");
    let expected = "/a%20%2B%252F//%E6%B5%8B/";
    assert_eq!(url_encoded(text, UrlEncoding::RustFsMember), expected);
    assert_eq!(url_encoded_key(&key, UrlEncoding::RustFsMember), expected);
}

#[test]
fn listing_escapes_match_the_reference_encoder_for_every_ascii_byte() {
    let text: String = (0..=127).map(char::from).collect();
    let encoded = rustfs_gateway_sig::percent_encode(text.as_bytes());
    assert_eq!(url_encoded(&text, UrlEncoding::RustFsMember), encoded.replace("%2F", "/"));
}

fn v2_listing() -> dto::ListObjectsV2Output {
    let mut output = one_entry_listing("dir/with space.txt", "b28354b543375bfa94dabaeda722927f");
    output.prefix = "dir/a b/".to_owned();
    output.delimiter = Some("/".to_owned());
    output.start_after = Some("dir/a b/0".to_owned());
    output.continuation_token = Some(OpaqueString::new("ab+c/d=".to_owned()));
    output.next_continuation_token = Some(OpaqueString::new("xy+z/w=".to_owned()));
    output.common_prefixes = vec![dto::CommonPrefix {
        prefix: "dir/a b/sub dir/".to_owned(),
    }];
    output
}

fn encode_v2(query: &str, listing: Option<RustFsListing>) -> String {
    let request = accepted("GET", &format!("/conf-list?list-type=2{query}"), &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let view = match listing {
        Some(listing) => view.with_rustfs_listing_encoding(listing),
        None => view,
    };
    let mut output = v2_listing();
    output.encoding_type = request_echo(query);
    body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body)
}

/// What a backend echoes: the decoded `encoding-type`, whatever it is.
fn request_echo(query: &str) -> Option<dto::EncodingType> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("encoding-type="))
        .map(|value| dto::EncodingType::custom(value.to_owned()))
}

#[test]
fn only_the_members_legacy_encodes_are_encoded_and_slashes_stay_literal() {
    let body = encode_v2("&encoding-type=url", Some(V2));
    for expected in [
        "<Key>dir/with%20space.txt</Key>",
        "<Prefix>dir/a%20b/sub%20dir/</Prefix>",
        "<Prefix>dir/a b/</Prefix>",
        "<Delimiter>/</Delimiter>",
        "<StartAfter>dir/a b/0</StartAfter>",
        "<ContinuationToken>ab+c/d=</ContinuationToken>",
        "<NextContinuationToken>xy+z/w=</NextContinuationToken>",
        "<EncodingType>url</EncodingType>",
    ] {
        assert!(body.contains(expected), "missing {expected}: {body}");
    }
    assert!(!body.contains("%2F"), "legacy keeps `/` literal: {body}");
}

#[test]
fn n_without_the_rustfs_rule_keys_are_encoded_but_cursors_stay_opaque() {
    let body = encode_v2("&encoding-type=url", None);
    for expected in [
        "<Key>dir%2Fwith+space.txt</Key>",
        "<Prefix>dir%2Fa+b%2F</Prefix>",
        "<Delimiter>%2F</Delimiter>",
        "<ContinuationToken>ab+c/d=</ContinuationToken>",
        "<NextContinuationToken>xy+z/w=</NextContinuationToken>",
        "<EncodingType>url</EncodingType>",
    ] {
        assert!(body.contains(expected), "missing {expected}: {body}");
    }
}

/// Negative — encoding a listing must not encode or interpret an opaque cursor's percent signs.
#[test]
fn n_opaque_cursors_never_acquire_url_escapes() {
    let request = accepted("GET", "/conf-list?list-type=2&encoding-type=url", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    for token in ["ab+c/d=", "x%2Fy%20z", "%252F"] {
        let mut output = v2_listing();
        output.continuation_token = Some(OpaqueString::new(token.to_owned()));
        output.next_continuation_token = Some(OpaqueString::new(token.to_owned()));
        let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
        for tag in ["ContinuationToken", "NextContinuationToken"] {
            assert!(body.contains(&format!("<{tag}>{token}</{tag}>")), "{body}");
        }
        assert!(body.contains("<Key>dir%2Fwith+space.txt</Key>"), "{body}");
    }
}

/// Negative — normal XML escaping applies to cursors; URL escapes cannot substitute for it.
#[test]
fn n_opaque_cursors_are_xml_escaped_without_url_encoding() {
    let request = accepted("GET", "/conf-list?list-type=2&encoding-type=url", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let mut output = v2_listing();
    output.continuation_token = Some(OpaqueString::new("a&b<c>d".to_owned()));
    output.next_continuation_token = Some(OpaqueString::new("a&b<c>d".to_owned()));
    let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
    for tag in ["ContinuationToken", "NextContinuationToken"] {
        assert!(body.contains(&format!("<{tag}>a&amp;b&lt;c&gt;d</{tag}>")), "{body}");
    }
}

/// The cursor read from the response, URI-quoted once by a client, becomes the next input intact.
#[test]
fn a_cursor_from_an_encoded_listing_round_trips_into_the_next_query() {
    let request = accepted("GET", "/conf-list?list-type=2&encoding-type=url", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    for token in ["ab+c/d=", "x%2Fy%20z"] {
        let mut output = v2_listing();
        output.next_continuation_token = Some(OpaqueString::new(token.to_owned()));
        let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
        let returned = body
            .split_once("<NextContinuationToken>")
            .expect("token element")
            .1
            .split_once("</NextContinuationToken>")
            .expect("token closes")
            .0;
        let quoted = rustfs_gateway_sig::percent_encode(returned.as_bytes());
        let next = accepted(
            "GET",
            &format!("/conf-list?list-type=2&encoding-type=url&continuation-token={quoted}"),
            &[],
        );
        let view = MetaView::of(&next, TargetKind::Bucket).expect("view");
        let input = dto::ListObjectsV2::decode(&view, RequestBody::None).expect("next page decodes");
        assert_eq!(input.continuation_token.as_ref().map(OpaqueString::as_str), Some(token));
    }
}

#[test]
fn a_plain_cursor_stays_borrowed_and_escapes_at_the_end_still_count() {
    let plain = "x-".repeat(1024);
    for (suffix, expected) in [
        ("", ""),
        ("+", " "),
        ("+%2B+%zz", " + %zz"),
        ("%2+B", "%2 B"),
        ("%2B", "+"),
        ("%25", "%"),
        ("%E9%9B%AA", "\u{96ea}"),
        ("%zz%3D", "%zz="),
    ] {
        let target = format!("/conf-list?list-type=2&continuation-token={plain}{suffix}");
        let request = accepted("GET", &target, &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let token = view.query("continuation-token").expect("valid text").expect("present");
        if suffix.is_empty() {
            assert!(matches!(token, Cow::Borrowed(raw) if raw == plain));
        } else {
            assert_eq!(token, format!("{plain}{expected}"));
        }
    }
}

/// Negative — query decoding must not interpret percent sequences inside an opaque token twice.
#[test]
fn n_a_cursor_query_is_not_percent_decoded_twice() {
    let request = accepted("GET", "/conf-list?list-type=2&continuation-token=%252e%252e%252Fabc", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let input = dto::ListObjectsV2::decode(&view, RequestBody::None).expect("decodes once");
    assert_eq!(input.continuation_token.as_ref().map(OpaqueString::as_str), Some("%2e%2e%2Fabc"));
}

#[test]
fn n_a_spelling_other_than_exactly_url_encodes_nothing_and_is_echoed_verbatim() {
    for (query, echo) in [("&encoding-type=URL", "URL"), ("&encoding-type=foo", "foo")] {
        let body = encode_v2(query, Some(V2));
        assert!(body.contains("<Key>dir/with space.txt</Key>"), "{query}: {body}");
        assert!(body.contains("<Prefix>dir/a b/sub dir/</Prefix>"), "{query}: {body}");
        assert!(body.contains(&format!("<EncodingType>{echo}</EncodingType>")), "{query}: {body}");
    }
}

#[test]
fn n_without_encoding_type_nothing_is_encoded_or_echoed() {
    let body = encode_v2("", Some(V2));
    assert!(body.contains("<Key>dir/with space.txt</Key>"), "{body}");
    assert!(!body.contains("<EncodingType>"), "{body}");
}

#[test]
fn n_xml_whitespace_does_not_force_the_rustfs_listing_into_model_encoding() {
    for whitespace in ["\n", "\t", "\r"] {
        let request = accepted("GET", "/conf-list?list-type=2", &[]);
        let view = MetaView::of(&request, TargetKind::Bucket)
            .expect("view")
            .with_rustfs_listing_encoding(V2);
        let mut output = one_entry_listing("ordinary/key", "b28354b543375bfa94dabaeda722927f");
        output.prefix = whitespace.to_owned();
        let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
        let spelling = if whitespace == "\r" { "&#13;" } else { whitespace };
        assert!(body.contains(&format!("<Prefix>{spelling}</Prefix>")), "{whitespace:?}: {body}");
        assert!(body.contains("<Key>ordinary/key</Key>"), "{whitespace:?}: {body}");
        assert!(!body.contains("<EncodingType>"), "{whitespace:?}: {body}");
    }
}

#[test]
fn n_xml_whitespace_keeps_the_rustfs_member_selection_when_url_was_requested() {
    for whitespace in ["\n", "\t", "\r"] {
        let request = accepted("GET", "/conf-list?list-type=2&encoding-type=url", &[]);
        let view = MetaView::of(&request, TargetKind::Bucket)
            .expect("view")
            .with_rustfs_listing_encoding(V2);
        let key = format!("dir/{whitespace}key");
        let mut output = one_entry_listing(&key, "b28354b543375bfa94dabaeda722927f");
        output.prefix = whitespace.to_owned();
        let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
        let spelling = if whitespace == "\r" { "&#13;" } else { whitespace };
        assert!(body.contains(&format!("<Prefix>{spelling}</Prefix>")), "{whitespace:?}: {body}");
        let encoded = rustfs_gateway_sig::percent_encode(whitespace.as_bytes());
        assert!(body.contains(&format!("<Key>dir/{encoded}key</Key>")), "{whitespace:?}: {body}");
        assert!(body.contains("<EncodingType>url</EncodingType>"), "{whitespace:?}: {body}");
    }
}

#[test]
fn n_xml_whitespace_still_forces_model_encoding_without_the_rustfs_profile() {
    for whitespace in ["\n", "\t", "\r"] {
        let request = accepted("GET", "/conf-list?list-type=2", &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let mut output = one_entry_listing("ordinary/key", "b28354b543375bfa94dabaeda722927f");
        output.prefix = whitespace.to_owned();
        let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
        let encoded = rustfs_gateway_sig::percent_encode(whitespace.as_bytes());
        assert!(body.contains(&format!("<Prefix>{encoded}</Prefix>")), "{whitespace:?}: {body}");
        assert!(body.contains("<Key>ordinary%2Fkey</Key>"), "{whitespace:?}: {body}");
        assert!(body.contains("<EncodingType>url</EncodingType>"), "{whitespace:?}: {body}");
    }
}

#[test]
fn n_list_objects_preserves_the_xml_valid_lf_prefix_the_sdk_uses() {
    for query in ["", "&encoding-type=url"] {
        let request = accepted("GET", &format!("/conf-list?prefix=%0A{query}"), &[]);
        let view = MetaView::of(&request, TargetKind::Bucket)
            .expect("view")
            .with_rustfs_listing_encoding(V1);
        let output = dto::ListObjectsOutput {
            name: BucketName::new("conf-list").expect("bucket"),
            prefix: "\n".to_owned(),
            ..Default::default()
        };
        let body = body_text(&dto::ListObjects::encode(output, &view, 200).expect("encodes").body);
        assert!(body.contains("<Prefix>\n</Prefix>"), "{query}: {body}");
    }
}

#[test]
fn n_a_value_xml_cannot_carry_still_forces_the_model_encoding() {
    let request = accepted("GET", "/conf-list?list-type=2", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket)
        .expect("view")
        .with_rustfs_listing_encoding(V2);
    let output = one_entry_listing("dir/ctrl\u{1}key", "b28354b543375bfa94dabaeda722927f");
    let body = body_text(&dto::ListObjectsV2::encode(output, &view, 200).expect("encodes").body);
    assert!(!body.contains('\u{1}'), "{body}");
    assert!(body.contains("<Key>dir%2Fctrl%01key</Key>"), "{body}");
    assert!(body.contains("<EncodingType>url</EncodingType>"), "{body}");
}

#[test]
fn n_a_table_that_encodes_nothing_writes_the_listing_raw_without_an_echo() {
    let request = accepted("GET", "/conf-list?uploads&encoding-type=url", &[]);
    let view = MetaView::of(&request, TargetKind::Bucket)
        .expect("view")
        .with_rustfs_listing_encoding(NOTHING);
    let output = dto::ListMultipartUploadsOutput {
        bucket: BucketName::new("conf-list").expect("bucket"),
        prefix: Some("dir/a b/".to_owned()),
        delimiter: Some("/".to_owned()),
        encoding_type: Some(dto::EncodingType::custom("url".to_owned())),
        uploads: vec![dto::MultipartUpload {
            key: Some(ObjectKey::new("dir/with space.txt").expect("key")),
            ..Default::default()
        }],
        ..Default::default()
    };
    let body = body_text(&dto::ListMultipartUploads::encode(output, &view, 200).expect("encodes").body);
    assert!(body.contains("<Key>dir/with space.txt</Key>"), "{body}");
    assert!(body.contains("<Prefix>dir/a b/</Prefix>"), "{body}");
    assert!(body.contains("<Delimiter>/</Delimiter>"), "{body}");
    assert!(!body.contains("<EncodingType>"), "{body}");
    assert!(!body.contains('%'), "{body}");
}

fn assert_listing_entity_tags(v2: bool, tags: [Option<&str>; 3]) {
    for rustfs in [false, true] {
        let request = accepted("GET", if v2 { "/conf-list?list-type=2" } else { "/conf-list" }, &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let view = if rustfs {
            view.with_rustfs_response_layout()
                .with_rustfs_listing_encoding(if v2 { V2 } else { V1 })
        } else {
            view
        };
        let contents = tags
            .iter()
            .enumerate()
            .map(|(index, tag)| {
                let mut entry = one_entry_listing(&format!("entry-{index}"), "seed")
                    .contents
                    .pop()
                    .expect("one entry");
                entry.e_tag = tag.map(|value| ETag::new(value.to_owned()).expect("a fixture tag"));
                entry
            })
            .collect();
        let response = if v2 {
            let output = dto::ListObjectsV2Output {
                name: BucketName::new("conf-list").expect("bucket"),
                key_count: 3,
                max_keys: 1000,
                contents,
                ..Default::default()
            };
            dto::ListObjectsV2::encode(output, &view, 200).expect("encodes")
        } else {
            let output = dto::ListObjectsOutput {
                name: BucketName::new("conf-list").expect("bucket"),
                max_keys: 1000,
                contents,
                ..Default::default()
            };
            dto::ListObjects::encode(output, &view, 200).expect("encodes")
        };
        let body = body_text(&response.body);
        let entries: Vec<_> = body
            .split("<Contents>")
            .skip(1)
            .map(|tail| tail.split_once("</Contents>").expect("closed entry").0)
            .collect();
        assert_eq!(entries.len(), tags.len(), "missing tags must not erase entries: {body}");
        for (entry, tag) in entries.iter().zip(tags) {
            match tag {
                None => assert!(!entry.contains("<ETag"), "a missing tag must be omitted: {body}"),
                Some(tag) => assert!(
                    entry.replace("&quot;", "\"").contains(&format!("<ETag>\"{tag}\"</ETag>")),
                    "a neighboring tag must keep its value and position: {body}"
                ),
            }
        }
    }
}

#[test]
fn n_v1_listing_etag_missing_first() {
    assert_listing_entity_tags(false, [None, Some("b"), Some("c")]);
}

#[test]
fn n_v1_listing_etag_missing_middle() {
    assert_listing_entity_tags(false, [Some("a"), None, Some("c")]);
}

#[test]
fn n_v1_listing_etag_missing_last() {
    assert_listing_entity_tags(false, [Some("a"), Some("b"), None]);
}

#[test]
fn n_v2_listing_etag_missing_first() {
    assert_listing_entity_tags(true, [None, Some("b"), Some("c")]);
}

#[test]
fn n_v2_listing_etag_missing_middle() {
    assert_listing_entity_tags(true, [Some("a"), None, Some("c")]);
}

#[test]
fn n_v2_listing_etag_missing_last() {
    assert_listing_entity_tags(true, [Some("a"), Some("b"), None]);
}

#[test]
fn v1_listing_etag_present_values_are_preserved() {
    assert_listing_entity_tags(false, [Some("a"), Some("b"), Some("c")]);
}

#[test]
fn v2_listing_etag_present_values_are_preserved() {
    assert_listing_entity_tags(true, [Some("a"), Some("b"), Some("c")]);
}

fn assert_version_listing_entity_tags(tags: [Option<&str>; 3]) {
    for rustfs in [false, true] {
        let request = accepted("GET", "/conf-list?versions", &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let view = if rustfs {
            view.with_rustfs_response_layout()
                .with_rustfs_listing_encoding(RustFsListing::new(
                    &[
                        "Prefix",
                        "Delimiter",
                        "KeyMarker",
                        "NextKeyMarker",
                        "ObjectVersion.Key",
                        "DeleteMarkerEntry.Key",
                        "CommonPrefix.Prefix",
                    ],
                    true,
                ))
        } else {
            view
        };
        let versions = tags
            .iter()
            .enumerate()
            .map(|(index, tag)| dto::ObjectVersion {
                key: ObjectKey::new("entry").expect("key"),
                version_id: format!("version-{index}").into(),
                is_latest: index == 0,
                last_modified: Timestamp::from_secs(1_700_000_000),
                e_tag: tag.map(|value| ETag::new(value.to_owned()).expect("a fixture tag")),
                size: 1,
                storage_class: dto::StorageClass::STANDARD,
                ..Default::default()
            })
            .collect();
        let output = dto::ListObjectVersionsOutput {
            name: BucketName::new("conf-list").expect("bucket"),
            version_id_marker: "".into(),
            max_keys: 1000,
            versions,
            ..Default::default()
        };
        let response = dto::ListObjectVersions::encode(output, &view, 200).expect("encodes");
        let body = body_text(&response.body);
        let entries: Vec<_> = body
            .split("<Version>")
            .skip(1)
            .map(|tail| tail.split_once("</Version>").expect("closed version").0)
            .collect();
        assert_eq!(entries.len(), tags.len(), "missing tags must not erase versions: {body}");
        for (entry, tag) in entries.iter().zip(tags) {
            match tag {
                None => assert!(!entry.contains("<ETag"), "a missing version tag must be omitted: {body}"),
                Some(tag) => assert!(
                    entry.replace("&quot;", "\"").contains(&format!("<ETag>\"{tag}\"</ETag>")),
                    "a neighboring version tag must keep its value and position: {body}"
                ),
            }
        }
    }
}

#[test]
fn n_version_listing_etag_missing_first() {
    assert_version_listing_entity_tags([None, Some("b"), Some("c")]);
}

#[test]
fn n_version_listing_etag_missing_middle() {
    assert_version_listing_entity_tags([Some("a"), None, Some("c")]);
}

#[test]
fn n_version_listing_etag_missing_last() {
    assert_version_listing_entity_tags([Some("a"), Some("b"), None]);
}

#[test]
fn n_version_listing_etag_all_missing() {
    assert_version_listing_entity_tags([None, None, None]);
}

#[test]
fn version_listing_etag_present_values_are_preserved() {
    assert_version_listing_entity_tags([Some("a"), Some("b"), Some("c")]);
}

/// Negative (q-token-form-0075) — invalid UTF-8 percent-escapes in query parameters are refused
/// strictly rather than silently rewritten to `U+FFFD`.
#[test]
fn n_invalid_utf8_query_parameters_are_rejected_without_lossy_replacement() {
    let late = format!("/conf-list?list-type=2&continuation-token={}%FF", "x".repeat(2048));
    for (target, expected_member) in [
        (late.as_str(), "ContinuationToken"),
        ("/conf-list?list-type=2&continuation-token=%FF%FE", "ContinuationToken"),
        ("/conf-list?list-type=2&prefix=%C0%AF", "Prefix"),
        ("/conf-list?list-type=2&encoding-type=%FF", "EncodingType"),
    ] {
        let request = accepted("GET", target, &[]);
        let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
        let err =
            dto::ListObjectsV2::decode(&view, RequestBody::None).expect_err("invalid UTF-8 query parameter must be refused");
        assert_eq!(err.code().as_str(), "InvalidArgument", "{target}");
        assert_eq!(err.member(), Some(expected_member), "{target}");
    }

    let request = accepted("GET", "/photos/key?response-content-type=%FF", &[]);
    let view = MetaView::of(&request, TargetKind::Object).expect("view");
    let err = dto::GetObject::decode(&view, RequestBody::None).expect_err("invalid UTF-8 override must fail");
    assert_eq!(err.code().as_str(), "InvalidArgument");
    assert_eq!(err.member(), Some("ResponseContentType"));
}

/// Negative — non-URL-encoded echoed cursors and RustFS `encoding-type` echoes carrying XML-1.0
/// forbidden C0 controls are refused rather than silently corrupted to `U+FFFD` in XML output.
#[test]
fn n_non_url_encoded_echoed_cursors_with_c0_controls_are_refused() {
    let v2_req = accepted("GET", "/conf-list?list-type=2", &[]);
    let v2_view = MetaView::of(&v2_req, TargetKind::Bucket).expect("view");

    let mut bad_tok = v2_listing();
    bad_tok.continuation_token = Some(OpaqueString::new("tok\u{1}en".to_owned()));
    assert!(
        dto::ListObjectsV2::encode(bad_tok, &v2_view, 200).is_err(),
        "ContinuationToken with C0 control must not corrupt to U+FFFD"
    );

    let mut bad_next = v2_listing();
    bad_next.next_continuation_token = Some(OpaqueString::new("nxt\u{0}ok".to_owned()));
    assert!(
        dto::ListObjectsV2::encode(bad_next, &v2_view, 200).is_err(),
        "NextContinuationToken with C0 control must not corrupt to U+FFFD"
    );

    let ver_req = accepted("GET", "/conf-list?versions", &[]);
    let ver_view = MetaView::of(&ver_req, TargetKind::Bucket).expect("view");
    let bad_ver = dto::ListObjectVersionsOutput {
        name: BucketName::new("conf-list").expect("bucket"),
        version_id_marker: OpaqueString::new("ver\u{1}".to_owned()),
        ..Default::default()
    };
    assert!(
        dto::ListObjectVersions::encode(bad_ver, &ver_view, 200).is_err(),
        "VersionIdMarker with C0 control must not corrupt to U+FFFD"
    );

    let mpu_req = accepted("GET", "/conf-list?uploads", &[]);
    let mpu_view = MetaView::of(&mpu_req, TargetKind::Bucket).expect("view");
    let bad_mpu = dto::ListMultipartUploadsOutput {
        bucket: BucketName::new("conf-list").expect("bucket"),
        upload_id_marker: Some("up\u{1}".to_owned()),
        ..Default::default()
    };
    assert!(
        dto::ListMultipartUploads::encode(bad_mpu, &mpu_view, 200).is_err(),
        "UploadIdMarker with C0 control must not corrupt to U+FFFD"
    );

    let bkt_req = accepted("GET", "/", &[]);
    let bkt_view = MetaView::of(&bkt_req, TargetKind::Service).expect("view");
    let bad_bkt = dto::ListBucketsOutput {
        continuation_token: Some(OpaqueString::new("bkt\u{1}".to_owned())),
        ..Default::default()
    };
    assert!(
        dto::ListBuckets::encode(bad_bkt, &bkt_view, 200).is_err(),
        "ListBuckets ContinuationToken with C0 control must not corrupt to U+FFFD"
    );

    // RustFS verbatim encoding-type echo with C0 control must also refuse instead of U+FFFD.
    let bad_echo_req = accepted("GET", "/conf-list?list-type=2&encoding-type=foo%01", &[]);
    let bad_echo_view = MetaView::of(&bad_echo_req, TargetKind::Bucket)
        .expect("view")
        .with_rustfs_listing_encoding(V2);
    assert!(
        dto::ListObjectsV2::encode(v2_listing(), &bad_echo_view, 200).is_err(),
        "RustFS encoding-type echo with C0 control must not corrupt to U+FFFD"
    );
}
