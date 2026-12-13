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

//! Tests for the seam generator's matching and wrapping rules.
//!
//! Responsible for: proving that an undecided member fails generation in both directions, and
//! that the rules the generator applies without an override — same name, keyword escaping, the
//! checksum fan-out, runtime members, `Option` and container wrapping — render the expected text.
//! NOT responsible for: whether the rendered text compiles, which the types crate's compat tests
//! prove against the real s3s. Upstream: [`super`]. Downstream: none; test-only.

use rustfs_gateway_model::ir::{Binding, Field, Type};

use super::expr::{Ctx, Side};
use super::facts::S3sFacts;
use super::{backward, render};

pub(super) fn field(name: &str, ty: Type, required: bool) -> Field {
    Field {
        name: name.to_owned(),
        wire_name: Some(name.to_owned()),
        required,
        binding: Binding::Header,
        ty,
        hot: false,
        default: None,
        omit_when: None,
        missing_error: None,
        quirk_refs: Vec::new(),
    }
}

pub(super) fn facts(text: &str) -> S3sFacts {
    S3sFacts::parse(text).expect("facts")
}

pub(super) fn ctx(facts: &S3sFacts) -> Ctx<'_> {
    use crate::emit::carriers::Carriers;
    static EMPTY: Carriers = Carriers::EMPTY;
    Ctx {
        facts,
        carriers: &EMPTY,
        reached: Default::default(),
        supplied: Default::default(),
    }
}

#[test]
fn same_names_convert_and_options_are_threaded() {
    let facts = facts("struct T\n  bucket: String\n  prefix: Option<String>\n  max_keys: Option<i32>\n");
    let fields = [
        field("Bucket", Type::BucketName, true),
        field("Prefix", Type::String, false),
        field("MaxKeys", Type::Integer, true),
    ];
    let text = render::forward_struct(&ctx(&facts), "T", &fields, "input").expect("renders");
    assert!(text.contains("bucket: { let x = input.bucket; x.as_str().to_owned() },"), "{text}");
    // `Prefix` is header-bound here, and the legacy decoder reads an empty header as absent.
    assert!(text.contains("prefix: input.prefix.filter(|x| !x.as_str().is_empty()),"), "{text}");
    assert!(text.contains("max_keys: Some(input.max_keys),"), "{text}");
}

#[test]
fn n_an_s3s_member_nobody_fills_fails_generation() {
    let facts = facts("struct T\n  bucket: String\n  force: Option<bool>\n");
    let errors = render::forward_struct(&ctx(&facts), "T", &[field("Bucket", Type::BucketName, true)], "input")
        .expect_err("undecided s3s member");
    assert_eq!(errors, ["T.force: an s3s member no gateway member fills"]);
}

#[test]
fn n_an_s3s_member_nobody_takes_fails_generation() {
    let facts = facts("struct T\n  bucket: Option<String>\n  arn: Option<String>\n");
    let errors =
        backward::backward_struct(&ctx(&facts), "T", &[field("Bucket", Type::BucketName, true)], "G", "output", Side::Output)
            .expect_err("undecided s3s member");
    assert_eq!(errors, ["T.arn: an s3s member no gateway member takes"]);
}

#[test]
fn n_a_gateway_member_s3s_lacks_fails_generation() {
    let facts = facts("struct T\n  bucket: String\n");
    let fields = [
        field("Bucket", Type::BucketName, true),
        field("EventHold", Type::String, false),
    ];
    let errors = render::forward_struct(&ctx(&facts), "T", &fields, "input").expect_err("undecided gateway member");
    assert_eq!(errors, ["T.event_hold: the s3s struct has no member `event_hold`"]);
}

#[test]
fn n_a_pair_the_table_does_not_know_fails_generation() {
    let facts = facts("struct T\n  size: Option<Timestamp>\n");
    let errors =
        render::forward_struct(&ctx(&facts), "T", &[field("Size", Type::Long, false)], "input").expect_err("long into timestamp");
    assert_eq!(errors.len(), 1);
    assert!(errors[0].starts_with("T.size: no gateway → s3s conversion"), "{errors:?}");
}

#[test]
fn n_a_required_gateway_member_absent_from_s3s_output_is_refused_at_run_time() {
    let facts = facts("struct T\n  size: Option<i64>\n");
    let text = backward::backward_struct(&ctx(&facts), "T", &[field("Size", Type::Long, true)], "G", "output", Side::Output)
        .expect("renders");
    assert!(
        text.contains("size: match size { Some(x) => x, None => return Err(ConversionError { field: \"size\""),
        "{text}"
    );
}

#[test]
fn a_keyword_member_meets_its_underscored_s3s_twin() {
    let facts = facts("struct T\n  type_: Option<String>\n");
    let text = render::forward_struct(&ctx(&facts), "T", &[field("Type", Type::String, false)], "input").expect("renders");
    // Header-bound, so an empty value crosses as absent, as the legacy decoder reads it.
    assert!(text.contains("type_: input.r#type.filter(|x| !x.as_str().is_empty()),"), "{text}");
}

#[test]
fn a_checksum_spec_fans_out_to_every_algorithm_member_present() {
    let facts =
        facts("struct T\n  checksum_crc32: Option<String>\n  checksum_sha256: Option<String>\n  future: Option<opaque>\n");
    let text =
        render::forward_struct(&ctx(&facts), "T", &[field("ChecksumSpec", Type::ChecksumSpec, false)], "input").expect("renders");
    assert!(text.contains("let checksum_spec = input.checksum_spec;"), "{text}");
    assert!(
        text.contains("checksum_crc32: leaf::checksum_value(checksum_spec.as_ref(), crate::ChecksumAlgorithm::Crc32),"),
        "{text}"
    );
    assert!(
        text.contains("checksum_sha256: leaf::checksum_value(checksum_spec.as_ref(), crate::ChecksumAlgorithm::Sha256),"),
        "{text}"
    );
    assert!(text.contains("future: Default::default(),"), "{text}");
}

#[test]
fn an_empty_gateway_list_is_an_absent_s3s_list() {
    let facts = facts("struct T\n  tags: Option<Vec<String>>\n");
    let list = Type::List {
        member: Box::new(Type::String),
        flattened: false,
        member_name: None,
    };
    let text = render::forward_struct(&ctx(&facts), "T", &[field("Tags", list, false)], "input").expect("renders");
    assert!(
        text.contains("tags: if input.tags.is_empty() { None } else { Some(input.tags) },"),
        "{text}"
    );
}

#[test]
fn the_checked_in_facts_cover_every_generated_operation() {
    let facts = S3sFacts::parse(super::FACTS).expect("facts");
    for operation in super::overrides::OPERATIONS {
        assert!(facts.structs.contains_key(&format!("{operation}Input")), "{operation}");
        assert!(facts.structs.contains_key(&format!("{operation}Output")), "{operation}");
    }
}

#[test]
fn n_an_override_a_gateway_member_now_satisfies_is_reported_stale() {
    // `DeleteBucketInput.force_delete` is S3sOnly today; a model that grows the member must fail
    // generation until the override is deleted, never keep defaulting it.
    let facts = facts("struct DeleteBucketInput\n  bucket: String\n  force_delete: Option<bool>\n");
    let fields = [
        field("Bucket", Type::BucketName, true),
        field("ForceDelete", Type::Boolean, false),
    ];
    let errors = render::forward_struct(&ctx(&facts), "DeleteBucketInput", &fields, "input").expect_err("stale override");
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("stale override"), "{errors:?}");
}

#[test]
fn a_supplied_member_becomes_a_parameter_and_is_never_converted() {
    // `CopyObjectInput.copy_source` is supplied: the gateway seals it into the derived resources.
    let facts = facts("struct CopyObjectInput\n  bucket: String\n  copy_source: CopySource\n");
    let fields = [
        field("Bucket", Type::BucketName, true),
        field("CopySource", Type::String, true),
    ];
    let ctx = ctx(&facts);
    let text = render::forward_struct(&ctx, "CopyObjectInput", &fields, "input").expect("renders");
    assert!(text.contains("        copy_source,\n"), "{text}");
    assert!(!text.contains("input.copy_source"), "the sealed input member is never read: {text}");
    assert_eq!(*ctx.supplied.borrow(), [("copy_source".to_owned(), "s3s::dto::CopySource".to_owned())]);
}

#[test]
fn n_a_supplied_member_is_still_held_to_the_pairing_table_backward() {
    // Backward, a supplied member converts like any other (rustfs/backlog#2759); an s3s type the
    // table cannot pair with the gateway member still fails generation rather than being guessed.
    let facts = facts("struct CopyObjectInput\n  copy_source: Option<bool>\n");
    let errors = backward::backward_struct(
        &ctx(&facts),
        "CopyObjectInput",
        &[field("CopySource", Type::String, false)],
        "G",
        "v",
        Side::Input,
    )
    .expect_err("no pair");
    assert!(
        errors[0].starts_with("CopyObjectInput.copy_source: no s3s → gateway conversion"),
        "{errors:?}"
    );
}

// ── legacy header and query semantics ────────────────────────────────────────────────────────

mod legacy_semantics {
    use rustfs_gateway_model::ir::{Binding, Type};

    use super::{ctx, facts, field};
    use crate::emit::seam::{backward, render};

    fn header(name: &str, ty: Type) -> rustfs_gateway_model::ir::Field {
        field(name, ty, false)
    }

    #[test]
    fn an_empty_optional_textual_header_crosses_as_absent() {
        let facts =
            facts("struct T\n  cache_control: Option<String>\n  acl: Option<enum ObjectCannedACL>\n  range: Option<Range>\n");
        let fields = [
            header("CacheControl", Type::String),
            header("ACL", Type::StringEnum(vec!["private".to_owned()])),
            header("Range", Type::Range),
        ];
        let text = render::forward_struct(&ctx(&facts), "T", &fields, "input").expect("renders");
        assert!(
            text.contains("cache_control: input.cache_control.filter(|x| !x.as_str().is_empty()),"),
            "{text}"
        );
        assert!(text.contains("acl: input.acl.filter(|x| !x.as_str().is_empty()).map("), "{text}");
        assert!(text.contains("range: input.range.filter(|x| !x.as_str().is_empty()).map("), "{text}");
    }

    #[test]
    fn n_a_query_payload_required_or_numeric_member_keeps_its_empty_value() {
        let facts =
            facts("struct T\n  prefix: Option<String>\n  marker: Option<String>\n  bucket: String\n  size: Option<i64>\n");
        let mut query = field("Prefix", Type::String, false);
        query.binding = Binding::Query;
        let mut payload = field("Marker", Type::String, false);
        payload.binding = Binding::BodyXml;
        let fields = [
            query,
            payload,
            field("Bucket", Type::BucketName, true),
            header("Size", Type::Long),
        ];
        let text = render::forward_struct(&ctx(&facts), "T", &fields, "input").expect("renders");
        assert!(!text.contains(".filter("), "{text}");
    }

    #[test]
    fn a_member_only_the_legacy_decoder_reads_is_decoded_from_the_raw_request() {
        let facts = facts("struct CopyObjectInput\n  bucket: String\n  version_id: Option<String>\n");
        let ctx = ctx(&facts);
        let text = render::forward_struct(&ctx, "CopyObjectInput", &[field("Bucket", Type::BucketName, true)], "input")
            .expect("renders");
        assert!(text.contains("version_id: leaf::legacy_query(wire, \"versionId\")?,"), "{text}");
        assert_eq!(*ctx.supplied.borrow(), [("wire".to_owned(), "&leaf::RequestWire<'_>".to_owned())]);
        let facts = super::facts("struct DeleteBucketInput\n  bucket: String\n  force_delete: Option<bool>\n");
        let text = render::forward_struct(
            &super::ctx(&facts),
            "DeleteBucketInput",
            &[field("Bucket", Type::BucketName, true)],
            "input",
        )
        .expect("renders");
        assert!(
            text.contains("force_delete: leaf::legacy_bool_header(wire, \"x-minio-force-delete\")?,"),
            "{text}"
        );
    }

    #[test]
    fn n_a_legacy_query_member_of_another_type_fails_generation() {
        let facts = facts("struct CopyObjectInput\n  bucket: String\n  version_id: Option<i32>\n");
        let errors = render::forward_struct(&ctx(&facts), "CopyObjectInput", &[field("Bucket", Type::BucketName, true)], "input")
            .expect_err("no decoding for an integer");
        assert!(errors[0].contains("no legacy wire decoding"), "{errors:?}");
    }

    #[test]
    fn n_a_legacy_query_override_a_gateway_member_now_fills_is_reported_stale() {
        let facts = facts("struct CopyObjectInput\n  bucket: String\n  version_id: Option<String>\n");
        let fields = [
            field("Bucket", Type::BucketName, true),
            field("VersionId", Type::String, false),
        ];
        let errors = render::forward_struct(&ctx(&facts), "CopyObjectInput", &fields, "input").expect_err("stale");
        assert!(errors[0].contains("stale override"), "{errors:?}");
    }

    #[test]
    fn n_a_member_decoded_from_the_raw_request_is_refused_backward_only_when_it_can_be_unset() {
        // Backward, a legacy-only member is refused when set rather than dropped (rustfs/backlog#2759);
        // a required one could never be unset, so it cannot be converted at all.
        let facts = facts("struct CopyObjectInput\n  version_id: String\n");
        let errors = backward::backward_struct(&ctx(&facts), "CopyObjectInput", &[], "G", "v", super::Side::Input)
            .expect_err("never unset");
        assert_eq!(
            errors,
            ["CopyObjectInput.version_id: a required legacy-only member Leaf(\"String\") cannot be refused when set"]
        );
    }
}

// ── answer headers ───────────────────────────────────────────────────────────────────────────

mod answer_headers {
    use rustfs_gateway_model::ir::{Binding, Type};

    use super::{ctx, facts, field};
    use crate::emit::seam::backward;

    fn output_field(name: &str, wire: &str, binding: Binding, ty: Type, required: bool) -> rustfs_gateway_model::ir::Field {
        let mut field = field(name, ty, required);
        field.wire_name = Some(wire.to_owned());
        field.binding = binding;
        field
    }

    #[test]
    fn a_header_the_body_sets_clears_the_member_that_writes_it() {
        let facts = facts(
            "struct T\n  accept_ranges: Option<String>\n  metadata: Option<Map<String, String>>\n  checksum_crc32: Option<String>\n  checksum_sha256: Option<String>\n",
        );
        let fields = [
            output_field("AcceptRanges", "accept-ranges", Binding::Header, Type::String, false),
            output_field(
                "Metadata",
                "x-amz-meta-",
                Binding::PrefixHeaders,
                Type::Map {
                    key: Box::new(Type::String),
                    value: Box::new(Type::String),
                },
                false,
            ),
            output_field("ChecksumSpec", "x-amz-checksum-", Binding::PrefixHeaders, Type::ChecksumSpec, false),
        ];
        let text = backward::headers_body(&ctx(&facts), "T", &fields).expect("renders");
        assert!(
            text.contains("if headers.contains_key(\"accept-ranges\") { output.accept_ranges = None; }"),
            "{text}"
        );
        assert!(
            text.contains("map.retain(|key, _| !headers.contains_key(format!(\"x-amz-meta-{key}\").as_str()));"),
            "{text}"
        );
        assert!(
            text.contains("if headers.contains_key(\"x-amz-checksum-crc32\") { output.checksum_crc32 = None; }"),
            "{text}"
        );
        assert!(
            text.contains("if headers.contains_key(\"x-amz-checksum-sha256\") { output.checksum_sha256 = None; }"),
            "{text}"
        );
    }

    #[test]
    fn n_a_required_member_a_header_would_replace_is_refused_not_cleared() {
        let facts = facts("struct T\n  request_charged: String\n");
        let fields = [output_field(
            "RequestCharged",
            "x-amz-request-charged",
            Binding::Header,
            Type::String,
            true,
        )];
        let text = backward::headers_body(&ctx(&facts), "T", &fields).expect("renders");
        assert!(text.contains("return Err(ConversionError { field: \"request_charged\""), "{text}");
        assert!(!text.contains("= None"), "{text}");
    }

    #[test]
    fn n_a_body_or_query_member_is_never_cleared_by_a_header() {
        let facts = facts("struct T\n  name: Option<String>\n  marker: Option<String>\n");
        let fields = [
            output_field("Name", "Name", Binding::BodyXml, Type::String, false),
            output_field("Marker", "marker", Binding::Query, Type::String, false),
        ];
        let text = backward::headers_body(&ctx(&facts), "T", &fields).expect("renders");
        assert!(text.is_empty(), "{text}");
    }

    #[test]
    fn n_a_prefixed_header_member_that_is_not_a_map_fails_generation() {
        let facts = facts("struct T\n  metadata: Option<String>\n");
        let fields = [output_field(
            "Metadata",
            "x-amz-meta-",
            Binding::PrefixHeaders,
            Type::String,
            false,
        )];
        let errors = backward::headers_body(&ctx(&facts), "T", &fields).expect_err("not a map");
        assert!(errors[0].contains("not an optional map"), "{errors:?}");
    }
}

// ── legacy-only output members ───────────────────────────────────────────────────────────────

mod legacy_only_outputs {
    use rustfs_gateway_model::ir::Type;

    use super::{Side, ctx, facts, field};
    use crate::emit::seam::backward;

    #[test]
    fn a_set_legacy_only_output_member_is_refused_rather_than_dropped() {
        // `CreateBucketInput.bucket_namespace` is a reviewed legacy-only (`S3sOnly`) member.
        let facts = facts("struct CreateBucketInput\n  bucket: String\n  bucket_namespace: Option<String>\n");
        let text = backward::backward_struct(
            &ctx(&facts),
            "CreateBucketInput",
            &[field("Bucket", Type::BucketName, false)],
            "G",
            "output",
            Side::Output,
        )
        .expect("renders");
        assert!(text.contains("        bucket_namespace,\n"), "{text}");
        assert!(
            text.contains(
                "    if bucket_namespace.is_some() {\n        return Err(ConversionError { field: \"bucket_namespace\""
            ),
            "{text}"
        );
    }

    /// `HeadBucketOutput.bucket_region` (`Rule::AbsentAsEmpty`, rustfs/gateway#1148): the required
    /// gateway region takes an unset legacy region as the empty one, and refuses a set empty one.
    #[test]
    fn an_unset_legacy_region_crosses_as_the_empty_region_and_a_set_empty_one_is_refused() {
        let facts = facts("struct HeadBucketOutput\n  bucket_region: Option<String>\n");
        let text = backward::backward_struct(
            &ctx(&facts),
            "HeadBucketOutput",
            &[field("BucketRegion", Type::String, true)],
            "G",
            "output",
            Side::Output,
        )
        .expect("renders");
        assert!(text.contains("None => String::new()"), "{text}");
        assert!(
            text.contains("Some(x) if x.is_empty() => return Err(ConversionError { field: \"bucket_region\""),
            "{text}"
        );
        assert!(!text.contains("the gateway shape requires this member"), "{text}");
    }

    /// Negative — the rule converts only a legacy optional string into a gateway string: on any
    /// other pairing generation fails naming the member instead of guessing an empty value.
    #[test]
    fn n_absent_as_empty_on_another_pairing_fails_generation() {
        let facts = facts("struct HeadBucketOutput\n  bucket_region: String\n");
        let error = backward::backward_struct(
            &ctx(&facts),
            "HeadBucketOutput",
            &[field("BucketRegion", Type::String, true)],
            "G",
            "output",
            Side::Output,
        )
        .expect_err("a required legacy region");
        assert!(
            error
                .iter()
                .any(|error| error.contains("HeadBucketOutput.bucket_region: AbsentAsEmpty")),
            "{error:?}"
        );
    }

    /// `CompleteMultipartUploadOutput.future`: the legacy writer streams a deferred completion
    /// behind keep-alive whitespace (legacy `ops/multipart.rs:25-45`), which a gateway output
    /// written once cannot carry, so a set one is refused, as the encode matrix's own conversion
    /// refuses it (`kd-encode-0044`).
    #[test]
    fn a_set_runtime_value_is_refused_rather_than_dropped() {
        let facts = facts("struct T\n  bucket: Option<String>\n  future: Option<opaque>\n");
        let text =
            backward::backward_struct(&ctx(&facts), "T", &[field("Bucket", Type::String, false)], "G", "output", Side::Output)
                .expect("renders");
        assert!(text.contains("        future,\n"), "{text}");
        assert!(
            text.contains("    if future.is_some() {\n        return Err(ConversionError { field: \"future\""),
            "{text}"
        );
    }

    /// `LifecycleRuleFilter.cached_tags`: a cache the legacy type derives from the tags beside it.
    #[test]
    fn n_a_derived_cache_is_ignored_whatever_it_holds() {
        let facts = facts("struct T\n  bucket: Option<String>\n  cached_tags: opaque\n");
        let text =
            backward::backward_struct(&ctx(&facts), "T", &[field("Bucket", Type::String, false)], "G", "output", Side::Output)
                .expect("renders");
        assert!(text.contains("        cached_tags: _,\n"), "{text}");
        assert!(!text.contains("cached_tags.is_some()"), "{text}");
    }
}

// ── the member census ─────────────────────────────────────────────────────────────────────────

mod census {
    use super::super::census;
    use super::facts;

    const NESTED: &str = "struct Op\n  bucket: String\n  body: Option<StreamingBlob>\n  cache: opaque\n  config: Option<struct Config>\n  tags: Option<Vec<struct Tag>>\n  ids: Vec<String>\n  meta: Option<Map<String, String>>\nstruct Config\n  rule: struct Rule\nstruct Rule\n  id: Option<String>\nstruct Tag\n  key: String\n  value: String\n";

    #[test]
    fn paths_expand_nested_structures_and_list_elements() {
        let facts = facts(NESTED);
        let mut out = Vec::new();
        census::paths(&facts, "Op", "", 0, &mut out).expect("paths");
        assert_eq!(out, ["bucket", "config.rule.id", "tags[].key", "tags[].value", "ids[]", "meta"]);
    }

    #[test]
    fn n_a_stream_and_a_runtime_member_are_never_compared_or_counted() {
        let facts = facts(NESTED);
        let text = census::module(&facts, "Op").expect("module");
        assert!(!text.contains("body"), "{text}");
        assert!(!text.contains("cache"), "{text}");
    }

    #[test]
    fn differences_recurse_into_structures_and_compare_lists_element_by_element() {
        let facts = facts(NESTED);
        let text = census::module(&facts, "Op").expect("module");
        assert!(text.contains("if left.bucket != right.bucket {"), "{text}");
        assert!(
            text.contains("(Some(l), Some(r)) => super::config::differences(&format!(\"{prefix}config.\"), l, r, out),"),
            "{text}"
        );
        assert!(
            text.contains("(Some(l), Some(r)) => super::list(prefix, \"tags\", l, r, out, super::tag::differences),"),
            "{text}"
        );
        assert!(text.contains("if left.ids != right.ids {"), "{text}");
        let config = census::module(&facts, "Config").expect("module");
        assert!(
            config.contains("super::rule::differences(&format!(\"{prefix}rule.\"), &left.rule, &right.rule, out);"),
            "{config}"
        );
    }

    #[test]
    fn present_counts_a_required_member_always_and_an_optional_one_when_set() {
        let facts = facts(NESTED);
        let text = census::module(&facts, "Op").expect("module");
        assert!(text.contains("    out.push(format!(\"{prefix}bucket\"));"), "{text}");
        assert!(
            text.contains("if !value.ids.is_empty() { out.push(format!(\"{prefix}ids[]\")); }"),
            "{text}"
        );
        assert!(
            text.contains("if value.meta.as_ref().is_some_and(|held| !held.is_empty()) { out.push(format!(\"{prefix}meta\")); }"),
            "{text}"
        );
        let rule = census::module(&facts, "Rule").expect("module");
        assert!(rule.contains("if value.id.is_some() { out.push(format!(\"{prefix}id\")); }"), "{rule}");
    }

    /// An empty element such as `<EventBridgeConfiguration/>` or `<SimplePrefix/>` says something
    /// only by being there: the member holding it is a path of its own, counted when set, so a row
    /// must set it and a conversion that drops it shows up.
    #[test]
    fn a_member_holding_a_memberless_structure_is_a_path_of_its_own() {
        let facts = facts(
            "struct Op\n  flag: Option<struct Empty>\n  marks: Vec<struct Empty>\n  held: struct Empty\n  config: Option<struct Config>\nstruct Empty\nstruct Config\n  inner: Option<struct Empty>\n  id: Option<String>\n",
        );
        let mut out = Vec::new();
        census::paths(&facts, "Op", "", 0, &mut out).expect("paths");
        assert_eq!(out, ["flag", "marks[]", "held", "config.inner", "config.id"]);

        let text = census::module(&facts, "Op").expect("module");
        assert!(
            text.contains("if let Some(held) = &value.flag { out.push(format!(\"{prefix}flag\")); }"),
            "{text}"
        );
        assert!(
            text.contains("{ let held = &value.marks; for _ in held { out.push(format!(\"{prefix}marks[]\")); } }"),
            "{text}"
        );
        assert!(
            text.contains("{ let held = &value.held; out.push(format!(\"{prefix}held\")); }"),
            "{text}"
        );
        assert!(
            text.contains("(Some(l), Some(r)) => super::empty::differences(&format!(\"{prefix}flag.\"), l, r, out),\n        (None, None) => {}\n        _ => out.push(format!(\"{prefix}flag\")),"),
            "{text}"
        );
        let config = census::module(&facts, "Config").expect("module");
        assert!(
            config.contains("if let Some(held) = &value.inner { out.push(format!(\"{prefix}inner\")); }"),
            "{config}"
        );
    }

    #[test]
    fn n_a_member_naming_an_undeclared_structure_is_refused_by_name() {
        let facts = facts("struct Op\n  config: Option<struct Missing>\n");
        let error = census::reachable(&facts, &["Op".to_owned()]).expect_err("undeclared");
        assert!(error.contains("`Missing`"), "{error}");
        let mut out = Vec::new();
        let error = census::paths(&facts, "Op", "", 0, &mut out).expect_err("undeclared");
        assert!(error.contains("`Missing`"), "{error}");
    }

    #[test]
    fn n_a_root_the_fact_table_lacks_is_refused() {
        let facts = facts(NESTED);
        let error = census::reachable(&facts, &["Nope".to_owned()]).expect_err("no root");
        assert!(error.contains("`Nope`"), "{error}");
    }

    #[test]
    fn n_a_cyclic_structure_is_refused_rather_than_expanded_forever() {
        let facts = facts("struct A\n  b: Option<struct B>\nstruct B\n  a: Option<struct A>\n");
        let mut out = Vec::new();
        let error = census::paths(&facts, "A", "", 0, &mut out).expect_err("cycle");
        assert!(error.contains("nests deeper"), "{error}");
    }

    #[test]
    fn n_reachability_takes_exactly_the_nested_structures_and_no_unrelated_one() {
        let facts = facts(&format!("{NESTED}struct Unrelated\n  id: String\n"));
        let reached = census::reachable(&facts, &["Op".to_owned()]).expect("reachable");
        assert_eq!(reached.into_iter().collect::<Vec<_>>(), ["Config", "Op", "Rule", "Tag"]);
    }

    #[test]
    fn the_checked_in_facts_census_every_covered_operation() {
        let facts = crate::emit::seam::facts::S3sFacts::parse(crate::emit::seam::FACTS).expect("facts");
        let files =
            census::emit(&facts, crate::emit::seam::overrides::OPERATIONS, std::path::Path::new("census")).expect("census");
        for operation in crate::emit::seam::overrides::OPERATIONS {
            for side in ["Input", "Output"] {
                let module = format!("census/{}.rs", crate::emit::dto::naming::module_name(&format!("{operation}{side}")));
                assert!(files.iter().any(|(path, _)| path.to_string_lossy() == module), "{module}");
            }
        }
        let delete = files
            .iter()
            .find(|(path, _)| path.to_string_lossy() == "census/delete_objects_input.rs")
            .expect("DeleteObjectsInput");
        assert!(delete.1.contains("\"delete.objects[].key\","), "{}", delete.1);
    }
}

/// [`super::overrides::Rule::AbsentAsPlaceholder`] (rustfs/gateway#1613): a listing entry's
/// modification time or storage class the legacy value leaves unset crosses as the gateway
/// placeholder, and the placeholder crosses back as unset.
mod unheld_entry_facts {
    use rustfs_gateway_model::ir::{TimestampFormat, Type};

    use super::{Side, ctx, facts, field};
    use crate::emit::seam::{backward, render};

    const OBJECT: &str = "struct Object\n  last_modified: Option<Timestamp>\n  storage_class: Option<enum ObjectStorageClass>\n";

    fn object_fields() -> [rustfs_gateway_model::ir::Field; 2] {
        [
            field("LastModified", Type::Timestamp(TimestampFormat::Iso8601), true),
            field("StorageClass", Type::StringEnum(vec!["STANDARD".to_owned()]), true),
        ]
    }

    #[test]
    fn an_unset_legacy_entry_fact_crosses_as_the_placeholder() {
        let facts = facts(OBJECT);
        let text =
            backward::backward_struct(&ctx(&facts), "Object", &object_fields(), "G", "value", Side::Output).expect("renders");
        assert_eq!(text.matches("None => Default::default()").count(), 2, "{text}");
        assert!(!text.contains("the gateway shape requires this member"), "{text}");
    }

    #[test]
    fn n_a_set_legacy_value_that_converts_to_the_placeholder_is_refused() {
        let facts = facts(OBJECT);
        let text =
            backward::backward_struct(&ctx(&facts), "Object", &object_fields(), "G", "value", Side::Output).expect("renders");
        assert_eq!(
            text.matches("if crate::WirePlaceholder::is_wire_placeholder(&v) { return Err(ConversionError { field: \"")
                .count(),
            2,
            "{text}"
        );
    }

    #[test]
    fn n_the_placeholder_crosses_forward_as_unset_not_as_a_value() {
        let facts = facts(OBJECT);
        let text = render::forward_struct(&ctx(&facts), "Object", &object_fields(), "value").expect("renders");
        for member in ["last_modified", "storage_class"] {
            assert!(
                text.contains(&format!("if crate::WirePlaceholder::is_wire_placeholder(&value.{member}) {{ None }}")),
                "{member}: {text}"
            );
        }
    }

    #[test]
    fn n_the_rule_on_an_optional_gateway_member_fails_generation() {
        let facts = facts(OBJECT);
        let fields = [field("LastModified", Type::Timestamp(TimestampFormat::Iso8601), false)];
        for errors in [
            backward::backward_struct(&ctx(&facts), "Object", &fields, "G", "value", Side::Output)
                .expect_err("an optional gateway member"),
            render::forward_struct(&ctx(&facts), "Object", &fields, "value").expect_err("an optional gateway member"),
        ] {
            assert!(
                errors
                    .iter()
                    .any(|error| error.contains("Object.last_modified: AbsentAsPlaceholder")),
                "{errors:?}"
            );
        }
    }

    #[test]
    fn n_the_rule_on_a_required_legacy_member_fails_generation() {
        let facts = facts("struct Object\n  last_modified: Timestamp\n");
        let fields = [field("LastModified", Type::Timestamp(TimestampFormat::Iso8601), true)];
        let errors = backward::backward_struct(&ctx(&facts), "Object", &fields, "G", "value", Side::Output)
            .expect_err("a required legacy member");
        assert!(
            errors
                .iter()
                .any(|error| error.contains("Object.last_modified: AbsentAsPlaceholder")),
            "{errors:?}"
        );
    }
}
