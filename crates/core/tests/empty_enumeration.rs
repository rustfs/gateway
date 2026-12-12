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

//! An empty element in a **required** enumeration member of a request document
//! (rustfs/gateway#1078, row 3).
//!
//! Responsible for: rejecting empty required Status at the HTTP boundary under the tree reading,
//! handing it over as the empty value under the RustFS reading, carrying other empty required
//! enumerations as client values rather than placeholder defaults, and preserving the rejection
//! of absent required members. The later #1078 ruling requires the Status refusal.
//! NOT responsible for: backend validation of other enums or persisted configuration decoding.
//! Upstream: generated codecs. Downstream: operation handlers.
//!
//! A malformed client value must never become InternalError. Empty Payer, SSEAlgorithm and
//! restore/select enums still reach their handlers; required Status fails with MalformedXML
//! before any handler under the tree reading, while its stored-data reader remains lenient. The
//! RustFS reading hands it to RustFS's handler exactly as legacy RustFS's decoder does, so legacy
//! RustFS's own code answers it: `MalformedXML` for a lifecycle rule, `InvalidRequest` for every
//! replication position.

#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use bytes::Bytes;
use http::Request;
use rustfs_gateway_core::codec::{CodecError, DocumentReading, MetaView, OperationCodec, RequestBody};
use rustfs_gateway_core::route::TargetKind;
use rustfs_gateway_http::{Limits, WireRequest};
use rustfs_gateway_types::{ErrorCode, WirePlaceholder, dto};

/// Several of these operations are `httpChecksumRequired`; the claim's value is settled below this
/// layer, so a presence claim is all the decoder needs to read the document.
const INTEGRITY: (&str, &str) = ("x-amz-checksum-crc32", "AAAAAA==");

fn decode<O: OperationCodec>(target: &str, kind: TargetKind, document: &str) -> Result<O::Input, CodecError> {
    decode_as::<O>(DocumentReading::Tree, target, kind, document)
}

fn decode_as<O: OperationCodec>(
    reading: DocumentReading,
    target: &str,
    kind: TargetKind,
    document: &str,
) -> Result<O::Input, CodecError> {
    let request = Request::builder()
        .method("PUT")
        .uri(format!("http://host.invalid{target}"))
        .header("host", "host.invalid")
        .header(INTEGRITY.0, INTEGRITY.1)
        .body(())
        .expect("the fixture request is well formed");
    let wire = WireRequest::accept(request, &Limits::default()).expect("the fixture request is acceptable");
    let view = MetaView::of(&wire, kind).expect("view").with_document_reading(reading);
    O::decode(&view, RequestBody::Buffered(Bytes::copy_from_slice(document.as_bytes())))
}

fn lifecycle(status: &str) -> Result<dto::PutBucketLifecycleConfigurationInput, CodecError> {
    lifecycle_as(DocumentReading::Tree, status)
}

fn lifecycle_as(reading: DocumentReading, status: &str) -> Result<dto::PutBucketLifecycleConfigurationInput, CodecError> {
    decode_as::<dto::PutBucketLifecycleConfiguration>(
        reading,
        "/photos?lifecycle",
        TargetKind::Bucket,
        &format!(
            "<LifecycleConfiguration><Rule><ID>r</ID><Filter><Prefix>logs/</Prefix></Filter>{status}\
             <Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>"
        ),
    )
}

/// A replication document whose one rule carries `rule` inside it and `destination` inside its
/// destination, with every other required member present.
fn replication(rule: &str, destination: &str) -> Result<dto::ReplicationConfiguration, CodecError> {
    replication_as(DocumentReading::Tree, rule, destination)
}

fn replication_as(reading: DocumentReading, rule: &str, destination: &str) -> Result<dto::ReplicationConfiguration, CodecError> {
    decode_as::<dto::PutBucketReplication>(
        reading,
        "/photos?replication",
        TargetKind::Bucket,
        &format!(
            "<ReplicationConfiguration><Role>arn:aws:iam::1:role/r</Role><Rule><ID>r</ID><Priority>1</Priority>\
             <Filter><Prefix></Prefix></Filter>{rule}<Destination><Bucket>arn:aws:s3:::dst</Bucket>{destination}</Destination>\
             </Rule></ReplicationConfiguration>"
        ),
    )
    .map(|input| input.replication_configuration)
}

fn restore(document: &str) -> Result<dto::RestoreRequest, CodecError> {
    decode::<dto::RestoreObject>("/photos/key?restore", TargetKind::Object, document).map(|input| input.restore_request)
}

/// The value a decoded required enumeration member holds must be the client's empty value, and
/// never the placeholder its type's `Default` is.
macro_rules! empty_value {
    ($value:expr, $position:expr $(,)?) => {{
        let value = $value;
        assert_eq!(value.as_str(), "", "{}", $position);
        assert!(
            !value.is_wire_placeholder(),
            "{}: the client's empty value became the placeholder",
            $position
        );
    }};
}

fn refused_as_malformed<T: std::fmt::Debug>(outcome: Result<T, CodecError>, position: &str) {
    let error = outcome.expect_err(position);
    assert_eq!(error.code(), &ErrorCode::MALFORMED_XML, "{position}: {error}");
}

// ── empty required members ────────────────────────────────────────────────────────────────

/// Negative — under the tree reading, both empty XML spellings fail before a lifecycle handler
/// can run.
#[test]
fn n_an_empty_lifecycle_rule_status_is_malformed_xml() {
    for status in ["<Status></Status>", "<Status/>"] {
        refused_as_malformed(lifecycle(status), "LifecycleRule.Status");
    }
}

/// Negative — under the tree reading, every required Status of a replication rule and its nested
/// members is refused.
#[test]
fn n_an_empty_replication_status_is_malformed_xml_wherever_it_is_required() {
    let enabled = "<Status>Enabled</Status>";
    for (rule, destination, position) in [
        ("<Status></Status>".to_owned(), "", "ReplicationRule.Status"),
        (
            format!("{enabled}<DeleteReplication><Status/></DeleteReplication>"),
            "",
            "DeleteReplication.Status",
        ),
        (
            format!("{enabled}<ExistingObjectReplication><Status></Status></ExistingObjectReplication>"),
            "",
            "ExistingObjectReplication.Status",
        ),
        (
            format!(
                "{enabled}<SourceSelectionCriteria><ReplicaModifications><Status/></ReplicaModifications></SourceSelectionCriteria>"
            ),
            "",
            "ReplicaModifications.Status",
        ),
        (
            format!(
                "{enabled}<SourceSelectionCriteria><SseKmsEncryptedObjects><Status></Status></SseKmsEncryptedObjects></SourceSelectionCriteria>"
            ),
            "",
            "SseKmsEncryptedObjects.Status",
        ),
        (enabled.to_owned(), "<Metrics><Status/></Metrics>", "Metrics.Status"),
        (
            enabled.to_owned(),
            "<ReplicationTime><Status></Status><Time><Minutes>15</Minutes></Time></ReplicationTime>",
            "ReplicationTime.Status",
        ),
    ] {
        refused_as_malformed(replication(&rule, destination), position);
    }
}

/// Positive — under the RustFS reading, `LifecycleRule.Status`, paired and self-closing, is the
/// empty value legacy RustFS's decoder hands its handler, which refuses it with `MalformedXML`
/// (`rustfs/src/app/bucket_usecase.rs:1272-1282`, `:2396-2398` at rustfs/rustfs@95268a3b9).
#[test]
fn an_empty_lifecycle_rule_status_is_decoded_as_the_empty_value_under_the_rustfs_reading() {
    for status in ["<Status></Status>", "<Status/>"] {
        let input = lifecycle_as(DocumentReading::RustFs, status).unwrap_or_else(|error| panic!("{status}: {error}"));
        let configuration = input.lifecycle_configuration.expect("a configuration");
        empty_value!(&configuration.rules[0].status, status);
    }
}

/// Positive — under the RustFS reading, the seven required statuses of a replication rule and its
/// nested members are the empty value legacy RustFS's decoder hands its handler, which refuses each
/// with `InvalidRequest` (`rustfs/src/app/bucket_usecase.rs:688-704`,
/// `crates/replication/src/config.rs:193-283` at rustfs/rustfs@95268a3b9), not `MalformedXML`.
#[test]
fn an_empty_replication_status_is_decoded_as_the_empty_value_wherever_it_is_required_under_the_rustfs_reading() {
    let rule = replication_as(DocumentReading::RustFs, "<Status></Status>", "").expect("rule status");
    empty_value!(&rule.rules[0].status, "ReplicationRule.Status");

    let enabled = "<Status>Enabled</Status>";
    let delete = replication_as(
        DocumentReading::RustFs,
        &format!("{enabled}<DeleteReplication><Status/></DeleteReplication>"),
        "",
    )
    .expect("delete");
    empty_value!(
        &delete.rules[0].delete_replication.as_ref().expect("present").status,
        "DeleteReplication.Status"
    );

    let existing = replication_as(
        DocumentReading::RustFs,
        &format!("{enabled}<ExistingObjectReplication><Status></Status></ExistingObjectReplication>"),
        "",
    )
    .expect("existing");
    empty_value!(
        &existing.rules[0]
            .existing_object_replication
            .as_ref()
            .expect("present")
            .status,
        "ExistingObjectReplication.Status",
    );

    let modifications = replication_as(
        DocumentReading::RustFs,
        &format!(
            "{enabled}<SourceSelectionCriteria><ReplicaModifications><Status/></ReplicaModifications></SourceSelectionCriteria>"
        ),
        "",
    )
    .expect("replica modifications");
    let criteria = modifications.rules[0].source_selection_criteria.as_ref().expect("criteria");
    empty_value!(
        &criteria.replica_modifications.as_ref().expect("present").status,
        "ReplicaModifications.Status",
    );

    let kms = replication_as(
        DocumentReading::RustFs,
        &format!(
            "{enabled}<SourceSelectionCriteria><SseKmsEncryptedObjects><Status></Status></SseKmsEncryptedObjects></SourceSelectionCriteria>"
        ),
        "",
    )
    .expect("sse-kms objects");
    let criteria = kms.rules[0].source_selection_criteria.as_ref().expect("criteria");
    empty_value!(
        &criteria.sse_kms_encrypted_objects.as_ref().expect("present").status,
        "SseKmsEncryptedObjects.Status",
    );

    let metrics = replication_as(DocumentReading::RustFs, enabled, "<Metrics><Status/></Metrics>").expect("metrics");
    empty_value!(&metrics.rules[0].destination.metrics.as_ref().expect("present").status, "Metrics.Status",);

    let time = replication_as(
        DocumentReading::RustFs,
        enabled,
        "<ReplicationTime><Status></Status><Time><Minutes>15</Minutes></Time></ReplicationTime>",
    )
    .expect("replication time");
    empty_value!(
        &time.rules[0].destination.replication_time.as_ref().expect("present").status,
        "ReplicationTime.Status",
    );
}

/// Positive — `RequestPaymentConfiguration.Payer`, which legacy RustFS stores empty.
#[test]
fn an_empty_payer_is_decoded_as_the_empty_value() {
    let input = decode::<dto::PutBucketRequestPayment>(
        "/photos?requestPayment",
        TargetKind::Bucket,
        "<RequestPaymentConfiguration><Payer></Payer></RequestPaymentConfiguration>",
    )
    .expect("payer");
    empty_value!(&input.request_payment_configuration.payer, "RequestPaymentConfiguration.Payer");
}

/// Positive — `ServerSideEncryptionByDefault.SSEAlgorithm`.
#[test]
fn an_empty_default_encryption_algorithm_is_decoded_as_the_empty_value() {
    let input = decode::<dto::PutBucketEncryption>(
        "/photos?encryption",
        TargetKind::Bucket,
        "<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm/>\
         </ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>",
    )
    .expect("algorithm");
    let rule = &input.server_side_encryption_configuration.rules[0];
    empty_value!(
        &rule
            .apply_server_side_encryption_by_default
            .as_ref()
            .expect("present")
            .sse_algorithm,
        "ServerSideEncryptionByDefault.SSEAlgorithm",
    );
}

/// Positive — the three required enumerations of a restore request.
#[test]
fn an_empty_restore_enumeration_is_decoded_as_the_empty_value() {
    let tier =
        restore("<RestoreRequest><Days>1</Days><GlacierJobParameters><Tier></Tier></GlacierJobParameters></RestoreRequest>")
            .expect("tier");
    empty_value!(&tier.glacier_job_parameters.as_ref().expect("present").tier, "GlacierJobParameters.Tier");

    let expression = restore(
        "<RestoreRequest><Type>SELECT</Type><SelectParameters><InputSerialization><CSV/></InputSerialization>\
         <ExpressionType/><Expression>SELECT * FROM S3Object</Expression><OutputSerialization><CSV/></OutputSerialization>\
         </SelectParameters></RestoreRequest>",
    )
    .expect("expression type");
    empty_value!(
        &expression.select_parameters.as_ref().expect("present").expression_type,
        "SelectParameters.ExpressionType",
    );

    let encryption = restore(
        "<RestoreRequest><Type>SELECT</Type><OutputLocation><S3><BucketName>out</BucketName><Prefix>p/</Prefix>\
         <Encryption><EncryptionType></EncryptionType></Encryption></S3></OutputLocation></RestoreRequest>",
    )
    .expect("encryption type");
    let location = encryption.output_location.as_ref().expect("location");
    empty_value!(
        &location
            .s3
            .as_ref()
            .expect("s3")
            .encryption
            .as_ref()
            .expect("present")
            .encryption_type,
        "Encryption.EncryptionType",
    );
}

/// Positive — `SelectObjectContent`'s operation-level `ExpressionType`.
#[test]
fn an_empty_select_expression_type_is_decoded_as_the_empty_value() {
    let input = decode::<dto::SelectObjectContent>(
        "/photos/key?select&select-type=2",
        TargetKind::Object,
        "<SelectObjectContentRequest><Expression>SELECT * FROM S3Object</Expression><ExpressionType></ExpressionType>\
         <InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization>\
         </SelectObjectContentRequest>",
    )
    .expect("expression type");
    empty_value!(&input.expression_type, "SelectObjectContent.ExpressionType");
}

// ── controls ──────────────────────────────────────────────────────────────────────────────────

/// Negative — a required status that is absent is still the schema's `MalformedXML`: the empty
/// value is a value, and no value is not.
#[test]
fn n_an_absent_required_status_is_still_malformed() {
    refused_as_malformed(lifecycle(""), "LifecycleRule.Status");
    refused_as_malformed(replication("", ""), "ReplicationRule.Status");
    refused_as_malformed(
        replication("<Status>Enabled</Status><DeleteReplication></DeleteReplication>", ""),
        "DeleteReplication.Status",
    );
    refused_as_malformed(replication("<Status>Enabled</Status>", "<Metrics></Metrics>"), "Metrics.Status");
    refused_as_malformed(
        decode::<dto::PutBucketRequestPayment>(
            "/photos?requestPayment",
            TargetKind::Bucket,
            "<RequestPaymentConfiguration></RequestPaymentConfiguration>",
        ),
        "RequestPaymentConfiguration.Payer",
    );
    refused_as_malformed(
        restore("<RestoreRequest><Days>1</Days><GlacierJobParameters></GlacierJobParameters></RestoreRequest>"),
        "GlacierJobParameters.Tier",
    );
}

/// Negative — no empty required enumeration anywhere is answered with this side's `500`.
#[test]
fn n_no_empty_required_enumeration_is_an_internal_error() {
    let outcomes: Vec<(&str, Result<(), CodecError>)> = vec![
        ("lifecycle", lifecycle("<Status/>").map(|_| ())),
        ("replication", replication("<Status/>", "").map(|_| ())),
        (
            "payer",
            decode::<dto::PutBucketRequestPayment>(
                "/photos?requestPayment",
                TargetKind::Bucket,
                "<RequestPaymentConfiguration><Payer/></RequestPaymentConfiguration>",
            )
            .map(|_| ()),
        ),
        (
            "tier",
            restore("<RestoreRequest><Days>1</Days><GlacierJobParameters><Tier/></GlacierJobParameters></RestoreRequest>")
                .map(|_| ()),
        ),
    ];
    for (position, outcome) in outcomes {
        if let Err(error) = outcome {
            assert_ne!(error.code(), &ErrorCode::INTERNAL_ERROR, "{position}: {error}");
            assert!(error.status().is_client_error(), "{position}: {error}");
        }
    }
}

/// Negative — the placeholder itself is still refused at the decode exit: the fix gives the
/// client's empty value a spelling of its own, it does not stop the guard from recognising a
/// member the decoder never filled.
#[test]
fn n_a_defaulted_required_enumeration_is_still_a_placeholder_the_exit_check_refuses() {
    let rule = dto::LifecycleRule::default();
    assert!(rule.status.is_wire_placeholder());
    let refused = rule.check_required().expect_err("the placeholder status must be refused");
    assert_eq!(refused.member(), "Status");

    let filled = dto::LifecycleRule {
        status: dto::Status::custom(""),
        ..Default::default()
    };
    assert_eq!(filled.check_required(), Ok(()), "the empty wire value is a filled member");
}

/// Negative — the empty value and the placeholder render alike but are not the same value: a
/// handler comparing against `Default::default()` must not mistake a client's empty status for a
/// member nobody filled.
#[test]
fn n_the_empty_value_is_not_equal_to_the_placeholder() {
    let empty = dto::Status::custom("");
    let placeholder = dto::Status::default();
    assert_ne!(empty, placeholder);
    assert_eq!(empty.as_str(), placeholder.as_str(), "both render as the empty string");
    assert!(!empty.is_known());
    assert!(!placeholder.is_known());
    assert_ne!(
        format!("{empty:?}"),
        format!("{placeholder:?}"),
        "a diagnostic can tell a client's empty value from a member nobody filled"
    );
    assert_eq!(empty.to_string(), placeholder.to_string(), "Display renders both as nothing");
}

#[test]
fn rustfs_delete_objects_reads_the_three_entry_rejections_and_their_siblings() {
    let overlong = format!("{}x", "é".repeat(512));
    let entries = [
        ("<Key></Key>".to_owned(), "", Some(dto::DeleteObjectKeyRejection::Empty)),
        (
            format!("<Key>{overlong}</Key>"),
            overlong.as_str(),
            Some(dto::DeleteObjectKeyRejection::TooLong),
        ),
        (r#"<Key>conditioned</Key><ETag>""</ETag>"#.to_owned(), "conditioned", None),
        // aws-sdk-s3 serializes `Some("")` as an empty element; RustFS reads it as the same
        // strong-empty condition as the quoted pair.
        ("<Key>conditioned</Key><ETag></ETag>".to_owned(), "conditioned", None),
        ("<Key>conditioned</Key><ETag/>".to_owned(), "conditioned", None),
    ];
    for (entry, key, rejection) in entries {
        let xml = format!("<Delete><Object>{entry}</Object><Object><Key>sibling</Key></Object></Delete>");
        let decode = |reading| decode_as::<dto::DeleteObjects>(reading, "/photos?delete", TargetKind::Bucket, &xml);
        let native = decode(DocumentReading::RustFs).unwrap_or_else(|error| panic!("RustFS must carry {entry}: {error:?}"));
        let [first, sibling] = native.delete.objects.as_slice() else { panic!("expected two entries") };
        assert_eq!(first.key.as_str(), key);
        assert_eq!(first.key.rejection(), rejection);
        assert_eq!(first.key.object_key().map(|key| key.as_str()), rejection.is_none().then_some(key));
        assert_eq!(
            first.e_tag.as_ref().map(dto::DeleteObjectETag::is_strong_empty),
            rejection.is_none().then_some(true)
        );
        assert_eq!(sibling.key.object_key().map(|key| key.as_str()), Some("sibling"));
        let standard = decode(DocumentReading::Tree).expect_err("Tree must refuse the batch");
        assert_eq!(standard.code().as_str(), "InvalidArgument", "{entry}: {standard:?}");
    }
}

#[test]
fn rustfs_delete_objects_still_refuses_missing_keys_and_bad_later_members() {
    for (xml, code) in [
        ("<Delete><Object><VersionId>v</VersionId></Object></Delete>", "MalformedXML"),
        (
            r#"<Delete><Object><Key/></Object><Object><Key>later</Key><ETag>é</ETag></Object></Delete>"#,
            "MalformedXML",
        ),
        ("<Delete><Object><Key/><Key>duplicate</Key></Object></Delete>", "MalformedXML"),
        ("<Delete><Object><Key>../malformed</Key></Object></Delete>", "InvalidArgument"),
        ("<Delete><Object><Key>a&#0;b</Key></Object></Delete>", "MalformedXML"),
        ("<Delete><Object><Key>a&#1;b</Key></Object></Delete>", "MalformedXML"),
        (
            r#"<Delete><Object><Key>later</Key><ETag>W/""</ETag></Object></Delete>"#,
            "InvalidArgument",
        ),
        ("<Delete><Object><Key>later</Key><ETag>\"</ETag></Object></Delete>", "InvalidArgument"),
    ] {
        let error = decode_as::<dto::DeleteObjects>(DocumentReading::RustFs, "/photos?delete", TargetKind::Bucket, xml)
            .expect_err("the document must fail before resource derivation");
        assert_eq!(error.code().as_str(), code, "{xml}: {error:?}");
    }
}

#[test]
fn the_delete_body_uses_the_deployment_key_validator() {
    use rustfs_gateway_types::{NamePolicy, NameRejection, NameValidator, SlashPolicy, Stricter};
    use std::sync::Arc;

    struct RejectPrivate;
    impl NameValidator for RejectPrivate {
        fn check_bucket(&self, _: &str) -> Stricter {
            Stricter::NoOpinion
        }
        fn check_key(&self, name: &str) -> Stricter {
            if name == "private" {
                Stricter::Reject(NameRejection::TooLong)
            } else {
                Stricter::NoOpinion
            }
        }
    }

    let request = Request::builder()
        .method("POST")
        .uri("http://host.invalid/photos?delete")
        .header("host", "host.invalid")
        .header(INTEGRITY.0, INTEGRITY.1)
        .body(())
        .expect("request");
    let wire = WireRequest::accept(request, &Limits::default()).expect("wire request");
    let names = NamePolicy::new(SlashPolicy::AwsPreserve, Arc::new(RejectPrivate));
    let view = MetaView::of_with(&wire, TargetKind::Bucket, &names)
        .expect("view")
        .with_document_reading(DocumentReading::RustFs);
    let xml = b"<Delete><Object><Key/><VersionId>v</VersionId></Object><Object><Key>private</Key></Object></Delete>";
    let error = dto::DeleteObjects::decode(&view, RequestBody::Buffered(Bytes::from_static(xml)))
        .expect_err("the custom validator's rejection cannot be carried as an overlong key");
    assert_eq!(error.code().as_str(), "InvalidArgument");
}

#[test]
fn delete_objects_error_keys_preserve_empty_text_escaping_and_duplicate_entries() {
    let head = Request::builder()
        .method("POST")
        .uri("http://host.invalid/photos?delete")
        .header("host", "host.invalid")
        .body(())
        .expect("request");
    let request = WireRequest::accept(head, &Limits::default()).expect("wire request");
    let view = MetaView::of(&request, TargetKind::Bucket).expect("view");
    let raw = format!("{}&", "é".repeat(512));
    let errors = ["", &raw, ""].map(|key| dto::Error {
        key: Some(dto::DeleteKeyEcho::new(key).expect("XML text")),
        version_id: Some("version".into()),
        ..Default::default()
    });
    let output = dto::DeleteObjectsOutput {
        errors: errors.into(),
        ..Default::default()
    };
    let response = dto::DeleteObjects::encode(output, &view, 200).expect("encodes");
    let empty = "<Error><Key></Key><VersionId>version</VersionId></Error>";
    let long = format!("<Error><Key>{}&amp;</Key><VersionId>version</VersionId></Error>", "é".repeat(512));
    let rustfs_gateway_core::codec::ResponseBody::Complete(bytes) = response.body else {
        panic!("DeleteObjects returns an XML body");
    };
    let body = std::str::from_utf8(&bytes).expect("UTF-8 document");
    assert!(body.contains(&format!("{empty}{long}{empty}")), "{body}");
    assert!(dto::DeleteKeyEcho::new("a\0b").is_err());
}

#[test]
fn delete_objects_preserves_bare_wildcards_and_literal_tags_in_both_readers() {
    for reading in [DocumentReading::Tree, DocumentReading::RustFs] {
        for (raw, wildcard) in [("*", true), (r#""*""#, false), (r#"W/"*""#, false)] {
            let xml = format!("<Delete><Object><Key>object</Key><ETag>{raw}</ETag></Object></Delete>");
            let input = decode_as::<dto::DeleteObjects>(reading, "/photos?delete", TargetKind::Bucket, &xml).unwrap();
            let tag = input.delete.objects[0].e_tag.as_ref().unwrap().etag().unwrap();
            assert_eq!(tag.is_any(), wildcard, "{reading:?} {raw}");
        }
    }
}
