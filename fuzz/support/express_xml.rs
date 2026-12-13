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

//! The `express_xml` property (FUZZ-02): S3 Express XML and header codecs (`CreateBucket` with
//! `Location`/`Bucket`/`Tags` and `BucketArn`, `HeadBucket` Express headers, `CreateSession` XML,
//! `ListDirectoryBuckets` query + XML, and `DeleteObjects` XML with non-negative `Size`).
//!
//! Responsible for: fuzzing the generated codecs for S3 Express bucket configuration, session
//! output, directory bucket listing, and conditional batch delete; checking that arbitrary bytes
//! never panic, valid inputs round-trip cleanly, and negative `DeleteObjects.Size` never decodes.
//! NOT responsible for: libFuzzer entry points (`fuzz/fuzz_targets/express_xml.rs`), rename source
//! parsing (`fuzz/support/express_rename.rs`), or integer header bounds (`fuzz/support/express_offset.rs`).
//! Upstream: libFuzzer bytes, committed seeds under `fuzz/seeds/express_xml/`, or the stable
//! replay suite. Downstream: `fuzz/fuzz_targets/express_xml.rs` and `express_fuzz_replay.rs`.

#![allow(dead_code, unreachable_pub)]

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Uri, header::HOST};
use rustfs_gateway::{Limits, MetaView, NamePolicy, TargetKind, WireRequest};
use rustfs_gateway_core::codec::{DocumentReading, OperationCodec, RequestBody, ResponseBody};
use rustfs_gateway_types::dto::{
    self, BucketLocationType, CreateBucketOutput, CreateSessionOutput, HeadBucketOutput, ListDirectoryBucketsOutput,
    SessionCredentials,
};
use rustfs_gateway_types::{BucketName, Timestamp};

/// Summary returned by [`check`] for seed replay assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlCheckOutcome {
    /// Whether `CreateBucket` decoded the fuzzed XML body.
    pub create_bucket_ok: bool,
    /// Whether `DeleteObjects` decoded the fuzzed XML body.
    pub delete_objects_ok: bool,
    /// Whether `ListDirectoryBuckets` decoded the fuzzed query.
    pub list_dir_buckets_ok: bool,
}

fn take_bytes<'a>(input: &mut &'a [u8], max_len: usize) -> &'a [u8] {
    let Some((&len, rest)) = input.split_first() else {
        return b"";
    };
    let n = usize::from(len).min(max_len).min(rest.len());
    let (head, tail) = rest.split_at(n);
    *input = tail;
    head
}

fn accept_head(method: Method, uri: &str, host: &str) -> Option<WireRequest<()>> {
    let uri = Uri::try_from(uri).ok()?;
    let host_val = HeaderValue::from_str(host).ok()?;
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header(HOST, host_val)
        .body(())
        .ok()?;
    WireRequest::accept(req, &Limits::default()).ok()
}

fn sanitize_ascii_token(raw: &[u8], fallback: &str) -> String {
    let cleaned: String = raw
        .iter()
        .copied()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'/'))
        .map(char::from)
        .take(64)
        .collect();
    if cleaned.is_empty() { fallback.to_owned() } else { cleaned }
}

/// Runs the `express_xml` property over arbitrary bytes.
pub fn check(input: &[u8]) -> XmlCheckOutcome {
    let mut rest = input;
    let flags = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();

    let xml_body = take_bytes(&mut rest, 4096);
    let query_tail = take_bytes(&mut rest, 128);
    let label_bytes = take_bytes(&mut rest, 64);
    let arn_tail = sanitize_ascii_token(label_bytes, "alpha--usw2-az1--x-s3");

    // 1. Fuzz CreateBucket XML decoding under both Tree and RustFs readings.
    let create_wire = accept_head(Method::PUT, "/alpha--usw2-az1--x-s3", "s3express-control.us-east-1.example.com")
        .expect("static CreateBucket wire");
    let create_meta = MetaView::of_with(&create_wire, TargetKind::Bucket, &NamePolicy::default()).expect("CreateBucket meta");
    let create_body = Bytes::copy_from_slice(xml_body);
    let create_tree = <dto::CreateBucket as OperationCodec>::decode(&create_meta, RequestBody::Buffered(create_body.clone()));
    let create_rustfs_meta = MetaView::of_with(&create_wire, TargetKind::Bucket, &NamePolicy::default())
        .expect("CreateBucket meta")
        .with_document_reading(DocumentReading::RustFs);
    let _ = <dto::CreateBucket as OperationCodec>::decode(&create_rustfs_meta, RequestBody::Buffered(create_body));

    // Also verify structured CreateBucketConfiguration round-trip when constructed from sanitized data.
    let structured_xml = format!(
        "<CreateBucketConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Location><Type>AvailabilityZone</Type><Name>usw2-az1</Name></Location>\
         <Bucket><DataRedundancy>SingleAvailabilityZone</DataRedundancy><Type>Directory</Type></Bucket>\
         <Tags><Tag><Key>{arn_tail}</Key><Value>v1</Value></Tag></Tags>\
         </CreateBucketConfiguration>"
    );
    let parsed_structured =
        <dto::CreateBucket as OperationCodec>::decode(&create_meta, RequestBody::Buffered(Bytes::from(structured_xml)))
            .expect("structured CreateBucketConfiguration must decode");
    let cfg = parsed_structured.create_bucket_configuration.expect("configuration present");
    let loc = cfg.location.expect("Location present");
    assert_eq!(loc.r#type.as_ref().map(|t| t.as_str()), Some("AvailabilityZone"));
    assert_eq!(loc.name.as_deref(), Some("usw2-az1"));
    let bkt = cfg.bucket.expect("Bucket present");
    assert_eq!(bkt.data_redundancy.as_ref().map(|d| d.as_str()), Some("SingleAvailabilityZone"));
    assert_eq!(bkt.r#type.as_ref().map(|t| t.as_str()), Some("Directory"));
    assert_eq!(cfg.tags.as_deref().map(|t| t.len()), Some(1));

    // 2. Encode CreateBucketOutput with BucketArn and HeadBucketOutput with all 4 Express headers.
    let bucket_arn = format!("arn:aws:s3express:us-east-1:123456789012:bucket/{arn_tail}");
    let create_out = CreateBucketOutput {
        location: Some("/alpha--usw2-az1--x-s3".to_owned()),
        bucket_arn: Some(bucket_arn.clone()),
    };
    let encoded_create =
        <dto::CreateBucket as OperationCodec>::encode(create_out, &create_meta, 200).expect("encode CreateBucket");
    assert_eq!(
        encoded_create.headers.get("x-amz-bucket-arn").and_then(|v| v.to_str().ok()),
        Some(bucket_arn.as_str())
    );

    let head_wire = accept_head(Method::HEAD, "/", "alpha--usw2-az1--x-s3.s3express-usw2-az1.us-east-1.example.com")
        .expect("static HeadBucket wire");
    let head_bucket = BucketName::materialize("alpha--usw2-az1--x-s3", &NamePolicy::default()).expect("valid bucket");
    let head_meta = MetaView::addressed_with(&head_wire, TargetKind::Bucket, Some(head_bucket), &NamePolicy::default())
        .expect("HeadBucket meta");
    let head_out = HeadBucketOutput {
        access_point_alias: Some(flags & 1 != 0),
        bucket_arn: Some(bucket_arn.clone()),
        bucket_location_name: Some("usw2-az1".to_owned()),
        bucket_location_type: Some(BucketLocationType::custom("AvailabilityZone".to_owned())),
        bucket_region: "us-east-1".to_owned(),
    };
    let encoded_head = <dto::HeadBucket as OperationCodec>::encode(head_out, &head_meta, 200).expect("encode HeadBucket");
    assert_eq!(
        encoded_head.headers.get("x-amz-bucket-arn").and_then(|v| v.to_str().ok()),
        Some(bucket_arn.as_str())
    );
    assert_eq!(
        encoded_head
            .headers
            .get("x-amz-bucket-location-name")
            .and_then(|v| v.to_str().ok()),
        Some("usw2-az1")
    );
    assert_eq!(
        encoded_head
            .headers
            .get("x-amz-bucket-location-type")
            .and_then(|v| v.to_str().ok()),
        Some("AvailabilityZone")
    );

    // 3. Encode CreateSessionOutput XML.
    let session_wire = accept_head(Method::GET, "/?session", "alpha--usw2-az1--x-s3.s3express-usw2-az1.us-east-1.example.com")
        .expect("static CreateSession wire");
    let session_bucket = BucketName::materialize("alpha--usw2-az1--x-s3", &NamePolicy::default()).expect("valid bucket");
    let session_meta = MetaView::addressed_with(&session_wire, TargetKind::Bucket, Some(session_bucket), &NamePolicy::default())
        .expect("CreateSession meta");
    let session_out = CreateSessionOutput {
        credentials: SessionCredentials {
            access_key_id: "ASIAIOSFODNN7EXAMPLE".to_owned(),
            expiration: Timestamp::from_secs(1_767_225_900),
            secret_access_key: "secret".to_owned(),
            session_token: arn_tail.clone(),
        },
        ..Default::default()
    };
    let encoded_session =
        <dto::CreateSession as OperationCodec>::encode(session_out, &session_meta, 200).expect("encode CreateSession");
    let session_xml = match encoded_session.body {
        ResponseBody::Complete(bytes) => String::from_utf8(bytes).expect("UTF-8 XML"),
        other => panic!("CreateSession output body must be Complete XML, got {other:?}"),
    };
    assert!(session_xml.contains("<CreateSessionResult") && session_xml.contains("<SessionToken>"));

    // 4. Fuzz ListDirectoryBuckets query decode and encode.
    let safe_query: String = query_tail
        .iter()
        .copied()
        .filter(|b| b.is_ascii_graphic() && *b != b'#')
        .map(char::from)
        .collect();
    let list_uri = if safe_query.is_empty() {
        "/".to_owned()
    } else {
        format!("/?{safe_query}")
    };
    let list_dir_buckets_ok = if let Some(list_wire) =
        accept_head(Method::GET, &list_uri, "s3express-control.us-east-1.example.com")
        && let Ok(list_meta) = MetaView::of_with(&list_wire, TargetKind::Service, &NamePolicy::default())
    {
        let decoded = <dto::ListDirectoryBuckets as OperationCodec>::decode(&list_meta, RequestBody::None);
        if let Ok(ref parsed) = decoded
            && let Some(max) = parsed.max_directory_buckets
        {
            assert!((1..=1000).contains(&max), "max-directory-buckets out of 1..=1000 decoded: {max}");
        }
        let _ = <dto::ListDirectoryBuckets as OperationCodec>::encode(
            ListDirectoryBucketsOutput {
                continuation_token: Some(arn_tail),
                ..Default::default()
            },
            &list_meta,
            200,
        )
        .expect("encode ListDirectoryBuckets");
        decoded.is_ok()
    } else {
        false
    };

    // 5. Fuzz DeleteObjects XML decoding and enforce Size >= 0 invariant.
    let del_wire = accept_head(Method::POST, "/?delete", "alpha--usw2-az1--x-s3.s3express-usw2-az1.us-east-1.example.com")
        .expect("static DeleteObjects wire");
    let del_bucket = BucketName::materialize("alpha--usw2-az1--x-s3", &NamePolicy::default()).expect("valid bucket");
    let del_meta = MetaView::addressed_with(&del_wire, TargetKind::Bucket, Some(del_bucket), &NamePolicy::default())
        .expect("DeleteObjects meta")
        .with_integrity_optional();
    let del_body = Bytes::copy_from_slice(xml_body);
    let del_decoded = <dto::DeleteObjects as OperationCodec>::decode(&del_meta, RequestBody::Buffered(del_body));
    if let Ok(ref parsed) = del_decoded {
        for obj in &parsed.delete.objects {
            if let Some(size) = obj.size {
                assert!(size >= 0, "DeleteObjects decoded negative Size {size}");
            }
        }
    }

    XmlCheckOutcome {
        create_bucket_ok: create_tree.is_ok(),
        delete_objects_ok: del_decoded.is_ok(),
        list_dir_buckets_ok,
    }
}
