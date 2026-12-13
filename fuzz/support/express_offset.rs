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

//! The `express_offset` property (FUZZ-02): S3 Express append offset and conditional size/mtime
//! integer boundary parsing across `PutObject`, `DeleteObject`, `DeleteObjects`, and
//! `CompleteMultipartUpload`.
//!
//! Responsible for: fuzzing `x-amz-write-offset-bytes`, `x-amz-if-match-size`,
//! `x-amz-if-match-last-modified-time`, `x-amz-mp-object-size`, and `DeleteObjects` `<Size>` /
//! `<LastModifiedTime>` with arbitrary strings, negative integers, overflow boundaries, whitespace,
//! and valid round-trip values, proving non-negative invariants and zero panics.
//! NOT responsible for: libFuzzer entry points (`fuzz/fuzz_targets/express_offset.rs`), host
//! resolution (`fuzz/support/express_host.rs`), or storage append state machines.
//! Upstream: libFuzzer bytes, committed seeds under `fuzz/seeds/express_offset/`, or the stable
//! replay suite. Downstream: `fuzz/fuzz_targets/express_offset.rs` and `express_fuzz_replay.rs`.

#![allow(dead_code, unreachable_pub)]

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri, header::HOST};
use rustfs_gateway::{ByteStream, Limits, MetaView, NamePolicy, TargetKind, WireRequest};
use rustfs_gateway_core::codec::{OperationCodec, RequestBody};
use rustfs_gateway_types::BucketName;
use rustfs_gateway_types::dto;

/// Summary returned by [`check`] for seed replay assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffsetCheckOutcome {
    /// Decoded `PutObject.write_offset_bytes`, if `PutObject` decode succeeded.
    pub put_offset: Option<Option<i64>>,
    /// Decoded `DeleteObject.if_match_size`, if `DeleteObject` decode succeeded.
    pub delete_size: Option<Option<i64>>,
    /// Decoded `CompleteMultipartUpload.mpu_object_size`, if decode succeeded.
    pub mpu_size: Option<Option<i64>>,
    /// First decoded `DeleteObjects` entry size, if decode succeeded.
    pub batch_delete_size: Option<Option<i64>>,
}

fn take_str(input: &mut &[u8], max_len: usize) -> String {
    let Some((&len, rest)) = input.split_first() else {
        return String::new();
    };
    let n = usize::from(len).min(max_len).min(rest.len());
    let (head, tail) = rest.split_at(n);
    *input = tail;
    String::from_utf8_lossy(head).into_owned()
}

fn express_bucket() -> BucketName {
    BucketName::materialize("alpha--usw2-az1--x-s3", &NamePolicy::default()).expect("valid directory bucket")
}

/// Runs the `express_offset` property over arbitrary bytes.
pub fn check(input: &[u8]) -> OffsetCheckOutcome {
    let mut rest = input;
    let flags = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();

    let offset_raw = take_str(&mut rest, 64);
    let mtime_raw = take_str(&mut rest, 64);
    let etag_raw = take_str(&mut rest, 64);

    let policy = NamePolicy::default();
    let bucket = express_bucket();
    let host = "alpha--usw2-az1--x-s3.s3express-usw2-az1.us-east-1.example.com";

    // 1. PutObject with x-amz-write-offset-bytes.
    let put_offset = {
        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri(Uri::from_static("/append.bin"))
            .header(HOST, host)
            .header(HeaderName::from_static("content-length"), HeaderValue::from_static("0"));
        if let Ok(val) = HeaderValue::from_str(&offset_raw) {
            builder = builder.header(HeaderName::from_static("x-amz-write-offset-bytes"), val);
        }
        if flags & 1 != 0
            && let Ok(val) = HeaderValue::from_str(&etag_raw)
        {
            builder = builder.header(HeaderName::from_static("if-match"), val);
        }
        if let Ok(req) = builder.body(())
            && let Ok(wire) = WireRequest::accept(req, &Limits::default())
            && let Ok(meta) = MetaView::addressed_with(&wire, TargetKind::Object, Some(bucket.clone()), &policy)
        {
            match <dto::PutObject as OperationCodec>::decode(&meta, RequestBody::Stream(ByteStream::from_bytes(Bytes::new()))) {
                Ok(decoded) => {
                    if let Some(off) = decoded.write_offset_bytes {
                        assert!(off >= 0, "PutObject decoded negative write_offset_bytes: {off}");
                    }
                    Some(decoded.write_offset_bytes)
                }
                Err(_) => None,
            }
        } else {
            None
        }
    };

    // 2. DeleteObject with x-amz-if-match-size and x-amz-if-match-last-modified-time.
    let delete_size = {
        let mut builder = Request::builder()
            .method(Method::DELETE)
            .uri(Uri::from_static("/target.bin"))
            .header(HOST, host);
        if let Ok(val) = HeaderValue::from_str(&offset_raw) {
            builder = builder.header(HeaderName::from_static("x-amz-if-match-size"), val);
        }
        if flags & 2 != 0
            && let Ok(val) = HeaderValue::from_str(&mtime_raw)
        {
            builder = builder.header(HeaderName::from_static("x-amz-if-match-last-modified-time"), val);
        }
        if let Ok(req) = builder.body(())
            && let Ok(wire) = WireRequest::accept(req, &Limits::default())
            && let Ok(meta) = MetaView::addressed_with(&wire, TargetKind::Object, Some(bucket.clone()), &policy)
        {
            match <dto::DeleteObject as OperationCodec>::decode(&meta, RequestBody::None) {
                Ok(decoded) => {
                    if let Some(size) = decoded.if_match_size {
                        assert!(size >= 0, "DeleteObject decoded negative if_match_size: {size}");
                    }
                    Some(decoded.if_match_size)
                }
                Err(_) => None,
            }
        } else {
            None
        }
    };

    // 3. CompleteMultipartUpload with x-amz-mp-object-size.
    let mpu_size = {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(Uri::from_static("/mpu.bin?uploadId=upload-1"))
            .header(HOST, host);
        if let Ok(val) = HeaderValue::from_str(&offset_raw) {
            builder = builder.header(HeaderName::from_static("x-amz-mp-object-size"), val);
        }
        if let Ok(req) = builder.body(())
            && let Ok(wire) = WireRequest::accept(req, &Limits::default())
            && let Ok(meta) = MetaView::addressed_with(&wire, TargetKind::Object, Some(bucket.clone()), &policy)
        {
            let body = Bytes::from_static(
                b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>\"abc\"</ETag></Part></CompleteMultipartUpload>",
            );
            match <dto::CompleteMultipartUpload as OperationCodec>::decode(&meta, RequestBody::Buffered(body)) {
                Ok(decoded) => {
                    if let Some(size) = decoded.mpu_object_size {
                        assert!(size >= 0, "CompleteMultipartUpload decoded negative mpu_object_size: {size}");
                    }
                    Some(decoded.mpu_object_size)
                }
                Err(_) => None,
            }
        } else {
            None
        }
    };

    // 4. DeleteObjects XML with <Size> and <LastModifiedTime>.
    let batch_delete_size = {
        let req = Request::builder()
            .method(Method::POST)
            .uri(Uri::from_static("/?delete"))
            .header(HOST, host)
            .body(())
            .expect("static DeleteObjects request");
        let wire = WireRequest::accept(req, &Limits::default()).expect("accept DeleteObjects");
        let meta = MetaView::addressed_with(&wire, TargetKind::Bucket, Some(bucket), &policy)
            .expect("meta")
            .with_integrity_optional();
        let mtime_elem = if flags & 4 != 0 {
            format!("<LastModifiedTime>{mtime_raw}</LastModifiedTime>")
        } else {
            String::new()
        };
        let xml = format!("<Delete><Object><Key>k</Key><Size>{offset_raw}</Size>{mtime_elem}</Object></Delete>");
        match <dto::DeleteObjects as OperationCodec>::decode(&meta, RequestBody::Buffered(Bytes::from(xml))) {
            Ok(decoded) => {
                for obj in &decoded.delete.objects {
                    if let Some(size) = obj.size {
                        assert!(size >= 0, "DeleteObjects decoded negative Size: {size}");
                    }
                }
                Some(decoded.delete.objects.first().and_then(|o| o.size))
            }
            Err(_) => None,
        }
    };

    // 5. Canonical non-negative integer round-trip check across clean headers.
    if let Ok(parsed) = offset_raw.parse::<i64>()
        && parsed >= 0
        && offset_raw == parsed.to_string()
    {
        if flags & 1 == 0 {
            assert_eq!(put_offset, Some(Some(parsed)), "PutObject must round-trip non-negative offset {parsed}");
        }
        assert_eq!(
            mpu_size,
            Some(Some(parsed)),
            "CompleteMultipartUpload must round-trip non-negative size {parsed}"
        );
    }

    OffsetCheckOutcome {
        put_offset,
        delete_size,
        mpu_size,
        batch_delete_size,
    }
}
