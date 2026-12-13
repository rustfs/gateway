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

//! The `express_rename` property (FUZZ-02): `RenameObject` wire decoding, single-pass
//! `x-amz-rename-source` normalization, derived-resource sealing, source/destination conditionals,
//! and client token boundaries.
//!
//! Responsible for: fuzzing `dto::RenameObject::decode`, [`RenameSource::parse_under`],
//! `RenameObject::derive_resources_under`, and `RenameObject::seal_derived_input` across arbitrary
//! percent-escapes, `%252F` double-encoding probes, traversal segments, trailing slashes, NULs,
//! conditional headers, and client tokens.
//! NOT responsible for: libFuzzer entry points (`fuzz/fuzz_targets/express_rename.rs`), host
//! routing (`fuzz/support/express_host.rs`), or storage rename execution.
//! Upstream: libFuzzer bytes, committed seeds under `fuzz/seeds/express_rename/`, or the stable
//! replay suite. Downstream: `fuzz/fuzz_targets/express_rename.rs` and `express_fuzz_replay.rs`.

#![allow(dead_code, unreachable_pub)]

use std::sync::Arc;

use http::{HeaderName, HeaderValue, Method, Request, Uri, header::HOST};
use rustfs_gateway::{LegacyRustfsNameValidator, Limits, MetaView, NamePolicy, SlashPolicy, TargetKind, WireRequest};
use rustfs_gateway_core::codec::{OperationCodec, RequestBody};
use rustfs_gateway_core::ops::rename_object::RenameSource;
use rustfs_gateway_core::{DerivedResourceSet, Operation, ResourceRef};
use rustfs_gateway_types::BucketName;
use rustfs_gateway_types::dto;

/// Summary returned by [`check`] for seed replay assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameCheckOutcome {
    /// Whether `RenameSource::parse` accepted the fuzzed source header.
    pub source_accepted: bool,
    /// Whether `RenameObject::decode` accepted the full HTTP request.
    pub codec_accepted: bool,
    /// Whether `derive_resources_under` succeeded after codec decode.
    pub derived_accepted: bool,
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

/// Runs the `express_rename` property over arbitrary bytes.
pub fn check(input: &[u8]) -> RenameCheckOutcome {
    let mut rest = input;
    let flags = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();

    let raw_source = take_str(&mut rest, 256);
    let raw_dst = take_str(&mut rest, 128);
    let raw_client_token = take_str(&mut rest, 96);
    let raw_if_match = take_str(&mut rest, 64);
    let raw_src_if_match = take_str(&mut rest, 64);

    let default_policy = NamePolicy::default();
    let legacy_policy = NamePolicy::new(SlashPolicy::default(), Arc::new(LegacyRustfsNameValidator));
    let bucket = BucketName::materialize("alpha--usw2-az1--x-s3", &default_policy).expect("valid directory bucket");

    // 1. Direct RenameSource parsing under both AWS and Legacy RustFS naming policies.
    let parsed_default = RenameSource::parse_under(&bucket, &raw_source, &default_policy);
    let _ = RenameSource::parse_under(&bucket, &raw_source, &legacy_policy);

    // Prove single-pass decoding and residual encoded-separator defense:
    // 1. `%252F` leaves `%2F` after one pass and MUST be rejected (no double decode into `/`).
    // 2. `%2520` decodes once to literal `%20` and MUST NOT be decoded a second time into `' '`.
    let safe_prefix: String = raw_source
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(32)
        .collect();
    let encoded_sep_probe = format!("{safe_prefix}a%252Fb");
    assert!(
        RenameSource::parse(&bucket, &encoded_sep_probe).is_err(),
        "residual encoded path separator %252F must be refused"
    );
    let probe_source = format!("{safe_prefix}a%2520b");
    let probe_parsed = RenameSource::parse(&bucket, &probe_source).expect("valid %2520 key must parse");
    let mut probe_input = dto::RenameObjectInput {
        bucket: bucket.clone(),
        key: rustfs_gateway_types::ObjectKey::materialize("dst.txt", &default_policy).expect("valid key"),
        rename_source: probe_source.clone(),
        ..Default::default()
    };
    let derived = <dto::RenameObject as Operation>::derive_resources_under(&probe_input, &default_policy)
        .expect("probe resource derivation");
    let mut visited = Vec::new();
    derived.visit(&mut |r: ResourceRef<'_>| {
        if let Some(key) = r.key() {
            visited.push(key.as_str().to_owned());
        }
    });
    assert_eq!(visited.len(), 1);
    assert!(
        visited[0].contains("%20"),
        "single-pass decode must preserve literal %20 from %2520, got {:?}",
        visited[0]
    );
    assert!(
        !visited[0].contains(' '),
        "single-pass decode must NOT double-decode %2520 into space, got {:?}",
        visited[0]
    );
    <dto::RenameObject as Operation>::seal_derived_input(&mut probe_input);
    assert!(probe_input.rename_source.is_empty(), "seal_derived_input must erase raw rename_source");
    let _ = probe_parsed;

    // 2. Full RenameObject HTTP wire decode + resource derivation + sealing.
    let dst_segment: String = raw_dst
        .bytes()
        .filter(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#'))
        .map(char::from)
        .collect();
    let uri_str = if dst_segment.is_empty() {
        "/dst.txt?renameObject".to_owned()
    } else if dst_segment.starts_with('/') {
        format!("{dst_segment}?renameObject")
    } else {
        format!("/{dst_segment}?renameObject")
    };

    let mut codec_accepted = false;
    let mut derived_accepted = false;

    if let Ok(uri) = Uri::try_from(uri_str.as_str()) {
        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri(uri)
            .header(HOST, "alpha--usw2-az1--x-s3.s3express-usw2-az1.us-east-1.example.com");

        if let Ok(src_val) = HeaderValue::from_str(&raw_source) {
            builder = builder.header(HeaderName::from_static("x-amz-rename-source"), src_val);
        }
        if flags & 1 != 0
            && let Ok(tok_val) = HeaderValue::from_str(&raw_client_token)
        {
            builder = builder.header(HeaderName::from_static("x-amz-client-token"), tok_val);
        }
        if flags & 2 != 0
            && let Ok(v) = HeaderValue::from_str(&raw_if_match)
        {
            builder = builder.header(HeaderName::from_static("if-match"), v);
        }
        if flags & 4 != 0
            && let Ok(v) = HeaderValue::from_str(&raw_if_match)
        {
            builder = builder.header(HeaderName::from_static("if-none-match"), v);
        }
        if flags & 8 != 0
            && let Ok(v) = HeaderValue::from_str(&raw_src_if_match)
        {
            builder = builder.header(HeaderName::from_static("x-amz-rename-source-if-match"), v);
        }
        if flags & 16 != 0
            && let Ok(v) = HeaderValue::from_str(&raw_src_if_match)
        {
            builder = builder.header(HeaderName::from_static("x-amz-rename-source-if-none-match"), v);
        }

        if let Ok(req) = builder.body(())
            && let Ok(wire) = WireRequest::accept(req, &Limits::default())
            && let Ok(meta) = MetaView::addressed_with(&wire, TargetKind::Object, Some(bucket.clone()), &default_policy)
            && let Ok(mut decoded) = <dto::RenameObject as OperationCodec>::decode(&meta, RequestBody::None)
        {
            codec_accepted = true;
            if let Ok(resources) = <dto::RenameObject as Operation>::derive_resources_under(&decoded, &default_policy) {
                derived_accepted = true;
                resources.visit(&mut |resource| {
                    if let Some(key) = resource.key() {
                        assert!(!key.as_str().is_empty() && key.as_str().len() <= 1024);
                        assert!(!key.as_str().contains('\0'), "decoded rename source key must not contain NUL");
                    }
                });
                <dto::RenameObject as Operation>::seal_derived_input(&mut decoded);
                assert!(decoded.rename_source.is_empty());
            }
        }
    }

    RenameCheckOutcome {
        source_accepted: parsed_default.is_ok(),
        codec_accepted,
        derived_accepted,
    }
}
