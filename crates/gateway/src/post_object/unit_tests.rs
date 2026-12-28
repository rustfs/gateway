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

//! Unit tests for the bounded POST file adapter.
//!
//! Responsible for: anonymous file-body streaming, the deployment ceiling and truncated form closes.
//! NOT responsible for: policy errors (`post_object::streaming_tests`) or transport framing.
//! Upstream: `crate::post_object`. Downstream: nothing.

use super::*;
use http_body_util::{BodyExt, Full};

const BOUNDARY: &str = "----RustFSPostUnit";

fn form(file: &str) -> Bytes {
    Bytes::from(format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nuploads/report.txt\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.txt\"\r\n\r\n\
         {file}\r\n--{BOUNDARY}--\r\n"
    ))
}

fn truncated_form(file: &str) -> Bytes {
    Bytes::from(format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\nuploads/report.txt\r\n\
         --{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.txt\"\r\n\r\n\
         {file}"
    ))
}

async fn resolved(body: Bytes, limits: FormLimits) -> Result<ResolvedPostObject<Full<Bytes>>, String> {
    let prelude = PostObjectPrelude::read(
        Some(Full::new(body)),
        &format!("multipart/form-data; boundary={BOUNDARY}"),
        limits,
        BodyTimeouts::S3,
    )
    .await
    .map_err(|_| "fixture form prelude must parse".to_owned())?;
    let bucket = BucketName::new("example-bucket").map_err(|_| "fixture bucket must be valid".to_owned())?;
    prelude
        .resolve(bucket, &NamePolicy::default(), RequestNow::from_unix_seconds(0))
        .map_err(|_| "fixture anonymous form must resolve".to_owned())
}

fn file_body(resolved: ResolvedPostObject<Full<Bytes>>) -> PostFileBody<Full<Bytes>> {
    PostFileBody {
        frames: resolved.frames,
        first: resolved.first_file_bytes,
        initial: true,
        answer_policy_errors: resolved.legacy_grammar || resolved.rustfs_fields,
        legacy_empty_file: resolved.legacy_grammar,
        file: resolved.file,
        policy: resolved.policy,
        bucket: resolved.bucket.as_str().to_owned(),
        key: resolved.key.as_str().to_owned(),
        ended: false,
        pending: VecDeque::new(),
    }
}

#[tokio::test]
async fn an_anonymous_file_adapter_reaches_its_closing_boundary() -> Result<(), String> {
    let bytes = file_body(resolved(form("hello"), FormLimits::default()).await?)
        .collect()
        .await
        .map_err(|error| error.to_string())?
        .to_bytes();
    assert_eq!(bytes, Bytes::from_static(b"hello"));
    Ok(())
}

#[tokio::test]
async fn an_anonymous_file_stops_at_the_deployment_ceiling() -> Result<(), String> {
    let result = file_body(resolved(form("hello"), FormLimits::default().with_max_file_bytes(4)).await?)
        .collect()
        .await;
    assert!(result.is_err(), "five bytes exceed the four-byte ceiling");
    let Err(error) = result else {
        return Ok(());
    };
    assert_eq!(error.to_string(), "the POST file exceeded its policy ceiling");
    Ok(())
}

#[test]
fn an_anonymous_form_names_the_deployment_ceiling_before_file_reading() {
    let limits = FormLimits::default().with_max_file_bytes(4);
    assert_eq!(AcceptedPolicy::Anonymous.read_ceiling(limits), 4);
}

#[tokio::test]
async fn a_truncated_file_never_becomes_a_successful_eof() -> Result<(), String> {
    let result = file_body(resolved(truncated_form("hello"), FormLimits::default()).await?)
        .collect()
        .await;
    assert!(result.is_err(), "the closing boundary is required");
    let Err(error) = result else {
        return Ok(());
    };
    assert_eq!(error.to_string(), "the POST form ended before its closing boundary");
    Ok(())
}
