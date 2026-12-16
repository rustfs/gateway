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

//! S3 Express One Zone reference handlers and helpers for the conformance fixture backend.
//!
//! Responsible for: implementing `CreateSession`, `ListDirectoryBuckets`, and `RenameObject` on
//! [`Stub`], plus S3 Express protocol extensions on `CreateBucket` (`BucketArn`), `HeadBucket`
//! (`BucketArn`, `BucketLocationName`, `BucketLocationType`, `AccessPointAlias`), `PutObject`
//! (`WriteOffsetBytes` append), `DeleteObject` (`IfMatchSize`, `IfMatchLastModifiedTime`), and
//! `DeleteObjects` (per-object `Size`, `LastModifiedTime`, `ETag`).
//! NOT responsible for: general-purpose bucket/object handlers (`super`), signature verification,
//! or host routing (`rustfs_gateway`).
//! Upstream: `super::Stub` and `super::Fixture`. Downstream: `crate::inprocess`.

use rustfs_gateway::dto;
use rustfs_gateway::{
    BucketName, ETag, ErrorCode, ExpressEndpointKind, Handler, HandlerContext, HandlerError, HandlerResult,
    PRECONDITION_FAILED_MESSAGE, Req, RequestContextView, Resp, Timestamp, is_valid_directory_bucket_name,
    parse_directory_access_point_az, parse_directory_bucket_az,
};

use super::{StoredObject, Stub, no_such_key, require_bucket};

const EXPRESS_ACCOUNT_ID: &str = "123456789012";
const EXPRESS_SESSION_TTL_SECS: i64 = 300;
const EXPRESS_SESSION_TOKEN: &str = "FQoGZXIvYXdzEExpressSessionTokenForConformance";

/// Builds the S3 Express directory-bucket ARN when `name` is a valid directory bucket name.
pub(super) fn express_bucket_arn(name: &str, region: &str) -> Option<String> {
    is_valid_directory_bucket_name(name).then(|| format!("arn:aws:s3express:{region}:{EXPRESS_ACCOUNT_ID}:bucket/{name}"))
}

/// Populates S3 Express headers on `HeadBucketOutput` when the bucket or endpoint is S3 Express.
pub(super) fn populate_express_head_bucket(
    output: &mut dto::HeadBucketOutput,
    name: &str,
    region: &str,
    context: &RequestContextView,
) {
    let endpoint = context.express_endpoint();
    let is_ap = matches!(endpoint, Some(ExpressEndpointKind::AccessPoint { .. }));
    let az = match endpoint {
        Some(ExpressEndpointKind::ZonalData { zone_id } | ExpressEndpointKind::AccessPoint { zone_id, .. }) => {
            Some(zone_id.as_str())
        }
        _ => parse_directory_bucket_az(name).or_else(|| parse_directory_access_point_az(name)),
    };
    if let Some(az) = az {
        output.bucket_location_name = Some(az.to_owned());
        output.bucket_location_type = Some(dto::BucketLocationType::custom("AvailabilityZone".to_owned()));
        output.bucket_arn = Some(format!("arn:aws:s3express:{region}:{EXPRESS_ACCOUNT_ID}:bucket/{name}"));
        output.access_point_alias = Some(is_ap);
    }
}

/// Applies S3 Express `x-amz-write-offset-bytes` append semantics for `PutObject`.
pub(super) fn apply_write_offset(
    existing: Option<&StoredObject>,
    write_offset: Option<i64>,
    bytes: Vec<u8>,
) -> Result<Vec<u8>, HandlerError> {
    let Some(offset) = write_offset else {
        return Ok(bytes);
    };
    match existing {
        None => {
            if offset != 0 {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_WRITE_OFFSET,
                    "The write offset value that you specified does not match the current object size.",
                ));
            }
            Ok(bytes)
        }
        Some(obj) => {
            let current_len =
                i64::try_from(obj.body.len()).map_err(|_| HandlerError::internal_error("stored object length exceeded i64"))?;
            if offset != current_len {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_WRITE_OFFSET,
                    "The write offset value that you specified does not match the current object size.",
                ));
            }
            let mut combined = Vec::with_capacity(obj.body.len().saturating_add(bytes.len()));
            combined.extend_from_slice(&obj.body);
            combined.extend_from_slice(&bytes);
            Ok(combined)
        }
    }
}

fn typed_etag_matches(tag: &ETag, stored_etag: &str) -> bool {
    tag.is_any() || tag.opaque_tag().trim_matches('"') == stored_etag.trim_matches('"')
}

/// Evaluates S3 Express conditional delete headers (`If-Match`, `x-amz-if-match-size`,
/// `x-amz-if-match-last-modified-time`) on `DeleteObject`.
pub(super) fn check_delete_conditions(
    existing: Option<&StoredObject>,
    input: &dto::DeleteObjectInput,
) -> Result<(), HandlerError> {
    let has_etag = input.if_match.is_some();
    let has_size = input.if_match_size.is_some();
    let has_mtime = input.if_match_last_modified_time.is_some();
    if !has_etag && !has_size && !has_mtime {
        return Ok(());
    }
    let Some(obj) = existing else {
        // S3 Express returns 204 when the object does not exist and only size/mtime conditions
        // were specified, and 404 when If-Match fails on a missing object.
        if has_etag {
            return Err(no_such_key(input.key.as_str()));
        }
        return Ok(());
    };
    if let Some(cond_etag) = input.if_match.as_deref()
        && cond_etag.trim() != "*"
        && cond_etag.trim().trim_matches('"') != obj.etag.trim_matches('"')
    {
        return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE));
    }
    if let Some(expected_size) = input.if_match_size {
        let actual_size =
            i64::try_from(obj.body.len()).map_err(|_| HandlerError::internal_error("stored object length exceeded i64"))?;
        if actual_size != expected_size {
            return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE));
        }
    }
    if let Some(expected_mtime) = input.if_match_last_modified_time
        && obj.last_modified != expected_mtime.secs()
    {
        return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE));
    }
    Ok(())
}

/// Executes `DeleteObjects` with per-entry S3 Express conditional checks (`Size`, `LastModifiedTime`,
/// `ETag`) alongside the existing versioned / object-lock refusal contract.
pub(super) fn delete_objects_with_conditions<'a>(
    stub: &Stub,
    bucket: &BucketName,
    quiet: bool,
    objects: impl IntoIterator<Item = &'a dto::ObjectIdentifier>,
) -> HandlerResult<dto::DeleteObjects> {
    let mut fixture = stub.borrow()?;
    require_bucket(&fixture, bucket)?;
    let mut deleted = Vec::new();
    let mut errors = Vec::new();
    let locked = fixture.has_object_lock(bucket.as_str());
    for entry in objects {
        let Some(key) = entry.key.object_key() else {
            errors.push(dto::Error {
                key: dto::DeleteKeyEcho::new(entry.key.as_str()).ok(),
                code: Some("InvalidArgument".to_owned()),
                message: Some("Invalid object key.".to_owned()),
                ..dto::Error::default()
            });
            continue;
        };
        if let Some(version) = entry.version_id.as_deref() {
            let (code, message) = if locked {
                ("AccessDenied", "Access Denied")
            } else {
                ("NoSuchVersion", "The specified version does not exist.")
            };
            errors.push(dto::Error {
                key: Some(
                    dto::DeleteKeyEcho::new(key.as_str()).map_err(|_| HandlerError::internal_error("invalid XML key echo"))?,
                ),
                version_id: Some(version.to_owned()),
                code: Some(code.to_owned()),
                message: Some(message.to_owned()),
            });
            continue;
        }
        let has_conditions = entry.e_tag.is_some() || entry.size.is_some() || entry.last_modified_time.is_some();
        if has_conditions {
            let existing = fixture.object(bucket.as_str(), key.as_str());
            let mut failed = false;
            if let Some(obj) = existing {
                if let Some(expected_etag) = entry.e_tag.as_ref() {
                    let matched = match expected_etag.etag() {
                        Some(tag) => typed_etag_matches(tag, &obj.etag),
                        None => false,
                    };
                    if !matched {
                        failed = true;
                    }
                }
                if let Some(expected_size) = entry.size
                    && i64::try_from(obj.body.len()).ok() != Some(expected_size)
                {
                    failed = true;
                }
                if let Some(expected_mtime) = entry.last_modified_time
                    && obj.last_modified != expected_mtime.secs()
                {
                    failed = true;
                }
            } else if entry.e_tag.is_some() {
                failed = true;
            }
            if failed {
                errors.push(dto::Error {
                    key: Some(
                        dto::DeleteKeyEcho::new(key.as_str())
                            .map_err(|_| HandlerError::internal_error("invalid XML key echo"))?,
                    ),
                    code: Some("PreconditionFailed".to_owned()),
                    message: Some(PRECONDITION_FAILED_MESSAGE.to_owned()),
                    ..dto::Error::default()
                });
                continue;
            }
        }
        fixture.remove_object(bucket.as_str(), key.as_str());
        if !quiet {
            deleted.push(dto::DeletedObject {
                key: Some(key.clone()),
                ..dto::DeletedObject::default()
            });
        }
    }
    Ok(Resp::new(dto::DeleteObjectsOutput {
        deleted,
        errors,
        ..dto::DeleteObjectsOutput::default()
    }))
}

impl Stub {
    fn create_session(&self, input: &dto::CreateSessionInput) -> HandlerResult<dto::CreateSession> {
        let fixture = self.borrow()?;
        require_bucket(&fixture, &input.bucket)?;
        Ok(Resp::new(dto::CreateSessionOutput {
            credentials: dto::SessionCredentials {
                access_key_id: crate::inprocess::LIVE_SESSION_ACCESS_KEY.to_owned(),
                secret_access_key: String::from_utf8_lossy(crate::inprocess::VALID_SECRET).into_owned(),
                session_token: EXPRESS_SESSION_TOKEN.to_owned(),
                expiration: Timestamp::from_secs(fixture.now.saturating_add(EXPRESS_SESSION_TTL_SECS)),
            },
            server_side_encryption: Some(dto::ServerSideEncryption::AES256),
            ..dto::CreateSessionOutput::default()
        }))
    }

    fn list_directory_buckets(&self, input: &dto::ListDirectoryBucketsInput) -> HandlerResult<dto::ListDirectoryBuckets> {
        let fixture = self.borrow()?;
        let all: Vec<String> = fixture
            .buckets
            .keys()
            .filter(|name| is_valid_directory_bucket_name(name))
            .cloned()
            .collect();
        let start = match input.continuation_token.as_deref() {
            None => 0usize,
            Some(tok) => tok
                .parse::<usize>()
                .map_err(|_| HandlerError::new(ErrorCode::INVALID_ARGUMENT, "Invalid continuation token."))?,
        };
        let limit = usize::try_from(input.max_directory_buckets.unwrap_or(1000)).unwrap_or(1000);
        let slice_end = start.saturating_add(limit).min(all.len());
        let mut buckets = Vec::new();
        for name in all.get(start..slice_end).unwrap_or(&[]) {
            buckets.push(dto::Bucket {
                name: BucketName::new(name.clone())
                    .map_err(|_| HandlerError::internal_error("invalid directory bucket name in fixture"))?,
                creation_date: Timestamp::from_secs(fixture.now),
                bucket_region: Some(fixture.home_region.clone()),
                ..dto::Bucket::default()
            });
        }
        let next = (slice_end < all.len()).then(|| slice_end.to_string());
        Ok(Resp::new(dto::ListDirectoryBucketsOutput {
            buckets: Some(buckets),
            continuation_token: next,
        }))
    }

    fn rename_object(&self, request: &Req<dto::RenameObject>) -> HandlerResult<dto::RenameObject> {
        let input = request.input();
        let resolved_source = request
            .resources()
            .source()
            .resolve(request.read_proof())
            .ok_or_else(|| HandlerError::internal_error("the rename source authorization proof did not match"))?;
        let src_key = resolved_source.key().as_str();
        let dst_key = input.key.as_str();
        if src_key.ends_with('/') || dst_key.ends_with('/') {
            return Err(HandlerError::new(
                ErrorCode::INVALID_REQUEST,
                "Directory rename with a trailing slash is not supported.",
            ));
        }
        let mut fixture = self.borrow()?;
        require_bucket(&fixture, &input.bucket)?;
        let bucket = input.bucket.as_str();

        let source_obj = fixture.object(bucket, src_key).cloned().ok_or_else(|| no_such_key(src_key))?;
        let dest_obj = fixture.object(bucket, dst_key).cloned();

        // Destination preconditions.
        if let Some(if_none_match) = input.destination_if_none_match.as_ref()
            && let Some(dest) = dest_obj.as_ref()
            && typed_etag_matches(if_none_match, &dest.etag)
        {
            return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE));
        }
        if let Some(if_match) = input.destination_if_match.as_ref() {
            match dest_obj.as_ref() {
                Some(dest) if typed_etag_matches(if_match, &dest.etag) => {}
                _ => return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE)),
            }
        }
        // Source preconditions.
        if let Some(src_match) = input.source_if_match.as_ref()
            && !typed_etag_matches(src_match, &source_obj.etag)
        {
            return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE));
        }
        if let Some(src_none_match) = input.source_if_none_match.as_ref()
            && typed_etag_matches(src_none_match, &source_obj.etag)
        {
            return Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE));
        }

        if src_key != dst_key {
            fixture.put_object(bucket, dst_key, source_obj);
            fixture.remove_object(bucket, src_key);
        }
        Ok(Resp::new(dto::RenameObjectOutput::default()))
    }
}

impl Handler<dto::CreateSession> for Stub {
    fn call(
        &self,
        request: Req<dto::CreateSession>,
    ) -> impl core::future::Future<Output = HandlerResult<dto::CreateSession>> + Send {
        let outcome = self.create_session(request.input());
        async move { outcome }
    }

    fn call_with_context(
        &self,
        request: Req<dto::CreateSession>,
        _context: HandlerContext,
    ) -> impl core::future::Future<Output = HandlerResult<dto::CreateSession>> + Send {
        let outcome = self.create_session(request.input());
        async move { outcome }
    }
}

impl Handler<dto::ListDirectoryBuckets> for Stub {
    fn call(
        &self,
        request: Req<dto::ListDirectoryBuckets>,
    ) -> impl core::future::Future<Output = HandlerResult<dto::ListDirectoryBuckets>> + Send {
        let outcome = self.list_directory_buckets(request.input());
        async move { outcome }
    }

    fn call_with_context(
        &self,
        request: Req<dto::ListDirectoryBuckets>,
        _context: HandlerContext,
    ) -> impl core::future::Future<Output = HandlerResult<dto::ListDirectoryBuckets>> + Send {
        let outcome = self.list_directory_buckets(request.input());
        async move { outcome }
    }
}

impl Handler<dto::RenameObject> for Stub {
    fn call(
        &self,
        request: Req<dto::RenameObject>,
    ) -> impl core::future::Future<Output = HandlerResult<dto::RenameObject>> + Send {
        let outcome = self.rename_object(&request);
        async move { outcome }
    }

    fn call_with_context(
        &self,
        request: Req<dto::RenameObject>,
        _context: HandlerContext,
    ) -> impl core::future::Future<Output = HandlerResult<dto::RenameObject>> + Send {
        let outcome = self.rename_object(&request);
        async move { outcome }
    }
}
