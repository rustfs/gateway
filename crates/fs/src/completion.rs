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

//! `CompleteMultipartUpload`: an upload's parts judged against the completion's list, assembled,
//! and published as one object.
//!
//! Responsible for: the first completion of an upload — its checksum negotiation, the part list
//! (order, entity tags, sizes, checksums), the composite entity tag, the write conditions, and the
//! publication that retires the upload — and handing a completion whose upload is gone to the
//! replay.
//! NOT responsible for: replaying a retried completion (`super::completion_replay`), upload records
//! and checksum rules (`super::uploads`), or version publication (`super::versioning`).
//! Upstream: the registry's `CompleteMultipartUpload` route. Downstream: `super::uploads`,
//! `super::completion_replay`, and the publication in `super::versioning`.

use std::io;

use md5::{Digest as _, Md5};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rustfs_gateway::dto::{CompleteMultipartUpload, CompleteMultipartUploadInput, CompleteMultipartUploadOutput};
use rustfs_gateway::{ETag, ErrorCode, Handler, HandlerError, HandlerResult, Req, Resp, Timestamp};

use super::{
    FsBackend, MIN_MULTIPART_PART_BYTES, completion_replay, conditions, etag, no_such_upload, storage_error, tagging, uploads,
};

/// Encode the decoded key once, preserving every slash in the object path.
pub(super) fn object_location(bucket: &str, key: &str) -> String {
    const ESCAPE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~')
        .remove(b'/');
    format!("/{bucket}/{}", utf8_percent_encode(key, ESCAPE))
}

pub(super) fn validate_checksum_headers(
    input: &CompleteMultipartUploadInput,
    selection: Option<uploads::UploadChecksum>,
) -> Result<(), HandlerError> {
    if let Some(checksum) = selection {
        checksum.validate_completion_type(input.checksum_type.as_ref())
    } else if input.checksum_type.is_some() || input.checksum_spec.is_some() {
        Err(HandlerError::new(
            ErrorCode::INVALID_REQUEST,
            "the completion names a checksum without checksum negotiation",
        ))
    } else {
        Ok(())
    }
}

// https://docs.aws.amazon.com/AmazonS3/latest/API/API_CompleteMultipartUpload.html
// The declared size covers only the selected parts, including an empty final part.
pub(super) fn validate_size(expected: Option<i64>, actual: usize) -> Result<(), HandlerError> {
    if expected.is_some_and(|size| usize::try_from(size) != Ok(actual)) {
        return Err(HandlerError::new(
            ErrorCode::INVALID_REQUEST,
            "the assembled object size differs from x-amz-mp-object-size",
        ));
    }
    Ok(())
}

impl Handler<CompleteMultipartUpload> for FsBackend {
    async fn call(&self, request: Req<CompleteMultipartUpload>) -> HandlerResult<CompleteMultipartUpload> {
        let input = request.into_input();
        self.require_bucket(input.bucket.as_str()).await?;
        let input = self.normalized_completion(input)?;
        let (upload_id, record) = match self.resolve_upload(&input.upload_id, &input.bucket, &input.key) {
            Ok(found) => found,
            Err(missing) => return self.replay_completion(&input, missing).await,
        };
        validate_checksum_headers(&input, record.checksum)?;
        let completed = &input.multipart_upload.parts;
        if completed.is_empty() {
            return Err(HandlerError::new(ErrorCode::INVALID_PART, "the completion names no uploaded part"));
        }
        let mut requested = Vec::with_capacity(completed.len());
        let mut previous = 0;
        for part in completed {
            let number = part.part_number;
            uploads::validate_completion_part_number(record.checksum, previous, number)?;
            previous = number;
            let checksum = uploads::UploadChecksum::completed_part(record.checksum, part)?;
            let entity_tag = part
                .e_tag
                .clone()
                .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_PART, "a completed part has no entity tag"))?;
            requested.push((number, entity_tag, checksum));
        }

        let upload = self.upload_path(input.bucket.as_str(), &upload_id);
        let mut completed_bytes = Vec::new();
        let mut part_digests = Vec::with_capacity(requested.len());
        let mut part_lengths = Vec::with_capacity(requested.len());
        let mut part_metadata = Vec::with_capacity(requested.len());
        let mut part_checksums = Vec::with_capacity(requested.len());
        let final_part = requested.len().saturating_sub(1);
        for (index, (number, expected, expected_checksum)) in requested.iter().enumerate() {
            let path = Self::part_path(&upload, *number);
            let metadata = tokio::fs::symlink_metadata(&path).await.map_err(|error| match error.kind() {
                io::ErrorKind::NotFound => HandlerError::new(ErrorCode::INVALID_PART, "a completed part was not uploaded"),
                _ => storage_error(),
            })?;
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_REQUEST,
                    "the multipart part path is not a safe regular file",
                ));
            }
            let bytes = tokio::fs::read(path).await.map_err(|_| storage_error())?;
            if index != final_part && bytes.len() < MIN_MULTIPART_PART_BYTES {
                return Err(HandlerError::new(
                    ErrorCode::ENTITY_TOO_SMALL,
                    "the proposed multipart upload contains an undersized non-final part",
                ));
            }
            let actual = etag(&bytes)?;
            if actual != *expected {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_PART,
                    "a completed part entity tag does not match the uploaded part",
                ));
            }
            let checksum = if let Some(selection) = record.checksum {
                let actual_checksum = selection.validate_completed_part(*expected_checksum, &bytes)?;
                part_checksums.push(actual_checksum);
                Some(actual_checksum)
            } else {
                None
            };
            part_metadata.push(super::part_metadata::PartMetadata {
                number: u32::try_from(*number).map_err(|_| storage_error())?,
                checksum,
            });
            part_digests.push(Md5::digest(&bytes).into());
            part_lengths.push(bytes.len() as u64);
            completed_bytes.extend_from_slice(&bytes);
        }
        validate_size(input.mpu_object_size, completed_bytes.len())?;
        let composite = ETag::from_part_digests(&part_digests).map_err(|_| storage_error())?;
        let completed_checksum = record
            .checksum
            .map(|selection| selection.complete(&part_checksums, &completed_bytes))
            .transpose()?;
        if let (Some(selection), Some(actual)) = (record.checksum, completed_checksum.as_ref()) {
            selection.validate_completed_object(input.checksum_spec, actual)?;
        }

        let mut attributes = (*record.attributes).clone();
        attributes.checksum = completed_checksum.map(super::checksums::StoredChecksum::multipart);
        attributes.part_lengths = Some(part_lengths);
        attributes.part_metadata = Some(part_metadata);
        attributes.tags = tagging::read_persisted_tags(&upload).await?;
        let tombstone = self.uploads_path(input.bucket.as_str()).join(format!(
            ".complete-{}-{}",
            std::process::id(),
            super::staging::next_temporary_id()
        ));
        // Hold one shared-root lock across upload retirement, staged receipt + version publication,
        // and tombstone removal/rollback so a concurrent retry never observes a missing upload
        // without its committed version and receipt.
        let guard = self.version_lock.lock().await?;
        if std::fs::rename(&upload, &tombstone).is_err() {
            return self.replay_completion_locked(&input, no_such_upload()).await;
        }
        let tombstone_guard = super::staging::CompletionTombstoneGuard::new(tombstone.clone(), upload);
        #[cfg(test)]
        super::staging::test_hooks::maybe_pause("complete_stage").await;
        // The completion's write conditions are the same verdict `PutObject` gives, evaluated
        // inside the publication's version lock (rustfs/gateway#1002, #808).
        let write_conditions = conditions::conditions(
            input.if_match.as_deref(),
            None,
            input.if_none_match.as_deref(),
            None,
            Timestamp::from_secs(self.clock.now().unix_seconds()),
        )?;
        let receipt_spec = completion_replay::CompletionReceiptSpec {
            upload_id: upload_id.clone(),
            parts: requested
                .iter()
                .map(|(number, e_tag, _)| (*number, e_tag.opaque_tag().to_owned()))
                .collect(),
        };
        let (guard, mut tombstone_guard, published) = self
            .publish_object_if_locked(
                guard,
                super::versioning::PublishPlan {
                    bucket: input.bucket.as_str(),
                    key: input.key.as_str(),
                    bytes: &completed_bytes,
                    e_tag: &composite,
                    attributes: &attributes,
                    conditions: conditions::any(&write_conditions).then_some(&write_conditions),
                    receipt: Some(&receipt_spec),
                },
                Some(tombstone_guard),
            )
            .await?;
        #[cfg(test)]
        super::staging::test_hooks::maybe_pause("complete_remove").await;
        let (_guard, ()) = guard
            .run_blocking(move || {
                let _ = std::fs::remove_dir_all(&tombstone);
                if let Some(mut tg) = tombstone_guard.take() {
                    tg.disarm();
                }
                Ok(())
            })
            .await?;
        let mut output = CompleteMultipartUploadOutput {
            location: Some(object_location(input.bucket.as_str(), input.key.as_str())),
            bucket: Some(input.bucket),
            key: Some(input.key),
            e_tag: Some(composite),
            version_id: published.version_id,
            checksum_type: record.checksum.map(uploads::UploadChecksum::dto_type),
            server_side_encryption: record.attributes.headers.encryption().reported_algorithm(),
            ssekms_key_id: record.attributes.headers.encryption().kms_key_id,
            ..CompleteMultipartUploadOutput::default()
        };
        if let Some(checksum) = completed_checksum {
            uploads::render_completed_checksum(&mut output, checksum)?;
        }
        Ok(Resp::new(output))
    }
}
