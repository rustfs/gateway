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

//! Filesystem-backed `CopyObject` execution after the framework authorizes its source.
//!
//! Responsible for: selecting the authorized source representation, applying source conditions,
//! classifying self copies, choosing COPY or REPLACE metadata, and publishing the destination.
//! NOT responsible for: parsing `x-amz-copy-source` or authorizing either resource; the framework
//! seals the raw header and supplies the proof consumed here. Upstream: `rustfs-gateway` copy and
//! conditional contracts plus `super::reads`. Downstream: the CRUD registry.

use rustfs_gateway::dto::{
    CopyObject, CopyObjectInput, CopyObjectOutput, MetadataDirective, ServerSideEncryption, TaggingDirective,
};
use rustfs_gateway::{
    ChecksumAlgorithm, ConditionalOutcome, ETag, ErrorCode, Handler, HandlerError, HandlerResult, MetadataSource,
    ObjectValidators, PRECONDITION_FAILED_MESSAGE, Preconditions, Req, RequestKind, Resp, Timestamp, classify_self_copy,
    copy_source_guards_before_target_write, copy_source_if_match_miss_proceeds, evaluate, parse_conditional_etag,
};

use super::reads::Representation;
use super::records::ObjectAttributes;
use super::tagging::{read_persisted_tags, tags_from_header};
use super::transitions::requested_storage_class;
use super::versioning::PublishedObject;
use super::{FsBackend, conditions, etag};

fn directive(input: &CopyObjectInput) -> Result<MetadataSource, HandlerError> {
    MetadataSource::parse(input.metadata_directive.as_ref().map(MetadataDirective::as_str))
        .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_ARGUMENT, "x-amz-metadata-directive must be COPY or REPLACE"))
}

fn tagging_directive(input: &CopyObjectInput) -> Result<MetadataSource, HandlerError> {
    MetadataSource::parse(input.tagging_directive.as_ref().map(TaggingDirective::as_str))
        .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_ARGUMENT, "x-amz-tagging-directive must be COPY or REPLACE"))
}

/// Refuses invalid versions and unsupported identities before any local bucket lookup.
pub(super) fn guard_copy_source_address(source: &rustfs_gateway::ResolvedCopySource) -> Result<(), HandlerError> {
    if source.version_id() == Some("") {
        return Err(HandlerError::new(
            ErrorCode::INVALID_ARGUMENT,
            "the versionId of x-amz-copy-source must not be empty",
        ));
    }
    if source.form() != rustfs_gateway::CopySourceForm::Path {
        return Err(HandlerError::not_implemented(
            "ARN copy sources are not supported by the filesystem backend",
        ));
    }
    Ok(())
}

fn conditional_etag(value: Option<&str>) -> Result<Option<ETag>, HandlerError> {
    value
        .map(parse_conditional_etag)
        .transpose()
        .map_err(|_| HandlerError::new(ErrorCode::INVALID_ARGUMENT, "a copy-source condition has an invalid entity tag"))
}

/// The four copy-source conditions, as `CopyObject` and `UploadPartCopy` both spell them.
pub(super) struct SourceConditions<'a> {
    pub(super) if_match: Option<&'a str>,
    pub(super) if_none_match: Option<&'a str>,
    pub(super) if_modified_since: Option<Timestamp>,
    pub(super) if_unmodified_since: Option<Timestamp>,
}

fn conditions_of(input: &CopyObjectInput) -> SourceConditions<'_> {
    SourceConditions {
        if_match: input.copy_source_if_match.as_deref(),
        if_none_match: input.copy_source_if_none_match.as_deref(),
        if_modified_since: input.copy_source_if_modified_since,
        if_unmodified_since: input.copy_source_if_unmodified_since,
    }
}

fn guard_source(input: &CopyObjectInput, source: &Representation, observed_at: Timestamp) -> Result<(), HandlerError> {
    guard_copy_source(&conditions_of(input), source, observed_at)
}

/// Evaluates the copy-source conditions against the source representation; shared with
/// `UploadPartCopy` so a part copy and an object copy answer the same `412`.
pub(super) fn guard_copy_source(
    conditions: &SourceConditions<'_>,
    source: &Representation,
    observed_at: Timestamp,
) -> Result<(), HandlerError> {
    let preconditions = Preconditions {
        if_match: conditional_etag(conditions.if_match)?,
        if_none_match: conditional_etag(conditions.if_none_match)?,
        if_modified_since: conditions.if_modified_since,
        if_unmodified_since: conditions.if_unmodified_since,
        observed_at: Some(observed_at),
    };
    // These validators describe the representation being read, so all four read-side conditions
    // are evaluated. A copy is still a write: either negative read verdict becomes its 412 rather
    // than a 304 response.
    let outcome = evaluate(
        &preconditions,
        &ObjectValidators {
            exists: true,
            etag: Some(source.e_tag.clone()),
            last_modified: Some(source.last_modified),
        },
        RequestKind::Read,
    )
    .map_err(|rejection| HandlerError::new(rejection.code().clone(), rejection.reason()))?;
    let only_if_match = conditions.if_match.is_some()
        && conditions.if_unmodified_since.is_none()
        && conditions.if_none_match.is_none()
        && conditions.if_modified_since.is_none();
    if only_if_match && copy_source_if_match_miss_proceeds() {
        return Ok(());
    }
    match outcome {
        ConditionalOutcome::Proceed => Ok(()),
        ConditionalOutcome::NotModified | ConditionalOutcome::PreconditionFailed(_) => {
            Err(HandlerError::new(ErrorCode::PRECONDITION_FAILED, PRECONDITION_FAILED_MESSAGE))
        }
        ConditionalOutcome::Conflict => Err(HandlerError::internal_error("the copy-source condition reported a write race")),
    }
}

async fn publish(
    backend: &FsBackend,
    input: &CopyObjectInput,
    source: &Representation,
    attributes: &ObjectAttributes,
) -> Result<(PublishedObject, ETag), HandlerError> {
    let e_tag = etag(&source.bytes)?;
    // The destination guards must be judged under the same version lock as publication.
    let guards = conditions::conditions(
        input.if_match.as_deref(),
        None,
        input.if_none_match.as_deref(),
        None,
        Timestamp::from_secs(backend.clock.now().unix_seconds()),
    )?;
    let published = backend
        .publish_object_if(
            input.bucket.as_str(),
            input.key.as_str(),
            &source.bytes,
            &e_tag,
            attributes,
            conditions::any(&guards).then_some(&guards),
        )
        .await?;
    Ok((published, e_tag))
}

impl Handler<CopyObject> for FsBackend {
    async fn call(&self, request: Req<CopyObject>) -> HandlerResult<CopyObject> {
        let source = request
            .resources()
            .source()
            .resolve(request.read_proof())
            .ok_or_else(|| HandlerError::internal_error("the copy-source authorization proof did not match"))?;
        guard_copy_source_address(&source)?;
        let source_bucket = source
            .bucket()
            .ok_or_else(|| HandlerError::internal_error("a path copy source has no bucket"))?;
        let input = request.into_input();
        let lock = self
            .resolve_write_object_lock(input.bucket.as_str(), write_lock_headers!(input))
            .await?;
        let metadata_source = directive(&input)?;
        let tag_source = tagging_directive(&input)?;
        let checksum_algorithm = input
            .checksum_algorithm
            .as_ref()
            .map(|algorithm| {
                ChecksumAlgorithm::from_wire_name(algorithm.as_str())
                    .ok_or_else(|| HandlerError::new(ErrorCode::INVALID_ARGUMENT, "the copy checksum algorithm is not supported"))
            })
            .transpose()?;
        // The destination's class is the request's, never the source's: a copy that names none is
        // recorded `STANDARD`. It is refused before any read or write when this backend cannot
        // record it.
        let storage_class = requested_storage_class(input.storage_class.as_ref())?;
        let source_representation = self
            .representation(source_bucket.as_str(), source.key().as_str(), source.version_id())
            .await
            .map_err(HandlerError::as_copy_source_refusal)?;
        // The destination's encryption is the copy request's own, or the bucket default: never the
        // source's, whichever directive copied the other headers.
        let encryption = self
            .write_encryption(
                input.bucket.as_str(),
                input.server_side_encryption.as_ref().map(ServerSideEncryption::as_str),
                input.ssekms_key_id.as_deref(),
            )
            .await?;
        let changes_the_object = metadata_source.changes_the_object()
            || storage_class.is_some()
            || (input.server_side_encryption.is_some() && encryption != source_representation.headers.encryption());
        let self_copy = classify_self_copy(&source, &input.bucket, &input.key, changes_the_object);
        if let Some(rejection) = self_copy.rejection() {
            return Err(HandlerError::new(rejection.code().clone(), rejection.reason()));
        }
        // The metadata directive decides the representation headers together with the user
        // metadata: S3 copies both from the source under COPY and rebuilds both from the request
        // under REPLACE. The tagging directive decides the tag set the same way, independently.
        let (metadata, headers) = match metadata_source {
            MetadataSource::FromSource => (source_representation.metadata.clone(), source_representation.headers.clone()),
            MetadataSource::FromRequest => (input.metadata.clone(), request_content_headers!(self, input)),
        };
        // The source's tags are read only when the directive copies them, so a copy that replaces
        // them does not fail on a source whose tag document is unreadable. A plain object file
        // predates version records and has no tags.
        let tags = match (tag_source, source_representation.directory.as_deref()) {
            (MetadataSource::FromRequest, _) => tags_from_header(input.tagging.as_deref())?,
            (MetadataSource::FromSource, Some(directory)) => read_persisted_tags(directory).await?,
            (MetadataSource::FromSource, None) => Vec::new(),
        };
        let checksum = match checksum_algorithm {
            Some(algorithm) => Some(super::checksums::StoredChecksum::plain(super::uploads::checksum_of(
                algorithm,
                &source_representation.bytes,
            )?)),
            None => source_representation.checksum.map(|mut checksum| {
                if checksum.value.checksum_type() == rustfs_gateway::ChecksumType::FullObject {
                    checksum.report_type = false;
                }
                checksum
            }),
        };
        let attributes = ObjectAttributes {
            lock,
            part_lengths: None,
            part_metadata: None,
            checksum,
            metadata,
            headers: headers.with_encryption(encryption.clone()),
            storage_class,
            tags,
        };

        let guard_before_write = copy_source_guards_before_target_write();
        let mut result = if guard_before_write {
            None
        } else {
            Some(publish(self, &input, &source_representation, &attributes).await?)
        };
        guard_source(&input, &source_representation, Timestamp::from_secs(self.clock.now().unix_seconds()))?;
        if result.is_none() {
            result = Some(publish(self, &input, &source_representation, &attributes).await?);
        }
        let Some((published, e_tag)) = result else {
            return Err(HandlerError::internal_error("the copy destination was not published"));
        };

        let mut output = CopyObjectOutput {
            e_tag: Some(e_tag),
            last_modified: Some(published.last_modified),
            copy_source_version_id: source
                .version_id()
                .map(ToOwned::to_owned)
                .or(source_representation.version_id),
            version_id: published.version_id,
            server_side_encryption: encryption.reported_algorithm(),
            ssekms_key_id: encryption.kms_key_id,
            ..CopyObjectOutput::default()
        };
        set_object_checksum!(output, checksum);
        output.checksum_type = checksum.and_then(|checksum| checksum.dto_type().map(|kind| kind.as_str().to_owned()));
        Ok(Resp::new(output))
    }
}
