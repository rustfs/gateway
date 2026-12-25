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

//! Bucket lifetime, and the one region this backend serves.
//!
//! Responsible for: creating and removing a bucket's storage directories, refusing a creation whose
//! `LocationConstraint` does not name the served region, and answering `HeadBucket` and
//! `GetBucketLocation` out of that same region.
//! NOT responsible for: the constraint's parsing rules — the `EU` alias, the empty-element spelling
//! and the us-east-1 omission are
//! [`rustfs_gateway::resolve_location_constraint`]'s — or the XML shape of the location answer,
//! which is the operation's IR and the codec's.
//! Upstream: the filesystem safety primitives. Downstream: the production bucket registrations.
//!
//! # One region, read in three places
//!
//! `HeadBucket`'s `x-amz-bucket-region`, `GetBucketLocation`'s body, and the constraint a
//! `CreateBucket` is allowed to name are three renderings of one fact. Before rustfs/gateway#627
//! the first was the literal `"us-east-1"` and the third was not checked at all, so a bucket could
//! be created for a region the deployment could neither sign for nor report. They now read
//! [`FsBackend::region`], and a region this backend cannot name is refused when the backend is
//! assembled rather than when a client asks.

use std::io;
use std::time::UNIX_EPOCH;

use rustfs_gateway::dto::{
    Bucket, CreateBucket, CreateBucketOutput, DeleteBucket, DeleteBucketOutput, GetBucketLocation, GetBucketLocationOutput,
    HeadBucket, HeadBucketOutput, ListBuckets, ListBucketsOutput, LocationConstraint,
};
use rustfs_gateway::{
    BucketName, CursorSpec, ErrorCode, Handler, HandlerError, HandlerErrorContext, HandlerResult, Req, Resp, Timestamp,
    US_EAST_1, resolve_location_constraint,
};
use sha2::{Digest as _, Sha256};

use super::{
    FsBackend, OBJECTS_DIR, UPLOADS_DIR, VERSIONS_DIR, bucket_cors, bucket_tagging, encryption, lifecycle, object_lock, policy,
    storage_error, versioning,
};

/// The cursor `ListBuckets` pages with: a value this backend minted, never a bucket name.
const BUCKET_CURSOR: CursorSpec = CursorSpec::opaque("continuation-token");

/// The largest page `max-buckets` may ask for.
const MAX_BUCKETS_PER_PAGE: i32 = 10_000;

fn bucket_cursor(prefix: &str, bucket: &str) -> String {
    format!("2.{}.{}", legacy_bucket_cursor(prefix, bucket), hex::encode(bucket))
}

// Older tokens carry only the digest and need a live boundary bucket.
fn bucket_start(names: &[String], prefix: &str, token: &str) -> Result<usize, HandlerError> {
    let token = BUCKET_CURSOR.accept(token).map_err(|_| bucket_cursor_error())?;
    if let Some(payload) = token.strip_prefix("2.") {
        let (_, encoded) = payload.split_once('.').ok_or_else(bucket_cursor_error)?;
        let bytes = hex::decode(encoded).map_err(|_| bucket_cursor_error())?;
        let marker = std::str::from_utf8(&bytes).map_err(|_| bucket_cursor_error())?;
        if marker.is_empty() || !marker.starts_with(prefix) || bucket_cursor(prefix, marker) != token {
            return Err(bucket_cursor_error());
        }
        return Ok(names.partition_point(|name| name.as_str() <= marker));
    }
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(bucket_cursor_error());
    }
    names
        .iter()
        .position(|name| legacy_bucket_cursor(prefix, name) == token)
        .map(|index| index + 1)
        .ok_or_else(bucket_cursor_error)
}

fn legacy_bucket_cursor(prefix: &str, bucket: &str) -> String {
    hex::encode(Sha256::digest(format!("fs-list-buckets\0{prefix}\0{bucket}").as_bytes()))
}

fn bucket_cursor_error() -> HandlerError {
    HandlerError::new(
        ErrorCode::INVALID_ARGUMENT,
        "the continuation token does not name a position in this bucket listing",
    )
}

impl FsBackend {
    /// When the bucket's directory came into being, which is when `CreateBucket` made it.
    ///
    /// The filesystem's birth time is used where the platform keeps one, and the modification time
    /// otherwise; the directory's own entries are created with it, so the two agree for a bucket
    /// this backend made.
    async fn bucket_creation_date(&self, bucket: &str) -> Result<Timestamp, HandlerError> {
        let metadata = tokio::fs::symlink_metadata(self.bucket_path(bucket))
            .await
            .map_err(|_| storage_error())?;
        let created = metadata
            .created()
            .or_else(|_| metadata.modified())
            .map_err(|_| storage_error())?;
        let seconds = created
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| i64::try_from(duration.as_secs()).ok())
            .unwrap_or_default();
        Ok(Timestamp::from_secs(seconds))
    }
}

impl Handler<ListBuckets> for FsBackend {
    /// Every bucket under the data root, in byte order, filtered and paged as the request asks.
    ///
    /// The data root is single-tenant, so every bucket in it is the configured owner's. A
    /// `bucket-region` filter naming any region but the one this backend serves matches nothing.
    async fn call(&self, request: Req<ListBuckets>) -> HandlerResult<ListBuckets> {
        let input = request.into_input();
        let prefix = input.prefix.clone().unwrap_or_default();
        let page_size = match input.max_buckets {
            None => usize::MAX,
            Some(requested) if (1..=MAX_BUCKETS_PER_PAGE).contains(&requested) => {
                usize::try_from(requested).map_err(|_| storage_error())?
            }
            Some(_) => {
                return Err(HandlerError::new(
                    ErrorCode::INVALID_ARGUMENT,
                    "max-buckets must be an integer between 1 and 10000",
                ));
            }
        };
        let in_region = input.bucket_region.as_deref().is_none_or(|region| region == self.region());
        let mut names = if in_region {
            self.lifecycle_buckets().await?
        } else {
            Vec::new()
        };
        names.retain(|name| name.starts_with(prefix.as_str()));
        let start = match input.continuation_token.as_ref() {
            None => 0,
            Some(token) => bucket_start(&names, &prefix, token.as_str())?,
        };
        let available = names.len().saturating_sub(start);
        let page_len = available.min(page_size);
        let page = &names[start..start + page_len];
        let continuation_token = (available > page_len)
            .then(|| page.last().map(|name| bucket_cursor(&prefix, name)))
            .flatten()
            .map(Into::into);
        let mut buckets = Vec::with_capacity(page.len());
        for name in page {
            buckets.push(Bucket {
                name: BucketName::new(name.clone()).map_err(|_| storage_error())?,
                creation_date: self.bucket_creation_date(name).await?,
                ..Bucket::default()
            });
        }
        Ok(Resp::new(ListBucketsOutput {
            buckets,
            // The model makes the listing's owner element mandatory, so an unconfigured owner is
            // answered as an owner with no id rather than an omitted element.
            owner: self.reported_owner().cloned().unwrap_or_default(),
            continuation_token,
            prefix: input.prefix,
        }))
    }
}

impl Handler<CreateBucket> for FsBackend {
    async fn call(&self, request: Req<CreateBucket>) -> HandlerResult<CreateBucket> {
        let input = request.input();
        let enable_object_lock = input.object_lock_enabled_for_bucket == Some(true);
        // Judged before anything is written. A refused constraint that has already created
        // directories leaves a bucket the caller was told does not exist.
        resolve_location_constraint(
            input
                .create_bucket_configuration
                .as_ref()
                .and_then(|configuration| configuration.location_constraint.as_ref())
                .map(LocationConstraint::as_str),
            &self.regions,
            self.region_match_policy,
        )?;
        let bucket = input.bucket.as_str();
        let path = self.bucket_path(bucket);
        let _guard = self.version_lock.lock().await?;
        match tokio::fs::symlink_metadata(&path).await {
            Ok(_) => {
                self.require_bucket(bucket).await?;
                // The status matrix is the operation's (`crates/core/src/ops/create_bucket.rs`):
                // re-creating your own bucket is the historical `200` in us-east-1 and
                // `409 BucketAlreadyOwnedByYou` in every other region — and always `409` when
                // `x-amz-bucket-object-lock-enabled: true` targets an existing bucket. This
                // backend has one owner, so an existing bucket is always the caller's own.
                if enable_object_lock || self.region() != US_EAST_1 {
                    return Err(HandlerErrorContext::owned_bucket_recreation().into());
                }
                return Ok(Resp::new(CreateBucketOutput {
                    location: Some(format!("/{bucket}")),
                    ..Default::default()
                }));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(storage_error()),
        }
        let staging = self
            .root
            .join(format!(".tmp-bucket-{}-{}", std::process::id(), super::staging::next_temporary_id()));
        let mut temp_guard = super::staging::TempDirGuard::create(staging.clone())?;
        std::fs::create_dir(staging.join(OBJECTS_DIR)).map_err(|_| storage_error())?;
        std::fs::create_dir(staging.join(UPLOADS_DIR)).map_err(|_| storage_error())?;
        std::fs::create_dir(staging.join(VERSIONS_DIR)).map_err(|_| storage_error())?;
        if enable_object_lock {
            object_lock::stage_object_lock_for_new_bucket(&staging)?;
        }
        #[cfg(test)]
        super::staging::test_hooks::maybe_pause("create_bucket").await;
        match std::fs::rename(&staging, &path) {
            Ok(()) => {
                temp_guard.disarm();
                Ok(Resp::new(CreateBucketOutput {
                    location: Some(format!("/{bucket}")),
                    ..Default::default()
                }))
            }
            Err(error) if matches!(error.kind(), io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty) => {
                drop(temp_guard);
                self.require_bucket(bucket).await?;
                if enable_object_lock || self.region() != US_EAST_1 {
                    return Err(HandlerErrorContext::owned_bucket_recreation().into());
                }
                Ok(Resp::new(CreateBucketOutput {
                    location: Some(format!("/{bucket}")),
                    ..Default::default()
                }))
            }
            Err(_) => Err(storage_error()),
        }
    }
}

impl Handler<HeadBucket> for FsBackend {
    async fn call(&self, request: Req<HeadBucket>) -> HandlerResult<HeadBucket> {
        self.require_bucket(request.input().bucket.as_str()).await?;
        Ok(Resp::new(HeadBucketOutput {
            bucket_region: self.region().to_owned(),
            ..Default::default()
        }))
    }
}

impl Handler<GetBucketLocation> for FsBackend {
    /// The bucket's region, with the us-east-1 answer being no constraint at all.
    ///
    /// `us-east-1` is excluded by name and not by comparison with anything else: AWS's null
    /// constraint is a fact about that one region, not about wherever a deployment happens to
    /// live. The `None` becomes `<LocationConstraint></LocationConstraint>` and not an omitted
    /// element, because `GetBucketLocation.xml.empty_value.LocationConstraint` is `emit`
    /// (`q-empty-0002`) — the emitting is the codec's, the choice of value is this handler's.
    ///
    /// The bucket is resolved first. The empty element is a *successful* answer, so serving it for
    /// a bucket that is not there would tell a client the bucket exists and is in us-east-1.
    async fn call(&self, request: Req<GetBucketLocation>) -> HandlerResult<GetBucketLocation> {
        self.require_bucket(request.input().bucket.as_str()).await?;
        let region = self.region();
        let location_constraint = if region == US_EAST_1 {
            None
        } else {
            Some(
                LocationConstraint::VALUES
                    .iter()
                    .find(|known| **known == region)
                    .copied()
                    .map(LocationConstraint::from)
                    // Unreachable through `FsBackend::with_region`, which refuses a region the
                    // enumeration cannot name. Reported rather than defaulted, because the default
                    // would be "this bucket is in us-east-1" — a wrong answer wearing a valid shape.
                    .ok_or_else(storage_error)?,
            )
        };
        Ok(Resp::new(GetBucketLocationOutput { location_constraint }))
    }
}

impl Handler<DeleteBucket> for FsBackend {
    async fn call(&self, request: Req<DeleteBucket>) -> HandlerResult<DeleteBucket> {
        let bucket = request.input().bucket.as_str();
        // Under the version lock from the existence and emptiness checks through removal of the
        // bucket layout: CreateBucket, CreateMultipartUpload, and version publication all take the
        // same lock, so a racing operation either lands before deletion starts or after it finishes.
        let _guard = self.version_lock.lock().await?;
        self.require_bucket(bucket).await?;
        let objects = self.objects_path(bucket);
        let uploads = self.uploads_path(bucket);
        let versions = self.versions_path(bucket);
        if !self.directory_is_empty(&objects).await?
            || !self.upload_directory_allows_delete(bucket)?
            || !self.versions_directory_allows_delete(bucket)?
        {
            return Err(HandlerError::new(
                ErrorCode::BUCKET_NOT_EMPTY,
                "The bucket you tried to delete is not empty",
            ));
        }
        tokio::fs::remove_dir(&objects).await.map_err(|_| storage_error())?;
        self.discard_interrupted_version_temps(bucket)?;
        if tokio::fs::remove_dir(&versions).await.is_err() {
            // Whatever made `versions/` non-empty is content; put the bucket back the way the
            // check found it rather than leaving it half-deleted, and say it is not empty.
            let _ = tokio::fs::create_dir(&objects).await;
            return Err(HandlerError::new(
                ErrorCode::BUCKET_NOT_EMPTY,
                "The bucket you tried to delete is not empty",
            ));
        }
        // Pending uploads are not content (q-bkt-0008) and go with the bucket, but only once the
        // two directories that are content are gone: a write that raced the check fails the
        // non-recursive removals above before any upload is discarded.
        self.discard_pending_uploads_for_delete(bucket)?;
        self.remove_upload_id_authority_for_delete(bucket)?;
        tokio::fs::remove_dir(&uploads).await.map_err(|_| storage_error())?;
        match tokio::fs::remove_file(self.bucket_path(bucket).join(versioning::STATUS_FILE)).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(storage_error()),
        }
        match tokio::fs::remove_file(self.bucket_path(bucket).join(versioning::CONFIGURATION_FILE)).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(storage_error()),
        }
        match tokio::fs::remove_file(self.bucket_path(bucket).join(versioning::SEQUENCE_FILE)).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(storage_error()),
        }
        match tokio::fs::remove_file(self.bucket_path(bucket).join(lifecycle::RECORD_FILE)).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(storage_error()),
        }
        for record in [
            policy::POLICY_FILE,
            policy::PUBLIC_ACCESS_BLOCK_FILE,
            encryption::ENCRYPTION_FILE,
            bucket_tagging::BUCKET_TAGGING_FILE,
            bucket_cors::CORS_FILE,
            object_lock::OBJECT_LOCK_FILE,
        ] {
            match tokio::fs::remove_file(self.bucket_path(bucket).join(record)).await {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(storage_error()),
            }
        }
        // Retire only after the final removal succeeds, under the allocator's lock so there is
        // no suspension between a successful removal and discarding its in-memory window.
        let mut windows = self.upload_id_windows.lock().await;
        tokio::fs::remove_dir(self.bucket_path(bucket))
            .await
            .map_err(|_| storage_error())?;
        windows.remove(bucket);
        Ok(Resp::new(DeleteBucketOutput::default()))
    }
}
