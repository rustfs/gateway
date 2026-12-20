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

//! The S3 scalar vocabulary: the leaf types every generated dto is built from.
//!
//! Responsible for: the `type.kind` variants the frozen IR names — `ETag`, `Checksum`,
//! `ChecksumSpec`, `Timestamp`, `OpaqueString`, `ObjectKey`, `BucketName`, `Range`, and the
//! `UploadIdClaim` capability — plus the error-code vocabulary and its HTTP status table. Each of
//! them turns a protocol exception that would otherwise be an `if` inside a serialiser into a
//! value: a rendering context, a timestamp format, a table row, or an ownership proof.
//! NOT responsible for: reading or writing the wire (headers, XML, query strings are
//! `rustfs-gateway-http` / `rustfs-gateway-xml`), deciding *where* in the pipeline a value is validated (that is
//! the P3 ingest pipeline), and IO of any kind.
//! Upstream: nothing inside this workspace — this is the bottom of `rustfs-gateway-types`. Downstream:
//! the generated dto layer, and through it every operation family.
//!
//! # The one rule that shapes this module
//!
//! Axiom A2: a wire representation is never a default. `ETag` has no `Display`, `Timestamp` has no
//! `Display`; both take the context or the format as an argument, so "forgot the quotes" and
//! "used ISO 8601 where the header wants an HTTP date" are not writable, rather than merely
//! discouraged.

mod addressing;
mod base64;
mod checksum;
mod checksum_legacy;
mod checksummer;
mod directory_bucket;
mod error_code;
mod etag;
mod key_floor;
mod name;
mod naming;
mod opaque_string;
mod parse_error;
mod range;
mod slash;
mod timestamp;
mod upload_id;

#[cfg(test)]
mod tests;

pub use self::addressing::LegacyRustfsNameValidator;
pub use self::checksum::{
    ChecksumAlgorithm, ChecksumDigest, ChecksumError, ChecksumSpec, ChecksumType, ContentMd5, Md5Digest,
    names_unknown_checksum_algorithm, parse_request_checksum,
};
pub use self::checksum_legacy::legacy_rustfs_request_checksum;
pub use self::checksummer::Checksummer;
pub use self::directory_bucket::{
    DIRECTORY_ACCESS_POINT_SUFFIX, DIRECTORY_BUCKET_SUFFIX, is_valid_directory_access_point_alias,
    is_valid_directory_bucket_name, parse_directory_access_point_az, parse_directory_bucket_az,
};
pub use self::error_code::ErrorCode;
pub use self::etag::{ETag, EtagRender};
pub use self::name::{
    BucketName, ObjectKey, PathLabelRejection, is_xml_representable, validate_bucket_name, validate_object_key,
};
pub(crate) use self::naming::MAX_KEY_BYTES;
pub use self::naming::{
    AwsNameValidator, KeyFloor, NamePolicy, NameRejection, NameValidator, PathSplit, SlashPolicy, Stricter, aws_bucket_rules,
    decode_once, decode_once_cow, floor_check_bucket, floor_check_key,
};
pub use self::opaque_string::OpaqueString;
pub use self::parse_error::{ParseError, rules};
pub use self::range::{ByteRange, RangeOutcome, RangeParse, RangeSpec};
pub use self::timestamp::{Timestamp, TimestampFormat};
pub use self::upload_id::{
    RecordedUpload, ResolvedUploadId, UploadIdClaim, UploadRejection, resolve_upload, resolve_upload_async,
};
