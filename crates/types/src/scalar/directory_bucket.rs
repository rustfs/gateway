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

//! Pure AWS S3 Express One Zone directory bucket and access point alias syntax validation.
//!
//! Responsible for: validating the `--<az-id>--x-s3` directory bucket naming rule and the
//! `--<zone-id>--xa-s3` directory bucket access point alias rule, and extracting the embedded zone
//! identifier without allocation.
//! NOT responsible for: verifying that an extracted zone identifier exists in a deployment,
//! deciding host routing class (suffixes are never sufficient to classify a host as S3 Express),
//! or overriding [`super::naming::floor_check_bucket`].
//! Upstream: [`super::naming`] (`MIN_BUCKET_BYTES`, `MAX_BUCKET_BYTES`, [`NameRejection`]).
//! Downstream: [`super::naming::aws_bucket_rules`], `rustfs-gateway` virtual-host routing, and
//! storage/backend callers inspecting directory bucket names.

use super::naming::{MAX_BUCKET_BYTES, MIN_BUCKET_BYTES, NameRejection};

/// Reserved suffix shared by all AWS S3 Express One Zone directory bucket names.
pub const DIRECTORY_BUCKET_SUFFIX: &str = "--x-s3";

/// Reserved suffix shared by all AWS S3 Express One Zone directory bucket access point aliases.
pub const DIRECTORY_ACCESS_POINT_SUFFIX: &str = "--xa-s3";

/// Returns whether `name` conforms to AWS S3 Express One Zone directory bucket naming rules:
/// 3..=63 lowercase `[a-z0-9-]`, alphanumeric start and end, no reserved `xn--` / `sthree-` prefix,
/// and the shape `<base>--<az-id>--x-s3`.
#[must_use]
pub fn is_valid_directory_bucket_name(name: &str) -> bool {
    parse_directory_bucket_az(name).is_some()
}

/// Extracts the availability/local zone identifier from a valid directory bucket name
/// `<base>--<az-id>--x-s3`, returning `None` if `name` is not a valid directory bucket name.
#[must_use]
pub fn parse_directory_bucket_az(name: &str) -> Option<&str> {
    parse_express_zone_id(name, DIRECTORY_BUCKET_SUFFIX)
}

/// Returns whether `alias` conforms to AWS S3 Express One Zone directory bucket access point alias
/// rules: 3..=63 lowercase `[a-z0-9-]`, alphanumeric start and end, no reserved `xn--` / `sthree-`
/// prefix, and the shape `<base>--<zone-id>--xa-s3`.
#[must_use]
pub fn is_valid_directory_access_point_alias(alias: &str) -> bool {
    parse_directory_access_point_az(alias).is_some()
}

/// Extracts the availability/local zone identifier from a valid directory bucket access point
/// alias `<base>--<zone-id>--xa-s3`, returning `None` if `alias` is not valid.
#[must_use]
pub fn parse_directory_access_point_az(alias: &str) -> Option<&str> {
    parse_express_zone_id(alias, DIRECTORY_ACCESS_POINT_SUFFIX)
}

/// Validates `--x-s3` and `--xa-s3` suffixes on behalf of [`super::naming::aws_bucket_rules`].
pub(crate) fn check_express_suffix(name: &str) -> Result<(), NameRejection> {
    if name.ends_with(DIRECTORY_BUCKET_SUFFIX) {
        if is_valid_directory_bucket_name(name) {
            return Ok(());
        }
        return Err(if name.contains('.') {
            NameRejection::CharacterSet
        } else {
            NameRejection::Reserved
        });
    }
    if name.ends_with(DIRECTORY_ACCESS_POINT_SUFFIX) {
        if is_valid_directory_access_point_alias(name) {
            return Ok(());
        }
        return Err(if name.contains('.') {
            NameRejection::CharacterSet
        } else {
            NameRejection::Reserved
        });
    }
    Ok(())
}

fn parse_express_zone_id<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    if !(MIN_BUCKET_BYTES..=MAX_BUCKET_BYTES).contains(&name.len()) {
        return None;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    if name.starts_with("xn--") || name.starts_with("sthree-") {
        return None;
    }
    let stem = name.strip_suffix(suffix)?;
    let (base, zone_id) = stem.rsplit_once("--")?;
    if !is_alnum_bounded(base) || !is_alnum_bounded(zone_id) || zone_id.contains("--") {
        return None;
    }
    Some(zone_id)
}

fn is_alnum_bounded(segment: &str) -> bool {
    let is_alnum = |b: Option<u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    !segment.is_empty() && is_alnum(segment.bytes().next()) && is_alnum(segment.bytes().next_back())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BucketName, NamePolicy};

    #[test]
    fn valid_directory_bucket_names_parse_zone_id() {
        for (name, az) in [
            ("mybucket--use1-az4--x-s3", "use1-az4"),
            ("a--z--x-s3", "z"),
            ("bucket-1--usw2-lax1-az1--x-s3", "usw2-lax1-az1"),
            ("0123--az1--x-s3", "az1"),
            ("base--with-dash--apne1-az1--x-s3", "apne1-az1"),
        ] {
            assert!(is_valid_directory_bucket_name(name), "{name:?} should be valid");
            assert_eq!(parse_directory_bucket_az(name), Some(az));
            assert!(
                BucketName::materialize(name, &NamePolicy::default()).is_ok(),
                "AwsNameValidator must accept valid directory bucket {name:?}"
            );
        }

        // Exact 63-byte boundary.
        let suffix = "--use1-az4--x-s3";
        let max_base = "a".repeat(63 - suffix.len());
        let exact_63 = format!("{max_base}{suffix}");
        assert_eq!(exact_63.len(), 63);
        assert_eq!(parse_directory_bucket_az(&exact_63), Some("use1-az4"));
        assert!(BucketName::materialize(&exact_63, &NamePolicy::default()).is_ok());

        let too_long = format!("a{exact_63}");
        assert_eq!(too_long.len(), 64);
        assert!(!is_valid_directory_bucket_name(&too_long));
        assert_eq!(parse_directory_bucket_az(&too_long), None);
        assert!(BucketName::materialize(&too_long, &NamePolicy::default()).is_err());
    }

    #[test]
    fn invalid_directory_bucket_shapes_are_rejected() {
        for bad in [
            "",
            "--x-s3",
            "bucket--x-s3",
            "abc--x-s3",
            "x--x-s3",
            "--use1-az4--x-s3",
            "bucket----x-s3",
            "-bucket--use1-az4--x-s3",
            "bucket---use1-az4--x-s3",
            "bucket--use1-az4---x-s3",
            "bucket---az4--x-s3",
            "my.bucket--use1-az4--x-s3",
            "MyBucket--use1-az4--x-s3",
            "my_bucket--use1-az4--x-s3",
            "xn--bucket--use1-az4--x-s3",
            "sthree-bucket--use1-az4--x-s3",
            "bucket--use1-az4--xa-s3",
            "bucket--use1-az4--ol-s3",
        ] {
            assert!(!is_valid_directory_bucket_name(bad), "{bad:?} must not be a valid directory bucket");
            assert_eq!(parse_directory_bucket_az(bad), None);
        }

        // Invalid `--x-s3` shapes are still refused by AwsNameValidator.
        for bad in [
            "bucket--x-s3",
            "abc--x-s3",
            "x--x-s3",
            "--use1-az4--x-s3",
            "my.bucket--use1-az4--x-s3",
            "bucket---use1-az4--x-s3",
            "xn--foo--use1-az4--x-s3",
            "sthree-foo--use1-az4--x-s3",
        ] {
            assert!(
                BucketName::materialize(bad, &NamePolicy::default()).is_err(),
                "AwsNameValidator must refuse malformed directory bucket {bad:?}"
            );
        }
    }

    #[test]
    fn directory_access_point_aliases_validate_and_parse_zone_id() {
        for (alias, az) in [
            ("my-ap--use1-az4--xa-s3", "use1-az4"),
            ("a--z--xa-s3", "z"),
            ("ap01-prod--usw2-az2--xa-s3", "usw2-az2"),
        ] {
            assert!(is_valid_directory_access_point_alias(alias), "{alias:?} should be valid");
            assert_eq!(parse_directory_access_point_az(alias), Some(az));
            assert!(!is_valid_directory_bucket_name(alias));
            assert!(
                BucketName::materialize(alias, &NamePolicy::default()).is_ok(),
                "AwsNameValidator must accept valid directory access point alias {alias:?}"
            );
        }

        for bad in [
            "",
            "--xa-s3",
            "my-ap--xa-s3",
            "--use1-az4--xa-s3",
            "my-ap---use1-az4--xa-s3",
            "my-ap--use1-az4---xa-s3",
            "my.ap--use1-az4--xa-s3",
            "My-Ap--use1-az4--xa-s3",
            "xn--ap--use1-az4--xa-s3",
            "sthree-ap--use1-az4--xa-s3",
            "my-bucket--use1-az4--x-s3",
        ] {
            assert!(!is_valid_directory_access_point_alias(bad), "{bad:?} must be rejected");
            assert_eq!(parse_directory_access_point_az(bad), None);
        }

        for bad_xa in ["my-ap--xa-s3", "my.ap--use1-az4--xa-s3", "my-ap---use1-az4--xa-s3"] {
            assert!(
                BucketName::materialize(bad_xa, &NamePolicy::default()).is_err(),
                "AwsNameValidator must refuse malformed access point alias {bad_xa:?}"
            );
        }
    }
}
