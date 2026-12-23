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

//! Fast rejection of absent header lengths and allocation-free spellings for fixed metadata names.
//!
//! Responsible for: static HeaderName storage for measured binding and copy-source SSE names.
//! NOT responsible for: accepting a request, restricting other names or interpreting values.
//! Upstream: MetaView string lookups. Downstream: the unchanged HeaderView map lookup.

use http::HeaderName;
use http::header::InvalidHeaderName;

/// A missing bit rules out a field. Collisions only send a lookup to the header map.
#[derive(Clone, Copy, Debug)]
pub(super) struct Lengths(u64);

impl super::MetaView<'_> {
    /// A miss rules out the whole family. A hit still requires exact header lookups.
    #[inline]
    pub(crate) fn may_have_any_header(&self, names: &[&str]) -> bool {
        let mask = names.iter().fold(0, |bits, name| bits | Lengths::bit(name));
        self.header_lengths.0 & mask != 0
    }
}

impl Lengths {
    fn bit(name: &str) -> u64 {
        1_u64 << (name.len() % 64)
    }

    pub(super) fn of(headers: super::HeaderView<'_>) -> Self {
        // Derived views can supply a content length even when the wire didn't.
        let initial = Self::bit(http::header::CONTENT_LENGTH.as_str());
        Self(
            headers
                .iter_raw()
                .fold(initial, |bits, (name, _)| bits | Self::bit(name.as_str())),
        )
    }

    pub(super) fn lookup(self, name: &str) -> Option<HeaderName> {
        if self.0 & Self::bit(name) == 0 {
            return None;
        }
        parse(name).ok()
    }
}

fn parse(name: &str) -> Result<HeaderName, InvalidHeaderName> {
    use http::header;
    let standard = match name {
        "authorization" => header::AUTHORIZATION,
        "cache-control" => header::CACHE_CONTROL,
        "content-disposition" => header::CONTENT_DISPOSITION,
        "content-encoding" => header::CONTENT_ENCODING,
        "content-language" => header::CONTENT_LANGUAGE,
        "content-length" => header::CONTENT_LENGTH,
        "content-type" => header::CONTENT_TYPE,
        "date" => header::DATE,
        "expires" => header::EXPIRES,
        "host" => header::HOST,
        "if-match" => header::IF_MATCH,
        "if-modified-since" => header::IF_MODIFIED_SINCE,
        "if-none-match" => header::IF_NONE_MATCH,
        "if-unmodified-since" => header::IF_UNMODIFIED_SINCE,
        "origin" => header::ORIGIN,
        "range" => header::RANGE,
        _ => {
            let fixed = match name {
                "content-md5" => "content-md5",
                "x-amz-acl" => "x-amz-acl",
                "x-amz-checksum-mode" => "x-amz-checksum-mode",
                "x-amz-copy-source-server-side-encryption-customer-algorithm" => {
                    "x-amz-copy-source-server-side-encryption-customer-algorithm"
                }
                "x-amz-copy-source-server-side-encryption-customer-key" => {
                    "x-amz-copy-source-server-side-encryption-customer-key"
                }
                "x-amz-copy-source-server-side-encryption-customer-key-md5" => {
                    "x-amz-copy-source-server-side-encryption-customer-key-md5"
                }
                "x-amz-expected-bucket-owner" => "x-amz-expected-bucket-owner",
                "x-amz-grant-full-control" => "x-amz-grant-full-control",
                "x-amz-grant-read" => "x-amz-grant-read",
                "x-amz-grant-read-acp" => "x-amz-grant-read-acp",
                "x-amz-grant-write-acp" => "x-amz-grant-write-acp",
                "x-amz-object-lock-event-hold" => "x-amz-object-lock-event-hold",
                "x-amz-object-lock-event-hold-duration-days" => "x-amz-object-lock-event-hold-duration-days",
                "x-amz-object-lock-event-hold-duration-years" => "x-amz-object-lock-event-hold-duration-years",
                "x-amz-object-lock-legal-hold" => "x-amz-object-lock-legal-hold",
                "x-amz-object-lock-mode" => "x-amz-object-lock-mode",
                "x-amz-object-lock-retain-until-date" => "x-amz-object-lock-retain-until-date",
                "x-amz-request-payer" => "x-amz-request-payer",
                "x-amz-sdk-checksum-algorithm" => "x-amz-sdk-checksum-algorithm",
                "x-amz-server-side-encryption" => "x-amz-server-side-encryption",
                "x-amz-server-side-encryption-aws-kms-key-id" => "x-amz-server-side-encryption-aws-kms-key-id",
                "x-amz-server-side-encryption-bucket-key-enabled" => "x-amz-server-side-encryption-bucket-key-enabled",
                "x-amz-server-side-encryption-context" => "x-amz-server-side-encryption-context",
                "x-amz-server-side-encryption-customer-algorithm" => "x-amz-server-side-encryption-customer-algorithm",
                "x-amz-server-side-encryption-customer-key" => "x-amz-server-side-encryption-customer-key",
                "x-amz-server-side-encryption-customer-key-md5" => "x-amz-server-side-encryption-customer-key-md5",
                "x-amz-source-expected-bucket-owner" => "x-amz-source-expected-bucket-owner",
                "x-amz-storage-class" => "x-amz-storage-class",
                "x-amz-tagging" => "x-amz-tagging",
                "x-amz-website-redirect-location" => "x-amz-website-redirect-location",
                "x-amz-write-offset-bytes" => "x-amz-write-offset-bytes",
                _ => return HeaderName::from_bytes(name.as_bytes()),
            };
            return Ok(HeaderName::from_static(fixed));
        }
    };
    Ok(standard)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn static_lookup_table_matches_from_bytes_verbatim() {
        for raw in [
            "authorization",
            "cache-control",
            "content-disposition",
            "content-encoding",
            "content-language",
            "content-length",
            "content-type",
            "date",
            "expires",
            "host",
            "if-match",
            "if-modified-since",
            "if-none-match",
            "if-unmodified-since",
            "origin",
            "range",
            "content-md5",
            "x-amz-acl",
            "x-amz-checksum-mode",
            "x-amz-copy-source-server-side-encryption-customer-algorithm",
            "x-amz-copy-source-server-side-encryption-customer-key",
            "x-amz-copy-source-server-side-encryption-customer-key-md5",
            "x-amz-expected-bucket-owner",
            "x-amz-grant-full-control",
            "x-amz-grant-read",
            "x-amz-grant-read-acp",
            "x-amz-grant-write-acp",
            "x-amz-object-lock-event-hold",
            "x-amz-object-lock-event-hold-duration-days",
            "x-amz-object-lock-event-hold-duration-years",
            "x-amz-object-lock-legal-hold",
            "x-amz-object-lock-mode",
            "x-amz-object-lock-retain-until-date",
            "x-amz-request-payer",
            "x-amz-sdk-checksum-algorithm",
            "x-amz-server-side-encryption",
            "x-amz-server-side-encryption-aws-kms-key-id",
            "x-amz-server-side-encryption-bucket-key-enabled",
            "x-amz-server-side-encryption-context",
            "x-amz-server-side-encryption-customer-algorithm",
            "x-amz-server-side-encryption-customer-key",
            "x-amz-server-side-encryption-customer-key-md5",
            "x-amz-source-expected-bucket-owner",
            "x-amz-storage-class",
            "x-amz-tagging",
            "x-amz-website-redirect-location",
            "x-amz-write-offset-bytes",
            "x-amz-unlisted-custom",
        ] {
            let expected = HeaderName::from_bytes(raw.as_bytes()).expect("valid header name");
            assert_eq!(parse(raw).expect("table parse"), expected, "drift on {raw}");
        }
    }
}
