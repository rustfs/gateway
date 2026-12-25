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

//! Virtual-hosted addressing as legacy RustFS reads it (rustfs/gateway#1136): RustFS's domain list,
//! matched with ports ignored, the whole prefix as the bucket, and the CNAME-style fallback.
//!
//! Responsible for: [`LegacyRustfsVirtualHosts`], the RustFS profile's
//! [`HostResolver`](crate::HostResolver), and [`LegacyDomainError`], the start-up refusal of a
//! domain list RustFS itself would refuse.
//! NOT responsible for: the default resolvers ([`crate::VirtualHostStyle`],
//! [`crate::PathStyleOnly`]), the path split, or where a refusal is answered
//! (`crate::legacy_addressing`).
//! Upstream: `crate::ext::host`. Downstream: a RustFS-profile assembly's host resolver.
//!
//! # What legacy RustFS does, measured on a legacy build
//!
//! RustFS keeps each configured domain as written, a listener port included, and drops a later
//! entry whose name without its port repeats an earlier one's (`rustfs/src/server/http.rs:175-192`
//! on rustfs/rustfs `e870a6d25b`, rustfs/rustfs#7051); a domain that is not one, or that equals or
//! is a subdomain of another, stops it at start-up. A host that is an IP address or a socket
//! address is read path-style. Otherwise, with the port ignored on both sides, a host equal to a
//! domain is read path-style, and a host ending in `.` and a domain names the bucket in front of
//! it — the whole prefix, dots and case kept, judged by the bucket rules afterwards. A host no
//! domain matches is refused `400 InvalidRequest` unless it is a domain (labels of letters, digits
//! and `-`, an optional port); a domain that, lower-cased, is a bucket name is that bucket
//! (CNAME-style addressing), and any other is read path-style — `localhost:9000` among them,
//! because a port is never part of a bucket name. With no domain configured, every host is read
//! path-style, exactly as [`crate::PathStyleOnly`] reads it.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rustfs_gateway_core::HostClass;
use rustfs_gateway_types::{BucketName, LegacyRustfsNameValidator, NamePolicy};

use crate::ext::host::{HostQuery, HostRefusal, HostResolver, ResolvedHost, target_of_path, vhost_hint};
use crate::ext::vhost::{ExpressPrefix, parse_express_prefix, regional_control_target, target_of_vhost_path};

/// Why a domain list cannot be what legacy RustFS reads hosts against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LegacyDomainError {
    /// An entry is not a domain: an empty label, a byte other than a letter, a digit, `-` or `.`,
    /// or a port that is not a 16-bit number.
    NotADomain,
    /// Two entries name the same host, or one is a subdomain of another, once ports are ignored.
    Overlapping,
}

impl std::fmt::Display for LegacyDomainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotADomain => "a server domain must be a domain name, with an optional port",
            Self::Overlapping => "two server domains name the same host, or one is a subdomain of another",
        })
    }
}

impl std::error::Error for LegacyDomainError {}

/// Reads virtual-hosted addressing as legacy RustFS reads it, for a deployment in front of RustFS.
///
/// Built from the same list RustFS reads `RUSTFS_SERVER_DOMAINS` into; see the module
/// documentation for what it reads, and [`crate::HostResolver::refusal`] for the two refusals it
/// makes. A bucket a host names is held to legacy RustFS's bucket rules
/// ([`LegacyRustfsNameValidator`]).
///
/// Legacy-compat (rustfs/backlog#2684): the whole prefix in front of a domain as the bucket, and
/// any bucket-shaped host outside every domain as a bucket of its own, let a host select a bucket
/// its owner never configured, and give one bucket as many spellings as it has dotted names. Kept
/// so a RustFS client's host reaches the bucket it reaches today; the intended future behaviour is
/// [`crate::VirtualHostStyle`], whose reading is label-exact and has no fallback.
#[derive(Clone, Debug)]
pub struct LegacyRustfsVirtualHosts {
    /// As configured, ports kept, in order, a later repeat of a name dropped.
    domains: Box<[Box<str>]>,
    configured_only: bool,
    /// Legacy RustFS's bucket rules, which a host-named bucket is materialised under.
    names: NamePolicy,
}

/// How legacy RustFS reads one host.
enum Reading<'a> {
    /// Path-style: the bucket, if any, is the path's.
    Path,
    /// The host names this bucket, not yet judged.
    Bucket(&'a str),
    /// An unmatched domain is a bucket only if its lowercase spelling is valid.
    Cname,
    /// S3 Express regional control endpoint: `s3express-control.<region>.<domain>`.
    ExpressControl,
    /// S3 Express zonal data endpoint: `<bucket>.s3express-<zone-id>.<region>.<domain>`.
    ExpressZonal {
        bucket: String,
        zone_id: String,
        region: String,
    },
    /// S3 Express directory access point endpoint: `<alias>.s3express-<zone-id>.<region>.<domain>`.
    ExpressAccessPoint { alias: String, zone_id: String, region: String },
    /// The host is no domain: `400 InvalidRequest`.
    Unusable,
}

/// Built-in AWS S3 Express domain suffixes matched even when no custom server domains are
/// configured, so AWS SDKs targeting standard S3 Express endpoints work out of the box without
/// altering non-Express path-style resolution.
const BUILTIN_EXPRESS_DOMAINS: [&str; 4] = ["amazonaws.com", "amazonaws.com.cn", "c2s.ic.gov", "sc2s.sgov.gov"];

/// Fast zero-allocation pre-filter: every S3 Express host shape carries an `s3express-` label
/// (matched ASCII case-insensitively), so ordinary hosts skip allocating a lowercased copy.
fn may_be_express_host(text: &str) -> bool {
    text.as_bytes()
        .windows(b"s3express-".len())
        .any(|window| window.eq_ignore_ascii_case(b"s3express-"))
}

fn reading_from_express_prefix(prefix_lower: &str) -> Option<Reading<'static>> {
    match parse_express_prefix(prefix_lower)? {
        ExpressPrefix::RegionalControl => Some(Reading::ExpressControl),
        ExpressPrefix::ZonalData { bucket, zone_id, region } => Some(Reading::ExpressZonal {
            bucket: bucket.to_owned(),
            zone_id: zone_id.to_owned(),
            region: region.to_owned(),
        }),
        ExpressPrefix::AccessPoint { alias, zone_id, region } => Some(Reading::ExpressAccessPoint {
            alias: alias.to_owned(),
            zone_id: zone_id.to_owned(),
            region: region.to_owned(),
        }),
        ExpressPrefix::MalformedExpress => Some(Reading::Unusable),
    }
}

fn strip_suffix_ignore_ascii_case<'a>(host_lower: &'a str, domain: &str) -> Option<&'a str> {
    let split = host_lower.len().checked_sub(domain.len())?;
    if !host_lower.is_char_boundary(split) {
        return None;
    }
    let (prefix, suffix) = host_lower.split_at(split);
    suffix.eq_ignore_ascii_case(domain).then(|| prefix.strip_suffix('.'))?
}

fn match_express_suffix(host_lower: &str, domains: &[&str]) -> Option<Reading<'static>> {
    for domain in domains {
        if let Some(prefix) = strip_suffix_ignore_ascii_case(host_lower, domain)
            && let Some(reading) = reading_from_express_prefix(prefix)
        {
            return Some(reading);
        }
    }
    None
}

impl LegacyRustfsVirtualHosts {
    /// Builds the reading of one RustFS domain list.
    ///
    /// # Errors
    ///
    /// [`LegacyDomainError`] for an entry legacy RustFS would refuse at start-up.
    pub fn new<I, S>(domains: I) -> Result<Self, LegacyDomainError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut seen = BTreeSet::new();
        let mut kept: Vec<Box<str>> = Vec::new();
        for domain in domains {
            let domain = domain.as_ref();
            if seen.insert(strip_port(domain).to_owned()) {
                kept.push(domain.into());
            }
        }
        for (index, domain) in kept.iter().enumerate() {
            if !is_domain(domain) {
                return Err(LegacyDomainError::NotADomain);
            }
            if kept.iter().take(index).any(|earlier| overlaps(domain, earlier)) {
                return Err(LegacyDomainError::Overlapping);
            }
        }
        Ok(Self {
            domains: kept.into_boxed_slice(),
            configured_only: false,
            names: NamePolicy::default().with_validator(Arc::new(LegacyRustfsNameValidator)),
        })
    }

    /// Refuse an unknown domain instead of inferring a CNAME bucket from it.
    /// Without configured domains all requests remain path-style.
    #[must_use]
    pub fn configured_domains_only(mut self) -> Self {
        self.configured_only = true;
        self
    }

    /// The configured domains, as kept.
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.domains.iter().map(AsRef::as_ref)
    }

    /// Reads the host value already selected by a RustFS caller. Returns the host-named bucket,
    /// or `None` when the path names the bucket. The caller owns header and authority selection.
    ///
    /// # Errors
    ///
    /// Returns [`HostRefusal::UnusableHost`] for an unusable domain and [`HostRefusal::RefusedBucket`]
    /// when the prefix of a configured domain is an invalid bucket name.
    pub fn bucket_for_host_header(&self, host: &str) -> Result<Option<BucketName>, HostRefusal> {
        match self.read(host, None) {
            Reading::Path | Reading::ExpressControl => Ok(None),
            Reading::Bucket(label) => BucketName::materialize(label, &self.names)
                .map(Some)
                .map_err(|_| HostRefusal::RefusedBucket),
            Reading::Cname => Ok(self.materialize_cname(host)),
            Reading::ExpressZonal { bucket, .. } => BucketName::materialize(&bucket, &self.names)
                .map(Some)
                .map_err(|_| HostRefusal::RefusedBucket),
            Reading::ExpressAccessPoint { alias, .. } => BucketName::materialize(&alias, &self.names)
                .map(Some)
                .map_err(|_| HostRefusal::RefusedBucket),
            Reading::Unusable => Err(HostRefusal::UnusableHost),
        }
    }

    fn materialize_cname(&self, host: &str) -> Option<BucketName> {
        let lower = host
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
            .then(|| host.to_ascii_lowercase());
        BucketName::materialize(lower.as_deref().unwrap_or(host), &self.names).ok()
    }

    fn read_express(&self, host_lower: &str) -> Option<Reading<'static>> {
        for domain in &self.domains {
            let base = strip_port(domain);
            if let Some(prefix) = strip_suffix_ignore_ascii_case(host_lower, base)
                && let Some(reading) = reading_from_express_prefix(prefix)
            {
                return Some(reading);
            }
        }
        if self.configured_only && !self.domains.is_empty() {
            return None;
        }
        match_express_suffix(host_lower, &BUILTIN_EXPRESS_DOMAINS)
    }

    fn read<'a>(&self, host: &'a str, normalized_bare: Option<&'a str>) -> Reading<'a> {
        if host.parse::<SocketAddr>().is_ok() || host.parse::<IpAddr>().is_ok() {
            return Reading::Path;
        }
        let bare = strip_port(host);
        if let Some(host_lower) = normalized_bare {
            if may_be_express_host(host_lower)
                && let Some(reading) = self.read_express(host_lower)
            {
                return reading;
            }
        } else if may_be_express_host(bare) {
            let bare_lower = bare.to_ascii_lowercase();
            let host_lower = bare_lower.strip_suffix('.').unwrap_or(&bare_lower);
            if let Some(reading) = self.read_express(host_lower) {
                return reading;
            }
        }
        for domain in &self.domains {
            let base = strip_port(domain);
            if bare == base {
                return Reading::Path;
            }
            if let Some(bucket) = bare.strip_suffix(base).and_then(|prefix| prefix.strip_suffix('.')) {
                return Reading::Bucket(bucket);
            }
        }
        if self.domains.is_empty() {
            return Reading::Path;
        }
        if self.configured_only || !is_domain(host) {
            return Reading::Unusable;
        }
        Reading::Cname
    }
}

impl HostResolver for LegacyRustfsVirtualHosts {
    fn resolve(&self, query: &HostQuery<'_>) -> ResolvedHost {
        let raw_host = query.host.raw_for_signing().as_str();
        match self.read(raw_host, Some(query.host.host_without_port())) {
            Reading::ExpressControl => match regional_control_target(query.path) {
                Ok(target) => ResolvedHost::s3_express_control(target),
                Err(_) => ResolvedHost::standard(target_of_path(query.path)),
            },
            Reading::ExpressZonal { bucket, zone_id, region } => match BucketName::materialize(&bucket, &self.names) {
                Ok(bucket) => ResolvedHost::s3_express_zonal(
                    target_of_vhost_path(query.path),
                    bucket,
                    Some(region.into_boxed_str()),
                    zone_id,
                ),
                Err(_) => ResolvedHost::standard(target_of_path(query.path)),
            },
            Reading::ExpressAccessPoint { alias, zone_id, region } => match BucketName::materialize(&alias, &self.names) {
                Ok(bucket) => ResolvedHost::s3_express_access_point(
                    target_of_vhost_path(query.path),
                    bucket,
                    Some(region.into_boxed_str()),
                    alias,
                    zone_id,
                ),
                Err(_) => ResolvedHost::standard(target_of_path(query.path)),
            },
            Reading::Bucket(label) => match BucketName::materialize(label, &self.names) {
                Ok(bucket) => ResolvedHost::virtual_hosted(target_of_vhost_path(query.path), bucket, None),
                Err(_) => ResolvedHost::standard(target_of_path(query.path)),
            },
            Reading::Cname => match self.materialize_cname(raw_host) {
                Some(bucket) => ResolvedHost::virtual_hosted(target_of_vhost_path(query.path), bucket, None),
                None => ResolvedHost::standard(target_of_path(query.path)),
            },
            // With no domain configured legacy RustFS's hint for a misaddressed request applies,
            // as it does to `PathStyleOnly`; with one, it does not.
            Reading::Path if self.domains.is_empty() => {
                ResolvedHost::standard(target_of_path(query.path)).with_diagnostic(vhost_hint(query))
            }
            // A refusal is answered before this reading is routed.
            Reading::Path | Reading::Unusable => ResolvedHost::standard(target_of_path(query.path)),
        }
    }

    fn refusal(&self, query: &HostQuery<'_>) -> Option<HostRefusal> {
        match self.read(query.host.raw_for_signing().as_str(), Some(query.host.host_without_port())) {
            Reading::ExpressControl => regional_control_target(query.path).err(),
            Reading::Bucket(label) => BucketName::validate(label, &self.names)
                .err()
                .map(|_| HostRefusal::RefusedBucket),
            Reading::ExpressZonal { bucket, .. } => BucketName::validate(&bucket, &self.names)
                .err()
                .map(|_| HostRefusal::RefusedBucket),
            Reading::ExpressAccessPoint { alias, .. } => BucketName::validate(&alias, &self.names)
                .err()
                .map(|_| HostRefusal::RefusedBucket),
            Reading::Unusable => Some(HostRefusal::UnusableHost),
            // A rejected CNAME candidate falls back to path style.
            Reading::Path | Reading::Cname => None,
        }
    }

    fn signing_bucket(&self, query: &HostQuery<'_>, resolved: &ResolvedHost) -> Option<String> {
        // S3 Express hosts never accept SigV2 and therefore never emit a SigV2 signing bucket.
        if resolved.host_class == HostClass::S3Express {
            return None;
        }
        if let Some(bucket) = resolved.bucket() {
            return Some(bucket.as_str().to_owned());
        }
        // Legacy RustFS signs a configured prefix even when its bucket rules
        // refuse it. An invalid CNAME candidate or S3 Express host never names
        // a signing bucket.
        match self.read(query.host.raw_for_signing().as_str(), Some(query.host.host_without_port())) {
            Reading::Bucket(label) => Some(label.to_owned()),
            Reading::Unusable
            | Reading::Path
            | Reading::Cname
            | Reading::ExpressControl
            | Reading::ExpressZonal { .. }
            | Reading::ExpressAccessPoint { .. } => None,
        }
    }
}

/// `host` without a trailing `:<port>` that is a 16-bit number; a bracketed address is kept whole.
fn strip_port(host: &str) -> &str {
    if host.ends_with(']') {
        return host;
    }
    match host.rsplit_once(':') {
        Some((name, port))
            if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok() =>
        {
            name
        }
        _ => host,
    }
}

/// Whether `text` is a domain as legacy RustFS reads one: dot-separated non-empty labels of ASCII
/// letters, digits and `-`, and at most one `:` followed by a 16-bit port.
fn is_domain(text: &str) -> bool {
    let name = match text.split_once(':') {
        Some((name, port)) if !port.is_empty() && port.parse::<u16>().is_ok() => name,
        Some(_) => return false,
        None => text,
    };
    // A dot is legal only between two non-empty labels.
    let mut boundary = true;
    for byte in name.bytes() {
        match byte {
            b'.' if !boundary => boundary = true,
            _ if byte.is_ascii_alphanumeric() || byte == b'-' => boundary = false,
            _ => return false,
        }
    }
    !boundary
}

/// Whether two domains compete for one host: equal once ports are ignored, or one a subdomain of
/// the other on a label boundary.
fn overlaps(one: &str, other: &str) -> bool {
    let (one, other) = (strip_port(one), strip_port(other));
    let under = |host: &str, base: &str| host.strip_suffix(base).is_some_and(|prefix| prefix.ends_with('.'));
    one == other || under(one, other) || under(other, one)
}

#[cfg(test)]
#[path = "legacy_vhost_tests.rs"]
mod tests;
