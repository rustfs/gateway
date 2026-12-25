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

//! The `express_host` property (FUZZ-01): S3 Express regional control, zonal data, access point,
//! standard virtual-host, custom domain, and IP-literal resolution plus directory bucket/AP naming.
//!
//! Responsible for: decoding one fuzz input into a host, method, path, and query; running it
//! through [`VirtualHostStyle`], [`LegacyRustfsVirtualHosts`], [`MetaView`], the generated
//! [`RouteTable`], and directory-bucket/access-point name validators; and asserting endpoint
//! classification, bucket isolation, and naming invariants.
//! NOT responsible for: libFuzzer entry points (`fuzz/fuzz_targets/express_host.rs`), authentication
//! (`express_auth.rs`), or codec decoding.
//! Upstream: libFuzzer bytes, committed seeds under `fuzz/seeds/express_host/`, or the stable
//! replay suite. Downstream: `fuzz/fuzz_targets/express_host.rs` and `express_fuzz_replay.rs`.

#![allow(dead_code, unreachable_pub)]

use std::sync::LazyLock;

use http::{HeaderMap, HeaderValue, Method, Request, Uri, header::HOST};
use rustfs_gateway::{
    Addressing, BucketName, ExpressEndpointKind, HostClass, HostQuery, HostResolver, LegacyRustfsVirtualHosts, Limits, MetaView,
    NamePolicy, TargetKind, VirtualHostStyle, WireRequest, is_valid_directory_access_point_alias, is_valid_directory_bucket_name,
    parse_directory_access_point_az, parse_directory_bucket_az,
};
use rustfs_gateway_core::route::{RouteRequestParts, RouteTable, SHADOWING, generated_entries};
use rustfs_gateway_http::HeaderView;

/// Base domains configured on `LegacyRustfsVirtualHosts` (which also recognizes built-in AWS S3
/// Express suffixes automatically).
pub const DOMAINS: [&str; 2] = ["example.com", "storage.internal"];

/// Base domains configured on `VirtualHostStyle`, aligned with `LegacyRustfsVirtualHosts` plus its
/// built-in AWS S3 Express suffixes so both resolvers share the exact same Express domain surface.
const VHOST_DOMAINS: [&str; 6] = [
    "example.com",
    "storage.internal",
    "amazonaws.com",
    "amazonaws.com.cn",
    "c2s.ic.gov",
    "sc2s.sgov.gov",
];

const METHODS: [Method; 5] = [Method::GET, Method::PUT, Method::HEAD, Method::DELETE, Method::POST];
const QUERIES: [&str; 6] = [
    "",
    "session",
    "renameObject",
    "list-type=2",
    "max-directory-buckets=10",
    "uploads",
];

static VHOST: LazyLock<VirtualHostStyle> = LazyLock::new(|| VirtualHostStyle::new(VHOST_DOMAINS).expect("valid domains"));
static LEGACY: LazyLock<LegacyRustfsVirtualHosts> =
    LazyLock::new(|| LegacyRustfsVirtualHosts::new(DOMAINS).expect("valid domains"));
static ROUTES: LazyLock<RouteTable> = LazyLock::new(|| {
    let entries = generated_entries().expect("generated route entries");
    RouteTable::build(entries, &SHADOWING).expect("valid route table")
});

/// Summary returned by [`check`] for seed replay assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCheckOutcome {
    /// Whether `WireRequest::accept` admitted the request head.
    pub accepted: bool,
    /// Host class resolved by `VirtualHostStyle`, when accepted.
    pub host_class: Option<HostClass>,
    /// Express endpoint kind resolved by `VirtualHostStyle`, when accepted.
    pub express_endpoint: Option<ExpressEndpointKind>,
    /// Bucket resolved from the host, when virtual-hosted.
    pub host_bucket: Option<String>,
    /// Operation chosen by the generated route table, when accepted.
    pub routed_op: Option<&'static str>,
}

fn take_bytes<'a>(input: &mut &'a [u8], max_len: usize) -> &'a [u8] {
    let Some((&len, rest)) = input.split_first() else {
        return b"";
    };
    let n = usize::from(len).min(max_len).min(rest.len());
    let (head, tail) = rest.split_at(n);
    *input = tail;
    head
}

fn sanitize_path(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len().saturating_add(1));
    out.push('/');
    for &b in raw {
        if b.is_ascii_graphic() && !matches!(b, b'?' | b'#') {
            out.push(char::from(b));
        }
    }
    out
}

/// Runs the `express_host` property over arbitrary bytes.
pub fn check(input: &[u8]) -> HostCheckOutcome {
    let mut rest = input;
    let mode = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();
    let method_idx = usize::from(rest.first().copied().unwrap_or(0)) % METHODS.len();
    rest = rest.get(1..).unwrap_or_default();
    let query_idx = usize::from(rest.first().copied().unwrap_or(0)) % QUERIES.len();
    rest = rest.get(1..).unwrap_or_default();

    let raw_label = take_bytes(&mut rest, 96);
    let raw_zone = take_bytes(&mut rest, 24);
    let raw_region = take_bytes(&mut rest, 24);
    let raw_path = take_bytes(&mut rest, 96);

    let label = String::from_utf8_lossy(raw_label);
    let zone = String::from_utf8_lossy(raw_zone);
    let region = String::from_utf8_lossy(raw_region);

    // 1. Naming invariants: validity and AZ extraction must agree on every input.
    assert_eq!(
        is_valid_directory_bucket_name(&label),
        parse_directory_bucket_az(&label).is_some(),
        "directory bucket validity and AZ parser must agree on {label:?}"
    );
    assert_eq!(
        is_valid_directory_access_point_alias(&label),
        parse_directory_access_point_az(&label).is_some(),
        "directory access point validity and AZ parser must agree on {label:?}"
    );
    if is_valid_directory_bucket_name(&label) {
        assert!(
            BucketName::materialize(&label, &NamePolicy::default()).is_ok(),
            "AwsNameValidator must accept valid directory bucket {label:?}"
        );
    }

    // 2. Construct host across structured S3 Express shapes and arbitrary raw bytes.
    let domain = DOMAINS[usize::from(mode >> 5) % DOMAINS.len()];
    let host_bytes: Vec<u8> = match mode & 0x07 {
        0 => format!("s3express-control.{region}.{domain}").into_bytes(),
        1 => format!("{label}.s3express-{zone}.{region}.{domain}").into_bytes(),
        2 => format!("{label}--{zone}--xa-s3.s3express-{zone}.{region}.{domain}").into_bytes(),
        3 => format!("{label}--{zone}--x-s3.s3.{region}.{domain}").into_bytes(),
        4 => format!("s3.{region}.{domain}").into_bytes(),
        5 => format!("{label}.{domain}:9000").into_bytes(),
        6 => b"127.0.0.1:9000".to_vec(),
        _ => raw_label.to_vec(),
    };

    let Ok(host_header) = HeaderValue::from_bytes(&host_bytes) else {
        return HostCheckOutcome {
            accepted: false,
            host_class: None,
            express_endpoint: None,
            host_bucket: None,
            routed_op: None,
        };
    };

    let path = sanitize_path(raw_path);
    let query_str = QUERIES[query_idx];
    let target = if query_str.is_empty() {
        path.clone()
    } else {
        format!("{path}?{query_str}")
    };
    let Ok(uri) = Uri::try_from(target.as_str()) else {
        return HostCheckOutcome {
            accepted: false,
            host_class: None,
            express_endpoint: None,
            host_bucket: None,
            routed_op: None,
        };
    };

    let method = METHODS[method_idx].clone();
    let Ok(request) = Request::builder()
        .method(method.clone())
        .uri(uri)
        .header(HOST, host_header)
        .body(())
    else {
        return HostCheckOutcome {
            accepted: false,
            host_class: None,
            express_endpoint: None,
            host_bucket: None,
            routed_op: None,
        };
    };

    let Ok(wire) = WireRequest::accept(request, &Limits::default()) else {
        return HostCheckOutcome {
            accepted: false,
            host_class: None,
            express_endpoint: None,
            host_bucket: None,
            routed_op: None,
        };
    };

    let query = HostQuery {
        host: wire.host(),
        method: wire.method(),
        path: wire.raw_path().as_str(),
    };
    let resolved = VHOST.resolve(&query);
    let legacy_resolved = LEGACY.resolve(&query);

    // 3. Express invariants on VirtualHostStyle and LegacyRustfsVirtualHosts.
    assert_eq!(
        resolved.host_class,
        legacy_resolved.host_class,
        "VirtualHostStyle and LegacyRustfsVirtualHosts must agree on HostClass for {:?}",
        wire.host().as_str()
    );
    assert_eq!(
        resolved.express_endpoint,
        legacy_resolved.express_endpoint,
        "VirtualHostStyle and LegacyRustfsVirtualHosts must agree on ExpressEndpointKind for {:?}",
        wire.host().as_str()
    );

    match &resolved.express_endpoint {
        Some(ExpressEndpointKind::RegionalControl) => {
            assert_eq!(resolved.host_class, HostClass::S3Express);
            assert_eq!(resolved.addressing, Addressing::Path);
            assert!(resolved.bucket().is_none(), "regional control host must never be virtual-hosted");
            assert!(
                matches!(resolved.target, TargetKind::Service | TargetKind::Bucket),
                "regional control host must never classify object targets"
            );
        }
        Some(ExpressEndpointKind::ZonalData { zone_id }) => {
            assert_eq!(resolved.host_class, HostClass::S3Express);
            assert!(matches!(resolved.addressing, Addressing::VirtualHosted { .. }));
            assert_ne!(zone_id, "control", "control must never resolve as ZonalData");
            let bucket = resolved.bucket().expect("zonal data host must carry a bucket");
            assert_eq!(
                parse_directory_bucket_az(bucket.as_str()),
                Some(zone_id.as_str()),
                "zonal data bucket AZ must match endpoint zone"
            );
        }
        Some(ExpressEndpointKind::AccessPoint { alias, zone_id }) => {
            assert_eq!(resolved.host_class, HostClass::S3Express);
            assert!(matches!(resolved.addressing, Addressing::VirtualHosted { .. }));
            assert_eq!(
                parse_directory_access_point_az(alias),
                Some(zone_id.as_str()),
                "access point alias zone must match endpoint zone"
            );
        }
        None => {
            assert_eq!(
                resolved.host_class,
                HostClass::Standard,
                "non-Express host must never classify as HostClass::S3Express"
            );
        }
    }

    // Legacy plain S3 host with `--x-s3` suffix must NEVER classify as S3Express.
    if (mode & 0x07) == 3 {
        assert_eq!(resolved.host_class, HostClass::Standard);
        assert!(resolved.express_endpoint.is_none());
    }

    // 4. Exercise MetaView extraction and route table dispatch.
    let _ = MetaView::addressed_with(&wire, resolved.target, resolved.bucket().cloned(), &NamePolicy::default());

    let headers = HeaderMap::new();
    let header_view = HeaderView::new(&headers);
    let parts = RouteRequestParts {
        method: wire.method(),
        path: wire.raw_path().as_str(),
        target: resolved.target,
        host_class: resolved.host_class,
        arn_form: None,
        query: wire.query(),
        headers: header_view,
        host_named_bucket: resolved.bucket().is_some(),
    };
    let routed_op = ROUTES.resolve(&parts).map(|entry| entry.op_name);

    // Regional control GET / must dispatch ListDirectoryBuckets, never ListBuckets.
    if matches!(resolved.express_endpoint, Some(ExpressEndpointKind::RegionalControl))
        && *wire.method() == Method::GET
        && resolved.target == TargetKind::Service
        && query_str.is_empty()
    {
        assert_eq!(routed_op, Some("ListDirectoryBuckets"));
    }

    // Standard host PUT /b/k?renameObject must never dispatch RenameObject.
    if resolved.host_class == HostClass::Standard && *wire.method() == Method::PUT && query_str == "renameObject" {
        assert_ne!(routed_op, Some("RenameObject"));
    }

    let host_bucket = resolved.bucket().map(|b| b.as_str().to_owned());
    HostCheckOutcome {
        accepted: true,
        host_class: Some(resolved.host_class),
        express_endpoint: resolved.express_endpoint,
        host_bucket,
        routed_op,
    }
}
