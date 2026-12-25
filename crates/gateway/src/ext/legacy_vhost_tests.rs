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

//! Legacy RustFS's virtual-host reading (rustfs/gateway#1136), pinned to its answers.
//!
//! Responsible for: every reading measured on a legacy build with
//! `RUSTFS_SERVER_DOMAINS=example.com:9411,example.com:9000,s3.local`, and the domain lists legacy
//! RustFS refuses at start-up.
//! NOT responsible for: where the pipeline answers a refusal (`crate::legacy_addressing`), or the
//! objects reached (`compat/sut`'s cases).
//! Upstream: the parent module. Downstream: nothing; this is a leaf test module.

#![allow(clippy::expect_used, clippy::panic)]

use http::Method;
use rustfs_gateway_core::{ExpressEndpointKind, TargetKind};

use super::*;
use crate::ext::host::{Addressing, VhostHint};

fn measured() -> LegacyRustfsVirtualHosts {
    LegacyRustfsVirtualHosts::new(["example.com:9411", "example.com:9000", "s3.local"]).expect("RustFS's list")
}

/// What `resolver` reads `method path` with `Host: host` as: the host-named bucket, or `None` for
/// path style, and the refusal, if any.
fn read(
    resolver: &LegacyRustfsVirtualHosts,
    method: Method,
    path: &str,
    host: &str,
) -> (Option<String>, TargetKind, Option<HostRefusal>) {
    let request = http::Request::builder()
        .method(method.clone())
        .uri(path)
        .header("host", host)
        .body(())
        .expect("a valid request");
    let effective = rustfs_gateway_http::effective_host(&request).expect("an acceptable host");
    let query = HostQuery {
        host: &effective,
        path,
        method: &method,
    };
    let resolved = resolver.resolve(&query);
    let bucket = match &resolved.addressing {
        Addressing::VirtualHosted { bucket, region } => {
            assert_eq!(region, &None, "legacy RustFS reads no region out of a host");
            Some(bucket.as_str().to_owned())
        }
        Addressing::Path => None,
    };
    (bucket, resolved.target, resolver.refusal(&query))
}

fn bucket(host: &str) -> Option<String> {
    read(&measured(), Method::GET, "/k", host).0
}

/// Positive — a host under a domain names the bucket in front of it, whatever port either names.
#[test]
fn a_host_under_a_domain_names_its_bucket_whatever_the_port() {
    for host in [
        "vhb.example.com:9411",
        "vhb.example.com",
        "vhb.example.com:9000",
        "vhb.example.com:1234",
        "vhb.s3.local",
    ] {
        assert_eq!(
            read(&measured(), Method::GET, "/k", host),
            (Some("vhb".to_owned()), TargetKind::Object, None),
            "{host}"
        );
    }
    assert_eq!(read(&measured(), Method::GET, "/", "vhb.example.com").1, TargetKind::Bucket);
}

/// Positive — the whole prefix is the bucket: a dotted bucket, and no region label read out of it.
#[test]
fn the_whole_prefix_is_the_bucket() {
    assert_eq!(bucket("my.dotted.bkt.example.com:9411").as_deref(), Some("my.dotted.bkt"));
    assert_eq!(bucket("vhb.s3.us-west-2.example.com:9411").as_deref(), Some("vhb.s3.us-west-2"));
}

/// Positive — a host no domain matches is its own bucket when, lower-cased, it is a bucket name.
#[test]
fn a_bucket_shaped_host_outside_every_domain_is_a_bucket() {
    assert_eq!(bucket("localhost").as_deref(), Some("localhost"));
    assert_eq!(bucket("other.domain.org").as_deref(), Some("other.domain.org"));
    assert_eq!(bucket("Ex-Ample.COM").as_deref(), Some("ex-ample.com"));
}

/// Positive — the domain itself, an address, and a host whose port makes it no bucket name, are
/// read path-style.
#[test]
fn an_endpoint_an_address_or_a_host_with_a_port_is_path_style() {
    for host in [
        "example.com:9411",
        "example.com",
        "s3.local",
        "localhost:9411",
        "127.0.0.1:9411",
        "[::1]:9411",
        "10.0.0.1",
    ] {
        assert_eq!(read(&measured(), Method::GET, "/vhb/k", host), (None, TargetKind::Object, None), "{host}");
    }
}

/// Positive — RustFS keeps each domain as written and drops a later repeat of its name.
#[test]
fn a_later_repeat_of_a_domain_is_dropped() {
    assert_eq!(measured().domains().collect::<Vec<_>>(), ["example.com:9411", "s3.local"]);
}

/// Negative — a bucket a host names that legacy RustFS's rules refuse is `InvalidBucketName`.
#[test]
fn n_a_refused_host_named_bucket_is_refused() {
    for host in ["VHB.example.com:9411", "Bad_Bkt.example.com:9411", "ab.example.com"] {
        assert_eq!(read(&measured(), Method::GET, "/k", host).2, Some(HostRefusal::RefusedBucket), "{host}");
    }
    // A domain matches case-sensitively, as on legacy RustFS: `vhb.EXAMPLE.com:9411` is under no
    // domain and, with its port, no bucket name, so it is path-style — and its `/k` names the
    // bucket `k`, which the path's own bucket rules refuse (`400 InvalidBucketName` on both).
    assert_eq!(
        read(&measured(), Method::GET, "/k", "vhb.EXAMPLE.com:9411"),
        (None, TargetKind::Bucket, None)
    );
}

/// Negative — a host that is no domain is `InvalidRequest`.
#[test]
fn n_a_host_that_is_no_domain_is_refused() {
    for host in ["my_host:9411", "my_host"] {
        assert_eq!(
            read(&measured(), Method::GET, "/vhb/k", host).2,
            Some(HostRefusal::UnusableHost),
            "{host}"
        );
    }
}

/// Negative — a domain list legacy RustFS refuses at start-up.
#[test]
fn n_a_list_legacy_rustfs_refuses_is_refused() {
    for list in [
        &["exa_mple.com"][..],
        &["example.com:99999"],
        &["example.com:"],
        &["example..com"],
        &[".example.com"],
        &["example.com.:80"],
        &["example.com", "s3.example.com"],
        &["s3.example.com", "example.com:9000"],
    ] {
        assert!(LegacyRustfsVirtualHosts::new(list.iter().copied()).is_err(), "{list:?}");
    }
    assert_eq!(
        LegacyRustfsVirtualHosts::new(["example.com", "s3-example.com"]).map(|hosts| hosts.domains().count()),
        Ok(2),
        "a suffix that is not on a label boundary is another domain"
    );
}

/// Negative — with no domain configured every host is path-style, with the hint `PathStyleOnly`
/// gives a misaddressed request, and nothing is refused.
#[test]
fn n_no_domain_reads_every_host_path_style() {
    let none = LegacyRustfsVirtualHosts::new(Vec::<&str>::new()).expect("an empty list");
    for host in ["vhb.example.com", "my_host", "VHB.example.com", "localhost"] {
        assert_eq!(read(&none, Method::GET, "/k", host), (None, TargetKind::Bucket, None), "{host}");
    }
    let request = http::Request::builder()
        .method(Method::PUT)
        .uri("/")
        .header("host", "vhb.example.com")
        .body(())
        .expect("a valid request");
    let effective = rustfs_gateway_http::effective_host(&request).expect("an acceptable host");
    let resolved = none.resolve(&HostQuery {
        host: &effective,
        path: "/",
        method: &Method::PUT,
    });
    assert_eq!(resolved.diagnostic, Some(VhostHint::LooksLikeVhostButNotConfigured));
}

#[test]
fn an_already_selected_host_names_a_bucket_or_path_style() {
    let resolver = measured();
    for (host, expected) in [
        ("my.dotted.bkt.example.com:9411", Some("my.dotted.bkt")),
        ("Ex-Ample.COM", Some("ex-ample.com")),
        ("example.com", None),
        ("localhost:9411", None),
        ("127.0.0.1:9411", None),
        ("::1", None),
    ] {
        let bucket = resolver.bucket_for_host_header(host).expect("a usable host");
        assert_eq!(bucket.as_ref().map(BucketName::as_str), expected, "{host}");
    }
    assert_eq!(resolver.bucket_for_host_header("VHB.example.com"), Err(HostRefusal::RefusedBucket));
    assert_eq!(resolver.bucket_for_host_header("my_host"), Err(HostRefusal::UnusableHost));
    let none = LegacyRustfsVirtualHosts::new([] as [&str; 0]).expect("an empty list");
    assert_eq!(none.bucket_for_host_header("vhb.example.com"), Ok(None));
}

/// Positive — built-in AWS S3 Express suffixes resolve as Express even when no custom server
/// domains are configured, while ordinary `*.s3.amazonaws.com` and non-Express hosts stay path-style.
#[test]
fn builtin_aws_express_suffixes_resolve_without_configured_domains() {
    let none = LegacyRustfsVirtualHosts::new([] as [&str; 0]).expect("an empty list");

    let resolve = |method: Method, path: &str, host: &str| {
        let request = http::Request::builder()
            .method(method.clone())
            .uri(path)
            .header("host", host)
            .body(())
            .expect("a valid request");
        let effective = rustfs_gateway_http::effective_host(&request).expect("an acceptable host");
        let query = HostQuery {
            host: &effective,
            path,
            method: &method,
        };
        let resolved = none.resolve(&query);
        let refusal = none.refusal(&query);
        let signing = none.signing_bucket(&query, &resolved);
        (resolved, refusal, signing)
    };

    for suffix in ["amazonaws.com", "amazonaws.com.cn", "c2s.ic.gov", "sc2s.sgov.gov"] {
        let control = format!("s3express-control.us-east-1.{suffix}");
        let (resolved, refusal, signing) = resolve(Method::GET, "/", &control);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::S3Express, "{control}");
        assert_eq!(resolved.express_endpoint, Some(ExpressEndpointKind::RegionalControl), "{control}");
        assert_eq!(resolved.target, TargetKind::Service, "{control}");
        assert_eq!(refusal, None, "{control}");
        assert_eq!(signing, None, "{control}");
        assert_eq!(none.bucket_for_host_header(&control), Ok(None), "{control}");

        let zonal = format!("app--use1-az1--x-s3.s3express-use1-az1.us-east-1.{suffix}:9000");
        let (resolved, refusal, signing) = resolve(Method::GET, "/obj.txt", &zonal);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::S3Express, "{zonal}");
        assert_eq!(
            resolved.express_endpoint,
            Some(ExpressEndpointKind::ZonalData {
                zone_id: "use1-az1".to_owned(),
            }),
            "{zonal}"
        );
        assert_eq!(resolved.bucket().map(BucketName::as_str), Some("app--use1-az1--x-s3"), "{zonal}");
        assert_eq!(resolved.region(), Some("us-east-1"), "{zonal}");
        assert_eq!(resolved.target, TargetKind::Object, "{zonal}");
        assert_eq!(refusal, None, "{zonal}");
        assert_eq!(signing, None, "{zonal}");

        let ap = format!("myap--use1-az1--xa-s3.s3express-use1-az1.us-east-1.{suffix}");
        let (resolved, refusal, signing) = resolve(Method::HEAD, "/", &ap);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::S3Express, "{ap}");
        assert_eq!(
            resolved.express_endpoint,
            Some(ExpressEndpointKind::AccessPoint {
                alias: "myap--use1-az1--xa-s3".to_owned(),
                zone_id: "use1-az1".to_owned(),
            }),
            "{ap}"
        );
        assert_eq!(resolved.bucket().map(BucketName::as_str), Some("myap--use1-az1--xa-s3"), "{ap}");
        assert_eq!(refusal, None, "{ap}");
        assert_eq!(signing, None, "{ap}");

        // RegionalControl fails closed on general-purpose buckets / malformed directory names
        // (RefusedBucket) and object paths (UnusableHost).
        for (bad_path, expected_refusal) in [
            ("/gp-bucket", HostRefusal::RefusedBucket),
            ("/gp-bucket/", HostRefusal::RefusedBucket),
            ("/bad--x-s3", HostRefusal::RefusedBucket),
            ("/gp-bucket/k", HostRefusal::UnusableHost),
            ("/app--use1-az1--x-s3/k", HostRefusal::UnusableHost),
        ] {
            let (resolved, refusal, signing) = resolve(Method::GET, bad_path, &control);
            assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::Standard, "{control} {bad_path}");
            assert_eq!(resolved.express_endpoint, None, "{control} {bad_path}");
            assert_eq!(refusal, Some(expected_refusal), "{control} {bad_path}");
            assert_eq!(signing, None, "{control} {bad_path}");
        }
    }

    // Non-Express AWS hosts remain path-style when no domains are configured.
    for non_express in [
        "bucket.s3.amazonaws.com",
        "app--use1-az1--x-s3.s3.us-east-1.amazonaws.com",
        "s3.us-east-1.amazonaws.com",
        "vhb.example.com",
        "localhost",
    ] {
        let (resolved, refusal, signing) = resolve(Method::GET, "/b/k", non_express);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::Standard, "{non_express}");
        assert_eq!(resolved.express_endpoint, None, "{non_express}");
        assert_eq!(resolved.bucket(), None, "{non_express}");
        assert_eq!(refusal, None, "{non_express}");
        assert_eq!(signing, None, "{non_express}");
    }
}

/// Positive — mixed-case S3 Express `Host` headers match case-insensitively on both built-in AWS
/// suffixes and configured domains while preserving the exact wire case in `raw_for_signing()`.
#[test]
fn mixed_case_express_hosts_match_while_preserving_raw_for_signing() {
    let none = LegacyRustfsVirtualHosts::new([] as [&str; 0]).expect("an empty list");
    let configured = measured();

    for (resolver, domain) in [
        (&none, "AMAZONAWS.COM"),
        (&configured, "AMAZONAWS.COM"),
        (&configured, "EXAMPLE.COM"),
    ] {
        let control = format!("S3EXPRESS-CONTROL.US-EAST-1.{domain}:9000");
        let req = http::Request::builder()
            .method(Method::GET)
            .uri("/")
            .header("host", &control)
            .body(())
            .expect("valid request");
        let effective = rustfs_gateway_http::effective_host(&req).expect("acceptable host");
        assert_eq!(effective.raw_for_signing().as_str(), control);
        let query = HostQuery {
            host: &effective,
            path: "/",
            method: &Method::GET,
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::S3Express, "{control}");
        assert_eq!(resolved.express_endpoint, Some(ExpressEndpointKind::RegionalControl), "{control}");
        assert_eq!(resolved.target, TargetKind::Service, "{control}");
        assert_eq!(resolver.refusal(&query), None, "{control}");
        assert_eq!(resolver.signing_bucket(&query, &resolved), None, "{control}");

        let zonal = format!("App--USE1-AZ1--x-s3.S3EXPRESS-USE1-AZ1.US-EAST-1.{domain}:9000");
        let req = http::Request::builder()
            .method(Method::GET)
            .uri("/dir/key")
            .header("host", &zonal)
            .body(())
            .expect("valid request");
        let effective = rustfs_gateway_http::effective_host(&req).expect("acceptable host");
        assert_eq!(effective.raw_for_signing().as_str(), zonal);
        let query = HostQuery {
            host: &effective,
            path: "/dir/key",
            method: &Method::GET,
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::S3Express, "{zonal}");
        assert_eq!(
            resolved.express_endpoint,
            Some(ExpressEndpointKind::ZonalData {
                zone_id: "use1-az1".to_owned(),
            }),
            "{zonal}"
        );
        assert_eq!(resolved.bucket().map(BucketName::as_str), Some("app--use1-az1--x-s3"), "{zonal}");
        assert_eq!(resolved.region(), Some("us-east-1"), "{zonal}");
        assert_eq!(resolver.refusal(&query), None, "{zonal}");
        assert_eq!(resolver.signing_bucket(&query, &resolved), None, "{zonal}");

        let ap = format!("MyAp--USE1-AZ1--xa-s3.S3EXPRESS-USE1-AZ1.US-EAST-1.{domain}");
        let req = http::Request::builder()
            .method(Method::HEAD)
            .uri("/")
            .header("host", &ap)
            .body(())
            .expect("valid request");
        let effective = rustfs_gateway_http::effective_host(&req).expect("acceptable host");
        assert_eq!(effective.raw_for_signing().as_str(), ap);
        let query = HostQuery {
            host: &effective,
            path: "/",
            method: &Method::HEAD,
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::S3Express, "{ap}");
        assert_eq!(
            resolved.express_endpoint,
            Some(ExpressEndpointKind::AccessPoint {
                alias: "myap--use1-az1--xa-s3".to_owned(),
                zone_id: "use1-az1".to_owned(),
            }),
            "{ap}"
        );
        assert_eq!(resolved.bucket().map(BucketName::as_str), Some("myap--use1-az1--xa-s3"), "{ap}");
        assert_eq!(resolver.refusal(&query), None, "{ap}");
    }
}

/// Negative — malformed or zone-mismatched Express hostnames (including `<= 63`-char hosts that
/// would otherwise look like valid dotted CNAME buckets or fall through to path-style serving)
/// fail closed with `HostRefusal::UnusableHost` (`400 InvalidRequest`) both when `self.domains`
/// is empty (for built-in AWS Express suffixes) and when `self.domains` is non-empty.
#[test]
fn n_malformed_access_point_never_falls_back_to_cname_bucket() {
    let none = LegacyRustfsVirtualHosts::new([] as [&str; 0]).expect("an empty list");
    let configured = measured();

    // Every sample is <= 63 chars so the legacy dotted-CNAME fallback would accept it as a bucket
    // if `MalformedExpress` fell through. Covers malformed/mismatched `--xa-s3`, wrong-AZ `--x-s3`,
    // plain non-directory labels, reserved prefixes, and invalid underscore labels.
    let builtin_malformed_hosts = [
        "bad--xa-s3.s3express-use1-az1.us-east-1.amazonaws.com",
        "BAD--XA-S3.S3EXPRESS-USE1-AZ1.US-EAST-1.AMAZONAWS.COM",
        "ap--usw2-az2--xa-s3.s3express-use1-az1.us-east-1.amazonaws.com",
        "b--usw2-az2--x-s3.s3express-use1-az1.us-east-1.amazonaws.com",
        "bad--x-s3.s3express-use1-az1.us-east-1.amazonaws.com",
        "plain.s3express-use1-az1.us-east-1.amazonaws.com",
        "b.s3express-control.us-east-1.amazonaws.com",
        "s3express-use1-az1.us-east-1.amazonaws.com",
        "a--z--x-s3.s3express-bad--zone.us-east-1.amazonaws.com",
    ];
    let configured_malformed_hosts = [
        "bad--xa-s3.s3express-use1-az1.us-east-1.example.com",
        "BAD--XA-S3.S3EXPRESS-USE1-AZ1.US-EAST-1.EXAMPLE.COM",
        "sthree-b.s3express-use1-az1.us-east-1.example.com",
        "bad_bkt.s3express-use1-az1.us-east-1.example.com",
        "b.s3express-control.us-east-1.s3.example.com",
        "s3express-use1-az1.us-east-1.example.com",
        "a--z--x-s3.s3express-bad--zone.us-east-1.example.com",
    ];
    let long_malformed_hosts = [
        "mybucket--use1-az4--x-s3.s3express-control.us-east-1.s3.example.com",
        "mybucket--use1-az4--x-s3.s3express-control.us-east-1.s3.amazonaws.com",
    ];

    let assert_refused_any_len = |resolver: &LegacyRustfsVirtualHosts, host: &str| {
        let req = http::Request::builder()
            .method(Method::GET)
            .uri("/bucket/key")
            .header("host", host)
            .body(())
            .expect("valid request");
        let effective = rustfs_gateway_http::effective_host(&req).expect("acceptable host");
        let query = HostQuery {
            host: &effective,
            path: "/bucket/key",
            method: &Method::GET,
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.host_class, rustfs_gateway_core::HostClass::Standard, "{host}");
        assert_eq!(resolved.express_endpoint, None, "{host}");
        assert_eq!(resolved.addressing, Addressing::Path, "{host}");
        assert_eq!(resolved.bucket(), None, "{host}");
        assert_eq!(resolver.refusal(&query), Some(HostRefusal::UnusableHost), "{host}");
        assert_eq!(resolver.signing_bucket(&query, &resolved), None, "{host}");
        assert_eq!(resolver.bucket_for_host_header(host), Err(HostRefusal::UnusableHost), "{host}");
    };
    let assert_refused = |resolver: &LegacyRustfsVirtualHosts, host: &str| {
        assert!(host.len() <= 63, "fixture must exercise <= 63 char CNAME fallback: {host}");
        assert_refused_any_len(resolver, host);
    };

    for host in builtin_malformed_hosts {
        assert_refused(&none, host);
        assert_refused(&configured, host);
    }
    for host in configured_malformed_hosts {
        assert_refused(&configured, host);
    }
    assert_refused_any_len(&configured, long_malformed_hosts[0]);
    assert_refused_any_len(&none, long_malformed_hosts[1]);
    assert_refused_any_len(&configured, long_malformed_hosts[1]);

    // Ordinary `s3express-control.s3.<domain>` and single-label `s3express-control.<domain>`
    // hosts are preserved as non-Express buckets (never hijacked as RegionalControl or refused).
    for (host, expected_bucket) in [
        ("s3express-control.example.com", "s3express-control"),
        ("s3express-control.s3.example.com", "s3express-control.s3"),
        ("s3express-control.s3.us-east-1.example.com", "s3express-control.s3.us-east-1"),
    ] {
        assert_eq!(
            read(&configured, Method::GET, "/k", host),
            (Some(expected_bucket.to_owned()), TargetKind::Object, None),
            "{host}"
        );
    }
}

#[test]
fn strict_profile_only_resolves_buckets_under_configured_domains() {
    let resolver = measured().configured_domains_only();
    assert_eq!(read(&resolver, Method::GET, "/a", "bucket.example.com").0.as_deref(), Some("bucket"));
    for host in ["another.test", "bucket.notexample.com"] {
        assert_eq!(read(&resolver, Method::GET, "/a", host).2, Some(HostRefusal::UnusableHost));
    }
}

#[test]
fn signing_keeps_refused_prefixes_but_not_invalid_cname_candidates() {
    let resolver = measured();
    let strict = resolver.clone().configured_domains_only();
    for (resolver, host, routed, signed, refusal) in [
        (
            &resolver,
            "Static.Example.NET",
            Some("static.example.net"),
            Some("static.example.net"),
            None,
        ),
        (&resolver, "Upper.example.com:80", None, Some("Upper"), Some(HostRefusal::RefusedBucket)),
        (&resolver, "xn--bad.example.net", None, None, None),
        (&resolver, "localhost:9000", None, None, None),
        (&resolver, "bad_host", None, None, Some(HostRefusal::UnusableHost)),
        (&strict, "Static.Example.NET", None, None, Some(HostRefusal::UnusableHost)),
    ] {
        let request = http::Request::builder().header("host", host).body(()).expect("valid request");
        let effective = rustfs_gateway_http::effective_host(&request).expect("accepted host");
        let query = HostQuery {
            host: &effective,
            path: "/path/key",
            method: &Method::GET,
        };
        let resolved = resolver.resolve(&query);
        assert_eq!(resolved.bucket().map(BucketName::as_str), routed, "{host}");
        assert_eq!(resolver.signing_bucket(&query, &resolved).as_deref(), signed, "{host}");
        assert_eq!(resolver.refusal(&query), refusal, "{host}");
    }
}
