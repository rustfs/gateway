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

//! Fixed-seed and deterministic-mutation replay of all five S3 Express fuzz properties on stable.
//!
//! Responsible for: replaying every committed seed under `fuzz/seeds/express_{host,auth,xml,rename,offset}/`,
//! pinning exact expected outcomes on targeted edge seeds, and driving deterministic pseudo-random
//! mutations through all five properties in the normal `cargo test` gate.
//! NOT responsible for: long-run libFuzzer coverage exploration (`.github/workflows/fuzz-nightly.yml`).
//! Upstream: `crates/gateway/tests/s3_express_runtime/properties/express_*.rs` and `fuzz/seeds/express_*/`. Downstream: Cargo's test runner.

use std::path::{Path, PathBuf};

use rustfs_gateway::{ExpressEndpointKind, HostClass};

#[path = "properties/express_auth.rs"]
mod express_auth;
#[path = "properties/express_host.rs"]
mod express_host;
#[path = "properties/express_offset.rs"]
mod express_offset;
#[path = "properties/express_rename.rs"]
mod express_rename;
#[path = "properties/express_xml.rs"]
mod express_xml;

fn seeds_root(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../fuzz/seeds/{target}"))
}

fn load_seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let dir = seeds_root(target);
    let mut entries: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("missing seed directory {}: {err}", dir.display()))
        .map(|entry| {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            let name = path.file_name().expect("file name").to_string_lossy().into_owned();
            let bytes = std::fs::read(&path).expect("read seed");
            (name, bytes)
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!entries.is_empty(), "seed directory {} must not be empty", dir.display());
    entries
}

/// Deterministic xorshift64* PRNG for reproducible fuzz mutation sweeps on stable Rust.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&bytes[..n]);
        }
    }
}

fn encode_lp(parts: &[&[u8]], header: &[u8]) -> Vec<u8> {
    let mut out = header.to_vec();
    for part in parts {
        out.push(u8::try_from(part.len()).expect("part <= 255 bytes"));
        out.extend_from_slice(part);
    }
    out
}

#[test]
fn express_host_seeds_and_mutations_hold() {
    let seeds = load_seeds("express_host");
    assert!(seeds.len() >= 5);
    for (_, bytes) in &seeds {
        let _ = express_host::check(bytes);
    }

    // Targeted invariants: regional control GET / -> ListDirectoryBuckets; zonal data -> ZonalData;
    // access point -> AccessPoint; legacy --x-s3 on plain host -> Standard.
    let regional = express_host::check(&encode_lp(&[b"", b"", b"us-east-1", b""], &[0, 0, 0]));
    assert!(regional.accepted);
    assert_eq!(regional.host_class, Some(HostClass::S3Express));
    assert_eq!(regional.express_endpoint, Some(ExpressEndpointKind::RegionalControl));
    assert_eq!(regional.routed_op, Some("ListDirectoryBuckets"));

    let zonal = express_host::check(&encode_lp(&[b"alpha--usw2-az1--x-s3", b"usw2-az1", b"us-west-2", b"obj.txt"], &[1, 0, 0]));
    assert_eq!(zonal.host_class, Some(HostClass::S3Express));
    assert_eq!(
        zonal.express_endpoint,
        Some(ExpressEndpointKind::ZonalData {
            zone_id: "usw2-az1".to_owned(),
        })
    );
    assert_eq!(zonal.host_bucket.as_deref(), Some("alpha--usw2-az1--x-s3"));

    let ap = express_host::check(&encode_lp(&[b"myap", b"usw2-az1", b"us-west-2", b"k"], &[2, 0, 0]));
    assert_eq!(ap.host_class, Some(HostClass::S3Express));
    assert_eq!(
        ap.express_endpoint,
        Some(ExpressEndpointKind::AccessPoint {
            alias: "myap--usw2-az1--xa-s3".to_owned(),
            zone_id: "usw2-az1".to_owned(),
        })
    );

    let legacy = express_host::check(&encode_lp(&[b"alpha", b"usw2-az1", b"us-west-2", b"k"], &[3, 0, 0]));
    assert_eq!(legacy.host_class, Some(HostClass::Standard));
    assert_eq!(legacy.express_endpoint, None);

    // FUZZ-P0-3 regressions: wrong-AZ `--x-s3`, underscore/plain labels, mixed-case AWS suffixes,
    // and root-dot+port Express hosts must agree between VirtualHostStyle and LegacyRustfsVirtualHosts.
    let wrong_az = express_host::check(&encode_lp(&[b"alpha--use1-az9--x-s3", b"usw2-az1", b"us-west-2", b"k"], &[1, 0, 0]));
    assert_eq!(wrong_az.host_class, Some(HostClass::Standard));
    assert_eq!(wrong_az.express_endpoint, None);

    let bad_underscore = express_host::check(&encode_lp(&[b"bad_bkt", b"usw2-az1", b"us-west-2", b"k"], &[1, 0, 0]));
    assert_eq!(bad_underscore.host_class, Some(HostClass::Standard));
    assert_eq!(bad_underscore.express_endpoint, None);

    let aws_mixed = express_host::check(&encode_lp(
        &[b"S3EXPRESS-CONTROL.US-EAST-1.AMAZONAWS.COM.:9000", b"", b"", b""],
        &[7, 0, 0],
    ));
    assert_eq!(aws_mixed.host_class, Some(HostClass::S3Express));
    assert_eq!(aws_mixed.express_endpoint, Some(ExpressEndpointKind::RegionalControl));

    let mut rng = Rng(0xE100_0001);
    let mut buf = [0u8; 192];
    for _ in 0..2000 {
        rng.fill(&mut buf);
        let len = usize::from(buf[0]) % buf.len();
        let _ = express_host::check(&buf[..len]);
    }
}

#[test]
fn express_auth_seeds_and_mutations_hold() {
    let seeds = load_seeds("express_auth");
    assert!(seeds.len() >= 5);
    for (_, bytes) in &seeds {
        let _ = express_auth::check(bytes);
    }

    // CreateSession signed with s3express (no session token) verifies; with s3 or s3session token fails.
    let ok_session = express_auth::check(&encode_lp(&[b"tok", b"", b"s3express"], &[0, 1, 1]));
    assert!(ok_session.floor_sealed && ok_session.auth_succeeded);

    let bad_session_svc = express_auth::check(&encode_lp(&[b"tok", b"", b"s3"], &[0, 0, 1]));
    assert!(!bad_session_svc.auth_succeeded);

    let bad_session_tok = express_auth::check(&encode_lp(&[b"tok", b"", b"s3express"], &[0, 1, 33]));
    assert!(!bad_session_tok.floor_sealed && !bad_session_tok.auth_succeeded);

    // Shared GetObject verifies with BOTH s3 and s3express when no session token is present.
    let shared_s3 = express_auth::check(&encode_lp(&[b"tok", b"", b"s3"], &[3, 0, 1]));
    assert!(shared_s3.floor_sealed && shared_s3.auth_succeeded);
    let shared_express = express_auth::check(&encode_lp(&[b"tok", b"", b"s3express"], &[3, 1, 1]));
    assert!(shared_express.floor_sealed && shared_express.auth_succeeded);

    // Non-Express S3 op (ListBuckets) must refuse x-amz-s3session-token at the floor.
    let list_buckets_express_tok = express_auth::check(&encode_lp(&[b"tok", b"", b"s3express"], &[4, 1, 33]));
    assert!(!list_buckets_express_tok.floor_sealed && !list_buckets_express_tok.auth_succeeded);

    // Presigned GetObject with a header x-amz-s3session-token must be rejected at the floor.
    let presigned_with_hdr_tok = express_auth::check(&encode_lp(&[b"tok", b"", b"s3express"], &[3, 1, 41]));
    assert!(!presigned_with_hdr_tok.floor_sealed && !presigned_with_hdr_tok.auth_succeeded);

    let mut rng = Rng(0xE100_0002);
    let mut buf = [0u8; 160];
    for _ in 0..300 {
        rng.fill(&mut buf);
        let len = usize::from(buf[0]) % buf.len();
        let _ = express_auth::check(&buf[..len]);
    }
}

#[test]
fn express_xml_seeds_and_mutations_hold() {
    let seeds = load_seeds("express_xml");
    assert!(seeds.len() >= 4);
    for (_, bytes) in &seeds {
        let _ = express_xml::check(bytes);
    }

    let neg_size_xml = b"<Delete><Object><Key>a</Key><Size>-1</Size></Object></Delete>";
    let neg_out = express_xml::check(&encode_lp(&[neg_size_xml, b"max-directory-buckets=0", b"bkt"], &[0]));
    assert!(!neg_out.delete_objects_ok, "negative DeleteObjects Size must be rejected");
    assert!(!neg_out.list_dir_buckets_ok, "max-directory-buckets=0 must be rejected");

    let valid_del_xml = b"<Delete><Object><Key>a</Key><Size>0</Size></Object></Delete>";
    let ok_out = express_xml::check(&encode_lp(&[valid_del_xml, b"max-directory-buckets=50", b"bkt"], &[1]));
    assert!(ok_out.delete_objects_ok);
    assert!(ok_out.list_dir_buckets_ok);

    let mut rng = Rng(0xE100_0003);
    let mut buf = [0u8; 256];
    for _ in 0..250 {
        rng.fill(&mut buf);
        let len = usize::from(buf[0]) % buf.len();
        let _ = express_xml::check(&buf[..len]);
    }
}

#[test]
fn express_rename_seeds_and_mutations_hold() {
    let seeds = load_seeds("express_rename");
    assert!(seeds.len() >= 4);
    for (_, bytes) in &seeds {
        let _ = express_rename::check(bytes);
    }

    let ok_rename = express_rename::check(&encode_lp(&[b"src%20file.txt", b"dst.txt", b"tok-1234", b"*", b"\"etag\""], &[31]));
    assert!(ok_rename.source_accepted && ok_rename.codec_accepted && ok_rename.derived_accepted);

    let nul_rename = express_rename::check(&encode_lp(&[b"bad%00key", b"dst.txt", b"", b"", b""], &[0]));
    assert!(!nul_rename.source_accepted);

    let mut rng = Rng(0xE100_0004);
    let mut buf = [0u8; 256];
    for _ in 0..300 {
        rng.fill(&mut buf);
        let len = usize::from(buf[0]) % buf.len();
        let _ = express_rename::check(&buf[..len]);
    }
}

#[test]
fn express_offset_seeds_and_mutations_hold() {
    let seeds = load_seeds("express_offset");
    assert!(seeds.len() >= 5);
    for (_, bytes) in &seeds {
        let _ = express_offset::check(bytes);
    }

    let neg = express_offset::check(&encode_lp(&[b"-1", b"1767225600", b"\"abc\""], &[7]));
    assert_eq!(neg.put_offset, None, "negative write offset must fail decode");
    assert_eq!(neg.delete_size, None, "negative delete if-match-size must fail decode");
    assert_eq!(neg.mpu_size, None, "negative mpu object size must fail decode");
    assert_eq!(neg.batch_delete_size, None, "negative DeleteObjects Size must fail decode");

    let zero = express_offset::check(&encode_lp(&[b"0", b"1767225600", b"\"abc\""], &[0]));
    assert_eq!(zero.put_offset, Some(Some(0)));
    assert_eq!(zero.delete_size, Some(Some(0)));
    assert_eq!(zero.mpu_size, Some(Some(0)));
    assert_eq!(zero.batch_delete_size, Some(Some(0)));

    let max = express_offset::check(&encode_lp(&[b"9223372036854775807", b"", b""], &[0]));
    assert_eq!(max.put_offset, Some(Some(i64::MAX)));
    assert_eq!(max.delete_size, Some(Some(i64::MAX)));
    assert_eq!(max.mpu_size, Some(Some(i64::MAX)));
    assert_eq!(max.batch_delete_size, Some(Some(i64::MAX)));

    let overflow = express_offset::check(&encode_lp(&[b"9223372036854775808", b"", b""], &[0]));
    assert_eq!(overflow.put_offset, None);
    assert_eq!(overflow.delete_size, None);
    assert_eq!(overflow.mpu_size, None);
    assert_eq!(overflow.batch_delete_size, None);

    let mut rng = Rng(0xE100_0005);
    let mut buf = [0u8; 160];
    for _ in 0..300 {
        rng.fill(&mut buf);
        let len = usize::from(buf[0]) % buf.len();
        let _ = express_offset::check(&buf[..len]);
    }
}
