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

//! Regression tests for the next-generation compiler-observation architecture.
//!
//! Responsible for: wrapper dep-info digest tamper detection in observed units and the
//! content-sensitivity of `dep_info_digest`. NOT responsible for: end-to-end Cargo workspace
//! fixtures (covered by `scripts/test_dto_guard_workspace_fuzz.py`) or Cargo graph/expansion
//! parser tests (kept next to their modules). Upstream: `rustc_wrapper.rs` and
//! `observed_units.rs`. Downstream: `cargo test -p xtask`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::observed_units::{CargoArtifact, WrapperScope, build_observed_units};
use super::super::package_scan::PackageInfo;
use super::super::rustc_wrapper::dep_info_digest;

fn temp_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let root = std::env::temp_dir().join(format!("dto-guard-{label}-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&root).expect("create temp root");
    fs::canonicalize(&root).unwrap_or(root)
}

fn fixture(label: &str) -> (PathBuf, PathBuf, CargoArtifact, HashSet<PathBuf>, PackageInfo) {
    let root = temp_root(label);
    fs::create_dir_all(root.join("crates/consumer/src")).expect("create crate src");
    fs::write(
        root.join("crates/consumer/Cargo.toml"),
        "[package]\nname = \"fixture-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("write manifest");
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).expect("create deps");
    let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
    fs::write(&dep_file, "x:\n").expect("write dep-info");
    let artifact = CargoArtifact {
        dep_file: dep_file.clone(),
        manifest_path: root.join("crates/consumer/Cargo.toml").to_string_lossy().to_string(),
        target_kinds: vec!["lib".to_string()],
        test_profile: false,
        debug_assertions: true,
        opt_level: "0".to_string(),
        features: Vec::new(),
        command_index: 0,
        fresh: false,
    };
    let package = PackageInfo {
        crate_rel: "crates/consumer".to_string(),
        name: "fixture-consumer".to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: Vec::new(),
        dependency_roots: Vec::new(),
    };
    (root, deps, artifact, HashSet::from([dep_file]), package)
}

fn record(canonical: &Path, digest: Option<&str>) -> String {
    let mut value = serde_json::json!({
        "dep_file": canonical.to_string_lossy(),
        "package_name": "fixture-consumer",
        "cfgs": [],
        "debug_assertions": true,
        "target_features": {},
        "test_unit": false,
        "proc_macro": false,
    });
    if let Some(digest) = digest {
        value["dep_digest"] = serde_json::Value::String(digest.to_string());
    }
    value.to_string()
}

#[test]
fn dep_info_digest_is_content_and_length_sensitive() {
    let baseline = dep_info_digest(b"x:\n");
    assert_eq!(baseline, dep_info_digest(b"x:\n"));
    assert_ne!(baseline, dep_info_digest(b"y:\n"));
    assert_ne!(baseline, dep_info_digest(b"x:\n\n"));
}

#[test]
fn observed_units_reject_missing_and_mismatched_dep_info_digests() {
    let (root, deps, artifact, owned, package) = fixture("r24-digest");
    let canonical = fs::canonicalize(&artifact.dep_file).expect("canonical dep");
    let good_digest = dep_info_digest(b"x:\n");
    let packages = [package];
    let artifacts = std::slice::from_ref(&artifact);
    let run = |observe: &Path| {
        build_observed_units(
            &root,
            &deps,
            &packages,
            artifacts,
            &[],
            &WrapperScope {
                observe_dir: observe,
                owned_dep_files: &owned,
                group_dep_files: &owned,
            },
        )
    };

    let missing = root.join("observe-missing");
    fs::create_dir_all(&missing).expect("create missing dir");
    fs::write(missing.join("unit.json"), record(&canonical, None)).expect("write missing digest");
    let error = run(&missing).err().expect("missing digest rejected");
    assert!(error.contains("has no dep-info digest"), "{error}");

    let mismatch = root.join("observe-mismatch");
    fs::create_dir_all(&mismatch).expect("create mismatch dir");
    fs::write(mismatch.join("unit.json"), record(&canonical, Some("deadbeef"))).expect("write mismatch");
    let error = run(&mismatch).err().expect("mismatch digest rejected");
    assert!(error.contains("changed after the rustc invocation"), "{error}");

    let valid = root.join("observe-valid");
    fs::create_dir_all(&valid).expect("create valid dir");
    fs::write(valid.join("unit.json"), record(&canonical, Some(&good_digest))).expect("write valid record");
    let units = run(&valid).expect("valid digest accepted");
    assert!(units.for_dep_file(&artifact.dep_file).is_some());

    fs::write(&artifact.dep_file, "tampered:\n").expect("tamper dep-info");
    let error = run(&valid).err().expect("tampered dep-info rejected");
    assert!(error.contains("changed after the rustc invocation"), "{error}");

    fs::remove_file(&artifact.dep_file).expect("delete dep-info");
    let error = run(&valid).err().expect("missing dep-info rejected");
    assert!(error.contains("missing after rustc invocation"), "{error}");
    fs::remove_dir_all(&root).expect("remove fixture");
}
