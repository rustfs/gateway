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

//! Shared fixture builders for the DTO path guard unit tests.
//!
//! Responsible for: unique temp roots, writing fixture sources, collecting include targets with a
//! default or explicit target configuration, building minimal `PackageInfo` fixtures, and writing
//! proc/helper workspaces. NOT responsible for: assertions or guard behavior. Upstream: test
//! modules under `tests/`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::build_includes::{IncludeTargets, collect_include_targets_for_target};
use super::super::cfg_polarity::TargetCfg;
use super::super::package_scan::{PackageInfo, TargetInfo};

pub(super) fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-guard-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create temp root");
    root
}

pub(super) fn collect_targets_with_target(files: &[(&str, &str)], target: &TargetCfg) -> IncludeTargets {
    let root = temp_root("includes");
    let mut sources = Vec::new();
    for (relative, content) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("create fixture parent");
        fs::write(&path, content).expect("write fixture source");
        sources.push((*relative).to_string());
    }
    let targets = collect_include_targets_for_target(&root, sources.iter(), target).expect("collect include targets");
    fs::remove_dir_all(&root).expect("remove temp root");
    targets
}

pub(super) fn collect_targets(files: &[(&str, &str)]) -> IncludeTargets {
    collect_targets_with_target(files, &TargetCfg::default())
}

pub(super) fn package(crate_rel: &str, name: &str, src_rel: &str, crate_type: &str, dependencies: Vec<&str>) -> PackageInfo {
    let dependency_roots = dependencies
        .into_iter()
        .map(|dependency| (dependency.replace('-', "_"), dependency.to_string()))
        .collect();
    PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.1.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![TargetInfo {
            src_rel: src_rel.to_string(),
            crate_type: crate_type.to_string(),
            test_target: false,
            name: name.replace('-', "_"),
            example_target: false,
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots,
    }
}

pub(super) const SYNTH_PROC_SOURCE: &str = "use proc_macro::TokenStream;\nconst BODY: &str = r#\"#[path = \"../../../outside.rs\"] mod pwn;\"#;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream { BODY.parse().expect(\"ok\") }\n";

pub(super) fn proc_helper_packages() -> Vec<PackageInfo> {
    vec![
        package("crates/proc", "fixture-proc", "crates/proc/src/lib.rs", "proc-macro", Vec::new()),
        package("crates/helper", "fixture-helper", "crates/helper/src/lib.rs", "lib", vec!["fixture-proc"]),
    ]
}

pub(super) fn write_workspace(root: &Path, proc_source: &str, helper_source: &str, extra: &[(&str, &str)]) -> Vec<String> {
    for relative in ["crates/proc/src/lib.rs", "crates/helper/src/lib.rs"] {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("workspace parent")).expect("create workspace parent");
    }
    fs::write(root.join("crates/proc/src/lib.rs"), proc_source).expect("write proc source");
    fs::write(root.join("crates/helper/src/lib.rs"), helper_source).expect("write helper source");
    let mut sources = vec!["crates/proc/src/lib.rs".to_string(), "crates/helper/src/lib.rs".to_string()];
    for (relative, source) in extra {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("extra parent")).expect("create extra parent");
        fs::write(path, source).expect("write extra source");
        sources.push((*relative).to_string());
    }
    sources
}
