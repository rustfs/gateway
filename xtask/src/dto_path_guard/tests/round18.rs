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

//! Regression tests for the sixteenth adversarial review round.
//!
//! Responsible for: toolchain table parsing, package profile overrides, manifest dependency table
//! parsing, and rustc dep-info names containing newlines, tabs, colons, and backslash-space runs.
//! NOT responsible for: end-to-end Cargo oracle fixtures (covered by
//! `scripts/test_dto_packaged_guard_round18_cases.py`). Upstream: `cargo_oracle.rs`,
//! `profile_cfgs.rs`, `proc_macro_deps.rs`, and `probe.rs`. Downstream: `cargo test -p xtask`.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::super::cargo_oracle::pinned_toolchain;
use super::super::probe::parse_dep_info;
use super::super::proc_macro_deps::{manifest_dev_only_dependencies, manifest_path_dependencies};
use super::super::profile_cfgs::{profile_debug_assertions_for, profile_debug_assertions_for_package};

fn temp_root(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("dto-round18-{label}-{}-{nonce}-{sequence}", std::process::id()));
    fs::create_dir_all(&root).expect("create round18 temp root");
    root
}

#[test]
fn pinned_toolchain_reads_only_the_toolchain_table() {
    let root = temp_root("toolchain");
    fs::write(
        root.join("rust-toolchain.toml"),
        "[other]\nchannel = \"1.101.0\"\n[toolchain]\nchannel = \"1.97.1\" # pinned for CI\n",
    )
    .expect("write toolchain");
    assert_eq!(pinned_toolchain(&root).as_deref(), Some("1.97.1"));
    fs::remove_dir_all(&root).expect("remove toolchain root");
}

#[test]
fn package_profile_overrides_apply_only_to_named_packages() {
    let root = temp_root("profile");
    fs::write(
        root.join("Cargo.toml"),
        "[profile.dev]\ndebug-assertions = false\n[profile.dev.package.fixture-consumer]\ndebug-assertions = true\n",
    )
    .expect("write manifest");
    assert_eq!(profile_debug_assertions_for_package(&root, "dev", "fixture-consumer"), Some(true));
    assert_eq!(profile_debug_assertions_for_package(&root, "dev", "other-package"), None);
    assert!(!profile_debug_assertions_for(&root, "dev"));
    assert!(!profile_debug_assertions_for(&root, "test"));
    fs::remove_dir_all(&root).expect("remove profile root");
}

#[test]
fn manifest_path_dependencies_parse_tables_targets_and_single_quotes() {
    let root = temp_root("manifest");
    fs::create_dir_all(root.join("crates/consumer")).expect("create consumer");
    fs::write(
        root.join("crates/consumer/Cargo.toml"),
        concat!(
            "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\n",
            "[dependencies.alpha]\npath = '../alpha'\n",
            "[target.'cfg(unix)'.dependencies]\nbeta = { path = '../beta' }\n",
            "[dev-dependencies]\ngamma = { path = '../gamma' }\n",
            "[dependencies]\ndelta = { path = '../delta' }\n",
        ),
    )
    .expect("write manifest");
    let dependencies = manifest_path_dependencies(&root, "crates/consumer");
    let mut aliases: Vec<&str> = dependencies.iter().map(|(alias, _, _)| alias.as_str()).collect();
    aliases.sort();
    assert_eq!(aliases, vec!["alpha", "beta", "delta"]);
    let dev_only = manifest_dev_only_dependencies(&root, "crates/consumer");
    assert!(dev_only.contains("gamma"));
    assert!(!dev_only.contains("alpha") && !dev_only.contains("delta") && !dev_only.contains("beta"));
    fs::remove_dir_all(&root).expect("remove manifest root");
}

#[test]
fn dep_info_parser_preserves_special_filenames_and_multiline_paths() {
    let text = concat!(
        "/out/probe.d: crates/consumer/src/lib.rs crates/consumer/src/li\nne.rs ",
        "crates/consumer/src/ta\tb.rs crates/consumer/src/ba\\\\ ck.rs crates/consumer/src/../../../outside.txt:\n#pwn.rs\n\n",
        "/out/probe.rmeta: crates/consumer/src/lib.rs crates/consumer/src/li\nne.rs ",
        "crates/consumer/src/ta\tb.rs crates/consumer/src/ba\\\\ ck.rs crates/consumer/src/../../../outside.txt:\n#pwn.rs\n\n",
        "crates/consumer/src/lib.rs:\ncrates/consumer/src/li\nne.rs:\n",
        "crates/consumer/src/ta\tb.rs:\ncrates/consumer/src/ba\\\\ ck.rs:\n",
        "crates/consumer/src/../../../outside.txt:\n#pwn.rs:\n"
    );
    let parsed = parse_dep_info(text).expect("dep-info parses");
    assert!(parsed.iter().any(|path| path == "crates/consumer/src/li\nne.rs"));
    assert!(parsed.iter().any(|path| path == "crates/consumer/src/ta\tb.rs"));
    assert!(parsed.iter().any(|path| path == "crates/consumer/src/ba\\ ck.rs"));
    assert!(
        parsed
            .iter()
            .any(|path| path == "crates/consumer/src/../../../outside.txt:\n#pwn.rs")
    );
}
