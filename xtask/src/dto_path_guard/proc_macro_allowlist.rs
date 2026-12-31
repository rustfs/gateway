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

//! Reviewed-safe workspace proc-macro trust boundary.
//!
//! Responsible for: recognizing an exact, full-crate-surface-hash-pinned workspace proc-macro
//! crate whose generated tokens are reviewed safe for the path boundary. The digest covers every
//! file under the crate directory (manifest, sources, tests, docs, and the absence of `build.rs`
//! or a package `build` script); any source, manifest, build-script, or added-file change
//! invalidates the trust entry and falls back to the fail-closed static analyzer. NOT responsible
//! for: proc-macro body scanning, invocation resolution, or Cargo oracle coverage. Upstream: package
//! metadata and the crate directory. Downstream: `proc_macro_risk.rs`.
//!
//! Digest algorithm (`crate-trust-v2`): FNV-1a 64-bit over `"crate-trust-v2\0"`, then for every
//! regular file or symlink under the crate directory in sorted relative-path order:
//! `relative_path || 0x00 || content || 0x00` (symlink content is its target path). The pinned
//! digest for `crates/macros` (`efcd41d790eae604`) was recomputed after widening the trust surface
//! from active sources to the whole crate directory; update it only together with a deliberate
//! review of the crate.

use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;
use super::toml_lite::{self, TomlValue};

struct TrustedProcMacro {
    crate_rel: &'static str,
    package: &'static str,
    source_fnv1a64: &'static str,
    rationale: &'static str,
}

const TRUSTED_WORKSPACE_PROC_MACROS: &[TrustedProcMacro] = &[TrustedProcMacro {
    crate_rel: "crates/macros",
    package: "rustfs-gateway-macros",
    source_fnv1a64: "efcd41d790eae604",
    rationale: "handlers only forwards cfg/cfg_attr methods and generates registration boilerplate; the Cargo oracle covers its expansions",
}];

fn collect_trust_files(dir: &Path, relative: &str, files: &mut Vec<(String, Vec<u8>)>) -> Option<()> {
    let mut entries: Vec<_> = fs::read_dir(dir).ok()?.filter_map(Result::ok).collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "target" {
            continue;
        }
        let relative_path = if relative.is_empty() {
            name.clone()
        } else {
            format!("{relative}/{name}")
        };
        let file_type = entry.file_type().ok()?;
        if file_type.is_dir() {
            collect_trust_files(&entry.path(), &relative_path, files)?;
        } else if file_type.is_symlink() {
            let target = fs::read_link(entry.path()).ok()?;
            files.push((relative_path, target.to_string_lossy().as_bytes().to_vec()));
        } else if file_type.is_file() {
            files.push((relative_path, fs::read(entry.path()).ok()?));
        }
    }
    Some(())
}

pub(super) fn crate_trust_digest(root: &Path, crate_rel: &str) -> Option<String> {
    let crate_dir = root.join(crate_rel);
    let mut files = Vec::new();
    collect_trust_files(&crate_dir, "", &mut files)?;
    if files.is_empty() {
        return None;
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    let mut manifest = None;
    for (relative, bytes) in &files {
        if relative == "build.rs" || relative.ends_with("/build.rs") {
            return None;
        }
        if relative == "Cargo.toml" {
            manifest = Some(bytes);
        }
    }
    let manifest = manifest?;
    let text = String::from_utf8_lossy(manifest);
    let table = toml_lite::parse(&text).ok()?;
    if let Some(package) = table.get_table("package")
        && let Some(build) = package.get("build")
    {
        match build {
            TomlValue::Bool(false) => {}
            _ => return None,
        }
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    feed(b"crate-trust-v2\0");
    for (relative, bytes) in files {
        feed(relative.as_bytes());
        feed(&[0]);
        feed(&bytes);
        feed(&[0]);
    }
    Some(format!("{hash:016x}"))
}

pub(super) fn trusted_workspace_proc_macro(
    root: &Path,
    package: &PackageInfo,
    active: &[(String, String)],
) -> Option<&'static str> {
    if active.is_empty() {
        return None;
    }
    let prefix = format!("{}/", package.crate_rel);
    for (relative, _) in active {
        if !relative.starts_with(&prefix) {
            return None;
        }
    }
    let digest = crate_trust_digest(root, &package.crate_rel)?;
    TRUSTED_WORKSPACE_PROC_MACROS
        .iter()
        .find(|entry| entry.crate_rel == package.crate_rel && entry.package == package.name && entry.source_fnv1a64 == digest)
        .map(|entry| entry.rationale)
}
