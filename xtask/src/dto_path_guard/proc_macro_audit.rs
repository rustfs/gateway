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

//! Read-only auditing of out-of-repo path dependencies for proc-macro synthesis risk.
//!
//! Responsible for: resolving out-of-repo path dependency directories, rejecting unauditable
//! build scripts/symlinks/unreadable sources, scanning active crate sources and nested path
//! dependencies read-only, and reporting whether an external proc-macro crate can synthesize path
//! attributes or include macros. NOT responsible for: workspace dependency discovery, invocation
//! detection, or source mutation. Upstream: `proc_macro_deps.rs` and external manifests. Downstream:
//! `proc_macro_risk.rs`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::super::proc_macro_deps::{active_package_sources, dependency_package_source, manifest_dir_path_dependencies};
use super::super::proc_macro_invocation::collect_export_names;
use super::super::proc_macro_scan::{SynthesisFindings, synthesis_findings_in_sources};
use super::super::rust_source::tokenize;
use super::super::toml_lite::{self, TomlTable, TomlValue};

pub(super) struct ExternalCrateAudit {
    pub(super) is_proc_macro: bool,
    pub(super) package_name: String,
    pub(super) exports: HashSet<String>,
    pub(super) risky: bool,
    pub(super) findings: SynthesisFindings,
}

fn external_has_build_script(dir: &Path, manifest: &TomlTable) -> Result<bool, String> {
    if let Some(build) = toml_lite::lookup(manifest, &["package", "build"]) {
        return match build {
            TomlValue::Bool(false) => Ok(false),
            _ => Ok(true),
        };
    }
    match fs::symlink_metadata(dir.join("build.rs")) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!(
            "out-of-repo path dependency `{}`: cannot inspect build script: {error}",
            dir.display()
        )),
    }
}

fn audit_external_tree(dir: &Path, root: &Path) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|error| format!("out-of-repo path dependency `{}`: cannot read directory: {error}", root.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|error| format!("out-of-repo path dependency `{}`: cannot read directory entry: {error}", root.display()))?;
        let name = entry.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|error| format!("out-of-repo path dependency `{}`: cannot inspect entry: {error}", root.display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "out-of-repo path dependency `{}` contains a symlink that cannot be audited",
                root.display()
            ));
        }
        if file_type.is_dir() {
            audit_external_tree(&entry.path(), root)?;
        } else if !file_type.is_file() {
            return Err(format!(
                "out-of-repo path dependency `{}` contains a non-regular entry that cannot be audited",
                root.display()
            ));
        }
    }
    Ok(())
}

pub(super) fn scan_external_crate(
    dir: &Path,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<ExternalCrateAudit, String> {
    if depth > 8 {
        return Err(format!("out-of-repo path dependency `{}` exceeds audit depth", dir.display()));
    }
    let canonical = fs::canonicalize(dir)
        .map_err(|error| format!("out-of-repo path dependency `{}` cannot be resolved: {error}", dir.display()))?;
    if !visited.insert(canonical.clone()) {
        return Ok(ExternalCrateAudit {
            is_proc_macro: false,
            package_name: String::new(),
            exports: HashSet::new(),
            risky: false,
            findings: SynthesisFindings::default(),
        });
    }
    let manifest_text = fs::read_to_string(canonical.join("Cargo.toml"))
        .map_err(|error| format!("out-of-repo path dependency `{}`: cannot read manifest: {error}", canonical.display()))?;
    let manifest = toml_lite::parse(&manifest_text)
        .map_err(|error| format!("out-of-repo path dependency `{}`: {error}", canonical.display()))?;
    let package_name = toml_lite::lookup(&manifest, &["package", "name"])
        .and_then(TomlValue::as_str)
        .unwrap_or("")
        .to_string();
    let is_proc_macro = toml_lite::lookup(&manifest, &["lib", "proc-macro"])
        .and_then(TomlValue::as_bool)
        .unwrap_or(false);
    if external_has_build_script(&canonical, &manifest)? {
        return Err(format!(
            "out-of-repo path dependency `{}` has a build script that cannot be audited",
            canonical.display()
        ));
    }
    audit_external_tree(&canonical, &canonical)?;
    let Some(parent) = canonical.parent() else {
        return Err(format!("out-of-repo path dependency `{}` has no parent directory", canonical.display()));
    };
    let Some(crate_name) = canonical.file_name().and_then(|name| name.to_str()) else {
        return Err(format!(
            "out-of-repo path dependency `{}` has no auditable directory name",
            canonical.display()
        ));
    };
    let Some((package, lib_root)) = dependency_package_source(parent, crate_name, &package_name)? else {
        return Err(format!(
            "out-of-repo path dependency `{}` has no auditable library root",
            canonical.display()
        ));
    };
    let active = active_package_sources(parent, &package, &lib_root, &[])?;
    if !active.iter().any(|(relative, _)| relative == &lib_root) {
        return Err(format!(
            "out-of-repo path dependency `{}` library root `{lib_root}` could not be read",
            canonical.display()
        ));
    }
    let mut exports = HashSet::new();
    for (_, source) in &active {
        let tokens = tokenize(source)
            .map_err(|error| format!("out-of-repo path dependency `{}`: cannot tokenize source: {error}", canonical.display()))?;
        if is_proc_macro {
            collect_export_names(&tokens, &mut exports);
        }
    }
    let mut findings = synthesis_findings_in_sources(parent, &active)?;
    for dependency in manifest_dir_path_dependencies(&canonical)? {
        let audit = scan_external_crate(&dependency.dir, visited, depth + 1)?;
        findings.merge(&audit.findings);
    }
    let risky = findings.is_risky();
    Ok(ExternalCrateAudit {
        is_proc_macro,
        package_name,
        exports,
        risky,
        findings,
    })
}
