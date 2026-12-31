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

//! Manifest path-dependency discovery for workspace proc-macro risk analysis.
//!
//! Responsible for: reading crate `Cargo.toml` path dependencies, resolving their package
//! directories even when excluded from the workspace, and constructing minimal package records for
//! active-source scanning. NOT responsible for: proc-macro body scanning, reexport propagation, or
//! invocation detection. Upstream: workspace manifests. Downstream: `proc_macro_risk.rs`.

use std::fs;
use std::path::Path;

use super::package_scan::PackageInfo;

fn toml_quoted(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value.strip_prefix('"')?;
    let end = value.find('"')?;
    Some(value[..end].to_string())
}

fn inline_path_value(value: &str) -> Option<String> {
    let index = value.find("path")?;
    let rest = &value[index + 4..];
    let equals = rest.find('=')?;
    toml_quoted(rest[equals + 1..].trim_start())
}

fn manifest_package_name(root: &Path, crate_rel: &str) -> Option<String> {
    let text = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")).ok()?;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some((key, value)) = line.split_once('=')
            && key.trim() == "name"
            && let Some(name) = toml_quoted(value)
        {
            return Some(name);
        }
    }
    None
}

fn normalize_ident(name: &str) -> String {
    name.replace('-', "_")
}

pub(super) fn manifest_path_dependencies(root: &Path, crate_rel: &str) -> Vec<(String, String, String)> {
    let Ok(text) = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")) else {
        return Vec::new();
    };
    let parent = crate_rel;
    let mut section = String::new();
    let mut dependencies = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        let (alias, path) = if matches!(section.as_str(), "dependencies" | "build-dependencies") {
            let Some(path) = inline_path_value(value) else {
                continue;
            };
            (key.to_string(), path)
        } else if let Some(alias) = section
            .strip_prefix("dependencies.")
            .or_else(|| section.strip_prefix("build-dependencies."))
        {
            if key != "path" {
                continue;
            }
            let Some(path) = toml_quoted(value) else {
                continue;
            };
            (alias.to_string(), path)
        } else {
            continue;
        };
        let joined = if parent.is_empty() { path } else { format!("{parent}/{path}") };
        let Some(dependency_rel) = super::paths::normalize_components(Path::new(&joined)) else {
            continue;
        };
        let name = manifest_package_name(root, &dependency_rel).unwrap_or_else(|| alias.clone());
        dependencies.push((alias, dependency_rel, name));
    }
    dependencies
}

pub(super) fn manifest_dev_only_dependencies(root: &Path, crate_rel: &str) -> std::collections::HashSet<String> {
    let Ok(text) = fs::read_to_string(root.join(crate_rel).join("Cargo.toml")) else {
        return std::collections::HashSet::new();
    };
    let mut section = String::new();
    let mut normal = std::collections::HashSet::new();
    let mut dev = std::collections::HashSet::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let key = normalize_ident(key.trim().trim_matches('"'));
        let section_tail = section.rsplit('.').next().unwrap_or(section.as_str());
        if section_tail == "dev-dependencies" || section.ends_with(".dev-dependencies") || section == "dev-dependencies" {
            if let Some(alias) = section
                .strip_prefix("dev-dependencies.")
                .or_else(|| section.split_once(".dev-dependencies.").map(|(_, alias)| alias))
            {
                dev.insert(normalize_ident(alias.trim_matches('"')));
            } else {
                dev.insert(key);
            }
        } else if section_tail == "dependencies" || section_tail == "build-dependencies" {
            if let Some(alias) = section
                .strip_prefix("dependencies.")
                .or_else(|| section.strip_prefix("build-dependencies."))
            {
                normal.insert(normalize_ident(alias.trim_matches('"')));
            } else {
                normal.insert(key);
            }
        }
    }
    dev.retain(|name| !normal.contains(name));
    dev
}

pub(super) fn dependency_package_source(root: &Path, crate_rel: &str, name: &str) -> Option<(PackageInfo, String)> {
    let lib_root = format!("{crate_rel}/src/lib.rs");
    if !root.join(&lib_root).is_file() {
        return None;
    }
    let package = PackageInfo {
        crate_rel: crate_rel.to_string(),
        name: name.to_string(),
        version: "0.0.0".to_string(),
        edition: "2021".to_string(),
        features: Vec::new(),
        default_features: Vec::new(),
        targets: vec![super::package_scan::TargetInfo {
            src_rel: lib_root.clone(),
            crate_type: "lib".to_string(),
            test_target: false,
            example_target: false,
            name: normalize_ident(name),
            kinds: Vec::new(),
            required_features: Vec::new(),
        }],
        dependency_roots: Vec::new(),
    };
    Some((package, lib_root))
}
