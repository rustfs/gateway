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

//! Build-script and rustflags fact collection for the DTO path guard's probes.
//!
//! Responsible for: reading literal `cargo:rustc-cfg` and `cargo:rustc-env` lines from a
//! package's build script, parsing `--cfg` arguments from `RUSTFLAGS`,
//! `CARGO_ENCODED_RUSTFLAGS`, and repository `.cargo/config` build/target rustflags, and caching
//! the fixed cfg arguments and environment pairs per package. NOT responsible for hosting rustc
//! commands, evaluating cfg expressions, or classifying probe dependencies. Upstream: package
//! manifest, `build.rs`, environment variables, and Cargo config. Downstream: `probe.rs`,
//! `guard_probes.rs`, `cfg.rs`, and `probe_deps.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use proc_macro2::{TokenStream, TokenTree};

use super::toml_lite::TomlValue;

#[derive(Clone, Debug, Default)]
pub(super) struct PackageBuildFacts {
    pub(super) cfgs: Vec<String>,
    pub(super) envs: BTreeMap<String, String>,
}

type BuildFactsCache = Mutex<HashMap<(PathBuf, String), Arc<PackageBuildFacts>>>;

fn cache() -> &'static BuildFactsCache {
    static CACHE: OnceLock<BuildFactsCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_key(root: &Path, crate_rel: &str) -> (PathBuf, String) {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    (root, crate_rel.to_string())
}

pub(super) fn package_facts(root: &Path, crate_rel: &str) -> Arc<PackageBuildFacts> {
    let key = cache_key(root, crate_rel);
    if let Ok(entries) = cache().lock()
        && let Some(facts) = entries.get(&key)
    {
        return Arc::clone(facts);
    }
    let facts = Arc::new(compute_package_facts(root, crate_rel));
    if let Ok(mut entries) = cache().lock() {
        entries.insert(key, Arc::clone(&facts));
    }
    facts
}

pub(super) fn package_cfgs(root: &Path, crate_rel: &str) -> Vec<String> {
    package_facts(root, crate_rel).cfgs.clone()
}

pub(super) fn package_envs(root: &Path, crate_rel: &str) -> BTreeMap<String, String> {
    package_facts(root, crate_rel).envs.clone()
}

fn compute_package_facts(root: &Path, crate_rel: &str) -> PackageBuildFacts {
    let mut cfgs = BTreeSet::new();
    let mut envs = BTreeMap::new();
    global_rustflags_cfgs(root, &mut cfgs);
    if let Some(build_script) = build_script_path(root, crate_rel)
        && let Ok(source) = fs::read_to_string(&build_script)
        && let Ok(tokens) = super::rust_source::tokenize(&source)
    {
        let mut literals = Vec::new();
        collect_string_literals(&tokens, &mut literals);
        for literal in literals {
            for line in literal.lines() {
                let line = line.trim();
                if let Some(rest) = line
                    .strip_prefix("cargo:rustc-cfg=")
                    .or_else(|| line.strip_prefix("cargo::rustc-cfg="))
                {
                    let argument = rest.trim();
                    if !argument.is_empty() {
                        cfgs.insert(argument.to_string());
                    }
                } else if let Some(rest) = line
                    .strip_prefix("cargo:rustc-env=")
                    .or_else(|| line.strip_prefix("cargo::rustc-env="))
                    && let Some((key, value)) = rest.split_once('=')
                {
                    let key = key.trim();
                    if !key.is_empty() {
                        envs.insert(key.to_string(), value.trim_end_matches('\r').to_string());
                    }
                }
            }
        }
    }
    PackageBuildFacts {
        cfgs: cfgs.into_iter().collect(),
        envs,
    }
}

fn build_script_path(root: &Path, crate_rel: &str) -> Option<PathBuf> {
    let manifest = root.join(crate_rel).join("Cargo.toml");
    if let Ok(text) = fs::read_to_string(&manifest)
        && let Ok(table) = super::toml_lite::parse(&text)
        && let Some(package) = table.get_table("package")
        && let Some(value) = package.get("build")
    {
        match value {
            TomlValue::Bool(false) => return None,
            TomlValue::String(path) => return Some(root.join(crate_rel).join(path)),
            _ => {}
        }
    }
    let default = root.join(crate_rel).join("build.rs");
    default.is_file().then_some(default)
}

fn collect_string_literals(tokens: &[TokenTree], literals: &mut Vec<String>) {
    let mut index = 0usize;
    while index < tokens.len() {
        if matches!(&tokens[index], TokenTree::Punct(punct) if punct.as_char() == '#') {
            let mut cursor = index + 1;
            if matches!(tokens.get(cursor), Some(TokenTree::Punct(punct)) if punct.as_char() == '!') {
                cursor += 1;
            }
            if matches!(tokens.get(cursor), Some(TokenTree::Group(group)) if group.delimiter() == proc_macro2::Delimiter::Bracket)
            {
                index = cursor + 1;
                continue;
            }
        }
        match &tokens[index] {
            TokenTree::Literal(literal) => {
                let text = literal.to_string();
                let string_like = text.starts_with('"') || text.starts_with("r\"") || text.starts_with("r#");
                if string_like
                    && let Ok(value) = syn::parse2::<syn::LitStr>(TokenStream::from(TokenTree::Literal(literal.clone())))
                {
                    literals.push(value.value());
                }
            }
            TokenTree::Group(group) => {
                collect_string_literals(&group.stream().into_iter().collect::<Vec<_>>(), literals);
            }
            _ => {}
        }
        index += 1;
    }
}

fn global_rustflags_cfgs(root: &Path, cfgs: &mut BTreeSet<String>) {
    let mut arguments: Vec<String> = Vec::new();
    if let Ok(value) = std::env::var("RUSTFLAGS") {
        arguments.extend(value.split_whitespace().map(str::to_string));
    }
    if let Ok(value) = std::env::var("CARGO_ENCODED_RUSTFLAGS") {
        arguments.extend(value.split('\u{1f}').filter(|part| !part.is_empty()).map(str::to_string));
    }
    parse_rustflags_args(&arguments, cfgs);
    for config in [root.join(".cargo/config.toml"), root.join(".cargo/config")] {
        let Ok(text) = fs::read_to_string(&config) else {
            continue;
        };
        let Ok(table) = super::toml_lite::parse(&text) else {
            continue;
        };
        let mut config_arguments = Vec::new();
        if let Some(build) = table.get_table("build")
            && let Some(value) = build.get("rustflags")
        {
            push_rustflags_value(value, &mut config_arguments);
        }
        if let Some(targets) = table.get_table("target") {
            for (_, value) in targets.entries() {
                if let Some(target) = value.as_table()
                    && let Some(rustflags) = target.get("rustflags")
                {
                    push_rustflags_value(rustflags, &mut config_arguments);
                }
            }
        }
        parse_rustflags_args(&config_arguments, cfgs);
    }
}

fn push_rustflags_value(value: &TomlValue, arguments: &mut Vec<String>) {
    match value {
        TomlValue::String(text) => arguments.extend(text.split_whitespace().map(str::to_string)),
        TomlValue::Array(items) => {
            for item in items {
                if let Some(text) = item.as_str() {
                    arguments.push(text.to_string());
                }
            }
        }
        _ => {}
    }
}

fn parse_rustflags_args(arguments: &[String], cfgs: &mut BTreeSet<String>) {
    let mut index = 0usize;
    while index < arguments.len() {
        let argument = arguments[index].as_str();
        if argument == "--cfg" {
            if let Some(next) = arguments.get(index + 1)
                && let Some(clean) = clean_cfg_argument(next)
            {
                cfgs.insert(clean.to_string());
                index += 2;
                continue;
            }
        } else if let Some(rest) = argument.strip_prefix("--cfg=")
            && let Some(clean) = clean_cfg_argument(rest)
        {
            cfgs.insert(clean.to_string());
        }
        index += 1;
    }
}

fn clean_cfg_argument(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(trimmed);
    let trimmed = trimmed.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}
