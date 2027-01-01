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

//! `RUSTC_WRAPPER` observation hooks for Cargo oracle unit facts.
//!
//! Responsible for: forwarding rustc invocations unchanged while recording each compiled unit's
//! exact `--cfg`, feature, debug-assertion, test, proc-macro, out-dir and manifest facts, and
//! loading those records into observed units keyed by emitted dep-info file. NOT responsible for:
//! classifying dependencies, profile fallbacks, or rewriting rustc arguments. Upstream: Cargo
//! invoking the wrapper via `RUSTC_WRAPPER`. Downstream: `cargo_oracle.rs` and `build_depinfo.rs`.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use super::paths::path_to_slash;

pub(super) const OBSERVE_ENV: &str = "DTO_GUARD_OBSERVE_DIR";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ObservedUnit {
    pub(super) dep_file: Option<String>,
    pub(super) crate_name: String,
    pub(super) package_name: Option<String>,
    pub(super) crate_rel: Option<String>,
    pub(super) cfgs: Vec<String>,
    pub(super) crate_types: Vec<String>,
    pub(super) features: Vec<String>,
    pub(super) extra_flags: Vec<String>,
    pub(super) extra_values: Vec<String>,
    pub(super) debug_assertions: Option<bool>,
    pub(super) test_unit: bool,
    pub(super) proc_macro: bool,
    pub(super) out_dir: Option<String>,
    pub(super) source_file: Option<String>,
}

#[derive(Default)]
pub(super) struct ObservedUnits {
    by_dep_file: HashMap<String, ObservedUnit>,
}

impl ObservedUnits {
    pub(super) fn for_dep_file(&self, dep_file: &Path) -> Option<&ObservedUnit> {
        let key = fs::canonicalize(dep_file)
            .map(|canonical| slash_path(&canonical))
            .unwrap_or_else(|_| slash_path(dep_file));
        self.by_dep_file.get(&key)
    }
}

fn slash_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[derive(Default)]
struct ParsedInvocation {
    crate_name: String,
    crate_types: Vec<String>,
    cfgs: Vec<String>,
    debug_assertions: Option<bool>,
    extra_filename: Option<String>,
    out_dir_arg: Option<String>,
    source_file: Option<String>,
    test_flag: bool,
}

fn parse_c_flag(value: &str, parsed: &mut ParsedInvocation) {
    if let Some(flag) = value.strip_prefix("debug-assertions=") {
        parsed.debug_assertions = match flag.trim().to_ascii_lowercase().as_str() {
            "on" | "yes" | "y" | "true" => Some(true),
            "off" | "no" | "n" | "false" => Some(false),
            _ => parsed.debug_assertions,
        };
    } else if value.trim() == "debug-assertions" {
        parsed.debug_assertions = Some(true);
    } else if let Some(extra) = value.strip_prefix("extra-filename=") {
        parsed.extra_filename = Some(extra.to_string());
    }
}

fn flag_value(arg: &str, args: &[String], index: &mut usize, name: &str) -> Option<String> {
    if arg == name {
        let value = args.get(*index + 1).cloned();
        if value.is_some() {
            *index += 1;
        }
        return value;
    }
    let prefix = format!("{name}=");
    arg.strip_prefix(&prefix).map(str::to_string)
}

fn parse_invocation(args: &[String]) -> ParsedInvocation {
    let mut parsed = ParsedInvocation::default();
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if let Some(value) = flag_value(arg, args, &mut index, "--crate-name") {
            parsed.crate_name = value;
        } else if let Some(value) = flag_value(arg, args, &mut index, "--crate-type") {
            parsed.crate_types.push(value);
        } else if let Some(value) = flag_value(arg, args, &mut index, "--cfg") {
            parsed.cfgs.push(value);
        } else if let Some(value) = flag_value(arg, args, &mut index, "--out-dir") {
            parsed.out_dir_arg = Some(value);
        } else if arg == "--test" {
            parsed.test_flag = true;
        } else if arg == "-C" {
            if let Some(value) = args.get(index + 1) {
                parse_c_flag(value, &mut parsed);
                index += 1;
            }
        } else if let Some(value) = arg.strip_prefix("-C") {
            parse_c_flag(value, &mut parsed);
        } else if let Some(value) = flag_value(arg, args, &mut index, "--edition")
            .or_else(|| flag_value(arg, args, &mut index, "--extern"))
            .or_else(|| flag_value(arg, args, &mut index, "--emit"))
            .or_else(|| flag_value(arg, args, &mut index, "--target"))
            .or_else(|| flag_value(arg, args, &mut index, "--sysroot"))
            .or_else(|| flag_value(arg, args, &mut index, "--cap-lints"))
            .or_else(|| flag_value(arg, args, &mut index, "--error-format"))
            .or_else(|| flag_value(arg, args, &mut index, "--color"))
            .or_else(|| flag_value(arg, args, &mut index, "-L"))
            .or_else(|| flag_value(arg, args, &mut index, "-A"))
            .or_else(|| flag_value(arg, args, &mut index, "-W"))
            .or_else(|| flag_value(arg, args, &mut index, "-D"))
            .or_else(|| flag_value(arg, args, &mut index, "-F"))
            .or_else(|| flag_value(arg, args, &mut index, "-o"))
        {
            let _ = value;
        } else if !arg.starts_with('-') && arg.ends_with(".rs") && parsed.source_file.is_none() {
            parsed.source_file = Some(arg.to_string());
        }
        index += 1;
    }
    parsed
}

fn split_cfg(cfg: &str) -> (Option<String>, Option<String>, Option<String>) {
    let trimmed = cfg.trim();
    if let Some(value) = trimmed.strip_prefix("feature=") {
        let feature = value.trim().trim_matches('"').trim_matches('\'').to_string();
        return (Some(feature), None, None);
    }
    if let Some((name, value)) = trimmed.split_once('=') {
        return (
            None,
            None,
            Some(format!("{}={}", name.trim(), value.trim().trim_matches('"').trim_matches('\''))),
        );
    }
    if trimmed.is_empty() {
        (None, None, None)
    } else {
        (None, Some(trimmed.to_string()), None)
    }
}

fn constructed_dep_file(parsed: &ParsedInvocation, out_dir_arg: Option<&str>) -> Option<PathBuf> {
    if parsed.crate_name.is_empty() {
        return None;
    }
    let out_dir = Path::new(out_dir_arg?);
    let extra = parsed.extra_filename.as_deref().unwrap_or("");
    let candidate = out_dir.join(format!("{}{extra}.d", parsed.crate_name));
    candidate.is_file().then(|| fs::canonicalize(&candidate).unwrap_or(candidate))
}

fn canonical_string(path: &Path) -> Option<String> {
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Some(slash_path(&canonical))
}

fn write_record(observe_dir: &Path, parsed: &ParsedInvocation, args: &[String], exit_code: i32) {
    let env_value = |name: &str| env::var(name).ok().filter(|value| !value.is_empty());
    let package_name = env_value("CARGO_PKG_NAME");
    let manifest_dir = env_value("CARGO_MANIFEST_DIR");
    let out_dir_env = env_value("OUT_DIR");
    let out_dir_arg = parsed.out_dir_arg.clone().or_else(|| env_value("OUT_DIR"));
    let dep_file = parsed
        .source_file
        .as_ref()
        .and_then(|_| constructed_dep_file(parsed, out_dir_arg.as_deref()))
        .and_then(|path| canonical_string(&path));
    let test_unit = parsed.test_flag || parsed.cfgs.iter().any(|cfg| cfg.trim() == "test");
    let proc_macro = parsed.crate_types.iter().any(|kind| kind == "proc-macro");
    let record = serde_json::json!({
        "dep_file": dep_file,
        "crate_name": parsed.crate_name.clone(),
        "package_name": package_name,
        "manifest_dir": manifest_dir,
        "cfgs": parsed.cfgs.clone(),
        "crate_types": parsed.crate_types.clone(),
        "debug_assertions": parsed.debug_assertions,
        "test_unit": test_unit,
        "proc_macro": proc_macro,
        "out_dir": out_dir_env.or(out_dir_arg),
        "source_file": parsed.source_file.clone(),
        "args": args,
        "exit_code": exit_code,
    });
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let path = observe_dir.join(format!("unit-{}-{nonce}.json", std::process::id()));
    let temporary = observe_dir.join(format!(".unit-{}-{nonce}.tmp", std::process::id()));
    if fs::write(&temporary, record.to_string()).is_err() || fs::rename(&temporary, &path).is_err() {
        let _ = fs::remove_file(&temporary);
    }
}

pub(super) fn wrapper_command(args: &[String]) -> ExitCode {
    let Some((rustc, rustc_args)) = args.split_first() else {
        eprintln!("rustc wrapper: missing rustc executable");
        return ExitCode::from(2);
    };
    let parsed = parse_invocation(rustc_args);
    let status = Command::new(rustc).args(rustc_args).status();
    let exit_code = match status {
        Ok(status) => {
            if !parsed.crate_name.is_empty()
                && let Some(observe_dir) = env::var_os(OBSERVE_ENV)
            {
                write_record(Path::new(&observe_dir), &parsed, rustc_args, status.code().unwrap_or(1));
            }
            status.code().unwrap_or(1)
        }
        Err(error) => {
            eprintln!("rustc wrapper: cannot execute {rustc}: {error}");
            1
        }
    };
    if (0..=255).contains(&exit_code) {
        ExitCode::from(exit_code as u8)
    } else {
        ExitCode::from(1)
    }
}

pub(super) fn load_observed_units(observe_dir: &Path, root: &Path) -> Result<ObservedUnits, String> {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut observed = ObservedUnits::default();
    let Ok(entries) = fs::read_dir(observe_dir) else {
        return Ok(observed);
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|extension| extension.to_str()) == Some("json"))
        .collect();
    paths.sort();
    for path in paths {
        let text = fs::read_to_string(&path).map_err(|error| format!("cannot read observed unit {}: {error}", path.display()))?;
        let value: serde_json::Value =
            serde_json::from_str(&text).map_err(|error| format!("cannot parse observed unit {}: {error}", path.display()))?;
        let string_array = |key: &str| -> Vec<String> {
            value
                .get(key)
                .and_then(serde_json::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        let cfgs = string_array("cfgs");
        let mut features = Vec::new();
        let mut extra_flags = Vec::new();
        let mut extra_values = Vec::new();
        for cfg in &cfgs {
            match split_cfg(cfg) {
                (Some(feature), _, _) if !feature.is_empty() => features.push(feature),
                (_, Some(flag), _) => extra_flags.push(flag),
                (_, _, Some(entry)) => extra_values.push(entry),
                _ => {}
            }
        }
        features.sort();
        features.dedup();
        extra_flags.sort();
        extra_flags.dedup();
        extra_values.sort();
        extra_values.dedup();
        let dep_file = value.get("dep_file").and_then(serde_json::Value::as_str).map(str::to_string);
        let manifest_dir = value
            .get("manifest_dir")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let crate_rel = manifest_dir.as_deref().and_then(|manifest| {
            let manifest = fs::canonicalize(manifest).ok()?;
            let relative = manifest.strip_prefix(&root).ok()?;
            let relative = path_to_slash(relative)?;
            Some(if relative.is_empty() { String::new() } else { relative })
        });
        let unit = ObservedUnit {
            dep_file: dep_file.clone(),
            crate_name: value
                .get("crate_name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string(),
            package_name: value
                .get("package_name")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            crate_rel,
            cfgs,
            crate_types: string_array("crate_types"),
            features,
            extra_flags,
            extra_values,
            debug_assertions: value.get("debug_assertions").and_then(serde_json::Value::as_bool),
            test_unit: value.get("test_unit").and_then(serde_json::Value::as_bool).unwrap_or(false),
            proc_macro: value.get("proc_macro").and_then(serde_json::Value::as_bool).unwrap_or(false),
            out_dir: value.get("out_dir").and_then(serde_json::Value::as_str).map(str::to_string),
            source_file: value
                .get("source_file")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
        };
        if let Some(dep_file) = dep_file {
            observed.by_dep_file.insert(dep_file, unit);
        }
    }
    Ok(observed)
}

#[cfg(test)]
mod tests {
    use super::{ObservedUnit, ObservedUnits, parse_invocation, split_cfg};

    #[test]
    fn parses_cargo_rustc_flags_into_observed_facts() {
        let args: Vec<String> = [
            "--crate-name",
            "fixture_consumer",
            "--edition=2021",
            "--crate-type",
            "lib",
            "--emit=dep-info,metadata",
            "--cfg",
            "feature=\"default\"",
            "--cfg",
            "feature=\"on\"",
            "--cfg",
            "only_a",
            "--cfg",
            "gen_cfg=\"v\"",
            "-C",
            "debug-assertions=off",
            "-C",
            "extra-filename=-58f280e9150a3e61",
            "--out-dir",
            "/tmp/deps",
            "src/lib.rs",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let parsed = parse_invocation(&args);
        assert_eq!(parsed.crate_name, "fixture_consumer");
        assert_eq!(parsed.crate_types, vec!["lib".to_string()]);
        assert_eq!(parsed.debug_assertions, Some(false));
        assert_eq!(parsed.extra_filename.as_deref(), Some("-58f280e9150a3e61"));
        assert_eq!(parsed.source_file.as_deref(), Some("src/lib.rs"));
        assert_eq!(parsed.cfgs.len(), 4);
        assert!(!parsed.test_flag);
    }

    #[test]
    fn detects_test_and_proc_macro_units() {
        let args: Vec<String> = ["--crate-name", "inject", "--crate-type", "proc-macro", "--test"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let parsed = parse_invocation(&args);
        assert!(parsed.test_flag);
        assert!(parsed.crate_types.iter().any(|kind| kind == "proc-macro"));
    }

    #[test]
    fn splits_feature_and_extra_cfg_forms() {
        assert_eq!(split_cfg("feature=\"default\"").0.as_deref(), Some("default"));
        assert_eq!(split_cfg("only_a").1.as_deref(), Some("only_a"));
        assert_eq!(split_cfg("feature=\"on\"").0.as_deref(), Some("on"));
        assert_eq!(split_cfg("gen_cfg=\"v\"").2.as_deref(), Some("gen_cfg=v"));
    }

    #[test]
    fn loads_recorded_units_and_matches_canonical_dep_file() {
        let root = std::env::temp_dir().join(format!("dto-wrapper-load-{}", std::process::id()));
        let observe = root.join("observe");
        let deps = root.join("target/debug/deps");
        std::fs::create_dir_all(&deps).expect("create deps");
        std::fs::create_dir_all(&observe).expect("create observe");
        let dep_file = deps.join("fixture_consumer-0123456789abcdef.d");
        std::fs::write(&dep_file, "x:\n").expect("write dep fixture");
        let canonical_dep = std::fs::canonicalize(&dep_file).expect("canonical dep fixture");
        let record = serde_json::json!({
            "dep_file": canonical_dep.to_string_lossy(),
            "crate_name": "fixture_consumer",
            "package_name": "fixture-consumer",
            "manifest_dir": root.join("crates/consumer").to_string_lossy(),
            "cfgs": ["feature=\"default\"", "feature=\"on\"", "only_a"],
            "crate_types": ["lib"],
            "debug_assertions": false,
            "test_unit": false,
            "proc_macro": false,
        });
        std::fs::write(observe.join("unit-1.json"), record.to_string()).expect("write record");
        std::fs::create_dir_all(root.join("crates/consumer")).expect("create crate dir");
        let units = super::load_observed_units(&observe, &root).expect("load observed units");
        let unit = units.for_dep_file(&dep_file).expect("observed unit matches");
        assert_eq!(unit.features, vec!["default".to_string(), "on".to_string()]);
        assert_eq!(unit.extra_flags, vec!["only_a".to_string()]);
        assert_eq!(unit.debug_assertions, Some(false));
        assert_eq!(unit.package_name.as_deref(), Some("fixture-consumer"));
        assert!(units.for_dep_file(std::path::Path::new("/nonexistent.d")).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lookup_matches_dep_file_path() {
        let mut units = ObservedUnits::default();
        units.by_dep_file.insert(
            "/tmp/deps/fixture_consumer-0123.d".to_string(),
            ObservedUnit {
                crate_name: "fixture_consumer".to_string(),
                features: vec!["default".to_string()],
                ..ObservedUnit::default()
            },
        );
        assert!(
            units
                .for_dep_file(std::path::Path::new("/tmp/deps/fixture_consumer-0123.d"))
                .is_some()
        );
        assert!(units.for_dep_file(std::path::Path::new("/tmp/deps/other.d")).is_none());
    }
}
