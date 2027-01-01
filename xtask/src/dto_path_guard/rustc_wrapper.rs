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

//! `RUSTC_WRAPPER` observation hook for Cargo oracle unit facts.
//!
//! Responsible for: forwarding rustc invocations unchanged while recording each compiled unit's
//! exact `--cfg`, crate-name/type, effective debug-assertion, test, proc-macro, target-feature,
//! out-dir, extra-filename and manifest facts. NOT responsible for: authenticating or trusting
//! those records, classifying dependencies, profile fallbacks, or rewriting rustc arguments.
//! Upstream: Cargo invoking the wrapper via `RUSTC_WRAPPER`. Downstream: `observed_units.rs`
//! validates each record against Cargo's own JSON artifact messages and fails closed on conflict.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use super::rustc_flags::CodegenFacts;

pub(super) const OBSERVE_ENV: &str = "DTO_GUARD_OBSERVE_DIR";

#[derive(Default)]
struct ParsedInvocation {
    crate_name: String,
    crate_types: Vec<String>,
    cfgs: Vec<String>,
    debug_assertions: Option<bool>,
    target_features: BTreeMap<String, bool>,
    target_cpu: Option<String>,
    extra_filename: Option<String>,
    out_dir_arg: Option<String>,
    source_file: Option<String>,
    test_flag: bool,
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
    let mut codegen = CodegenFacts::default();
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
        } else if arg == "-C" || arg == "--codegen" {
            if let Some(value) = args.get(index + 1) {
                codegen.apply_codegen_option(value);
                index += 1;
            }
        } else if let Some(value) = arg.strip_prefix("--codegen=") {
            codegen.apply_codegen_option(value);
        } else if let Some(value) = arg.strip_prefix("-C") {
            if !value.is_empty() {
                codegen.apply_codegen_option(value);
            }
        } else if arg == "-O" {
            codegen.apply_opt_shorthand();
        } else if let Some(value) = flag_value(arg, args, &mut index, "--edition")
            .or_else(|| flag_value(arg, args, &mut index, "--extern"))
            .or_else(|| flag_value(arg, args, &mut index, "--emit"))
            .or_else(|| flag_value(arg, args, &mut index, "--target"))
            .or_else(|| flag_value(arg, args, &mut index, "--sysroot"))
            .or_else(|| flag_value(arg, args, &mut index, "--cap-lints"))
            .or_else(|| flag_value(arg, args, &mut index, "--error-format"))
            .or_else(|| flag_value(arg, args, &mut index, "--color"))
            .or_else(|| flag_value(arg, args, &mut index, "--check-cfg"))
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
    parsed.debug_assertions = Some(codegen.effective_debug_assertions());
    parsed.target_features = codegen.target_features;
    parsed.target_cpu = codegen.target_cpu;
    parsed.extra_filename = codegen.extra_filename;
    parsed
}

#[cfg(test)]
pub(super) fn parse_invocation_target_cpu(args: &[String]) -> Option<String> {
    parse_invocation(args).target_cpu
}

pub(super) fn split_cfg(cfg: &str) -> (Option<String>, Option<String>, Option<String>) {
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
    Some(canonical.to_string_lossy().replace('\\', "/"))
}

/// Digest of compiler-emitted dep-info content captured immediately after rustc exits.
pub(super) fn dep_info_digest(bytes: &[u8]) -> String {
    let mut first: u64 = 0xcbf2_9ce4_8422_2325;
    let mut second: u64 = 0x8422_2325_cbf2_9ce4;
    for byte in bytes {
        first ^= u64::from(*byte);
        first = first.wrapping_mul(0x0000_0100_0000_01b3);
        second = second.rotate_left(7) ^ u64::from(*byte);
        second = second.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    format!("{first:016x}{second:016x}{:x}", bytes.len())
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
    // Records without a real dep file (for example Cargo's `--print=file-name` target probe)
    // are not attributable to any unit and would be rejected by the loader; do not emit them.
    let Some(dep_file) = dep_file else {
        return;
    };
    let test_unit = parsed.test_flag || parsed.cfgs.iter().any(|cfg| cfg.trim() == "test");
    let proc_macro = parsed.crate_types.iter().any(|kind| kind == "proc-macro");
    let dep_digest = fs::read(Path::new(&dep_file)).ok().map(|bytes| dep_info_digest(&bytes));
    let record = serde_json::json!({
        "dep_file": dep_file,
        "dep_digest": dep_digest,
        "crate_name": parsed.crate_name.clone(),
        "package_name": package_name,
        "manifest_dir": manifest_dir,
        "cfgs": parsed.cfgs.clone(),
        "crate_types": parsed.crate_types.clone(),
        "debug_assertions": parsed.debug_assertions,
        "target_features": parsed.target_features.clone(),
        "target_cpu": parsed.target_cpu.clone(),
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

#[cfg(test)]
mod tests {
    use super::{parse_invocation, split_cfg};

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
    fn records_effective_debug_assertions_for_opt_level_and_spellings() {
        let args: Vec<String> = ["--crate-name", "lib", "--codegen", "opt-level=3", "src/lib.rs"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let parsed = parse_invocation(&args);
        assert_eq!(parsed.debug_assertions, Some(false));
        let args: Vec<String> = ["--crate-name", "lib"].into_iter().map(str::to_string).collect();
        assert_eq!(parse_invocation(&args).debug_assertions, Some(true));
        let args: Vec<String> = ["--crate-name", "lib", "-O", "--codegen=target-feature=+i8mm"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let parsed = parse_invocation(&args);
        assert_eq!(parsed.debug_assertions, Some(false));
        assert_eq!(parsed.target_features.get("i8mm"), Some(&true));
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
}
