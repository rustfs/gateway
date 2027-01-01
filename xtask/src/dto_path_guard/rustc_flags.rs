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

//! Shared rustc codegen/RUSTFLAGS fact parsing for the DTO path guard.
//!
//! Responsible for: parsing every rustc spelling of codegen options (`-C key=value`, `-Ckey=value`,
//! `--codegen key=value`, `--codegen=key=value`, bare boolean options, `-O`), `--cfg`/`--cfg=`
//! arguments, the opt-level-derived `debug_assertions` default, and signed `target-feature`
//! toggles. NOT responsible for: invoking rustc, reading manifests, or evaluating cfg expressions.
//! Upstream: rustc argv from the wrapper and RUSTFLAGS/Cargo config token lists. Downstream:
//! `rustc_wrapper.rs`, `depinfo_facts.rs`, `observed_units.rs`, and `build_depinfo.rs`.

use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CodegenFacts {
    pub(super) cfgs: Vec<String>,
    pub(super) debug_assertions: Option<bool>,
    pub(super) opt_level: Option<String>,
    pub(super) target_features: BTreeMap<String, bool>,
    pub(super) target_cpu: Option<String>,
    pub(super) extra_filename: Option<String>,
}

fn parse_bool_flag(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "on" | "yes" | "y" | "true" | "1" => Some(true),
        "off" | "no" | "n" | "false" | "0" => Some(false),
        _ => None,
    }
}

/// Rustc sets `cfg(debug_assertions)` by default only when the effective opt-level is `0`.
pub(super) fn default_debug_assertions(opt_level: Option<&str>) -> bool {
    matches!(opt_level, None | Some("0"))
}

/// Combines Cargo's profile debug-assertions/opt-level (authoritative from Cargo's JSON message or
/// the profile resolver) with explicit RUSTFLAGS codegen facts. Cargo only passes a profile
/// `-C debug-assertions=...` flag when the profile setting differs from rustc's default for the
/// profile opt-level; RUSTFLAGS options are appended afterwards, and an explicit RUSTFLAGS
/// debug-assertions flag always wins while a RUSTFLAGS opt-level only moves rustc's default when
/// Cargo did not pass an explicit profile flag.
pub(super) fn resolve_debug_assertions(
    profile_assertions: bool,
    profile_opt_level: &str,
    rust_flag_assertions: Option<bool>,
    rust_flag_opt_level: Option<&str>,
) -> bool {
    if let Some(explicit) = rust_flag_assertions {
        return explicit;
    }
    let profile_flag_passed = profile_assertions != default_debug_assertions(Some(profile_opt_level));
    if profile_flag_passed {
        return profile_assertions;
    }
    if let Some(opt_level) = rust_flag_opt_level {
        return default_debug_assertions(Some(opt_level));
    }
    profile_assertions
}

fn apply_target_features(value: &str, target_features: &mut BTreeMap<String, bool>) {
    for item in value.split(',') {
        let item = item.trim();
        if let Some(feature) = item.strip_prefix('+')
            && !feature.is_empty()
        {
            target_features.insert(feature.to_string(), true);
        } else if let Some(feature) = item.strip_prefix('-')
            && !feature.is_empty()
        {
            target_features.insert(feature.to_string(), false);
        }
    }
}

impl CodegenFacts {
    pub(super) fn apply_codegen_option(&mut self, option: &str) {
        let option = option.trim();
        if option == "debug-assertions" {
            self.debug_assertions = Some(true);
        } else if let Some(value) = option.strip_prefix("debug-assertions=") {
            if let Some(parsed) = parse_bool_flag(value) {
                self.debug_assertions = Some(parsed);
            }
        } else if let Some(value) = option.strip_prefix("opt-level=") {
            let value = value.trim();
            if !value.is_empty() {
                self.opt_level = Some(value.to_string());
            }
        } else if let Some(value) = option.strip_prefix("target-feature=") {
            apply_target_features(value, &mut self.target_features);
        } else if let Some(value) = option.strip_prefix("target-cpu=") {
            let value = value.trim();
            if !value.is_empty() {
                self.target_cpu = Some(value.to_string());
            }
        } else if let Some(value) = option.strip_prefix("extra-filename=") {
            self.extra_filename = Some(value.to_string());
        }
    }

    pub(super) fn apply_opt_shorthand(&mut self) {
        self.opt_level = Some("2".to_string());
    }

    pub(super) fn effective_debug_assertions(&self) -> bool {
        self.debug_assertions
            .unwrap_or_else(|| default_debug_assertions(self.opt_level.as_deref()))
    }
}

/// Shell-style word splitting for Cargo's string-valued `RUSTFLAGS`, `CARGO_BUILD_RUSTFLAGS`,
/// `CARGO_TARGET_<TRIPLE>_RUSTFLAGS`, and string config rustflags. Whitespace separates tokens;
/// single and double quotes group text and are removed; a backslash escapes the next character.
/// Array-valued config rustflags and encoded env rustflags must be passed as tokens without this.
pub(super) fn shell_split(text: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut started = false;
    let mut chars = text.chars().peekable();
    let mut single = false;
    let mut double = false;
    while let Some(ch) = chars.next() {
        if single {
            if ch == '\'' {
                single = false;
            } else {
                current.push(ch);
            }
            started = true;
            continue;
        }
        if double {
            match ch {
                '"' => double = false,
                '\\' => match chars.peek() {
                    Some('"') | Some('\\') | Some('$') | Some('`') => {
                        if let Some(escaped) = chars.next() {
                            current.push(escaped);
                        }
                    }
                    Some('\n') => {
                        chars.next();
                    }
                    _ => current.push('\\'),
                },
                _ => current.push(ch),
            }
            started = true;
            continue;
        }
        match ch {
            '\'' => {
                single = true;
                started = true;
            }
            '"' => {
                double = true;
                started = true;
            }
            '\\' => {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                    started = true;
                }
            }
            ch if ch.is_whitespace() => {
                if started {
                    args.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            _ => {
                current.push(ch);
                started = true;
            }
        }
    }
    if started {
        args.push(current);
    }
    args
}

/// Parses rustc argv or RUSTFLAGS tokens, accepting `-C value`, `-Cvalue`, `--codegen value`,
/// `--codegen=value`, `-O`, `--cfg value`, and `--cfg=value`.
pub(super) fn parse_rustc_arguments(args: &[String]) -> CodegenFacts {
    let mut facts = CodegenFacts::default();
    let mut index = 0usize;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "-C" || arg == "--codegen" {
            if let Some(value) = args.get(index + 1) {
                facts.apply_codegen_option(value);
                index += 1;
            }
        } else if let Some(value) = arg.strip_prefix("--codegen=") {
            facts.apply_codegen_option(value);
        } else if let Some(value) = arg.strip_prefix("-C") {
            if !value.is_empty() {
                facts.apply_codegen_option(value);
            }
        } else if arg == "-O" {
            facts.apply_opt_shorthand();
        } else if arg == "--cfg" {
            if let Some(value) = args.get(index + 1) {
                facts.cfgs.push(value.clone());
                index += 1;
            }
        } else if let Some(value) = arg.strip_prefix("--cfg=") {
            facts.cfgs.push(value.to_string());
        }
        index += 1;
    }
    facts
}

#[cfg(test)]
mod tests {
    use super::{CodegenFacts, parse_rustc_arguments, resolve_debug_assertions};

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn parses_every_codegen_spelling_and_opt_flag() {
        let parsed = parse_rustc_arguments(&args(&["-C", "debug-assertions=off"]));
        assert_eq!(parsed.debug_assertions, Some(false));
        let parsed = parse_rustc_arguments(&args(&["-Cdebug-assertions=off"]));
        assert_eq!(parsed.debug_assertions, Some(false));
        let parsed = parse_rustc_arguments(&args(&["--codegen", "debug-assertions=off"]));
        assert_eq!(parsed.debug_assertions, Some(false));
        let parsed = parse_rustc_arguments(&args(&["--codegen=debug-assertions=off"]));
        assert_eq!(parsed.debug_assertions, Some(false));
        let parsed = parse_rustc_arguments(&args(&["--codegen", "debug-assertions"]));
        assert_eq!(parsed.debug_assertions, Some(true));
        let parsed = parse_rustc_arguments(&args(&["-C", "debug-assertions"]));
        assert_eq!(parsed.debug_assertions, Some(true));
        let parsed = parse_rustc_arguments(&args(&["-O"]));
        assert_eq!(parsed.opt_level.as_deref(), Some("2"));
        assert!(!parsed.effective_debug_assertions());
        let parsed = parse_rustc_arguments(&args(&["-C", "opt-level=3", "--cfg", "foo", "--cfg=bar"]));
        assert_eq!(parsed.opt_level.as_deref(), Some("3"));
        assert_eq!(parsed.cfgs, vec!["foo".to_string(), "bar".to_string()]);
        assert!(!parsed.effective_debug_assertions());
    }

    #[test]
    fn target_features_apply_last_toggle_wins() {
        let parsed = parse_rustc_arguments(&args(&["-C", "target-feature=+i8mm,-avx", "-Ctarget-feature=-i8mm,+avx2"]));
        assert_eq!(parsed.target_features.get("i8mm"), Some(&false));
        assert_eq!(parsed.target_features.get("avx"), Some(&false));
        assert_eq!(parsed.target_features.get("avx2"), Some(&true));
        let repeated = parse_rustc_arguments(&args(&["--codegen=target-feature=+a", "--codegen", "target-feature=-a"]));
        assert_eq!(repeated.target_features.get("a"), Some(&false));
    }

    #[test]
    fn profile_debug_assertions_combine_with_rustflags() {
        // dev: profile opt 0, da true, no flag passed; RUSTFLAGS opt-level=3 flips the default.
        assert!(!resolve_debug_assertions(true, "0", None, Some("3")));
        // dev profile da=false is passed explicitly, so opt-level=0 in RUSTFLAGS cannot flip it.
        assert!(!resolve_debug_assertions(false, "0", None, Some("0")));
        // release: profile opt 3, da false, no flag passed; RUSTFLAGS opt-level=0 flips the default.
        assert!(resolve_debug_assertions(false, "3", None, Some("0")));
        // explicit RUSTFLAGS debug-assertions wins over everything.
        assert!(resolve_debug_assertions(false, "3", Some(true), Some("0")));
        assert!(CodegenFacts::default().effective_debug_assertions());
    }
}
