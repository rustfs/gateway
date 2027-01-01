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

//! Parsing and gating of rustc `--error-format=json` probe diagnostics.
//!
//! Responsible for: decoding diagnostic JSON lines, rendering concise human-readable probe
//! errors, and deciding whether a failed probe may still be accepted because every error is a
//! probe-mirror-only unresolved dependency-root import/module error. NOT responsible for: rustc
//! invocation, dep-info parsing, or dependency classification. Upstream: probe rustc stderr.
//! Downstream: `probe.rs`.

use std::collections::HashMap;

use proc_macro2::TokenTree;
use serde_json::Value;

#[derive(Clone, Debug)]
pub(super) struct ProbeDiagnostic {
    pub(super) level: String,
    pub(super) code: Option<String>,
    pub(super) message: String,
    pub(super) rendered: String,
    pub(super) span_text: String,
}

#[derive(Default)]
pub(super) struct ProbeDiagnostics {
    pub(super) diagnostics: Vec<ProbeDiagnostic>,
    pub(super) raw_lines: Vec<String>,
}

impl ProbeDiagnostics {
    pub(super) fn text(&self) -> String {
        let mut text = String::new();
        for line in &self.raw_lines {
            text.push_str(line);
            text.push('\n');
        }
        for diagnostic in &self.diagnostics {
            if !diagnostic.rendered.is_empty() {
                text.push_str(&diagnostic.rendered);
            } else {
                text.push_str(&diagnostic.message);
            }
            text.push('\n');
        }
        text
    }

    pub(super) fn errors(&self) -> Vec<&ProbeDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.level == "error" || diagnostic.level.starts_with("error:"))
            .collect()
    }

    fn ignorable_error(diagnostic: &ProbeDiagnostic) -> bool {
        diagnostic.code.is_none()
            && (diagnostic.message.starts_with("aborting due to ") || diagnostic.span_text.contains("compile_error!"))
    }

    /// Accept only success, or a narrow allowlist of probe-mirror-only resolution errors for
    /// declared dependency roots.
    pub(super) fn gate(&self, success: bool, dependency_roots: &[String], allow_any_unresolved: bool) -> Result<(), String> {
        if success {
            return Ok(());
        }
        let errors = self.errors();
        if errors.is_empty() {
            let detail = self.concise();
            return Err(format!("rustc exited unsuccessfully without an error diagnostic: {detail}"));
        }
        for diagnostic in errors {
            if Self::ignorable_error(diagnostic) {
                continue;
            }
            if !self.diagnostic_allowed(diagnostic, dependency_roots, allow_any_unresolved) {
                let code = diagnostic.code.as_deref().unwrap_or("no-code");
                return Err(format!("{code}: {}", first_line(&diagnostic.message)));
            }
        }
        Ok(())
    }

    fn diagnostic_allowed(&self, diagnostic: &ProbeDiagnostic, dependency_roots: &[String], allow_any_unresolved: bool) -> bool {
        let Some(code) = diagnostic.code.as_deref() else {
            return diagnostic.message.starts_with("cannot find macro ")
                || diagnostic.message.starts_with("cannot find attribute ")
                || diagnostic.message.starts_with("cannot find derive macro ")
                || diagnostic.message.starts_with("cannot find trait ")
                || diagnostic.message.starts_with("cannot find module or crate ")
                || diagnostic.message.starts_with("unresolved import ")
                || diagnostic.message.starts_with("cannot find ");
        };
        if matches!(code, "E0405" | "E0408" | "E0364" | "E0603") {
            // Post-expansion type/visibility/pattern binding errors; rustc has already completed
            // macro expansion and emitted complete dep-info.
            return true;
        }
        if code == "E0583" {
            // A missing out-of-line module file does not stop macro expansion; rustc still emits
            // complete dep-info (cross-checked by probe coverage).
            return diagnostic.message.starts_with("file not found for module");
        }
        if matches!(code, "E0425" | "E0412" | "E0422" | "E0423" | "E0428" | "E0531" | "E0532") {
            // Post-expansion name-resolution errors: macro expansion (and therefore dep-info) is
            // already complete; the missing module/value exists only in the synthetic probe world.
            return true;
        }
        if !matches!(code, "E0432" | "E0433" | "E0463") {
            return false;
        }
        if allow_any_unresolved {
            return true;
        }
        let Some(root) = unresolved_root(&diagnostic.message, &diagnostic.rendered) else {
            return false;
        };
        let normalized_root = normalize_root(&root);
        dependency_roots.iter().any(|declared| {
            normalize_root(declared) == normalized_root || normalize_root(&declared.replace('-', "_")) == normalized_root
        })
    }

    pub(super) fn concise(&self) -> String {
        let mut parts = Vec::new();
        for diagnostic in self.errors() {
            let code = diagnostic.code.as_deref().unwrap_or("");
            let message = first_line(&diagnostic.message);
            if code.is_empty() {
                parts.push(format!("error: {message}"));
            } else {
                parts.push(format!("{code}: {message}"));
            }
            if parts.len() >= 4 {
                break;
            }
        }
        if parts.is_empty() {
            for line in self.raw_lines.iter().take(4) {
                parts.push(line.clone());
            }
        }
        if parts.is_empty() {
            "rustc reported no diagnostic".to_string()
        } else {
            parts.join("; ")
        }
    }
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("").trim().to_string()
}

fn normalize_root(name: &str) -> String {
    name.trim()
        .trim_matches('`')
        .strip_prefix("r#")
        .unwrap_or(name)
        .replace('-', "_")
}

pub(super) fn parse(stderr: &str) -> ProbeDiagnostics {
    let mut parsed = ProbeDiagnostics::default();
    for line in stderr.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('{')
            && let Ok(value) = serde_json::from_str::<Value>(trimmed)
        {
            if value.get("$message_type").and_then(Value::as_str) == Some("diagnostic") {
                let level = value.get("level").and_then(Value::as_str).unwrap_or("").to_string();
                let message = value.get("message").and_then(Value::as_str).unwrap_or("").to_string();
                let code = value
                    .get("code")
                    .and_then(|code| code.get("code"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let rendered = value.get("rendered").and_then(Value::as_str).unwrap_or("").to_string();
                let mut span_text = String::new();
                if let Some(spans) = value.get("spans").and_then(Value::as_array) {
                    for span in spans {
                        if let Some(texts) = span.get("text").and_then(Value::as_array) {
                            for entry in texts {
                                if let Some(text) = entry.get("text").and_then(Value::as_str) {
                                    span_text.push_str(text);
                                    span_text.push('\n');
                                }
                            }
                        }
                    }
                }
                parsed.diagnostics.push(ProbeDiagnostic {
                    level,
                    code,
                    message,
                    rendered,
                    span_text,
                });
            }
            continue;
        }
        parsed.raw_lines.push(trimmed.to_string());
    }
    parsed
}

fn unresolved_root(message: &str, rendered: &str) -> Option<String> {
    for text in [message, rendered] {
        for (needle, suffix) in [
            ("unresolved import `", "`"),
            ("use of unresolved module or unlinked crate `", "`"),
            ("use of undeclared crate or module `", "`"),
            ("can't find crate for `", "`"),
            ("unresolved module or unlinked crate `", "`"),
            ("failed to resolve: use of unresolved crate `", "`"),
        ] {
            if let Some((_, rest)) = text.split_once(needle)
                && let Some((name, _)) = rest.split_once(suffix)
            {
                let root = name.split("::").next().unwrap_or(name).trim();
                if !root.is_empty() {
                    return Some(root.to_string());
                }
            }
        }
    }
    None
}

/// Aliases bound to declared dependency roots in probe source (`extern crate quote as q;`,
/// `use quote as q;`, `use quote::{self as q};`). Used only to tolerate probe-mirror resolution
/// errors for declared dependencies whose mirror has no externs.
pub(super) fn dependency_aliases(source: &str, dependency_roots: &[String]) -> Vec<(String, String)> {
    let Ok(tokens) = super::rust_source::tokenize(source) else {
        return Vec::new();
    };
    let declared: Vec<String> = dependency_roots.iter().map(|root| normalize_root(root)).collect();
    let mut aliases: HashMap<String, String> = HashMap::new();
    let mut pending = Vec::new();
    collect_alias_candidates(&tokens, &mut pending, 0);
    for (root, binding) in pending {
        let normalized_root = normalize_root(&root);
        let target = aliases.get(&normalized_root).cloned().unwrap_or(normalized_root);
        if declared.contains(&target) && normalize_root(&binding) != target {
            aliases.entry(normalize_root(&binding)).or_insert(target);
        }
    }
    let mut resolved = Vec::new();
    for (alias, target) in aliases {
        resolved.push((alias, target));
    }
    resolved.sort();
    resolved
}

fn collect_alias_candidates(tokens: &[TokenTree], out: &mut Vec<(String, String)>, depth: usize) {
    if depth > 64 {
        return;
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if let Some(item) = super::probe_rewrite_scope::detect_use_item(tokens, index) {
            let (entries, _) = super::probe_rewrite_scope::parse_clause(&item.clause);
            for (path, binding) in entries {
                if let Some(root) = path.first() {
                    out.push((root.clone(), binding));
                }
            }
            index = item.next_index;
            continue;
        }
        if let TokenTree::Ident(ident) = &tokens[index]
            && super::cfg_scan::ident_name(ident) == "extern"
            && matches!(tokens.get(index + 1), Some(TokenTree::Ident(next)) if super::cfg_scan::ident_name(next) == "crate")
            && let Some(TokenTree::Ident(root)) = tokens.get(index + 2)
        {
            let root_name = super::cfg_scan::ident_name(root);
            if matches!(tokens.get(index + 3), Some(TokenTree::Ident(next)) if super::cfg_scan::ident_name(next) == "as")
                && let Some(TokenTree::Ident(alias)) = tokens.get(index + 4)
            {
                out.push((root_name, super::cfg_scan::ident_name(alias)));
            }
        }
        if let TokenTree::Group(group) = &tokens[index] {
            collect_alias_candidates(&group.stream().into_iter().collect::<Vec<_>>(), out, depth + 1);
        }
        index += 1;
    }
}
