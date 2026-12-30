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

//! Rust-parsed enforcement of ADR-0005's `#[path]` package boundary.
//!
//! Responsible for: parsing every tracked crate source with `syn`/`proc-macro2`, tracking
//! inline-module path bases and mounted sources, rejecting escaping/absolute/symlink-stepping paths
//! and disallowed symlink mounts, auditing tracked symlinks under `crates/`, checking literal
//! `include!` targets (including attributes), and failing closed on module/path synthesis or
//! quote/include shadowing inside macro token trees. NOT responsible for: macro expansion
//! (including proc-macro AST construction), type checking, or the `crates/types/generated` symlink
//! mount check (owned by `scripts/check_generated_dto_packaged.sh`). Upstream: Git and `syn`.
//! Downstream: `scripts/check_generated_dto_packaged.sh`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};
use syn::{AttrStyle, Attribute, Expr, Item, ItemMod, Lit, Meta};

mod macro_scan;
mod paths;
mod quote_audit;
#[cfg(test)]
mod tests;

use paths::{
    check_symlink_traversal, is_absolute_path, is_excluded_crate_subpath, is_under, is_under_allowed_mount, join_path,
    tracked_symlink_paths, validate_generated_route, walk_path,
};
use quote_audit::{QuoteImportAudit, collect_local_macro_names, collect_repository_shadowed_roots};

pub(crate) fn command(args: &[String]) -> ExitCode {
    let [root] = args else {
        eprintln!("usage: cargo xtask check-dto-packaged-paths <repository-root>");
        return ExitCode::from(2);
    };
    match run(Path::new(root)) {
        Ok(issues) if issues.is_empty() => ExitCode::SUCCESS,
        Ok(issues) => {
            for issue in issues {
                eprintln!("{issue}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("check-dto-packaged-paths: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(root: &Path) -> Result<Vec<String>, String> {
    let sources = tracked_sources(root)?;
    let symlinks = tracked_symlink_paths(root)?;
    let local_macros = collect_local_macro_names(root, &sources)?;
    let shadowed_roots = collect_repository_shadowed_roots(root, &sources)?;
    let mut queue: Vec<(String, SourceMode)> = sources
        .into_iter()
        .map(|relative| {
            let mode = source_mode_for(&relative);
            (relative, mode)
        })
        .collect();
    let mut guard = Guard {
        root: root.to_path_buf(),
        issues: Vec::new(),
        seen: HashSet::new(),
        mounted: Vec::new(),
        local_macros,
        shadowed_roots,
    };
    for symlink in symlinks {
        let crate_dir = crate_dir_for_source(&symlink);
        if let Err(detail) = check_symlink_traversal(root, &crate_dir, &symlink) {
            guard.issue(format!("{symlink}: {detail}"));
        }
    }
    let mut processed: HashSet<(String, SourceMode)> = HashSet::new();
    let mut cursor = 0;
    while cursor < queue.len() {
        let (relative, mode) = queue[cursor].clone();
        cursor += 1;
        if !processed.insert((relative.clone(), mode)) {
            continue;
        }
        let path = root.join(&relative);
        if fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
            guard.issue(format!(
                "{relative}: tracked Rust source is a symlink; symlinked sources can escape the package boundary"
            ));
            continue;
        }
        let source = match fs::read_to_string(&path) {
            Ok(source) => source,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("cannot read {relative}: {error}")),
        };
        let file = syn::parse_file(&source).map_err(|error| format!("{relative}: cannot parse Rust source: {error}"))?;
        check_file(&mut guard, &relative, &file, mode);
        queue.append(&mut guard.mounted);
    }
    Ok(guard.issues)
}

fn tracked_sources(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "core.quotepath=false", "ls-files", "-z", "--", "crates"])
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !output.status.success() {
        return Err(format!("git source enumeration failed: {}", output.status));
    }
    let mut sources = Vec::new();
    for raw in output.stdout.split(|byte| *byte == 0).filter(|raw| !raw.is_empty()) {
        let relative = std::str::from_utf8(raw)
            .map_err(|_| "tracked source path is not UTF-8".to_string())?
            .to_string();
        if !relative.ends_with(".rs") {
            continue;
        }
        let components: Vec<&str> = relative.split('/').collect();
        if components.len() < 2 || components[0] != "crates" {
            continue;
        }
        if components.len() > 3 && matches!(components[2], "tests" | "benches" | "examples") {
            continue;
        }
        sources.push(relative);
    }
    Ok(sources)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SourceMode {
    Default,
    Root,
    PathMounted,
}

fn source_mode_for(relative: &str) -> SourceMode {
    let Some(tail) = relative
        .strip_prefix("crates/")
        .and_then(|rest| rest.split_once('/'))
        .map(|(_, tail)| tail)
    else {
        return SourceMode::Default;
    };
    let filename = tail.rsplit('/').next().unwrap_or(tail);
    if matches!(filename, "lib.rs" | "main.rs" | "mod.rs") || matches!(tail, "build.rs" | "src/lib.rs" | "src/main.rs") {
        return SourceMode::Root;
    }
    if let Some(sub) = tail.strip_prefix("src/bin/") {
        let dir = sub.split('/').next().unwrap_or("");
        if !sub.contains('/') || sub == format!("{dir}/main.rs") {
            return SourceMode::Root;
        }
    }
    SourceMode::Default
}

struct Guard {
    root: PathBuf,
    issues: Vec<String>,
    seen: HashSet<String>,
    mounted: Vec<(String, SourceMode)>,
    local_macros: HashSet<String>,
    shadowed_roots: HashMap<String, HashSet<String>>,
}

impl Guard {
    fn issue(&mut self, message: String) {
        if self.seen.insert(message.clone()) {
            self.issues.push(message);
        }
    }

    fn record_mounted(&mut self, relative: &str, mode: SourceMode) {
        if is_under_allowed_mount(relative) || is_under(relative, "generated") {
            return;
        }
        if self.root.join(relative).is_file() {
            self.mounted.push((relative.to_string(), mode));
        }
    }
}

fn check_file(guard: &mut Guard, relative: &str, file: &syn::File, mode: SourceMode) {
    let crate_dir = crate_dir_for_source(relative);
    let source_dir = relative.rsplit_once('/').map_or("", |(dir, _)| dir).to_string();
    let filename = relative.rsplit('/').next().unwrap_or(relative);
    let stem = filename.strip_suffix(".rs").unwrap_or(filename);
    let module_dir = if mode == SourceMode::Default && !matches!(stem, "lib" | "main" | "mod") {
        stem
    } else {
        ""
    };
    let empty_shadowed = HashSet::new();
    let shadowed = guard.shadowed_roots.get(&crate_dir).unwrap_or(&empty_shadowed);
    let mut audit = QuoteImportAudit::new(&guard.local_macros, shadowed);
    audit.audit_file(file);
    if let Some(line) = audit.public_reexport_line {
        guard.issue(format!(
            "{relative}: quote-like public re-export on line {line} cannot be resolved by this guard; local quote macros can synthesize attributes"
        ));
    }
    if let Some(line) = audit.include_alias_line {
        guard.issue(format!(
            "{relative}: include! alias on line {line} cannot be resolved by this guard; invoke include! directly"
        ));
    }
    let mut walker = FileWalker {
        guard,
        relative: relative.to_string(),
        crate_dir,
        source_dir,
        module_dir: module_dir.to_string(),
        depth: 0,
        base: String::new(),
        quote_audit: audit,
    };
    for attr in &file.attrs {
        walker.check_attribute(attr);
    }
    for item in &file.items {
        walker.visit_item(item);
    }
}

fn crate_dir_for_source(source: &str) -> String {
    let components: Vec<&str> = source.split('/').collect();
    if components.first() == Some(&"crates") && components.get(1).is_some_and(|name| !name.is_empty()) {
        return format!("crates/{}", components[1]);
    }
    if let Some((crate_dir, _)) = source.split_once("/src/") {
        return crate_dir.to_string();
    }
    let normalized = if source.starts_with('/') {
        source.to_string()
    } else {
        format!("/{source}")
    };
    if let Some(index) = normalized.find("/crates/") {
        let tail = &normalized[index + "/crates/".len()..];
        let crate_name = tail.split('/').next().unwrap_or("");
        if !crate_name.is_empty() {
            let crate_dir = format!("{}{}", &normalized[..index + "/crates/".len()], crate_name);
            return if source.starts_with('/') {
                crate_dir
            } else {
                crate_dir.trim_start_matches('/').to_string()
            };
        }
    }
    source
        .split_once("/src/")
        .map_or_else(|| source.to_string(), |(dir, _)| dir.to_string())
}

struct FileWalker<'a> {
    guard: &'a mut Guard,
    relative: String,
    crate_dir: String,
    source_dir: String,
    module_dir: String,
    depth: usize,
    base: String,
    quote_audit: QuoteImportAudit,
}

enum AttrClass {
    None,
    Path { target: String, line: usize },
    Unreadable { line: usize },
}

impl FileWalker<'_> {
    fn quote_interpolation_allowed(&self, name: &str) -> bool {
        is_quote_macro(name) && self.quote_audit.quote_allowed(name)
    }

    fn visit_mod_item(&mut self, item: &ItemMod) {
        let attrs = classify_attrs(&item.attrs);
        let mut target = None;
        for attr in attrs {
            match attr {
                AttrClass::None => {}
                AttrClass::Path { target: path, line } => {
                    if target.is_none() {
                        target = Some((path, line));
                    } else {
                        self.guard.issue(format!(
                            "{}: #[path] on line {line} duplicates another #[path] on the same item; rustc applies only the first attribute",
                            self.relative
                        ));
                    }
                }
                AttrClass::Unreadable { line } => self.unreadable_path(line),
            }
        }
        for attr in &item.attrs {
            self.check_attribute_macros(attr);
            visit::visit_attribute(self, attr);
        }
        let name = item.ident.to_string();
        let name = name.strip_prefix("r#").unwrap_or(&name).to_string();
        if let Some((_, content)) = &item.content {
            let current_base = self.base.clone();
            let new_base = if let Some((path, _)) = &target {
                self.check_target(TargetKind::Dir, path, &current_base);
                let outer = if self.depth == 0 { "" } else { self.base.as_str() };
                join_path(outer, path)
            } else {
                let outer = if self.depth == 0 {
                    self.module_dir.as_str()
                } else {
                    self.base.as_str()
                };
                let new_base = join_path(outer, &name);
                self.check_plain_inline_base(&name, &new_base);
                new_base
            };
            let old_base = std::mem::replace(&mut self.base, new_base);
            self.depth += 1;
            for child in content {
                self.visit_item(child);
            }
            self.depth -= 1;
            self.base = old_base;
        } else if let Some((path, _)) = &target {
            let current_base = self.base.clone();
            self.check_target(TargetKind::File, path, &current_base);
        } else {
            self.record_plain_mod(&name);
        }
    }

    fn check_plain_inline_base(&mut self, name: &str, base: &str) {
        let combined = if self.source_dir.is_empty() {
            base.to_string()
        } else {
            format!("{}/{}", self.source_dir, base)
        };
        let (resolved, symlink_step, above) = walk_path(&self.guard.root, &self.crate_dir, &combined);
        if let Some(symlink) = symlink_step {
            self.guard.issue(format!(
                "{}: inline module {name} steps back out of the symlink {symlink} with `..`; a checkout follows the link first and a vendored copy does not, so the two resolve it differently",
                self.relative
            ));
            return;
        }
        if !is_under(&resolved, &self.crate_dir) && resolved != self.crate_dir {
            self.guard.issue(format!(
                "{}: inline module {name} resolves to {resolved}, outside the crate directory {}",
                self.relative, self.crate_dir
            ));
            return;
        }
        if above {
            self.guard.issue(format!(
                "{}: inline module {name} steps above the crate directory {} and comes back in by name; a vendored copy names that directory after the package, so the path exists only in a checkout",
                self.relative, self.crate_dir
            ));
            return;
        }
        let actual = match check_symlink_traversal(&self.guard.root, &self.crate_dir, &combined) {
            Ok(actual) => actual,
            Err(detail) => {
                self.guard.issue(format!("{}: inline module {name} {detail}", self.relative));
                return;
            }
        };
        if let Err(detail) = validate_generated_route(&resolved, &actual) {
            self.guard.issue(format!("{}: inline module {name} {detail}", self.relative));
            return;
        }
        if is_excluded_crate_subpath(&actual, &self.crate_dir) && !is_excluded_crate_subpath(&self.relative, &self.crate_dir) {
            self.guard.issue(format!(
                "{}: inline module {name} mounts excluded crate directory {actual}",
                self.relative
            ));
        }
    }

    fn record_plain_mod(&mut self, name: &str) {
        let module_dir = if self.depth == 0 {
            self.module_dir.as_str()
        } else {
            self.base.as_str()
        };
        let dir = if module_dir.is_empty() {
            self.source_dir.clone()
        } else {
            format!("{}/{}", self.source_dir, module_dir)
        };
        for suffix in [format!("{name}.rs"), format!("{name}/mod.rs")] {
            let combined = format!("{dir}/{suffix}");
            let (lexical, symlink_step, _) = walk_path(&self.guard.root, &self.crate_dir, &combined);
            if symlink_step.is_some() {
                continue;
            }
            let actual = match check_symlink_traversal(&self.guard.root, &self.crate_dir, &combined) {
                Ok(actual) => actual,
                Err(detail) => {
                    self.guard.issue(format!("{}: module {name} {detail}", self.relative));
                    continue;
                }
            };
            if let Err(detail) = validate_generated_route(&lexical, &actual) {
                self.guard.issue(format!("{}: module {name} {detail}", self.relative));
                continue;
            }
            if is_under(&actual, "generated") {
                continue;
            }
            if !is_under(&actual, &self.crate_dir) {
                self.guard.issue(format!(
                    "{}: module {name} resolves to {actual}, outside the crate directory {}",
                    self.relative, self.crate_dir
                ));
                continue;
            }
            if is_excluded_crate_subpath(&actual, &self.crate_dir) && !is_excluded_crate_subpath(&self.relative, &self.crate_dir)
            {
                self.guard
                    .issue(format!("{}: module {name} mounts excluded crate directory {actual}", self.relative));
                continue;
            }
            if !self.guard.root.join(&actual).is_file() {
                continue;
            }
            let mode = SourceMode::Default;
            self.guard.record_mounted(&actual, mode);
        }
    }

    fn check_include_macro(&mut self, mac: &syn::Macro) {
        let Some(segment) = mac.path.segments.last() else {
            return;
        };
        if ident_text(&segment.ident) != "include" {
            return;
        }
        let line = mac.span().start().line;
        self.check_include_tokens(&mac.tokens, line);
    }

    pub(super) fn check_include_tokens(&mut self, tokens: &TokenStream, line: usize) {
        let Some(target) = syn::parse2::<syn::LitStr>(tokens.clone())
            .ok()
            .and_then(|literal| plain_path_literal(&literal))
        else {
            self.guard.issue(format!(
                "{}: include! on line {line} cannot be resolved by this guard; write its path as one plain string literal",
                self.relative
            ));
            return;
        };
        self.check_include_target(&target, line);
    }

    fn check_include_target(&mut self, target: &str, line: usize) {
        if is_absolute_path(target) {
            self.guard.issue(format!(
                "{}: include! on line {line} uses the absolute path {target}, outside the crate directory {}",
                self.relative, self.crate_dir
            ));
            return;
        }
        let combined = format!("{}/{}", self.source_dir, target);
        let (lexical, symlink_step, above) = walk_path(&self.guard.root, &self.crate_dir, &combined);
        if let Some(symlink) = symlink_step {
            self.guard.issue(format!(
                "{}: include! on line {line} steps back out of the symlink {symlink} with `..`; a checkout follows the link first and a vendored copy does not, so the two resolve it differently",
                self.relative
            ));
            return;
        }
        if !is_under(&lexical, &self.crate_dir) && !is_under(&lexical, "generated") {
            self.guard.issue(format!(
                "{}: include! on line {line} resolves to {lexical}, outside the crate directory {} and the generated tree",
                self.relative, self.crate_dir
            ));
            return;
        }
        if above && is_under(&lexical, &self.crate_dir) {
            self.guard.issue(format!(
                "{}: include! on line {line} steps above the crate directory {} and comes back in by name; a vendored copy names that directory after the package, so the path exists only in a checkout",
                self.relative, self.crate_dir
            ));
            return;
        }
        let actual = match check_symlink_traversal(&self.guard.root, &self.crate_dir, &combined) {
            Ok(actual) => actual,
            Err(detail) => {
                self.guard
                    .issue(format!("{}: include! on line {line} {detail}", self.relative));
                return;
            }
        };
        if is_under(&actual, "generated/dto") && !is_under(&lexical, "crates/types/generated") {
            self.guard.issue(format!(
                "{}: include! on line {line} reaches {actual}, but generated/dto is only mounted through crates/types/generated",
                self.relative
            ));
            return;
        }
        if is_under(&actual, &self.crate_dir) && actual != self.crate_dir {
            let mode = SourceMode::PathMounted;
            self.guard.record_mounted(&actual, mode);
        } else if !is_under(&actual, "generated") {
            self.guard.issue(format!(
                "{}: include! on line {line} resolves to {actual}, outside the crate directory {} and the generated tree",
                self.relative, self.crate_dir
            ));
        }
    }

    fn check_attribute(&mut self, attr: &Attribute) {
        self.check_single_attr(attr);
        self.check_attribute_macros(attr);
        visit::visit_attribute(self, attr);
    }

    fn check_single_attr(&mut self, attr: &Attribute) {
        match classify_attr(attr) {
            AttrClass::None => {}
            AttrClass::Path { target, .. } => {
                let current_base = self.base.clone();
                self.check_target(TargetKind::Path, &target, &current_base);
            }
            AttrClass::Unreadable { line } => self.unreadable_path(line),
        }
    }

    fn unreadable_path(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: #[path] on line {line} cannot be resolved by this guard; write its path as one plain string literal",
            self.relative
        ));
    }

    fn check_target(&mut self, kind: TargetKind, target: &str, base: &str) {
        if is_absolute_path(target) || is_absolute_path(base) {
            let absolute = if is_absolute_path(target) { target } else { base };
            self.guard.issue(format!(
                "{}: #[path = \"{absolute}\"] is an absolute path, outside the crate directory {}",
                self.relative, self.crate_dir
            ));
            return;
        }
        let combined = format!(
            "{}/{}{}",
            self.source_dir,
            if base.is_empty() { String::new() } else { format!("{base}/") },
            target
        );
        let (resolved, symlink, above) = walk_path(&self.guard.root, &self.crate_dir, &combined);
        if let Some(symlink) = symlink {
            self.guard.issue(format!(
                "{}: #[path = \"{target}\"] steps back out of the symlink {symlink} with `..`; a checkout follows the link first and a vendored copy does not, so the two resolve it differently",
                self.relative
            ));
            return;
        }
        if !is_under(&resolved, &self.crate_dir) && !(matches!(kind, TargetKind::Dir) && resolved == self.crate_dir) {
            self.guard.issue(format!(
                "{}: #[path = \"{target}\"] resolves to {resolved}, outside the crate directory {}",
                self.relative, self.crate_dir
            ));
            return;
        }
        let actual = match check_symlink_traversal(&self.guard.root, &self.crate_dir, &combined) {
            Ok(actual) => actual,
            Err(detail) => {
                self.guard
                    .issue(format!("{}: #[path = \"{target}\"] {detail}", self.relative));
                return;
            }
        };
        if let Err(detail) = validate_generated_route(&resolved, &actual) {
            self.guard
                .issue(format!("{}: #[path = \"{target}\"] {detail}", self.relative));
            return;
        }
        if matches!(kind, TargetKind::Dir) && is_excluded_crate_subpath(&actual, &self.crate_dir) {
            self.guard.issue(format!(
                "{}: #[path = \"{target}\"] mounts excluded crate directory {actual}",
                self.relative
            ));
            return;
        }
        if above {
            self.guard.issue(format!(
                "{}: #[path = \"{target}\"] steps above the crate directory {} and comes back in by name; a vendored copy names that directory after the package, so the path exists only in a checkout",
                self.relative, self.crate_dir
            ));
        }
        if matches!(kind, TargetKind::File | TargetKind::Path) {
            let mode = SourceMode::PathMounted;
            self.guard.record_mounted(&actual, mode);
        }
    }
}

#[derive(Clone, Copy)]
enum TargetKind {
    Dir,
    File,
    Path,
}

impl<'ast> Visit<'ast> for FileWalker<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Mod(module) => self.visit_mod_item(module),
            Item::Macro(macro_item) => self.visit_macro_item(macro_item),
            Item::Verbatim(tokens) => {
                let line = tokens.span().start().line;
                self.issue_macro_path(line);
            }
            _ => visit::visit_item(self, item),
        }
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        self.check_attribute(attr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let line = mac.span().start().line;
        let name = mac.path.segments.last().map(|segment| ident_text(&segment.ident));
        let allow_interpolation = name.as_deref().is_some_and(|name| self.quote_interpolation_allowed(name));
        self.check_include_macro(mac);
        self.scan_macro_tokens(&mac.tokens, false, line, 0, allow_interpolation);
    }
}

fn classify_attrs(attrs: &[Attribute]) -> Vec<AttrClass> {
    attrs.iter().map(classify_attr).collect()
}

fn classify_attr(attr: &Attribute) -> AttrClass {
    let line = attr.span().start().line;
    let segments: Vec<String> = attr
        .path()
        .segments
        .iter()
        .map(|segment| ident_text(&segment.ident))
        .collect();
    let single_name = (segments.len() == 1).then(|| segments[0].as_str());
    if single_name == Some("path") {
        if matches!(attr.style, AttrStyle::Inner(_)) {
            return AttrClass::Unreadable { line };
        }
        let Meta::NameValue(name_value) = &attr.meta else {
            return AttrClass::Unreadable { line };
        };
        let Expr::Lit(expr_lit) = &name_value.value else {
            return AttrClass::Unreadable { line };
        };
        let Lit::Str(lit) = &expr_lit.lit else {
            return AttrClass::Unreadable { line };
        };
        return match plain_path_literal(lit) {
            Some(target) => AttrClass::Path { target, line },
            None => AttrClass::Unreadable { line },
        };
    }
    if single_name == Some("cfg_attr")
        && let Meta::List(list) = &attr.meta
    {
        let tokens = stream_trees(list.tokens.clone());
        let parts = split_commas(&tokens);
        if parts.iter().skip(1).any(|part| meta_spec_contains_path(part)) {
            return AttrClass::Unreadable { line };
        }
    }
    AttrClass::None
}

fn plain_path_literal(lit: &syn::LitStr) -> Option<String> {
    if !lit.suffix().is_empty() {
        return None;
    }
    let token = lit.token().to_string();
    let inner = token.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('\\') {
        return None;
    }
    Some(lit.value())
}

fn is_quote_macro(name: &str) -> bool {
    matches!(name, "quote" | "quote_spanned" | "parse_quote" | "parse_quote_spanned")
}

fn ident_text(ident: &proc_macro2::Ident) -> String {
    let text = ident.to_string();
    text.strip_prefix("r#").unwrap_or(&text).to_string()
}

fn stream_trees(stream: TokenStream) -> Vec<TokenTree> {
    stream.into_iter().collect()
}

fn is_punct(token: &TokenTree, ch: char) -> bool {
    matches!(token, TokenTree::Punct(punct) if punct.as_char() == ch)
}

fn split_commas(tokens: &[TokenTree]) -> Vec<Vec<TokenTree>> {
    let mut parts = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if is_punct(token, ',') {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(token.clone());
        }
    }
    parts.push(current);
    parts
}

fn meta_spec_contains_path(tokens: &[TokenTree]) -> bool {
    let mut segments = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        let TokenTree::Ident(ident) = &tokens[index] else {
            break;
        };
        segments.push(ident_text(ident));
        index += 1;
        if index + 1 < tokens.len() && is_punct(&tokens[index], ':') && is_punct(&tokens[index + 1], ':') {
            index += 2;
        } else {
            break;
        }
    }
    if segments.len() == 1 && segments[0] == "path" {
        return true;
    }
    if segments.len() == 1
        && segments[0] == "cfg_attr"
        && let Some(TokenTree::Group(group)) = tokens.get(index)
        && group.delimiter() == Delimiter::Parenthesis
    {
        let parts = split_commas(&stream_trees(group.stream()));
        return parts.iter().skip(1).any(|part| meta_spec_contains_path(part));
    }
    false
}
