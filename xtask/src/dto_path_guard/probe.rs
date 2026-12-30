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

//! Isolated rustc dep-info probes for the DTO path guard.
//!
//! Responsible for: creating a symlink mirror of one source tree, shadowing data-only
//! `include_str!`/`include_bytes!` macros, invoking rustc with `--emit=dep-info`, and parsing the
//! emitted dependency list. NOT responsible for: deciding whether a dependency is allowed,
//! cargo metadata, or package/file-list checks. Upstream: a crate target root from `cargo
//! metadata`. Downstream: the DTO path guard.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use syn::spanned::Spanned as _;
use syn::{AttrStyle, File};

const INCLUDE_SHADOWS: &str = r#"
#[allow(unused_macros)]
macro_rules! include_str { ($($t:tt)*) => { "" }; }
#[allow(unused_macros)]
macro_rules! include_bytes { ($($t:tt)*) => { b"" }; }
"#;

const INCLUDE_MACRO_SHADOW: &str = r#"
#[allow(unused_macros)]
macro_rules! include { ($($t:tt)*) => {}; }
"#;

pub(super) struct ProbeContext<'a> {
    pub(super) source_rel: &'a str,
    pub(super) crate_rel: &'a str,
    pub(super) edition: &'a str,
    pub(super) crate_type: &'a str,
    pub(super) features: &'a [String],
    pub(super) package_name: &'a str,
    pub(super) package_version: &'a str,
}

#[derive(Clone, Copy)]
pub(super) struct ProbeMode {
    pub(super) test_cfg: bool,
    pub(super) shadow_include: bool,
}

pub(super) struct ProbeOutcome {
    pub(super) mirror: PathBuf,
    pub(super) dependencies: Vec<String>,
}

pub(super) fn probe(
    root: &Path,
    scratch: &Path,
    index: usize,
    tag: &str,
    context: &ProbeContext<'_>,
    source: &str,
    mode: ProbeMode,
) -> Result<ProbeOutcome, String> {
    let mirror = scratch.join(format!("mirror-{index}-{tag}"));
    fs::create_dir_all(&mirror).map_err(|error| format!("cannot create probe mirror: {error}"))?;
    prepare_mirror(root, &mirror, context.source_rel, source, mode.shadow_include)?;
    let out_dir = scratch.join(format!("out-{index}-{tag}"));
    fs::create_dir_all(&out_dir).map_err(|error| format!("cannot create probe output directory: {error}"))?;

    let mut command = Command::new("rustc");
    command
        .current_dir(&mirror)
        .arg("--edition")
        .arg(context.edition)
        .arg("--crate-type")
        .arg(context.crate_type)
        .arg("--crate-name")
        .arg("dto_path_guard_probe")
        .arg("--emit=dep-info")
        .arg("--out-dir")
        .arg(&out_dir)
        .arg(context.source_rel)
        .env("CARGO_MANIFEST_DIR", mirror.join(context.crate_rel))
        .env("CARGO_PKG_NAME", context.package_name)
        .env("CARGO_PKG_VERSION", context.package_version)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS");
    if mode.test_cfg {
        command.arg("--cfg").arg("test");
    }
    for feature in context.features {
        command.arg("--cfg").arg(format!("feature=\"{feature}\""));
    }
    let output = command.output().map_err(|error| format!("cannot run rustc: {error}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let dep_file = out_dir.join("dto_path_guard_probe.d");
    let dep_info = match fs::read_to_string(&dep_file) {
        Ok(dep_info) => dep_info,
        Err(error) => {
            let detail = concise_rustc_error(&stderr);
            return Err(format!("rustc did not emit dep-info for {}: {detail} ({error})", context.source_rel));
        }
    };
    let dependencies = parse_dep_info(&dep_info)?;
    Ok(ProbeOutcome { mirror, dependencies })
}

pub(super) fn parse_dep_info(text: &str) -> Result<Vec<String>, String> {
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    let first = joined
        .lines()
        .next()
        .ok_or_else(|| "rustc emitted an empty dep-info file".to_string())?;
    let (_, deps) = first
        .split_once(": ")
        .ok_or_else(|| format!("cannot parse rustc dep-info line: {first}"))?;
    let mut out = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in deps.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    if !current.is_empty() {
        out.push(current);
    }
    Ok(out)
}

fn concise_rustc_error(stderr: &str) -> String {
    let mut lines = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4)
        .collect::<Vec<_>>();
    if lines.is_empty() {
        return "rustc reported no diagnostic".to_string();
    }
    if lines.get(1).is_some_and(|line| line.starts_with('|')) {
        lines.remove(1);
    }
    lines.join("; ")
}

fn prepare_mirror(root: &Path, mirror: &Path, source_rel: &str, source: &str, shadow_include: bool) -> Result<(), String> {
    let components: Vec<&str> = source_rel.split('/').collect();
    if components.is_empty() || components.iter().any(|part| part.is_empty() || *part == "." || *part == "..") {
        return Err(format!("unexpected source path {source_rel}"));
    }
    let mut mirror_dir = mirror.to_path_buf();
    let mut real_dir = root.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        let is_last = index + 1 == components.len();
        if is_last {
            link_siblings(&real_dir, &mirror_dir, component)?;
            let injected = inject_include_shadows(source, source_rel, shadow_include)?;
            fs::write(mirror_dir.join(component), injected)
                .map_err(|error| format!("cannot write probe source for {source_rel}: {error}"))?;
            return Ok(());
        }
        let next_mirror = mirror_dir.join(component);
        let next_real = real_dir.join(component);
        fs::create_dir_all(&next_mirror).map_err(|error| format!("cannot create mirror directory: {error}"))?;
        link_siblings(&real_dir, &mirror_dir, component)?;
        mirror_dir = next_mirror;
        real_dir = next_real;
    }
    Ok(())
}

fn link_siblings(real_dir: &Path, mirror_dir: &Path, skip: &str) -> Result<(), String> {
    let entries = fs::read_dir(real_dir)
        .map_err(|error| format!("cannot read {} while preparing probe mirror: {error}", real_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read {} entry: {error}", real_dir.display()))?;
        if entry.file_name().to_str() == Some(skip) {
            continue;
        }
        let link = mirror_dir.join(entry.file_name());
        symlink_entry(&entry.path(), &link)
            .map_err(|error| format!("cannot create mirror symlink {}: {error}", link.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn symlink_entry(target: &Path, link: &Path) -> std::io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn symlink_entry(target: &Path, link: &Path) -> std::io::Result<()> {
    if target.is_dir() {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    }
}

pub(super) fn inject_include_shadows(source: &str, source_rel: &str, shadow_include: bool) -> Result<String, String> {
    let file = syn::parse_file(source).map_err(|error| format!("{source_rel}: cannot parse Rust source: {error}"))?;
    let offset = leading_inner_attribute_end(&file, source);
    let shadows = if shadow_include {
        format!("{INCLUDE_SHADOWS}{INCLUDE_MACRO_SHADOW}")
    } else {
        INCLUDE_SHADOWS.to_string()
    };
    Ok(format!("{}{}\n{}", &source[..offset], shadows, &source[offset..]))
}

fn leading_inner_attribute_end(file: &File, source: &str) -> usize {
    let mut offset = 0usize;
    if file.shebang.is_some() {
        offset = source.find('\n').map_or(source.len(), |end| end + 1);
    }
    if source.starts_with('\u{feff}') {
        offset = offset.max('\u{feff}'.len_utf8());
    }
    if let Some(frontmatter) = &file.frontmatter {
        let _ = frontmatter;
    }
    for attr in &file.attrs {
        if matches!(attr.style, AttrStyle::Inner(_)) {
            let end = attr.span().byte_range().end;
            if end <= source.len() {
                offset = offset.max(end);
            }
        }
    }
    offset
}
