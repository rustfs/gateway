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

//! Rust source normalization shared by the DTO path guard's token and syntax scanners.
//!
//! Responsible for: recognizing Rust BOMs and shebang lines with rustc's whitespace/comment
//! rules, masking shebangs without shifting byte offsets for token spans, tokenizing into
//! `proc_macro2` token trees, and deciding whether a tracked file is Rust source. NOT responsible
//! for: grammar validation beyond `syn`, cfg evaluation, or path classification. Upstream: tracked
//! source text. Downstream: `cfg.rs`, `cfg_risk.rs`, `path_targets.rs`, `build_includes.rs`,
//! `build_depinfo.rs`, and `source_scan.rs`.

use std::borrow::Cow;

use proc_macro2::{TokenStream, TokenTree};

fn rustc_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{0085}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
    )
}

fn block_comment_len(source: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    if !source.starts_with("/*") {
        return None;
    }
    let mut depth = 0usize;
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if bytes[index] == b'/' && bytes[index + 1] == b'*' {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && bytes[index + 1] == b'/' {
            depth -= 1;
            index += 2;
            if depth == 0 {
                return Some(index);
            }
        } else {
            index += 1;
        }
    }
    None
}

fn shebang_end(source: &str) -> Option<usize> {
    if !source.starts_with("#!") {
        return None;
    }
    let mut index = 2usize;
    loop {
        let rest = &source[index..];
        let Some(ch) = rest.chars().next() else {
            return Some(source.len());
        };
        if rustc_whitespace(ch) {
            index += ch.len_utf8();
            continue;
        }
        if rest.starts_with("//") {
            if let Some(end) = rest.find('\n') {
                index += end + 1;
                continue;
            }
            return Some(source.len());
        }
        if rest.starts_with("/*") {
            if let Some(len) = block_comment_len(rest) {
                index += len;
                continue;
            }
            break;
        }
        if ch == '[' {
            return None;
        }
        break;
    }
    Some(rest_of_shebang_line_end(source))
}

fn rest_of_shebang_line_end(source: &str) -> usize {
    source.find('\n').map_or(source.len(), |end| end + 1)
}

fn frontmatter_end(source: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut index = 0usize;
    let mut fence_len = 0usize;
    loop {
        let start = index;
        let mut end = index;
        while end < bytes.len() && bytes[end] != b'\n' {
            end += 1;
        }
        let has_lf = end < bytes.len();
        let line = &source[start..end];
        let line = if has_lf {
            line.strip_suffix('\r').unwrap_or(line)
        } else {
            line
        };
        if line.contains('\r') {
            return None;
        }
        let trailing_horizontal = line.trim_end_matches([' ', '\t']);
        if fence_len == 0 {
            if line.trim_end_matches(rustc_whitespace).is_empty() {
                if !has_lf {
                    return None;
                }
                index = end + 1;
                continue;
            }
            let dashes = line.bytes().take_while(|byte| *byte == b'-').count();
            if dashes < 3 {
                return None;
            }
            let info = line[dashes..].trim_matches([' ', '\t']);
            if !info.is_empty() {
                let mut chars = info.chars();
                let first = chars.next().unwrap_or('\0');
                let non_ascii_ident = |ch: char| !ch.is_ascii() && !ch.is_whitespace() && !ch.is_control();
                if !(first == '_' || first.is_alphabetic() || non_ascii_ident(first))
                    || chars.any(|ch| !(ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.') || non_ascii_ident(ch)))
                {
                    return None;
                }
            }
            fence_len = dashes;
            if !has_lf {
                return None;
            }
            index = end + 1;
        } else {
            let dashes = line.bytes().take_while(|byte| *byte == b'-').count();
            if dashes >= 3 {
                if dashes != fence_len {
                    return None;
                }
                if !trailing_horizontal[dashes..].is_empty() {
                    return None;
                }
                return Some(if has_lf { end + 1 } else { end });
            }
            if !has_lf {
                return None;
            }
            index = end + 1;
        }
    }
}

fn prefix_lengths(source: &str) -> (usize, usize, usize) {
    let bom_len = source.strip_prefix('\u{feff}').map_or(0, |_| '\u{feff}'.len_utf8());
    let after_bom = &source[bom_len..];
    let shebang_len = shebang_end(after_bom).unwrap_or(0);
    let frontmatter_len = frontmatter_end(&after_bom[shebang_len..]).unwrap_or(0);
    (bom_len, shebang_len, frontmatter_len)
}

pub(super) fn strip_bom_and_shebang(source: &str) -> &str {
    let (bom_len, shebang_len, frontmatter_len) = prefix_lengths(source);
    &source[bom_len + shebang_len + frontmatter_len..]
}

pub(super) fn prefix_offset(source: &str) -> usize {
    let (bom_len, shebang_len, frontmatter_len) = prefix_lengths(source);
    bom_len + shebang_len + frontmatter_len
}

pub(super) fn mask_bom_and_shebang(source: &str) -> Cow<'_, str> {
    let (bom_len, shebang_len, frontmatter_len) = prefix_lengths(source);
    let end = bom_len + shebang_len + frontmatter_len;
    if shebang_len == 0 && frontmatter_len == 0 {
        return Cow::Borrowed(source);
    }
    let mut masked = String::with_capacity(source.len());
    masked.push_str(&source[..bom_len]);
    for ch in source[bom_len..end].chars() {
        if ch == '\n' {
            masked.push('\n');
        } else {
            for _ in 0..ch.len_utf8() {
                masked.push(' ');
            }
        }
    }
    masked.push_str(&source[end..]);
    Cow::Owned(masked)
}

pub(super) fn parse_masked_file(source: &str) -> Result<syn::File, String> {
    let masked = mask_bom_and_shebang(source);
    syn::parse_file(&masked).map_err(|error| error.to_string())
}

pub(super) fn tokenize(source: &str) -> Result<Vec<TokenTree>, String> {
    let masked = mask_bom_and_shebang(source);
    masked
        .parse::<TokenStream>()
        .map(|stream| stream.into_iter().collect())
        .map_err(|error| error.to_string())
}

pub(super) fn is_rust_source(source: &str) -> bool {
    let body = strip_bom_and_shebang(source);
    if let Ok(file) = syn::parse_file(body) {
        return !file.items.is_empty();
    }
    if let Ok(block) = syn::parse_str::<syn::Block>(body) {
        return !block.stmts.is_empty();
    }
    if let Ok(expr) = syn::parse_str::<syn::Expr>(body) {
        return !is_simple_data_expr(&expr);
    }
    if let Ok(stmt) = syn::parse_str::<syn::Stmt>(body) {
        return !matches!(&stmt, syn::Stmt::Expr(expr, _) if is_simple_data_expr(expr));
    }
    false
}

fn is_simple_data_path(path: &syn::ExprPath) -> bool {
    path.attrs.is_empty()
        && path.qself.is_none()
        && path
            .path
            .segments
            .iter()
            .all(|segment| matches!(segment.arguments, syn::PathArguments::None))
}

fn is_simple_data_expr(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Path(path) => is_simple_data_path(path),
        syn::Expr::Lit(lit) => lit.attrs.is_empty(),
        syn::Expr::Array(array) => array.attrs.is_empty() && array.elems.iter().all(is_simple_data_expr),
        syn::Expr::Tuple(tuple) => tuple.attrs.is_empty() && tuple.elems.iter().all(is_simple_data_expr),
        syn::Expr::Paren(paren) => paren.attrs.is_empty() && is_simple_data_expr(&paren.expr),
        syn::Expr::Group(group) => group.attrs.is_empty() && is_simple_data_expr(&group.expr),
        syn::Expr::Block(block) => {
            block.attrs.is_empty()
                && block.label.is_none()
                && block
                    .block
                    .stmts
                    .iter()
                    .all(|stmt| matches!(stmt, syn::Stmt::Expr(expr, _) if is_simple_data_expr(expr)))
        }
        _ => false,
    }
}
