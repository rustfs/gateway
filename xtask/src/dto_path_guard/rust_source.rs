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
    if nesting_depth_exceeds(&masked, MAX_NESTING_DEPTH) {
        return Err(nesting_error());
    }
    syn::parse_file(&masked).map_err(|error| error.to_string())
}

pub(super) fn tokenize(source: &str) -> Result<Vec<TokenTree>, String> {
    let masked = mask_bom_and_shebang(source);
    if nesting_depth_exceeds(&masked, MAX_NESTING_DEPTH) {
        return Err(nesting_error());
    }
    masked
        .parse::<TokenStream>()
        .map(|stream| stream.into_iter().collect())
        .map_err(|error| error.to_string())
}

pub(super) fn is_rust_source(source: &str) -> bool {
    let body = strip_bom_and_shebang(source);
    if nesting_depth_exceeds(body, MAX_NESTING_DEPTH) {
        return false;
    }
    if let Ok(file) = syn::parse_file(body) {
        return !file.items.is_empty();
    }
    if let Ok(block) = syn::parse_str::<syn::Block>(body) {
        return !block.stmts.is_empty() && block_has_rust_construct(&block);
    }
    if let Ok(stmt) = syn::parse_str::<syn::Stmt>(body) {
        return stmt_has_rust_construct(&stmt);
    }
    if let Ok(expr) = syn::parse_str::<syn::Expr>(body) {
        return expr_has_rust_construct(&expr);
    }
    false
}

const MAX_NESTING_DEPTH: usize = 256;

fn nesting_error() -> String {
    format!("Rust source nesting exceeds {MAX_NESTING_DEPTH} levels")
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn raw_string_at(bytes: &[u8], index: usize) -> Option<(usize, usize)> {
    if index > 0 && is_ident_byte(bytes[index - 1]) {
        return None;
    }
    let mut cursor = index;
    if matches!(bytes.get(cursor), Some(b'b' | b'c')) {
        cursor += 1;
        if bytes.get(cursor) != Some(&b'r') {
            return None;
        }
    } else if bytes.get(cursor) != Some(&b'r') {
        return None;
    }
    cursor += 1;
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    (bytes.get(cursor) == Some(&b'"')).then_some((hashes, cursor + 1))
}

fn skip_raw_string(bytes: &[u8], content_start: usize, hashes: usize) -> usize {
    let mut index = content_start;
    while index < bytes.len() {
        if bytes[index] == b'"' && (0..hashes).all(|offset| bytes.get(index + 1 + offset) == Some(&b'#')) {
            return index + 1 + hashes;
        }
        index += 1;
    }
    bytes.len()
}

fn skip_quoted_bytes(bytes: &[u8], index: usize) -> usize {
    let mut cursor = index + 1;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'\\' => cursor = cursor.saturating_add(2),
            b'"' => return cursor + 1,
            _ => cursor += 1,
        }
    }
    bytes.len()
}

fn skip_quote_or_lifetime(source: &str, bytes: &[u8], index: usize) -> usize {
    if index + 1 >= bytes.len() {
        return bytes.len();
    }
    if bytes[index + 1] == b'\\' {
        let mut cursor = index + 2;
        let Some(&escaped) = bytes.get(cursor) else {
            return bytes.len();
        };
        cursor += 1;
        if escaped == b'x' {
            cursor = cursor.saturating_add(2);
        } else if escaped == b'u' && bytes.get(cursor) == Some(&b'{') {
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor] != b'}' {
                cursor += 1;
            }
            cursor = (cursor + 1).min(bytes.len());
        }
        return if bytes.get(cursor) == Some(&b'\'') {
            cursor + 1
        } else {
            index + 1
        };
    }
    let Some(ch) = source.get(index + 1..).and_then(|rest| rest.chars().next()) else {
        return index + 1;
    };
    let after = index + 1 + ch.len_utf8();
    if bytes.get(after) == Some(&b'\'') {
        after + 1
    } else {
        index + 1
    }
}

/// Scans Rust delimiters with comment, string, raw-string, char and lifetime awareness so overly
/// nested input fails closed before recursive `proc_macro2`/`syn` parsing can overflow the stack.
pub(super) fn nesting_depth_exceeds(source: &str, limit: usize) -> bool {
    let bytes = source.as_bytes();
    let mut index = 0usize;
    let mut depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    index += 1;
                }
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                let mut comment_depth = 1usize;
                while index < bytes.len() && comment_depth > 0 {
                    if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                        comment_depth += 1;
                        index += 2;
                    } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        comment_depth -= 1;
                        index += 2;
                    } else {
                        index += 1;
                    }
                }
            }
            b'"' => index = skip_quoted_bytes(bytes, index),
            b'b' | b'c' | b'r' => {
                if let Some((hashes, content_start)) = raw_string_at(bytes, index) {
                    index = skip_raw_string(bytes, content_start, hashes);
                } else {
                    index += 1;
                }
            }
            b'\'' => index = skip_quote_or_lifetime(source, bytes, index).max(index + 1),
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > limit {
                    return true;
                }
                index += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            _ => index += 1,
        }
    }
    false
}

fn block_has_rust_construct(block: &syn::Block) -> bool {
    block.stmts.iter().any(stmt_has_rust_construct)
}

fn stmt_has_rust_construct(stmt: &syn::Stmt) -> bool {
    match stmt {
        syn::Stmt::Local(_) | syn::Stmt::Item(_) | syn::Stmt::Macro(_) => true,
        syn::Stmt::Expr(expr, _) => expr_has_rust_construct(expr),
    }
}

struct RustConstructVisitor {
    found: bool,
}

impl<'ast> syn::visit::Visit<'ast> for RustConstructVisitor {
    fn visit_item(&mut self, _item: &'ast syn::Item) {
        self.found = true;
    }

    fn visit_local(&mut self, _local: &'ast syn::Local) {
        self.found = true;
    }

    fn visit_macro(&mut self, _mac: &'ast syn::Macro) {
        self.found = true;
    }

    fn visit_attribute(&mut self, _attr: &'ast syn::Attribute) {
        self.found = true;
    }

    fn visit_expr(&mut self, expr: &'ast syn::Expr) {
        if matches!(
            expr,
            syn::Expr::If(_)
                | syn::Expr::Match(_)
                | syn::Expr::Loop(_)
                | syn::Expr::While(_)
                | syn::Expr::ForLoop(_)
                | syn::Expr::Unsafe(_)
                | syn::Expr::Async(_)
                | syn::Expr::TryBlock(_)
                | syn::Expr::Return(_)
                | syn::Expr::Break(_)
                | syn::Expr::Continue(_)
        ) {
            self.found = true;
        }
        syn::visit::visit_expr(self, expr);
    }
}

fn expr_has_rust_construct(expr: &syn::Expr) -> bool {
    let mut visitor = RustConstructVisitor { found: false };
    syn::visit::Visit::visit_expr(&mut visitor, expr);
    visitor.found
}
