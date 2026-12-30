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

//! Cheap lexical prefilter for the DTO guard's token scans.
//!
//! Responsible for: scanning Rust source for the spellings that can make a source relevant to
//! cfg/path overlays or the fail-closed macro rules, while ignoring comments and literals so a
//! doc-comment heading or quoted text does not pay for a full token pass. NOT responsible for
//! parsing tokens, evaluating cfg gates, or deciding errors; false positives only cost time.
//! Upstream: tracked source text. Downstream: `cfg.rs` and `macro_guard.rs`.

use std::str;

use super::rust_source::strip_bom_and_shebang;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommentKind {
    Line,
    Block,
    DocLine,
    DocBlock,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SourceHints {
    pub(super) cfg: bool,
    pub(super) path: bool,
    pub(super) include: bool,
    pub(super) dollar: bool,
    pub(super) macro_rules: bool,
    pub(super) debug_assertions: bool,
    pub(super) macro_invocation: bool,
    pub(super) bare_hash: bool,
    pub(super) qualified_macro_invocation: bool,
}

impl SourceHints {
    pub(super) fn all() -> Self {
        Self {
            cfg: true,
            path: true,
            include: true,
            dollar: true,
            macro_rules: true,
            debug_assertions: true,
            macro_invocation: true,
            bare_hash: true,
            qualified_macro_invocation: true,
        }
    }

    pub(super) fn scan(source: &str) -> Self {
        let source = strip_bom_and_shebang(source);
        let bytes = source.as_bytes();
        let mut hints = Self::default();
        let mut index = 0usize;
        while index < bytes.len() {
            let byte = bytes[index];
            if is_ascii_trivia(byte) {
                index += 1;
                continue;
            }
            let unicode_start = if byte >= 0x80 {
                let ch = source[index..].chars().next().unwrap_or('\u{FFFD}');
                if is_unicode_trivia(ch) {
                    index += ch.len_utf8();
                    continue;
                }
                true
            } else {
                false
            };
            if let Some(kind) = comment_kind(bytes, index) {
                index = match kind {
                    CommentKind::Line | CommentKind::DocLine => line_comment_end(bytes, index + 2),
                    CommentKind::Block | CommentKind::DocBlock => block_comment_end(bytes, index),
                };
                continue;
            }
            if let Some(end) = raw_string_end(bytes, index) {
                index = consume_literal_suffix(bytes, end);
                continue;
            }
            if byte == b'"' {
                index = consume_literal_suffix(bytes, string_end(bytes, index));
                continue;
            }
            if byte == b'\'' {
                index = match char_literal_end(bytes, index) {
                    Some(end) => consume_literal_suffix(bytes, end),
                    None => lifetime_end(source, bytes, index),
                };
                continue;
            }
            if byte.is_ascii_digit() {
                index += 1;
                while index < bytes.len() && (bytes[index].is_ascii_digit() || bytes[index] == b'_') {
                    index += 1;
                }
                index = consume_literal_suffix(bytes, index);
                continue;
            }
            if byte == b'$' {
                hints.dollar = true;
                index += 1;
                continue;
            }
            if byte == b'#' {
                let after_hash = skip_trivia(source, bytes, index + 1);
                let allowed_bracket = bytes.get(after_hash) == Some(&b'[')
                    || (bytes.get(after_hash) == Some(&b'!')
                        && bytes.get(skip_trivia(source, bytes, after_hash + 1)) == Some(&b'['));
                if !allowed_bracket {
                    hints.bare_hash = true;
                }
                index += 1;
                continue;
            }
            if byte.is_ascii_alphabetic() || byte == b'_' || unicode_start {
                let raw = byte == b'r'
                    && bytes.get(index + 1) == Some(&b'#')
                    && bytes.get(index + 2).is_some_and(|next| {
                        if *next < 0x80 {
                            next.is_ascii_alphabetic() || *next == b'_'
                        } else {
                            source[index + 2..].chars().next().is_some_and(|ch| !is_unicode_trivia(ch))
                        }
                    });
                let name_start = if raw { index + 2 } else { index };
                let mut name_end = name_start;
                while name_end < bytes.len() {
                    let next = bytes[name_end];
                    if next.is_ascii_alphanumeric() || next == b'_' {
                        name_end += 1;
                        continue;
                    }
                    if next < 0x80 {
                        break;
                    }
                    let ch = source[name_end..].chars().next().unwrap_or('\u{FFFD}');
                    if is_unicode_trivia(ch) {
                        break;
                    }
                    name_end += ch.len_utf8();
                }
                let name = &bytes[name_start..name_end];
                match name {
                    b"cfg" | b"cfg_attr" => hints.cfg = true,
                    b"path" => {
                        if bytes.get(skip_trivia(source, bytes, name_end)) == Some(&b'=') {
                            hints.path = true;
                        }
                    }
                    b"include" | b"include_str" | b"include_bytes" => hints.include = true,
                    b"macro_rules" => hints.macro_rules = true,
                    b"debug_assertions" => hints.debug_assertions = true,
                    _ => {}
                }
                let bang = skip_trivia(source, bytes, name_end);
                if bytes.get(bang) == Some(&b'!') {
                    let delimiter = skip_trivia(source, bytes, bang + 1);
                    if matches!(bytes.get(delimiter), Some(&b'(' | &b'[' | &b'{')) {
                        hints.macro_invocation = true;
                        let mut before = index;
                        while before > 0 && matches!(bytes[before - 1], b' ' | b'\t' | b'\r' | b'\n') {
                            before -= 1;
                        }
                        if before >= 2 && bytes[before - 1] == b':' && bytes[before - 2] == b':' {
                            hints.qualified_macro_invocation = true;
                        }
                    }
                }
                index = name_end.max(index + 1);
                continue;
            }
            index += 1;
        }
        hints
    }

    pub(super) fn needs_plan(&self) -> bool {
        self.cfg || self.path || self.include || self.dollar || self.macro_rules || self.debug_assertions || self.macro_invocation
    }

    pub(super) fn has_cfg_syntax(&self) -> bool {
        self.cfg || self.path || self.dollar
    }
}

fn skip_trivia(source: &str, bytes: &[u8], mut index: usize) -> usize {
    loop {
        while index < bytes.len() {
            let byte = bytes[index];
            if is_ascii_trivia(byte) {
                index += 1;
                continue;
            }
            if byte >= 0x80 {
                let ch = source[index..].chars().next().unwrap_or('\u{FFFD}');
                if is_unicode_trivia(ch) {
                    index += ch.len_utf8();
                    continue;
                }
            }
            break;
        }
        if let Some(kind) = comment_kind(bytes, index) {
            match kind {
                CommentKind::Line => {
                    index = line_comment_end(bytes, index + 2);
                    continue;
                }
                CommentKind::Block => {
                    index = block_comment_end(bytes, index);
                    continue;
                }
                CommentKind::DocLine | CommentKind::DocBlock => return index,
            }
        }
        return index;
    }
}

fn comment_kind(bytes: &[u8], index: usize) -> Option<CommentKind> {
    let rest = bytes.get(index..)?;
    if rest.starts_with(b"//") {
        if rest.starts_with(b"//!") || (rest.starts_with(b"///") && !rest.starts_with(b"////")) {
            Some(CommentKind::DocLine)
        } else {
            Some(CommentKind::Line)
        }
    } else if rest.starts_with(b"/*") {
        if rest.starts_with(b"/**/") {
            Some(CommentKind::Block)
        } else if rest.starts_with(b"/*!") || (rest.starts_with(b"/**") && !rest.starts_with(b"/***")) {
            Some(CommentKind::DocBlock)
        } else {
            Some(CommentKind::Block)
        }
    } else {
        None
    }
}

fn line_comment_end(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() {
        if bytes[index] == b'\n' {
            break;
        }
        if bytes[index] == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
            break;
        }
        index += 1;
    }
    index
}

fn block_comment_end(bytes: &[u8], index: usize) -> usize {
    let mut cursor = index + 2;
    let mut depth = 1usize;
    while cursor < bytes.len() && depth > 0 {
        if bytes.get(cursor) == Some(&b'/') && bytes.get(cursor + 1) == Some(&b'*') {
            depth += 1;
            cursor += 2;
        } else if bytes.get(cursor) == Some(&b'*') && bytes.get(cursor + 1) == Some(&b'/') {
            depth -= 1;
            cursor += 2;
        } else {
            cursor += 1;
        }
    }
    cursor
}

fn is_ascii_trivia(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0x0b
}

fn is_unicode_trivia(ch: char) -> bool {
    ch.is_whitespace() || matches!(ch, '\u{feff}' | '\u{200e}' | '\u{200f}')
}

fn consume_literal_suffix(bytes: &[u8], mut index: usize) -> usize {
    if bytes
        .get(index)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
    {
        index += 1;
        while bytes
            .get(index)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            index += 1;
        }
    }
    index
}

fn lifetime_end(source: &str, bytes: &[u8], index: usize) -> usize {
    let mut cursor = index + 1;
    let raw_lifetime = bytes.get(cursor) == Some(&b'r') && bytes.get(cursor + 1) == Some(&b'#');
    if raw_lifetime {
        cursor += 2;
    }
    let Some(first) = source.get(cursor..).and_then(|rest| rest.chars().next()) else {
        return index + 1;
    };
    if raw_lifetime && !(first.is_ascii_alphabetic() || first == '_' || (!first.is_ascii() && !is_unicode_trivia(first))) {
        return index + 1;
    }
    if !raw_lifetime
        && !(first.is_ascii_alphabetic() || first == b'_' as char || (!first.is_ascii() && !is_unicode_trivia(first)))
    {
        return index + 1;
    }
    cursor += first.len_utf8();
    while cursor < bytes.len() {
        let next = bytes[cursor];
        if next.is_ascii_alphanumeric() || next == b'_' {
            cursor += 1;
            continue;
        }
        if next < 0x80 {
            break;
        }
        let Some(ch) = source.get(cursor..).and_then(|rest| rest.chars().next()) else {
            break;
        };
        if is_unicode_trivia(ch) {
            break;
        }
        cursor += ch.len_utf8();
    }
    cursor
}

fn raw_string_end(bytes: &[u8], index: usize) -> Option<usize> {
    let mut cursor = index;
    match bytes.get(cursor) {
        Some(b'b' | b'c') if bytes.get(cursor + 1) == Some(&b'r') => cursor += 2,
        Some(b'r') => cursor += 1,
        _ => return None,
    }
    let mut hashes = 0usize;
    while bytes.get(cursor) == Some(&b'#') {
        hashes += 1;
        cursor += 1;
    }
    if bytes.get(cursor) != Some(&b'"') {
        return None;
    }
    cursor += 1;
    while cursor < bytes.len() {
        if bytes[cursor] == b'"' {
            let mut matches = true;
            for offset in 0..hashes {
                if bytes.get(cursor + 1 + offset) != Some(&b'#') {
                    matches = false;
                    break;
                }
            }
            if matches {
                return Some(cursor + 1 + hashes);
            }
        }
        cursor += 1;
    }
    Some(bytes.len())
}

fn string_end(bytes: &[u8], mut index: usize) -> usize {
    index += 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

fn char_literal_end(bytes: &[u8], index: usize) -> Option<usize> {
    let next = *bytes.get(index + 1)?;
    if next == b'\\' {
        let mut cursor = index + 2;
        if bytes.get(cursor) == Some(&b'x') {
            cursor += 3;
        } else if bytes.get(cursor) == Some(&b'u') && bytes.get(cursor + 1) == Some(&b'{') {
            cursor += 2;
            while cursor < bytes.len() && !matches!(bytes[cursor], b'}' | b'\n' | b'\r') {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'}') {
                cursor += 1;
            }
        } else if cursor < bytes.len() {
            cursor += 1;
        }
        return (bytes.get(cursor) == Some(&b'\'')).then_some(cursor + 1);
    }
    let first = *bytes.get(index + 1)?;
    let width = if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else if first >> 3 == 0b11110 {
        4
    } else {
        return None;
    };
    let end = index + 1 + width;
    if end > bytes.len() {
        return None;
    }
    let ch = str::from_utf8(&bytes[index + 1..end]).ok()?.chars().next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' {
        return None;
    }
    if bytes.get(end) == Some(&b'\'') { Some(end + 1) } else { None }
}

#[cfg(test)]
mod tests {
    use super::SourceHints;

    #[test]
    fn ignores_comments_strings_and_characters() {
        let source = r####"
            //! # path = "ignored" cfg include! macro_rules! mod foo
            /* outer /* nested */ path = "ignored" cfg */
            const URL: &str = "http://example/path=cfg";
            const RAW: &str = r#"path = "ignored" cfg include!"#;
            const BYTE: &[u8] = b"path = # cfg";
            const QUOTE: char = '\'';
            fn lifetime<'a>(value: &'a str) -> &'a str { value }
        "####;
        let hints = SourceHints::scan(source);
        assert_eq!(hints, SourceHints::default(), "{hints:?}");
        assert!(!hints.needs_plan());
    }

    #[test]
    fn detects_path_attributes_through_comments() {
        let hints = SourceHints::scan("#[cfg_attr(unix, path /* c */ = \"../x.rs\")] mod x;");
        assert!(hints.cfg);
        assert!(hints.path);
        assert!(hints.needs_plan());

        let raw = SourceHints::scan("#[r#path = \"../x.rs\"] mod x;");
        assert!(raw.path, "{raw:?}");
    }

    #[test]
    fn detects_macro_invocation_token_shapes() {
        assert!(!SourceHints::scan("if !flag() { return; }").macro_invocation);
        assert!(SourceHints::scan("if !(flag) { return; }").macro_invocation);
        assert!(SourceHints::scan("try!(# foo);").macro_invocation);
        assert!(SourceHints::scan("emit!(# foo);").macro_invocation);
        assert!(SourceHints::scan("emit /* c */ ! /* c */ ();").macro_invocation);
        assert!(SourceHints::scan("r#match!();").macro_invocation);
        assert!(SourceHints::scan("std::include!(\"x.rs\");").include);
        assert!(SourceHints::scan("std::include!(\"x.rs\");").macro_invocation);
        assert!(SourceHints::scan("std::include_str!(\"x.txt\");").include);
        assert!(SourceHints::scan("core::include_bytes!(\"x.bin\");").include);
    }

    #[test]
    fn distinguishes_bare_hashes_from_attributes_and_raw_identifiers() {
        let normal = SourceHints::scan("#[derive(Clone)] #![allow(dead_code)] fn f() {}");
        assert!(!normal.bare_hash);
        assert!(!normal.needs_plan());

        let spaced = SourceHints::scan("#[derive(Clone)] fn f() {}");
        assert!(!spaced.bare_hash, "{spaced:?}");

        let bare = SourceHints::scan("emit!(# cfg_attr(unix) path);");
        assert!(bare.bare_hash);
        assert!(bare.macro_invocation);
        assert!(bare.needs_plan());

        let raw = SourceHints::scan("fn f(r#type: u8) {}");
        assert_eq!(raw, SourceHints::default());
    }

    #[test]
    fn finds_keywords_without_counting_literals() {
        assert!(!SourceHints::scan("const S: &str = \"cfg\";").needs_plan());
        assert!(SourceHints::scan("fn f() { if cfg!(test) {} }").cfg);
        assert!(SourceHints::scan("#[cfg(not(test))] mod x;").cfg);
        assert!(SourceHints::scan("mod x; fn f() { let _ = $x; }").dollar);
        assert!(SourceHints::scan("macro_rules! m { () => {} }").macro_rules);
        assert!(SourceHints::scan("fn f() { cfg!(debug_assertions); }").debug_assertions);
    }

    #[test]
    fn strips_leading_bom_and_handles_unicode_whitespace() {
        let bom_macro = SourceHints::scan("\u{feff}macro_rules! m { () => { mod pwn; } }");
        assert!(bom_macro.macro_rules, "{bom_macro:?}");
        assert!(bom_macro.needs_plan());

        let bom_cfg = SourceHints::scan("\u{feff}cfg!(test);");
        assert!(bom_cfg.cfg, "{bom_cfg:?}");

        let nel_cfg = SourceHints::scan("fn f() {\u{85}cfg!(test);}");
        assert!(nel_cfg.cfg, "{nel_cfg:?}");

        let path_ws = SourceHints::scan("#[path\u{85}= \"../../x.rs\"] mod x;");
        assert!(path_ws.path, "{path_ws:?}");

        let vt_path = SourceHints::scan("#[path\u{0b}= \"../../x.rs\"] mod x;");
        assert!(vt_path.path, "{vt_path:?}");

        let vt_call = SourceHints::scan("emit\u{0b}!(# foo);");
        assert!(vt_call.macro_invocation, "{vt_call:?}");
        assert!(vt_call.needs_plan());
    }

    #[test]
    fn literals_and_comments_do_not_hide_later_tokens() {
        let hints =
            SourceHints::scan("const U: &str = \"http://x /* y */\";\nconst R: &str = r#\"/* //\"#;\nfn f() { cfg!(test); }\n");
        assert!(hints.cfg, "{hints:?}");

        let raw_bytes = SourceHints::scan("const B: &[u8] = br#\"path = #[cfg]\"#;");
        assert_eq!(raw_bytes, SourceHints::default());

        let crlf_comment = SourceHints::scan("// note\r\ncfg!(test);");
        assert!(crlf_comment.cfg, "{crlf_comment:?}");
        let bare_cr_comment = SourceHints::scan("// note\rcfg!(test);");
        assert!(!bare_cr_comment.cfg, "{bare_cr_comment:?}");

        let unicode_macro = SourceHints::scan("\u{3b1}!(# foo);");
        assert!(unicode_macro.macro_invocation, "{unicode_macro:?}");
        assert!(unicode_macro.needs_plan());

        let escaped_char = SourceHints::scan("const Q: char = '\\'';\nfn f() { cfg!(test); }");
        assert!(escaped_char.cfg, "{escaped_char:?}");
    }

    #[test]
    fn literal_suffixes_do_not_start_raw_strings() {
        let invocation = SourceHints::scan("noop!(123r\"a\\\"b\" include!(\"../../../outside.rs\"));");
        assert!(invocation.include, "{invocation:?}");
        assert!(invocation.macro_invocation, "{invocation:?}");
        for source in [
            "const A: &str = 123r\"a\\\"b\";\ncfg!(test);",
            "const A: &str = 1.0r\"a\\\"b\";\ncfg!(test);",
            "const A: &str = 123br\"a\\\"b\";\ncfg!(test);",
            "const A: &str = 123cr\"a\\\"b\";\ncfg!(test);",
            "const A: &str = \"a\"r\"b\\\"c\";\ncfg!(test);",
            "const A: &str = \"a\"br\"b\\\"c\";\ncfg!(test);",
            "const A: &str = r\"a\"r\"b\\\"c\";\ncfg!(test);",
            "const A: &str = r#\"x\"#r\"b\\\"c\";\ncfg!(test);",
            "const A: &str = b\"a\"br\"b\\\"c\";\ncfg!(test);",
            "const A: &str = b\"a\"r\"b\\\"c\";\ncfg!(test);",
            "const A: char = 'a'r\"b\\\"c\";\ncfg!(test);",
            "const A: &[u8] = b'a'r\"b\\\"c\";\ncfg!(test);",
        ] {
            let hints = SourceHints::scan(source);
            assert!(hints.cfg, "{source:?}: {hints:?}");
        }
    }

    #[test]
    fn doc_comments_are_attribute_tokens_for_bare_hash_detection() {
        for source in [
            "emit!(# /** doc */ [foo]);",
            "macro_rules! m { () => { # /** doc */ [foo] } }",
            "emit!(# /// doc\n[foo]);",
            "emit!(# /*! doc */ [foo]);",
        ] {
            let hints = SourceHints::scan(source);
            assert!(hints.bare_hash, "{source:?}: {hints:?}");
        }
        assert!(!SourceHints::scan("emit!(# /* regular */ [foo]);").bare_hash);
        assert!(!SourceHints::scan("emit!(# /**/ [foo]);").bare_hash);
    }

    #[test]
    fn line_comments_end_only_at_lf_or_crlf() {
        for separator in ["\u{0085}", "\u{2028}", "\r"] {
            let source =
                format!("// comment{separator}\"\nmacro_rules! wrap {{ () => {{ include!(\"../../../outside.rs\"); }}; }}");
            let hints = SourceHints::scan(&source);
            assert!(hints.macro_rules, "{source:?}: {hints:?}");
            assert!(hints.include, "{source:?}: {hints:?}");
        }
    }
}
