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

//! Macro token-tree scanning for the DTO path guard.
//!
//! Responsible for: rejecting `#[path]`, conditional `path` specifications, module synthesis,
//! unresolved metavariable attributes/uses/invocations, literal `include!` macros inside attributes,
//! and quote/include shadowing tokens inside `syn`/`proc-macro2` token streams.
//! NOT responsible for: parsing Rust source files, filesystem path resolution, or macro expansion.
//! Upstream: `FileWalker` in `dto_path_guard.rs`. Downstream: its macro visit hooks.

use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};
use syn::spanned::Spanned as _;
use syn::{Attribute, ItemMacro, Meta};

use super::{FileWalker, ident_text, is_punct, is_quote_macro, meta_spec_contains_path, split_commas, stream_trees};

const MACRO_DEPTH_LIMIT: usize = 128;
// `#[doc = ...]` cannot affect module resolution; every other attribute carrying a macro
// metavariable inside a mod-bearing definition fails closed.
const SAFE_MACRO_METAVARIABLE_ATTRS: &[&str] = &["doc"];

#[derive(Clone, Copy)]
struct MacroContext {
    definition: bool,
    has_mod: bool,
    fallback_line: usize,
    allow_interpolation: bool,
    in_repetition: bool,
    in_use: bool,
}

impl FileWalker<'_> {
    pub(super) fn visit_macro_item(&mut self, item: &ItemMacro) {
        for attr in &item.attrs {
            self.check_attribute(attr);
        }
        let definition = item.ident.is_some();
        let line = item.mac.span().start().line;
        if let Some(ident) = &item.ident
            && is_quote_macro(&ident_text(ident))
        {
            self.issue_quote_shadowing(line);
        }
        let name = item.mac.path.segments.last().map(|segment| ident_text(&segment.ident));
        let allow_interpolation = !definition && name.as_deref().is_some_and(|name| self.quote_interpolation_allowed(name));
        if !definition {
            self.check_include_macro(&item.mac);
        }
        self.scan_macro_tokens(&item.mac.tokens, definition, line, 0, allow_interpolation);
    }

    pub(super) fn issue_macro_path(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: #[path] on line {line} inside a macro token tree cannot be resolved by this guard; macro expansion can change the module base",
            self.relative
        ));
    }

    fn issue_quote_shadowing(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: local quote-like macro definition on line {line} cannot be resolved by this guard; local macro definitions can synthesize attributes",
            self.relative
        ));
    }

    fn issue_macro_definition_token(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: macro_rules! on line {line} inside a macro token stream cannot be resolved by this guard; macro-generated definitions can shadow quote or include paths",
            self.relative
        ));
    }

    fn issue_quote_token(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: quote-like identifier on line {line} inside a macro token stream cannot be resolved by this guard; macro-generated quote definitions or aliases can synthesize attributes",
            self.relative
        ));
    }

    fn issue_include_token(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: include! on line {line} inside a macro token tree cannot be resolved by this guard; macro expansion can change the include base",
            self.relative
        ));
    }

    fn issue_macro_use(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: metavariable in use on line {line} inside a macro token tree cannot be resolved by this guard; macro-generated use aliases can shadow quote! or include!",
            self.relative
        ));
    }

    fn issue_macro_invocation(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: metavariable macro invocation on line {line} inside a macro token tree cannot be resolved by this guard; macro expansion can invoke quote! or include! with attributed tokens",
            self.relative
        ));
    }

    fn issue_macro_mod(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: mod on line {line} inside a macro token tree cannot be resolved by this guard; macro expansion can change the module base",
            self.relative
        ));
    }

    fn issue_macro_metavariable(&mut self, line: usize) {
        self.guard.issue(format!(
            "{}: attribute metavariable on line {line} inside macro_rules! cannot be resolved by this guard; macro expansion can synthesize a #[path]",
            self.relative
        ));
    }

    pub(super) fn check_attribute_macros(&mut self, attr: &Attribute) {
        let Meta::List(list) = &attr.meta else {
            return;
        };
        let line = attr.span().start().line;
        let tokens = stream_trees(list.tokens.clone());
        self.scan_attribute_tokens(&tokens, line);
    }

    fn scan_attribute_tokens(&mut self, tokens: &[TokenTree], fallback_line: usize) {
        let mut i = 0;
        while i < tokens.len() {
            if let TokenTree::Ident(ident) = &tokens[i]
                && ident_text(ident) == "include"
            {
                let line = token_line(&tokens[i], fallback_line);
                if matches!(tokens.get(i + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '!')
                    && let Some(TokenTree::Group(group)) = tokens.get(i + 2)
                {
                    self.check_include_tokens(&group.stream(), line);
                    i += 3;
                    continue;
                }
                self.issue_include_token(line);
                i += 1;
                continue;
            }
            if let TokenTree::Group(group) = &tokens[i] {
                let inner = stream_trees(group.stream());
                self.scan_attribute_tokens(&inner, fallback_line);
            }
            i += 1;
        }
    }

    pub(super) fn scan_macro_tokens(
        &mut self,
        tokens: &TokenStream,
        definition: bool,
        fallback_line: usize,
        depth: usize,
        allow_interpolation: bool,
    ) {
        if depth > MACRO_DEPTH_LIMIT {
            self.issue_macro_path(fallback_line);
            return;
        }
        let trees = stream_trees(tokens.clone());
        let context = MacroContext {
            definition,
            has_mod: tokens_contain_mod(&trees),
            fallback_line,
            allow_interpolation,
            in_repetition: false,
            in_use: false,
        };
        self.scan_macro_stream(&trees, depth, context);
    }

    fn scan_macro_stream(&mut self, tokens: &[TokenTree], depth: usize, context: MacroContext) {
        if depth > MACRO_DEPTH_LIMIT {
            self.issue_macro_path(context.fallback_line);
            return;
        }
        let mut i = 0;
        let mut in_use = context.in_use;
        while i < tokens.len() {
            match &tokens[i] {
                TokenTree::Ident(ident) if ident == "macro_rules" => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_macro_definition_token(line);
                    i += 1;
                }
                TokenTree::Ident(ident) if ident == "use" => {
                    in_use = true;
                    i += 1;
                }
                TokenTree::Ident(ident) if ident == "extern" => {
                    if matches!(tokens.get(i + 1), Some(TokenTree::Ident(next)) if next == "crate") {
                        in_use = true;
                    }
                    i += 1;
                }
                TokenTree::Punct(punct) if punct.as_char() == ';' => {
                    in_use = false;
                    i += 1;
                }
                TokenTree::Ident(ident) if in_use && is_quote_macro(&ident_text(ident)) => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_quote_token(line);
                    i += 1;
                }
                TokenTree::Ident(ident) if in_use && ident_text(ident) == "include" => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_include_token(line);
                    i += 1;
                }
                TokenTree::Punct(punct) if in_use && punct.as_char() == '$' => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    let safe_source_alias = matches!(tokens.get(i + 1), Some(TokenTree::Ident(_)))
                        && matches!(tokens.get(i + 2), Some(TokenTree::Ident(keyword)) if keyword == "as")
                        && matches!(
                            tokens.get(i + 3),
                            Some(TokenTree::Ident(bound))
                                if !is_quote_macro(&ident_text(bound)) && ident_text(bound) != "include"
                        );
                    if !safe_source_alias {
                        self.issue_macro_use(line);
                    }
                    i += 1;
                }
                TokenTree::Ident(ident) if ident_text(ident) == "include" => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_include_token(line);
                    i += 1;
                }
                TokenTree::Ident(ident)
                    if i > 0
                        && matches!(&tokens[i - 1], TokenTree::Ident(previous) if previous == "as")
                        && is_quote_macro(&ident_text(ident)) =>
                {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_quote_token(line);
                    i += 1;
                }
                TokenTree::Ident(ident)
                    if in_use
                        && ident == "as"
                        && matches!(tokens.get(i + 1), Some(TokenTree::Punct(punct)) if punct.as_char() == '$') =>
                {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_quote_token(line);
                    i += 1;
                }
                TokenTree::Ident(ident)
                    if i > 0
                        && is_punct(&tokens[i - 1], ':')
                        && (is_quote_macro(&ident_text(ident)) || ident_text(ident) == "include") =>
                {
                    let line = token_line(&tokens[i], context.fallback_line);
                    if ident_text(ident) == "include" {
                        self.issue_include_token(line);
                    } else {
                        self.issue_quote_token(line);
                    }
                    i += 1;
                }
                TokenTree::Ident(ident)
                    if i + 2 < tokens.len() && is_punct(&tokens[i + 1], '!') && matches!(tokens[i + 2], TokenTree::Group(_)) =>
                {
                    if let TokenTree::Group(group) = &tokens[i + 2] {
                        let line = token_line(&tokens[i], context.fallback_line);
                        let name = ident_text(ident);
                        if is_quote_macro(&name) {
                            self.issue_quote_token(line);
                        } else if name == "include" {
                            self.issue_include_token(line);
                        }
                        self.scan_macro_tokens(
                            &group.stream(),
                            false,
                            line,
                            depth + 1,
                            context.allow_interpolation || self.quote_interpolation_allowed(&name),
                        );
                        i += 3;
                        continue;
                    }
                    i += 1;
                }
                TokenTree::Ident(ident)
                    if is_quote_macro(&ident_text(ident))
                        && !matches!(
                            tokens.get(i + 1),
                            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis
                        ) =>
                {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_quote_token(line);
                    i += 1;
                }
                TokenTree::Punct(punct)
                    if punct.as_char() == '$'
                        && matches!(tokens.get(i + 1), Some(TokenTree::Ident(_)))
                        && matches!(tokens.get(i + 2), Some(TokenTree::Punct(next)) if next.as_char() == '!')
                        && let Some(TokenTree::Group(group)) = tokens.get(i + 3)
                        && {
                            let inner = stream_trees(group.stream());
                            tokens_contain_dollar(&inner) || (!inner.is_empty() && !tokens_contain_ident(&inner))
                        } =>
                {
                    let line = token_line(&tokens[i], context.fallback_line);
                    self.issue_macro_invocation(line);
                    i += 1;
                }
                TokenTree::Punct(punct)
                    if punct.as_char() == '$'
                        && tokens.get(i + 1).is_some_and(
                            |token| matches!(token, TokenTree::Group(group) if group.delimiter() == Delimiter::Parenthesis),
                        ) =>
                {
                    if let Some(TokenTree::Group(group)) = tokens.get(i + 1) {
                        let inner = stream_trees(group.stream());
                        let mut repeated = context;
                        repeated.in_repetition = true;
                        repeated.in_use = in_use;
                        self.scan_macro_stream(&inner, depth + 1, repeated);
                    }
                    i += 2;
                }
                TokenTree::Punct(punct) if punct.as_char() == '#' => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    let mut j = i + 1;
                    if j < tokens.len() && is_punct(&tokens[j], '!') {
                        j += 1;
                    }
                    if let Some(TokenTree::Group(group)) = tokens.get(j)
                        && group.delimiter() == Delimiter::Bracket
                    {
                        self.scan_macro_attribute(group, line, depth, context);
                        i = j + 1;
                        continue;
                    }
                    let interpolated = context.allow_interpolation
                        && (matches!(tokens.get(i + 1), Some(TokenTree::Ident(_)))
                            || matches!(
                                tokens.get(i + 1),
                                Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Parenthesis
                            ));
                    if !interpolated && (!context.definition || context.has_mod) {
                        self.issue_macro_metavariable(line);
                    }
                    i += 1;
                }
                TokenTree::Ident(ident) if is_mod_keyword(ident) => {
                    let line = token_line(&tokens[i], context.fallback_line);
                    let inline_metavariable = matches!(
                        tokens.get(i + 1),
                        Some(TokenTree::Punct(punct)) if punct.as_char() == '$'
                    ) && matches!(tokens.get(i + 2), Some(TokenTree::Ident(_)))
                        && matches!(
                            tokens.get(i + 3),
                            Some(TokenTree::Group(group)) if group.delimiter() == Delimiter::Brace
                        );
                    if !context.definition || !inline_metavariable {
                        self.issue_macro_mod(line);
                    }
                    i += 1;
                }
                TokenTree::Group(group) => {
                    let inner = stream_trees(group.stream());
                    let mut nested = context;
                    nested.in_use = in_use;
                    self.scan_macro_stream(&inner, depth + 1, nested);
                    i += 1;
                }
                _ => i += 1,
            }
        }
    }

    fn scan_macro_attribute(&mut self, group: &Group, line: usize, depth: usize, context: MacroContext) {
        let tokens = stream_trees(group.stream());
        let Some(first) = tokens.first() else {
            if !context.definition || context.has_mod {
                self.issue_macro_metavariable(line);
            }
            return;
        };
        if !matches!(first, TokenTree::Ident(_)) {
            let interpolated = context.allow_interpolation && matches!(first, TokenTree::Punct(punct) if punct.as_char() == '#');
            if !interpolated && !(context.definition && !context.has_mod && context.in_repetition) {
                self.issue_macro_metavariable(line);
            }
            self.scan_macro_stream(&tokens, depth + 1, context);
            return;
        }
        let TokenTree::Ident(ident) = first else {
            return;
        };
        let mut name = ident_text(ident);
        let mut rest_start = 1;
        if tokens.get(1).is_some_and(|token| is_punct(token, ':'))
            && tokens.get(2).is_some_and(|token| is_punct(token, ':'))
            && let Some(TokenTree::Ident(second)) = tokens.get(3)
        {
            name = format!("{name}::{}", ident_text(second));
            rest_start = 4;
        }
        if name == "path" {
            self.issue_macro_path(line);
            return;
        }
        let rest = &tokens[rest_start..];
        if name == "cfg_attr" {
            if let Some(TokenTree::Group(args)) = rest.first()
                && args.delimiter() == Delimiter::Parenthesis
            {
                let parts = split_commas(&stream_trees(args.stream()));
                if parts.iter().skip(1).any(|part| meta_spec_contains_path(part)) {
                    self.issue_macro_path(line);
                    return;
                }
            }
            if tokens_contain_dollar(rest) {
                self.issue_macro_metavariable(line);
                return;
            }
        } else if tokens_contain_dollar(rest)
            && !SAFE_MACRO_METAVARIABLE_ATTRS.contains(&name.as_str())
            && (!context.definition || context.has_mod)
        {
            self.issue_macro_metavariable(line);
        }
        self.scan_macro_stream(rest, depth + 1, context);
    }
}

fn token_line(token: &TokenTree, fallback: usize) -> usize {
    let span = token.span();
    let line = span.start().line;
    if line == 0 { fallback } else { line }
}

fn is_mod_keyword(ident: &proc_macro2::Ident) -> bool {
    ident == "mod"
}

fn tokens_contain_mod(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Ident(ident) => is_mod_keyword(ident),
        TokenTree::Group(group) => tokens_contain_mod(&stream_trees(group.stream())),
        _ => false,
    })
}

fn tokens_contain_ident(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Ident(_) => true,
        TokenTree::Group(group) => tokens_contain_ident(&stream_trees(group.stream())),
        _ => false,
    })
}

fn tokens_contain_dollar(tokens: &[TokenTree]) -> bool {
    tokens.iter().any(|token| match token {
        TokenTree::Punct(punct) => punct.as_char() == '$',
        TokenTree::Group(group) => tokens_contain_dollar(&stream_trees(group.stream())),
        _ => false,
    })
}
