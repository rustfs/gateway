#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Report #[path] attributes that can escape or obscure a crate boundary."""

import os
import sys

WIDE = "\u0085\u200e\u200f\u2028\u2029"
RUST_WHITESPACE = "\t\n\x0b\x0c\r \u0085\u200e\u200f\u2028\u2029"

RUST_KEYWORDS = frozenset(
    """
    as async await box break const continue crate dyn else enum extern false fn for if impl in let loop
    macro match mod move mut pub ref return self Self static struct super trait true type unsafe use where
    while yield try
    """.split()
)


def is_blank(ch):
    return ch.isspace() or ch in WIDE


def is_rust_whitespace(ch):
    return ch in RUST_WHITESPACE


def span_has_metavariable(text, start, end):
    i = start
    while i < end:
        ch = text[i]
        if is_blank(ch):
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i + 2)
            i = end if j == -1 or j >= end else j + 1
            continue
        if text.startswith("/*", i):
            depth = 1
            j = i + 2
            while j < end and depth > 0:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            i = j
            continue
        if ch == "'":
            span_end = char_or_lifetime_end(text, i)
            if span_end is not None:
                i = span_end if span_end <= end else end
                continue
            i += 1
            continue
        raw_ident = raw_identifier_end(text, i)
        if raw_ident is not None and at_token_boundary(text, i):
            i = raw_ident if raw_ident <= end else end
            continue
        if ch.isdigit() and at_token_boundary(text, i):
            number_end = number_literal_end(text, i)
            i = number_end if number_end <= end else end
            continue
        if ch == '"' or (ch in "rbc" and at_token_boundary(text, i)):
            span = string_literal_span(text, i)
            if span is not None and span[0] <= end:
                i = span[0]
                continue
        if ch == "$":
            return True
        i += 1
    return False


def preceded_by_macro_repetition(text, i):
    j = i - 1
    while j >= 0 and is_blank(text[j]):
        j -= 1
    if j < 0 or text[j] != "(":
        return False
    j -= 1
    while j >= 0 and is_blank(text[j]):
        j -= 1
    return j >= 0 and text[j] == "$"


def crate_dir_for_source(source):
    marker = source.find("/src/")
    if marker != -1:
        return source[:marker]
    normalized = source if source.startswith("/") else "/" + source
    marker = normalized.find("/crates/")
    if marker != -1:
        tail = normalized[marker + len("/crates/"):]
        crate_name = tail.split("/", 1)[0]
        if crate_name:
            crate_dir = normalized[: marker + len("/crates/")] + crate_name
            return crate_dir if source.startswith("/") else crate_dir.lstrip("/")
    return source.split("/src/", 1)[0]


def is_doc_comment(text, i):
    if text.startswith("///", i) and not text.startswith("////", i):
        return True
    if text.startswith("//!", i):
        return True
    if text.startswith("/**", i):
        return not text.startswith("/**/", i) and not text.startswith("/***", i)
    return text.startswith("/*!", i)


def skip_shebang_trivia(text, i):
    n = len(text)
    while i < n:
        if is_rust_whitespace(text[i]):
            i += 1
            continue
        if text.startswith("//", i) and not is_doc_comment(text, i):
            j = text.find("\n", i + 2)
            if j == -1:
                return n
            i = j + 1
            continue
        if text.startswith("/*", i) and not is_doc_comment(text, i):
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            i = j
            continue
        break
    return i


def is_ident_start(ch):
    if ch == "_" or ch.isidentifier():
        return True
    # Python's Unicode tables lag rustc's XID_Start/XID_Continue; treat every
    # non-ASCII non-blank code point as identifier material so newer Unicode
    # identifiers cannot desynchronize tokenization.
    return not ch.isascii() and not is_blank(ch)


def is_ident_cont(ch):
    if ch == "_" or ("a" + ch).isidentifier():
        return True
    return not ch.isascii() and not is_blank(ch)


def at_token_boundary(text, i):
    return i == 0 or not is_ident_cont(text[i - 1])


def skip_ws_comments(text, i, line):
    n = len(text)
    while i < n:
        ch = text[i]
        if is_blank(ch):
            if ch == "\n":
                line += 1
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i + 2)
            if j == -1:
                return n, line
            line += 1
            i = j + 1
            continue
        if text.startswith("/*", i):
            depth = 1
            i += 2
            while i < n and depth > 0:
                if text.startswith("/*", i):
                    depth += 1
                    i += 2
                elif text.startswith("*/", i):
                    depth -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    i += 1
            continue
        break
    return i, line


def skip_quoted(text, i, line, quote='"'):
    n = len(text)
    i += 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n and text[i + 1] == "\n":
                line += 1
            i += 2
            continue
        if ch == "\n":
            line += 1
        if ch == quote:
            return i + 1, line
        i += 1
    return n, line


def literal_suffix_end(text, i):
    n = len(text)
    if i < n and is_ident_start(text[i]):
        i += 1
        while i < n and is_ident_cont(text[i]):
            i += 1
    return i


def raw_identifier_end(text, i):
    n = len(text)
    if i + 2 < n and text[i] == "r" and text[i + 1] == "#" and is_ident_start(text[i + 2]):
        i += 3
        while i < n and is_ident_cont(text[i]):
            i += 1
        return i
    return None


def lifetime_end(text, i):
    n = len(text)
    j = i + 1
    if j >= n:
        return None
    if text[j] == "r" and j + 2 < n and text[j + 1] == "#" and is_ident_start(text[j + 2]):
        j += 3
    elif is_ident_start(text[j]):
        j += 1
    else:
        return None
    while j < n and is_ident_cont(text[j]):
        j += 1
    return j


def number_literal_end(text, i):
    n = len(text)
    j = i
    if text[j] == "0" and j + 1 < n and text[j + 1] in "xXoObB":
        base = text[j + 1].lower()
        j += 2
        hex_digits = "0123456789abcdefABCDEF_"
        oct_digits = "01234567_"
        bin_digits = "01_"
        allowed = hex_digits if base == "x" else oct_digits if base == "o" else bin_digits
        while j < n and text[j] in allowed:
            j += 1
    else:
        while j < n and (text[j].isdigit() or text[j] == "_"):
            j += 1
        if j < n and text[j] == "." and j + 1 < n and text[j + 1].isdigit():
            j += 1
            while j < n and (text[j].isdigit() or text[j] == "_"):
                j += 1
        if j < n and text[j] in "eE":
            k = j + 1
            if k < n and text[k] in "+-":
                k += 1
            if k < n and (text[k].isdigit() or text[k] == "_"):
                j = k
                while j < n and (text[j].isdigit() or text[j] == "_"):
                    j += 1
    return literal_suffix_end(text, j)


def char_or_lifetime_end(text, i):
    end = char_literal_end(text, i)
    if end is not None:
        return end
    return lifetime_end(text, i)


def char_literal_end(text, i):
    n = len(text)
    if i + 1 >= n:
        return None
    if text[i + 1] == "\\":
        j = i + 2
        if j >= n:
            return None
        if text[j] == "x":
            if j + 2 >= n or any(ch not in "0123456789abcdefABCDEF" for ch in text[j + 1:j + 3]):
                return None
            j += 3
        elif text[j] == "u" and j + 1 < n and text[j + 1] == "{":
            k = j + 2
            hex_digits = 0
            while k < n and text[k] in "0123456789abcdefABCDEF_":
                if text[k] != "_":
                    hex_digits += 1
                k += 1
            if hex_digits == 0 or k >= n or text[k] != "}":
                return None
            j = k + 1
        else:
            j += 1
        if j < n and text[j] == "'":
            return literal_suffix_end(text, j + 1)
        return None
    if text[i + 1] in "'\n":
        return None
    if i + 2 < n and text[i + 2] == "'":
        return literal_suffix_end(text, i + 3)
    return None


def raw_string_span(text, i):
    n = len(text)
    j = i
    if j + 1 < n and text[j] == "r":
        j += 1
    elif j + 1 < n and text[j] in "bc" and text[j + 1] == "r":
        j += 2
    else:
        return None
    hashes = 0
    while j < n and text[j] == "#":
        hashes += 1
        j += 1
    if j >= n or text[j] != '"':
        return None
    content_start = j + 1
    end_marker = '"' + "#" * hashes
    k = text.find(end_marker, content_start)
    if k == -1:
        return (n, content_start, n)
    return (literal_suffix_end(text, k + len(end_marker)), content_start, k)


def string_literal_span(text, i):
    n = len(text)
    ch = text[i]
    if ch == '"':
        start = i
    elif ch in "rb" and i + 1 < n and text[i + 1] == "r":
        return raw_string_span(text, i)
    elif ch == "c" and i + 1 < n and text[i + 1] == "r":
        return raw_string_span(text, i)
    elif ch in "bc" and i + 1 < n and text[i + 1] == '"':
        start = i + 1
    elif ch == "r":
        return raw_string_span(text, i)
    else:
        return None
    k = start + 1
    while k < n:
        if text[k] == "\\":
            k += 2
            continue
        if text[k] == '"':
            return (literal_suffix_end(text, k + 1), start + 1, k)
        k += 1
    return (n, start + 1, n)


def skip_delimited(text, i, line, open_ch, close_ch):
    n = len(text)
    depth = 1
    i += 1
    while i < n and depth > 0:
        ch = text[i]
        if is_blank(ch):
            if ch == "\n":
                line += 1
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i + 2)
            if j == -1:
                return n, line
            line += 1
            i = j + 1
            continue
        if text.startswith("/*", i):
            d = 1
            i += 2
            while i < n and d > 0:
                if text.startswith("/*", i):
                    d += 1
                    i += 2
                elif text.startswith("*/", i):
                    d -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    i += 1
            continue
        if ch == "'":
            end = char_or_lifetime_end(text, i)
            if end is not None:
                i = end
                continue
            i += 1
            continue
        raw_ident = raw_identifier_end(text, i)
        if raw_ident is not None and at_token_boundary(text, i):
            i = raw_ident
            continue
        if ch.isdigit() and at_token_boundary(text, i):
            i = number_literal_end(text, i)
            continue
        if ch == '"' or (ch in "rbc" and at_token_boundary(text, i)):
            span = string_literal_span(text, i)
            if span is not None:
                end, _, _ = span
                line += text[i:end].count("\n")
                i = end
                continue
        if ch == open_ch:
            depth += 1
            i += 1
            continue
        if ch == close_ch:
            depth -= 1
            i += 1
            continue
        i += 1
    return i, line


def balanced_attribute_end(text, i, line):
    n = len(text)
    depth = 1
    while i < n:
        ch = text[i]
        if is_blank(ch):
            if ch == "\n":
                line += 1
            i += 1
            continue
        if text.startswith("//", i):
            j = text.find("\n", i + 2)
            if j == -1:
                return n, n, line
            line += 1
            i = j + 1
            continue
        if text.startswith("/*", i):
            d = 1
            i += 2
            while i < n and d > 0:
                if text.startswith("/*", i):
                    d += 1
                    i += 2
                elif text.startswith("*/", i):
                    d -= 1
                    i += 2
                else:
                    if text[i] == "\n":
                        line += 1
                    i += 1
            continue
        if ch == "'":
            end = char_or_lifetime_end(text, i)
            if end is not None:
                i = end
                continue
            i += 1
            continue
        raw_ident = raw_identifier_end(text, i)
        if raw_ident is not None and at_token_boundary(text, i):
            i = raw_ident
            continue
        if ch.isdigit() and at_token_boundary(text, i):
            i = number_literal_end(text, i)
            continue
        if ch == '"' or (ch in "rbc" and at_token_boundary(text, i)):
            span = string_literal_span(text, i)
            if span is not None:
                end, _, _ = span
                line += text[i:end].count("\n")
                i = end
                continue
        if ch in "([{":
            depth += 1
            i += 1
            continue
        if ch in ")]}":
            depth -= 1
            if depth == 0:
                return i, i + 1, line
            i += 1
            continue
        i += 1
    return n, n, line


def visibility_group_end(text, i, line):
    n = len(text)
    j = i + 1
    saw_ident = False
    while j < n:
        j, line = skip_ws_comments(text, j, line)
        if j >= n:
            return None
        ch = text[j]
        if ch == ")":
            return (j + 1, line) if saw_ident else None
        if ch == ":":
            j += 1
            continue
        if ch == "r" and j + 2 < n and text[j + 1] == "#" and is_ident_start(text[j + 2]):
            j += 3
        elif is_ident_start(ch):
            j += 1
        else:
            return None
        while j < n and is_ident_cont(text[j]):
            j += 1
        saw_ident = True
    return None


def parse_meta_path(text, i, end):
    segments = []
    i, _ = skip_ws_comments(text, i, 1)
    while i < end:
        raw_ident = raw_identifier_end(text, i)
        if raw_ident is not None and raw_ident <= end and at_token_boundary(text, i):
            segments.append(text[i + 2:raw_ident])
            i = raw_ident
        elif is_ident_start(text[i]):
            start = i
            i += 1
            while i < end and is_ident_cont(text[i]):
                i += 1
            segments.append(text[start:i])
        else:
            break
        j, _ = skip_ws_comments(text, i, 1)
        if j + 1 < end and text[j] == ":" and text[j + 1] == ":":
            i, _ = skip_ws_comments(text, j + 2, 1)
            continue
        i = j
        break
    return segments, i


def meta_group_args(text, open_index):
    n = len(text)
    i = open_index + 1
    start = i
    depth = 1
    args = []
    while i < n and depth > 0:
        i, _ = skip_ws_comments(text, i, 1)
        if i >= n:
            break
        ch = text[i]
        if ch == "'":
            end = char_or_lifetime_end(text, i)
            if end is not None:
                i = end
                continue
            i += 1
            continue
        raw_ident = raw_identifier_end(text, i)
        if raw_ident is not None and at_token_boundary(text, i):
            i = raw_ident
            continue
        if ch.isdigit() and at_token_boundary(text, i):
            i = number_literal_end(text, i)
            continue
        if ch == '"' or (ch in "rbc" and at_token_boundary(text, i)):
            span = string_literal_span(text, i)
            if span is not None:
                i = span[0]
                continue
        if ch in "([{":
            depth += 1
            i += 1
            continue
        if ch in ")]}":
            depth -= 1
            if depth == 0:
                args.append((start, i))
                return args, i + 1
            i += 1
            continue
        if ch == "," and depth == 1:
            args.append((start, i))
            start = i + 1
            i += 1
            continue
        i += 1
    return None


def meta_attr_spec_contains_path(text, start, end):
    segments, i = parse_meta_path(text, start, end)
    if not segments or i > end:
        return False
    if segments == ["path"]:
        return i < end and text[i] == "="
    if segments == ["cfg_attr"] and i < end and text[i] == "(":
        grouped = meta_group_args(text, i)
        if grouped is None:
            return False
        args, _ = grouped
        return any(meta_attr_spec_contains_path(text, s, e) for s, e in args[1:])
    return False


def attribute_contains_path(content):
    segments, i = parse_meta_path(content, 0, len(content))
    if segments != ["cfg_attr"] or i >= len(content) or content[i] != "(":
        return False
    grouped = meta_group_args(content, i)
    if grouped is None:
        return False
    args, _ = grouped
    return any(meta_attr_spec_contains_path(content, start, end) for start, end in args[1:])


def unreadable_attr(text, start_line, bracket_start, assign=True):
    _, end, end_line = balanced_attribute_end(text, bracket_start + 1, start_line)
    return {
        "kind": "unreadable",
        "end": end,
        "end_line": end_line,
        "start_line": start_line,
        "assign": assign,
    }


def parse_attribute(text, i, line):
    start_line = line
    n = len(text)
    i += 1
    i, line = skip_ws_comments(text, i, line)
    inner = False
    if i < n and text[i] == "!":
        inner = True
        i += 1
        i, line = skip_ws_comments(text, i, line)
    if i >= n or text[i] != "[":
        return None
    bracket_start = i
    i += 1
    content_start = i
    i, line = skip_ws_comments(text, i, line)
    name_start = i
    if text.startswith("r#", i):
        i += 2
    if i >= n or not is_ident_start(text[i]):
        _, end, end_line = balanced_attribute_end(text, content_start, start_line)
        return {"kind": "other", "end": end, "end_line": end_line, "start_line": start_line}
    i += 1
    while i < n and is_ident_cont(text[i]):
        i += 1
    name = text[name_start:i]
    if name.startswith("r#"):
        name = name[2:]
    if name == "path":
        next_i, next_line = skip_ws_comments(text, i, line)
        if not text.startswith("::", next_i):
            if inner:
                return unreadable_attr(text, start_line, bracket_start, False)
            i, line = next_i, next_line
            if i >= n or text[i] != "=":
                return unreadable_attr(text, start_line, bracket_start, False)
            i += 1
            i, line = skip_ws_comments(text, i, line)
            if i >= n or text[i] != '"':
                return unreadable_attr(text, start_line, bracket_start)
            j = i + 1
            while j < n and text[j] not in '"\n':
                if text[j] == "\\":
                    return unreadable_attr(text, start_line, bracket_start)
                j += 1
            if j >= n or text[j] != '"':
                return unreadable_attr(text, start_line, bracket_start)
            target = text[i + 1:j]
            i = j + 1
            i, line = skip_ws_comments(text, i, line)
            if i >= n or text[i] != "]":
                return unreadable_attr(text, start_line, bracket_start)
            return {"kind": "path", "target": target, "end": i + 1, "end_line": line, "start_line": start_line}
    content_end, end, end_line = balanced_attribute_end(text, content_start, start_line)
    if name == "cfg_attr" and attribute_contains_path(text[content_start:content_end]):
        return {"kind": "unreadable", "end": end, "end_line": end_line, "start_line": start_line}
    return {"kind": "other", "end": end, "end_line": end_line, "start_line": start_line}


def walk_path(crate_dir, path):
    out = []
    walk_symlink = None
    walk_above = False
    for part in path.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not out or out[-1] == "..":
                out.append("..")
            else:
                current = "/".join(out)
                if walk_symlink is None and os.path.islink(current):
                    walk_symlink = current
                out.pop()
            resolved_now = "/".join(out)
            if resolved_now != crate_dir and not resolved_now.startswith(crate_dir + "/"):
                walk_above = True
        else:
            out.append(part)
    return "/".join(out), walk_symlink, walk_above


def join_path(a, b):
    if b.startswith("/"):
        return b
    if not a:
        return b
    return a + "/" + b


class Scanner:
    def __init__(self, source, text):
        self.source = source
        self.text = text
        self.crate_dir = crate_dir_for_source(source)
        self.source_dir = source.rsplit("/", 1)[0]
        stem = source.rsplit("/", 1)[-1]
        stem = stem[:-3] if stem.endswith(".rs") else stem
        self.stem = "" if stem in ("mod", "lib", "main") else stem
        self.top = 0
        self.depth = 0
        self.opened = {}
        self.dirs_stem = {}
        self.dirs_flat = {}
        self.pending = None
        self.macro_frames = []
        self.issues = []

    def bases(self):
        if self.top > 0:
            candidates = (self.dirs_stem.get(self.top, ""), self.dirs_flat.get(self.top, ""))
        else:
            candidates = ("",)
        bases = []
        for base in candidates:
            if base not in bases:
                bases.append(base)
        for _, entry_bases, _ in self.macro_frames:
            for base in entry_bases:
                if base not in bases:
                    bases.append(base)
        return bases

    def push_macro_frame(self, open_index, open_line, macro_rules=False):
        opening = self.text[open_index]
        closing = {"(": ")", "[": "]", "{": "}"}[opening]
        end, _ = skip_delimited(self.text, open_index, open_line, opening, closing)
        self.macro_frames.append((end, self.bases(), macro_rules))
        if opening == "{":
            self.depth += 1
        return end

    def in_macro_frame(self):
        return bool(self.macro_frames)

    def in_macro_rules_definition(self):
        return any(is_macro_rules for _, _, is_macro_rules in self.macro_frames)

    def safe_macro_metavariable_attr_context(self, end, line):
        text = self.text
        n = len(text)
        i = end
        while True:
            i, _ = skip_ws_comments(text, i, line)
            if i < n and text[i] in ")*+?":
                i += 1
                continue
            break
        if text.startswith("=>", i):
            return True
        while i < n:
            i, _ = skip_ws_comments(text, i, line)
            raw_ident = raw_identifier_end(text, i)
            if raw_ident is not None:
                ident = text[i:raw_ident]
                i = raw_ident
            elif is_ident_start(text[i]):
                start = i
                i += 1
                while i < n and is_ident_cont(text[i]):
                    i += 1
                ident = text[start:i]
            else:
                return False
            if ident == "pub":
                i, _ = skip_ws_comments(text, i, line)
                if i < n and text[i] == "(":
                    group = visibility_group_end(text, i, line)
                    if group is not None:
                        i = group[0]
                continue
            if ident in ("async", "unsafe"):
                continue
            if ident == "extern":
                i, _ = skip_ws_comments(text, i, line)
                if i < n and text[i] == '"':
                    span = string_literal_span(text, i)
                    if span is not None:
                        i = span[0]
                continue
            return ident in {"fn", "struct", "enum", "union", "trait", "impl", "const", "static", "type", "use", "macro_rules"}
        return False

    def metavariable_attribute_end(self, i, line):
        text = self.text
        n = len(text)
        j, _ = skip_ws_comments(text, i + 1, line)
        if j < n and text[j] == "!":
            j, _ = skip_ws_comments(text, j + 1, line)
        if j >= n:
            return None
        if text[j] == "$":
            return j + 1
        if text[j] != "[":
            return None
        _, end, _ = balanced_attribute_end(text, j + 1, line)
        k, _ = skip_ws_comments(text, j + 1, line)
        if k >= end:
            return None
        if text[k] == "$":
            is_metavariable = True
        elif is_ident_start(text[k]):
            name_start = k
            if text.startswith("r#", k):
                k += 2
            if k >= end or not is_ident_start(text[k]):
                is_metavariable = False
            else:
                name_end = k + 1
                while name_end < end and is_ident_cont(text[name_end]):
                    name_end += 1
                name = text[name_start:name_end]
                if name.startswith("r#"):
                    name = name[2:]
                is_metavariable = name == "cfg_attr" and span_has_metavariable(text, name_end, end)
        else:
            is_metavariable = False
        if not is_metavariable:
            return None
        if (
            self.macro_frames
            and self.macro_frames[-1][2]
            and preceded_by_macro_repetition(text, i)
            and self.safe_macro_metavariable_attr_context(end, line)
        ):
            return None
        return end

    def issue(self, message):
        if message not in self.issues:
            self.issues.append(message)

    def reject_macro_path(self, line):
        self.issue(
            f"{self.source}: #[path] on line {line} inside a macro token tree cannot be resolved by this guard; "
            "macro expansion can change the module base"
        )

    def reject_macro_mod(self, line):
        self.issue(
            f"{self.source}: mod on line {line} inside a macro token tree cannot be resolved by this guard; "
            "macro expansion can change the module base"
        )

    def reject_macro_metavariable_attribute(self, line):
        self.issue(
            f"{self.source}: attribute metavariable on line {line} inside macro_rules! cannot be resolved by this guard; "
            "macro expansion can synthesize a #[path]"
        )

    def check_target(self, kind, target, base):
        if target.startswith("/") or base.startswith("/"):
            absolute = target if target.startswith("/") else base
            self.issue(
                f'{self.source}: #[path = "{absolute}"] is an absolute path, outside the crate directory {self.crate_dir}'
            )
            return
        combined = self.source_dir + "/" + (base + "/" if base else "") + target
        resolved, symlink, above = walk_path(self.crate_dir, combined)
        if symlink is not None:
            self.issue(
                f'{self.source}: #[path = "{target}"] steps back out of the symlink {symlink} with `..`; '
                "a checkout follows the link first and a vendored copy does not, so the two resolve it differently"
            )
            return
        if not resolved.startswith(self.crate_dir + "/") and not (kind == "dir" and resolved == self.crate_dir):
            self.issue(
                f'{self.source}: #[path = "{target}"] resolves to {resolved}, outside the crate directory {self.crate_dir}'
            )
            return
        if above:
            self.issue(
                f'{self.source}: #[path = "{target}"] steps above the crate directory {self.crate_dir} and comes back in by name; '
                "a vendored copy names that directory after the package, so the path exists only in a checkout"
            )

    def check_target_bases(self, kind, target, bases):
        for base in bases:
            self.check_target(kind, target, base)

    def flush_pending(self):
        if self.pending is None:
            return
        target, _ = self.pending
        self.pending = None
        self.check_target_bases("path", target, self.bases())

    def scan_embedded(self, segment, start_line, bases):
        i = 0
        line = start_line
        n = len(segment)
        while i < n:
            if segment[i] == "#":
                result = parse_attribute(segment, i, line)
                if result is not None:
                    if result["kind"] == "path":
                        if self.in_macro_frame():
                            self.reject_macro_path(result["start_line"])
                        self.check_target_bases("path", result["target"], bases)
                    elif result["kind"] == "unreadable":
                        if result.get("assign", True):
                            self.issue(
                                f"{self.source}: #[path] on line {result['start_line']} cannot be resolved by this guard; "
                                "write its path as one plain string literal"
                            )
                        else:
                            # A prose `#[path]` mention has no assignment; keep scanning the
                            # remaining text instead of skipping to the end of an unclosed bracket.
                            i += 1
                            continue
                    else:
                        # Keep scanning the interior of a non-path attribute for
                        # textual #[path] decoys in nested tokens, strings, or comments.
                        i += 1
                        continue
                    i = result["end"]
                    line = result["end_line"]
                    continue
            if segment[i] == "\n":
                line += 1
            i += 1

    def scan(self):
        text = self.text
        n = len(text)
        i = 0
        line = 1
        if text.startswith("\ufeff"):
            i = 1
        if text.startswith("#!", i):
            probe = skip_shebang_trivia(text, i + 2)
            if probe >= n or text[probe] != "[":
                newline = text.find("\n", i + 2)
                if newline == -1:
                    return self.issues
                i = newline + 1
                line = 2
        while i < n:
            while self.macro_frames and i >= self.macro_frames[-1][0]:
                self.macro_frames.pop()
            if i >= n:
                break
            ch = text[i]
            if is_blank(ch):
                if ch == "\n":
                    line += 1
                i += 1
                continue
            if text.startswith("//", i):
                j = text.find("\n", i + 2)
                if j == -1:
                    self.scan_embedded(text[i + 2:], line, self.bases())
                    break
                self.scan_embedded(text[i + 2:j], line, self.bases())
                i = j + 1
                line += 1
                continue
            if text.startswith("/*", i):
                start_line = line
                j = i + 2
                depth = 1
                while j < n and depth > 0:
                    if text.startswith("/*", j):
                        depth += 1
                        j += 2
                    elif text.startswith("*/", j):
                        depth -= 1
                        j += 2
                    else:
                        if text[j] == "\n":
                            line += 1
                        j += 1
                self.scan_embedded(text[i:j], start_line, self.bases())
                i = j
                continue
            if ch == "#":
                if self.in_macro_frame() and self.metavariable_attribute_end(i, line) is not None:
                    self.reject_macro_metavariable_attribute(line)
                result = parse_attribute(text, i, line)
                if result is None:
                    i += 1
                    continue
                if result["kind"] == "path":
                    if self.in_macro_frame():
                        self.reject_macro_path(result["start_line"])
                    if self.pending is not None:
                        self.issue(
                            f"{self.source}: #[path] on line {result['start_line']} duplicates another #[path] on the same item; "
                            "rustc applies only the first attribute"
                        )
                    else:
                        self.pending = (result["target"], result["start_line"])
                elif result["kind"] == "unreadable":
                    self.issue(
                        f"{self.source}: #[path] on line {result['start_line']} cannot be resolved by this guard; "
                        "write its path as one plain string literal"
                    )
                else:
                    self.scan_embedded(text[i + 1:result["end"]], line, self.bases())
                i = result["end"]
                line = result["end_line"]
                continue
            string_span = None
            if ch in '"rbc':
                string_span = string_literal_span(text, i)
            ident = None
            ident_end = i
            if string_span is None and ch != "'" and is_ident_start(ch):
                raw_ident = raw_identifier_end(text, i)
                if raw_ident is not None:
                    j = raw_ident
                else:
                    j = i + 1
                    while j < n and is_ident_cont(text[j]):
                        j += 1
                ident = text[i:j]
                ident_end = j
            if ident == "pub":
                j, ln = skip_ws_comments(text, ident_end, line)
                if j < n and text[j] == "(":
                    group = visibility_group_end(text, j, ln)
                    if group is not None:
                        end, _ = group
                        self.scan_embedded(text[i:end], line, self.bases())
                        line += text[i:end].count("\n")
                        i = end
                        continue
                i = ident_end
                continue
            if ident == "mod":
                j, ln = skip_ws_comments(text, ident_end, line)
                if self.in_macro_frame() and not (self.macro_frames[-1][2] and j < n and text[j] == "$"):
                    self.reject_macro_mod(line)
                if text.startswith("r#", j):
                    j += 2
                if j < n and is_ident_start(text[j]):
                    name_start = j
                    j += 1
                    while j < n and is_ident_cont(text[j]):
                        j += 1
                    name = text[name_start:j]
                    j, ln = skip_ws_comments(text, j, ln)
                    if j < n and text[j] in "{;":
                        term = text[j]
                        ptarget = None
                        if self.pending is not None:
                            ptarget, _ = self.pending
                            self.pending = None
                            self.check_target_bases("dir" if term == "{" else "file", ptarget, self.bases())
                        if term == "{":
                            outer_stem_path = self.dirs_stem.get(self.top, "") if self.top > 0 else ""
                            outer_flat_path = self.dirs_flat.get(self.top, "") if self.top > 0 else ""
                            if ptarget is not None:
                                new_stem = join_path(outer_stem_path, ptarget)
                                new_flat = join_path(outer_flat_path, ptarget)
                            else:
                                outer_name_stem = self.dirs_stem.get(self.top, "") if self.top > 0 else self.stem
                                outer_name_flat = self.dirs_flat.get(self.top, "") if self.top > 0 else ""
                                new_stem = join_path(outer_name_stem, name)
                                new_flat = join_path(outer_name_flat, name)
                            self.top += 1
                            self.opened[self.top] = self.depth
                            self.dirs_stem[self.top] = new_stem
                            self.dirs_flat[self.top] = new_flat
                            self.depth += 1
                        i = j + 1
                        line = ln
                        continue
                if self.pending is not None:
                    self.flush_pending()
                i = ident_end
                continue
            if ident == "macro_rules":
                if self.pending is not None:
                    self.flush_pending()
                j, ln = skip_ws_comments(text, ident_end, line)
                if j < n and text[j] == "!":
                    j, ln = skip_ws_comments(text, j + 1, ln)
                    raw_name = raw_identifier_end(text, j)
                    if raw_name is not None:
                        j = raw_name
                    elif j < n and is_ident_start(text[j]):
                        j += 1
                        while j < n and is_ident_cont(text[j]):
                            j += 1
                    j, ln = skip_ws_comments(text, j, ln)
                    if j < n and text[j] in "([{":
                        self.push_macro_frame(j, ln, True)
                        i = j + 1
                        line = ln
                        continue
                i = ident_end
                continue
            if self.pending is not None:
                self.flush_pending()
            if ch == "'":
                end = char_or_lifetime_end(text, i)
                if end is not None:
                    line += text[i:end].count("\n")
                    i = end
                    continue
                i += 1
                continue
            if ch.isdigit():
                i = number_literal_end(text, i)
                continue
            if string_span is not None:
                end, content_start, content_end = string_span
                self.scan_embedded(text[content_start:content_end], line, self.bases())
                line += text[i:end].count("\n")
                i = end
                continue
            if ident is not None:
                if ident.startswith("r#") or ident not in RUST_KEYWORDS:
                    j, ln = skip_ws_comments(text, ident_end, line)
                    if j < n and text[j] == "!":
                        k, kline = skip_ws_comments(text, j + 1, ln)
                        if k < n and text[k] in "([{":
                            self.push_macro_frame(k, kline)
                            i = k + 1
                            line = kline
                            continue
                i = ident_end
                continue
            if ch == "{":
                self.depth += 1
                i += 1
                continue
            if ch == "}":
                self.depth -= 1
                while self.top > 0 and self.depth <= self.opened[self.top]:
                    self.top -= 1
                i += 1
                continue
            i += 1
        self.flush_pending()
        return self.issues


def main():
    issues = []
    for source in sys.argv[1:]:
        if not os.path.isfile(source):
            continue
        try:
            with open(source, "r", encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, UnicodeDecodeError):
            issues.append(
                f"{source}: #[path] on line 0 cannot be resolved by this guard; write its path as one plain string literal"
            )
            continue
        issues.extend(Scanner(source, text).scan())
    for issue in issues:
        print(issue, file=sys.stderr)
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
