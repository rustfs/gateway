#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Report #[path] attributes that can escape or obscure a crate boundary."""

import os
import sys

WIDE = "\u0085\u200e\u200f\u2028\u2029"
IDENT_START = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
IDENT_CONT = IDENT_START | set("0123456789")


def is_blank(ch):
    return ch.isspace() or ch in WIDE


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


def char_literal_end(text, i):
    n = len(text)
    if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
        return i + 3
    if i + 1 < n and text[i + 1] == "\\":
        j = text.find("'", i + 2)
        if j != -1 and j - i <= 14 and "\n" not in text[i:j]:
            return j + 1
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
    return (k + len(end_marker), content_start, k)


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
            return (k + 1, start + 1, k)
        k += 1
    return (n, start + 1, n)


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
            end = char_literal_end(text, i)
            if end is not None:
                i = end
                continue
            i += 1
            continue
        if ch in '"rbc':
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


def attribute_contains_path(content):
    i = 0
    line = 1
    n = len(content)
    while i < n:
        i, line = skip_ws_comments(content, i, line)
        if i >= n:
            break
        ch = content[i]
        if ch == "'":
            end = char_literal_end(content, i)
            if end is not None:
                i = end
                continue
            i += 1
            continue
        if ch in '"rbc':
            span = string_literal_span(content, i)
            if span is not None:
                end, _, _ = span
                line += content[i:end].count("\n")
                i = end
                continue
        if ch in IDENT_START:
            start = i
            i += 1
            while i < n and content[i] in IDENT_CONT:
                i += 1
            if content[start:i] == "path":
                j, _ = skip_ws_comments(content, i, line)
                if j < n and content[j] == "=":
                    return True
            continue
        if ch == "\n":
            line += 1
        i += 1
    return False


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
    if i >= n or text[i] not in IDENT_START:
        _, end, end_line = balanced_attribute_end(text, content_start, start_line)
        return {"kind": "other", "end": end, "end_line": end_line, "start_line": start_line}
    i += 1
    while i < n and text[i] in IDENT_CONT:
        i += 1
    name = text[name_start:i]
    if name.startswith("r#"):
        name = name[2:]
    if name == "path":
        if inner:
            return unreadable_attr(text, start_line, bracket_start, False)
        i, line = skip_ws_comments(text, i, line)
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
        self.crate_dir = source.split("/src/", 1)[0]
        self.source_dir = source.rsplit("/", 1)[0]
        stem = source.rsplit("/", 1)[-1]
        stem = stem[:-3] if stem.endswith(".rs") else stem
        self.stem = "" if stem in ("mod", "lib", "main") else stem
        self.top = 0
        self.depth = 0
        self.opened = {}
        self.dirs = {}
        self.pending = None
        self.issues = []

    def base(self):
        return self.dirs.get(self.top, "") if self.top > 0 else ""

    def check_target(self, kind, target, base):
        if target.startswith("/") or base.startswith("/"):
            absolute = target if target.startswith("/") else base
            self.issues.append(
                f'{self.source}: #[path = "{absolute}"] is an absolute path, outside the crate directory {self.crate_dir}'
            )
            return
        combined = self.source_dir + "/" + (base + "/" if base else "") + target
        resolved, symlink, above = walk_path(self.crate_dir, combined)
        if symlink is not None:
            self.issues.append(
                f'{self.source}: #[path = "{target}"] steps back out of the symlink {symlink} with `..`; '
                "a checkout follows the link first and a vendored copy does not, so the two resolve it differently"
            )
            return
        if not resolved.startswith(self.crate_dir + "/") and not (kind == "dir" and resolved == self.crate_dir):
            self.issues.append(
                f'{self.source}: #[path = "{target}"] resolves to {resolved}, outside the crate directory {self.crate_dir}'
            )
            return
        if above:
            self.issues.append(
                f'{self.source}: #[path = "{target}"] steps above the crate directory {self.crate_dir} and comes back in by name; '
                "a vendored copy names that directory after the package, so the path exists only in a checkout"
            )

    def flush_pending(self):
        if self.pending is None:
            return
        target, _ = self.pending
        self.pending = None
        self.check_target("path", target, self.base())

    def scan_embedded(self, segment, start_line, base):
        i = 0
        line = start_line
        n = len(segment)
        while i < n:
            if segment[i] == "#":
                result = parse_attribute(segment, i, line)
                if result is not None:
                    if result["kind"] == "path":
                        self.check_target("path", result["target"], base)
                    elif result["kind"] == "unreadable" and result.get("assign", True):
                        self.issues.append(
                            f"{self.source}: #[path] on line {result['start_line']} cannot be resolved by this guard; "
                            "write its path as one plain string literal"
                        )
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
                    self.scan_embedded(text[i + 2:], line, self.base())
                    break
                self.scan_embedded(text[i + 2:j], line, self.base())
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
                self.scan_embedded(text[i:j], start_line, self.base())
                i = j
                continue
            if ch == "#":
                result = parse_attribute(text, i, line)
                if result is None:
                    i += 1
                    continue
                if result["kind"] == "path":
                    if self.pending is not None:
                        self.flush_pending()
                    self.pending = (result["target"], result["start_line"])
                elif result["kind"] == "unreadable":
                    self.issues.append(
                        f"{self.source}: #[path] on line {result['start_line']} cannot be resolved by this guard; "
                        "write its path as one plain string literal"
                    )
                i = result["end"]
                line = result["end_line"]
                continue
            if ch == "'":
                end = char_literal_end(text, i)
                if end is not None:
                    line += text[i:end].count("\n")
                    i = end
                    continue
                i += 1
                continue
            span = string_literal_span(text, i) if ch in '"rbc' else None
            if span is not None:
                end, content_start, content_end = span
                self.scan_embedded(text[content_start:content_end], line, self.base())
                line += text[i:end].count("\n")
                i = end
                continue
            if ch in IDENT_START:
                start = i
                i += 1
                while i < n and text[i] in IDENT_CONT:
                    i += 1
                if text[start:i] == "mod":
                    j = i
                    ln = line
                    j, ln = skip_ws_comments(text, j, ln)
                    if text.startswith("r#", j):
                        j += 2
                    if j < n and text[j] in IDENT_START:
                        name_start = j
                        j += 1
                        while j < n and text[j] in IDENT_CONT:
                            j += 1
                        name = text[name_start:j]
                        j, ln = skip_ws_comments(text, j, ln)
                        if j < n and text[j] in "{;":
                            term = text[j]
                            ptarget = None
                            if self.pending is not None:
                                ptarget, _ = self.pending
                                self.pending = None
                                self.check_target("dir" if term == "{" else "file", ptarget, self.base())
                            if term == "{":
                                outer_path = self.dirs.get(self.top, "") if self.top > 0 else ""
                                outer_name = self.dirs.get(self.top, "") if self.top > 0 else self.stem
                                new_dir = join_path(outer_path, ptarget) if ptarget is not None else join_path(outer_name, name)
                                self.top += 1
                                self.opened[self.top] = self.depth
                                self.dirs[self.top] = new_dir
                                self.depth += 1
                            i = j + 1
                            line = ln
                            continue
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
