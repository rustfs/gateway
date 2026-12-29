#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Check actual DTO mount/path diagnostics and scanner process scaling on small fixtures."""

import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory(prefix="gateway-dto-scan-") as directory:
    base = Path(directory)
    repo = base / "repo"
    source = repo / "crates/types/src/lib.rs"
    source.parent.mkdir(parents=True)
    source.write_text('#[path = "../generated/./lib.rs"]\nmod dto;\n')
    mount = repo / "crates/types/generated"
    mount.symlink_to("../../generated/dto")
    (repo / "generated/dto").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    tools = base / "tools"
    tools.mkdir()
    counter = base / "calls"
    for name in ("dirname", "sed", "grep", "awk", "python3"):
        executable = shutil.which(name)
        assert executable, f"required tool missing: {name}"
        shim = tools / name
        shim.write_text('#!/bin/sh\nprintf "call\\n" >>"$SCAN_CALLS"\n'
                        + f'exec {shlex.quote(executable)} "$@"\n')
        shim.chmod(0o755)
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
               GATEWAY_CHECK_ROOT=str(repo), SCAN_CALLS=str(counter))

    def check(diagnostic=None):
        counter.write_text("")
        result = subprocess.run(["bash", str(root / "scripts/check_generated_dto_packaged.sh")],
                                env=env, capture_output=True, text=True, timeout=30)
        output = result.stdout + result.stderr
        if diagnostic is None:
            assert result.returncode == 0, output
            assert output == "", "valid fixture emitted an unexpected diagnostic: " + output
        else:
            assert result.returncode != 0 and diagnostic in output, output
        return len(counter.read_text().splitlines())

    small = check()
    assert small > 0, "scanner observer saw no processes"
    valid = source.read_text()
    source.write_text('  #[path\t= "../../../outside.rs"]\nmod dto;\n')
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # Existing behavior also treats an attribute in a comment as a path: optimization may not
    # silently change that lexical contract while selecting the same candidate files.
    source.write_text('// #[path = "../../../outside.rs"]\n')
    check("outside the crate directory")
    source.write_text(valid)
    nested = repo / "crates/types/src/nested space/probe.rs"
    nested.parent.mkdir()
    nested.write_text('#[path = "../../../../outside.rs"]\nmod external;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check('crates/types/src/nested space/probe.rs: #[path = "../../../../outside.rs"] resolves to outside.rs')
    nested.unlink()  # Preserve the existing unstaged-deletion handling.
    check()
    # Rustc accepts whitespace, comments, and line breaks around the attribute's tokens.
    for spelling in (
        '# [path = "../../../outside.rs"]',
        '#[ path = "../../../outside.rs"]',
        '#[path = "../../../outside.rs" ]',
        '#\n[path = "../../../outside.rs"]',
        '#[\npath = "../../../outside.rs"]',
        '#[/* comment */ path = "../../../outside.rs"]',
        '#[\u200epath = "../../../outside.rs"]',
        '#[path =\n    "../../../outside.rs"]',
        '#[path /* why */ = "../../../outside.rs"]',
        '/* #[path = "local.rs"] */ #[path = "../../../outside.rs"]',
    ):
        source.write_text(spelling + '\nmod dto;\n')
        check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # Forms the scanner cannot resolve, or a conditional attribute that can carry a path, fail closed.
    unresolvable_path = 'crates/types/src/lib.rs: #[path] on line 1 cannot be resolved by this guard'
    for spelling in (
        '#[path = r"../../../outside.rs"]',
        '#[path = r#"../../../outside.rs"#]',
        '#[path = "..\\u{2f}..\\u{2f}outside.rs"]',
        '#[cfg_attr(all(), path = "../../../outside.rs")]',
    ):
        source.write_text(spelling + '\nmod dto;\n')
        check(unresolvable_path)
    source.write_text('#[path = "../generated/./lib.rs" ]\nmod dto;\n')
    check()
    # A `..` that stays inside a symlink target resolves the same in a checkout and a vendored copy.
    source.write_text('#[path = "../generated/./ops/../lib.rs"]\nmod dto;\n')
    check()
    # A `..` that steps back out of the symlink resolves differently and must fail.
    source.write_text('#[path = "../generated/../lib.rs"]\nmod dto;\n')
    check(
        'crates/types/src/lib.rs: #[path = "../generated/../lib.rs"] steps back out of the symlink '
        'crates/types/generated with `..`'
    )
    # An inline module's own path becomes its child base; the combined path must be checked.
    source.write_text(
        '#[path = "../generated"]\nmod inline {\n    #[path = "../error_codes.rs"]\n    mod child;\n}\n'
    )
    check(
        'crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink '
        'crates/types/generated with `..`'
    )
    # Climbing above the crate and re-entering it by name exists only in a checkout.
    source.write_text('#[path = "../../types/src/lib.rs"]\nmod dto;\n')
    check(
        'crates/types/src/lib.rs: #[path = "../../types/src/lib.rs"] steps above the crate directory '
        'crates/types and comes back in by name'
    )
    # A legal inline mount at the crate root, including across a line break and a raw identifier.
    source.write_text('#[path = ".."]\nmod at_root {\n    mod child;\n}\n')
    check()
    for spelling in (
        '#[path = ".."] mod outer\n{ #[path = "../../outside.rs"] mod inner; }\n',
        '#[path = ".."] mod r#outer { #[path = "../../outside.rs"] mod inner; }\n',
    ):
        source.write_text(spelling)
        check('crates/types/src/lib.rs: #[path = "../../outside.rs"] resolves to outside.rs')
    # Escaped quote and long Unicode char literals must not desync the attribute lexer.
    source.write_text(
        "#[cfg_attr(any(), a('\\'','\"'))] #[path = \"../../../outside.rs\"] // \" ))]\nmod pwn;\n"
    )
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # A dangling path inside macro_rules must not attach to the following inline module.
    source.write_text(
        'macro_rules! decoy { () => { #[path = "a/b/c/d"] }; } '
        'mod real_inline { #[path = "../../../../outside.rs"] mod pwn; }\n'
    )
    check('crates/types/src/lib.rs: #[path = "../../../../outside.rs"] resolves to outside.rs')
    # Raw identifiers and macro token trees must not be mistaken for visibility or keywords that skip tokens.
    for spelling in (
        'fn main() { let r#pub = |_: ()| {}; r#pub({ #[path = "../../../outside.rs"] mod pwn; });\n',
        'macro_rules! m { (pub ($($t:tt)*)) => { $($t)* }; } '
        'fn main() { m!(pub ({ #[path = "../../../outside.rs"] mod pwn; })); }\n',
        '#[doc = r#"#[path = "../../../outside.rs"]"#] mod dto;\n',
    ):
        source.write_text(spelling)
        check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # Duplicate #[path] attributes on one item fail closed; rustc applies only the first.
    for spelling in (
        '#[allow(unused_attributes)] #[path = "."] #[path = "a/b/c"] mod inline { #[path = "../../../outside.rs"] mod pwn; }\n',
        '#[allow(unused_attributes)] #[path = "../generated"] #[path = "a/b/c"] mod inline { #[path = "../error_codes.rs"] mod pwn; }\n',
    ):
        source.write_text(spelling)
        check("duplicates another #[path]")
    # Underscore-padded unicode escapes and literal/lifetime/raw-identifier/suffix tokens stay lexically atomic.
    source.write_text(
        "const _: () = ('\\u{0______________}', '\"');\n"
        '#[path = "../../../outside.rs"] mod pwn;\n'
    )
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    for tokens in (
        "'r\"\\\"\"",
        'r#r"\\\""',
        '""r"\\\""',
        "'a'r\"\\\"\"",
        '0r"\\\""',
    ):
        source.write_text(
            "macro_rules! eat { ($($t:tt)*) => { () }; } "
            f"const _: () = eat!({tokens}); "
            '#[path = "../../../outside.rs"] mod pwn;\n'
        )
        check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # Raw cfg_attr names, Unicode token lexing, BOM/shebangs, and macro token trees stay fail-closed.
    source.write_text('#[cfg_attr(all(), r#path = "/dev/null")]\nmod pwn;\n')
    check(unresolvable_path)
    source.write_text('#[cfg_attr(all(), doc = 0\U00010940r"\\"", path = "/dev/null")]\nmod pwn;\n')
    check(unresolvable_path)
    source.write_text('#!mod a { mod b { mod c {\n#[path = "../../../outside.rs"]\nmod pwn;\n')
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text('\ufeff#!"\n#[cfg_attr(all(), doc = "", path = "/dev/null")]\nmod pwn;\n')
    check('crates/types/src/lib.rs: #[path] on line 2 cannot be resolved by this guard')
    for spelling in (
        'm!(mod a { mod b { mod c { #[path = "../../../outside.rs"] mod pwn; } } });\n',
        'macro_rules! m { () => { mod a { mod b { mod c { #[path = "../../../outside.rs"] mod pwn; } } } }; }\n',
    ):
        source.write_text(spelling)
        check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # Scoped attributes and non-cfg_attr nested attributes are valid and must not fail closed.
    for spelling in (
        '#[path::route(allow)] mod dto {}\n',
        '#[cfg_attr(all(), serde(path = "local.rs"))] mod dto {}\n',
    ):
        source.write_text(spelling)
        check()
    # A raw identifier inside a real visibility restriction must not clear the pending path attribute.
    source.write_text(
        '#[path = "../generated"] pub(in crate::r#type) mod inline { #[path = "../error_codes.rs"] mod child; }\n'
    )
    check(
        'crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink '
        'crates/types/generated with `..`'
    )
    # Unicode module names resolve their inline base like ASCII names, and crate-root mounts pass.
    source.write_text('#[path = "../generated"] mod α { #[path = "../error_codes.rs"] mod child; }\n')
    check(
        'crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink '
        'crates/types/generated with `..`'
    )
    source.write_text('#[path = ".."] mod α { mod child; }\n')
    check()
    # Unicode 17 XID_Start characters track inline module bases despite older Python tables.
    source.write_text(
        '#[path = "../generated"] mod \U00010940 { #[path = "../error_codes.rs"] mod child; }\n'
    )
    check(
        'crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink '
        'crates/types/generated with `..`'
    )
    # Files under src/bin are crate roots whose unattributed inline modules use the parent directory.
    bin_source = repo / "crates/types/src/bin/mytool.rs"
    bin_source.parent.mkdir(parents=True)
    bin_source.write_text('mod inner { #[path = "../../../../outside.rs"] mod pwn; }\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check(
        'crates/types/src/bin/mytool.rs: #[path = "../../../../outside.rs"] resolves to crates/outside.rs'
    )
    bin_source.unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    # An inline module's own `#[path]` names the directory its children resolve under, with or
    # without an inner `#[path]`.
    for spelling in (
        '#[path = "/tmp/outside"]\nmod inline {\n    #[path = "secret.rs"]\n    mod inner;\n}\n',
        '#[path = "/tmp/outside"]\nmod inline {\n    mod child;\n}\n',
    ):
        source.write_text(spelling)
        check('crates/types/src/lib.rs: #[path = "/tmp/outside"] is an absolute path')
    source.write_text('#[path = "../../../outside"]\nmod inline {\n    mod child;\n}\n')
    check('crates/types/src/lib.rs: #[path = "../../../outside"] resolves to outside, outside the crate directory crates/types')
    # Commented attributes must not swallow the code that follows them in diverging blocks or macros.
    for spelling in (
        'fn f() -> ! { // #[path (\n#[path = "/dev/null"] mod pwn; loop {} }\n',
        'fn f() { !{ // #[path (\n#[path = "/dev/null"] mod pwn; } }\n',
        'macro_rules! id { ($($t:tt)*) => {} } id! { // #[path (\n#[path = "/dev/null"] mod pwn; }\n',
    ):
        source.write_text(spelling)
        check('crates/types/src/lib.rs: #[path = "/dev/null"] is an absolute path')
    # Inner path attributes inside non-macro and macro token trees must stay fail-closed.
    for spelling in (
        'fn f() -> ! { mod inline { #![path = "/dev"] #[path = "null"] mod pwn; } }\n',
        'fn f() { !{ mod inline { #![path = "/dev"] #[path = "null"] mod pwn; } } }\n',
        'macro_rules! id { ($($t:tt)*) => {} } id! { mod inline { #![path = "/dev"] #[path = "null"] mod pwn; } }\n',
    ):
        source.write_text(spelling)
        check("cannot be resolved by this guard")
    # Non-macro `!` blocks and macro token trees must keep inline-module base tracking.
    for spelling in (
        'fn f() -> ! { #[path = "../generated"] mod inline { #[path = "../error_codes.rs"] mod child; } loop {} }\n',
        'fn f() { !{ #[path = "../generated"] mod inline { #[path = "../error_codes.rs"] mod child; } } }\n',
        'macro_rules! id { ($($t:tt)*) => {} } id! { #[path = "../generated"] mod inline { #[path = "../error_codes.rs"] mod child; } }\n',
    ):
        source.write_text(spelling)
        check(
            'crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink '
            'crates/types/generated with `..`'
        )
    source.write_text(
        'mod a { pub const X: bool = !{ #[path = ".."] mod b { #[path = ".."] mod c { '
        '#[path = ".."] mod d { #[path = "../outside.rs"] mod pwn; } } } false }; }\n'
    )
    check("outside the crate directory")
    # A crate-root mount inside a diverging block is a directory, not a file path.
    for spelling in (
        'fn f() -> ! { #[path = ".."] mod at_root { mod child; } loop {} }\n',
        'fn f() { let _ = !{ #[path = ".."] mod at_root { mod child; } false }; }\n',
    ):
        source.write_text(spelling)
        check()
    # Doc block comments after #! are part of the shebang, not trivia before an inner attribute.
    for spelling in (
        '#!/** */[a] "#[path (\n#[path = "/dev/null"] mod pwn;',
        '#!/** */[a] mod a { mod b { mod c {\n#[path = "../../../outside.rs"] mod pwn;',
        '#!/*! */[a] mod a {\n#[path = "/dev/null"] mod pwn;\n}\n',
    ):
        source.write_text(spelling)
        check('crates/types/src/lib.rs: #[path = "/dev/null"] is an absolute path' if "dev/null" in spelling else "outside the crate directory")
    # Rust whitespace is narrower than Python str.isspace(); NBSP starts shebang content.
    source.write_text('#!\u00a0[a] mod a { mod b { mod c {\n#[path = "../../../outside.rs"] mod pwn;')
    check("outside the crate directory")
    # NEL is Rust whitespace before `[`, while U+0005 is shebang content.
    source.write_text('#!\u0085[allow(dead_code)] #[path = "../../../outside.rs"] mod pwn;')
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text('#!\x05[a] mod a { mod b { mod c {\n#[path = "../../../outside.rs"] mod pwn;')
    check("outside the crate directory")
    # Weak keyword `union` is a valid macro name and must still open a macro frame.
    source.write_text('union!(mod a { mod b { mod c { #[path = "../../../outside.rs"] mod pwn; } } });\n')
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    # Any #[path] inside a macro token tree is fail-closed: expansion can hoist or compose bases.
    for spelling in (
        'mod a { mod b { mod c { #[macro_export] macro_rules! boom { () => { #[path = "../../../outside.rs"] mod pwn; }; } } } } boom!();\n',
        'mod a { mod b { mod c { #[macro_use] macro_rules! boom { () => { #[path = "../../../outside.rs"] mod pwn; }; } } } } boom!();\n',
        'macro_rules! up { ($($t:tt)*) => { #[path = ".."] mod up { $($t)* } }; } up! { up! { up! { #[path = "../outside.rs"] mod pwn; } } }\n',
        'macro_rules! up { ($($t:tt)*) => { #[path = "../generated"] mod up { $($t)* } }; } up! { up! { #[path = "../error_codes.rs"] mod pwn; } }\n',
        'macro_rules! m { () => {} } fn f() { m! { #[path = ".."] mod at_root { mod child; } } }\n',
        'unwrap_mod! { mod fake { #[path = ".."] mod at_root { #[path = "../outside.rs"] mod pwn; } } }\n',
        'nest! { #[path = ".."] mod up {} #[path = "../outside.rs"] mod pwn; }\n',
        'climb! { #[path = ".."] mod up {} #[path = "outside.rs"] mod pwn; }\n',
    ):
        source.write_text(spelling)
        check("inside a macro token tree")
    # A $ metavariable can synthesize #[path] or cfg_attr path inside macro_rules!.
    for spelling in (
        'macro_rules! m { ($a:meta) => { #[$a] mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! m { ($k:ident, $v:literal) => { #[$k = $v] mod pwn; }; } m!(path, "../../../outside.rs");\n',
        'macro_rules! m { ($a:meta) => { #$a mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! m { ($a:meta) => { #[cfg_attr(all(), $a)] mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! emit { ($($t:tt)*) => { $($t)* }; } emit!($(#[$a])* => pwn);\n',
    ):
        source.write_text(spelling)
        check("cannot be resolved by this guard")
    source.write_text(
        r'''macro_rules! forge { ($a:meta) => { #[cfg_attr(all(), cfg_attr(any(), a(r#r"\"")), $a, cfg_attr(any(), b("\"")))] fn f() {} }; } forge!(path = "/dev/null");
'''
    )
    check("attribute metavariable on line 1")
    # Structural macro synthesis and mod inside macro token trees are fail-closed.
    for spelling in (
        'macro_rules! forge { ($h:tt, $a:tt) => { $h $a mod pwn; }; } forge!(#, [path = "/dev/null"]);\n',
        'macro_rules! rep { ($($x:tt)*) => { $($x)#* mod pwn; }; }\n',
        'macro_rules! make { ($($t:tt)*) => { $($t)* }; } make!(forge, ($a:meta) => { #[$a] mod pwn; });\n',
    ):
        source.write_text(spelling)
        check("inside a macro token tree")
    # Zero-macro lexer desyncs must not hide paths or metavariables.
    source.write_text(
        r'''#[cfg_attr(all(), cfg_attr(any(), a(1e+_1r#r"\", ")))])")), path = "/dev/null")] mod pwn;
'''
    )
    check("cannot be resolved by this guard")
    source.write_text(
        r'''mod a { mod b { mod c { #[cfg_attr(any(), a(1e+_1r#r"\"))] fn x() {} } } } // " ))]
#[path = "../../../outside.rs"] mod pwn;
'''
    )
    check("outside the crate directory")
    source.write_text(valid)
    # Crate-root and non-src crate sources reached through #[path] must be scanned too.
    (repo / "crates/types/child.rs").write_text('#[path = "../../outside.rs"]\nmod pwn;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check(
        'crates/types/child.rs: #[path = "../../outside.rs"] resolves to outside.rs, '
        'outside the crate directory crates/types'
    )
    (repo / "crates/types/child.rs").unlink()
    (repo / "crates/types/child").mkdir()
    (repo / "crates/types/child/mod.rs").write_text('#[path = "../../../outside.rs"]\nmod pwn;\n')
    (repo / "crates/types/extra").mkdir()
    (repo / "crates/types/extra/child.rs").write_text('#[path = "../../../outside.rs"]\nmod pwn;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check(
        'crates/types/child/mod.rs: #[path = "../../../outside.rs"] resolves to outside.rs, '
        'outside the crate directory crates/types'
    )
    check(
        'crates/types/extra/child.rs: #[path = "../../../outside.rs"] resolves to outside.rs, '
        'outside the crate directory crates/types'
    )
    shutil.rmtree(repo / "crates/types/child")
    shutil.rmtree(repo / "crates/types/extra")
    (source.parent / "α.rs").write_text('#[path = "../../../outside.rs"]\nmod pwn;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check(
        'crates/types/src/α.rs: #[path = "../../../outside.rs"] resolves to outside.rs, '
        'outside the crate directory crates/types'
    )
    (source.parent / "α.rs").unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    mount.unlink()
    check("missing; rustfs-gateway-types mounts")
    mount.mkdir()
    check("is a real directory")
    mount.rmdir()
    mount.write_text("../../generated/dto")
    check("exists but is not a symlink")
    mount.unlink()
    mount.symlink_to("../../wrong/dto")
    check("expected generated/dto")
    mount.unlink()
    mount.symlink_to("../../generated/dto")
    for index in range(100):
        (source.parent / f"ordinary_{index}.rs").write_text("fn ordinary() {}\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    large = check()
    print(f"DTO scanner processes: {small} -> {large}")
    assert large <= small + 4, f"scanner process growth: {small} -> {large} for 100 irrelevant sources"
    for candidate in source.parent.rglob("*.rs"):
        candidate.unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check()  # An empty source census must still validate the mount, without waiting for stdin.
    mount.unlink()
    check("missing; rustfs-gateway-types mounts")
print("OK: DTO path and mount checks preserve diagnostics with bounded scanner growth")
