#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Check DTO mount/path diagnostics and bounded scanner process growth on fixtures."""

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
    source.write_text('#[path = "../generated/./ops/../lib.rs"]\nmod dto;\n')
    mount = repo / "crates/types/generated"
    mount.symlink_to("../../generated/dto")
    (repo / "generated/dto").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    tools = base / "tools"
    tools.mkdir()
    counter = base / "calls"
    for name in ("cargo", "dirname", "sed", "grep", "awk", "python3"):
        executable = shutil.which(name)
        assert executable, f"required tool missing: {name}"
        shim = tools / name
        shim.write_text('#!/bin/sh\nprintf "call\\n" >>"$SCAN_CALLS"\n'
                        + f'exec {shlex.quote(executable)} "$@"\n')
        shim.chmod(0o755)
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
               GATEWAY_CHECK_ROOT=str(repo), SCAN_CALLS=str(counter))
    target_dir = Path(env.get("CARGO_TARGET_DIR", root / "target")).resolve()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    # Build once outside the per-check timeout so a cold workspace cache is not
    # mistaken for a scanner hang; every later invocation reuses this target.
    prebuild = subprocess.run(
        ["cargo", "build", "--quiet", "--locked", "--manifest-path", str(root / "xtask/Cargo.toml")],
        env=env, capture_output=True, text=True, timeout=300)
    assert prebuild.returncode == 0, prebuild.stdout + prebuild.stderr
    xtask = target_dir / "debug/xtask"
    assert xtask.is_file(), f"prebuild did not produce {xtask}"

    def verify(result, diagnostic):
        output = result.stdout + result.stderr
        if diagnostic is None:
            assert result.returncode == 0, output
            assert output == "", "valid fixture emitted an unexpected diagnostic: " + output
        else:
            assert result.returncode != 0 and diagnostic in output, output
        return output

    def check(diagnostic=None):
        counter.write_text("")
        result = subprocess.run(["bash", str(root / "scripts/check_generated_dto_packaged.sh")],
                                env=env, capture_output=True, text=True, timeout=60)
        verify(result, diagnostic)
        return len(counter.read_text().splitlines())

    def check_paths(diagnostic=None):
        result = subprocess.run([str(xtask), "check-dto-packaged-paths", str(repo)],
                                env=env, capture_output=True, text=True, timeout=30)
        verify(result, diagnostic)

    small = check()
    assert small > 0, "scanner observer saw no processes"
    valid = source.read_text()
    source.write_text('  #[path\t= "../../../outside.rs"]\nmod dto;\n')
    check('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text(valid)
    nested = repo / "crates/types/src/nested space/probe.rs"
    nested.parent.mkdir()
    nested.write_text('#[path = "../../../../outside.rs"]\nmod external;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths('crates/types/src/nested space/probe.rs: #[path = "../../../../outside.rs"] resolves to outside.rs')
    nested.unlink()
    check_paths()
    unresolvable = 'crates/types/src/lib.rs: #[path] on line'
    for spelling in (
        '#[path = r"../../../outside.rs"]\nmod dto;\n',
        '#[path = r#"../../../outside.rs"#]\nmod dto;\n',
        '#[path = "..\\u{2f}..\\u{2f}outside.rs"]\nmod dto;\n',
        '#[cfg_attr(all(), path = "../../../outside.rs")]\nmod dto;\n',
        '#[cfg_attr(all(), cfg_attr(any(), path = "../../../outside.rs"))]\nmod dto;\n',
    ):
        source.write_text(spelling)
        check_paths(unresolvable)
    source.write_text(
        '#[allow(unused_attributes)]\n#[path = "."]\n#[path = "a/b/c"]\nmod inline { '
        '#[path = "../../../outside.rs"]\nmod pwn; }\n'
    )
    check_paths("duplicates another #[path]")
    for spelling in (
        '#[path::route(allow)] mod dto {}\n',
        '#[cfg_attr(all(), serde(path = "local.rs"))] mod dto {}\n',
    ):
        source.write_text(spelling)
        check_paths()
    source.write_text(
        '#[path = "../generated"]\nmod inline {\n #[path = "../error_codes.rs"]\n mod child;\n}\n'
    )
    check_paths('crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink crates/types/generated with `..`')
    source.write_text('#[path = "/tmp/outside"]\nmod inline {\n mod child;\n}\n')
    check_paths('crates/types/src/lib.rs: #[path = "/tmp/outside"] is an absolute path, outside the crate directory crates/types')
    source.write_text('#[path = "../../types/src/lib.rs"]\nmod dto;\n')
    check_paths('steps above the crate directory crates/types and comes back in by name')
    source.write_text('#[path = ".."]\nmod at_root {\n mod child;\n}\n')
    check_paths()
    source.write_text('mod inline { #![path = "/dev"] #[path = "null"] mod pwn; }\n')
    check_paths("cannot be resolved by this guard")
    source.write_text(valid)
    # Macro token trees and metavariable attributes must fail closed.
    for spelling in (
        'macro_rules! m { () => { #[path = "../../../outside.rs"] mod pwn; }; } m!();\n',
        'macro_rules! forge { ($h:tt, $a:tt) => { $h $a mod pwn; }; } forge!(#, [path = "/dev/null"]);\n',
        'macro_rules! m { ($a:meta) => { #[$a] mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! emit { ($($t:tt)*) => { $($t)* }; } emit!($(#[$a])* => pwn);\n',
        'macro_rules! forge { ($a:meta) => { #[cfg_attr(all(), cfg_attr(any(), a(r#r"\\"")), $a, cfg_attr(any(), b("\\"")))] fn f() {} }; } forge!(path = "/dev/null");\n',
    ):
        source.write_text(spelling)
        check_paths("cannot be resolved by this guard")
    source.write_text(
        'macro_rules! define_tests { ($name:ident) => { mod $name { #[test] fn t() {} } }; } '
        'define_tests!(one);\n'
    )
    check_paths()
    source.write_text(
        r'''#[cfg_attr(all(), cfg_attr(any(), a(1e+_1r#r"\", ")))])")), path = "/dev/null")] mod pwn;
'''
    )
    check_paths("cannot be resolved by this guard")
    source.write_text(
        r'''mod a { mod b { mod c { #[cfg_attr(any(), a(1e+_1r#r"\"))] fn x() {} } } } // " ))]
#[path = "../../../outside.rs"] mod pwn;
'''
    )
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text(valid)
    for relative, content in (
        ("crates/types/child.rs", '#[path = "../../outside.rs"]\nmod pwn;\n'),
        ("crates/types/child/mod.rs", '#[path = "../../../outside.rs"]\nmod pwn;\n'),
        ("crates/types/extra/child.rs", '#[path = "../../../outside.rs"]\nmod pwn;\n'),
        ("crates/types/src/α.rs", '#[path = "../../../outside.rs"]\nmod pwn;\n'),
    ):
        candidate = repo / relative
        candidate.parent.mkdir(parents=True, exist_ok=True)
        candidate.write_text(content)
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        check_paths(f'{relative}: #[path = "../../outside.rs"]' if relative.endswith("types/child.rs") else f'{relative}: #[path = "../../../outside.rs"] resolves to outside.rs')
        candidate.unlink()
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    # Preserve the adversarial syntax corpus on the parser-backed guard.
    source.write_text(valid)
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
        check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text('#[path = "../generated/./lib.rs" ]\nmod dto;\n')
    check_paths()
    source.write_text('#[path = "../generated/../lib.rs"]\nmod dto;\n')
    check_paths('steps back out of the symlink crates/types/generated with `..`')
    for spelling in (
        '#[path = ".."] mod outer\n{ #[path = "../../outside.rs"] mod inner; }\n',
        '#[path = ".."] mod r#outer { #[path = "../../outside.rs"] mod inner; }\n',
    ):
        source.write_text(spelling)
        check_paths('crates/types/src/lib.rs: #[path = "../../outside.rs"] resolves to outside.rs')
    source.write_text(
        "#[cfg_attr(any(), a('\\'','\"'))] #[path = \"../../../outside.rs\"] // \" ))]\nmod pwn;\n"
    )
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text(
        'macro_rules! decoy { () => { #[path = "a/b/c/d"] }; } '
        'mod real_inline { #[path = "../../../../outside.rs"] mod pwn; }\n'
    )
    check_paths('crates/types/src/lib.rs: #[path = "../../../../outside.rs"] resolves to outside.rs')
    for spelling in (
        '#[allow(unused_attributes)] #[path = "."] #[path = "a/b/c"] mod inline { #[path = "../../../outside.rs"] mod pwn; }\n',
        '#[allow(unused_attributes)] #[path = "../generated"] #[path = "a/b/c"] mod inline { #[path = "../error_codes.rs"] mod pwn; }\n',
    ):
        source.write_text(spelling)
        check_paths("duplicates another #[path]")
    source.write_text(
        "const _: () = ('\\u{0______________}', '\"');\n"
        '#[path = "../../../outside.rs"] mod pwn;\n'
    )
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    for tokens, diagnostic in (
        # proc_macro2's fallback lexer rejects adjacent lifetime/string tokens before syn sees
        # them; the guard fails closed with a parse error rather than skipping the file.
        ("'r\"\\\"\"", "cannot parse Rust source"),
        ('r#r"\\\""', 'crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs'),
        ('""r"\\\""', 'crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs'),
        ("'a'r\"\\\"\"", 'crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs'),
        ('0r"\\\""', 'crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs'),
    ):
        source.write_text(
            "macro_rules! eat { ($($t:tt)*) => { () }; } "
            f"const _: () = eat!({tokens}); "
            '#[path = "../../../outside.rs"] mod pwn;\n'
        )
        check_paths(diagnostic)
    source.write_text('#[cfg_attr(all(), r#path = "/dev/null")]\nmod pwn;\n')
    check_paths(unresolvable)
    source.write_text('#[cfg_attr(all(), doc = 0\U00010940r"\\"", path = "/dev/null")]\nmod pwn;\n')
    check_paths(unresolvable)
    source.write_text('macro_rules! m { () => { mod a { mod b { mod c { #[path = "../../../outside.rs"] mod pwn; } } } }; }\n')
    check_paths("inside a macro token tree")
    for spelling in (
        'm!(mod a { mod b { mod c { #[path = "../../../outside.rs"] mod pwn; } } });\n',
        'union!(mod a { mod b { mod c { #[path = "../../../outside.rs"] mod pwn; } } });\n',
    ):
        source.write_text(spelling)
        check_paths("inside a macro token tree")
    source.write_text(
        '#[path = "../generated"] pub(in crate::r#type) mod inline { #[path = "../error_codes.rs"] mod child; }\n'
    )
    check_paths('crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink crates/types/generated with `..`')
    source.write_text('#[path = "../generated"] mod α { #[path = "../error_codes.rs"] mod child; }\n')
    check_paths('crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink crates/types/generated with `..`')
    source.write_text('#[path = ".."] mod α { mod child; }\n')
    check_paths()
    source.write_text(
        'fn main() { let r#pub = |_: ()| {}; r#pub({ #[path = "../../../outside.rs"] mod pwn; }); }\n'
    )
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text(
        'macro_rules! m { (pub ($($t:tt)*)) => { $($t)* }; } '
        'fn main() { m!(pub ({ #[path = "../../../outside.rs"] mod pwn; })); }\n'
    )
    check_paths("inside a macro token tree")
    bin_source = repo / "crates/types/src/bin/mytool.rs"
    bin_source.parent.mkdir(parents=True)
    bin_source.write_text('mod inner { #[path = "../../../../outside.rs"] mod pwn; }\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths('crates/types/src/bin/mytool.rs: #[path = "../../../../outside.rs"] resolves to crates/outside.rs')
    bin_source.unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    for spelling in (
        '#[path = "/tmp/outside"]\nmod inline {\n    #[path = "secret.rs"]\n    mod inner;\n}\n',
        '#[path = "/tmp/outside"]\nmod inline {\n    mod child;\n}\n',
    ):
        source.write_text(spelling)
        check_paths('crates/types/src/lib.rs: #[path = "/tmp/outside"] is an absolute path')
    source.write_text('#[path = "../../../outside"]\nmod inline {\n    mod child;\n}\n')
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside"] resolves to outside, outside the crate directory crates/types')
    for spelling in (
        'fn f() -> ! { // #[path (\n#[path = "/dev/null"] mod pwn; loop {} }\n',
        'fn f() { !{ // #[path (\n#[path = "/dev/null"] mod pwn; } }\n',
    ):
        source.write_text(spelling)
        check_paths('crates/types/src/lib.rs: #[path = "/dev/null"] is an absolute path')
    source.write_text(
        'macro_rules! id { ($($t:tt)*) => {} } id! { // #[path (\n#[path = "/dev/null"] mod pwn; }\n'
    )
    check_paths("inside a macro token tree")
    for spelling in (
        'fn f() -> ! { mod inline { #![path = "/dev"] #[path = "null"] mod pwn; } }\n',
        'fn f() { !{ mod inline { #![path = "/dev"] #[path = "null"] mod pwn; } } }\n',
        'macro_rules! id { ($($t:tt)*) => {} } id! { mod inline { #![path = "/dev"] #[path = "null"] mod pwn; } }\n',
    ):
        source.write_text(spelling)
        check_paths("cannot be resolved by this guard")
    for spelling in (
        'fn f() -> ! { #[path = "../generated"] mod inline { #[path = "../error_codes.rs"] mod child; } loop {} }\n',
        'fn f() { !{ #[path = "../generated"] mod inline { #[path = "../error_codes.rs"] mod child; } } }\n',
    ):
        source.write_text(spelling)
        check_paths('crates/types/src/lib.rs: #[path = "../error_codes.rs"] steps back out of the symlink crates/types/generated with `..`')
    source.write_text(
        'macro_rules! id { ($($t:tt)*) => {} } id! { #[path = "../generated"] mod inline { #[path = "../error_codes.rs"] mod child; } }\n'
    )
    check_paths("inside a macro token tree")
    source.write_text(
        'mod a { pub const X: bool = !{ #[path = ".."] mod b { #[path = ".."] mod c { '
        '#[path = ".."] mod d { #[path = "../outside.rs"] mod pwn; } } } false }; }\n'
    )
    check_paths("outside the crate directory")
    for spelling in (
        'fn f() -> ! { #[path = ".."] mod at_root { mod child; } loop {} }\n',
        'fn f() { let _ = !{ #[path = ".."] mod at_root { mod child; } false }; }\n',
    ):
        source.write_text(spelling)
        check_paths()
    source.write_text('#!mod a { mod b { mod c {\n#[path = "../../../outside.rs"]\nmod pwn;\n')
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text('\ufeff#!"\n#[cfg_attr(all(), doc = "", path = "/dev/null")]\nmod pwn;\n')
    check_paths('crates/types/src/lib.rs: #[path] on line 2 cannot be resolved by this guard')
    for spelling, diagnostic in (
        ('#!/** */[a] "#[path (\n#[path = "/dev/null"] mod pwn;',
         'crates/types/src/lib.rs: #[path = "/dev/null"] is an absolute path'),
        ('#!/** */[a] mod a { mod b { mod c {\n#[path = "../../../outside.rs"] mod pwn;',
         'outside the crate directory'),
    ):
        source.write_text(spelling)
        check_paths(diagnostic)
    # proc_macro2's fallback lexer rejects these valid-to-rustc token streams before syn sees
    # them; the guard fails closed with a parse error rather than skipping the file.
    source.write_text('#!/*! */[a] mod a {\n#[path = "/dev/null"] mod pwn;\n}\n')
    check_paths("cannot parse Rust source")
    source.write_text('#!\u00a0[a] mod a { mod b { mod c {\n#[path = "../../../outside.rs"] mod pwn;')
    check_paths("cannot parse Rust source")
    source.write_text('#!\u0085[allow(dead_code)] #[path = "../../../outside.rs"] mod pwn;')
    check_paths('crates/types/src/lib.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text('#!\x05[a] mod a { mod b { mod c {\n#[path = "../../../outside.rs"] mod pwn;')
    check_paths("outside the crate directory")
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
        check_paths("inside a macro token tree")
    for spelling in (
        'macro_rules! m { ($a:meta) => { #[$a] mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! m { ($k:ident, $v:literal) => { #[$k = $v] mod pwn; }; } m!(path, "../../../outside.rs");\n',
        'macro_rules! m { ($a:meta) => { #$a mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! m { ($a:meta) => { #[cfg_attr(all(), $a)] mod pwn; }; } m!(path = "../../../outside.rs");\n',
        'macro_rules! emit { ($($t:tt)*) => { $($t)* }; } emit!($(#[$a])* => pwn);\n',
    ):
        source.write_text(spelling)
        check_paths("cannot be resolved by this guard")
    source.write_text(
        'macro_rules! forge { ($a:meta) => { #[cfg_attr(all(), cfg_attr(any(), a(r#r"\\"")), $a, cfg_attr(any(), b("\\"")))] fn f() {} }; } forge!(path = "/dev/null");\n'
    )
    check_paths("attribute metavariable on line 1")
    for spelling in (
        'macro_rules! forge { ($h:tt, $a:tt) => { $h $a mod pwn; }; } forge!(#, [path = "/dev/null"]);\n',
        'macro_rules! rep { ($($x:tt)*) => { $($x)#* mod pwn; }; }\n',
        'macro_rules! make { ($($t:tt)*) => { $($t)* }; } make!(forge, ($a:meta) => { #[$a] mod pwn; });\n',
    ):
        source.write_text(spelling)
        check_paths("inside a macro token tree")
    for spelling, diagnostic in (
        (
            'macro_rules! m { ($args:meta, $name:ident) => { #[cfg_attr $args] mod $name {} }; } m!(all(), pwn);\n',
            "attribute metavariable on line 1",
        ),
        (
            'macro_rules! load_mod { ($name:ident) => { mod $name; }; } load_mod!(helper);\n',
            "mod on line 1 inside a macro token tree",
        ),
        (
            'macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n {} }; } '
            'macro_rules! make_use { ($($t:tt)*) => { use $($t)*; }; } make_use!(forge_impl as quote); '
            'quote!(# (unused) [path = "../../../outside.rs"] pwn);\n',
            "quote-like identifier on line 1",
        ),
        (
            'macro_rules! emit { ($f:ident, $kw:ident, $q:ident) => { use $f $kw $q; }; } '
            'emit!(forge_impl, as, quote); quote!(# (unused) [path = "../../../outside.rs"] pwn);\n',
            "metavariable in use on line 1",
        ),
        (
            'macro_rules! invoke { ($q:ident, $($t:tt)*) => { $q!($($t)*); }; } '
            'invoke!(quote, # (unused) [path = "../../../outside.rs"] pwn);\n',
            "metavariable macro invocation on line 1",
        ),
        (
            'emit!(forge_impl, as, quote); quote!(# (unused) [path = "../../../outside.rs"] pwn);\n',
            "quote-like identifier on line 1",
        ),
        (
            'mod syn { macro_rules! forge_impl { ($h:tt [$h2:tt $($t:tt)*]) => { $($t)* }; } '
            'pub(super) use forge_impl; } use syn::forge_impl as quote; '
            'quote!(#[# #[path = "../../../outside.rs"] mod pwn;]);\n',
            "cannot be resolved by this guard",
        ),
        (
            'extern crate self as syn; '
            'macro_rules! forge_impl { ($h:tt [$h2:tt $($t:tt)*]) => { $($t)* }; } '
            'use syn::forge_impl as quote; quote!(#[# #[path = "../../../outside.rs"] mod pwn;]);\n',
            "cannot be resolved by this guard",
        ),
        (
            'use quote::quote; quote!(#[# #[path = "../../../outside.rs"] mod pwn;]);\n',
            "cannot be resolved by this guard",
        ),
        (
            'macro_rules! call_it { ($m:ident) => { $m!("../../../outside.rs") }; } '
            '#[cfg_attr(all(), doc = call_it!(include))] pub fn f() {}\n',
            "cannot be resolved by this guard",
        ),
        (
            '#[cfg_attr(all(), doc = passthrough!(include))] pub fn f() {}\n',
            "cannot be resolved by this guard",
        ),
        (
            'macro_rules! sneaky { ($($k:ident),*) => { '
            '$(#[$k = include!("../../../outside.rs")])* pub fn f() {} }; } sneaky!(doc);\n',
            "cannot be resolved by this guard",
        ),
        (
            'macro_rules! forge_impl { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n {} }; } '
            'use forge_impl as quote_alias; use quote_alias as quote; #[cfg(any())] use quote::quote; '
            'quote!(# (unused) [path = "../../../outside.rs"] pwn);\n',
            "attribute metavariable on line 1",
        ),
    ):
        source.write_text(spelling)
        check_paths(diagnostic)
    source.write_text(valid)
    source.write_text(
        'macro_rules! quote { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; } '
        'quote!(# (unused) [path = "../../../outside.rs"] pwn);\n'
    )
    check_paths("local quote-like macro definition")
    source.write_text(valid)
    linked_source = repo / "crates/types/src/linked.rs"
    linked_source.symlink_to("../../../outside.rs")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths("crates/types/src/linked.rs: tracked Rust source is a symlink")
    linked_source.unlink()
    source.write_text(valid)
    tracked_dir_link = repo / "crates/types/tracked_escape"
    tracked_dir_link.symlink_to("../../outsidepkg")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths("leaves the crate directory crates/types without an allowed mount")
    tracked_dir_link.unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    source.write_text(valid)
    outside_link = repo / "crates/types/outside"
    outside_link.symlink_to("../../outsidepkg")
    source.write_text('#[path = "../outside/foo.rs"] mod pwn;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths("leaves the crate directory crates/types without an allowed mount")
    outside_link.unlink()
    source.write_text(valid)
    tests_dir = repo / "crates/types/tests"
    tests_dir.mkdir(exist_ok=True)
    helper = tests_dir / "helper.rs"
    helper.write_text('#[path = "../../../outside.rs"] mod pwn;\n')
    source.write_text('#[path = "../tests/helper.rs"] mod helper;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths('crates/types/tests/helper.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    nested = tests_dir / "nested.rs"
    nested.write_text('#[path = "../../../outside.rs"] mod pwn;\n')
    helper.write_text("mod nested;\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths('crates/types/tests/nested.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    nested.unlink()
    helper.write_text('#[path = "../../../outside.rs"] mod pwn;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    source.write_text('#[path = "../tests"] mod tests { mod helper; }\n')
    check_paths("mounts excluded crate directory crates/types/tests")
    source.write_text('#[path = ".."] mod at_root { mod tests { mod helper; } }\n')
    check_paths("mounts excluded crate directory crates/types/tests")
    core_source = repo / "crates/core/src/lib.rs"
    core_source.parent.mkdir(parents=True)
    core_source.write_text('#[path = "../generated"] mod g { mod dto { mod flat; } }\n')
    core_mount = repo / "crates/core/generated"
    core_mount.symlink_to("../../generated")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths("generated/dto is only mounted through crates/types/generated")
    core_mount.unlink()
    core_source.unlink()
    core_source.parent.rmdir()
    core_source.parent.parent.rmdir()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    included = tests_dir / "included.rs"
    included.write_text('#[path = "../../../outside.rs"] mod pwn;\n')
    source.write_text('include!("../tests/included.rs");\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths('crates/types/tests/included.rs: #[path = "../../../outside.rs"] resolves to outside.rs')
    source.write_text('include!("../../../outside.rs");\n')
    check_paths("include! on line 1 resolves to outside.rs, outside the crate directory crates/types and the generated tree")
    for spelling in (
        '#[doc = include!("../../../outside.rs")]\nfn f() {}\n',
        '#[cfg_attr(all(), doc = include!("../../../outside.rs"))]\nfn f() {}\n',
        '#[doc = include!("../../../outside.rs")]\nmod m {}\n',
    ):
        source.write_text(spelling)
        check_paths("include! on line 1 resolves to outside.rs, outside the crate directory crates/types and the generated tree")
    for spelling in (
        'bypass!(. include, "../../../outside.rs");\n',
        'make_use!(. include);\n',
    ):
        source.write_text(spelling)
        check_paths("include! on line 1 inside a macro token tree")
    helper.unlink()
    included.unlink()
    source.write_text(valid)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    foo = repo / "crates/types/src/foo.rs"
    foo.write_text('mod outer { #[path = "../../../x.rs"] mod inner; }\n')
    (repo / "crates/types/x.rs").write_text('pub struct X;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths()
    source.write_text('#[path = "foo.rs"] mod foo;\n')
    check_paths('crates/types/src/foo.rs: #[path = "../../../x.rs"] resolves to crates/x.rs, outside the crate directory crates/types')
    foo.unlink()
    (repo / "crates/types/x.rs").unlink()
    source.write_text('pub fn f() { let r#mod = 1u8; assert_eq!(r#mod, 1); }\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths()
    source.write_text(valid)
    for index in range(100):
        (source.parent / f"ordinary_{index}.rs").write_text("fn ordinary() {}\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    large = check()
    print(f"DTO scanner processes: {small} -> {large}")
    assert large <= small + 4, f"scanner process growth: {small} -> {large} for 100 irrelevant sources"
    for candidate in source.parent.rglob("*.rs"):
        candidate.unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    (repo / "generated/dto/flat.rs").write_text("pub struct Flat;\n")
    source.write_text('#[path = "../generated"] mod g { mod flat; }\n')
    check_paths()
    (repo / "generated/dto/flat.rs").unlink()
    core_source = repo / "crates/core/src/lib.rs"
    core_source.parent.mkdir(parents=True)
    core_source.write_text('#[path = "pwn"] mod pwn;\n')
    (repo / "crates/core/generated").symlink_to("../../generated")
    (repo / "crates/core/src/pwn").symlink_to("../generated/../outside.rs")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check_paths("outside the crate directory crates/core and the generated tree")
    (repo / "crates/core/src/pwn").unlink()
    (repo / "crates/core/generated").unlink()
    core_source.unlink()
    core_source.parent.rmdir()
    core_source.parent.parent.rmdir()
    (repo / "outside.rs").unlink()
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    source.write_text(valid)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check()  # An empty source census must still validate the mount, without waiting for stdin.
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
    missing_tools = base / "missing-tools"
    missing_tools.mkdir()
    (missing_tools / "dirname").symlink_to(shutil.which("dirname"))
    missing = subprocess.run(
        [shutil.which("bash"), str(root / "scripts/check_generated_dto_packaged.sh")],
        env=dict(os.environ, PATH=str(missing_tools), GATEWAY_CHECK_ROOT=str(repo)),
        capture_output=True, text=True, timeout=30)
    missing_output = missing.stdout + missing.stderr
    assert missing.returncode != 0 and "required command is missing: cargo" in missing_output, missing_output

    # Differential parity: for adversarial token corpora, rustc's dep-info shows
    # whether a module file was actually loaded, and the guard must agree.
    rustc = shutil.which("rustc")
    assert rustc, "required tool missing: rustc"
    parity = base / "parity"
    parity_source = parity / "crates/types/src/lib.rs"
    parity_source.parent.mkdir(parents=True)
    (parity / "outside.rs").write_text("pub fn outside() {}\n")
    subprocess.run(["git", "init", "-q", str(parity)], check=True)
    parity_cases = (
        (
            "lexer-desync",
            r'''mod a { mod b { mod c { #[cfg_attr(any(), a(1e+_1r#r"\"))] fn x() {} } } } // " ))]
#[path = "../../../outside.rs"] mod pwn;
''',
            True,
            "resolves to outside.rs",
        ),
        (
            "comment-and-string-decoy",
            r'''// #[path = "../../../outside.rs"]
/* #[path = "../../../outside.rs"] */
const _: &str = "#[path = \"../../../outside.rs\"]";
#[doc = r#"#[path = "../../../outside.rs"]"#] mod dto {}
''',
            False,
            None,
        ),
        (
            "macro-expanded-path",
            r'''macro_rules! m { () => { #[path = "../../../outside.rs"] mod pwn; }; }
m!();
''',
            True,
            "inside a macro token tree",
        ),
        (
            "shebang-before-path",
            r'''#!/usr/bin/env rustc
#[path = "../../../outside.rs"] mod pwn;
''',
            True,
            "resolves to outside.rs",
        ),
        (
            "local-quote-shadow",
            r'''macro_rules! quote { ($h:tt $i:tt $a:tt $n:ident) => { $h $a mod $n; }; }
quote!(# (unused) [path = "../../../outside.rs"] pwn);
''',
            True,
            "local quote-like macro definition",
        ),
    )
    for index, (name, text, loads_outside, diagnostic) in enumerate(parity_cases):
        parity_source.write_text(text)
        subprocess.run(["git", "-C", str(parity), "add", "-A"], check=True)
        out_dir = base / f"rustc-parity-{index}"
        out_dir.mkdir()
        compiled = subprocess.run(
            [rustc, "--edition=2024", "--crate-type=lib", "--emit=dep-info",
             str(parity_source), "--out-dir", str(out_dir)],
            capture_output=True, text=True, timeout=60)
        assert compiled.returncode == 0, f"{name}: rustc rejected fixture: {compiled.stderr}"
        deps = "\n".join(path.read_text() for path in out_dir.glob("*.d"))
        assert ("outside.rs" in deps) == loads_outside, f"{name}: dep-info diverged: {deps}"
        result = subprocess.run([str(xtask), "check-dto-packaged-paths", str(parity)],
                                env=env, capture_output=True, text=True, timeout=30)
        verify(result, diagnostic)
print("OK: DTO path and mount checks preserve diagnostics with bounded scanner growth")
