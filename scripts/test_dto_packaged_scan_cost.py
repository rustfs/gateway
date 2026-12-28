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
    source.write_text('#[path = "../generated/./ops/../lib.rs"]\nmod dto;\n')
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
    # `include!` crosses the same boundary; it resolves from the file's directory, not a module's.
    outside = 'crates/types/src/lib.rs: include!("../../../outside.rs") resolves to outside.rs'
    unreadable = "crates/types/src/lib.rs: include! on line 2 cannot be resolved by this guard"
    absolute = 'crates/types/src/lib.rs: include!("/tmp/outside.rs") is an absolute path'
    for spelling, diagnostic in (
        ('include!("../../../outside.rs");', outside),
        # Every spelling rustc accepts for the same literal is the same escape.
        ('include!(\n    "../../../outside.rs"\n);', outside),
        ('include! ("../../../outside.rs");', outside),
        ('include!\n("../../../outside.rs");', outside),
        ('include\n!("../../../outside.rs");', outside),
        ('include!["../../../outside.rs"];', outside),
        ('include!{"../../../outside.rs"}', outside),
        # Comments may stand between `include`, `!` and the delimiter; a block comment nests.
        ('include! // why\n("../../../outside.rs");', outside),
        ('include // why\n!("../../../outside.rs");', outside),
        ('include /* why */ !("../../../outside.rs");', outside),
        ('include /* a /* nested */ b */ ! /* c */ ("../../../outside.rs");', outside),
        # rustc reads five characters beyond ASCII as white space; so does the scanner.
        ('include\u200e!("../../../outside.rs");', outside),
        ('include!\u2028("../../../outside.rs");', outside),
        ('include\u0085!\u200f(\u2029"../../../outside.rs");', outside),
        ('include\x0b!\x0c("../../../outside.rs");', outside),
        # The name in a string takes nothing after it out of the scan.
        ('const NOTE: &str = "include // "; include!("../../../outside.rs");', outside),
        # An argument the scanner cannot resolve fails; it never passes unread.
        ('include!(\n    // why\n    "../../../outside.rs"\n);', unreadable),
        ('include!(r"../../../outside.rs");', unreadable),
        ('include!(r#"../../../outside.rs"#);', unreadable),
        ('include!("../../..\\u{2f}outside.rs");', unreadable),
        ('include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../outside.rs"));', unreadable),
        # rustc takes an absolute path as it stands.
        ('include!("/tmp/outside.rs");', absolute),
    ):
        source.write_text("mod inline {\n" + spelling + "\n}\n", encoding="utf-8")
        check(diagnostic)
    source.write_text('#[path = "/tmp/outside.rs"]\nmod dto;\n')
    check('crates/types/src/lib.rs: #[path = "/tmp/outside.rs"] is an absolute path')
    # An inline module mounted at an absolute directory takes everything in it out of the crate,
    # with or without a `#[path]` inside.
    source.write_text('#[path = "/tmp/outside"]\nmod inline {\n    mod inner;\n}\n')
    check('crates/types/src/lib.rs: #[path = "/tmp/outside"] is an absolute path')
    source.write_text('#[path = "/tmp/outside"]\nmod inline {\n    #[path = "inner.rs"]\n    mod inner;\n}\n')
    check('crates/types/src/lib.rs: #[path = "inner.rs"] stands in a module mounted at the absolute path /tmp/outside')
    # A `..` stepping back out of the mount lands beside its target in a checkout.
    left = "steps back out of the symlink crates/types/generated"
    source.write_text('include!("../generated/../table.rs");\n')
    check('crates/types/src/lib.rs: include!("../generated/../table.rs") ' + left)
    source.write_text('#[path = "../generated/../table.rs"]\nmod dto;\n')
    check('crates/types/src/lib.rs: #[path = "../generated/../table.rs"] ' + left)
    # The `#[path]` of an inline module is judged in its own right: a plain `mod` inside it has
    # no path of its own to be read.
    source.write_text('#[path = "../../../outside"]\nmod inline {\n    mod child;\n}\n')
    check('crates/types/src/lib.rs: #[path = "../../../outside"] resolves to outside, outside the crate directory crates/types')
    source.write_text('#[path = "../generated/.."]\nmod inline {\n    mod child;\n}\n')
    check('crates/types/src/lib.rs: #[path = "../generated/.."] ' + left)
    # An inline module may be mounted inside the crate, or at the crate directory itself.
    source.write_text(valid + '#[path = "nested"]\nmod inside {\n    mod child;\n}\n'
                      '#[path = ".."]\nmod at_root {\n    mod child;\n}\n')
    check()
    # A path that steps above the crate directory and comes back in by name exists only in a
    # checkout: a vendored copy names that directory after the package.
    above = "steps above the crate directory crates/types and comes back in by name"
    source.write_text('include!("../../types/src/table.rs");\n')
    check('crates/types/src/lib.rs: include!("../../types/src/table.rs") ' + above)
    source.write_text('#[path = "../../types/src/table.rs"]\nmod dto;\n')
    check('crates/types/src/lib.rs: #[path = "../../types/src/table.rs"] ' + above)
    source.write_text('#[path = "../../types/src"]\nmod inline {\n    mod child;\n}\n')
    check('crates/types/src/lib.rs: #[path = "../../types/src"] ' + above)
    # Not invocations: the name in prose, including at the end of a wrapped comment, a longer
    # macro name, a comparison, and the sibling macro this guard does not read.
    source.write_text(valid + '// `include!` reads a file; include! is a macro.\n'
                      '/// The table arrives through include!\n/// and is never written by hand.\n'
                      'my_include!("../../../outside.rs");\n'
                      'fn differs(include: bool, other: bool) -> bool { include != other }\n'
                      'const TEXT: &str = include_str!("../../../outside.txt");\n')
    check()
    # A crate-local include reaches the mount check through any spelling.
    for spelling in ('include!("../generated-root/table.rs");',
                     'include! [\n    "../generated-root/table.rs"\n];'):
        source.write_text(spelling + "\n")
        check("crates/types/generated-root: missing")
    source.write_text(valid)
    nested = repo / "crates/types/src/nested space/probe.rs"
    nested.parent.mkdir()
    nested.write_text('#[path = "../../../../outside.rs"]\nmod external;\n')
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    check('crates/types/src/nested space/probe.rs: #[path = "../../../../outside.rs"] resolves to outside.rs')
    nested.unlink()  # Preserve the existing unstaged-deletion handling.
    check()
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
