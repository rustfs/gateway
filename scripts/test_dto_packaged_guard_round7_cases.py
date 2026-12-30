#!/usr/bin/env python3
# Copyright 2026 RustFS Team
# SPDX-License-Identifier: Apache-2.0
"""Round-7 regression fixtures for the DTO package-boundary guard.

Covers the fifth adversarial review round: template root aliases and proc-macro exports,
extra/support template scan inputs, crate-root module directories, cfg(test) macro_export
polarity, rustc-faithful macro fragment rule selection, large repetitions/fragments, grouped
use aliases, dotted TOML profile keys, and integration test support boundary checks.
"""

import os
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent.parent
workspace_manifest = root / "xtask/Cargo.toml"
target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target")).resolve()
build_env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
subprocess.run(
    ["cargo", "build", "--quiet", "--locked", "--manifest-path", str(workspace_manifest)],
    env=build_env,
    cwd=root,
    check=True,
)
xtask = target_dir / "debug/xtask"
assert xtask.is_file(), f"prebuild did not produce {xtask}"
def run_guard(command, repo, *extra):
    return subprocess.run(
        [str(xtask), command, str(repo), *extra],
        env=build_env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def write_repo(repo: Path, consumer_lib: str, extra=None, third_crate=None, third_name="fixture-helper", proc_lib=None):
    (repo / "crates/proc/src").mkdir(parents=True)
    (repo / "crates/consumer/src").mkdir(parents=True)
    (repo / "crates/types/src").mkdir(parents=True)
    (repo / "generated/dto").mkdir(parents=True)
    (repo / "outside.txt").write_text("hello data\n")
    (repo / "outside.rs").write_text("pub fn outside() {}\n")
    (repo / "generated/contract.rs").write_text("pub fn contract() {}\n")
    (repo / "generated/dto/flat.rs").write_text("pub struct Flat;\n")
    (repo / "crates/types/generated").symlink_to("../../generated/dto")
    (repo / "crates/types/Cargo.toml").write_text(
        '[package]\nname = "rustfs-gateway-types"\nversion = "0.1.0"\nedition = "2024"\n'
        "publish = false\ndescription = \"DTO guard fixture\"\nlicense = \"Apache-2.0\"\n"
    )
    (repo / "crates/types/src/lib.rs").write_text('#[path = "../generated/flat.rs"]\nmod flat;\npub use flat::Flat;\n')
    members = '["crates/proc", "crates/consumer", "crates/types"]'
    deps = '[dependencies]\nfixture-proc = { path = "../proc" }\n'
    if third_crate:
        (repo / "crates/helper/src").mkdir(parents=True)
        (repo / "crates/helper/Cargo.toml").write_text(
            f'[package]\nname = "{third_name}"\nversion = "0.1.0"\nedition = "2021"\n'
        )
        (repo / "crates/helper/src/lib.rs").write_text(third_crate)
        members = '["crates/proc", "crates/consumer", "crates/types", "crates/helper"]'
        deps += f'{third_name} = {{ path = "../helper" }}\n'
    (repo / "Cargo.toml").write_text(f'[workspace]\nmembers = {members}\nresolver = "2"\n')
    (repo / "crates/proc/Cargo.toml").write_text(
        '[package]\nname = "fixture-proc"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\n'
    )
    (repo / "crates/consumer/Cargo.toml").write_text(
        '[package]\nname = "fixture-consumer"\nversion = "0.1.0"\nedition = "2021"\n' + deps
    )
    (repo / "crates/consumer/src/lib.rs").write_text(consumer_lib)
    (repo / "crates/proc/src/lib.rs").write_text(
        proc_lib
        or (
            "use proc_macro::TokenStream;\n#[proc_macro]\npub fn inject(_input: TokenStream) -> TokenStream {\n"
            '    r#"const _: () = ();"#.parse().expect("valid proc macro tokens")\n}\n'
        )
    )
    if extra:
        for relative, content in extra.items():
            path = repo / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    return repo


def build_repo(repo: Path, base: Path, extra_args=None, test_build=False):
    target = base / "proc-target"
    command = ["cargo", "test" if test_build else "build", "--offline"]
    if test_build:
        command.append("--no-run")
    command += ["--manifest-path", str(repo / "Cargo.toml"), "--target-dir", str(target), *(extra_args or [])]
    result = subprocess.run(command, env=build_env, cwd=root, capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stdout + result.stderr
    args = extra_args or []
    profile = "debug"
    if "--profile" in args:
        profile = args[args.index("--profile") + 1]
    return target / profile / "deps"


def check_case(name, consumer_lib, expected, extra=None, third_crate=None, third_name="fixture-helper",
               build_args=None, test_build=False, packaged=True, depinfo=True, proc_lib=None):
    with tempfile.TemporaryDirectory(prefix="gateway-dto-r6-") as directory:
        base = Path(directory)
        repo = write_repo(base / "repo", consumer_lib, extra, third_crate, third_name, proc_lib)
        deps = build_repo(repo, base, build_args, test_build)
        commands = []
        if packaged:
            commands.append(("check-dto-packaged-paths", ()))
        if depinfo:
            commands.append(("check-dto-build-depinfo", (deps,)))
        for command, args in commands:
            result = run_guard(command, repo, *args)
            output = result.stdout + result.stderr
            if expected is None:
                assert result.returncode == 0, f"{name}: {command} failed\n{output}"
            else:
                assert result.returncode != 0, f"{name}: {command} should fail\n{output}"
                assert expected in output, f"{name}: missing {expected!r}\n{output}"


STRINGIFY_HELPER = '''
#[macro_export]
macro_rules! stringify {
    ($h:tt $name:ident @ ($p:meta) $k:ident $v:literal $($t:tt)*) => {
        $h [ $name ($p, $k = $v) ] $($t)*
    };
}
pub fn helper() {}
'''

PROC_PARSE_QUOTE = '''use proc_macro::TokenStream;
#[proc_macro]
pub fn parse_quote(_input: TokenStream) -> TokenStream {
    r#"#[path = "../../../outside.rs"] mod pwn;"#.parse().expect("valid proc macro tokens")
}
'''

TOKEN_SPLIT = "token-split attribute marker inside a macro_rules! body or macro invocation is not supported"

# Template root aliases and proc-macro exports fail closed.
check_case(
    "proc macro parse_quote behind syn alias",
    'use fixture_proc as syn;\n'
    'syn::parse_quote!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n',
    TOKEN_SPLIT,
    proc_lib=PROC_PARSE_QUOTE,
    depinfo=False,
)
check_case(
    "extra source macro_use stringify shadow",
    "pub fn lib() {}\n",
    TOKEN_SPLIT,
    extra={
        "crates/consumer/tests/sneaky.rs": (
            "#[macro_use]\nextern crate fixture_helper;\n"
            'stringify!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n'
        ),
        "crates/helper/src/macros.inc": STRINGIFY_HELPER,
    },
    third_crate='include!("macros.inc");\n',
    test_build=True,
    depinfo=False,
)
check_case(
    "fuzz support stringify shadow",
    "pub fn lib() {}\n",
    TOKEN_SPLIT,
    extra={
        "crates/consumer/tests/sneaky.rs": (
            '#[path = "../../../fuzz/support/helper.rs"]\nmod helper;\n'
            'stringify!(# cfg_attr @ (all()) path "../../../outside.rs" mod pwn;);\n'
        ),
        "fuzz/support/helper.rs": STRINGIFY_HELPER,
    },
    test_build=True,
    depinfo=False,
)

# Crate-root module directories cover tests, examples, bins, and build scripts.
check_case(
    "integration test macro_use escapes",
    "pub fn lib() {}\n",
    "outside crate directory crates/consumer",
    extra={
        "crates/consumer/tests/foo.rs": '#[macro_use]\nmod common;\ninclude!("../../../outside.rs");\n',
        "crates/consumer/tests/common/mod.rs": "macro_rules! helper_macro { () => {}; }\n",
    },
    test_build=True,
)
check_case(
    "integration test mod resolution",
    "pub fn lib() {}\n",
    None,
    extra={
        "crates/consumer/tests/foo.rs": (
            "#[macro_use]\nmod sub;\npub const D: &str = include_str!(\"../../../outside.txt\");\n"
        ),
        "crates/consumer/tests/sub.rs": "macro_rules! helper_macro { () => {}; }\n",
        "outside.txt": "data\n",
    },
    test_build=True,
)
check_case(
    "bin root mod resolution",
    "pub fn lib() {}\n",
    None,
    extra={
        "crates/consumer/src/bin/tool.rs": "mod helper;\npub fn main() { let _ = helper::VALUE; }\n",
        "crates/consumer/src/bin/helper.rs": "pub const VALUE: i32 = 1;\nfn main() {}\n",
    },
)

# Rustc-faithful macro fragment rule selection.
for name, source in [
    (
        "literal true",
        'macro_rules! pick { ($l:literal) => { include_str!("../../../outside.txt") }; '
        '($($t:tt)*) => { include_str!("../data.txt") }; }\npub const D: &str = pick!(true);\n',
    ),
    (
        "ident underscore",
        'macro_rules! pick { ($i:ident) => { include_str!("../data.txt") }; '
        '($($t:tt)*) => { include_str!("../../../outside.txt") }; }\npub const D: &str = pick!(_);\n',
    ),
    (
        "lifetime bare ident",
        'macro_rules! pick { ($l:lifetime) => { include_str!("../data.txt") }; '
        '($($t:tt)*) => { include_str!("../../../outside.txt") }; }\npub const D: &str = pick!(foo);\n',
    ),
    (
        "expr underscore",
        'macro_rules! pick { ($x:expr) => { include_str!("../data.txt") }; '
        '($($t:tt)*) => { include_str!("../../../outside.txt") }; }\npub const D: &str = pick!(_);\n',
    ),
    (
        "stmt let no semicolon",
        'macro_rules! pick { ($x:stmt) => { include_str!("../../../outside.txt") }; '
        '($($t:tt)*) => { include_str!("../data.txt") }; }\npub const D: &str = pick!(let x = 1);\n',
    ),
    (
        "stmt let with semicolon",
        'macro_rules! pick { ($x:stmt) => { include_str!("../data.txt") }; '
        '($($t:tt)*) => { include_str!("../../../outside.txt") }; }\npub const D: &str = pick!(let x = 1;);\n',
    ),
    (
        "empty vis",
        'macro_rules! pick { ($x:vis) => { include_str!("../data.txt") }; '
        '($($t:tt)*) => { include_str!("../../../outside.txt") }; }\npub const D: &str = pick!();\n',
    ),
]:
    check_case(name, source, None, extra={"outside.txt": "o\n", "data.txt": "d\n"})

items = " ".join(f"pub const C{index}: i32 = {index};" for index in range(40))
check_case(
    "tt repetition 70 tokens",
    'macro_rules! wrap { ($($t:tt)*) => { $($t)* }; }\n'
    f'wrap!({items} pub const D: &str = include_str!("../../../outside.txt"););\n',
    None,
    extra={"outside.txt": "o\n"},
)
chain = " && ".join(["true"] * 280)
check_case(
    "large flat expr fragment",
    'macro_rules! wrap { ($e:expr) => { $e }; }\n'
    f'pub const D: bool = wrap!({chain} && include_str!("../../../outside.txt").is_empty());\n',
    None,
    extra={"outside.txt": "o\n"},
)

# Grouped use aliases resolve local macros; cfg(test) macro_export stays polarity-aware.
check_case(
    "grouped use alias outside data",
    "mod m {\n"
    "    macro_rules! load { ($p:literal) => { include_str!($p) }; }\n"
    "    pub(crate) use load;\n"
    "}\n"
    'use m::{load as l};\npub const D: &str = l!("../../../data.txt");\n',
    None,
    extra={"data.txt": "d\n"},
)
check_case(
    "cfg test macro_export include polarity",
    'mod helper;\ninclude!("../../../generated/contract.rs");\n',
    None,
    extra={
        "crates/consumer/src/helper.rs": (
            "#[cfg(test)]\n#[macro_export]\nmacro_rules! include { ($($t:tt)*) => {}; }\n"
        ),
        "generated/contract.rs": "pub fn contract() {}\n",
    },
)

# Dotted TOML profile keys and test-support boundary audits.
check_case(
    "dotted profile inherits",
    '#[cfg(not(debug_assertions))] pub const D: &str = include_str!("../../../data.txt");\n',
    None,
    extra={
        "Cargo.toml": (
            "profile.custom.inherits = 'release'\n"
            '[workspace]\nmembers = ["crates/proc", "crates/consumer", "crates/types"]\n'
            "resolver = \"2\"\n"
        ),
        "data.txt": "r\n",
    },
    build_args=["--profile", "custom"],
)
check_case(
    "fuzz support nested escape",
    "pub fn lib() {}\n",
    "fuzz/outside_fuzz.rs",
    extra={
        "crates/consumer/tests/clean.rs": (
            '#[path = "../../../fuzz/support/shared.rs"]\nmod shared;\n'
        ),
        "fuzz/support/shared.rs": '#[path = "../outside_fuzz.rs"]\nmod pwn;\n',
        "fuzz/outside_fuzz.rs": "pub fn outside_fuzz() {}\n",
    },
    test_build=True,
)
abs_file = Path(tempfile.gettempdir()) / f"gateway-dto-round7-abs-{os.getpid()}.rs"
abs_file.write_text("pub fn absolute_escape() {}\n")
try:
    check_case(
        "absolute include in integration test",
        "pub fn lib() {}\n",
        "outside the repository",
        extra={
            "crates/consumer/tests/abs.rs": f'include!("{abs_file}");\n',
        },
        test_build=True,
    )
finally:
    abs_file.unlink(missing_ok=True)

print("round7 adversarial review fixtures passed")
