#!/usr/bin/env bash
set -euo pipefail

# WHAT: Compile-checks a throwaway consumer of every library crate in this workspace, offline,
#       from a `cargo vendor` copy, and requires that rustc read no file outside a crate's own
#       vendored directory. The consumer takes the crates as a git dependency on a temporary
#       commit of the tracked files as they stand, which is how a downstream takes them. One
#       configuration is checked: the library targets, for the target cargo is set to build for,
#       the host by default, with the features the crates enable on each other on top of their
#       defaults, as cargo unifies them in one build.
#       Binaries, tests and code behind a `cfg` that this build leaves off are not compiled, so
#       they are not checked. A file that a build script or a procedural macro opens by itself
#       is not checked either: rustc does not report it.
# WHY:  ADR-0005 and rustfs/gateway#1986. `cargo vendor` copies a package directory and nothing
#       beside it, so a `#[path]` or an `include!` that climbs out of its crate compiles in every
#       workspace checkout and fails only in a consumer's vendor directory. This runs that build
#       here. No source is parsed: cargo decides what ships and rustc reports what it read.
# HOW TO EXEMPT: A crate that cargo refuses to vendor is named, with its reason, in
#       `scripts/allowances/vendored-consumer-allowances.txt`, and the refusal is observed on
#       every run. A crate that is vendored and then does not compile is the failure this test
#       reports, and has no exemption.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${GATEWAY_CHECK_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
ALLOWANCE="scripts/allowances/vendored-consumer-allowances.txt"

fail() {
    printf 'test_vendored_consumer: %s\n' "$*" >&2
    exit 1
}

for tool in cargo git python3; do
    command -v "$tool" >/dev/null 2>&1 || fail "required command missing: ${tool}"
done
[[ -f "${ROOT_DIR}/Cargo.toml" ]] || fail 'required input is missing: Cargo.toml'

# A git hook exports GIT_DIR and GIT_INDEX_FILE. With them set, the commit below would land in
# the repository that ran the hook instead of the throwaway one.
local_environment="$(git rev-parse --local-env-vars)"
for name in $local_environment; do
    unset "$name"
done

STAGING="$(mktemp -d "${TMPDIR:-/tmp}/gateway-vendored-consumer.XXXXXX")"
STAGING="$(cd "$STAGING" && pwd)"
# cargo keeps a clone and a checkout of every git dependency under its home, named after the last
# segment of the URL. The source directory carries the name of this run, so that both can be
# removed afterwards and nothing else matches.
RUN_NAME="${STAGING##*/}"
CARGO_GIT="${CARGO_HOME:-${HOME:-}/.cargo}/git"
cleanup() {
    rm -rf "$STAGING" "${CARGO_GIT}/db/${RUN_NAME}"-* "${CARGO_GIT}/checkouts/${RUN_NAME}"-*
}
trap cleanup EXIT
# Stopped by `timeout`, which signals the shell and then its whole process group, bash 5 does not
# always run an EXIT trap. With the signals trapped it does, once the command under way has ended,
# so a signal sent to this script alone waits for cargo to finish.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
SOURCE="${STAGING}/${RUN_NAME}"
CONSUMER="${STAGING}/consumer"
mkdir -p "$SOURCE" "${STAGING}/cargo-home"

# The source is the tracked files as they stand on disk, so an edit that is not committed yet is
# checked too. A symlink stays a symlink: following it is `cargo vendor`'s part.
python3 - "$ROOT_DIR" "$SOURCE" <<'PY'
import os
import shutil
import subprocess
import sys

root, source = (os.fsencode(argument) for argument in sys.argv[1:])
listing = subprocess.run(["git", "-C", root, "ls-files", "-z"], stdout=subprocess.PIPE)
if listing.returncode != 0:
    raise SystemExit("test_vendored_consumer: git could not list the tracked files")
copied = 0
# A set, because git lists an unmerged path once for each of its stages.
for name in sorted(set(filter(None, listing.stdout.split(b"\0")))):
    origin = os.path.join(root, name)
    if not os.path.lexists(origin):
        continue  # Tracked, deleted, and the deletion not staged yet.
    target = os.path.join(source, name)
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        if os.path.islink(origin):
            os.symlink(os.readlink(origin), target)
        else:
            shutil.copy(origin, target)
    except OSError as error:
        # A submodule, or a tracked file that is a directory on disk.
        raise SystemExit(f"test_vendored_consumer: cannot copy {os.fsdecode(name)}: {error}")
    copied += 1
if copied == 0:
    raise SystemExit("test_vendored_consumer: git tracks no file here")
PY
# The repository only hands these files to cargo, so the git configuration of the user and of the
# system stays out of it: a signing key, a hook or a line-ending rule there would decide this
# test. cargo reads the repository with its own git library, which does not read the reftable
# format that a git may be built to create by default.
source_git() {
    GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$SOURCE" "$@"
}
source_git -c init.defaultRefFormat=files init -q --template= .
# `--force`: a tracked file stays in the copy even where an ignore rule names it.
source_git add --all --force
source_git -c user.name=t -c user.email=t@t commit -qm 'vendored consumer source'
revision="$(source_git rev-parse HEAD)"
for input in Cargo.lock rust-toolchain.toml; do
    [[ -f "${SOURCE}/${input}" ]] || fail "required input is not tracked: ${input}"
done

# The consumer depends on every workspace package a dependent can take, read from the source
# itself, so a crate added later is covered without a list to keep. Beside it, one more consumer
# for each allowance entry puts that crate back, to observe the refusal the entry claims. Each
# takes the workspace lock, which keeps every third-party crate at the version the workspace is
# built with, and the workspace toolchain file. From here on cargo runs inside these directories,
# out of reach of a cargo configuration in the directory this script was started from.
(cd "$SOURCE" && cargo metadata --no-deps --format-version 1 --offline) >"${STAGING}/metadata.json"
python3 - "$STAGING" "$SOURCE" "$revision" "$ALLOWANCE" <<'PY'
import json
import shutil
import sys
from pathlib import Path

staging, source, revision, allowance = sys.argv[1:]
library_kinds = {"lib", "rlib", "dylib", "proc-macro"}
libraries = sorted(
    package["name"]
    for package in json.loads(Path(staging, "metadata.json").read_text(encoding="utf-8"))["packages"]
    if any(library_kinds.intersection(target["kind"]) for target in package["targets"])
)
left_out = []
if Path(source, allowance).is_file():
    try:
        lines = Path(source, allowance).read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError:
        raise SystemExit(f"test_vendored_consumer: {allowance} is not UTF-8 text")
    for number, line in enumerate(lines, start=1):
        if not line.strip() or line.strip().startswith("#"):
            continue
        crate, _, reason = (field.strip() for field in line.partition("|"))
        if not crate or not reason:
            raise SystemExit(f"test_vendored_consumer: {allowance}:{number}: expected `crate|reason`")
        if crate not in libraries or crate in left_out:
            raise SystemExit(
                f"test_vendored_consumer: {allowance}:{number}: '{crate}' is not a library crate "
                "of this workspace, or is listed twice; remove the entry"
            )
        left_out.append(crate)
crates = [crate for crate in libraries if crate not in left_out]
if not crates:
    raise SystemExit("test_vendored_consumer: no library crate is left to check")
url = Path(source).resolve().as_uri()


def write_consumer(directory, names):
    Path(directory, "src").mkdir(parents=True)
    Path(directory, ".cargo").mkdir()
    Path(directory, "src", "lib.rs").write_text("", encoding="utf-8")
    Path(directory, "Cargo.toml").write_text(
        '[package]\nname = "vendored-consumer"\nversion = "0.0.0"\nedition = "2024"\n'
        "publish = false\n\n[workspace]\n\n[dependencies]\n"
        + "".join(f'{name} = {{ git = "{url}", rev = "{revision}" }}\n' for name in names),
        encoding="utf-8",
    )
    for name in ("Cargo.lock", "rust-toolchain.toml"):
        shutil.copy(Path(source, name), Path(directory, name))


write_consumer(Path(staging, "consumer"), crates)
for crate in left_out:
    write_consumer(Path(staging, "refused", crate), crates + [crate])
Path(staging, "crates.txt").write_text("".join(f"{crate}\n" for crate in crates), encoding="utf-8")
Path(staging, "left-out.txt").write_text("".join(f"{crate}\n" for crate in left_out), encoding="utf-8")
PY

# `cargo vendor` uses the caller's cargo home, for the crates already downloaded there, and may
# fetch the rest even where the caller keeps cargo offline: offline, cargo refuses the local
# repository as well.
output=""
if ! output="$(
    cd "$CONSUMER" && CARGO_NET_OFFLINE=false cargo vendor 2>&1 >.cargo/config.toml
)"; then
    printf 'test_vendored_consumer: cargo vendor failed\n%s\n' "$output" >&2
    exit 1
fi
# An allowance entry is observed, not believed: with its crate put back, cargo has to refuse.
# `cargo fetch` goes first and has to succeed, so that a download that failed is not taken for
# the refusal, and the refusal is printed as cargo gave it.
left_out=""
while IFS= read -r crate; do
    refused="${STAGING}/refused/${crate}"
    if ! output="$(cd "$refused" && CARGO_NET_OFFLINE=false cargo fetch 2>&1)"; then
        printf 'test_vendored_consumer: cargo fetch failed with %s put back\n%s\n' "$crate" "$output" >&2
        exit 1
    fi
    if output="$(cd "$refused" && CARGO_NET_OFFLINE=false cargo vendor 2>&1 >/dev/null)"; then
        fail "${ALLOWANCE}: cargo can vendor ${crate}; remove the entry"
    fi
    printf 'test_vendored_consumer: cargo refuses to vendor %s: %s\n' "$crate" "${output#*error: }"
    left_out="${left_out:+${left_out} }${crate}"
done <"${STAGING}/left-out.txt"

# The check gets an empty cargo home as well. The caller's may hold a `paths` override, and cargo
# would then compile the crates of that checkout in place of the vendored copies. Both output
# directories are named, because cargo still reads a configuration file in a directory above the
# temporary one, and the next step has to find what rustc wrote.
if ! output="$(
    # Empty wrapper values also override configuration inherited from a parent of TMPDIR.
    unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTC_WRAPPER
    export RUSTC_WRAPPER= RUSTC_WORKSPACE_WRAPPER=
    cd "$CONSUMER" &&
        CARGO_HOME="${STAGING}/cargo-home" CARGO_TARGET_DIR="${STAGING}/target" \
            CARGO_BUILD_BUILD_DIR="${STAGING}/target" cargo check --quiet --offline 2>&1
)"; then
    printf 'test_vendored_consumer: the crates do not compile from their vendored copy\n%s\n' "$output" >&2
    exit 1
fi

# A path that climbs out of its crate can land on a file that this layout happens to hold: the
# consumer's own manifest or lock, or another vendored crate. The check then succeeds on the wrong
# file. rustc writes down every file it read, as it named it, so each name has to start in a
# crate's vendored directory, or in the target directory, where the output of a build script
# goes, and must not climb out of the one it starts in. A vendored directory holds no symlink,
# so the name is enough.
python3 - "$STAGING" "${left_out:-none}" <<'PY'
import os
import re
import sys
from pathlib import Path

staging, left_out = sys.argv[1:]
crates = Path(staging, "crates.txt").read_text(encoding="utf-8").split()


def spellings(*parts):
    """A directory as cargo may name it: as it was given, and with symlinks resolved."""
    path = os.path.join(staging, *parts)
    return {path, os.path.realpath(path)}


vendors = spellings("consumer", "vendor")
targets = spellings("target")


def start_of(name):
    """Returns (crate, directory) for a name that starts in a vendored crate, (None, directory)
    for one that starts in the target directory, and (None, None) for any other."""
    for vendor in vendors:
        if name.startswith(vendor + os.sep):
            crate = name[len(vendor) + 1:].split(os.sep)[0]
            return crate, os.path.join(vendor, crate)
    for target in targets:
        if name.startswith(target + os.sep):
            return None, target
    return None, None


def owned_input(owner, name):
    crate, directory = start_of(name)
    if directory is None or crate not in (owner, None):
        return False
    # src/../generated is valid. Leaving the crate and coming back is not.
    depth = 0
    for part in Path(name[len(directory) + 1:]).parts:
        depth += -1 if part == ".." else 1
        if depth < 0:
            return False
    return True


checked = set()
strays = set()
# `deps/` holds the dep-info of every crate and `build/<package>/` that of its build script,
# under `target/debug/` or, when a target is named, under `target/<triple>/debug/` as well.
for unit in Path(staging, "target").rglob("*.d"):
    if unit.parent.name != "deps" and unit.parent.parent.name != "build":
        continue
    inputs = ""
    for rule in unit.read_text(encoding="utf-8", errors="surrogateescape").splitlines():
        # `output: input input ...`, with a space inside a name written as `\ `.
        _, separator, inputs = rule.partition(": ")
        if separator:
            break
    names = [name.replace("\\ ", " ") for name in re.split(r"(?<!\\) ", inputs) if name]
    # The first dependency is the crate root. Later inputs cannot change its owner.
    owner = start_of(names[0])[0] if names else None
    if owner not in crates:
        continue  # A third-party crate.
    checked.add(owner)
    for name in names:
        if not owned_input(owner, name):
            strays.add((owner, name))
missing = sorted(set(crates) - checked)
if missing:
    raise SystemExit("test_vendored_consumer: not compiled from a vendored copy: " + " ".join(missing))
if strays:
    for owner, name in sorted(strays):
        print(f"test_vendored_consumer: {owner} reads {name}, outside the vendored copy", file=sys.stderr)
    raise SystemExit(1)
print(
    f"test_vendored_consumer: {len(checked)} library crates compile offline from their vendored "
    f"copy and rustc read nothing outside it; cargo cannot vendor: {left_out}"
)
PY
