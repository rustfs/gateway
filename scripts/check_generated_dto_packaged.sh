#!/usr/bin/env bash
set -euo pipefail

# REQUIRES-BUILD

# =============================================================================
# check_generated_dto_packaged.sh
#
# WHAT THIS CHECKS
#   Three things:
#
#     1. `crates/types/generated` is a symlink, and it resolves to the
#        top-level `generated/dto`.
#     2. `cargo xtask check-dto-packaged-paths` asks rustc for the dependency
#        graph of every workspace target and every unmounted tracked source.
#        Cfg-widened overlays enable every static cfg/cfg_attr branch (feature,
#        target, dead cfg, and test/test-cfg polarity) so a conditional path is
#        not hidden from the compiler. Any loaded file outside its crate
#        directory or the allowed generated mounts fails, tracked symlinks
#        under `crates/` and `generated/dto` are audited, and the generated dto
#        must be reached through the allowed mount. Macro expansion, name
#        resolution, includes, and symlink traversal are therefore observed
#        by rustc instead of being re-implemented by the guard. Data-only
#        `include_str!`/`include_bytes!` targets are shadowed and exempt from
#        this code-package boundary (baseline conformance and difftest read
#        data outside their crate); `#[path]`/module and `include!` code
#        dependencies must stay inside the crate or an allowed generated mount.
#     3. `cargo package --list -p rustfs-gateway-types` lists exactly the
#        tracked generated/dto tree under its `generated/` package prefix.
#
#   The package-list assertion from the original ADR measurement is restored:
#   it is the cheapest end-to-end check that the symlink puts the generated dto
#   tree inside the crate package boundary.
#
# WHY
#   ADR-0005. `rustfs-gateway-types` does not declare its dto: the tree is
#   generated into the top-level `generated/` and mounted with `#[path]`.
#   Cargo's packaging never leaves the package directory, and `include`/`path`
#   cannot reach outside it in an extracted `.crate`, so a `#[path]` spelled
#   `../../../generated/dto/...` produces a package whose sources are simply
#   absent — `cargo package --list` showed only `src/**`, `Cargo.toml` and
#   `MAP.md`. The failure is silent at package time and only appears when
#   somebody builds the extracted tarball, which is the worst possible moment.
#
#   The symlink is what keeps the tree inside the package boundary without
#   making a second copy of generated output. Check 1 is the defect itself;
#   check 2 guards the mechanism that makes check 1 satisfiable at all.
#
#   A plain directory in place of the symlink is a FAILURE, not an improvement:
#   it is a duplicate of generated output that `cargo xtask spec verify` does
#   not police, so it can drift from the emitter without anything going red.
#   On a Windows checkout without `core.symlinks`, git materialises the link as
#   a small text file — check 2 is what turns that into a named error rather
#   than a confusing `file not found for module `ops``.
#
# HOW TO EXEMPT
#   There is no allowance file. Mounting generated code from outside a package
#   is either correct for every crate or correct for none; a per-crate
#   exemption would just be the original bug with paperwork. Changing this
#   arrangement means superseding ADR-0005.
#
# USAGE
#   scripts/check_generated_dto_packaged.sh
#   GATEWAY_CHECK_ROOT=/path/to/repo scripts/check_generated_dto_packaged.sh
# =============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="${GATEWAY_CHECK_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"

if ! command -v cargo >/dev/null 2>&1; then
    printf 'check_generated_dto_packaged.sh: required command is missing: cargo\n' >&2
    exit 1
fi

cd "$ROOT_DIR"

LINK_PATH="crates/types/generated"
LINK_TARGET="generated/dto"
PACKAGE="rustfs-gateway-types"

status=0

# Lexical path normalisation for the mount-symlink check: resolve `.` and `..`
# textually, without touching the filesystem, to compare the configured target
# with `generated/dto`. Compiler-observed source dependencies are checked by
# `xtask check-dto-packaged-paths`.
#
# Written against bash 3.2, which is what macOS ships: no negative array
# subscripts, and `set -u` makes empty-array expansion an error. A string
# accumulator avoids both.
normalize() {
    local path="$1" out="" part
    local IFS='/'
    for part in $path; do
        case "$part" in
            '' | '.') continue ;;
            '..')
                if [[ -z "$out" || "${out##*/}" == '..' ]]; then
                    out="${out:+$out/}.."
                elif [[ "${out%/*}" == "$out" ]]; then
                    out=""
                else
                    out="${out%/*}"
                fi
                ;;
            *) out="${out:+$out/}$part" ;;
        esac
    done
    printf '%s' "$out"
}

# -----------------------------------------------------------------------------
# 1. The mount point is a symlink onto the generated dto tree.
# -----------------------------------------------------------------------------
if [[ ! -L "$LINK_PATH" ]]; then
    if [[ -d "$LINK_PATH" ]]; then
        printf '%s: is a real directory; it must be a symlink to %s (a copy of generated output drifts unpoliced)\n' \
            "$LINK_PATH" "$LINK_TARGET" >&2
    elif [[ -e "$LINK_PATH" ]]; then
        printf '%s: exists but is not a symlink; a Windows checkout without core.symlinks produces exactly this\n' \
            "$LINK_PATH" >&2
    else
        printf '%s: missing; %s mounts its generated dto through this symlink\n' \
            "$LINK_PATH" "$PACKAGE" >&2
    fi
    status=1
else
    link_dest="$(readlink "$LINK_PATH")"
    resolved="$(normalize "$(dirname "$LINK_PATH")/${link_dest}")"
    if [[ "$resolved" != "$LINK_TARGET" ]]; then
        printf '%s -> %s resolves to %s, expected %s\n' \
            "$LINK_PATH" "$link_dest" "$resolved" "$LINK_TARGET" >&2
        status=1
    fi
fi

# -----------------------------------------------------------------------------
# 2. Compiler-observed source dependencies and package file list.
# -----------------------------------------------------------------------------
if [[ "$status" -eq 0 ]]; then
    target_dir="${CARGO_TARGET_DIR:-${SCRIPT_DIR}/../target}"
    build_output="$(CARGO_TARGET_DIR="$target_dir" bash "${SCRIPT_DIR}/guard_cargo.sh" build --quiet --locked \
        --manifest-path "${SCRIPT_DIR}/../xtask/Cargo.toml" 2>&1)" || status=1
    if [[ "$status" -eq 0 ]]; then
        "$target_dir/debug/xtask" check-dto-packaged-paths "$ROOT_DIR" || status=1
    elif [[ -n "$build_output" ]]; then
        printf '%s\n' "$build_output" >&2
    fi
fi

if [[ "$status" -ne 0 ]]; then
    cat >&2 <<'EOF'

ADR-0005: the generated dto lives only under the top-level `generated/` tree and
reaches `rustfs-gateway-types` through the `crates/types/generated` symlink.
Restore it with:

    ln -s ../../generated/dto crates/types/generated

and keep every `#[path]` in `crates/types/src/**` relative to that link from
the directory rustc resolves it in (`../generated/...` at the top level of
`lib.rs`, `../../../generated/...` inside an inline module mounted at
`compat/seam`), never to the top-level `generated/dto/...` itself.
EOF
fi

exit "$status"
