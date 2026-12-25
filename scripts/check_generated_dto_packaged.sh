#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# check_generated_dto_packaged.sh
#
# WHAT THIS CHECKS
#   Three things:
#
#     1. No `#[path = "..."]` and no `include!("...")` under `crates/*/src/**`
#        resolves to a location outside its own crate directory.
#     2. `crates/types/generated` is a symlink, and it resolves to the
#        top-level `generated/dto`.
#     3. A crate-local `generated` or `generated-*` directory that an
#        `include!` goes through is a symlink into the top-level `generated/`.
#
#   An earlier check — that `cargo package --list` contains the dto tree — was
#   removed when the project decided not to publish to crates.io. Nothing calls
#   `cargo package`, so the assertion had no failure mode left to catch.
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
#   `include!` is the same defect by another spelling. Six includes of the
#   form `../../../generated/<name>.rs` compiled in every workspace checkout
#   and left `rustfs-gateway-types`, `-http` and `-sig` without those files in
#   a `cargo vendor` directory, where the build stops at
#   `couldn't find file .../generated/error_status.rs`. Check 1 read `#[path]`
#   alone, so nothing went red. Those crates now reach the files the way
#   `rustfs-gateway-core` always has, through a symlink of their own, and
#   check 3 guards every such link. `include_str!` and `include_bytes!` are
#   not read: each one that leaves its crate today is test data, and a test
#   target is not compiled for a dependent.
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

cd "$ROOT_DIR"

LINK_PATH="crates/types/generated"
LINK_TARGET="generated/dto"
PACKAGE="rustfs-gateway-types"
GENERATED_ROOT="generated"

status=0

# Lexical path normalisation: resolve `.` and `..` textually, without touching
# the filesystem. Textual is the correct model here — it is what rustc does to
# a `#[path]`, and it is what stays true inside an extracted tarball where the
# symlink has already been replaced by a real directory.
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
# 1. No `#[path]` and no `include!` escapes its own crate directory.
# -----------------------------------------------------------------------------
sources=()
while IFS= read -r source; do
    # A tracked source deleted before staging remains in Git's list. Preserve its existing skip.
    [[ -f "$source" ]] && sources+=("$source")
done < <(git ls-files -- 'crates/*/src/*.rs' 'crates/*/src/**/*.rs' 2>/dev/null || true)

path_candidates() {
    # The exact awk expression below requires this literal prefix, including in comment decoys.
    # Do not invoke grep with no operands: that would wait on stdin for an empty source census.
    if [[ "${#sources[@]}" -gt 0 ]]; then
        grep -lF -- '#[path' "${sources[@]}" || true
    fi
}

# Every `#[path = "..."]` in a source, one per line as `target<TAB>base`, where `base` is the
# directory rustc resolves the target from, relative to the source's own directory: empty at the
# top level; inside an inline module, the directory that module's own `#[path]` names, else its
# name under the enclosing one (under the file's stem in a non-mod-rs file). An attribute no
# module declaration consumes — a comment decoy — is reported where it stands, as before.
path_targets() {
    local source="$1" stem
    stem="${source##*/}"
    stem="${stem%.rs}"
    case "$stem" in mod | lib | main) stem="" ;; esac
    awk -v stem="$stem" '
        function join(a, b) { return a == "" ? b : a "/" b }
        function emit(target) { print target "\t" (top > 0 ? dir[top] : "") }
        BEGIN { top = 0; depth = 0; pending = "" }
        {
            line = $0
            if (match(line, /#\[path[[:space:]]*=[[:space:]]*"[^"]*"\]/)) {
                attr = substr(line, RSTART, RLENGTH)
                sub(/^#\[path[[:space:]]*=[[:space:]]*"/, "", attr)
                sub(/"\]$/, "", attr)
                if (pending != "") emit(pending)
                pending = attr
            }
            if (match(line, /(^|[^A-Za-z0-9_])mod[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[{;]/)) {
                decl = substr(line, RSTART, RLENGTH)
                inline = (substr(decl, length(decl), 1) == "{")
                sub(/[[:space:]]*[{;]$/, "", decl)
                sub(/^.*mod[[:space:]]+/, "", decl)
                if (inline) {
                    outer_for_path = (top > 0 ? dir[top] : "")
                    outer_for_name = (top > 0 ? dir[top] : stem)
                    top++
                    opened[top] = depth
                    dir[top] = (pending != "" ? join(outer_for_path, pending) : join(outer_for_name, decl))
                } else if (pending != "") {
                    emit(pending)
                }
                pending = ""
            }
            opens = gsub(/\{/, "{", line)
            closes = gsub(/\}/, "}", line)
            depth += opens - closes
            while (top > 0 && depth <= opened[top]) top--
        }
        END { if (pending != "") emit(pending) }
    ' "$source"
}

while IFS= read -r source; do
    [[ -n "$source" ]] || continue
    crate_dir="${source%%/src/*}"
    # Git emits relative crate/src paths containing a slash, with no trailing slash.
    source_dir="${source%/*}"

    while IFS=$'\t' read -r target base; do
        [[ -n "$target" ]] || continue
        resolved="$(normalize "${source_dir}/${base:+$base/}${target}")"
        if [[ "$resolved" != "$crate_dir"/* ]]; then
            printf '%s: #[path = "%s"] resolves to %s, outside the crate directory %s\n' \
                "$source" "$target" "$resolved" "$crate_dir" >&2
            status=1
        fi
    done < <(path_targets "$source")
done < <(path_candidates)

include_candidates() {
    # As for `#[path`: the literal prefix selects the sources, and grep is never run without
    # operands.
    if [[ "${#sources[@]}" -gt 0 ]]; then
        grep -lF -- 'include!(' "${sources[@]}" || true
    fi
}

# Every `include!("...")` in a source, one target per line. rustc resolves the argument from the
# directory of the file that holds the invocation, whichever module it stands in, so no base is
# reported. The source is matched as one text, not line by line, because the literal may start on
# a later line than the parenthesis. An argument that is not a string literal cannot be resolved
# here and is not reported.
include_targets() {
    awk '
        { text = text $0 "\n" }
        END {
            while (match(text, /include![[:space:]]*\([[:space:]]*"[^"\n]*"/)) {
                target = substr(text, RSTART, RLENGTH)
                sub(/^include![[:space:]]*\([[:space:]]*"/, "", target)
                sub(/"$/, "", target)
                print target
                text = substr(text, RSTART + RLENGTH)
            }
        }
    ' "$1"
}

# Check 3, called from the include loop below: the crate-local directory an include goes through
# is a symlink into the generated tree. Each mount is judged once, however many includes use it.
checked_mounts=" "
check_generated_mount() {
    local mount="$1" link_dest resolved
    case "$checked_mounts" in *" $mount "*) return ;; esac
    checked_mounts="${checked_mounts}${mount} "
    if [[ ! -L "$mount" ]]; then
        if [[ -d "$mount" ]]; then
            printf '%s: is a real directory; it must be a symlink into %s/ (a copy of generated output drifts unpoliced)\n' \
                "$mount" "$GENERATED_ROOT" >&2
        elif [[ -e "$mount" ]]; then
            printf '%s: exists but is not a symlink; a Windows checkout without core.symlinks produces exactly this\n' \
                "$mount" >&2
        else
            printf '%s: missing; an include! reaches generated code through this symlink\n' "$mount" >&2
        fi
        status=1
        return
    fi
    link_dest="$(readlink "$mount")"
    resolved="$(normalize "${mount%/*}/${link_dest}")"
    if [[ "$resolved" != "$GENERATED_ROOT" && "$resolved" != "$GENERATED_ROOT"/* ]]; then
        printf '%s -> %s resolves to %s, expected %s or a directory under it\n' \
            "$mount" "$link_dest" "$resolved" "$GENERATED_ROOT" >&2
        status=1
    fi
}

while IFS= read -r source; do
    [[ -n "$source" ]] || continue
    crate_dir="${source%%/src/*}"
    source_dir="${source%/*}"

    while IFS= read -r target; do
        [[ -n "$target" ]] || continue
        resolved="$(normalize "${source_dir}/${target}")"
        if [[ "$resolved" != "$crate_dir"/* ]]; then
            printf '%s: include!("%s") resolves to %s, outside the crate directory %s\n' \
                "$source" "$target" "$resolved" "$crate_dir" >&2
            status=1
            continue
        fi
        inside="${resolved#"$crate_dir"/}"
        case "${inside%%/*}" in
            generated | generated-*) check_generated_mount "$crate_dir/${inside%%/*}" ;;
        esac
    done < <(include_targets "$source")
done < <(include_candidates)

# -----------------------------------------------------------------------------
# 2. The mount point is a symlink onto the generated dto tree.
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

A crate that includes any other generated file mounts the tree the same way,
as `rustfs-gateway-core` does:

    ln -s ../../generated crates/<crate>/generated

(`crates/types/generated-root` in `rustfs-gateway-types`, where `generated`
is the dto link) and includes the file through that link from the directory
of the source that names it (`include!("../generated/<name>.rs")` in `src/`),
never as `../../../generated/<name>.rs`.
EOF
fi

exit "$status"
