#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# check_generated_dto_packaged.sh
#
# WHAT THIS CHECKS
#   Two things:
#
#     1. No `#[path = "..."]` under `crates/*/src/**` resolves to a location
#        outside its own crate directory. An absolute path, a `..` after another
#        path segment (which can climb out of a symlink mount lexically), and a
#        path spelling this text scanner cannot resolve all fail.
#     2. `crates/types/generated` is a symlink, and it resolves to the
#        top-level `generated/dto`.
#
#   A third check — that `cargo package --list` contains the dto tree — was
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

status=0

# Lexical path normalisation: resolve `.` and `..` textually, without touching
# the filesystem. Textual is the correct model here for leading `..` segments —
# it is what stays true inside an extracted tarball where the symlink has
# already been replaced by a real directory. A `..` after another segment is
# rejected by has_internal_parent before this runs, because it can cross a
# symlink while collapsing to a crate-local path.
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

# A `..` after another path segment cannot be checked by lexical normalisation: the segment it
# climbs out of may be a symlink mount, so rustc can leave the crate while the text still reads as
# crate-local. Reject that spelling instead of trying to model which directories are links.
has_internal_parent() {
    local path="$1" part seen=0
    local IFS='/'
    for part in $path; do
        case "$part" in
            '' | '.') continue ;;
            '..')
                if [[ "$seen" -eq 1 ]]; then return 0; fi
                ;;
            *) seen=1 ;;
        esac
    done
    return 1
}

# -----------------------------------------------------------------------------
# 1. No `#[path]` escapes its own crate directory.
# -----------------------------------------------------------------------------
sources=()
while IFS= read -r source; do
    # A tracked source deleted before staging remains in Git's list. Preserve its existing skip.
    [[ -f "$source" ]] && sources+=("$source")
done < <(git ls-files -- 'crates/*/src/*.rs' 'crates/*/src/**/*.rs' 2>/dev/null || true)

path_candidates() {
    # Whitespace is legal between `#`, `[`, and `path`, and a line break may split the attribute.
    # Do not invoke grep with no operands: that would wait on stdin for an empty source census.
    if [[ "${#sources[@]}" -gt 0 ]]; then
        grep -lE -- '#[[:space:]]*\[[[:space:]]*path|\[[[:space:]]*path[[:space:]]*=' "${sources[@]}" || true
    fi
}

# Every `#[path = "..."]` in a source, one per line as `kind<TAB>target<TAB>base<TAB>line`,
# where `base` is the directory rustc resolves the target from, relative to the source's own
# directory: empty at the top level; inside an inline module, the directory that module's own
# `#[path]` names, else its name under the enclosing one (under the file's stem in a non-mod-rs
# file). An inline module's own `#[path]` is emitted too, since it is the base for its children.
# An attribute no module declaration consumes — a comment decoy — is reported where it stands,
# as before. `unreadable` records a path attribute spelling this scanner will not resolve.
path_targets() {
    local source="$1" stem
    stem="${source##*/}"
    stem="${stem%.rs}"
    case "$stem" in mod | lib | main) stem="" ;; esac
    awk -v stem="$stem" '
        function join(a, b) { return substr(b, 1, 1) == "/" ? b : (a == "" ? b : a "/" b) }
        function emit(target) { print "path\t" target "\t" (top > 0 ? dir[top] : "") "\t" }
        BEGIN { top = 0; depth = 0; pending = "" }
        {
            line = $0
            if (match(line, /#[[:space:]]*\[[[:space:]]*path[[:space:]]*=[[:space:]]*"[^"\\]*"[[:space:]]*\]/)) {
                attr = substr(line, RSTART, RLENGTH)
                sub(/^#[[:space:]]*\[[[:space:]]*path[[:space:]]*=[[:space:]]*"/, "", attr)
                sub(/"[[:space:]]*\]$/, "", attr)
                if (pending != "") emit(pending)
                pending = attr
            } else if (match(line, /#[[:space:]]*\[[[:space:]]*path[[:space:]]*(=|\/|$)/)) {
                # A raw or escaped literal, a line break, or comments inside the attribute: the
                # scanner will not guess which path rustc reads, so fail closed.
                print "unreadable\t-\t-\t" NR
            }
            if (match(line, /(^|[^A-Za-z0-9_])mod[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]*[{;]/)) {
                decl = substr(line, RSTART, RLENGTH)
                inline = (substr(decl, length(decl), 1) == "{")
                sub(/[[:space:]]*[{;]$/, "", decl)
                sub(/^.*mod[[:space:]]+/, "", decl)
                if (inline) {
                    if (pending != "") emit(pending)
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

    while IFS=$'\t' read -r kind target base line; do
        [[ -n "$kind" ]] || continue
        if [[ "$kind" == unreadable ]]; then
            printf '%s: #[path] on line %s cannot be resolved by this guard; write its path as one plain string literal\n' \
                "$source" "$line" >&2
            status=1
            continue
        fi
        [[ -n "$target" ]] || continue
        # rustc takes an absolute path as it stands; joined below, it would look crate-local.
        # An inline module's `#[path]` is the base for its children's targets, so check both.
        if [[ "$target" == /* || "$base" == /* ]]; then
            absolute_path="$target"
            [[ "$target" == /* ]] || absolute_path="$base"
            printf '%s: #[path = "%s"] is an absolute path, outside the crate directory %s\n' \
                "$source" "$absolute_path" "$crate_dir" >&2
            status=1
            continue
        fi
        climbing_path=""
        if has_internal_parent "$target"; then
            climbing_path="$target"
        elif has_internal_parent "$base"; then
            climbing_path="$base"
        fi
        if [[ -n "$climbing_path" ]]; then
            printf '%s: #[path = "%s"] contains ".." after a path segment; the guard does not follow a parent climb across a symlink mount\n' \
                "$source" "$climbing_path" >&2
            status=1
            continue
        fi
        resolved="$(normalize "${source_dir}/${base:+$base/}${target}")"
        if [[ "$resolved" != "$crate_dir"/* ]]; then
            printf '%s: #[path = "%s"] resolves to %s, outside the crate directory %s\n' \
                "$source" "$target" "$resolved" "$crate_dir" >&2
            status=1
        fi
    done < <(path_targets "$source")
done < <(path_candidates)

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
EOF
fi

exit "$status"
