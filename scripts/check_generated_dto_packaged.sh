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
#   check 3 guards every such link.
#
#   `include!` is read from the text, with no parser, so the scanner takes
#   every spelling rustc accepts: white space and comments between `include`,
#   `!` and the delimiter, and any of the three delimiters. White space is
#   what rustc reads as such, which includes five characters beyond ASCII. The
#   argument has to be one plain string literal directly after the delimiter.
#   An argument the scanner cannot resolve — a comment before the literal, a
#   raw string, an escape, a nested macro such as `concat!` — FAILS: letting
#   it pass unread would be a check that cannot fail. Like a `#[path]`, an
#   `include!` written out in a comment or a string is read where it stands.
#   Names are not resolved and macros are not expanded: an `include!` behind
#   a renamed import, or produced by another crate's macro, is not seen.
#   `include_str!` and `include_bytes!` are not read: each one that leaves
#   its crate today is test data, and a test target is not compiled for a
#   dependent.
#
#   Three kinds of path fail whatever they resolve to, in `include!` and in
#   `#[path]`, the `#[path]` of an inline module included. An absolute path
#   is outside every package. A `..` that steps back out of a symlink is read
#   two ways: a vendored copy holds a real directory there and stays in the
#   crate, while a checkout follows the link first and continues beside its
#   target. A path that steps above its crate directory and comes back in by
#   name, such as `../../http/generated/x.rs` from `crates/http/src`, exists
#   only in a checkout: a vendored copy names that directory after the
#   package, `rustfs-gateway-http`.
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

# Walks "$2" one segment at a time, the way a checkout resolves it, and records the two things a
# vendored copy resolves differently. `normalize` alone misses both, because each of them ends
# inside the crate on paper.
#
#   - A `..` that steps back out of a symlink. `normalize` cancels it against the link's name,
#     which is what holds in a vendored copy, where the link is a real directory. In a checkout
#     the kernel follows the link first, so the path continues beside the link's target.
#   - A `..` that steps above the crate directory "$1", when a later segment comes back in by
#     name. A vendored copy names that directory after the package, not after its workspace
#     folder, so the way back in does not exist there.
#
# Sets `walk_resolved` to what `normalize` prints, `walk_symlink` to the first symlink a `..` steps
# out of (or to nothing), and `walk_above` to 1 when a `..` steps above the crate directory (else
# 0). It sets variables and prints nothing, so no caller forks for it.
walk_resolved=""
walk_symlink=""
walk_above=0
walk_path() {
    local crate_dir="$1" path="$2" out="" part
    local IFS='/'
    walk_symlink=""
    walk_above=0
    for part in $path; do
        case "$part" in
            '' | '.') continue ;;
            '..')
                if [[ -z "$out" || "${out##*/}" == '..' ]]; then
                    out="${out:+$out/}.."
                else
                    if [[ -z "$walk_symlink" && -L "$out" ]]; then
                        walk_symlink="$out"
                    fi
                    if [[ "${out%/*}" == "$out" ]]; then
                        out=""
                    else
                        out="${out%/*}"
                    fi
                fi
                if [[ "$out" != "$crate_dir" && "$out" != "$crate_dir"/* ]]; then
                    walk_above=1
                fi
                ;;
            *) out="${out:+$out/}$part" ;;
        esac
    done
    walk_resolved="$out"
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

# Every `#[path = "..."]` in a source, one per line as `kind<TAB>target<TAB>base`. `kind` is `dir`
# for the path of an inline module, which names the directory its children resolve under, and
# `file` for any other. `base` is the directory rustc resolves the target from, relative to the
# source's own directory: empty at the top level; inside an inline module, the directory that
# module's own `#[path]` names, else its name under the enclosing one (under the file's stem in a
# non-mod-rs file). An attribute no module declaration consumes — a comment decoy — is reported
# where it stands, as before.
path_targets() {
    local source="$1" stem
    stem="${source##*/}"
    stem="${stem%.rs}"
    case "$stem" in mod | lib | main) stem="" ;; esac
    awk -v stem="$stem" '
        # An absolute path names its directory by itself, whatever encloses it.
        function join(a, b) { return (a == "" || substr(b, 1, 1) == "/") ? b : a "/" b }
        function emit(kind, target) { print kind "\t" target "\t" (top > 0 ? dir[top] : "") }
        BEGIN { top = 0; depth = 0; pending = "" }
        {
            line = $0
            if (match(line, /#\[path[[:space:]]*=[[:space:]]*"[^"]*"\]/)) {
                attr = substr(line, RSTART, RLENGTH)
                sub(/^#\[path[[:space:]]*=[[:space:]]*"/, "", attr)
                sub(/"\]$/, "", attr)
                if (pending != "") emit("file", pending)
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
                    # The directory is reported in its own right: a plain `mod` inside it has no
                    # `#[path]` of its own to be read.
                    if (pending != "") emit("dir", pending)
                    top++
                    opened[top] = depth
                    dir[top] = (pending != "" ? join(outer_for_path, pending) : join(outer_for_name, decl))
                } else if (pending != "") {
                    emit("file", pending)
                }
                pending = ""
            }
            opens = gsub(/\{/, "{", line)
            closes = gsub(/\}/, "}", line)
            depth += opens - closes
            while (top > 0 && depth <= opened[top]) top--
        }
        END { if (pending != "") emit("file", pending) }
    ' "$source"
}

while IFS= read -r source; do
    [[ -n "$source" ]] || continue
    crate_dir="${source%%/src/*}"
    # Git emits relative crate/src paths containing a slash, with no trailing slash.
    source_dir="${source%/*}"

    while IFS=$'\t' read -r kind target base; do
        [[ -n "$kind" ]] || continue
        # rustc takes an absolute path as it stands; joined below, it would look crate-local.
        if [[ "$target" == /* ]]; then
            printf '%s: #[path = "%s"] is an absolute path, outside the crate directory %s\n' \
                "$source" "$target" "$crate_dir" >&2
            status=1
            continue
        fi
        if [[ "$base" == /* ]]; then
            printf '%s: #[path = "%s"] stands in a module mounted at the absolute path %s, outside the crate directory %s\n' \
                "$source" "$target" "$base" "$crate_dir" >&2
            status=1
            continue
        fi
        walk_path "$crate_dir" "${source_dir}/${base:+$base/}${target}"
        if [[ -n "$walk_symlink" ]]; then
            printf '%s: #[path = "%s"] steps back out of the symlink %s with `..`; a checkout follows the link first and a vendored copy does not, so the two resolve it differently\n' \
                "$source" "$target" "$walk_symlink" >&2
            status=1
            continue
        fi
        # An inline module may be mounted at the crate directory itself; a file cannot be it.
        if [[ "$walk_resolved" != "$crate_dir"/* && ( "$kind" != dir || "$walk_resolved" != "$crate_dir" ) ]]; then
            printf '%s: #[path = "%s"] resolves to %s, outside the crate directory %s\n' \
                "$source" "$target" "$walk_resolved" "$crate_dir" >&2
            status=1
            continue
        fi
        if [[ "$walk_above" -eq 1 ]]; then
            printf '%s: #[path = "%s"] steps above the crate directory %s and comes back in by name; a vendored copy names that directory after the package, so the path exists only in a checkout\n' \
                "$source" "$target" "$crate_dir" >&2
            status=1
        fi
    done < <(path_targets "$source")
done < <(path_candidates)

# Every `include!` invocation in the sources, one per line as
# `kind<TAB>line<TAB>source<TAB>target`. `literal` carries the path of an argument that is one
# plain string literal; rustc resolves it from the directory of the file that holds the
# invocation, whichever module it stands in, so no base is reported. `unreadable` is an
# invocation whose argument cannot be resolved here, and has no target.
#
# A source is matched as one text, not line by line: `include`, `!`, the delimiter and the
# literal may each stand on a line of their own, with white space and comments between the first
# three. grep keeps every source that holds the word at all, and awk alone decides which
# occurrences are invocations: a narrower pattern here would have to repeat what awk knows about
# white space. One awk reads the names grep prints, so grep is never run without operands and awk
# never waits on a terminal.
include_findings() {
    if [[ "${#sources[@]}" -gt 0 ]]; then
        { grep -lF -- 'include' "${sources[@]}" || true; } | awk '
            # The characters beyond ASCII that rustc reads as white space: U+0085, U+200E, U+200F,
            # U+2028 and U+2029. They are spelled as UTF-8 bytes, and compared by their own
            # length, so that every awk reads them alike in every locale.
            BEGIN {
                wide[1] = "\302\205"
                wide[2] = "\342\200\216"
                wide[3] = "\342\200\217"
                wide[4] = "\342\200\250"
                wide[5] = "\342\200\251"
            }
            # Drops the first `count` characters of the text and keeps the line number current.
            function take(count,    head) {
                head = substr(text, 1, count)
                line += gsub(/\n/, "", head)
                text = substr(text, count + 1)
            }
            # Drops the white space the text starts with.
            function skip_blanks(    again, i) {
                do {
                    again = 0
                    if (match(text, /^[ \t\n\r\v\f]+/)) take(RLENGTH)
                    for (i = 1; i <= 5; i++) {
                        if (substr(text, 1, length(wide[i])) == wide[i]) {
                            take(length(wide[i]))
                            again = 1
                        }
                    }
                } while (again)
            }
            # Drops the white space and comments the text starts with. A block comment nests.
            function skip_blanks_and_comments(    depth, opener, closer) {
                while (1) {
                    skip_blanks()
                    if (substr(text, 1, 2) == "//") {
                        closer = index(text, "\n")
                        take(closer > 0 ? closer : length(text))
                    } else if (substr(text, 1, 2) == "/*") {
                        take(2)
                        depth = 1
                        while (depth > 0 && text != "") {
                            opener = index(text, "/*")
                            closer = index(text, "*/")
                            if (closer == 0) {
                                take(length(text))
                            } else if (opener > 0 && opener < closer) {
                                take(opener + 1)
                                depth++
                            } else {
                                take(closer + 1)
                                depth--
                            }
                        }
                    } else {
                        return
                    }
                }
            }
            {
                source = $0
                text = ""
                while ((getline row < source) > 0) text = text row "\n"
                close(source)
                line = 1
                while ((start = index(text, "include")) > 0) {
                    before = (start > 1) ? substr(text, start - 1, 1) : ""
                    take(start - 1)
                    at = line
                    take(7)
                    # A longer name, such as `my_include!` or `include_str!`, is not this macro.
                    if (before ~ /[A-Za-z0-9_]/ || substr(text, 1, 1) ~ /[A-Za-z0-9_]/) continue
                    # What follows is dropped only for an invocation. The name in prose, in a
                    # string or in a comparison such as `include != other` must not take the text
                    # after it out of the scan.
                    rest = text
                    rest_line = line
                    skip_blanks_and_comments()
                    lead = ""
                    if (substr(text, 1, 1) == "!") {
                        take(1)
                        skip_blanks_and_comments()
                        lead = substr(text, 1, 1)
                    }
                    if (lead != "(" && lead != "[" && lead != "{") {
                        text = rest
                        line = rest_line
                        continue
                    }
                    take(1)
                    skip_blanks()
                    if (match(text, /^"[^"\\\n]*"/)) {
                        print "literal\t" at "\t" source "\t" substr(text, 2, RLENGTH - 2)
                        take(RLENGTH)
                    } else {
                        print "unreadable\t" at "\t" source
                    }
                }
            }
        '
    fi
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

while IFS=$'\t' read -r kind line source target; do
    [[ -n "$kind" ]] || continue
    crate_dir="${source%%/src/*}"
    source_dir="${source%/*}"

    if [[ "$kind" == unreadable ]]; then
        printf '%s: include! on line %s cannot be resolved by this guard; write its argument as one plain string literal\n' \
            "$source" "$line" >&2
        status=1
        continue
    fi
    # rustc takes an absolute path as it stands; joined below, it would look crate-local.
    if [[ "$target" == /* ]]; then
        printf '%s: include!("%s") is an absolute path, outside the crate directory %s\n' \
            "$source" "$target" "$crate_dir" >&2
        status=1
        continue
    fi
    walk_path "$crate_dir" "${source_dir}/${target}"
    if [[ -n "$walk_symlink" ]]; then
        printf '%s: include!("%s") steps back out of the symlink %s with `..`; a checkout follows the link first and a vendored copy does not, so the two resolve it differently\n' \
            "$source" "$target" "$walk_symlink" >&2
        status=1
        continue
    fi
    if [[ "$walk_resolved" != "$crate_dir"/* ]]; then
        printf '%s: include!("%s") resolves to %s, outside the crate directory %s\n' \
            "$source" "$target" "$walk_resolved" "$crate_dir" >&2
        status=1
        continue
    fi
    if [[ "$walk_above" -eq 1 ]]; then
        printf '%s: include!("%s") steps above the crate directory %s and comes back in by name; a vendored copy names that directory after the package, so the path exists only in a checkout\n' \
            "$source" "$target" "$crate_dir" >&2
        status=1
        continue
    fi
    inside="${walk_resolved#"$crate_dir"/}"
    case "${inside%%/*}" in
        generated | generated-*) check_generated_mount "$crate_dir/${inside%%/*}" ;;
    esac
done < <(include_findings)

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

An `include!` this guard cannot resolve has an argument that is not one plain
string literal directly after the delimiter: a comment stands before it, or it
is a raw string, holds an escape, or is built by a macro such as `concat!`.
Write the relative path as one plain literal.
EOF
fi

exit "$status"
