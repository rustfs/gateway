#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
channel="$(sed -nE 's/^[[:blank:]]*channel[[:blank:]]*=[[:blank:]]*"(1\.[0-9]+\.[0-9]+)"[[:blank:]]*(#.*)?$/\1/p' "$root/rust-toolchain.toml")"
if [[ ! "$channel" =~ ^1\.[0-9]+\.[0-9]+$ ]]; then
    printf '%s\n' 'rust-toolchain.toml must declare one exact stable channel' >&2
    exit 1
fi

case "${1:-}" in
    '') printf '%s\n' "$channel" ;;
    --github-output) printf 'channel=%s\n' "$channel" >> "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}" ;;
    *) printf 'Unknown argument: %s\n' "$1" >&2; exit 2 ;;
esac
