#!/usr/bin/env bash
set -euo pipefail

# Runs Cargo for a DTO guard build with repository and ambient compiler overrides sanitized.
# Cargo honors repository `.cargo/config.toml` `[build] rustc` / `rustc-wrapper` /
# `rustc-workspace-wrapper` (and their ambient environment equivalents) while compiling the guard
# binary, which would let a PR replace the guard before it executes. Command-line `--config`
# overrides repository config; the exported values override ambient environment and the
# repository's `[env]` table. Rust flags stay intact: they are legitimate build inputs modeled by
# the guard, and the xtask build script rejects target-dir/target config overrides.
export RUSTC=rustc
export RUSTC_WRAPPER=
export RUSTC_WORKSPACE_WRAPPER=
export CARGO_BUILD_RUSTC=rustc
export CARGO_BUILD_RUSTC_WRAPPER=
export CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER=
exec cargo \
    --config 'build.rustc="rustc"' \
    --config 'build.rustc-wrapper=""' \
    --config 'build.rustc-workspace-wrapper=""' \
    "$@"
