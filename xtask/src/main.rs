// Copyright 2026 RustFS Team
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Repository automation entry point.
//!
//! Responsible for: the `cargo xtask` command surface. Subcommands are added by the task that
//! needs them; this file only owns dispatch.
//! NOT responsible for: any protocol logic.
//! Upstream: the module's declared inputs. Downstream: its callers and regression tests.

#[cfg(feature = "full")]
mod bootstrap;
mod catalog;
mod codegen;
#[cfg(feature = "full")]
mod dto_path_guard;
#[cfg(feature = "full")]
mod ir;
#[cfg(feature = "full")]
mod model;
#[cfg(feature = "full")]
mod mutate;
mod nested_cargo;
#[cfg(feature = "full")]
mod new_op;
#[cfg(feature = "full")]
mod operation_spec_guard;
mod repo_root;
#[cfg(feature = "full")]
mod route;
#[cfg(feature = "operation")]
mod route_contract;
#[cfg(feature = "full")]
mod rustfs_admin_dialect;
#[cfg(feature = "full")]
mod security_posture;
#[cfg(feature = "full")]
mod sigsuite;
mod verify;
#[cfg(feature = "full")]
mod why;

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let first = args.next();
    let rest: Vec<String> = args.collect();
    #[cfg(feature = "full")]
    if std::env::var_os("DTO_GUARD_WRAPPER_MODE").is_some() {
        let mut wrapper_args = Vec::new();
        if let Some(first) = first {
            wrapper_args.push(first);
        }
        wrapper_args.extend(rest);
        return dto_path_guard::rustc_wrapper_command(&wrapper_args);
    }
    dispatch(first, rest)
}

#[cfg(feature = "full")]
fn dispatch(first: Option<String>, rest: Vec<String>) -> ExitCode {
    match first.as_deref() {
        Some("verify") => verify::verify(&rest),
        Some("codegen") => codegen::codegen(&rest),
        Some("check-dto-packaged-paths") => dto_path_guard::command(&rest),
        Some("check-dto-build-depinfo") => dto_path_guard::build_depinfo_command(&rest),
        Some("check-dto-cargo-oracle") => dto_path_guard::cargo_oracle_command(&rest),
        Some("check-dto-all") => dto_path_guard::all_guard_command(&rest),
        Some("check-dto-graph-oracle") => dto_path_guard::graph_oracle_command(&rest),
        Some("check-dto-expansion-oracle") => dto_path_guard::expansion_oracle_command(&rest),
        Some("__rustc_wrapper") => dto_path_guard::rustc_wrapper_command(&rest),
        Some("check-dto-packaged-invariants") => dto_path_guard::invariants_command(&rest),
        Some("ir") => ir::command(&rest),
        Some("model") => model::model(&rest),
        Some("spec") => match rest.first().map(String::as_str) {
            Some("verify") => codegen::verify(&rest[1..]),
            other => {
                eprintln!("unknown `spec` subcommand: {}\n\n{USAGE}", other.unwrap_or("(none)"));
                ExitCode::from(2)
            }
        },
        Some("why") => why::run(&rest),
        Some("conformance") => conformance(rest),
        Some("route") => route::route(&rest),
        Some("security-posture") => security_posture::command(&rest),
        Some("sigsuite") => sigsuite::command(&rest),
        Some("new-op") => new_op::new_op(&rest),
        Some("check-operation-spec-builder") => operation_spec_guard::check(&rest),
        Some("bootstrap") => bootstrap::bootstrap(&rest),
        Some("rustfs-admin-dialect") => rustfs_admin_dialect::command(&rest),
        Some("-h" | "--help") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("unknown subcommand: {other}\n\n{USAGE}");
            ExitCode::from(2)
        }
        None => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(feature = "full"))]
fn dispatch(first: Option<String>, rest: Vec<String>) -> ExitCode {
    match first.as_deref() {
        Some("codegen") => codegen::codegen(&rest),
        Some("spec") if rest.first().map(String::as_str) == Some("verify") => codegen::verify(&rest[1..]),
        Some("verify") if verify::is_available_request(&rest) => verify::verify(&rest),
        _ => run_full(first, &rest),
    }
}

#[cfg(not(feature = "full"))]
fn run_full(first: Option<String>, rest: &[String]) -> ExitCode {
    let mut command = std::process::Command::new(env!("CARGO"));
    nested_cargo::without_package_environment(&mut command);
    command.args(["run", "--quiet", "--package", "xtask", "--features", "full", "--"]);
    if let Some(first) = first {
        command.arg(first);
    }
    command.args(rest);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;

        let error = command.exec();
        eprintln!("failed to run full xtask: {error}");
        ExitCode::FAILURE
    }
    #[cfg(not(unix))]
    match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => {
            eprintln!("failed to run full xtask: {error}");
            std::process::exit(1)
        }
    }
}

#[cfg(feature = "full")]
const USAGE: &str = "\
usage: cargo xtask <command>

use --json to request a machine-readable result

commands:
  verify --op <operation>   run the affected operation crates (<=30 seconds)
  verify --crate <name>     run one crate's tests (<=30 seconds)
  verify --all              run the workspace tests, then the guard self-test (<=480 seconds each)
  codegen                   regenerate spec/operations, OPERATIONS.md and generated/
  codegen diff --semantic   print a semantic diff capped at 50 lines
  codegen --check           fail when generated output or the verify map drifted
  check-dto-packaged-paths <repository-root>
                            reject DTO package-boundary escapes observed by rustc dep-info probes
  check-dto-build-depinfo <repository-root> <cargo-deps-directory>
                            audit Cargo build dep-info for proc-macro and real-config escapes
  check-dto-cargo-oracle [--all-features] [--fresh] [--graph] <repository-root> [<cargo-target-dir>]
                            run Cargo across workspace targets and audit all emitted dep-info
  check-dto-all [--all-features] [--fresh] [--graph] <repository-root>
                            one isolated Cargo observation + dep-info/static/graph/invariants audits
  check-dto-graph-oracle <repository-root>
                            cross-check resolved Cargo metadata and unit graph
  check-dto-expansion-oracle [--all-features] [--fresh] <repository-root> [<cargo-target-dir>]
                            real -Zunpretty=expanded macro-expansion oracle (manual/differential)
  check-dto-packaged-invariants <repository-root>
                            reject mount, tracked-symlink, and generated dto package drift
  ir validate [--expect-fail <dir>]
                            validate the frozen IR schema and its samples
  spec verify               fail when any generated artefact differs from a fresh run
  model verify              verify the vendored model against its provenance record
  model drift --against <path>
                            report wire-affecting differences in a candidate model
  why <target> [--json]     trace a quirk, operation, error code, header, ADR or assembly rule
  route explain [--json] 'METHOD /path?query'
                            explain route selection and every predicate
  security-posture --dry-run
                            report the standard operation floors without starting a service
  sigsuite <fetch|run>      fetch and run the pinned official signing suite
  new-op <Operation>        create an intentionally-red operation scaffold
  bootstrap                 prepare a fresh checkout for work (<=5 minutes)
  rustfs-admin-dialect [--check]
                            regenerate the RustFS admin dialect's operations from the route inventory
  conformance <run|validate|baseline> [--filter <glob>] [--transport hyper|conn]
              [--profile aws|minio|strict] [--baseline <f>] [--json <f>] [--junit <f>]
  conformance mutate (--family <name> | --quirk <id>) [--filter <glob>]
                            flip each declared mutable rule of a family in turn and report which
                            case caught it
";

/// Shells out to the conformance binary.
///
/// The suite remains a separate process so its exit classes and public-facade boundary are the
/// same here as they are for an outside implementation.
#[cfg(feature = "full")]
fn conformance(args: Vec<String>) -> ExitCode {
    // `mutate` is the one conformance subcommand that cannot be the suite's own: it regenerates
    // the tree, rebuilds the gateway and runs the suite as a child, which is exactly the
    // repository automation the suite must not know about to stay runnable against a foreign
    // server.
    if args.first().map(String::as_str) == Some("mutate") {
        return mutate::command(&args[1..]);
    }
    let mut cmd = std::process::Command::new(env!("CARGO"));
    nested_cargo::without_package_environment(&mut cmd);
    cmd.args([
        "run",
        "--quiet",
        "--package",
        "rustfs-gateway-conformance",
        "--bin",
        "rustfs-gateway-conformance",
        "--",
    ]);
    cmd.args(&args);
    match cmd.status() {
        // Exit code 3 means "no case executed", which is not success. Passing the child's
        // code through unchanged is what keeps that distinction visible to CI.
        Ok(status) => ExitCode::from(u8::try_from(status.code().unwrap_or(3)).unwrap_or(3)),
        Err(err) => {
            eprintln!("failed to run cargo: {err}");
            ExitCode::FAILURE
        }
    }
}
