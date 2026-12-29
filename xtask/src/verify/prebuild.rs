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

//! The build that runs ahead of a crate's feedback deadline.
//!
//! Responsible for: deriving the Cargo commands that produce every artifact a crate's measured
//! steps need, running them with no deadline over them, and reporting what they cost.
//! NOT responsible for: choosing the steps, enforcing the deadline, or wording a budget failure.
//! Upstream: crate verification. Downstream: Cargo.

mod manifest;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;

use self::manifest::{ManifestCustomHarnesses, TargetKind, load_custom_harnesses};
use super::{diagnostic, print_cargo_failure, process, rerun_command};
use crate::nested_cargo::without_package_environment;

#[derive(Deserialize)]
struct ArtifactMessage {
    reason: String,
    #[serde(default)]
    manifest_path: Option<PathBuf>,
    #[serde(default)]
    target: Option<ArtifactTarget>,
    #[serde(default)]
    profile: Option<ArtifactProfile>,
    #[serde(default)]
    executable: Option<PathBuf>,
    #[serde(default)]
    fresh: bool,
}

#[derive(Deserialize)]
struct ArtifactTarget {
    name: String,
    #[serde(default)]
    kind: Vec<String>,
}

#[derive(Deserialize)]
struct ArtifactProfile {
    test: bool,
}

struct StandardTestArtifact {
    executable: PathBuf,
    kind: TargetKind,
    fresh: bool,
}

fn standard_test_artifacts_with_loader<F>(stdout: &[u8], mut load_manifest: F) -> Vec<StandardTestArtifact>
where
    F: FnMut(&Path) -> Option<ManifestCustomHarnesses>,
{
    let mut manifests: HashMap<PathBuf, Option<ManifestCustomHarnesses>> = HashMap::new();
    let mut seen = HashSet::new();
    let mut artifacts = Vec::new();
    for line in String::from_utf8_lossy(stdout).lines() {
        let Ok(message) = serde_json::from_str::<ArtifactMessage>(line) else {
            continue;
        };
        if message.reason != "compiler-artifact" || !message.profile.as_ref().is_some_and(|profile| profile.test) {
            continue;
        }
        let (Some(executable), Some(target), Some(manifest_path)) = (message.executable, message.target, message.manifest_path)
        else {
            continue;
        };
        let Some(kind) = TargetKind::from_cargo_kinds(&target.kind) else {
            continue;
        };
        let harnesses = manifests.entry(manifest_path).or_insert_with_key(|path| load_manifest(path));
        let Some(harnesses) = harnesses.as_ref() else {
            continue;
        };
        if !harnesses.is_custom_harness(kind, &target.name) && seen.insert(executable.clone()) {
            artifacts.push(StandardTestArtifact {
                executable,
                kind,
                fresh: message.fresh,
            });
        }
    }
    artifacts
}

/// Newly linked standard-harness test executables reported by Cargo's JSON artifact stream.
///
/// On macOS arm64, the first `execve` of a newly linked Mach-O test binary pays kernel/amfid code
/// validation before `main` runs, while subsequent runs take milliseconds (#1825). Warming newly
/// built standard-harness binaries during prebuild keeps post-link OS validation with linking,
/// without running `harness = false` targets whose `main` ignores libtest filters.
///
/// Cargo's JSON messages omit `harness`, so each artifact's owning `manifest_path` is parsed and
/// cached per prebuild step. Unreadable or unparseable manifests and unknown target kinds fail
/// closed by skipping warmup.
pub(super) fn fresh_test_executables(stdout: &[u8]) -> Vec<PathBuf> {
    fresh_test_executables_with_loader(stdout, |manifest_path| load_custom_harnesses(manifest_path).ok())
}

fn fresh_test_executables_with_loader<F>(stdout: &[u8], load_manifest: F) -> Vec<PathBuf>
where
    F: FnMut(&Path) -> Option<ManifestCustomHarnesses>,
{
    standard_test_artifacts_with_loader(stdout, load_manifest)
        .into_iter()
        .filter(|artifact| !artifact.fresh)
        .map(|artifact| artifact.executable)
        .collect()
}

/// The one standard-harness library test executable Cargo reported for the conformance prebuild.
///
/// The conformance case is already compiled by the prebuild. Running its binary directly keeps
/// the timed loop from starting Cargo again, which can block on the shared package-cache lock
/// while another Cargo process holds it. If the artifact stream does not identify exactly one
/// library test binary, the caller falls back to `cargo test`.
fn prepared_library_test_executable(stdout: &[u8]) -> Option<PathBuf> {
    prepared_library_test_executable_with_loader(stdout, |manifest_path| load_custom_harnesses(manifest_path).ok())
}

fn prepared_library_test_executable_with_loader<F>(stdout: &[u8], load_manifest: F) -> Option<PathBuf>
where
    F: FnMut(&Path) -> Option<ManifestCustomHarnesses>,
{
    let mut libraries = standard_test_artifacts_with_loader(stdout, load_manifest)
        .into_iter()
        .filter(|artifact| artifact.kind == TargetKind::Lib)
        .map(|artifact| artifact.executable);
    let executable = libraries.next()?;
    if libraries.next().is_some() {
        return None;
    }
    Some(executable)
}

/// What the build that ran ahead of the deadline cost, so the deadline can start after it.
pub(super) struct Prebuild {
    pub(super) elapsed: Duration,
    pub(super) compiled_crates: usize,
    pub(super) conformance_executable: Option<PathBuf>,
}

/// The Cargo commands that produce every artifact the measured steps will need, and nothing else.
///
/// The loop's own commands, minus the run: a `test` step becomes the same selection with
/// `--no-run` and without its filter tail, and a `clippy` step runs as itself, lint arguments
/// included. The crate's conformance case builds the conformance library once, without the case
/// filter.
///
/// Clippy is prepared by Clippy because nothing else prepares it. Cargo fingerprints a workspace
/// member's lint pass against the Clippy driver and against the lint arguments, so the `check` of
/// the same targets this used to run warmed only the dependencies and left every workspace crate
/// with a stale lint pass to be relinted inside the budget (the "compiled N crates inside the
/// budget" receipts on rustfs/gateway#1264, #1336 and #1367), and a `clippy` without the
/// `-- -D warnings` tail would relint the whole closure there again.
///
/// This is the fix for the build the four-command gate does not produce (rustfs/gateway#642): a
/// `-p <crate>` selection resolves a different artifact universe from `--workspace`, so the first
/// `verify --crate` after the gate compiled up to 93 crates inside a 30-second window and was
/// killed at the deadline having measured nothing. The build is real work and still runs — it is
/// simply not what the 30 seconds are for.
pub(super) fn prebuild_commands(step_batches: &[Vec<Vec<String>>], conformance_case: Option<&str>) -> Vec<Vec<String>> {
    let mut commands: Vec<Vec<String>> = Vec::new();
    if conformance_case.is_some() {
        commands.push(
            ["test", "-p", "rustfs-gateway-conformance", "--lib", "--no-run"]
                .map(str::to_owned)
                .to_vec(),
        );
    }
    for step in step_batches.iter().flatten() {
        let selection = step.iter().skip(1).take_while(|argument| *argument != "--").cloned();
        let command: Vec<String> = match step.first().map(String::as_str) {
            Some("test") => std::iter::once("test".to_owned())
                // Cargo rejects --doc with --no-run. Share the companion test build
                // and leave the actual rustdoc invocation inside the timed batch.
                .chain(
                    selection
                        .filter(|argument| argument != "--no-run")
                        .map(|argument| if argument == "--doc" { "--tests".to_owned() } else { argument }),
                )
                .chain(std::iter::once("--no-run".to_owned()))
                .collect(),
            Some("clippy") => step.clone(),
            _ => continue,
        };
        if !commands.contains(&command) {
            commands.push(command);
        }
    }
    commands
}

/// Runs the prebuild commands one at a time with no deadline over them, timing the whole.
///
/// When `conformance_prebuild` is set, the first command is the conformance library prebuild
/// and its prepared test executable is reported for the loop to run directly.
pub(super) fn run_prebuild(commands: &[Vec<String>], conformance_prebuild: bool, subject: &str) -> Result<Prebuild, ExitCode> {
    let started = Instant::now();
    let mut compiled_crates = 0;
    let mut conformance_executable = None;
    for (number, args) in commands.iter().enumerate() {
        let step = format!("{subject} build {}", number + 1);
        let is_test_prebuild = args.first().map(String::as_str) == Some("test");
        let mut cargo_args = args.clone();
        if is_test_prebuild {
            cargo_args.push("--message-format=json-render-diagnostics".to_owned());
        }
        let batch = process::run(&[(env!("CARGO").to_owned(), cargo_args, step.clone())], Path::new("."), None);
        if batch.interrupted {
            return Err(diagnostic(
                "verification interrupted",
                subject,
                "the build ahead of the budget was interrupted",
            ));
        }
        for (_, output) in batch.results {
            match output {
                Ok(output) if output.status.success() => {
                    compiled_crates += process::build_line_count(&output.stderr);
                    if is_test_prebuild {
                        if conformance_prebuild && number == 0 {
                            conformance_executable = prepared_library_test_executable(&output.stdout);
                        }
                        for executable in fresh_test_executables(&output.stdout) {
                            let mut warmup = Command::new(&executable);
                            without_package_environment(&mut warmup)
                                .args(["__xtask_prebuild_warmup__", "--exact", "--list"])
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null());
                            let _ = warmup.status();
                        }
                    }
                }
                Ok(output) => {
                    if is_test_prebuild {
                        eprint!("{}", String::from_utf8_lossy(&output.stderr));
                    } else {
                        print_cargo_failure(&output);
                    }
                    return Err(diagnostic(
                        "verification build failed",
                        subject,
                        &format!(
                            "the crate must build and lint clean before its loop is measured; `{}` exited with {}",
                            rerun_command(env!("CARGO"), args),
                            output.status
                        ),
                    ));
                }
                Err(error) => {
                    return Err(diagnostic(
                        "cargo could not be started",
                        subject,
                        &format!("the crate must build before its loop is measured; {error}"),
                    ));
                }
            }
        }
    }
    Ok(Prebuild {
        elapsed: started.elapsed(),
        compiled_crates,
        conformance_executable,
    })
}

#[cfg(test)]
mod tests {
    use super::super::{crate_case, crate_step_batches};
    use super::*;
    fn owned(arguments: &[&str]) -> Vec<String> {
        arguments.iter().map(|argument| (*argument).to_owned()).collect()
    }

    #[test]
    fn goldens_runs_tests_docs_and_clippy_in_one_batch() {
        let package = "rustfs-gateway-goldens";
        let batches = crate_step_batches(package);
        let lint = owned(&["clippy", "-p", package, "--all-targets", "--", "-D", "warnings"]);
        assert_eq!(
            batches,
            vec![vec![
                owned(&["test", "-p", package, "--tests"]),
                lint.clone(),
                owned(&["test", "-p", package, "--doc"]),
            ]]
        );
        assert_eq!(
            prebuild_commands(&batches, None),
            vec![owned(&["test", "-p", package, "--tests", "--no-run"]), lint]
        );
    }

    #[test]
    fn n_doc_tests_are_never_prebuilt_with_cargos_incompatible_no_run_flag() {
        let steps = vec![vec![owned(&["test", "-p", "rustfs-gateway-goldens", "--doc"])]];
        assert_eq!(
            prebuild_commands(&steps, None),
            vec![owned(&["test", "-p", "rustfs-gateway-goldens", "--tests", "--no-run"])]
        );
    }

    #[test]
    fn a_test_step_is_prebuilt_as_the_same_selection_without_its_filter_tail() {
        let steps = vec![vec![owned(&[
            "test",
            "-p",
            "rustfs-gateway-core",
            "--lib",
            "--test",
            "integration",
            "--",
            "--skip",
            "compile_fail::compile_time_contracts_are_not_openable",
        ])]];

        assert_eq!(
            prebuild_commands(&steps, None),
            vec![owned(&[
                "test",
                "-p",
                "rustfs-gateway-core",
                "--lib",
                "--test",
                "integration",
                "--no-run"
            ])]
        );
    }

    /// Neither a `check` of the same targets nor a `clippy` without its lint arguments prepares
    /// what the loop's Clippy step runs (rustfs/gateway#1264), so the step is prebuilt as itself.
    #[test]
    fn a_clippy_step_is_prebuilt_as_itself() {
        let step = owned(&["clippy", "-p", "rustfs-gateway-http", "--all-targets", "--", "-D", "warnings"]);

        assert_eq!(prebuild_commands(&[vec![step.clone()]], None), vec![step]);
    }

    #[test]
    fn the_crate_conformance_case_is_prebuilt_as_the_library_without_its_filter() {
        assert_eq!(
            prebuild_commands(&[], Some("c-sig-0001")),
            vec![owned(&["test", "-p", "rustfs-gateway-conformance", "--lib", "--no-run"])]
        );
        assert!(prebuild_commands(&[], None).is_empty());
    }

    #[test]
    fn a_prepared_conformance_library_uses_a_fresh_artifact_executable() {
        let manifest = Path::new("/repo/crates/conformance/Cargo.toml");
        let stream = concat!(
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/conformance/Cargo.toml","target":{"name":"rustfs_gateway_conformance","kind":["lib"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/rustfs_gateway_conformance-lib","fresh":true}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/conformance/Cargo.toml","target":{"name":"other","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/other","fresh":false}"#,
            "\n"
        );

        let executable = prepared_library_test_executable_with_loader(stream.as_bytes(), |path| {
            assert_eq!(path, manifest);
            manifest::parse_custom_harnesses("[package]\nname = \"rustfs-gateway-conformance\"\n").ok()
        });

        assert_eq!(executable, Some(PathBuf::from("/tmp/target/debug/deps/rustfs_gateway_conformance-lib")));
    }

    #[test]
    fn a_prepared_conformance_library_fails_closed_without_one_standard_library_artifact() {
        let manifest = Path::new("/repo/crates/conformance/Cargo.toml");
        let loader = |path: &Path| {
            assert_eq!(path, manifest);
            manifest::parse_custom_harnesses("[package]\nname = \"rustfs-gateway-conformance\"\n").ok()
        };
        let missing = r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/conformance/Cargo.toml","target":{"name":"other","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/other","fresh":false}"#;
        let duplicate = concat!(
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/conformance/Cargo.toml","target":{"name":"one","kind":["lib"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/one"}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/conformance/Cargo.toml","target":{"name":"two","kind":["lib"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/two"}"#
        );
        let custom_harness = |path: &Path| {
            assert_eq!(path, manifest);
            manifest::parse_custom_harnesses("[package]\nname = \"rustfs-gateway-conformance\"\n[lib]\nharness = false\n").ok()
        };

        assert_eq!(prepared_library_test_executable_with_loader(missing.as_bytes(), loader), None);
        assert_eq!(prepared_library_test_executable_with_loader(duplicate.as_bytes(), loader), None);
        assert_eq!(prepared_library_test_executable_with_loader(duplicate.as_bytes(), custom_harness), None);
    }

    #[test]
    fn a_step_that_is_neither_test_nor_clippy_is_not_prebuilt() {
        let steps = vec![vec![
            owned(&["bench", "-p", "rustfs-gateway-http"]),
            owned(&["doc", "-p", "rustfs-gateway-http"]),
        ]];

        assert!(prebuild_commands(&steps, None).is_empty());
    }

    #[test]
    fn nothing_after_the_filter_separator_reaches_the_prebuild_and_no_run_is_not_repeated() {
        let steps = vec![vec![
            owned(&[
                "test",
                "-p",
                "rustfs-gateway-sig",
                "--no-run",
                "--",
                "--skip",
                "timing::slow",
                "--exact",
            ]),
            owned(&["test", "-p", "rustfs-gateway-sig", "--", "--skip", "timing::other"]),
        ]];

        let commands = prebuild_commands(&steps, None);

        assert_eq!(commands, vec![owned(&["test", "-p", "rustfs-gateway-sig", "--no-run"])]);
        assert!(
            commands
                .iter()
                .flatten()
                .all(|argument| !argument.starts_with("--skip") && argument != "--exact")
        );
    }

    #[test]
    fn the_real_crate_scopes_prebuild_no_run_tests_and_their_clippy_steps_as_themselves() {
        for package in [
            "rustfs-gateway-core",
            "rustfs-gateway",
            "rustfs-gateway-server",
            "rustfs-gateway-fs",
            "rustfs-gateway-goldens",
            "xtask",
            "rustfs-gateway-sig",
        ] {
            let step_batches = crate_step_batches(package);
            let commands = prebuild_commands(&step_batches, crate_case(package));
            let kinds: Vec<&str> = commands.iter().map(|command| command[0].as_str()).collect();
            assert!(kinds.iter().all(|kind| *kind == "test" || *kind == "clippy"), "{package}: {kinds:?}");
            for command in commands.iter().filter(|command| command[0] == "test") {
                assert_eq!(command.last().map(String::as_str), Some("--no-run"), "{package}: {command:?}");
                assert!(command.iter().all(|argument| argument != "--"), "{package}: {command:?}");
            }
            let clippy_steps: Vec<&Vec<String>> = step_batches.iter().flatten().filter(|step| step[0] == "clippy").collect();
            assert!(!clippy_steps.is_empty(), "{package} has no clippy step to prebuild");
            for step in clippy_steps {
                assert!(commands.contains(step), "{package}: {step:?} is not prebuilt as itself in {commands:?}");
            }
        }
    }

    #[test]
    fn n_deferred_trybuild_and_timing_filters_never_leak_into_core_or_sig_prebuild() {
        assert_eq!(
            prebuild_commands(&crate_step_batches("rustfs-gateway-core"), crate_case("rustfs-gateway-core")),
            vec![
                owned(&["test", "-p", "rustfs-gateway-conformance", "--lib", "--no-run"]),
                owned(&[
                    "test",
                    "-p",
                    "rustfs-gateway-core",
                    "--lib",
                    "--test",
                    "integration",
                    "--no-run"
                ]),
                owned(&["clippy", "-p", "rustfs-gateway-core", "--all-targets", "--", "-D", "warnings"]),
            ]
        );
        assert_eq!(
            prebuild_commands(&crate_step_batches("rustfs-gateway-sig"), crate_case("rustfs-gateway-sig")),
            vec![
                owned(&["test", "-p", "rustfs-gateway-conformance", "--lib", "--no-run"]),
                owned(&["test", "-p", "rustfs-gateway-sig", "--no-run"]),
                owned(&["clippy", "-p", "rustfs-gateway-sig", "--all-targets", "--", "-D", "warnings"]),
            ]
        );
    }

    #[test]
    fn newly_linked_standard_harness_test_binaries_are_selected_with_package_and_kind_isolation() {
        let manifest_a = Path::new("/repo/crates/a/Cargo.toml");
        let manifest_b = Path::new("/repo/crates/b/Cargo.toml");
        let manifest_broken = Path::new("/repo/crates/broken/Cargo.toml");
        let manifest_a_toml = r#"
[package]
name = "crate-a"

[lib]
harness = false

[[bin]]
name = "crate-a"

[[test]]
name = "signature_text_allocations"
harness = false

[[bench]]
name = "shared_name"
harness = false

[[test]]
name = "shared_name"
"#;
        let manifest_b_toml = r#"
[package]
name = "crate-b"

[[test]]
name = "signature_text_allocations"
"#;

        let stream = concat!(
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"crate_a","kind":["lib"]},"profile":{"test":false},"executable":null,"fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"crate_a","kind":["lib"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/crate_a-lib","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"crate-a","kind":["bin"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/crate_a-bin","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"signature_text_allocations","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/signature_text_allocations-a","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"shared_name","kind":["bench"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/shared_name-bench","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"shared_name","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/shared_name-test","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/a/Cargo.toml","target":{"name":"shared_name","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/shared_name-test","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/b/Cargo.toml","target":{"name":"signature_text_allocations","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/signature_text_allocations-b","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/b/Cargo.toml","target":{"name":"cached_lib","kind":["lib"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/cached_lib-2","fresh":true}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/broken/Cargo.toml","target":{"name":"unparsed","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/unparsed-1","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"missing_manifest","kind":["test"]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/missing_manifest-1","fresh":false}"#,
            "\n",
            r#"{"reason":"compiler-artifact","manifest_path":"/repo/crates/b/Cargo.toml","target":{"name":"unknown_kind","kind":[]},"profile":{"test":true},"executable":"/tmp/target/debug/deps/unknown_kind-1","fresh":false}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
            "\n",
        );

        let mut load_counts: HashMap<PathBuf, usize> = HashMap::new();
        let executables = fresh_test_executables_with_loader(stream.as_bytes(), |path| {
            *load_counts.entry(path.to_path_buf()).or_default() += 1;
            if path == manifest_a {
                manifest::parse_custom_harnesses(manifest_a_toml).ok()
            } else if path == manifest_b {
                manifest::parse_custom_harnesses(manifest_b_toml).ok()
            } else {
                assert_eq!(path, manifest_broken);
                None
            }
        });

        assert_eq!(load_counts.get(manifest_a), Some(&1), "each manifest must be parsed once per step");
        assert_eq!(load_counts.get(manifest_b), Some(&1));
        assert_eq!(load_counts.get(manifest_broken), Some(&1));
        assert_eq!(
            executables,
            vec![
                PathBuf::from("/tmp/target/debug/deps/crate_a-bin"),
                PathBuf::from("/tmp/target/debug/deps/shared_name-test"),
                PathBuf::from("/tmp/target/debug/deps/signature_text_allocations-b"),
            ]
        );
    }

    #[test]
    fn real_workspace_manifests_classify_custom_and_standard_harnesses_accurately() {
        #[derive(Deserialize)]
        struct WorkspaceMetadata {
            packages: Vec<WorkspacePackage>,
            workspace_members: HashSet<String>,
        }
        #[derive(Deserialize)]
        struct WorkspacePackage {
            id: String,
            name: String,
            manifest_path: PathBuf,
        }

        let output = without_package_environment(&mut Command::new(env!("CARGO")))
            .args(["metadata", "--no-deps", "--format-version", "1"])
            .output()
            .expect("cargo metadata must start");
        assert!(output.status.success(), "cargo metadata exited with {}", output.status);
        let metadata: WorkspaceMetadata = serde_json::from_slice(&output.stdout).expect("valid cargo metadata JSON");

        let mut by_package = HashMap::new();
        let mut gateway_manifest = None;
        for package in metadata.packages {
            if !metadata.workspace_members.contains(&package.id) {
                continue;
            }
            let harnesses = load_custom_harnesses(&package.manifest_path)
                .unwrap_or_else(|error| panic!("workspace manifest for {} failed to parse: {error}", package.name));
            if package.name == "rustfs-gateway" {
                gateway_manifest = Some(package.manifest_path);
            }
            by_package.insert(package.name, harnesses);
        }

        let gateway = by_package.get("rustfs-gateway").expect("rustfs-gateway workspace member");
        assert!(gateway.is_custom_harness(TargetKind::Test, "signature_text_allocations"));
        assert!(gateway.is_custom_harness(TargetKind::Bench, "post_object"));
        assert!(!gateway.is_custom_harness(TargetKind::Test, "integration"));
        assert!(!gateway.is_custom_harness(TargetKind::Test, "socket_timing"));
        assert!(!gateway.is_custom_harness(TargetKind::Lib, "rustfs_gateway"));

        let core = by_package
            .get("rustfs-gateway-core")
            .expect("rustfs-gateway-core workspace member");
        assert!(core.is_custom_harness(TargetKind::Bench, "route"));
        assert!(core.is_custom_harness(TargetKind::Bench, "codec"));
        assert!(!core.is_custom_harness(TargetKind::Test, "integration"));

        let conformance = by_package
            .get("rustfs-gateway-conformance")
            .expect("rustfs-gateway-conformance workspace member");
        assert!(!conformance.is_custom_harness(TargetKind::Test, "list_allocations"));
        assert!(!conformance.is_custom_harness(TargetKind::Lib, "rustfs_gateway_conformance"));

        let xtask = by_package.get("xtask").expect("xtask workspace member");
        assert!(!xtask.is_custom_harness(TargetKind::Test, "xtask-integration"));
        assert!(!xtask.is_custom_harness(TargetKind::Bin, "xtask"));

        let gateway_manifest_json = serde_json::to_string(&gateway_manifest.expect("rustfs-gateway manifest path"))
            .expect("serialize gateway manifest path");
        let stream = format!(
            "{{\"reason\":\"compiler-artifact\",\"manifest_path\":{gateway_manifest_json},\"target\":{{\"name\":\"rustfs_gateway\",\"kind\":[\"lib\"]}},\"profile\":{{\"test\":true}},\"executable\":\"/tmp/gateway-lib\",\"fresh\":false}}\n\
             {{\"reason\":\"compiler-artifact\",\"manifest_path\":{gateway_manifest_json},\"target\":{{\"name\":\"integration\",\"kind\":[\"test\"]}},\"profile\":{{\"test\":true}},\"executable\":\"/tmp/gateway-integration\",\"fresh\":false}}\n\
             {{\"reason\":\"compiler-artifact\",\"manifest_path\":{gateway_manifest_json},\"target\":{{\"name\":\"socket_timing\",\"kind\":[\"test\"]}},\"profile\":{{\"test\":true}},\"executable\":\"/tmp/gateway-socket-timing\",\"fresh\":false}}\n\
             {{\"reason\":\"compiler-artifact\",\"manifest_path\":{gateway_manifest_json},\"target\":{{\"name\":\"signature_text_allocations\",\"kind\":[\"test\"]}},\"profile\":{{\"test\":true}},\"executable\":\"/tmp/gateway-sig-allocs\",\"fresh\":false}}\n\
             {{\"reason\":\"compiler-artifact\",\"manifest_path\":{gateway_manifest_json},\"target\":{{\"name\":\"post_object\",\"kind\":[\"bench\"]}},\"profile\":{{\"test\":true}},\"executable\":\"/tmp/gateway-post-bench\",\"fresh\":false}}\n"
        );
        assert_eq!(
            fresh_test_executables(stream.as_bytes()),
            vec![
                PathBuf::from("/tmp/gateway-lib"),
                PathBuf::from("/tmp/gateway-integration"),
                PathBuf::from("/tmp/gateway-socket-timing"),
            ]
        );
    }

    #[test]
    fn conformance_prebuild_keeps_the_library_and_allocation_harness_in_both_steps() {
        assert_eq!(
            prebuild_commands(&crate_step_batches("rustfs-gateway-conformance"), None),
            vec![
                owned(&[
                    "test",
                    "-p",
                    "rustfs-gateway-conformance",
                    "--lib",
                    "--test",
                    "list_allocations",
                    "--no-run"
                ]),
                owned(&[
                    "clippy",
                    "-p",
                    "rustfs-gateway-conformance",
                    "--lib",
                    "--test",
                    "list_allocations",
                    "--",
                    "-D",
                    "warnings"
                ]),
            ]
        );
    }

    #[test]
    fn compiled_crates_are_counted_from_cargo_lines_alone() {
        let stderr = b"   Compiling proc-macro2 v1.0.0\n     Running unittests\n   Compiling syn v2.0.0\nnote: Compiling is not a cargo line here\n";

        assert_eq!(process::build_line_count(stderr), 2);
        assert_eq!(process::build_line_count(b""), 0);
        assert_eq!(process::build_line_count(b"    Finished `test` profile\n"), 0);
    }

    /// `CARGO_TERM_COLOR=always`, as every CI job sets it, wraps the verb in SGR escapes.
    #[test]
    fn coloured_cargo_lines_are_counted() {
        let stderr = b"\x1b[1m\x1b[92m   Compiling\x1b[0m ring v0.17.14\n\x1b[1m\x1b[92m    Checking\x1b[0m xtask v0.1.4\n\x1b[1m\x1b[92m    Finished\x1b[0m `dev` profile\n";

        assert_eq!(process::build_line_count(stderr), 2);
    }

    /// A Clippy step builds the crates it lints and reports them as `Checking`.
    #[test]
    fn checking_lines_are_builds_too() {
        assert_eq!(process::build_line_count(b"    Checking rustfs-gateway-core v0.44.0\n"), 1);
    }

    #[test]
    fn n_lines_that_only_mention_a_verb_are_not_builds() {
        for stderr in [
            &b"note: Compiling is not a cargo line here\n"[..],
            b"warning: Checking this later\n",
            b"   Compilingx proc-macro2\n",
            b"   Checking\n",
            b"\x1b[1m   Finished\x1b[0m Compiling-free\n",
            b"test compiling_is_lowercase ... ok\n",
        ] {
            assert_eq!(process::build_line_count(stderr), 0, "{}", String::from_utf8_lossy(stderr));
        }
    }
}
