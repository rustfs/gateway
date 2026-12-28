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

//! Unit tests for the external-suite launcher's command line and identity banner.
//!
//! Responsible for: proving option parsing rejects malformed input and that the served identity
//! set and banner lines contain no signing secrets.
//! NOT responsible for: the server assembly (`service::tests`) or external-suite results.
//! Upstream: `main::{parse_options, identity_lines}`. Downstream: nothing.

use super::{identity_lines, parse_options};

#[test]
fn an_option_without_its_value_is_refused() {
    assert!(parse_options(["--port"]).is_err());
    assert!(parse_options(["--data"]).is_err());
    assert!(parse_options(["--alt-access-key"]).is_err());
    assert!(parse_options(["--lc-debug-interval"]).is_err());
}

#[test]
fn an_unknown_option_is_refused() {
    assert!(parse_options(["--listen-everywhere"]).is_err());
}

#[test]
fn a_non_numeric_port_is_refused() {
    assert!(parse_options(["--port", "nine-thousand"]).is_err());
}

#[test]
fn the_parsed_address_uses_both_host_and_port() {
    let options = parse_options(["--host", "127.0.0.1", "--port", "0"]).expect("a valid option pair");
    assert_eq!(options.address.port(), 0);
    assert!(options.address.ip().is_loopback());
}

/// Positive — the full two-identity command line reaches the served identity set.
#[test]
fn both_identities_reach_the_served_set() {
    let options = parse_options([
        "--access-key",
        "MAIN",
        "--secret-key",
        "main-secret",
        "--owner-id",
        "s3gate-main",
        "--display-name",
        "s3gate-main",
        "--alt-access-key",
        "ALT",
        "--alt-secret-key",
        "alt-secret",
        "--alt-owner-id",
        "s3gate-alt",
        "--alt-display-name",
        "s3gate-alt",
    ])
    .expect("two distinct identities");
    assert_eq!(options.accounts.owner_of("MAIN"), Some("s3gate-main"));
    assert_eq!(options.accounts.owner_of("ALT"), Some("s3gate-alt"));
    assert_eq!(options.accounts.all().count(), 2);
}

/// Positive — the tenant flags reach the served set as a third principal, and the banner names
/// it `tenant`, which is the role ci/s3tests/run.sh configures `[s3 tenant]` with.
#[test]
fn the_tenant_identity_reaches_the_served_set() {
    let options = parse_options([
        "--access-key",
        "MAIN",
        "--secret-key",
        "main-secret",
        "--alt-access-key",
        "ALT",
        "--alt-secret-key",
        "alt-secret",
        "--tenant-access-key",
        "TENANT",
        "--tenant-secret-key",
        "tenant-secret",
        "--tenant-owner-id",
        "s3gate-tenant",
        "--tenant-display-name",
        "s3gate-tenant",
    ])
    .expect("three distinct identities");
    assert_eq!(options.accounts.owner_of("TENANT"), Some("s3gate-tenant"));
    assert_eq!(options.accounts.all().count(), 3);
    let lines = identity_lines(&options.accounts);
    assert_eq!(
        lines.last().map(String::as_str),
        Some("compat-sut identity tenant access-key TENANT owner-id s3gate-tenant display-name s3gate-tenant")
    );
    assert!(parse_options(["--tenant-access-key"]).is_err());
}

/// Negative — two identities that collapse into one principal are refused at the command line,
/// before anything can be measured against them.
#[test]
fn n_a_collapsed_second_identity_is_refused_at_the_command_line() {
    assert!(
        parse_options([
            "--access-key",
            "SAME",
            "--secret-key",
            "main-secret",
            "--alt-access-key",
            "SAME",
            "--alt-secret-key",
            "alt-secret",
        ])
        .is_err()
    );
    assert!(
        parse_options([
            "--access-key",
            "MAIN",
            "--secret-key",
            "main-secret",
            "--owner-id",
            "one-account",
            "--alt-access-key",
            "ALT",
            "--alt-secret-key",
            "alt-secret",
            "--alt-owner-id",
            "one-account",
        ])
        .is_err()
    );
}

/// Negative — a recording without a provenance source, or a source without a recording, is
/// refused at the command line.
#[test]
fn n_corpus_recording_flags_are_refused_alone() {
    assert!(parse_options(["--corpus-record", "out.jsonl"]).is_err());
    assert!(parse_options(["--corpus-src", "handwritten:gateway"]).is_err());
    assert!(parse_options(["--corpus-record"]).is_err());
}

/// Negative — in a build without the feature, asking to record stops the launcher instead of
/// serving unrecorded.
#[cfg(not(feature = "corpus-record"))]
#[test]
fn n_recording_is_refused_by_a_build_without_the_feature() {
    let options = parse_options(["--corpus-record", "out.jsonl", "--corpus-src", "handwritten:gateway"])
        .expect("a complete recording request");
    assert!(crate::corpus::recorder(&options).is_err());
    assert!(crate::corpus::recorder(&parse_options(["--data", "."]).expect("a valid line")).is_ok_and(|none| none.is_none()));
}

/// Negative — a zero-second lifecycle day is refused; every object would be born expired.
#[test]
fn n_a_zero_lifecycle_debug_interval_is_refused() {
    assert!(parse_options(["--lc-debug-interval", "0"]).is_err());
    assert!(parse_options(["--lc-debug-interval", "a-while"]).is_err());
}

/// Positive — the flag is off unless it is given, and on with the seconds that were given.
#[test]
fn the_lifecycle_debug_interval_is_absent_until_it_is_given() {
    assert!(
        parse_options(["--data", "."])
            .expect("a valid line")
            .lifecycle_debug_interval
            .is_none()
    );
    assert_eq!(
        parse_options(["--lc-debug-interval", "10"])
            .expect("a valid line")
            .lifecycle_debug_interval
            .map(|interval| interval.as_secs()),
        Some(10)
    );
}

/// Positive — the banner names each identity's owner id and display name, per identity.
#[test]
fn the_banner_names_each_identitys_owner_and_display_name() {
    let options = parse_options([
        "--access-key",
        "MAIN",
        "--secret-key",
        "main-secret",
        "--owner-id",
        "s3gate-main",
        "--display-name",
        "Main Fixture Owner",
        "--alt-access-key",
        "ALT",
        "--alt-secret-key",
        "alt-secret",
        "--alt-owner-id",
        "s3gate-alt",
        "--alt-display-name",
        "Alt Fixture Owner",
    ])
    .expect("two distinct identities");
    let lines = identity_lines(&options.accounts);
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        "compat-sut identity main access-key MAIN owner-id s3gate-main display-name Main Fixture Owner"
    );
    assert_eq!(
        lines[1],
        "compat-sut identity alt access-key ALT owner-id s3gate-alt display-name Alt Fixture Owner"
    );
}

/// Positive — `--external` keeps the listener, TLS and probe flags and names the endpoint.
#[test]
fn external_keeps_the_listener_and_probe_flags() {
    let options = parse_options([
        "--external",
        "http://127.0.0.1:9000/",
        "--host",
        "127.0.0.1",
        "--port",
        "0",
        "--probe-log",
        "probe.jsonl",
    ])
    .expect("an observer command line");
    assert_eq!(options.external.as_ref().map(|upstream| upstream.authority()), Some("127.0.0.1:9000"));
    assert!(options.probe_log.is_some());
    assert!(parse_options(["--data", "."]).expect("a launcher line").external.is_none());
}

/// Negative — every flag that configures the backend is refused beside `--external`: the
/// observer starts no backend, so a credential, a data root or a lifecycle cadence given to it
/// would be a precondition the endpoint never saw.
#[test]
fn n_external_refuses_every_backend_flag() {
    for (flag, value) in [
        ("--data", "."),
        ("--access-key", "MAIN"),
        ("--secret-key", "secret"),
        ("--owner-id", "owner"),
        ("--display-name", "owner"),
        ("--alt-access-key", "ALT"),
        ("--alt-secret-key", "secret"),
        ("--alt-owner-id", "alt"),
        ("--alt-display-name", "alt"),
        ("--tenant-access-key", "TENANT"),
        ("--tenant-secret-key", "secret"),
        ("--tenant-owner-id", "tenant"),
        ("--tenant-display-name", "tenant"),
        ("--lc-debug-interval", "10"),
        ("--region", "us-east-1"),
        ("--corpus-record", "out.jsonl"),
        ("--corpus-src", "handwritten:gateway"),
        ("--server-domains", "s3.local"),
        ("--register-only", "ListBuckets"),
    ] {
        let refused = parse_options(["--external", "http://127.0.0.1:9000", flag, value]);
        let error = refused
            .err()
            .unwrap_or_else(|| panic!("{flag} was accepted beside --external"));
        assert!(error.to_string().contains(flag), "{flag}: {error}");
    }
}

/// The MinIO checksum waiver is off unless the launcher asks for it, and an observer has no
/// backend whose checksum requirement it could waive.
#[test]
fn the_minio_checksum_waiver_is_opt_in_and_refused_by_external() {
    assert!(
        !parse_options(["--data", "."])
            .expect("a launcher line")
            .accept_minio_client_checksum_omissions
    );
    assert!(
        parse_options(["--data", ".", "--accept-minio-client-checksum-omissions"])
            .expect("the launcher option")
            .accept_minio_client_checksum_omissions
    );
    let refused = parse_options([
        "--external",
        "http://127.0.0.1:9000",
        "--accept-minio-client-checksum-omissions",
    ]);
    assert!(refused.is_err(), "an observer cannot apply the launcher's checksum waiver");
}

/// Negative — an endpoint the observer cannot forward to as given is refused before anything
/// is bound: only `http://host:port`, with no path, query or credentials.
#[test]
fn n_external_refuses_an_endpoint_it_cannot_forward_to() {
    for endpoint in [
        "",
        "127.0.0.1:9000",
        "https://127.0.0.1:9000",
        "ftp://127.0.0.1:9000",
        "http://127.0.0.1",
        "http://127.0.0.1:",
        "http://127.0.0.1:port",
        "http://127.0.0.1:99999",
        "http://:9000",
        "http://127.0.0.1:9000/bucket",
        "http://127.0.0.1:9000?x=1",
        "http://user:secret@127.0.0.1:9000",
    ] {
        assert!(parse_options(["--external", endpoint]).is_err(), "--external {endpoint:?} was accepted");
    }
    assert!(parse_options(["--external"]).is_err());
}

/// Negative — no banner line may carry a signing secret. This launcher's stdout is captured to
/// a file and attached to a CI run as an artifact.
#[test]
fn n_no_banner_line_carries_a_secret() {
    let options = parse_options([
        "--access-key",
        "MAIN",
        "--secret-key",
        "main-secret-value",
        "--alt-access-key",
        "ALT",
        "--alt-secret-key",
        "alt-secret-value",
    ])
    .expect("two distinct identities");
    for line in identity_lines(&options.accounts) {
        assert!(!line.contains("main-secret-value"), "{line}");
        assert!(!line.contains("alt-secret-value"), "{line}");
    }
}
