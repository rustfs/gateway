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

//! Signature, header lookup and governor allocation controls.
//!
//! Responsible for: rejecting temporary output allocations and altered client scope bytes across
//! ordinary, empty, boundary and extended scopes, with two independently hashed request fixtures
//! and both matching and deliberately different output observations; and rejecting redundant
//! canonical candidate path or method copies across single, dual, double-encoded and extension
//! fixtures against independent clones.
//! Authorizer probes compare closure routes. Governor probes count allocations and bound address-table storage.
//! NOT responsible for: HMAC verification, scope authorization, request-wide costs or time.
//! Upstream: the signature crate. Downstream: Cargo's standalone allocation-test target and the
//! resource ratchet. This process has no libtest monitor thread: even an exact, single-test
//! libtest child can allocate monitor bookkeeping inside a process-wide profiling window.
//! Fixed and dynamic header lookup checks share this process for the same reason.
//! The governor request constructor stays private, so this target imports the production module.
//! Its million-address RSS probe runs first, before other fixtures can warm allocator pages.

use http::{HeaderMap, HeaderValue, Method};
use rustfs_gateway_sig::{
    AmzDate, CanonicalCandidates, CanonicalRequest, CanonicalRequestSpec, CredentialScope, EmptyRegion, PathCandidate,
    PayloadMode, RawHost, RawPathFallback, RawQuery, RegionLength, RegionRule, ServiceReading, SignedHeaderSet,
    UriPathCandidates,
};

#[global_allocator]
static ALLOCATOR: dhat::Alloc = dhat::Alloc;

mod clock {
    pub(crate) use rustfs_gateway::{ManualMonotonic, MonotonicClock, MonotonicNow, SystemMonotonic};
}

#[allow(dead_code, unreachable_pub, unused_imports)] // Production API stays public in the library; this private import exercises only its decision path.
#[path = "../src/ext/governor.rs"]
mod governor;

#[path = "support/authorizer_request.rs"]
mod authorizer_request;
#[path = "governor_allocations.rs"]
mod governor_allocations;
#[path = "header_lookup_allocations.rs"]
mod header_lookup_allocations;
#[path = "static_header_allocations.rs"]
mod static_header_allocations;

const CALLS: u64 = 256;
const CASES: usize = 6;
const DATE: &str = "20150830T123600Z";
// SHA-256 computed with Python hashlib over literal canonical requests, independently of this
// crate's hash/hex routines. These are request digests, not signatures or expected signatures.
const DIGESTS: [&str; 2] = [
    "63a36edef107cae479e45f4df20bea8bfb8d79981ab84daa1f77772e8486f8d6",
    "7cf8539fc04cc55a0c47b016c1e4d3395d0104a2946dc91f5d4b160aa689edf5",
];

fn canonical(case: usize) -> CanonicalRequest {
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    let signed = SignedHeaderSet::parse_and_enforce("host", &headers, None).expect("a host-only allow-list");
    let (method, path) = if case.is_multiple_of(2) {
        (Method::GET, "/bucket/key")
    } else {
        (Method::PUT, "/bucket/other")
    };
    let paths = UriPathCandidates::new(path).expect("a static path");
    let query = RawQuery::new("");
    let host = RawHost::from_host_header(b"example.com").expect("a static host");
    CanonicalRequestSpec::new(
        &method,
        &paths,
        &query,
        &headers,
        &signed,
        &host,
        PayloadMode::Empty.canonical_payload_token(),
    )
    .candidates()
    .expect("canonical request candidates")
    .next()
    .expect("the first path candidate")
}

fn fixture(case: usize) -> (CredentialScope, String) {
    let (day, region, service) = match case {
        0 => ("20150830", String::from("us-east-1"), "s3"),
        1 => ("20150829", String::from("eu-west-1"), "s3"),
        2 => ("20150830", String::new(), "sts"),
        3 => ("20150830", "r".repeat(CredentialScope::MAX_REGION_LEN), "sts"),
        4 => ("20150830", "r".repeat(1024), "s3"),
        5 => ("20150830", String::from("us-east-1"), "\u{670d}\u{52a1}-\u{e9}"),
        _ => panic!("an unknown scope fixture"),
    };
    let scope_text = format!("{day}/{region}/{service}/aws4_request");
    let rule = RegionRule::STRICT
        .with_empty(EmptyRegion::Admitted)
        .with_length(RegionLength::Unbounded)
        .with_services(ServiceReading::AnyName);
    let scope = CredentialScope::parse_with(&format!("AKID/{scope_text}"), rule).expect("a client scope fixture");
    let digest = DIGESTS[case % 2];
    let expected = format!("AWS4-HMAC-SHA256\n{DATE}\n{scope_text}\n{digest}");
    (scope, expected)
}

fn cost(kind: usize) -> (u64, u64, u64) {
    let case = kind / 4;
    let request = canonical(case);
    let (scope, expected) = fixture(case);
    let different = fixture((case + 1) % CASES).1;
    let date = AmzDate::parse(DATE).expect("a static timestamp");
    let profiler = dhat::Profiler::builder().testing().build();
    let mut matched = 0_u64;
    for _ in 0..CALLS {
        // A measured heap sentinel in every mode detects an empty observation window. The
        // deliberately amplified mode below also rejects an observer stuck on one nonzero value.
        std::hint::black_box(Box::new([0_u8; 1]));
        let correct = match kind % 4 {
            0 => std::hint::black_box(expected.clone()) == expected,
            1 => {
                request
                    .string_to_sign(std::hint::black_box(&date), std::hint::black_box(&scope))
                    .text()
                    == expected
            }
            2 => {
                let owned = std::hint::black_box(expected.clone());
                std::hint::black_box(owned.clone()) == expected
            }
            3 => {
                request
                    .string_to_sign(std::hint::black_box(&date), std::hint::black_box(&scope))
                    .text()
                    == different
            }
            _ => unreachable!("a remainder below four"),
        };
        matched = matched.saturating_add(u64::from(correct));
    }
    let stats = dhat::HeapStats::get();
    drop(profiler);
    (stats.total_blocks, stats.total_bytes, matched)
}

/// One healthy output fixture plus five boundary/alternate-scope regressions refuse any extra
/// heap blocks or bytes beyond a single owned output. Actual values and both observer controls
/// must pass before the resource ceilings can be accepted.
fn string_to_sign_owns_only_its_final_text() {
    let rows: Vec<_> = (0..CASES * 4)
        .map(|kind| {
            let (blocks, bytes, matched) = cost(kind);
            vec![blocks, bytes, matched]
        })
        .collect();
    assert!(
        rows.iter().any(|row| row[2] == CALLS) && rows.iter().any(|row| row[2] == 0),
        "the value observer did not measure both matching and deliberately different outputs"
    );
    for (kind, row) in rows.iter().enumerate() {
        let expected = if kind % 4 == 3 { 0 } else { CALLS };
        assert_eq!(row[2], expected, "the value observer did not measure probe {kind}");
        assert!(row[0] >= CALLS, "the mandatory heap sentinels were not observed: {row:?}");
        assert!(row[1] >= CALLS, "the mandatory heap sentinel bytes were not observed: {row:?}");
    }
    for (case, rows) in rows.chunks_exact(4).enumerate() {
        let (control, actual, amplified) = (&rows[0], &rows[1], &rows[2]);
        assert!(
            amplified[0] > control[0],
            "case {case}: a deliberately copied output did not allocate more"
        );
        assert!(
            amplified[1] > control[1],
            "case {case}: a deliberately copied output did not allocate more bytes"
        );
        println!(
            "case {case}: {} blocks, {} bytes; control {} blocks, {} bytes",
            actual[0], actual[1], control[0], control[1]
        );
        assert!(actual[0] <= control[0], "case {case}: output construction added temporary heap blocks");
        assert!(
            actual[1] <= control[1],
            "case {case}: output construction allocated beyond its exact final bytes"
        );
    }
}

const CANDIDATE_PATH: &str = "/key/%7E";
const EXTENSION_METHOD: &str = "LONG-EXTENSION-METHOD-WITH-MORE-THAN-SIXTEEN-BYTES";
const CANDIDATE_MODES: usize = 12;

fn candidate_cost(kind: usize) -> (u64, u64, u64) {
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    let signed = SignedHeaderSet::parse_and_enforce("host", &headers, None).expect("a host-only list");
    let host = RawHost::from_host_header(b"example.com").expect("a fixture host");
    let single = UriPathCandidates::new(CANDIDATE_PATH)
        .expect("a respelled path")
        .with_raw_fallback(RawPathFallback::WithUnencodedBytes);
    let dual = UriPathCandidates::new(CANDIDATE_PATH).expect("a respelled path");
    let double = UriPathCandidates::double_encoded(CANDIDATE_PATH).expect("a double-encoded path");
    let extension = Method::from_bytes(EXTENSION_METHOD.as_bytes()).expect("a fixture extension method");
    let raw = CANDIDATE_PATH.to_owned();
    let double_decoded = double.decoded().to_owned();
    let single_decoded = single.decoded().to_owned();
    let query = RawQuery::new("");
    let spec = |method, paths| {
        CanonicalRequestSpec::new(
            method,
            paths,
            &query,
            &headers,
            &signed,
            &host,
            PayloadMode::Empty.canonical_payload_token(),
        )
    };
    let standard_single = spec(&Method::GET, &single);
    let standard_dual = spec(&Method::GET, &dual);
    let extended_single = spec(&extension, &single);
    let double_single = spec(&Method::GET, &double);
    let profiler = dhat::Profiler::builder().testing().build();
    let mut matched = 0_u64;
    for _ in 0..CALLS {
        let sentinel = std::hint::black_box(Box::new([0_u8; 1]));
        let correct = match kind {
            0 => std::hint::black_box(standard_single.candidates().expect("single candidates")).len() == 1,
            1 => std::hint::black_box(standard_dual.candidates().expect("dual candidates")).len() == 2,
            2 => std::hint::black_box(extended_single.candidates().expect("extension candidates")).len() == 1,
            3 => std::hint::black_box(Method::GET.clone()).as_str() == "GET",
            4 => std::hint::black_box(extension.clone()).as_str() == EXTENSION_METHOD,
            5 => std::hint::black_box(raw.clone()) == CANDIDATE_PATH,
            6 => sentinel[0] == 0,
            7 => std::hint::black_box(Box::new([0_u8; 1024]))[0] == 0,
            8 => std::hint::black_box(standard_single.candidates().expect("wrong observation candidates")).len() == 99,
            9 => std::hint::black_box(double_single.candidates().expect("double-encoded candidates")).len() == 1,
            10 => std::hint::black_box(double_decoded.clone()) == "/key/%257E",
            11 => std::hint::black_box(single_decoded.clone()) == "/key/~",
            _ => panic!("an unknown candidate probe"),
        };
        matched = matched.saturating_add(u64::from(correct));
    }
    let stats = dhat::HeapStats::get();
    drop(profiler);
    (stats.total_blocks, stats.total_bytes, matched)
}

fn candidate_rows() -> Vec<[u64; 3]> {
    let rows: Vec<_> = (0..CANDIDATE_MODES)
        .map(|kind| {
            let (blocks, bytes, matched) = candidate_cost(kind);
            [blocks, bytes, matched]
        })
        .collect();
    for (kind, row) in rows.iter().enumerate() {
        println!("candidate mode {kind}: {row:?}");
        assert_eq!(
            row[2],
            if kind == 8 { 0 } else { CALLS },
            "candidate probe {kind} observed the wrong shape"
        );
        assert!(row[0] >= CALLS, "candidate probe {kind} missed heap block sentinels");
        assert!(row[1] >= CALLS, "candidate probe {kind} missed heap byte sentinels");
    }
    for dimension in [0, 1] {
        assert!(
            rows[7][dimension] > rows[6][dimension],
            "candidate amplification missed dimension {dimension}"
        );
        assert!(rows[5][dimension] > rows[6][dimension], "raw path clone missed dimension {dimension}");
        assert!(
            rows[4][dimension] > rows[3][dimension],
            "extension method clone missed dimension {dimension}"
        );
    }
    rows
}

/// Reject copying an unused path: enabling the second spelling owes exactly its independent clone,
/// and `double_encoded` keeps a single path without copying the raw spelling.
fn candidate_paths_own_only_selected_spellings(rows: &[[u64; 3]]) {
    for dimension in [0, 1] {
        let selected = rows[1][dimension]
            .checked_sub(rows[0][dimension])
            .expect("two paths cannot cost less than one");
        let control = rows[5][dimension]
            .checked_sub(rows[6][dimension])
            .expect("the raw clone exceeds its sentinel");
        assert_eq!(
            selected, control,
            "candidate path storage copied an unselected spelling in dimension {dimension}"
        );
    }
    // `double_encoded` holds one path (`/key/%257E`, 10 bytes) rather than cloning `raw` (8 bytes).
    assert_eq!(rows[9][0], rows[0][0], "double_encoded candidate storage allocated an extra path block");
    let double_byte_delta = rows[9][1]
        .checked_sub(rows[0][1])
        .expect("longer double-encoded path cannot allocate fewer bytes");
    let control_byte_delta = rows[10][1]
        .checked_sub(rows[11][1])
        .expect("double-encoded path clone exceeds single decoded path clone");
    assert_eq!(
        double_byte_delta, control_byte_delta,
        "double_encoded candidate storage copied an unselected raw spelling"
    );
    assert_eq!(
        rows[1][0].checked_sub(rows[9][0]),
        rows[5][0].checked_sub(rows[6][0]),
        "dual paths must exceed double_encoded by exactly one path block per call"
    );
}

/// Reject an extra method text buffer: normalize standard and extension costs by Method clones.
fn candidate_methods_use_the_owned_method_type(rows: &[[u64; 3]]) {
    for dimension in [0, 1] {
        let standard = rows[0][dimension]
            .checked_sub(rows[3][dimension])
            .expect("the constructor exceeds its method control");
        let extension = rows[2][dimension]
            .checked_sub(rows[4][dimension])
            .expect("the constructor exceeds its method control");
        assert_eq!(
            standard, extension,
            "candidate method storage copied method text in dimension {dimension}"
        );
    }
}

fn owned_candidates(extension: bool, two: bool) -> CanonicalCandidates {
    let method = if extension {
        Method::from_bytes(EXTENSION_METHOD.as_bytes()).expect("a fixture extension method")
    } else {
        Method::GET
    };
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("example.com"));
    let signed = SignedHeaderSet::parse_and_enforce("host", &headers, None).expect("a host-only list");
    let host = RawHost::from_host_header(b"example.com").expect("a fixture host");
    let paths = UriPathCandidates::new(CANDIDATE_PATH).expect("a respelled path");
    let paths = if two {
        paths
    } else {
        paths.with_raw_fallback(RawPathFallback::WithUnencodedBytes)
    };
    let query = RawQuery::new("");
    CanonicalRequestSpec::new(
        &method,
        &paths,
        &query,
        &headers,
        &signed,
        &host,
        PayloadMode::Empty.canonical_payload_token(),
    )
    .candidates()
    .expect("owned candidate storage")
}

fn candidate_outputs(candidates: &mut CanonicalCandidates) -> Vec<(PathCandidate, String)> {
    candidates
        .map(|request| (request.path_candidate(), request.text().to_owned()))
        .collect()
}

/// Inputs have been dropped; clones before, during and after iteration retain owned byte-exact output.
fn owned_candidate_clones_keep_the_remaining_outputs() {
    const TAIL: &str = "\n\nhost:example.com\n\nhost\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    for (extension, two) in [(false, false), (false, true), (true, true)] {
        let method = if extension { EXTENSION_METHOD } else { "GET" };
        let mut expected = vec![(PathCandidate::Decoded, format!("{method}\n/key/~{TAIL}"))];
        if two {
            expected.push((PathCandidate::Raw, format!("{method}\n{CANDIDATE_PATH}{TAIL}")));
        }
        let mut original = owned_candidates(extension, two);
        let mut before = original.clone();
        assert_eq!(original.len(), expected.len(), "the total candidate count changed");
        assert!(!original.is_empty(), "owned candidates cannot be empty");
        assert_eq!(
            candidate_outputs(&mut before),
            expected,
            "the complete owned clone changed bytes or order"
        );
        let first = original.next().expect("one selected candidate");
        assert_eq!(
            (first.path_candidate(), first.text()),
            (expected[0].0, expected[0].1.as_str()),
            "the first owned output changed"
        );
        let mut during = original.clone();
        assert_eq!(
            candidate_outputs(&mut during),
            expected[1..],
            "the partial clone changed remaining output"
        );
        assert_eq!(
            candidate_outputs(&mut original),
            expected[1..],
            "iteration after cloning changed remaining output"
        );
        assert_eq!(original.len(), expected.len(), "len reports the original total after exhaustion");
        assert!(!original.is_empty(), "is_empty describes the selected set after exhaustion");
        assert!(original.next().is_none(), "the exhausted iterator produced an extra candidate");
        assert!(original.clone().next().is_none(), "the exhausted clone produced an extra candidate");
    }
}

fn candidate_storage_owns_only_selected_paths_and_method() {
    let rows = candidate_rows();
    candidate_paths_own_only_selected_spellings(&rows);
    candidate_methods_use_the_owned_method_type(&rows);
    owned_candidate_clones_keep_the_remaining_outputs();
}

/// Compare both routes outside libtest so its worker and monitor cannot affect the process-wide counts.
fn n_fallible_closure_routes_add_no_allocation() {
    use authorizer_request::request;
    use futures_util::FutureExt;
    use rustfs_gateway::{Authorizer, Decision, PolicySnapshot, RequestContext, ResourceShape, decide_with};

    const SHORT: usize = 16;
    const LONG: usize = 144;
    let authorizer = decide_with(|request| match request.resource {
        ResourceShape::Service => Decision::Allow,
        ResourceShape::Bucket => Decision::Deny,
        ResourceShape::Object => Decision::Indeterminate,
    });
    let snapshot = PolicySnapshot::empty();
    let context = RequestContext::new(rustfs_gateway::RequestNow::from_unix_seconds(0), &snapshot);
    let rows = [SHORT, LONG].map(|count| {
        let mut blocks = [0; 2];
        for (fallible, total) in [false, true].into_iter().zip(&mut blocks) {
            let profiler = dhat::Profiler::builder().testing().build();
            for _ in 0..count {
                for (shape, expected) in [
                    (ResourceShape::Service, Decision::Allow),
                    (ResourceShape::Bucket, Decision::Deny),
                    (ResourceShape::Object, Decision::Indeterminate),
                ] {
                    let question = request(None, shape);
                    let decision = if fallible {
                        authorizer
                            .authorize_route_result(&context, &question)
                            .now_or_never()
                            .expect("a synchronous decision")
                            .expect("a closure decision succeeds")
                    } else {
                        authorizer
                            .authorize_route(&context, &question)
                            .now_or_never()
                            .expect("a synchronous decision")
                    };
                    assert_eq!(decision, expected);
                }
            }
            *total = dhat::HeapStats::get().total_blocks;
            drop(profiler);
        }
        blocks
    });
    let legacy = rows[1][0] - rows[0][0];
    let fallible = rows[1][1] - rows[0][1];
    assert!(legacy >= (LONG - SHORT) as u64, "the allocator must observe the legacy route futures");
    assert_eq!(fallible, legacy, "fallible closure routes must keep one future per decision");
}

fn main() {
    // Keep the resident-memory probe ahead of fixtures that could warm allocator pages.
    governor_allocations::c_gov_0013_a_million_addresses_do_not_grow_memory();
    string_to_sign_owns_only_its_final_text();
    candidate_storage_owns_only_selected_paths_and_method();
    static_header_allocations::fixed_names_cost_only_borrowed_lookup();
    static_header_allocations::other_spellings_and_invalid_inputs_keep_their_meaning();
    static_header_allocations::an_empty_fixed_name_obeys_the_selected_policy();
    static_header_allocations::repeated_fixed_names_keep_both_lines();
    header_lookup_allocations::metadata_lookup_does_not_copy_its_parsed_name();
    header_lookup_allocations::invalid_lookup_names_remain_absent();
    header_lookup_allocations::repeated_header_values_keep_their_order();
    n_fallible_closure_routes_add_no_allocation();
    governor_allocations::c_gov_0001_the_synchronous_decision_path_allocates_nothing();
    governor_allocations::c_gov_0030_contended_decisions_allocate_nothing();
}
