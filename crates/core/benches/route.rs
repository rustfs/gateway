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

//! Allocation gates and reviewable timing records for compiled route lookup.
//!
//! Responsible for: checking allocations in route lookup and RustFS path validation and
//! printing their non-blocking wall-clock observations for `benches/baseline.json`.
//! NOT responsible for: routing semantics, query parsing, or a time-based CI threshold.
//! Upstream: the generated route entries and borrowed HTTP views. Downstream: benchmark evidence.

use std::hint::black_box;
use std::time::Instant;

use http::{HeaderMap, HeaderValue, Method};
use rustfs_gateway_core::codec::{legacy_rustfs_decodable, legacy_rustfs_target};
use rustfs_gateway_core::route::{
    CompiledRouter, HostClass, RouteBucket, RouteRequestParts, RouteTable, SHADOWING, TargetKind, generated_entries,
};
use rustfs_gateway_http::{HeaderView, Limits, QueryIndex, QueryView};
use rustfs_gateway_types::{NamePolicy, SlashPolicy};

const ITERATIONS: u32 = 1_000_000;

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

struct RequestFixture {
    method: Method,
    path: &'static str,
    target: TargetKind,
    query: &'static str,
    index: QueryIndex,
    headers: HeaderMap,
}

impl RequestFixture {
    fn new(method: Method, path: &'static str, target: TargetKind, query: &'static str) -> Self {
        let index = QueryIndex::parse(query, &Limits::default()).expect("the benchmark query is valid");
        Self {
            method,
            path,
            target,
            query,
            index,
            headers: HeaderMap::new(),
        }
    }

    fn parts(&self) -> RouteRequestParts<'_> {
        RouteRequestParts {
            method: &self.method,
            path: self.path,
            target: self.target,
            host_class: HostClass::Standard,
            arn_form: None,
            query: QueryView::new(self.query, &self.index),
            headers: HeaderView::new(&self.headers),
            host_named_bucket: false,
        }
    }
}

fn router() -> CompiledRouter {
    let entries = generated_entries().expect("the generated route entries parse");
    let table = RouteTable::build(entries, &SHADOWING).expect("the generated route table builds");
    CompiledRouter::compile(&table).expect("the generated route table compiles")
}

fn assert_zero_allocations(name: &str, action: impl FnOnce()) {
    let profiler = dhat::Profiler::builder().testing().build();
    action();
    let stats = dhat::HeapStats::get();
    drop(profiler);

    assert_eq!(stats.total_blocks, 0, "{name} allocated {} heap blocks", stats.total_blocks);
    assert_eq!(stats.total_bytes, 0, "{name} allocated {} heap bytes", stats.total_bytes);
    println!("{name}: 0 allocs");
}

fn record_time(name: &str, iterations: u32, mut action: impl FnMut()) {
    let started = Instant::now();
    for _ in 0..iterations {
        action();
    }
    let elapsed = started.elapsed();
    let nanos_per_iteration = elapsed.as_secs_f64() * 1_000_000_000.0 / f64::from(iterations);
    println!("{name}: {nanos_per_iteration:.3} ns/iteration ({iterations} iterations; record-only, non-blocking)");
}

fn main() {
    // The compile-time ceiling lives beside the type; this line only reports the measured size.
    println!("route/RouteBucket: {} bytes (ceiling 64)", size_of::<RouteBucket>());
    let router = router();
    let object = RequestFixture::new(Method::GET, "/bucket/key", TargetKind::Object, "");
    let mut put = RequestFixture::new(Method::PUT, "/bucket/key", TargetKind::Object, "");
    put.headers.insert("host", HeaderValue::from_static("storage.example"));
    put.headers
        .insert("content-type", HeaderValue::from_static("application/octet-stream"));
    put.headers.insert("x-amz-meta-note", HeaderValue::from_static("example"));
    let listing = RequestFixture::new(
        Method::GET,
        "/bucket",
        TargetKind::Bucket,
        "list-type=2&prefix=x&max-keys=1000&delimiter=%2F&encoding-type=url&continuation-token=t",
    );

    let unicode_path = format!("/photos/{}", "%E7%8C%AB".repeat(90));
    assert_zero_allocations("route/rustfs_unicode_path", || {
        legacy_rustfs_decodable(black_box(&unicode_path)).expect("a UTF-8 key");
    });
    assert_zero_allocations("route/rustfs_escaped_path", || {
        legacy_rustfs_decodable(black_box("/photos/a%20b%2Fc%25d")).expect("an escaped key");
    });
    let names = NamePolicy::default()
        .with_legacy_rustfs_key_floor()
        .with_slash_policy(SlashPolicy::RustfsLegacy)
        .with_legacy_rustfs_path_split();
    assert_zero_allocations("route/rustfs_escaped_key_target", || {
        let path = black_box("/photos/report%20%E9%9B%AA%2F2026.pdf");
        assert_eq!(legacy_rustfs_target(path, false, &names).expect("valid path"), TargetKind::Object);
    });
    let full_path = format!("/photos/{}", "%20".repeat(1024));
    assert_zero_allocations("route/rustfs_full_escaped_key_target", || {
        let path = black_box(full_path.as_str());
        assert_eq!(legacy_rustfs_target(path, false, &names).expect("valid path"), TargetKind::Object);
    });
    assert_zero_allocations("route/get_object_no_query", || {
        let op = router.resolve(&object.parts()).expect("the object request routes");
        assert_eq!(router.op_name(op), Some("GetObject"));
    });
    assert_zero_allocations("route/list_objects_v2_6params", || {
        let op = router.resolve(&listing.parts()).expect("the listing request routes");
        assert_eq!(router.op_name(op), Some("ListObjectsV2"));
    });

    record_time("route/get_object_no_query", ITERATIONS, || {
        black_box(router.resolve(black_box(&object.parts())));
    });
    record_time("route/put_object_with_headers", ITERATIONS, || {
        black_box(router.resolve(black_box(&put.parts())));
    });
    record_time("route/list_objects_v2_6params", ITERATIONS, || {
        black_box(router.resolve(black_box(&listing.parts())));
    });
}
