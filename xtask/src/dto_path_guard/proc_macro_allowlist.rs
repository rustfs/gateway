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

//! Reviewed-safe workspace proc-macro trust boundary.
//!
//! Responsible for: recognizing an exact, source-hash-pinned workspace proc-macro crate whose
//! generated tokens are reviewed safe for the path boundary. Any source change invalidates the
//! trust entry and falls back to the fail-closed static analyzer. NOT responsible for: proc-macro
//! body scanning, invocation resolution, or Cargo oracle coverage. Upstream: package metadata and
//! active source files. Downstream: `proc_macro_risk.rs`.

use super::package_scan::PackageInfo;

struct TrustedProcMacro {
    crate_rel: &'static str,
    package: &'static str,
    source_fnv1a64: &'static str,
    rationale: &'static str,
}

const TRUSTED_WORKSPACE_PROC_MACROS: &[TrustedProcMacro] = &[TrustedProcMacro {
    crate_rel: "crates/macros",
    package: "rustfs-gateway-macros",
    source_fnv1a64: "aa922c6f5583be3f",
    rationale: "handlers only forwards cfg/cfg_attr methods and generates registration boilerplate; the Cargo oracle covers its expansions",
}];

fn active_source_digest(active: &[(String, String)]) -> String {
    let mut files: Vec<&(String, String)> = active.iter().collect();
    files.sort_by(|left, right| left.0.cmp(&right.0));
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for (relative, source) in files {
        feed(relative.as_bytes());
        feed(&[0]);
        feed(source.as_bytes());
        feed(&[0]);
    }
    format!("{hash:016x}")
}

pub(super) fn trusted_workspace_proc_macro(package: &PackageInfo, active: &[(String, String)]) -> Option<&'static str> {
    let digest = active_source_digest(active);
    TRUSTED_WORKSPACE_PROC_MACROS
        .iter()
        .find(|entry| entry.crate_rel == package.crate_rel && entry.package == package.name && entry.source_fnv1a64 == digest)
        .map(|entry| entry.rationale)
}
