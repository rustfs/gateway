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

//! Path-style addressing options on `NamePolicy`.
//! Responsible for: selecting the bucket boundary and the validator for copy-source buckets.
//! NOT responsible for: decoding names or applying the key and bucket floors.
//! Upstream: the host's naming policy. Downstream: request routing and copy-source parsing.

use super::{NamePolicy, PathSplit};

impl NamePolicy {
    /// The same policy with legacy RustFS's path split ([`PathSplit::RustfsLegacy`]): the path is
    /// decoded as a whole before the bucket is split from it.
    #[must_use]
    pub fn with_legacy_rustfs_path_split(self) -> Self {
        Self {
            path_split: PathSplit::RustfsLegacy,
            copy_bucket_validator: true,
            ..self
        }
    }

    /// Where a path-style request's bucket ends.
    #[must_use]
    pub fn path_split(&self) -> PathSplit {
        self.path_split
    }

    /// Apply the deployment's bucket validator to path-form copy sources. Existing buckets
    /// can remain readable when new bucket creation has stricter rules. ARN rules are unchanged.
    #[must_use]
    pub fn with_bucket_validator_for_copy_sources(self) -> Self {
        Self {
            copy_bucket_validator: true,
            ..self
        }
    }

    /// Whether a path-form copy source uses the request bucket validator.
    #[must_use]
    pub fn uses_bucket_validator_for_copy_sources(&self) -> bool {
        self.copy_bucket_validator
    }
}
