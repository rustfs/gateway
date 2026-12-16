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

//! Responsible for: building a shared route question for authorizer tests.
//! NOT responsible for: evaluating or checking the decision.
//! Upstream: the caller identity and resource shape supplied by tests.
//! Downstream: authorizer behavior and allocation tests.

use rustfs_gateway::{AuthzRequest, Identity, ResourceShape, TargetOrigin};

pub(super) fn request<'a>(caller: Option<&'a Identity>, shape: ResourceShape) -> AuthzRequest<'a> {
    AuthzRequest {
        operation: "example:Ping",
        action: "example:Ping",
        resource: shape,
        bucket: None,
        key: None,
        copy_source_identity: None,
        version_id: None,
        route_action: "example:Ping",
        route_bucket: None,
        route_key: None,
        identity: caller,
        target_origin: TargetOrigin::Path,
        subject: None,
    }
}
