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

//! Host-classification accessors and builders on [`super::RequestContextView`].
//!
//! Responsible for: attaching and reading [`HostClass`] and [`ExpressEndpointKind`] on a handler's
//! [`super::RequestContextView`] so S3 Express handlers can distinguish regional control, zonal
//! data, access point, and standard REST endpoints without re-parsing the `Host` header.
//! NOT responsible for: resolving hosts (`rustfs-gateway`'s `HostResolver`) or making routing
//! decisions.
//! Upstream: [`super`]. Downstream: `rustfs-gateway` service pipeline and operation handlers.

use crate::route::{ExpressEndpointKind, HostClass};

use super::RequestContextView;

impl RequestContextView {
    /// Attaches the [`HostClass`] and optional [`ExpressEndpointKind`] decided by the
    /// `HostResolver` for this request.
    #[must_use]
    pub fn with_host_context(mut self, host_class: HostClass, express_endpoint: Option<ExpressEndpointKind>) -> Self {
        self.host_class = host_class;
        self.express_endpoint = express_endpoint;
        self
    }

    /// Which endpoint family (`Standard`, `S3Express`, etc.) the request arrived on.
    #[must_use]
    pub const fn host_class(&self) -> HostClass {
        self.host_class
    }

    /// The S3 Express One Zone endpoint kind decided by the `HostResolver`, when the request
    /// arrived on an explicit S3 Express host.
    #[must_use]
    pub const fn express_endpoint(&self) -> Option<&ExpressEndpointKind> {
        self.express_endpoint.as_ref()
    }
}
