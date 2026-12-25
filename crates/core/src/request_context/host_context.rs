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
    /// The effective host `rustfs-gateway-http` decided once at acceptance.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.0.target.text[self.0.target.path_end..self.0.target.host_end]
    }

    /// The request target's scheme as the transport handed it over: present for an absolute-form
    /// HTTP/1.1 target and for an HTTP/2 request, absent for an origin-form target and for a
    /// detached context.
    ///
    /// For a handler that must rebuild the target it was sent — the RustFS adapter hands it to the
    /// legacy request URI (rustfs/gateway#1148). The host the request was routed and authorized by
    /// is [`Self::host`].
    #[must_use]
    pub fn target_scheme(&self) -> Option<&str> {
        let target = &self.0.target;
        target.scheme_end.map(|end| &target.text[target.host_end..end])
    }

    /// The request target's authority as the transport handed it over, for the reason
    /// [`Self::target_scheme`] is: present for an absolute-form HTTP/1.1 target and for an HTTP/2
    /// request with `:authority`, which carries no `Host` line.
    #[must_use]
    pub fn target_authority(&self) -> Option<&str> {
        self.0.target.authority_start.map(|start| &self.0.target.text[start..])
    }

    /// Attaches the [`HostClass`] and optional [`ExpressEndpointKind`] decided by the
    /// `HostResolver` for this request.
    #[must_use]
    pub fn with_host_context(mut self, host_class: HostClass, express_endpoint: Option<ExpressEndpointKind>) -> Self {
        self.0.host_class = host_class;
        self.0.express_endpoint = express_endpoint;
        self
    }

    /// Which endpoint family (`Standard`, `S3Express`, etc.) the request arrived on.
    #[must_use]
    pub const fn host_class(&self) -> HostClass {
        self.0.host_class
    }

    /// The S3 Express One Zone endpoint kind decided by the `HostResolver`, when the request
    /// arrived on an explicit S3 Express host.
    #[must_use]
    pub const fn express_endpoint(&self) -> Option<&ExpressEndpointKind> {
        self.0.express_endpoint.as_ref()
    }
}
