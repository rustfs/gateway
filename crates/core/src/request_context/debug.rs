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

//! Audit-safe `Debug` formatting for [`super::RequestContextView`].
//!
//! Responsible for: rendering [`super::RequestContextView`] and header-name lists without exposing
//! header values, query strings, or secrets.
//! NOT responsible for: building request contexts or redacting log lines elsewhere.
//! Upstream: [`super`]. Downstream: diagnostic formatting of `RequestContextView`.

use core::fmt;

use http::HeaderMap;

use super::RequestContextView;

/// Prints the header names only: a value may be a signature, a session token or an SSE-C key.
struct HeaderNames<'a>(&'a HeaderMap);

impl fmt::Debug for HeaderNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.keys()).finish()
    }
}

impl fmt::Debug for RequestContextView {
    /// Hand-written and audit-shaped. No header value and no query is printed, because a presigned
    /// query carries a signature and a session token, and a header may carry either or an SSE-C
    /// key; the principal prints its access key id and redacts any secret.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestContextView")
            .field("operation", &self.0.operation)
            .field("method", &self.0.method)
            .field("version", &self.0.version)
            .field("raw_path", &self.raw_path())
            .field("raw_query_bytes", &self.0.raw_query.len())
            .field("host", &self.host())
            .field("target_scheme", &self.target_scheme())
            .field("target_authority", &self.target_authority().is_some())
            .field("addressed", &self.0.addressed)
            .field("host_class", &self.0.host_class)
            .field("express_endpoint", &self.0.express_endpoint)
            .field("header_names", &HeaderNames(&self.0.headers))
            .field("principal", &self.0.principal)
            .field("bearer", &self.0.bearer)
            .field("header_token", &self.0.header_token)
            .field("path_params", &self.0.path_params)
            .field("subjects", &self.0.subjects)
            .finish()
    }
}
