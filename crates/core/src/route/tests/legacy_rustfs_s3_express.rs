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

//! Legacy RustFS operation selection controls for S3 Express endpoints.
//!
//! Responsible for: verifying [`super::legacy_rustfs_selection`] routes `GET /` on
//! `HostClass::S3Express` to `ListDirectoryBuckets` without requiring `x-id` while preserving
//! `ListBuckets` on `HostClass::Standard`, explicit `x-id`, and extension query precedence.
//! NOT responsible for: non-Express legacy RustFS selection (`legacy_rustfs.rs`) or the full
//! gateway pipeline (`rustfs-gateway`).
//! Upstream: the parent `legacy_rustfs` module. Downstream: nothing; this is a leaf test module.

use super::*;
use crate::route::RequestShape;
use crate::route::selector::{HostClass, TargetKind};
use http::Method;

/// Positive & negative — `GET /` on `HostClass::S3Express` routes to `ListDirectoryBuckets`
/// without requiring `x-id`, while `HostClass::Standard` stays `ListBuckets` and explicit `x-id`
/// or extension queries (`?events`) retain precedence.
#[test]
fn s3_express_get_service_selects_list_directory_buckets_without_x_id() {
    let select_on = |host_class: HostClass, query: &str| {
        let shape = RequestShape {
            method: Method::GET,
            path: "/".to_owned(),
            target: TargetKind::Service,
            host_class,
            arn_form: None,
            query: query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| match pair.split_once('=') {
                    Some((key, value)) => (key.to_owned(), value.to_owned()),
                    None => (pair.to_owned(), String::new()),
                })
                .collect(),
            headers: Vec::new(),
        };
        #[allow(clippy::expect_used, reason = "every fixture here is a request the wire accepts")]
        let materialised = shape.materialise().expect("an acceptable request");
        legacy_rustfs_selection(&materialised.parts())
    };

    assert_eq!(select_on(HostClass::S3Express, ""), LegacySelection::Selected("ListDirectoryBuckets"));
    assert_eq!(
        select_on(HostClass::S3Express, "max-directory-buckets=10&continuation-token=tok"),
        LegacySelection::Selected("ListDirectoryBuckets")
    );
    assert_eq!(
        select_on(HostClass::S3Express, "x-id=ListBuckets"),
        LegacySelection::Selected("ListBuckets")
    );
    assert_eq!(
        select_on(HostClass::S3Express, "events=s3:ObjectCreated:*"),
        LegacySelection::Selected("rustfs:ListenNotification")
    );
    assert_eq!(select_on(HostClass::Standard, ""), LegacySelection::Selected("ListBuckets"));
    assert_eq!(
        select_on(HostClass::Standard, "x-id=ListDirectoryBuckets"),
        LegacySelection::Selected("ListDirectoryBuckets")
    );
    assert_eq!(
        select_on(HostClass::S3Express, "x-id=ListDirectoryBuckets"),
        LegacySelection::Selected("ListDirectoryBuckets")
    );

    // RenameObject requires HostClass::S3Express on both `?renameObject` and `?x-id=RenameObject`.
    let select_put_obj = |host_class: HostClass, query: &str| {
        let shape = RequestShape {
            method: Method::PUT,
            path: "/b/k".to_owned(),
            target: TargetKind::Object,
            host_class,
            arn_form: None,
            query: query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| match pair.split_once('=') {
                    Some((key, value)) => (key.to_owned(), value.to_owned()),
                    None => (pair.to_owned(), String::new()),
                })
                .collect(),
            headers: Vec::new(),
        };
        #[allow(clippy::expect_used, reason = "every fixture here is a request the wire accepts")]
        let materialised = shape.materialise().expect("an acceptable request");
        legacy_rustfs_selection(&materialised.parts())
    };
    assert_eq!(
        select_put_obj(HostClass::S3Express, "renameObject"),
        LegacySelection::Selected("RenameObject")
    );
    assert_eq!(
        select_put_obj(HostClass::S3Express, "x-id=RenameObject"),
        LegacySelection::Selected("RenameObject")
    );
    assert_eq!(select_put_obj(HostClass::Standard, "renameObject"), LegacySelection::Unknown);
    assert_eq!(select_put_obj(HostClass::Standard, "x-id=RenameObject"), LegacySelection::Undeclared);
}
