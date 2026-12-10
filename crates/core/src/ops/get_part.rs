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

//! `GetPart`: the bytes of one part of a multipart upload, in progress or completed.
//! Shares: nothing.
//!
//! Responsible for: the operation identity, security floor and authorization contract that
//! reserve `GET /{Bucket}/{Key+}?part&partNumber=N&uploadId=X`, plus the [`HasOperation`]
//! reverse mapping from its input type.
//! NOT responsible for: the wire bindings, generated into `generated/codec/ops/get_part.rs` from
//! `generated/ir/GetPart.json`; reading the part, reporting the upload's status, or deciding
//! `s3:GetIncompleteUpload` — those need the upload's state, which only the backend holds.
//! Upstream: `rustfs-gateway-types`' generated dto. Downstream: `crate::registry` and routing.
//!
//! # Why the route matters before any backend implements it
//!
//! A part read carries `uploadId`, which ListParts accepts, and `partNumber`, which GetObject
//! accepts. Without its own row the request would be answered with the upload's part listing,
//! or — for a backend that routes on `partNumber` alone — with the committed object's bytes.
//! The row lets a backend that has no handler answer `NotImplemented` instead.

use rustfs_gateway_sig::{OperationFloor, SigService};
use rustfs_gateway_types::dto::{GetPart, GetPartInput, GetPartOutput};

use crate::op::{AuthRequirement, HasOperation, Operation, OperationOrigin, ResourceShape, StandardOperation};
use crate::registry::OperationSpec;

/// What this operation requires once routing has selected the part subresource.
///
/// `partNumber` and `uploadId` are routing discriminators, so a request without them never
/// reaches this spec. `s3:GetObject` is the floor every part read needs; a read of an upload that
/// is still in progress also needs `s3:GetIncompleteUpload`, which the backend checks because the
/// upload's state is not on the request.
static SPEC: OperationSpec = OperationSpec::standard("GetPart")
    .required_params(&[])
    .auth(AuthRequirement::new("s3:GetObject", ResourceShape::Object))
    .build();

/// Part reads use the S3 signature service and stream their binary response.
static FLOOR: OperationFloor = OperationFloor::builtin("GetPart", SigService::S3);

impl Operation for GetPart {
    const NAME: &'static str = "GetPart";
    const ORIGIN: OperationOrigin = OperationOrigin::Standard(StandardOperation::TOKEN);

    type Input = GetPartInput;
    type Output = GetPartOutput;
    type DerivedResources = crate::authz::NoDerived;

    fn derive_resources(_input: &Self::Input) -> Result<Self::DerivedResources, crate::authz::DerivedResourceError> {
        Ok(crate::authz::NoDerived)
    }

    fn seal_derived_input(_input: &mut Self::Input) {}

    fn spec() -> &'static OperationSpec {
        &SPEC
    }

    fn floor() -> &'static OperationFloor {
        &FLOOR
    }
}

impl HasOperation for GetPartInput {
    type Op = GetPart;
}
