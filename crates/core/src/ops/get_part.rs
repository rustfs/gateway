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
//! `generated/ir/GetPart.json`; reading the part or reporting the upload's status.
//! Upstream: `rustfs-gateway-types`' generated dto. Downstream: `crate::registry` and routing.
//!
//! Without its own row the request is ListParts (`uploadId`) or GetObject (`partNumber`), so a
//! backend with no handler would answer with a part listing or the committed object.

use rustfs_gateway_sig::{OperationFloor, SigService};
use rustfs_gateway_types::dto::{GetPart, GetPartInput, GetPartOutput};

use crate::op::{AuthRequirement, HasOperation, Operation, OperationOrigin, ResourceShape, StandardOperation};
use crate::registry::OperationSpec;

/// All three actions, always. AWS needs `s3:GetIncompleteUpload` only while the upload is in
/// progress and `s3:GetObjectVersion` only for a versioned object or upload, but the gateway
/// sees neither state, so it asks for all three before any bytes are read rather than trust
/// every backend to check: stricter than AWS for the other cases, never weaker.
static SPEC: OperationSpec = OperationSpec::standard("GetPart")
    .required_params(&[])
    .auth(AuthRequirement::all_of(
        &["s3:GetObject", "s3:GetIncompleteUpload", "s3:GetObjectVersion"],
        ResourceShape::Object,
    ))
    .build();

/// SigV2 does not sign `part`, so a SigV2 request could gain or lose it in flight and switch
/// between GetPart and ListParts. GetPart is new and has no SigV2 clients.
static FLOOR: OperationFloor = OperationFloor::builtin("GetPart", SigService::S3).refuse_sigv2_under_every_policy();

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
