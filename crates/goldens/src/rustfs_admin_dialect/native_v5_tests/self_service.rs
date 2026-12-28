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

//! Caller-scoped account writes in the signed request suite.
//!
//! Responsible for: recording the bytes delivered to each self-service handler.
//! NOT responsible for: validating passwords, OTPs or IAM permissions.
//! Upstream: the native admin dialect. Downstream: signed body and caller assertions.

use super::{Admin, Arc, RecordedJson, ServiceBuilder};
pub(super) use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    post_v5_account_change_password as password, post_v5_account_mfa_activate as activate,
    post_v5_account_mfa_disable as disable, post_v5_account_mfa_enroll as enroll,
    post_v5_account_mfa_regenerate_recovery_codes as recovery_codes,
};

pub(super) fn records_json(operation: &str) -> bool {
    matches!(
        operation,
        password::NAME | enroll::NAME | activate::NAME | disable::NAME | recovery_codes::NAME
    )
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    builder
        .register::<password::PostV5AccountChangePassword, _>(recorder())
        .register::<enroll::PostV5AccountMfaEnroll, _>(recorder())
        .register::<activate::PostV5AccountMfaActivate, _>(recorder())
        .register::<disable::PostV5AccountMfaDisable, _>(recorder())
        .register::<recovery_codes::PostV5AccountMfaRegenerateRecoveryCodes, _>(recorder())
}
