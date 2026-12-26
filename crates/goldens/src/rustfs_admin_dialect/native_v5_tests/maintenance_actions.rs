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

//! Golden cases for signed maintenance commands.
//!
//! Responsible for: pairing service permissions with signed path, query and body limits.
//! NOT responsible for: executing a heal or changing a pool.
//! Upstream: the native admin dialect. Downstream: the shared signed-request tests.

use super::{Admin, Arc, Method, RecordedJson, ServiceBuilder};
use rustfs_gateway_dialect_rustfs_admin::native::ops::{
    post_v5_delete_residues_by_residue_discard as discard_delete_residue, post_v5_heal_jobs as create_heal_job,
    post_v5_heal_jobs_by_job_cancel as cancel_heal_job, post_v5_pools_check_config as check_pool_config,
    post_v5_pools_enter_maintenance as enter_pool_maintenance, post_v5_pools_exit_maintenance as exit_pool_maintenance,
    post_v5_pools_preflight_reload as preflight_pool_reload,
};

pub(super) fn records_json(operation: &str) -> bool {
    matches!(
        operation,
        check_pool_config::NAME
            | enter_pool_maintenance::NAME
            | exit_pool_maintenance::NAME
            | preflight_pool_reload::NAME
            | create_heal_job::NAME
            | cancel_heal_job::NAME
            | discard_delete_residue::NAME
    )
}

pub(super) fn register_json(builder: ServiceBuilder, admin: &Arc<Admin>) -> ServiceBuilder {
    let recorder = || Arc::new(RecordedJson(Arc::clone(admin)));
    builder
        .register::<check_pool_config::PostV5PoolsCheckConfig, _>(recorder())
        .register::<enter_pool_maintenance::PostV5PoolsEnterMaintenance, _>(recorder())
        .register::<exit_pool_maintenance::PostV5PoolsExitMaintenance, _>(recorder())
        .register::<preflight_pool_reload::PostV5PoolsPreflightReload, _>(recorder())
        .register::<create_heal_job::PostV5HealJobs, _>(recorder())
        .register::<cancel_heal_job::PostV5HealJobsByJobCancel, _>(recorder())
        .register::<discard_delete_residue::PostV5DeleteResiduesByResidueDiscard, _>(recorder())
}

type Command = (Method, &'static str, &'static str, &'static str, usize, &'static str);

pub(super) const COMMANDS: [Command; 7] = [
    (
        Method::POST,
        "pools:checkConfig",
        "",
        "rustfs:PostV5PoolsCheckConfig",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "pools:enterMaintenance",
        "",
        "rustfs:PostV5PoolsEnterMaintenance",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "pools:exitMaintenance",
        "",
        "rustfs:PostV5PoolsExitMaintenance",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "pools:preflightReload",
        "",
        "rustfs:PostV5PoolsPreflightReload",
        256 * 1024,
        "admin:Decommission",
    ),
    (
        Method::POST,
        "healJobs",
        "requestId=b953f371-9337-485b-88e7-55ea90ba3143",
        "rustfs:PostV5HealJobs",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "healJobs/b953f371-9337-485b-88e7-55ea90ba3143:cancel",
        "",
        "rustfs:PostV5HealJobsByJobCancel",
        16 * 1024,
        "admin:Heal",
    ),
    (
        Method::POST,
        "deleteResidues/residue-id:discard",
        "",
        "rustfs:PostV5DeleteResiduesByResidueDiscard",
        16 * 1024,
        "admin:Heal",
    ),
];
