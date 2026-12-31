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

//! The per-operation body cap table and the ceiling on an upload's object, split out of
//! `crate::gate` at the 800-line limit.
//!
//! Responsible for: [`declared_body_cap`], the per-operation cap table `crate::gate::BodyCeilings`
//! reads; [`object_ceiling_for`], which operations an assembly's upload-object ceiling reaches;
//! [`max_framed_upload_bytes`], the wire length an aws-chunked upload of a given object can have
//! and still pass the chunk decoder; and [`past_object_ceiling`], the refusal of an upload whose
//! object is past the ceiling.
//! NOT responsible for: enforcing them (`crate::wire_read` frame by frame, `crate::request_body`
//! before the first frame) or the other refusals (`crate::gate`).
//! Upstream: `crate::config::ServiceConfig`. Downstream: `crate::gate`, which re-exports them.

use http::StatusCode;
use rustfs_gateway_core::{HandlerError, RequestBodyMode};
use rustfs_gateway_types::ErrorCode;

use crate::render::{S3Error, from_transport_limit};
use crate::wire_read::RequestBodyUnfinished;

/// A byte ceiling and a concrete header-signed digest are both required for these JSON requests.
pub(crate) const fn signed_admin_json_limit(operation: &str) -> Option<u64> {
    match operation.as_bytes() {
        b"rustfs:PostV5IdentityProvidersByProviderRevokeTokens"
        | b"rustfs:PatchV5StorageUnits"
        | b"rustfs:PatchV5ModuleSwitches"
        | b"rustfs:PostV5AccountBeginMfaChallenge" => Some(1024),
        b"rustfs:PostV5IamExports" => Some(2 * 1024),
        b"rustfs:PostV5LegacyReplicaMetadataRepair"
        | b"rustfs:PostV5BucketsByBucketRepairReplicaMetadata"
        | b"rustfs:PostV5BucketsByBucketRepairReplicaTags"
        | b"rustfs:PostV5TiersClear"
        | b"rustfs:PostV5KmsConfigure"
        | b"rustfs:PostV5KmsReconfigure"
        | b"rustfs:PostV5PolicyBindingsAttach"
        | b"rustfs:PostV5PolicyBindingsDetach"
        | b"rustfs:PostV5PolicyBindingsReplace"
        | b"rustfs:PostV5PolicyBindingsSearch"
        | b"rustfs:PostV5AccountCheckPermissions"
        | b"rustfs:PostV5ServiceAccounts"
        | b"rustfs:PostV5ServiceAccountsIssue"
        | b"rustfs:PatchV5ServiceAccountsByServiceAccount"
        | b"rustfs:PostV5IdentityProviders"
        | b"rustfs:PatchV5IdentityProvidersByProvider"
        | b"rustfs:PostV5IdentityProvidersValidate"
        | b"rustfs:PostV5UsersByUserSetAccess"
        | b"rustfs:PostV5ObjectTransfers" => Some(64 * 1024),
        // Up to 64 KiB for the signed license plus 1 KiB for its JSON envelope.
        b"rustfs:PostV5ServerLicenseImport" => Some(65 * 1024),
        b"rustfs:PostV5InspectionArchives" => Some(32 * 1024),
        b"rustfs:PostV5PoolsReload" => Some(512 * 1024),
        b"rustfs:PostV5PoolsCheckConfig"
        | b"rustfs:PostV5PoolsEnterMaintenance"
        | b"rustfs:PostV5PoolsExitMaintenance"
        | b"rustfs:PostV5PoolsPreflightReload"
        | b"rustfs:PatchV5BucketsByBucketHourlyLifecycle" => Some(256 * 1024),
        b"rustfs:PostV5BucketMetadataExports"
        | b"rustfs:PatchV5BucketsByBucketSettings"
        | b"rustfs:PostV5BucketsByBucketIntegrityJobsCreateFromManifest"
        | b"rustfs:PostV5BucketsByBucketReplicationTargets"
        | b"rustfs:PatchV5BucketsByBucketReplicationTargetsByTarget"
        | b"rustfs:PostV5Tiers"
        | b"rustfs:PatchV5TiersByTier"
        | b"rustfs:PostV5BucketsMigrateQuotaProtocol" => Some(128 * 1024),
        b"rustfs:PostV5SpeedTests" | b"rustfs:PostV5LocksByLockForceUnlock" => Some(4 * 1024),
        b"rustfs:PostV5HealResponsibilitiesByResponsibilityRefresh"
        | b"rustfs:PostV5HealResponsibilitiesByResponsibilityRecheck"
        | b"rustfs:PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk"
        | b"rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh"
        | b"rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck"
        | b"rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk"
        | b"rustfs:PostV5KmsKeys"
        | b"rustfs:PatchV5KmsConfig"
        | b"rustfs:PostV5NodesByNodeFreeze"
        | b"rustfs:PostV5NodesByNodeUnfreeze"
        | b"rustfs:PostV5ObjectDataCacheFlush"
        | b"rustfs:PostV5Decommissions"
        | b"rustfs:PostV5DecommissionsByDecommissionCancel"
        | b"rustfs:PostV5DecommissionsByDecommissionClear"
        | b"rustfs:PostV5ClusterStartRebalance"
        | b"rustfs:PostV5DiagnosticReports"
        | b"rustfs:PostV5NodesByNodeRestart"
        | b"rustfs:PostV5NodesByNodeStop"
        | b"rustfs:PostV5ScannerResetCycle"
        | b"rustfs:PostV5ScannerResetUsage"
        | b"rustfs:PostV5HealJobs"
        | b"rustfs:PostV5HealJobsByJobCancel"
        | b"rustfs:PostV5DeleteResiduesByResidueDiscard"
        | b"rustfs:PostV5SiteReplicationRepair"
        | b"rustfs:PostV5SiteReplicationAddSites"
        | b"rustfs:PostV5SiteReplicationRemoveSites"
        | b"rustfs:PostV5TransitionTransactionsByTransactionReconcile"
        | b"rustfs:PostV5TransitionStateReconcile"
        | b"rustfs:PostV5RecoveryRecordsByRecordAbandonRemoteCleanup"
        | b"rustfs:PostV5RecoveryRecordsByRecordRetryTransition"
        | b"rustfs:PostV5BucketMetadataImports"
        | b"rustfs:PostV5SiteResyncs"
        | b"rustfs:PostV5SiteResyncsByResyncCancel"
        | b"rustfs:PatchV5SiteReplication"
        | b"rustfs:PostV5SiteReplicationEditState"
        | b"rustfs:PostV5SiteReplicationRotateServiceAccount"
        | b"rustfs:PatchV5ReplicationSitesBySite"
        | b"rustfs:PostV5ReplicationDiffs"
        | b"rustfs:PostV5TiersByTierRetryCleanup"
        | b"rustfs:PostV5TiersByTierMutationsByMutationCancel"
        | b"rustfs:PostV5RecoveryRecordsByRecordExport"
        | b"rustfs:PostV5Profiles"
        | b"rustfs:PostV5ProfilesByProfileStop"
        | b"rustfs:PostV5UsersByUserEnable"
        | b"rustfs:PostV5UsersByUserDisable"
        | b"rustfs:PostV5Users"
        | b"rustfs:PostV5UsersByUserResetSecret"
        | b"rustfs:PostV5BatchJobs"
        | b"rustfs:PostV5BatchJobsByJobCancel"
        | b"rustfs:PostV5AccountChangePassword"
        | b"rustfs:PostV5AccountMfaEnroll"
        | b"rustfs:PostV5AccountMfaActivate"
        | b"rustfs:PostV5AccountMfaDisable"
        | b"rustfs:PostV5AccountMfaRegenerateRecoveryCodes"
        | b"rustfs:PostV5UsersByUserResetMfa"
        | b"rustfs:PatchV5KmsKeysByKey"
        | b"rustfs:PostV5KmsKeysByKeyAddTags"
        | b"rustfs:PostV5KmsKeysByKeyRemoveTags"
        | b"rustfs:PostV5KmsKeysByKeyEnable"
        | b"rustfs:PostV5KmsKeysByKeyDisable"
        | b"rustfs:PostV5KmsKeysByKeyScheduleDeletion"
        | b"rustfs:PostV5KmsKeysByKeyCancelDeletion"
        | b"rustfs:PostV5KmsKeysByKeyRotate"
        | b"rustfs:PostV5ServiceAccountsByServiceAccountRotateSecret"
        | b"rustfs:PostV5KmsStart"
        | b"rustfs:PostV5KmsStop"
        | b"rustfs:PostV5KmsReload"
        | b"rustfs:PostV5KmsClearCache"
        | b"rustfs:PostV5KmsKeysByKeyDestroy"
        | b"rustfs:PostV5KmsKeysByKeyGenerateDataKey"
        | b"rustfs:PostV5KmsRekey"
        | b"rustfs:PostV5KmsBackups"
        | b"rustfs:PostV5KmsLocalBackups"
        | b"rustfs:PostV5KmsLocalRestoresValidate"
        | b"rustfs:PostV5KmsLocalRestores"
        | b"rustfs:PostV5KmsLocalRestoresAbort"
        | b"rustfs:PostV5KmsRestoresValidate"
        | b"rustfs:PostV5KmsRestores"
        | b"rustfs:PostV5KmsRestoresByRestoreAbort"
        | b"rustfs:PostV5PluginDelegations"
        | b"rustfs:PostV5PluginDelegationsByDelegationIssueAttempt"
        | b"rustfs:PostV5PluginDelegationsByDelegationRevoke"
        | b"rustfs:PostV5IamImports"
        | b"rustfs:PostV5TlsCertificatePublish"
        | b"rustfs:PostV5PluginDelegationsByDelegationRuns"
        | b"rustfs:PostV5PluginDelegationsByDelegationRunsByRunCancel"
        | b"rustfs:PostV5PluginDelegationsByDelegationRunsByRunReplay"
        | b"rustfs:PostV5TransitionJobs"
        | b"rustfs:PostV5TransitionJobsByJobCancel"
        | b"rustfs:PostV5BucketsByBucketIntegrityJobs"
        | b"rustfs:PostV5BucketsByBucketIntegrityJobsByJobPause"
        | b"rustfs:PostV5BucketsByBucketIntegrityJobsByJobResume"
        | b"rustfs:PostV5BucketsByBucketIntegrityJobsByJobCancel"
        | b"rustfs:PostV5BucketsByBucketQuotaCheck"
        | b"rustfs:PostV5SiteReplicationTestNetwork"
        | b"rustfs:PostV5BucketsByBucketRecover"
        | b"rustfs:PatchV5BucketsByBucketDurability"
        | b"rustfs:PatchV5BucketsByBucketEtagConfig"
        | b"rustfs:PostV5BucketsByBucketDurabilityReset"
        | b"rustfs:PostV5BucketsByBucketEtagConfigReset"
        | b"rustfs:PatchV5BucketsByBucketMigration"
        | b"rustfs:PostV5BucketsByBucketMigrationReset"
        | b"rustfs:PostV5BucketsByBucketBackfillStart"
        | b"rustfs:PostV5BucketsByBucketObjectsModifyTags"
        | b"rustfs:PostV5BucketsProvision"
        | b"rustfs:PostV5BucketSetupsBySetupResume"
        | b"rustfs:PostV5BucketsByBucketKvEntriesVerifyRead"
        | b"rustfs:PostV5BucketsByBucketObjectVersionsSearch"
        | b"rustfs:PostV5BucketsByBucketObjectsInspect"
        | b"rustfs:PostV5BucketsByBucketSettingsClear"
        | b"rustfs:PatchV5BucketsByBucketQuota"
        | b"rustfs:PostV5BucketsByBucketQuotaClear"
        | b"rustfs:PostV5BucketsByBucketLifecycleSaveRule"
        | b"rustfs:PostV5BucketsByBucketLifecycleRemoveRule"
        | b"rustfs:PostV5BucketsByBucketNotificationsSaveRule"
        | b"rustfs:PostV5BucketsByBucketNotificationsRemoveRule"
        | b"rustfs:PostV5BucketsByBucketReplicationSaveRule"
        | b"rustfs:PostV5BucketsByBucketReplicationRemoveRule"
        | b"rustfs:PostV5BucketsByBucketBackfillCancel"
        | b"rustfs:PostV5Uploads"
        | b"rustfs:PostV5OperationsByOperationCancel"
        | b"rustfs:PutV5ScannerConfig"
        | b"rustfs:PostV5AccessKeysRevokeSessions"
        | b"rustfs:PostV5AccessKeysSearch" => Some(16 * 1024),
        b"rustfs:PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsCheckKeys" => Some(8 * 1024 * 1024),
        b"rustfs:PostV5BucketsByBucketObjectDeletions"
        | b"rustfs:PostV5ObjectZipDownloads"
        | b"rustfs:PutV5ConfigurationDirectives"
        | b"rustfs:PutV5SiteReplicationAdminEndpoint"
        | b"rustfs:PostV5Groups"
        | b"rustfs:PostV5PluginInstances"
        | b"rustfs:PatchV5PluginInstancesByInstance"
        | b"rustfs:PostV5AuditTargets"
        | b"rustfs:PatchV5AuditTargetsByTarget"
        | b"rustfs:PostV5NotificationTargets"
        | b"rustfs:PatchV5NotificationTargetsByTarget"
        | b"rustfs:PatchV5ConfigSectionsBySection"
        | b"rustfs:PostV5ConfigSectionsBySectionReset"
        | b"rustfs:PostV5Policies"
        | b"rustfs:PatchV5PoliciesByPolicy"
        | b"rustfs:PostV5PolicyBindingsBatchReplace"
        | b"rustfs:PostV5UsersBatchDelete"
        | b"rustfs:PostV5ServiceAccountsBatchDelete"
        | b"rustfs:PatchV5Configuration"
        | b"rustfs:PostV5ConfigRevisionsByRevisionRestore"
        | b"rustfs:PostV5ConfigRevisionsPurge"
        | b"rustfs:PostV5GroupsBatchModifyMembers"
        | b"rustfs:PostV5GroupsByGroupAddMembers"
        | b"rustfs:PostV5GroupsByGroupRemoveMembers"
        | b"rustfs:PostV5GroupsByGroupEnable"
        | b"rustfs:PostV5GroupsByGroupDisable"
        | b"rustfs:PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsQueryByKey" => Some(1024 * 1024),
        _ => None,
    }
}

/// How large a well-formed body for this operation can be, when the operation bounds one.
///
/// **This table is in the wrong crate and is here for a boundary reason, not a design one.** The
/// bound belongs beside the operation — `rustfs_gateway_core::Operation` is where a per-operation
/// constant should be declared, so that a new operation with a bounded body cannot be added
/// without stating its bound. Until that constant exists, an assembly that enforces nothing is
/// strictly worse than an assembly that enforces the documented number from one greppable place.
///
/// `DeleteObjects` is the only entry: AWS documents the request as carrying at most one thousand
/// key entries, and a thousand entries of the maximum key length plus their version ids fit inside
/// two mebibytes with room to spare. Everything else is `None` and falls back to the assembly's
/// buffered ceiling.
pub(crate) const fn declared_body_cap(operation: &str) -> Option<u64> {
    match operation.as_bytes() {
        b"DeleteObjects" => Some(MAX_DELETE_OBJECTS_BODY_BYTES),
        _ => None,
    }
}

/// The `DeleteObjects` request-body cap, in bytes.
const MAX_DELETE_OBJECTS_BODY_BYTES: u64 = 2 * 1024 * 1024;

/// The object ceiling `config` sets for `operation` read in `mode`: RustFS applies its own to a
/// streamed `PutObject` and `UploadPart` only, and so does this; every other operation, and a
/// `PostObject` file (bounded by its form limits), has none.
pub(crate) fn object_ceiling_for(mode: RequestBodyMode, operation: &str, config: &crate::config::ServiceConfig) -> Option<u64> {
    let upload = matches!(mode, RequestBodyMode::Streaming) && matches!(operation, "PutObject" | "UploadPart");
    config.upload_object_ceiling().filter(|_| upload)
}

/// Framing slack beyond the chunk decoder's overhead ratio: the last chunk-size line and CRLFs the
/// ratio counts after its last check, and the trailer section, which it does not count at all.
const FRAMING_SLACK: u64 = 64 * 1024;

/// The largest wire length an aws-chunked upload of `object` bytes can have and still be accepted
/// by this crate's chunk decoder: the object, the framing overhead `ChunkLimits::default()` admits
/// for it, and slack for the final chunk line and the trailer section.
///
/// An assembly that sets `ServiceConfig::with_upload_object_ceiling` near `Limits::max_body_bytes`
/// raises the latter to this, so an upload whose object fits is not refused at the wire for its
/// framing: the wire length of an aws-chunked body counts its chunk lines, and legacy RustFS
/// applies its 5 GiB ceiling to the decoded object alone (rustfs/rustfs#7635).
#[must_use]
pub fn max_framed_upload_bytes(object: u64) -> u64 {
    let limits = rustfs_gateway_http::ChunkLimits::default();
    let ratio = object.saturating_mul(u64::from(limits.max_overhead_permille())) / 1000;
    object
        .saturating_add(ratio.max(limits.overhead_ratio_floor_bytes()))
        .saturating_add(FRAMING_SLACK)
}

/// The refusal for an upload whose object is larger than the assembly's ceiling on one
/// (`ServiceConfig::with_upload_object_ceiling`): `400 EntityTooLarge`, as S3 and RustFS answer an
/// upload past their single-request limit, before a body byte is read. Closes the connection on
/// the body nobody read, for `crate::gate::past_declared_cap`'s reason.
pub(crate) fn past_object_ceiling(proof: Option<RequestBodyUnfinished>) -> S3Error {
    let mut refusal = from_transport_limit(
        HandlerError::new(ErrorCode::ENTITY_TOO_LARGE, "Your proposed upload exceeds the maximum allowed size."),
        StatusCode::BAD_REQUEST,
        crate::close::after_body_ceiling(),
    );
    refusal.body_unfinished = proof;
    refusal
}

/// Legacy RustFS's sentence for a claimed route's body declared past its ceiling.
const CLAIMED_ROUTE_TOO_LARGE: &str = "Custom route request body exceeds the configured maximum size.";

impl<B: http_body::Body> super::SealedBody<B> {
    /// The refusal owed a body whose declared length is past `ceiling`, before any of it is read:
    /// `400 EntityTooLarge` with legacy RustFS's sentence for its admin surface, closing on the
    /// unread body as the other body ceilings do (`crate::builder`'s claimed-route switch).
    pub(crate) async fn past_claimed_ceiling(&self, ceiling: Option<u64>) -> Option<S3Error> {
        let (ceiling, declared) = (ceiling?, self.declared_length?);
        if declared <= ceiling {
            return None;
        }
        let body = self.body.lock().await;
        let mut refusal = from_transport_limit(
            HandlerError::new(ErrorCode::ENTITY_TOO_LARGE, CLAIMED_ROUTE_TOO_LARGE),
            StatusCode::BAD_REQUEST,
            crate::close::after_body_ceiling(),
        );
        refusal.body_unfinished =
            crate::wire_read::WireProgress::for_body(super::BodyDigestObligation::None, body.as_ref()).request_body_unfinished();
        Some(refusal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper admits the decoder's whole overhead allowance and nothing unbounded.
    #[test]
    fn the_framed_bound_is_the_object_plus_the_decoders_overhead_allowance() {
        let five_gib = 5 * 1024 * 1024 * 1024;
        assert_eq!(max_framed_upload_bytes(five_gib), five_gib + five_gib / 20 + FRAMING_SLACK);
        assert_eq!(max_framed_upload_bytes(0), 4096 + FRAMING_SLACK, "the ratio floor");
        assert_eq!(max_framed_upload_bytes(u64::MAX), u64::MAX, "saturates rather than wraps");
    }

    /// Positive — a configured ceiling reaches a streamed `PutObject` and `UploadPart`.
    #[test]
    fn the_object_ceiling_reaches_the_streamed_uploads() {
        let config = crate::config::ServiceConfig::new(1024).with_upload_object_ceiling(10);
        for operation in ["PutObject", "UploadPart"] {
            assert_eq!(
                object_ceiling_for(RequestBodyMode::Streaming, operation, &config),
                Some(10),
                "{operation}"
            );
        }
    }

    /// Negative — no ceiling unless configured, and none for any other operation or body mode.
    #[test]
    fn n_the_object_ceiling_is_the_uploads_alone() {
        let unset = crate::config::ServiceConfig::new(1024);
        for operation in ["PutObject", "UploadPart"] {
            assert_eq!(object_ceiling_for(RequestBodyMode::Streaming, operation, &unset), None, "{operation}");
        }
        let config = crate::config::ServiceConfig::new(1024).with_upload_object_ceiling(10);
        for operation in [
            "PostObject",
            "PutBucketPolicy",
            "CompleteMultipartUpload",
            "UploadPartCopy",
            "putobject",
        ] {
            for mode in [RequestBodyMode::Streaming, RequestBodyMode::PostObject, RequestBodyMode::Full] {
                assert_eq!(object_ceiling_for(mode, operation, &config), None, "{operation} {mode:?}");
            }
        }
        for mode in [
            RequestBodyMode::PostObject,
            RequestBodyMode::Full,
            RequestBodyMode::None,
            RequestBodyMode::Deferred,
        ] {
            assert_eq!(object_ceiling_for(mode, "PutObject", &config), None, "{mode:?}");
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn v5_per_operation_signed_json_limits() {
    use crate::gate::{BodyCeilings, BodyDigestObligation, BodyTimeouts, MetadataAdmission, SealedBody};
    use crate::probe::ObservedBody;
    use bytes::Bytes;
    use rustfs_gateway_http::BodyIntegrity;
    use sha2::{Digest, Sha256};
    let proof = MetadataAdmission::granted_for_test();
    let cases = [
        ("rustfs:PostV5BucketsByBucketObjectsInspect", 16 * 1024_usize),
        ("rustfs:PostV5BucketsProvision", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketObjectsModifyTags", 16 * 1024),
        ("rustfs:PostV5ObjectZipDownloads", 1024 * 1024),
        ("rustfs:PostV5BucketsByBucketObjectDeletions", 1024 * 1024),
        ("rustfs:PostV5ServiceAccounts", 64 * 1024),
        ("rustfs:PostV5ServiceAccountsIssue", 64 * 1024),
        ("rustfs:PatchV5ServiceAccountsByServiceAccount", 64 * 1024),
        ("rustfs:PostV5IdentityProviders", 64 * 1024),
        ("rustfs:PatchV5IdentityProvidersByProvider", 64 * 1024),
        ("rustfs:PostV5IdentityProvidersValidate", 64 * 1024),
        ("rustfs:PostV5UsersByUserSetAccess", 64 * 1024),
        ("rustfs:PostV5ObjectTransfers", 64 * 1024),
        ("rustfs:PostV5ServerLicenseImport", 65 * 1024),
        ("rustfs:PostV5InspectionArchives", 32 * 1024),
        ("rustfs:PatchV5BucketsByBucketDurability", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketDurabilityReset", 16 * 1024),
        ("rustfs:PatchV5BucketsByBucketEtagConfig", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketEtagConfigReset", 16 * 1024),
        ("rustfs:PatchV5BucketsByBucketHourlyLifecycle", 256 * 1024),
        ("rustfs:PostV5BucketsByBucketIntegrityJobs", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketIntegrityJobsByJobPause", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketIntegrityJobsByJobResume", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketIntegrityJobsByJobCancel", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketQuotaCheck", 16 * 1024),
        ("rustfs:PostV5BucketsMigrateQuotaProtocol", 128 * 1024),
        ("rustfs:PostV5SiteReplicationTestNetwork", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketRecover", 16 * 1024),
        ("rustfs:PostV5BucketMetadataExports", 128 * 1024),
        ("rustfs:PostV5SiteReplicationRepair", 16 * 1024),
        ("rustfs:PostV5SiteReplicationAddSites", 16 * 1024),
        ("rustfs:PostV5SiteReplicationRemoveSites", 16 * 1024),
        ("rustfs:PostV5TransitionTransactionsByTransactionReconcile", 16 * 1024),
        ("rustfs:PostV5TransitionStateReconcile", 16 * 1024),
        ("rustfs:PostV5RecoveryRecordsByRecordAbandonRemoteCleanup", 16 * 1024),
        ("rustfs:PostV5RecoveryRecordsByRecordRetryTransition", 16 * 1024),
        ("rustfs:PostV5Decommissions", 16 * 1024),
        ("rustfs:PostV5DecommissionsByDecommissionCancel", 16 * 1024),
        ("rustfs:PostV5DecommissionsByDecommissionClear", 16 * 1024),
        ("rustfs:PostV5ClusterStartRebalance", 16 * 1024),
        ("rustfs:PostV5DiagnosticReports", 16 * 1024),
        ("rustfs:PostV5LocksByLockForceUnlock", 4 * 1024),
        ("rustfs:PostV5HealResponsibilitiesByResponsibilityRefresh", 16 * 1024),
        ("rustfs:PostV5HealResponsibilitiesByResponsibilityRecheck", 16 * 1024),
        ("rustfs:PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk", 16 * 1024),
        ("rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh", 16 * 1024),
        ("rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck", 16 * 1024),
        (
            "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
            16 * 1024,
        ),
        ("rustfs:PostV5KmsKeys", 16 * 1024),
        ("rustfs:PatchV5KmsConfig", 16 * 1024),
        ("rustfs:PostV5NodesByNodeFreeze", 16 * 1024),
        ("rustfs:PostV5NodesByNodeUnfreeze", 16 * 1024),
        ("rustfs:PostV5ObjectDataCacheFlush", 16 * 1024),
        ("rustfs:PostV5IdentityProvidersByProviderRevokeTokens", 1024),
        ("rustfs:PatchV5StorageUnits", 1024),
        ("rustfs:PatchV5ModuleSwitches", 1024),
        ("rustfs:PostV5SpeedTests", 4 * 1024),
        ("rustfs:PostV5PolicyBindingsAttach", 64 * 1024),
        ("rustfs:PostV5PolicyBindingsDetach", 64 * 1024),
        ("rustfs:PostV5PolicyBindingsReplace", 64 * 1024),
        ("rustfs:PostV5PolicyBindingsSearch", 64 * 1024),
        ("rustfs:PostV5PoolsReload", 512 * 1024),
        ("rustfs:PostV5NodesByNodeRestart", 16 * 1024),
        ("rustfs:PostV5NodesByNodeStop", 16 * 1024),
        ("rustfs:PostV5ScannerResetCycle", 16 * 1024),
        ("rustfs:PostV5ScannerResetUsage", 16 * 1024),
        ("rustfs:PostV5PoolsCheckConfig", 256 * 1024),
        ("rustfs:PostV5PoolsEnterMaintenance", 256 * 1024),
        ("rustfs:PostV5PoolsExitMaintenance", 256 * 1024),
        ("rustfs:PostV5PoolsPreflightReload", 256 * 1024),
        ("rustfs:PostV5HealJobs", 16 * 1024),
        ("rustfs:PostV5HealJobsByJobCancel", 16 * 1024),
        ("rustfs:PostV5DeleteResiduesByResidueDiscard", 16 * 1024),
        ("rustfs:PostV5BucketMetadataImports", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketReplicationTargets", 128 * 1024),
        ("rustfs:PatchV5BucketsByBucketReplicationTargetsByTarget", 128 * 1024),
        ("rustfs:PostV5SiteResyncs", 16 * 1024),
        ("rustfs:PostV5SiteResyncsByResyncCancel", 16 * 1024),
        ("rustfs:PatchV5SiteReplication", 16 * 1024),
        ("rustfs:PostV5SiteReplicationEditState", 16 * 1024),
        ("rustfs:PostV5SiteReplicationRotateServiceAccount", 16 * 1024),
        ("rustfs:PatchV5ReplicationSitesBySite", 16 * 1024),
        ("rustfs:PostV5ReplicationDiffs", 16 * 1024),
        ("rustfs:PostV5LegacyReplicaMetadataRepair", 64 * 1024),
        ("rustfs:PostV5BucketsByBucketRepairReplicaMetadata", 64 * 1024),
        ("rustfs:PostV5BucketsByBucketRepairReplicaTags", 64 * 1024),
        ("rustfs:PostV5Tiers", 128 * 1024),
        ("rustfs:PatchV5TiersByTier", 128 * 1024),
        ("rustfs:PostV5TiersClear", 64 * 1024),
        ("rustfs:PostV5TiersByTierRetryCleanup", 16 * 1024),
        ("rustfs:PostV5TiersByTierMutationsByMutationCancel", 16 * 1024),
        ("rustfs:PostV5RecoveryRecordsByRecordExport", 16 * 1024),
        ("rustfs:PostV5Profiles", 16 * 1024),
        ("rustfs:PostV5ProfilesByProfileStop", 16 * 1024),
        ("rustfs:PostV5UsersByUserEnable", 16 * 1024),
        ("rustfs:PostV5UsersByUserDisable", 16 * 1024),
        ("rustfs:PostV5Users", 16 * 1024),
        ("rustfs:PostV5UsersByUserResetSecret", 16 * 1024),
        ("rustfs:PostV5BatchJobs", 16 * 1024),
        ("rustfs:PostV5BatchJobsByJobCancel", 16 * 1024),
        ("rustfs:PostV5AccountChangePassword", 16 * 1024),
        ("rustfs:PostV5AccountMfaEnroll", 16 * 1024),
        ("rustfs:PostV5AccountMfaActivate", 16 * 1024),
        ("rustfs:PostV5AccountMfaDisable", 16 * 1024),
        ("rustfs:PostV5AccountMfaRegenerateRecoveryCodes", 16 * 1024),
        ("rustfs:PostV5UsersByUserResetMfa", 16 * 1024),
        ("rustfs:PatchV5KmsKeysByKey", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyAddTags", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyRemoveTags", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyEnable", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyDisable", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyScheduleDeletion", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyCancelDeletion", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyRotate", 16 * 1024),
        ("rustfs:PostV5ServiceAccountsByServiceAccountRotateSecret", 16 * 1024),
        ("rustfs:PostV5KmsConfigure", 64 * 1024),
        ("rustfs:PostV5KmsReconfigure", 64 * 1024),
        ("rustfs:PostV5BucketsByBucketIntegrityJobsCreateFromManifest", 128 * 1024),
        ("rustfs:PutV5ConfigurationDirectives", 1024 * 1024),
        ("rustfs:PutV5ScannerConfig", 16 * 1024),
        ("rustfs:PutV5SiteReplicationAdminEndpoint", 1024 * 1024),
        ("rustfs:PostV5KmsStart", 16 * 1024),
        ("rustfs:PostV5KmsStop", 16 * 1024),
        ("rustfs:PostV5KmsReload", 16 * 1024),
        ("rustfs:PostV5KmsClearCache", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyDestroy", 16 * 1024),
        ("rustfs:PostV5KmsKeysByKeyGenerateDataKey", 16 * 1024),
        ("rustfs:PostV5KmsRekey", 16 * 1024),
        ("rustfs:PostV5KmsBackups", 16 * 1024),
        ("rustfs:PostV5KmsLocalBackups", 16 * 1024),
        ("rustfs:PostV5KmsLocalRestoresValidate", 16 * 1024),
        ("rustfs:PostV5KmsLocalRestores", 16 * 1024),
        ("rustfs:PostV5KmsLocalRestoresAbort", 16 * 1024),
        ("rustfs:PostV5KmsRestoresValidate", 16 * 1024),
        ("rustfs:PostV5KmsRestores", 16 * 1024),
        ("rustfs:PostV5KmsRestoresByRestoreAbort", 16 * 1024),
        ("rustfs:PostV5PluginDelegations", 16 * 1024),
        ("rustfs:PostV5PluginDelegationsByDelegationIssueAttempt", 16 * 1024),
        ("rustfs:PostV5PluginDelegationsByDelegationRevoke", 16 * 1024),
        ("rustfs:PostV5IamImports", 16 * 1024),
        ("rustfs:PostV5TlsCertificatePublish", 16 * 1024),
        ("rustfs:PostV5PluginDelegationsByDelegationRuns", 16 * 1024),
        ("rustfs:PostV5PluginDelegationsByDelegationRunsByRunCancel", 16 * 1024),
        ("rustfs:PostV5PluginDelegationsByDelegationRunsByRunReplay", 16 * 1024),
        ("rustfs:PostV5TransitionJobs", 16 * 1024),
        ("rustfs:PostV5TransitionJobsByJobCancel", 16 * 1024),
        ("rustfs:PatchV5BucketsByBucketMigration", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketMigrationReset", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketBackfillStart", 16 * 1024),
        ("rustfs:PostV5BucketSetupsBySetupResume", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketObjectVersionsSearch", 16 * 1024),
        ("rustfs:PostV5AccountCheckPermissions", 64 * 1024),
        ("rustfs:PostV5PluginInstances", 1024 * 1024),
        ("rustfs:PatchV5PluginInstancesByInstance", 1024 * 1024),
        ("rustfs:PostV5AuditTargets", 1024 * 1024),
        ("rustfs:PatchV5AuditTargetsByTarget", 1024 * 1024),
        ("rustfs:PostV5NotificationTargets", 1024 * 1024),
        ("rustfs:PatchV5NotificationTargetsByTarget", 1024 * 1024),
        ("rustfs:PatchV5ConfigSectionsBySection", 1024 * 1024),
        ("rustfs:PostV5ConfigSectionsBySectionReset", 1024 * 1024),
        ("rustfs:PostV5Policies", 1024 * 1024),
        ("rustfs:PatchV5PoliciesByPolicy", 1024 * 1024),
        ("rustfs:PostV5Groups", 1024 * 1024),
        ("rustfs:PostV5PolicyBindingsBatchReplace", 1024 * 1024),
        ("rustfs:PostV5UsersBatchDelete", 1024 * 1024),
        ("rustfs:PostV5ServiceAccountsBatchDelete", 1024 * 1024),
        ("rustfs:PatchV5Configuration", 1024 * 1024),
        ("rustfs:PostV5ConfigRevisionsByRevisionRestore", 1024 * 1024),
        ("rustfs:PostV5ConfigRevisionsPurge", 1024 * 1024),
        ("rustfs:PostV5GroupsBatchModifyMembers", 1024 * 1024),
        ("rustfs:PostV5GroupsByGroupAddMembers", 1024 * 1024),
        ("rustfs:PostV5GroupsByGroupRemoveMembers", 1024 * 1024),
        ("rustfs:PostV5GroupsByGroupEnable", 1024 * 1024),
        ("rustfs:PostV5GroupsByGroupDisable", 1024 * 1024),
        ("rustfs:PostV5BucketsByBucketKvEntriesVerifyRead", 16 * 1024),
        ("rustfs:PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsCheckKeys", 8 * 1024 * 1024),
        ("rustfs:PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsQueryByKey", 1024 * 1024),
        ("rustfs:PatchV5BucketsByBucketSettings", 128 * 1024),
        ("rustfs:PostV5BucketsByBucketSettingsClear", 16 * 1024),
        ("rustfs:PatchV5BucketsByBucketQuota", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketQuotaClear", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketLifecycleSaveRule", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketLifecycleRemoveRule", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketNotificationsSaveRule", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketNotificationsRemoveRule", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketReplicationSaveRule", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketReplicationRemoveRule", 16 * 1024),
        ("rustfs:PostV5BucketsByBucketBackfillCancel", 16 * 1024),
        ("rustfs:PostV5Uploads", 16 * 1024),
        ("rustfs:PostV5OperationsByOperationCancel", 16 * 1024),
        ("rustfs:PostV5AccessKeysRevokeSessions", 16 * 1024),
        ("rustfs:PostV5AccessKeysSearch", 16 * 1024),
        ("rustfs:PostV5IamExports", 2 * 1024),
        ("rustfs:PostV5AccountBeginMfaChallenge", 1024),
    ];
    let unique: std::collections::BTreeSet<&str> = cases.iter().map(|(operation, _)| *operation).collect();
    assert_eq!(unique.len(), 194);
    assert_eq!(cases.len(), 194);
    for (operation, limit) in cases {
        let cap = BodyCeilings::for_mode(RequestBodyMode::Full, operation, 16 * 1024 * 1024);
        assert_eq!(cap.buffered, limit as u64, "{operation}");
        assert_eq!(BodyCeilings::of(operation, 512).buffered, 512);
        assert_eq!(BodyCeilings::of(&format!("{operation}Expired"), 1024 * 1024).buffered, 1024 * 1024);
        let mut json = vec![b'{'];
        json.resize(limit - 1, b' ');
        json.push(b'}');
        let original = Bytes::from(json);
        let digest = BodyDigestObligation::Sha256(Sha256::digest(&original).into());
        let (body, _) = ObservedBody::new([original.slice(..7), original.slice(7..)]);
        let bytes = SealedBody::seal(Some(body), Some(limit as u64))
            .read(&proof, cap, BodyTimeouts::S3, None, digest, BodyIntegrity::NONE)
            .await;
        assert_eq!(bytes.ok().as_ref(), Some(&original));
        let (body, read) = ObservedBody::new([original.clone()]);
        let err = SealedBody::seal(Some(body), Some(limit as u64 + 1))
            .read(&proof, cap, BodyTimeouts::S3, None, digest, BodyIntegrity::NONE)
            .await;
        assert!(
            matches!(err, Err(err) if err.status() == StatusCode::PAYLOAD_TOO_LARGE),
            "overstated length"
        );
        assert_eq!(read.bytes_read(), 0);
        for length in [None, Some(limit as u64)] {
            let (body, read) = ObservedBody::new([original.clone(), Bytes::from_static(b"x"), Bytes::from_static(b"not read")]);
            let err = SealedBody::seal(Some(body), length)
                .read(&proof, cap, BodyTimeouts::S3, None, digest, BodyIntegrity::NONE)
                .await;
            assert!(
                matches!(err, Err(err) if err.status() == StatusCode::PAYLOAD_TOO_LARGE),
                "actual frames too large"
            );
            assert_eq!(read.bytes_read(), (limit + 1) as u64);
        }
        let (body, _) = ObservedBody::new([Bytes::from(vec![b'x'; limit])]);
        let err = SealedBody::seal(Some(body), Some(limit as u64))
            .read(&proof, cap, BodyTimeouts::S3, None, digest, BodyIntegrity::NONE)
            .await;
        assert!(
            matches!(err, Err(err) if err.code() == Some(&ErrorCode::X_AMZ_CONTENT_SHA256_MISMATCH)),
            "tampered body"
        );
    }
    let mfa_cap = BodyCeilings::for_mode(RequestBodyMode::Full, "rustfs:PostV5AccountBeginMfaChallenge", 8 * 1024 * 1024);
    assert_eq!(mfa_cap.buffered, 1024);
    let empty_digest = BodyDigestObligation::Sha256(Sha256::digest(b"").into());
    for declared in [Some(0), None] {
        let (body, _) = ObservedBody::new(core::iter::empty::<Bytes>());
        let bytes = SealedBody::seal(Some(body), declared)
            .read(&proof, mfa_cap, BodyTimeouts::S3, None, empty_digest, BodyIntegrity::NONE)
            .await;
        assert_eq!(bytes.ok().as_ref(), Some(&Bytes::new()));
    }
}
