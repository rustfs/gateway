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

//! Responsible for: opting into authentication before refusal of unframed uploads with declared trailers.
//! NOT responsible for: accepting a payload or decoding the request body.
//! Upstream: `ServiceBuilder`. Downstream: header authentication and route authorization.

use super::{ServiceBuilder, ViewPolicy, header_signatures::SignedHead};
use crate::{
    gate::BodyDigestObligation,
    payload_header::{self, PayloadRefusal},
    render::S3Error,
};
use rustfs_gateway_sig::{PayloadMode, SigLocation};

impl ServiceBuilder {
    /// Verifies a header-signed `PutObject` or `UploadPart` before refusing a signed checksum
    /// trailer declared on an unframed payload. The route authorizer may supply its own refusal;
    /// even an allowed route still returns the original declaration error without reading the body
    /// or calling storage. By default the gateway refuses the declaration before authentication.
    #[must_use]
    pub fn authenticate_before_rejecting_unframed_upload_trailers(mut self) -> Self {
        self.view_policy.defer_unframed_upload_trailers = true;
        self
    }
}

impl ViewPolicy {
    pub(crate) fn signed_payload(
        self,
        head: &SignedHead<'_>,
        operation: &str,
        location: SigLocation,
        refusal: &mut Option<S3Error>,
    ) -> Result<(PayloadMode, BodyDigestObligation), PayloadRefusal> {
        if crate::gate::signed_admin_json_limit(operation).is_some() {
            return payload_header::signed_json_payload(head.headers, location);
        }
        if location == SigLocation::Query
            && self.presigned_payload_unsigned()
            && let Some(payload) = presigned_query_payload(head, self.require_hex_payload)?
        {
            return Ok(payload);
        }
        let defer = self.defer_unframed_upload_trailers
            && head.method == http::Method::PUT
            && matches!(operation, "PutObject" | "UploadPart");
        match payload_header::signed_payload(head.headers, location, self.presigned_payload_unsigned(), self.require_hex_payload)
        {
            Err(PayloadRefusal::Head(original)) if defer && location == SigLocation::Header => {
                let Some(declaration) = payload_header::unframed_upload_with_signed_trailers(head.headers) else {
                    return Err(PayloadRefusal::Head(original));
                };
                *refusal = Some(original);
                Ok(declaration)
            }
            result => result,
        }
    }

    /// Whether a presigned request's payload declaration is read as legacy RustFS reads it
    /// ([`ServiceBuilder::sign_presigned_payloads_as_unsigned`]).
    pub(crate) const fn presigned_payload_unsigned(&self) -> bool {
        self.presigned_payload_unsigned
    }
}

/// Query fields are already part of the canonical request. Preserve UNSIGNED-PAYLOAD
/// on its payload line while requiring the declared digest at the body gate.
fn presigned_query_payload(
    head: &SignedHead<'_>,
    require_hex: bool,
) -> Result<Option<(PayloadMode, BodyDigestObligation)>, PayloadRefusal> {
    const NAME: &str = "x-amz-content-sha256";
    let mut names = super::super::sigv4_header_guard::form_pairs(head.query).filter(|(name, _)| name.eq_ignore_ascii_case(NAME));
    let Some((name, _)) = names.next() else { return Ok(None) };
    let invalid = || PayloadRefusal::Unauthenticated(rustfs_gateway_sig::AuthError::AuthorizationQueryParametersError);
    if names.next().is_some() || head.headers.contains_key(NAME) {
        return Err(invalid());
    }
    let query = rustfs_gateway_sig::RawQuery::new(head.query);
    // SigV2 does not sign arbitrary query fields.
    if query.decoded_value("X-Amz-Signature").map_err(|_| invalid())?.is_none() {
        return Err(invalid());
    }
    let value = query.decoded_value(&name).map_err(|_| invalid())?.ok_or_else(invalid)?;
    payload_header::presigned_declaration(&value, require_hex).map(Some)
}

#[cfg(test)]
#[test]
fn v5_signed_json_requires_a_single_header_digest() {
    use rustfs_gateway_sig::{RequestNow, SkewWindow};
    const HEX: &str = "0404040404040404040404040404040404040404040404040404040404040404";
    let check = |operation, values: &[&'static str], location| {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append("x-amz-content-sha256", http::HeaderValue::from_static(value));
        }
        let head = SignedHead {
            validate_scope: true,
            implicit_payload_services: &[],
            method: &http::Method::POST,
            headers: &headers,
            query: "",
            now: RequestNow::capture(),
            window: SkewWindow::DEFAULT,
        };
        ViewPolicy::default()
            .signed_payload(&head, operation, location, &mut None)
            .ok()
    };
    let ops = [
        "rustfs:PostV5BucketsByBucketObjectVersionsSearch",
        "rustfs:PostV5BucketsByBucketObjectsInspect",
        "rustfs:PostV5BucketsProvision",
        "rustfs:PostV5BucketsByBucketObjectDeletions",
        "rustfs:PostV5ServiceAccounts",
        "rustfs:PostV5ServiceAccountsIssue",
        "rustfs:PatchV5ServiceAccountsByServiceAccount",
        "rustfs:PostV5IdentityProviders",
        "rustfs:PatchV5IdentityProvidersByProvider",
        "rustfs:PostV5IdentityProvidersValidate",
        "rustfs:PostV5UsersByUserSetAccess",
        "rustfs:PostV5ServerLicenseImport",
        "rustfs:PostV5InspectionArchives",
        "rustfs:PostV5ObjectTransfers",
        "rustfs:PatchV5BucketsByBucketDurability",
        "rustfs:PostV5BucketsByBucketDurabilityReset",
        "rustfs:PatchV5BucketsByBucketEtagConfig",
        "rustfs:PostV5BucketsByBucketEtagConfigReset",
        "rustfs:PatchV5BucketsByBucketHourlyLifecycle",
        "rustfs:PostV5BucketsByBucketIntegrityJobs",
        "rustfs:PostV5BucketsByBucketIntegrityJobsByJobPause",
        "rustfs:PostV5BucketsByBucketIntegrityJobsByJobResume",
        "rustfs:PostV5BucketsByBucketIntegrityJobsByJobCancel",
        "rustfs:PostV5BucketsByBucketQuotaCheck",
        "rustfs:PostV5BucketsMigrateQuotaProtocol",
        "rustfs:PostV5SiteReplicationTestNetwork",
        "rustfs:PostV5BucketsByBucketRecover",
        "rustfs:PostV5BucketMetadataExports",
        "rustfs:PostV5SiteReplicationRepair",
        "rustfs:PostV5SiteReplicationAddSites",
        "rustfs:PostV5SiteReplicationRemoveSites",
        "rustfs:PostV5TransitionTransactionsByTransactionReconcile",
        "rustfs:PostV5TransitionStateReconcile",
        "rustfs:PostV5RecoveryRecordsByRecordAbandonRemoteCleanup",
        "rustfs:PostV5RecoveryRecordsByRecordRetryTransition",
        "rustfs:PostV5Decommissions",
        "rustfs:PostV5DecommissionsByDecommissionCancel",
        "rustfs:PostV5DecommissionsByDecommissionClear",
        "rustfs:PostV5ClusterStartRebalance",
        "rustfs:PostV5DiagnosticReports",
        "rustfs:PostV5LocksByLockForceUnlock",
        "rustfs:PostV5HealResponsibilitiesByResponsibilityRefresh",
        "rustfs:PostV5HealResponsibilitiesByResponsibilityRecheck",
        "rustfs:PostV5HealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
        "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRefresh",
        "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityRecheck",
        "rustfs:PostV5NodesByNodeHealResponsibilitiesByResponsibilityAcceptUnverifiedRisk",
        "rustfs:PostV5KmsKeys",
        "rustfs:PatchV5KmsConfig",
        "rustfs:PostV5NodesByNodeFreeze",
        "rustfs:PostV5NodesByNodeUnfreeze",
        "rustfs:PostV5ObjectDataCacheFlush",
        "rustfs:PostV5IdentityProvidersByProviderRevokeTokens",
        "rustfs:PatchV5StorageUnits",
        "rustfs:PatchV5ModuleSwitches",
        "rustfs:PostV5SpeedTests",
        "rustfs:PostV5PolicyBindingsAttach",
        "rustfs:PostV5PolicyBindingsDetach",
        "rustfs:PostV5PolicyBindingsReplace",
        "rustfs:PostV5PolicyBindingsSearch",
        "rustfs:PostV5PoolsReload",
        "rustfs:PostV5NodesByNodeRestart",
        "rustfs:PostV5NodesByNodeStop",
        "rustfs:PostV5ScannerResetCycle",
        "rustfs:PostV5ScannerResetUsage",
        "rustfs:PostV5PoolsCheckConfig",
        "rustfs:PostV5PoolsEnterMaintenance",
        "rustfs:PostV5PoolsExitMaintenance",
        "rustfs:PostV5PoolsPreflightReload",
        "rustfs:PostV5HealJobs",
        "rustfs:PostV5HealJobsByJobCancel",
        "rustfs:PostV5DeleteResiduesByResidueDiscard",
        "rustfs:PostV5BucketMetadataImports",
        "rustfs:PostV5BucketsByBucketReplicationTargets",
        "rustfs:PatchV5BucketsByBucketReplicationTargetsByTarget",
        "rustfs:PostV5SiteResyncs",
        "rustfs:PostV5SiteResyncsByResyncCancel",
        "rustfs:PatchV5SiteReplication",
        "rustfs:PostV5SiteReplicationEditState",
        "rustfs:PostV5SiteReplicationRotateServiceAccount",
        "rustfs:PatchV5ReplicationSitesBySite",
        "rustfs:PostV5ReplicationDiffs",
        "rustfs:PostV5LegacyReplicaMetadataRepair",
        "rustfs:PostV5BucketsByBucketRepairReplicaMetadata",
        "rustfs:PostV5BucketsByBucketRepairReplicaTags",
        "rustfs:PostV5Tiers",
        "rustfs:PatchV5TiersByTier",
        "rustfs:PostV5TiersClear",
        "rustfs:PostV5TiersByTierRetryCleanup",
        "rustfs:PostV5TiersByTierMutationsByMutationCancel",
        "rustfs:PostV5RecoveryRecordsByRecordExport",
        "rustfs:PostV5Profiles",
        "rustfs:PostV5ProfilesByProfileStop",
        "rustfs:PostV5UsersByUserEnable",
        "rustfs:PostV5UsersByUserDisable",
        "rustfs:PostV5Users",
        "rustfs:PostV5UsersByUserResetSecret",
        "rustfs:PostV5BatchJobs",
        "rustfs:PostV5BatchJobsByJobCancel",
        "rustfs:PostV5AccountChangePassword",
        "rustfs:PostV5AccountMfaEnroll",
        "rustfs:PostV5AccountMfaActivate",
        "rustfs:PostV5AccountMfaDisable",
        "rustfs:PostV5AccountMfaRegenerateRecoveryCodes",
        "rustfs:PostV5UsersByUserResetMfa",
        "rustfs:PatchV5KmsKeysByKey",
        "rustfs:PostV5KmsKeysByKeyAddTags",
        "rustfs:PostV5KmsKeysByKeyRemoveTags",
        "rustfs:PostV5KmsKeysByKeyEnable",
        "rustfs:PostV5KmsKeysByKeyDisable",
        "rustfs:PostV5KmsKeysByKeyScheduleDeletion",
        "rustfs:PostV5KmsKeysByKeyCancelDeletion",
        "rustfs:PostV5KmsKeysByKeyRotate",
        "rustfs:PostV5ServiceAccountsByServiceAccountRotateSecret",
        "rustfs:PostV5KmsConfigure",
        "rustfs:PostV5KmsReconfigure",
        "rustfs:PostV5BucketsByBucketIntegrityJobsCreateFromManifest",
        "rustfs:PutV5ConfigurationDirectives",
        "rustfs:PutV5ScannerConfig",
        "rustfs:PutV5SiteReplicationAdminEndpoint",
        "rustfs:PostV5KmsStart",
        "rustfs:PostV5KmsStop",
        "rustfs:PostV5KmsReload",
        "rustfs:PostV5KmsClearCache",
        "rustfs:PostV5KmsKeysByKeyDestroy",
        "rustfs:PostV5KmsKeysByKeyGenerateDataKey",
        "rustfs:PostV5KmsRekey",
        "rustfs:PostV5KmsBackups",
        "rustfs:PostV5KmsLocalBackups",
        "rustfs:PostV5KmsLocalRestoresValidate",
        "rustfs:PostV5KmsLocalRestores",
        "rustfs:PostV5KmsLocalRestoresAbort",
        "rustfs:PostV5KmsRestoresValidate",
        "rustfs:PostV5KmsRestores",
        "rustfs:PostV5KmsRestoresByRestoreAbort",
        "rustfs:PostV5PluginDelegations",
        "rustfs:PostV5PluginDelegationsByDelegationIssueAttempt",
        "rustfs:PostV5PluginDelegationsByDelegationRevoke",
        "rustfs:PostV5IamImports",
        "rustfs:PostV5TlsCertificatePublish",
        "rustfs:PostV5PluginDelegationsByDelegationRuns",
        "rustfs:PostV5PluginDelegationsByDelegationRunsByRunCancel",
        "rustfs:PostV5PluginDelegationsByDelegationRunsByRunReplay",
        "rustfs:PostV5TransitionJobs",
        "rustfs:PostV5TransitionJobsByJobCancel",
        "rustfs:PatchV5BucketsByBucketMigration",
        "rustfs:PostV5BucketsByBucketMigrationReset",
        "rustfs:PostV5BucketsByBucketBackfillStart",
        "rustfs:PostV5BucketsByBucketObjectsModifyTags",
        "rustfs:PostV5ObjectZipDownloads",
        "rustfs:PostV5BucketSetupsBySetupResume",
        "rustfs:PostV5AccountCheckPermissions",
        "rustfs:PostV5PluginInstances",
        "rustfs:PatchV5PluginInstancesByInstance",
        "rustfs:PostV5AuditTargets",
        "rustfs:PatchV5AuditTargetsByTarget",
        "rustfs:PostV5NotificationTargets",
        "rustfs:PatchV5NotificationTargetsByTarget",
        "rustfs:PatchV5ConfigSectionsBySection",
        "rustfs:PostV5ConfigSectionsBySectionReset",
        "rustfs:PostV5Policies",
        "rustfs:PatchV5PoliciesByPolicy",
        "rustfs:PostV5Groups",
        "rustfs:PostV5PolicyBindingsBatchReplace",
        "rustfs:PostV5UsersBatchDelete",
        "rustfs:PostV5ServiceAccountsBatchDelete",
        "rustfs:PatchV5Configuration",
        "rustfs:PostV5ConfigRevisionsByRevisionRestore",
        "rustfs:PostV5ConfigRevisionsPurge",
        "rustfs:PostV5GroupsBatchModifyMembers",
        "rustfs:PostV5GroupsByGroupAddMembers",
        "rustfs:PostV5GroupsByGroupRemoveMembers",
        "rustfs:PostV5GroupsByGroupEnable",
        "rustfs:PostV5GroupsByGroupDisable",
        "rustfs:PostV5BucketsByBucketKvEntriesVerifyRead",
        "rustfs:PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsCheckKeys",
        "rustfs:PostV5VectorBucketsByVectorBucketIndexesByIndexVectorsQueryByKey",
        "rustfs:PatchV5BucketsByBucketSettings",
        "rustfs:PostV5BucketsByBucketSettingsClear",
        "rustfs:PatchV5BucketsByBucketQuota",
        "rustfs:PostV5BucketsByBucketQuotaClear",
        "rustfs:PostV5BucketsByBucketLifecycleSaveRule",
        "rustfs:PostV5BucketsByBucketLifecycleRemoveRule",
        "rustfs:PostV5BucketsByBucketNotificationsSaveRule",
        "rustfs:PostV5BucketsByBucketNotificationsRemoveRule",
        "rustfs:PostV5BucketsByBucketReplicationSaveRule",
        "rustfs:PostV5BucketsByBucketReplicationRemoveRule",
        "rustfs:PostV5BucketsByBucketBackfillCancel",
        "rustfs:PostV5Uploads",
        "rustfs:PostV5OperationsByOperationCancel",
        "rustfs:PostV5AccessKeysRevokeSessions",
        "rustfs:PostV5AccessKeysSearch",
        "rustfs:PostV5IamExports",
        "rustfs:PostV5AccountBeginMfaChallenge",
    ];
    let unique: std::collections::BTreeSet<&str> = ops.iter().copied().collect();
    assert_eq!(unique.len(), 194);
    assert_eq!(ops.len(), 194);
    for op in ops {
        assert_eq!(
            check(op, &[HEX], SigLocation::Header),
            Some((PayloadMode::ExactSha256([4; 32]), BodyDigestObligation::Sha256([4; 32])))
        );
        for invalid in [
            &[] as &[&str],
            &["UNSIGNED-PAYLOAD"],
            &[HEX, HEX],
            &["BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="],
            &["NOT-A-DIGEST"],
            &["STREAMING-AWS4-HMAC-SHA256-PAYLOAD"],
            &["STREAMING-UNSIGNED-PAYLOAD-TRAILER"],
        ] {
            assert_eq!(check(op, invalid, SigLocation::Header), None, "{op} {invalid:?}");
        }
        assert_eq!(check(op, &[HEX], SigLocation::Query), None);
    }
    assert_eq!(
        check("rustfs:PostV4AccountPermissions", &["UNSIGNED-PAYLOAD"], SigLocation::Header),
        Some((PayloadMode::Unsigned, BodyDigestObligation::None))
    );
}
