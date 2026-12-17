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

//! Checksum waivers for MinIO clients (rustfs/gateway#916), s3cmd ACL writes
//! (rustfs/gateway#912), the RustFS preset and explicit legacy replay (rustfs/backlog#1677, R5).
//!
//! Responsible for: [`ServiceBuilder::accept_minio_client_checksum_omissions`],
//! [`ServiceBuilder::accept_s3cmd_acl_checksum_omissions`], [`ServiceBuilder::accept_rustfs_checksum_omissions`] and
//! [`ServiceBuilder::accept_all_checksum_omissions`], the closed set of operations each covers,
//! and the per-request decision the assembly applies to the routed view.
//! NOT responsible for: the requirement itself or verifying a digest a request does send
//! (`rustfs_gateway_core::codec::value`), which the waiver never touches.
//! Upstream: `super::ServiceBuilder`. Downstream: `super::view_policy::ViewPolicy`, which applies
//! [`ChecksumWaiver`] to the view every decoder reads.
//!
//! # Why the set is exactly these operations
//!
//! The pinned AWS model marks both `httpChecksumRequired`, and the core keeps that default. The
//! MinIO SDKs the RustFS user base runs omit the digest on exactly these two writes, and RustFS
//! (through s3s) accepts them today, so a RustFS deployment that kept the requirement would break
//! `mc anonymous set` on the day it moved to the gateway:
//!
//! - `PutBucketPolicy`: minio-go v7.0.97 `SetBucketPolicy` sends no `Content-MD5`
//!   (<https://github.com/minio/minio-go/blob/v7.0.97/api-bucket-policy.go>), and `mc anonymous
//!   set` goes through it; minio-js 8.0.6 `setBucketPolicy` sends none either. Both were executed
//!   against `compat-sut` and refused with `400 InvalidRequest` (rustfs/gateway#756).
//! - `PutBucketVersioning`: minio-js 8.0.6 `setBucketVersioning` sends no `Content-MD5`
//!   (<https://github.com/minio/minio-js/blob/212f2821110e01b0ba5d81b27e11d10fdcb29d7b/src/internal/client.ts>).
//!
//! Every other checksum-required bucket write is checksummed by minio-go, minio-js and minio-py,
//! so it stays required.
//!
//! # Why s3cmd's set is exactly the two ACL writes
//!
//! s3cmd 2.4.0 puts a `Content-MD5` on every configuration write except `set_acl`
//! (<https://github.com/s3tools/s3cmd/blob/v2.4.0/S3/S3.py>). `set_acl` is what `s3cmd setacl`
//! calls, for a bucket or an object, and what `s3cmd cp` calls after a copy to carry the source's
//! ACL over — tolerating a `501` there, but not a `400`. RustFS (through s3s) enforces no request
//! checksum on either ACL write, so its backend answers them: a canned ACL is accepted, and an
//! `AccessControlPolicy` document is `501 NotImplemented`, which is how `s3cmd cp` succeeds against
//! it today.

//!
//! # Why the RustFS profile accepts some checksum omissions
//!
//! Legacy RustFS requires an integrity claim on no operation. Its request decoding reads
//! `Content-MD5` and every `x-amz-checksum-*` as optional members, and the only comparisons of a
//! declared `Content-MD5` in RustFS are in its object writes (rustfs/rustfs@e870a6d25b
//! `rustfs/src/app/object/put.rs:1724`, `rustfs/src/app/multipart_usecase.rs:1300` and
//! `rustfs/src/app/object/extract.rs:2129`); none of the handlers behind
//! [`CHECKSUM_REQUIRED_OPERATIONS`] reads one (`rustfs/src/storage/ecfs.rs:751` DeleteObjects,
//! `:1311` PutBucketAcl, `:1424` PutBucketLifecycleConfiguration, `:1440` PutBucketPolicy,
//! `:1483` PutPublicAccessBlock, `:1498` PutBucketVersioning, `:1539` PutObjectAcl, `:1571`
//! PutObjectLegalHold, `:1773` PutObjectRetention, `:1894` PutObjectTagging, …). Run against a
//! legacy RustFS build, all eighteen writes with no integrity header are answered `200`/`204`
//! and stored (PutBucketReplication's `400` names its replication target, not a checksum).
//!
//! The RustFS preset retains the two client waivers above and a small set of legacy writes. The explicit
//! [`ServiceBuilder::accept_all_checksum_omissions`] switch preserves the old behaviour.
//! Neither switch waives verification of a supplied checksum.

use super::ServiceBuilder;
use rustfs_gateway_core::codec::MetaView;

/// The operations the MinIO-client waiver makes checksum-optional, and no others.
pub const MINIO_CLIENT_CHECKSUM_OPTIONAL_OPERATIONS: [&str; 2] = ["PutBucketPolicy", "PutBucketVersioning"];

/// The operations the s3cmd waiver makes checksum-optional, and no others.
pub const S3CMD_CHECKSUM_OPTIONAL_OPERATIONS: [&str; 2] = ["PutBucketAcl", "PutObjectAcl"];

/// Every operation the pinned AWS model marks `httpChecksumRequired`: the set
/// [`ServiceBuilder::accept_all_checksum_omissions`] makes checksum-optional, and no others.
pub const CHECKSUM_REQUIRED_OPERATIONS: [&str; 18] = [
    "DeleteObjects",
    "PutBucketAcl",
    "PutBucketCors",
    "PutBucketEncryption",
    "PutBucketLifecycleConfiguration",
    "PutBucketLogging",
    "PutBucketPolicy",
    "PutBucketReplication",
    "PutBucketRequestPayment",
    "PutBucketTagging",
    "PutBucketVersioning",
    "PutBucketWebsite",
    "PutObjectAcl",
    "PutObjectLegalHold",
    "PutObjectLockConfiguration",
    "PutObjectRetention",
    "PutObjectTagging",
    "PutPublicAccessBlock",
];

/// Which modelled checksum requirements may be waived beyond the client-specific exceptions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Scope {
    #[default]
    ClientsOnly,
    RustFs,
    All,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ChecksumWaiver {
    minio_clients: bool,
    s3cmd: bool,
    scope: Scope,
}

impl ChecksumWaiver {
    pub(crate) const fn profile_switch(self) -> Option<&'static str> {
        match self.scope {
            Scope::ClientsOnly => None,
            Scope::RustFs => Some("accept_rustfs_checksum_omissions"),
            Scope::All => Some("accept_all_checksum_omissions"),
        }
    }

    fn waives(self, operation: &str) -> bool {
        match self.scope {
            Scope::ClientsOnly => {
                (self.minio_clients && MINIO_CLIENT_CHECKSUM_OPTIONAL_OPERATIONS.contains(&operation))
                    || (self.s3cmd && S3CMD_CHECKSUM_OPTIONAL_OPERATIONS.contains(&operation))
            }
            // Keep the RustFS exceptions closed so new model requirements apply by default.
            Scope::RustFs => matches!(
                operation,
                "DeleteObjects"
                    | "PutBucketAcl"
                    | "PutBucketPolicy"
                    | "PutBucketTagging"
                    | "PutBucketVersioning"
                    | "PutObjectAcl"
                    | "PutObjectLegalHold"
                    | "PutObjectRetention"
                    | "PutObjectTagging"
            ),
            Scope::All => CHECKSUM_REQUIRED_OPERATIONS.contains(&operation),
        }
    }

    /// Apply only the checksum waiver selected for the routed operation.
    pub(crate) fn apply<'a>(self, operation: &str, meta: MetaView<'a>) -> MetaView<'a> {
        if self.waives(operation) {
            meta.with_integrity_optional()
        } else {
            meta
        }
    }
}

impl ServiceBuilder {
    /// Accepts the MinIO clients' omission of the body checksum the AWS model requires, on
    /// exactly [`MINIO_CLIENT_CHECKSUM_OPTIONAL_OPERATIONS`] (rustfs/gateway#916).
    ///
    /// Off by default: the core answers the AWS model, `400 InvalidRequest` for a body with no
    /// integrity claim. The RustFS profile turns it on so that `mc anonymous set` and the MinIO
    /// SDKs keep working as they do against RustFS today. A `Content-MD5` or `x-amz-checksum-*`
    /// the request does send is still verified.
    #[must_use]
    pub fn accept_minio_client_checksum_omissions(mut self) -> Self {
        self.view_policy.checksum_waiver.minio_clients = true;
        self
    }

    /// Accepts s3cmd's omission of the body checksum the AWS model requires, on exactly
    /// [`S3CMD_CHECKSUM_OPTIONAL_OPERATIONS`] (rustfs/gateway#912).
    ///
    /// Off by default, and independent of
    /// [`accept_minio_client_checksum_omissions`](Self::accept_minio_client_checksum_omissions).
    /// The RustFS profile turns it on so that `s3cmd cp` and `s3cmd setacl` keep working as they
    /// do against RustFS today. A `Content-MD5` or `x-amz-checksum-*` the request does send is
    /// still verified.
    #[must_use]
    pub fn accept_s3cmd_acl_checksum_omissions(mut self) -> Self {
        self.view_policy.checksum_waiver.s3cmd = true;
        self
    }

    /// Accepts missing checksums on bulk deletes, ACLs, policies, tagging, versioning,
    /// object legal holds and retention. Other modelled checksum requirements still apply.
    /// This is the policy selected by [`Self::rustfs_profile`]. An explicit
    /// [`Self::accept_all_checksum_omissions`] takes precedence in either order.
    #[must_use]
    pub fn accept_rustfs_checksum_omissions(mut self) -> Self {
        let scope = &mut self.view_policy.checksum_waiver.scope;
        if *scope != Scope::All {
            *scope = Scope::RustFs;
        }
        self
    }

    /// Restores the legacy waiver for all [`CHECKSUM_REQUIRED_OPERATIONS`], including bucket
    /// configuration writes. Overrides [`Self::rustfs_profile`] in either order. Supplied checksums are
    /// still verified.
    #[must_use]
    pub fn accept_all_checksum_omissions(mut self) -> Self {
        self.view_policy.checksum_waiver.scope = Scope::All;
        self
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)] // Test code: a missing spec file is a failed test.
mod tests {
    use super::*;

    #[test]
    fn the_waiver_set_is_closed_and_off_by_default() {
        let waiver = ChecksumWaiver {
            minio_clients: true,
            s3cmd: false,
            scope: Scope::ClientsOnly,
        };
        assert!(waiver.minio_clients);
        assert_eq!(
            ChecksumWaiver::default(),
            ChecksumWaiver {
                minio_clients: false,
                s3cmd: false,
                scope: Scope::ClientsOnly,
            }
        );
        assert!(MINIO_CLIENT_CHECKSUM_OPTIONAL_OPERATIONS.contains(&"PutBucketPolicy"));
        assert!(!MINIO_CLIENT_CHECKSUM_OPTIONAL_OPERATIONS.contains(&"PutBucketLifecycleConfiguration"));
        assert!(!MINIO_CLIENT_CHECKSUM_OPTIONAL_OPERATIONS.contains(&"DeleteObjects"));
    }

    #[test]
    fn each_family_waives_only_its_own_closed_set() {
        let s3cmd = ChecksumWaiver {
            minio_clients: false,
            s3cmd: true,
            scope: Scope::ClientsOnly,
        };
        assert!(s3cmd.waives("PutObjectAcl"));
        assert!(s3cmd.waives("PutBucketAcl"));
        for other in [
            "PutBucketPolicy",
            "PutBucketVersioning",
            "PutBucketLifecycleConfiguration",
            "DeleteObjects",
            "PutObject",
        ] {
            assert!(!s3cmd.waives(other), "{other}");
        }
        let minio = ChecksumWaiver {
            minio_clients: true,
            s3cmd: false,
            scope: Scope::ClientsOnly,
        };
        assert!(minio.waives("PutBucketPolicy"));
        assert!(!minio.waives("PutObjectAcl"));
        assert!(!minio.waives("PutBucketAcl"));
        for operation in ["PutObjectAcl", "PutBucketAcl", "PutBucketPolicy"] {
            assert!(!ChecksumWaiver::default().waives(operation), "{operation}");
        }
    }

    /// The operations whose generated decoder calls `require_integrity`, read from the spec the
    /// codecs are generated from, so a re-pinned model that adds or drops one fails here first.
    fn modelled_requirement() -> Vec<String> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/operations");
        let mut required = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("the generated spec directory is present") {
            let path = entry.expect("a readable spec entry").path();
            let text = std::fs::read_to_string(&path).expect("a readable operation spec");
            let flags: Vec<&str> = text
                .lines()
                .filter(|line| line.starts_with("http_checksum_required = "))
                .collect();
            assert_eq!(flags.len(), 1, "{} states the requirement once", path.display());
            if flags.first() == Some(&"http_checksum_required = true") {
                let name = path.file_stem().and_then(|stem| stem.to_str()).expect("an operation name");
                required.push(name.to_owned());
            }
        }
        required.sort_unstable();
        required
    }

    #[test]
    fn the_full_waiver_covers_exactly_the_modelled_requirement() {
        let mut listed: Vec<String> = CHECKSUM_REQUIRED_OPERATIONS.iter().map(|name| (*name).to_owned()).collect();
        listed.sort_unstable();
        assert_eq!(listed, modelled_requirement());
    }

    #[test]
    fn n_the_full_waiver_is_off_by_default_and_waives_nothing_the_model_leaves_optional() {
        let every = ChecksumWaiver {
            minio_clients: false,
            s3cmd: false,
            scope: Scope::All,
        };
        for operation in CHECKSUM_REQUIRED_OPERATIONS {
            assert!(every.waives(operation), "{operation}");
            assert!(!ChecksumWaiver::default().waives(operation), "{operation}");
        }
        for unrequired in [
            "PutObject",
            "UploadPart",
            "CompleteMultipartUpload",
            "PutBucketAccelerateConfiguration",
            "PutBucketNotificationConfiguration",
            "GetObject",
        ] {
            assert!(!every.waives(unrequired), "{unrequired}");
        }
    }

    #[test]
    fn n_the_two_client_waivers_together_stay_short_of_the_full_one() {
        let both = ChecksumWaiver {
            minio_clients: true,
            s3cmd: true,
            scope: Scope::ClientsOnly,
        };
        let waived: Vec<&str> = CHECKSUM_REQUIRED_OPERATIONS
            .into_iter()
            .filter(|operation| both.waives(operation))
            .collect();
        assert_eq!(waived, ["PutBucketAcl", "PutBucketPolicy", "PutBucketVersioning", "PutObjectAcl"]);
    }
}
