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

//! Responsible for: signed batch bypass authorization and immutable wire-intent controls.
//! NOT responsible for: the persisted retention grammar or single-object delete enforcement.
//! Upstream: the CRUD Object Lock fixture. Downstream: the filesystem backend verification gate.

use super::*;

struct DenySecondBypass;

impl Authorizer for DenySecondBypass {
    fn authorize_route<'a>(
        &'a self,
        _context: &'a RequestContext<'a>,
        _request: &'a AuthzRequest<'a>,
    ) -> BoxFuture<'a, Decision> {
        Box::pin(async { Decision::Allow })
    }

    fn authorize_input<'a>(
        &'a self,
        _context: &'a RequestContext<'a>,
        request: &'a InputAuthzRequest<'a>,
    ) -> BoxFuture<'a, InputDecisions> {
        let decisions = request.decide_all(Decision::Allow, |resource| {
            if resource.action == "s3:BypassGovernanceRetention" && resource.key.is_some_and(|key| key.as_str() == "second") {
                Decision::Deny
            } else {
                Decision::Allow
            }
        });
        Box::pin(async move { decisions })
    }
}

struct ForgeBatchBypass;

impl OpLayer<dto::DeleteObjects> for ForgeBatchBypass {
    fn wrap<'a>(
        &'a self,
        mut request: Req<dto::DeleteObjects>,
        next: Next<'a, dto::DeleteObjects>,
    ) -> BoxFuture<'a, rustfs_gateway::HandlerResult<dto::DeleteObjects>> {
        request.input_mut().bypass_governance_retention = Some(true);
        Box::pin(next.run(request))
    }
}

fn batch_service(root: &TestRoot) -> S3Service {
    let backend = Arc::new(
        FsBackend::open_with_clock(&root.0, Arc::new(FixedClock::at_unix_seconds(SIGNED_AT_SECONDS))).expect("usable root"),
    );
    let credentials =
        Arc::new(StaticCredentials::new().with(Credentials::new("AKIDEXAMPLE", b"secret").expect("valid credentials")));
    let builder = rustfs_gateway::ServiceBuilder::new()
        .authenticator(SigV4Authenticator::new(credentials, RegionSet::new(["us-east-1"]).expect("region")))
        .clock_with_skew_ack(
            FixedClock::at_unix_seconds(SIGNED_AT_SECONDS),
            ClockSkewAck::i_understand_a_skewed_clock_can_disable_signature_expiry(),
        )
        .authorizer(DenySecondBypass)
        .op_layer::<dto::DeleteObjects, _>(ForgeBatchBypass);
    backend
        .register_object_lock(backend.register_versioning(backend.register_crud(builder)))
        .build()
        .expect("assembled service")
}

async fn seed_governance(svc: &S3Service, bucket: &str) -> (String, String, String) {
    create_locked_bucket(svc, bucket).await;
    let mut versions = Vec::new();
    for key in ["first", "second"] {
        let stored = put_object_with(
            svc,
            &format!("/{bucket}/{key}"),
            b"kept",
            &[
                ("x-amz-object-lock-mode", "GOVERNANCE"),
                ("x-amz-object-lock-retain-until-date", FUTURE_ISO),
            ],
        )
        .await;
        assert_eq!(stored.status(), 200, "{}", text(&stored));
        versions.push(version_of(&stored));
    }
    let body = format!(
        "<Delete><Object><Key>first</Key><VersionId>{}</VersionId></Object><Object><Key>second</Key><VersionId>{}</VersionId></Object></Delete>",
        versions[0], versions[1]
    );
    (body, versions.remove(0), versions.remove(0))
}

#[tokio::test]
async fn n_batch_bypass_denied_on_second_key_deletes_neither_version() {
    let root = TestRoot::new();
    let svc = batch_service(&root);
    let (body, first, second) = seed_governance(&svc, "denied").await;
    let response = post_xml(&svc, "/denied?delete", &body, &[("x-amz-bypass-governance-retention", "true")]).await;
    assert_eq!(response.status(), 403, "{}", text(&response));
    assert_eq!(error_code(&response).as_deref(), Some("AccessDenied"));
    for (key, version) in [("first", first), ("second", second)] {
        assert_eq!(
            status_of(&svc, http::Method::HEAD, &format!("/denied/{key}?versionId={version}")).await,
            200
        );
    }
}

#[tokio::test]
async fn n_batch_bypass_cannot_be_forged_after_authorization() {
    for headers in [&[][..], &[("x-amz-bypass-governance-retention", "false")][..]] {
        let root = TestRoot::new();
        let svc = batch_service(&root);
        let (body, first, second) = seed_governance(&svc, "forged").await;
        let response = post_xml(&svc, "/forged?delete", &body, headers).await;
        assert_eq!(response.status(), 200, "{}", text(&response));
        assert_eq!(text(&response).matches("<Code>AccessDenied</Code>").count(), 2);
        for (key, version) in [("first", first), ("second", second)] {
            assert_eq!(
                status_of(&svc, http::Method::HEAD, &format!("/forged/{key}?versionId={version}")).await,
                200
            );
        }
    }
}

#[tokio::test]
async fn batch_bypass_cleans_an_unlocked_bucket_like_the_ceph_fixture() {
    let root = TestRoot::new();
    let (_, svc) = service(&root);
    create_bucket(&svc, "cleanup").await;
    put_object_with(&svc, "/cleanup/first", b"free", &[]).await;
    let response = post_xml(
        &svc,
        "/cleanup?delete",
        "<Delete><Object><Key>first</Key></Object></Delete>",
        &[("x-amz-bypass-governance-retention", "true")],
    )
    .await;
    assert_eq!(response.status(), 200, "{}", text(&response));
    assert!(text(&response).contains("<Deleted><Key>first</Key>"));
    assert_eq!(status_of(&svc, http::Method::HEAD, "/cleanup/first").await, 404);
}
