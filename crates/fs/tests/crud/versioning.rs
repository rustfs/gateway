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

//! Signed production-service evidence for persistent object versioning.
//!
//! Responsible for: enabled/suspended transitions, opaque versions, delete markers, restart
//! persistence, deterministic census ordering, and pre-publication refusal of invalid legacy paths.
//! NOT responsible for: lifecycle, multipart version publication, copy, tags, or ordinary listing.
//! Upstream: the shared CRUD service fixture. Downstream: the crate verification gate.

use super::*;

#[path = "shared_root.rs"]
mod shared_root;

fn versioning_document(status: &str) -> Bytes {
    Bytes::from(format!(
        "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{status}</Status></VersioningConfiguration>"
    ))
}

async fn create_bucket(service: &S3Service, bucket: &str) {
    assert_eq!(
        exchange(service, signed(http::Method::PUT, &format!("/{bucket}"), Bytes::new()))
            .await
            .status(),
        200
    );
}

pub(super) async fn set_versioning(service: &S3Service, bucket: &str, status: &str) -> rustfs_gateway::WireResponse {
    let checksum = match status {
        "Enabled" => "QQFYoy/mRYV9PGZUfFi0Bw==",
        "Suspended" => "orZUUp7E9srl53Od8p1glA==",
        _ => "invalid-test-checksum",
    };
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::HeaderName::from_static("content-md5"),
        http::HeaderValue::from_str(checksum).expect("a fixture checksum header"),
    );
    exchange(
        service,
        signed_with_headers(http::Method::PUT, &format!("/{bucket}?versioning"), versioning_document(status), headers),
    )
    .await
}

async fn put(service: &S3Service, bucket: &str, key: &str, body: &'static [u8]) -> rustfs_gateway::WireResponse {
    exchange(service, signed(http::Method::PUT, &format!("/{bucket}/{key}"), Bytes::from_static(body))).await
}

fn body(response: &rustfs_gateway::WireResponse) -> String {
    String::from_utf8_lossy(response.body()).into_owned()
}

fn header_text<'a>(response: &'a rustfs_gateway::WireResponse, name: &str) -> Option<&'a str> {
    header(response, name).and_then(|value| value.to_str().ok())
}

/// Positive — enabled versions remain addressable, ordered, and durable across a reopen.
#[tokio::test]
async fn enabled_versions_and_delete_markers_survive_restart() {
    let root = TestRoot::new();
    let (_, running) = service(&root);
    create_bucket(&running, "archive").await;
    let enabled = set_versioning(&running, "archive", "Enabled").await;
    assert_eq!(enabled.status(), 200, "{}", body(&enabled));
    let configured = exchange(&running, signed(http::Method::GET, "/archive?versioning", Bytes::new())).await;
    assert_eq!(configured.status(), 200);
    assert!(body(&configured).contains("<Status>Enabled</Status>"));

    let first = put(&running, "archive", "report", b"first").await;
    let first_id = header_text(&first, "x-amz-version-id")
        .expect("enabled puts return an id")
        .to_owned();
    let second = put(&running, "archive", "report", b"second").await;
    let second_id = header_text(&second, "x-amz-version-id")
        .expect("enabled puts return an id")
        .to_owned();
    assert_ne!(first_id, second_id);
    assert_eq!(
        exchange(&running, signed(http::Method::GET, "/archive/report", Bytes::new()))
            .await
            .body()
            .as_ref(),
        b"second"
    );
    assert_eq!(
        exchange(
            &running,
            signed(http::Method::GET, &format!("/archive/report?versionId={first_id}"), Bytes::new(),),
        )
        .await
        .body()
        .as_ref(),
        b"first"
    );

    let census = exchange(&running, signed(http::Method::GET, "/archive?versions", Bytes::new())).await;
    let census_body = body(&census);
    assert_eq!(census.status(), 200, "{census_body}");
    assert!(census_body.find(&second_id) < census_body.find(&first_id));
    assert!(census_body.contains("<LastModified>2026-01-02T03:04:05.000Z</LastModified>"));

    let deleted = exchange(&running, signed(http::Method::DELETE, "/archive/report", Bytes::new())).await;
    assert_eq!(deleted.status(), 204);
    assert_eq!(header_text(&deleted, "x-amz-delete-marker"), Some("true"));
    let marker_id = header_text(&deleted, "x-amz-version-id").expect("a marker id").to_owned();
    drop(running);

    let (_, reopened) = service(&root);
    assert_eq!(
        exchange(&reopened, signed(http::Method::GET, "/archive/report", Bytes::new()))
            .await
            .status(),
        404
    );
    assert_eq!(
        exchange(
            &reopened,
            signed(http::Method::DELETE, &format!("/archive/report?versionId={marker_id}"), Bytes::new(),),
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        exchange(&reopened, signed(http::Method::GET, "/archive/report", Bytes::new()))
            .await
            .body()
            .as_ref(),
        b"second"
    );
    let after_delete = put(&reopened, "archive", "report", b"third").await;
    assert_ne!(header_text(&after_delete, "x-amz-version-id").expect("a later version id"), marker_id);
}

/// Negative — an unconfigured backend omits Owner instead of serializing an empty owner record.
#[tokio::test]
async fn n_unconfigured_owner_is_absent_from_version_census() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "owner-absent").await;
    assert_eq!(set_versioning(&service, "owner-absent", "Enabled").await.status(), 200);
    assert_eq!(put(&service, "owner-absent", "key", b"body").await.status(), 200);

    let census = exchange(&service, signed(http::Method::GET, "/owner-absent?versions", Bytes::new())).await;
    let census_body = body(&census);
    assert_eq!(census.status(), 200, "{census_body}");
    assert!(!census_body.contains("<Owner>"), "{census_body}");
}

/// Positive — every object version and delete marker carries the backend's configured owner.
#[tokio::test]
async fn configured_owner_covers_every_version_and_delete_marker() {
    let root = TestRoot::new();
    let backend = Arc::new(
        FsBackend::open_with_clock(&root.0, Arc::new(FixedClock::at_unix_seconds(SIGNED_AT_SECONDS)))
            .expect("a usable test root")
            .with_owner("version-owner", "Version Owner"),
    );
    let (_, service) = service_with_backend(backend);
    create_bucket(&service, "owned-versions").await;
    assert_eq!(set_versioning(&service, "owned-versions", "Enabled").await.status(), 200);
    assert_eq!(put(&service, "owned-versions", "key", b"one").await.status(), 200);
    assert_eq!(put(&service, "owned-versions", "key", b"two").await.status(), 200);
    assert_eq!(
        exchange(&service, signed(http::Method::DELETE, "/owned-versions/key", Bytes::new()),)
            .await
            .status(),
        204
    );

    let census = exchange(&service, signed(http::Method::GET, "/owned-versions?versions", Bytes::new())).await;
    let census_body = body(&census);
    assert_eq!(census.status(), 200, "{census_body}");
    assert_eq!(census_body.matches("<ID>version-owner</ID>").count(), 3, "{census_body}");
    assert_eq!(
        census_body.matches("<DisplayName>Version Owner</DisplayName>").count(),
        3,
        "{census_body}"
    );
}

/// Positive — suspension replaces only the null version and preserves prior opaque versions.
#[tokio::test]
async fn suspension_keeps_opaque_history_and_replaces_null_current() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "suspended").await;
    assert_eq!(set_versioning(&service, "suspended", "Enabled").await.status(), 200);
    let historic = put(&service, "suspended", "key", b"historic").await;
    let historic_id = header_text(&historic, "x-amz-version-id").expect("an opaque id").to_owned();
    assert_eq!(set_versioning(&service, "suspended", "Suspended").await.status(), 200);
    // A write into a suspended bucket reports no version id, as RustFS answers it (it reports one
    // only while versioning is enabled) and as s3-tests expects (rustfs/gateway#1003); the null
    // version it wrote is still listed below.
    assert_eq!(
        header_text(&put(&service, "suspended", "key", b"null-one").await, "x-amz-version-id"),
        None
    );
    assert_eq!(
        header_text(&put(&service, "suspended", "key", b"null-two").await, "x-amz-version-id"),
        None
    );
    let census = body(&exchange(&service, signed(http::Method::GET, "/suspended?versions", Bytes::new())).await);
    assert_eq!(census.matches("<VersionId>null</VersionId>").count(), 1);
    assert!(census.contains(&historic_id));
    assert_eq!(
        exchange(
            &service,
            signed(http::Method::GET, &format!("/suspended/key?versionId={historic_id}"), Bytes::new(),),
        )
        .await
        .body()
        .as_ref(),
        b"historic"
    );
}

/// Negative — an unknown explicit version fails as `NoSuchVersion` for GET and HEAD.
#[tokio::test]
async fn unknown_explicit_versions_fail_closed() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "missing").await;
    for method in [http::Method::GET, http::Method::HEAD] {
        let is_get = method == http::Method::GET;
        let response = exchange(&service, signed(method, "/missing/key?versionId=does-not-exist", Bytes::new())).await;
        assert_eq!(response.status(), 404);
        if is_get {
            assert!(body(&response).contains("<Code>NoSuchVersion</Code>"));
        } else {
            assert!(response.body().is_empty());
        }
    }
}

/// Negative — a delete marker cannot be read as an empty object.
#[tokio::test]
async fn explicit_delete_marker_get_is_method_not_allowed() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "markers").await;
    assert_eq!(set_versioning(&service, "markers", "Enabled").await.status(), 200);
    let marker = exchange(&service, signed(http::Method::DELETE, "/markers/key", Bytes::new())).await;
    let marker_id = header_text(&marker, "x-amz-version-id").expect("a marker id");
    let response = exchange(
        &service,
        signed(http::Method::GET, &format!("/markers/key?versionId={marker_id}"), Bytes::new()),
    )
    .await;
    assert_eq!(response.status(), 405, "{}", body(&response));
    assert!(body(&response).contains("<Code>MethodNotAllowed</Code>"));
}

/// Negative — a version id minted for another key discloses no object bytes.
#[tokio::test]
async fn a_version_id_is_bound_to_its_key() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "binding").await;
    assert_eq!(set_versioning(&service, "binding", "Enabled").await.status(), 200);
    let stored = put(&service, "binding", "one", b"secret body").await;
    let id = header_text(&stored, "x-amz-version-id").expect("an opaque id");
    let response = exchange(&service, signed(http::Method::GET, &format!("/binding/two?versionId={id}"), Bytes::new())).await;
    assert_eq!(response.status(), 404);
    assert!(!body(&response).contains("secret body"));
}

/// Negative — a corrupt persisted status never silently disables version retention.
#[tokio::test]
async fn corrupt_persisted_status_fails_closed_after_restart() {
    let root = TestRoot::new();
    let (_, running) = service(&root);
    create_bucket(&running, "corrupt").await;
    assert_eq!(set_versioning(&running, "corrupt", "Enabled").await.status(), 200);
    drop(running);
    let bucket = root.0.join(format!("b-{}", hex::encode("corrupt")));
    std::fs::write(bucket.join("versioning-status"), b"Broken\n").expect("the exact fixture status is corruptible");
    let (_, reopened) = service(&root);
    let response = put(&reopened, "corrupt", "key", b"must-not-publish").await;
    assert_eq!(response.status(), 500);
    assert_eq!(
        exchange(&reopened, signed(http::Method::GET, "/corrupt/key", Bytes::new()))
            .await
            .status(),
        500
    );
}

/// Negative — a symlink cannot replace the persistent version record directory.
#[cfg(unix)]
#[tokio::test]
async fn symlinked_version_storage_is_refused() {
    use std::os::unix::fs::symlink;

    let root = TestRoot::new();
    let outside = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "linked-versions").await;
    let versions = root.0.join(format!("b-{}", hex::encode("linked-versions"))).join("versions");
    std::fs::remove_dir(&versions).expect("the empty version directory is removable");
    symlink(&outside.0, &versions).expect("a test symlink");
    let response = put(&service, "linked-versions", "key", b"outside").await;
    assert_eq!(response.status(), 400);
    assert!(!outside.0.join("body").exists());
}

/// Negative — a legacy symlink is refused before a replacement null version becomes current.
#[cfg(unix)]
#[tokio::test]
async fn n_put_preflights_symlinked_legacy_path_before_publishing_null_version() {
    use std::os::unix::fs::symlink;

    let root = TestRoot::new();
    let outside = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "legacy-link-put").await;
    assert_eq!(put(&service, "legacy-link-put", "key", b"previous").await.status(), 200);

    let outside_file = outside.0.join("outside");
    std::fs::write(&outside_file, b"outside sentinel").expect("the outside fixture is writable");
    let legacy = legacy_object_path(&root, "legacy-link-put", "key");
    symlink(&outside_file, &legacy).expect("the legacy fixture symlink is creatable");

    let failed = put(&service, "legacy-link-put", "key", b"must-not-publish").await;
    assert_eq!(failed.status(), 400, "{}", body(&failed));
    assert!(body(&failed).contains("<Code>InvalidRequest</Code>"));
    assert_eq!(
        std::fs::read(&outside_file).expect("the outside fixture remains readable"),
        b"outside sentinel"
    );

    let current = exchange(&service, signed(http::Method::GET, "/legacy-link-put/key", Bytes::new())).await;
    assert_eq!(current.status(), 200, "{}", body(&current));
    assert_eq!(current.body().as_ref(), b"previous");
}

/// Negative — another invalid legacy file type is refused without replacing the readable object.
#[tokio::test]
async fn n_put_preflights_non_file_legacy_path_before_publishing_null_version() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "legacy-directory-put").await;
    assert_eq!(put(&service, "legacy-directory-put", "key", b"previous").await.status(), 200);

    let legacy = legacy_object_path(&root, "legacy-directory-put", "key");
    std::fs::create_dir(&legacy).expect("the invalid legacy directory is creatable");
    let failed = put(&service, "legacy-directory-put", "key", b"must-not-publish").await;
    assert_eq!(failed.status(), 400, "{}", body(&failed));
    assert!(legacy.is_dir());

    let current = exchange(&service, signed(http::Method::GET, "/legacy-directory-put/key", Bytes::new())).await;
    assert_eq!(current.status(), 200, "{}", body(&current));
    assert_eq!(current.body().as_ref(), b"previous");
}

/// Negative — a publication failure after a safe preflight retains the prior readable version.
#[tokio::test]
async fn n_put_publication_failure_retains_the_previous_readable_object() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "legacy-publish-failure").await;
    assert_eq!(put(&service, "legacy-publish-failure", "key", b"previous").await.status(), 200);
    let legacy = legacy_object_path(&root, "legacy-publish-failure", "key");
    std::fs::write(&legacy, b"safe legacy bytes").expect("the safe legacy fixture is writable");

    let bucket = root.0.join(format!("b-{}", hex::encode("legacy-publish-failure")));
    let sequence = bucket.join("version-sequence");
    std::fs::remove_file(&sequence).expect("the sequence fixture is removable");
    std::fs::create_dir(&sequence).expect("the invalid sequence fixture is creatable");

    let failed = put(&service, "legacy-publish-failure", "key", b"must-not-publish").await;
    assert_eq!(failed.status(), 400, "{}", body(&failed));
    assert!(legacy.is_file());

    let current = exchange(&service, signed(http::Method::GET, "/legacy-publish-failure/key", Bytes::new())).await;
    assert_eq!(current.status(), 200, "{}", body(&current));
    assert_eq!(current.body().as_ref(), b"previous");
}

/// Positive — a safe legacy regular file is retired after its replacement is published.
#[tokio::test]
async fn put_retires_a_safe_legacy_file_after_publishing_its_replacement() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "legacy-regular-put").await;
    let legacy = legacy_object_path(&root, "legacy-regular-put", "key");
    std::fs::write(&legacy, b"legacy bytes").expect("the safe legacy fixture is writable");
    let before = exchange(&service, signed(http::Method::GET, "/legacy-regular-put/key", Bytes::new())).await;
    assert_eq!(before.status(), 200);
    assert_eq!(before.body().as_ref(), b"legacy bytes");

    let stored = put(&service, "legacy-regular-put", "key", b"replacement").await;
    assert_eq!(stored.status(), 200, "{}", body(&stored));
    assert!(!legacy.exists());
    let current = exchange(&service, signed(http::Method::GET, "/legacy-regular-put/key", Bytes::new())).await;
    assert_eq!(current.status(), 200);
    assert_eq!(current.body().as_ref(), b"replacement");
}

async fn list_versions(service: &S3Service, bucket: &str, query: &str) -> rustfs_gateway::WireResponse {
    exchange(service, signed(http::Method::GET, &format!("/{bucket}?versions&{query}"), Bytes::new())).await
}

/// Negative — a version cursor sent without its key cursor is refused with `InvalidArgument`
/// (`c-list-0034`), whether or not it names a real version: answering page one would repeat
/// every entry the client believes it already has. Mint's `versioning` suite sends exactly this
/// (rustfs/gateway#756).
#[tokio::test]
async fn n_a_version_marker_without_a_key_marker_is_refused() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "lone-version-marker").await;
    assert_eq!(set_versioning(&service, "lone-version-marker", "Enabled").await.status(), 200);
    let first = put(&service, "lone-version-marker", "key", b"one").await;
    let first_id = header_text(&first, "x-amz-version-id").expect("a minted version").to_owned();
    assert_eq!(put(&service, "lone-version-marker", "key", b"two").await.status(), 200);

    // An empty key cursor names no key either.
    for query in [
        format!("version-id-marker={first_id}"),
        "version-id-marker=test".to_owned(),
        format!("key-marker=&version-id-marker={first_id}"),
    ] {
        let listed = list_versions(&service, "lone-version-marker", &query).await;
        assert_eq!(listed.status(), 400, "{query}: {}", body(&listed));
        assert!(body(&listed).contains("<Code>InvalidArgument</Code>"), "{query}: {}", body(&listed));
    }
}

/// Positive — the key cursor and the version cursor together resume within the key, after the
/// named version and not at the next key.
#[tokio::test]
async fn a_key_and_version_marker_resume_within_the_key() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "paired-version-marker").await;
    assert_eq!(set_versioning(&service, "paired-version-marker", "Enabled").await.status(), 200);
    let mut ids = Vec::new();
    for content in [b"one".as_slice(), b"two", b"three"] {
        let stored = exchange(
            &service,
            signed(http::Method::PUT, "/paired-version-marker/key", Bytes::copy_from_slice(content)),
        )
        .await;
        ids.push(header_text(&stored, "x-amz-version-id").expect("a minted version").to_owned());
    }

    let resumed = list_versions(&service, "paired-version-marker", &format!("key-marker=key&version-id-marker={}", ids[2])).await;
    assert_eq!(resumed.status(), 200, "{}", body(&resumed));
    let text = body(&resumed);
    assert!(!text.contains(&format!("<VersionId>{}</VersionId>", ids[2])), "{text}");
    assert!(text.contains(&format!("<VersionId>{}</VersionId>", ids[1])), "{text}");
    assert!(text.contains(&format!("<VersionId>{}</VersionId>", ids[0])), "{text}");
}

async fn version_of(service: &S3Service, bucket: &str, key: &str, content: &'static [u8]) -> String {
    let stored = put(service, bucket, key, content).await;
    assert_eq!(stored.status(), 200, "{}", body(&stored));
    header_text(&stored, "x-amz-version-id").expect("a minted version").to_owned()
}

/// Positive — a version cursor is a position, not a reference that must still exist
/// (rustfs/gateway#807, `c-list-0045`). A cleanup that deletes each page before asking for the
/// next sends back a marker whose version is gone; the listing resumes with the key's surviving
/// versions rather than refusing, returning nothing, or skipping to the next key.
#[tokio::test]
async fn a_deleted_version_marker_resumes_at_the_keys_surviving_versions() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "vanished-marker").await;
    assert_eq!(set_versioning(&service, "vanished-marker", "Enabled").await.status(), 200);
    let oldest = version_of(&service, "vanished-marker", "a", b"one").await;
    let middle = version_of(&service, "vanished-marker", "a", b"two").await;
    let newest = version_of(&service, "vanished-marker", "a", b"three").await;
    version_of(&service, "vanished-marker", "b", b"next").await;

    let first = list_versions(&service, "vanished-marker", "max-keys=1").await;
    assert_eq!(first.status(), 200, "{}", body(&first));
    assert_eq!(element(first.body(), "NextKeyMarker").as_deref(), Some("a"));
    assert_eq!(element(first.body(), "NextVersionIdMarker").as_deref(), Some(newest.as_str()));
    let deleted = exchange(
        &service,
        signed(http::Method::DELETE, &format!("/vanished-marker/a?versionId={newest}"), Bytes::new()),
    )
    .await;
    assert_eq!(deleted.status(), 204, "{}", body(&deleted));

    let resumed = list_versions(&service, "vanished-marker", &format!("key-marker=a&version-id-marker={newest}")).await;
    assert_eq!(resumed.status(), 200, "{}", body(&resumed));
    let text = body(&resumed);
    // The request's marker is echoed as `<VersionIdMarker>`; no entry may carry it.
    assert!(!text.contains(&format!("<VersionId>{newest}</VersionId>")), "{text}");
    let middle_at = text
        .find(&format!("<VersionId>{middle}</VersionId>"))
        .expect("the middle version is listed");
    let oldest_at = text
        .find(&format!("<VersionId>{oldest}</VersionId>"))
        .expect("the oldest version is listed");
    let next_key_at = text.find("<Key>b</Key>").expect("the next key is listed");
    assert!(middle_at < oldest_at && oldest_at < next_key_at, "{text}");
    assert!(text.contains("<IsTruncated>false</IsTruncated>"), "{text}");
}

/// Positive — the s3-tests cleanup shape on a bucket that never had versioning: the `null` marker
/// of a key whose only version was deleted resumes at the next key.
#[tokio::test]
async fn a_deleted_null_version_marker_resumes_at_the_next_key() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "vanished-null").await;
    for key in ["a", "b", "c"] {
        assert_eq!(put(&service, "vanished-null", key, b"bytes").await.status(), 200);
    }
    let first = list_versions(&service, "vanished-null", "max-keys=1").await;
    assert_eq!(element(first.body(), "NextKeyMarker").as_deref(), Some("a"), "{}", body(&first));
    assert_eq!(element(first.body(), "NextVersionIdMarker").as_deref(), Some("null"), "{}", body(&first));
    let deleted = exchange(&service, signed(http::Method::DELETE, "/vanished-null/a", Bytes::new())).await;
    assert_eq!(deleted.status(), 204);

    let resumed = list_versions(&service, "vanished-null", "key-marker=a&version-id-marker=null").await;
    assert_eq!(resumed.status(), 200, "{}", body(&resumed));
    let text = body(&resumed);
    assert!(text.contains("<Key>b</Key>") && text.contains("<Key>c</Key>"), "{text}");
    assert!(!text.contains("<Key>a</Key>"), "{text}");
    assert!(text.contains("<IsTruncated>false</IsTruncated>"), "{text}");
}

/// Negative — a version cursor naming no version its key ever had is not refused, and never skips
/// the key's versions either: repeating is recoverable for a walker, skipping is silent loss.
#[tokio::test]
async fn n_an_unknown_version_marker_never_skips_the_keys_versions() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "unknown-marker").await;
    assert_eq!(set_versioning(&service, "unknown-marker", "Enabled").await.status(), 200);
    let older = version_of(&service, "unknown-marker", "a", b"one").await;
    let newer = version_of(&service, "unknown-marker", "a", b"two").await;
    version_of(&service, "unknown-marker", "b", b"next").await;

    let resumed = list_versions(&service, "unknown-marker", "key-marker=a&version-id-marker=deadbeef").await;
    assert_eq!(resumed.status(), 200, "{}", body(&resumed));
    let text = body(&resumed);
    for expected in [
        format!("<VersionId>{newer}</VersionId>"),
        format!("<VersionId>{older}</VersionId>"),
        "<Key>b</Key>".to_owned(),
    ] {
        assert!(text.contains(&expected), "{expected}: {text}");
    }
}

/// Negative — a delete marker is content even beside a pending upload: the bucket is refused, and
/// the refusal discards nothing, so the upload is still active afterwards (rustfs/gateway#806).
#[tokio::test]
async fn n_a_delete_marker_beside_a_pending_upload_keeps_the_bucket() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "marker-and-upload").await;
    assert_eq!(set_versioning(&service, "marker-and-upload", "Enabled").await.status(), 200);
    let only = version_of(&service, "marker-and-upload", "gone", b"bytes").await;
    let removed = exchange(
        &service,
        signed(http::Method::DELETE, &format!("/marker-and-upload/gone?versionId={only}"), Bytes::new()),
    )
    .await;
    assert_eq!(removed.status(), 204);
    let hidden = exchange(&service, signed(http::Method::DELETE, "/marker-and-upload/other", Bytes::new())).await;
    assert_eq!(header_text(&hidden, "x-amz-delete-marker"), Some("true"), "{}", body(&hidden));
    let upload_id = initiate(&service, "marker-and-upload", "pending").await;

    let refused = exchange(&service, signed(http::Method::DELETE, "/marker-and-upload", Bytes::new())).await;
    assert_eq!(refused.status(), 409, "{}", body(&refused));
    assert!(body(&refused).contains("<Code>BucketNotEmpty</Code>"));
    upload_part(&service, "marker-and-upload", "pending", &upload_id, 1, b"still active").await;
}

fn all_elements(body: &str, name: &str) -> Vec<String> {
    let opening = format!("<{name}>");
    let closing = format!("</{name}>");
    let mut values = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find(&opening) {
        let value_start = start + opening.len();
        let Some(end) = rest[value_start..].find(&closing).map(|offset| value_start + offset) else {
            break;
        };
        values.push(rest[value_start..end].to_owned());
        rest = &rest[end + closing.len()..];
    }
    values
}

/// Negative — `delimiter` rolls the keys below it into `CommonPrefixes` and returns none of their
/// versions, as the API reference says of the parameter and as `ListObjects` already does; the
/// handler used to echo the delimiter and list every version of every key regardless, so a client
/// walking a tree page by page was handed the whole tree. Two versions each under `a/` and `b/`,
/// one delete marker under `a/`, and one key at the root: the rolled-up listing holds the root
/// key's version and the two prefixes, and nothing under either prefix.
#[tokio::test]
async fn n_a_delimiter_rolls_versions_below_it_into_common_prefixes() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "rolled").await;
    assert_eq!(set_versioning(&service, "rolled", "Enabled").await.status(), 200);
    for (key, payload) in [
        ("a/1", "x"),
        ("a/1", "y"),
        ("a/2", "z"),
        ("b/1", "p"),
        ("b/1", "q"),
        ("top", "t"),
    ] {
        assert_eq!(put(&service, "rolled", key, payload.as_bytes()).await.status(), 200);
    }
    assert_eq!(
        exchange(&service, signed(http::Method::DELETE, "/rolled/a/2", Bytes::new()))
            .await
            .status(),
        204
    );

    let listed = list_versions(&service, "rolled", "delimiter=/").await;
    let text = body(&listed);
    assert_eq!(listed.status(), 200, "{text}");
    assert_eq!(all_elements(&text, "Prefix"), ["", "a/", "b/"], "{text}");
    assert_eq!(all_elements(&text, "Key"), ["top"], "{text}");
    assert!(!text.contains("<DeleteMarker>"), "the marker under a/ is rolled up: {text}");
    assert_eq!(all_elements(&text, "IsTruncated"), ["false"], "{text}");

    // A common prefix counts against max-keys and is a position the key cursor resumes from.
    let first = list_versions(&service, "rolled", "delimiter=/&max-keys=1").await;
    let first_text = body(&first);
    assert_eq!(all_elements(&first_text, "Prefix"), ["", "a/"], "{first_text}");
    assert_eq!(all_elements(&first_text, "IsTruncated"), ["true"], "{first_text}");
    assert_eq!(all_elements(&first_text, "NextKeyMarker"), ["a/"], "{first_text}");
    let second = list_versions(&service, "rolled", "delimiter=/&max-keys=1&key-marker=a/").await;
    let second_text = body(&second);
    assert_eq!(all_elements(&second_text, "Prefix"), ["", "b/"], "{second_text}");
    let third = list_versions(&service, "rolled", "delimiter=/&max-keys=1&key-marker=b/").await;
    let third_text = body(&third);
    assert_eq!(all_elements(&third_text, "Key"), ["top"], "{third_text}");
    assert_eq!(all_elements(&third_text, "IsTruncated"), ["false"], "{third_text}");

    // Under a prefix the delimiter applies to the remainder: the two versions and the marker of
    // `a/` are listed individually because nothing below `a/` contains another `/`.
    let under = list_versions(&service, "rolled", "delimiter=/&prefix=a/").await;
    let under_text = body(&under);
    assert_eq!(all_elements(&under_text, "Key"), ["a/1", "a/1", "a/2", "a/2"], "{under_text}");
    assert_eq!(under_text.matches("<DeleteMarker>").count(), 1, "{under_text}");
}

/// Negative — a suspended bucket's null version reports `x-amz-version-id: null` on the read, and
/// a bucket that was never versioned reports no version id on either. The write reports none in
/// both, as RustFS answers it (rustfs/gateway#1003).
#[tokio::test]
async fn n_a_suspended_buckets_null_version_reads_back_as_null() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "null-reads").await;
    assert_eq!(set_versioning(&service, "null-reads", "Enabled").await.status(), 200);
    assert_eq!(set_versioning(&service, "null-reads", "Suspended").await.status(), 200);
    assert_eq!(header_text(&put(&service, "null-reads", "key", b"body").await, "x-amz-version-id"), None);
    for method in [http::Method::GET, http::Method::HEAD] {
        let read = exchange(&service, signed(method.clone(), "/null-reads/key", Bytes::new())).await;
        assert_eq!(read.status(), 200, "{method}");
        assert_eq!(header_text(&read, "x-amz-version-id"), Some("null"), "{method} of the null version");
    }
    let explicit = exchange(&service, signed(http::Method::GET, "/null-reads/key?versionId=null", Bytes::new())).await;
    assert_eq!(explicit.status(), 200);
    assert_eq!(header_text(&explicit, "x-amz-version-id"), Some("null"));

    create_bucket(&service, "never-versioned").await;
    let written = put(&service, "never-versioned", "key", b"body").await;
    assert_eq!(
        header_text(&written, "x-amz-version-id"),
        None,
        "a never-versioned bucket has no version id"
    );
    let read = exchange(&service, signed(http::Method::GET, "/never-versioned/key", Bytes::new())).await;
    assert_eq!(read.status(), 200);
    assert_eq!(header_text(&read, "x-amz-version-id"), None);
}

/// Negative — `max-keys=0` returns no entries and says the listing is not truncated, as
/// `ListObjects` does (`c-list-0027`); a truncation flag with no `NextKeyMarker` to act on
/// sends a paginating client back for the same empty page forever.
#[tokio::test]
async fn n_a_zero_page_of_versions_is_not_truncated() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    create_bucket(&service, "zero-page").await;
    assert_eq!(set_versioning(&service, "zero-page", "Enabled").await.status(), 200);
    assert_eq!(put(&service, "zero-page", "key", b"one").await.status(), 200);
    let listed = list_versions(&service, "zero-page", "max-keys=0").await;
    let text = body(&listed);
    assert_eq!(listed.status(), 200, "{text}");
    assert!(text.contains("<MaxKeys>0</MaxKeys>"), "{text}");
    assert!(text.contains("<IsTruncated>false</IsTruncated>"), "{text}");
    assert!(!text.contains("<Version>") && !text.contains("<NextKeyMarker>"), "{text}");
    // The positive control: one key is a real page, and a page of one out of two is truncated
    // with a cursor to act on.
    assert_eq!(put(&service, "zero-page", "key2", b"two").await.status(), 200);
    let one = body(&list_versions(&service, "zero-page", "max-keys=1").await);
    assert!(
        one.contains("<IsTruncated>true</IsTruncated>") && one.contains("<NextKeyMarker>key</NextKeyMarker>"),
        "{one}"
    );
}

#[tokio::test]
async fn versions_and_delete_markers_keep_the_same_order_at_every_page_size() {
    let root = TestRoot::new();
    let (_, service) = service(&root);
    let bucket = "ordered-versions";
    create_bucket(&service, bucket).await;
    assert_eq!(set_versioning(&service, bucket, "Enabled").await.status(), 200);
    // The fixture clock is fixed. Neither timestamps nor opaque IDs can recover this order.
    let mut expected = Vec::new();
    for value in [b"first".as_slice(), b"second"] {
        expected.push(version_of(&service, bucket, "a", value).await);
        let deleted = exchange(&service, signed(http::Method::DELETE, "/ordered-versions/a", Bytes::new())).await;
        assert_eq!(deleted.status(), 204);
        expected.push(header_text(&deleted, "x-amz-version-id").expect("a delete marker").to_owned());
    }
    expected.reverse();
    expected.push(version_of(&service, bucket, "b", b"last").await);

    for size in [1, 2, 3, 5] {
        let mut ids = Vec::new();
        let mut query = format!("max-keys={size}");
        for _ in 0..expected.len() {
            let page = list_versions(&service, bucket, &query).await;
            assert_eq!(page.status(), 200, "{}", body(&page));
            let xml = body(&page);
            ids.extend(
                xml.split("<VersionId>")
                    .skip(1)
                    .map(|part| part.split_once('<').expect("closed ID").0.to_owned()),
            );
            if element(page.body(), "IsTruncated").as_deref() == Some("false") {
                break;
            }
            let key = element(page.body(), "NextKeyMarker").expect("a key marker");
            let version = element(page.body(), "NextVersionIdMarker").expect("a version marker");
            assert_eq!(ids.last(), Some(&version), "the cursor must name the last wire entry at page size {size}");
            query = format!("max-keys={size}&key-marker={key}&version-id-marker={version}");
        }
        assert_eq!(ids, expected, "page size {size}");
    }
}
