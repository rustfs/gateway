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

//! Request documents as the RustFS-profile launcher reads them (rustfs/gateway#1078), and what
//! each answer leaves in storage.
//!
//! Responsible for: the document reading legacy RustFS applies, observed end to end — an element a
//! nested structure does not know, a repeated member, a member name spelled with a prefix and a
//! value its grammar does not read each refused with `400 MalformedXML` and nothing stored,
//! replaced or deleted; unknown root settings refused for public access block and Object Lock,
//! but skipped for lifecycle; invalid lifecycle numbers rejected with `InvalidArgument`;
//! and the preset's empty-body errors: `MalformedXML` for CORS and multipart completion,
//! `MissingRequestBodyError` for lifecycle and the other required documents
//! tested here. No empty write changes storage.
//! NOT responsible for: proving each answer is legacy RustFS's (the `request_documents` parity
//! battery in `crates/goldens` does, over every perturbation of every request document) or the
//! tree reading other deployments keep (the conformance corpus).
//! Upstream: the parent module's two-identity assembly. Downstream: nothing.

use super::*;

const LIFECYCLE_KEPT: &str = "<LifecycleConfiguration><Rule><ID>kept</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_KEPT_MD5: &str = "s+9wqHS/8Aos1/UG8IJFIg==";
const LIFECYCLE_UNKNOWN_IN_RULE: &str = "<LifecycleConfiguration><Rule><ID>refused</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><FutureKnob>on</FutureKnob><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_UNKNOWN_IN_RULE_MD5: &str = "iWC5dUUQb1IzbLsXnWiUCg==";
const LIFECYCLE_REPEATED_STATUS: &str = "<LifecycleConfiguration><Rule><ID>refused</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Status>Enabled</Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_REPEATED_STATUS_MD5: &str = "F2fCcC8pzHccOIQobF7ERw==";
const LIFECYCLE_UNREADABLE_DAYS: &str = "<LifecycleConfiguration><Rule><ID>refused</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>thirty</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_UNREADABLE_DAYS_MD5: &str = "vAMrljizmrYyhj/vfKS+xg==";
const LIFECYCLE_UNREADABLE_BOOLEAN: &str = "<LifecycleConfiguration><Rule><ID>refused</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>True</ExpiredObjectDeleteMarker></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_UNREADABLE_BOOLEAN_MD5: &str = "XLkg4JCDl9Al+EgVQ8J7jg==";
const LIFECYCLE_PREFIXED_STATUS: &str = "<LifecycleConfiguration xmlns:s3=\"urn:s3\"><Rule><ID>refused</ID><Filter><Prefix>logs/</Prefix></Filter><s3:Status>Enabled</s3:Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_PREFIXED_STATUS_MD5: &str = "CLRG1lkksBVBF30VnzFfMQ==";
const LIFECYCLE_UNKNOWN_AT_ROOT: &str = "<LifecycleConfiguration><FutureKnob>on</FutureKnob><Rule><ID>root-unknown</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>30</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_UNKNOWN_AT_ROOT_MD5: &str = "KubQWadq/k84cZRB51lmig==";
const LIFECYCLE_LEADING_DIGITS: &str = "<LifecycleConfiguration><Rule><ID>leading-digits</ID><Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>7days</Days></Expiration></Rule></LifecycleConfiguration>";
const LIFECYCLE_LEADING_DIGITS_MD5: &str = "1f5zcuGhKA1OvoOemR/+Aw==";

const TAGGING_KEPT: &str = "<Tagging><TagSet><Tag><Key>kept</Key><Value>v</Value></Tag></TagSet></Tagging>";
const TAGGING_KEPT_MD5: &str = "YU6djLYOjZWvoo7kFyCFWA==";
const TAGGING_REPEATED_TAG_SET: &str = "<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag></TagSet><TagSet><Tag><Key>b</Key><Value>2</Value></Tag></TagSet></Tagging>";
const TAGGING_REPEATED_TAG_SET_MD5: &str = "DwF4nwoBg4QQcaNWt9zpNA==";
const TAGGING_UNKNOWN_IN_TAG: &str =
    "<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value><FutureKnob>on</FutureKnob></Tag></TagSet></Tagging>";
const TAGGING_UNKNOWN_IN_TAG_MD5: &str = "NrnYnSL3HvSivpxA7wg52A==";
const TAGGING_UNKNOWN_IN_TAG_SET: &str =
    "<Tagging><TagSet><FutureKnob>on</FutureKnob><Tag><Key>entry-skipped</Key><Value>v</Value></Tag></TagSet></Tagging>";
const TAGGING_UNKNOWN_IN_TAG_SET_MD5: &str = "napr/X6jDGUSyNEAWZycyg==";

const DELETE_UNKNOWN_IN_OBJECT: &str = "<Delete><Object><Key>kept</Key><FutureKnob>on</FutureKnob></Object></Delete>";
const DELETE_UNKNOWN_IN_OBJECT_MD5: &str = "7LsJdepLCjhfp5QnF0sj9w==";
const DELETE_REPEATED_KEY: &str = "<Delete><Object><Key>kept</Key><Key>other</Key></Object></Delete>";
const DELETE_REPEATED_KEY_MD5: &str = "VK6S5Dr4ea/XRh1thNShgw==";
const DELETE_UNREADABLE_QUIET: &str = "<Delete><Quiet>yes</Quiet><Object><Key>kept</Key></Object></Delete>";
const DELETE_UNREADABLE_QUIET_MD5: &str = "uJm8XdkytuQrVb2yvxVwow==";
const DELETE_FORBIDDEN_KEY_CHARACTER: &str =
    "<Delete><Object><Key>kept</Key></Object><Object><Key>a&#1;b</Key></Object></Delete>";
const DELETE_FORBIDDEN_KEY_CHARACTER_MD5: &str = "4OXMzjF7k/DBLPvE3XR9jQ==";
const DELETE_UNKNOWN_AT_ROOT: &str = "<Delete><FutureKnob>on</FutureKnob><Object><Key>kept</Key></Object></Delete>";
const DELETE_UNKNOWN_AT_ROOT_MD5: &str = "w59+ZXWucyfPgtdSr3BNkQ==";

const ACL_WITHOUT_TYPE: &str = "<AccessControlPolicy><Owner><ID>s3gate-main</ID></Owner><AccessControlList><Grant><Grantee><ID>refused-grantee</ID></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>";
const ACL_WITHOUT_TYPE_MD5: &str = "wMpbk15GKyGviFti7LNwAg==";
const ACL_OTHER_PREFIX: &str = "<AccessControlPolicy><Owner><ID>s3gate-main</ID></Owner><AccessControlList><Grant><Grantee xmlns:x=\"http://www.w3.org/2001/XMLSchema-instance\" x:type=\"CanonicalUser\"><ID>refused-grantee</ID></Grantee><Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>";
const ACL_OTHER_PREFIX_MD5: &str = "k0fZr7VDgG2zkPpk2J2XdA==";

const EMPTY_MD5: &str = "1B2M2Y8AsgTpgAmY7PhCfg==";
const VERSIONING_ENABLED: &str = "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>";
const VERSIONING_ENABLED_MD5: &str = "8qj8HSeDu3APPMQZVG06WQ==";

async fn send(service: &S3Service, method: http::Method, target: &str, document: &str, md5: &str) -> WireResponse {
    exchange(
        service,
        signed(
            MAIN_KEY,
            MAIN_SECRET,
            method,
            target,
            Bytes::copy_from_slice(document.as_bytes()),
            &[("content-md5", md5)],
        ),
    )
    .await
}

async fn get(service: &S3Service, target: &str) -> WireResponse {
    exchange(service, as_main(http::Method::GET, target, Bytes::new())).await
}

async fn bucket(root: &TestRoot) -> S3Service {
    let (_backend, service) = assembled(&two_identity_options(root, &[]));
    let created = exchange(&service, as_main(http::Method::PUT, "/documents", Bytes::new())).await;
    assert_eq!(created.status(), 200, "{}", body_of(&created));
    service
}

fn refused_as_malformed(response: &WireResponse, what: &str) {
    let body = body_of(response);
    assert_eq!(response.status(), 400, "{what}: {body}");
    assert!(body.contains("<Code>MalformedXML</Code>"), "{what}: {body}");
}

fn accepted(response: &WireResponse, what: &str) {
    assert_eq!(response.status(), 200, "{what}: {}", body_of(response));
}

/// A rejected replacement must not change the active retention rule (c-lock-0010).
#[tokio::test]
async fn n_an_unknown_lock_setting_preserves_the_stored_rule() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let enabled = send(
        &service,
        http::Method::PUT,
        "/documents?versioning",
        VERSIONING_ENABLED,
        VERSIONING_ENABLED_MD5,
    )
    .await;
    accepted(&enabled, "enable versioning before setting retention");
    let target = "/documents?object-lock";
    let original = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>";
    let replacement = original.replace("<Days>30", "<Days>60");
    let unknown = replacement.replace("<Rule>", "<FutureSetting>true</FutureSetting><Rule>");
    let duplicate = replacement.replace("<Rule>", "<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule>");

    accepted(
        &send(&service, http::Method::PUT, target, original, "0e4u0eMaR7+Y176UosH5CA==").await,
        "store the original rule",
    );
    let before = get(&service, target).await;
    accepted(&before, "read the original rule");
    assert!(body_of(&before).contains("<Days>30</Days>"));

    for (body, md5) in [
        (&unknown, "9rFt5h9QtHxKJel343xNEg=="),
        (&duplicate, "qHef5ka68YAgQdBEeO4s5Q=="),
    ] {
        let refused = send(&service, http::Method::PUT, target, body, md5).await;
        let after = get(&service, target).await;
        accepted(&after, "read after a rejected update");
        assert_eq!(body_of(&after), body_of(&before));
        refused_as_malformed(&refused, "invalid lock setting");
    }

    accepted(
        &send(&service, http::Method::PUT, target, &replacement, "FWjOiL3AyjyKj77XqdAcPw==").await,
        "store the corrected rule",
    );
    let updated = get(&service, target).await;
    accepted(&updated, "read the corrected rule");
    assert!(body_of(&updated).contains("<Days>60</Days>"));
}

/// An unregistered setting must leave the last valid configuration intact (c-bucketconfig-0061).
#[tokio::test]
async fn n_an_unregistered_setting_preserves_the_public_access_block() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let target = "/documents?publicAccessBlock";
    let valid = "<PublicAccessBlockConfiguration><BlockPublicPolicy>true</BlockPublicPolicy></PublicAccessBlockConfiguration>";
    let unknown = "<PublicAccessBlockConfiguration><FutureSetting>true</FutureSetting></PublicAccessBlockConfiguration>";
    accepted(
        &send(&service, http::Method::PUT, target, valid, "yxnb++Lt7UGHbQ3ig0g7SA==").await,
        "the original public access block",
    );
    let before = get(&service, target).await;
    accepted(&before, "read back the original public access block");
    assert!(body_of(&before).contains("<BlockPublicPolicy>true</BlockPublicPolicy>"));

    let refused = send(&service, http::Method::PUT, target, unknown, "c+20IcjRULEBsojgTR51FA==").await;
    refused_as_malformed(&refused, "an unregistered setting");
    let after = get(&service, target).await;
    accepted(&after, "read back the preserved public access block");
    assert_eq!(body_of(&after), body_of(&before));
}

/// Negative — inside a lifecycle rule, an unknown element, a repeated `Status`, a prefixed `Status`
/// (legacy RustFS compares the name as spelled), and an unreadable boolean
/// are each `400 MalformedXML`, and the stored configuration is still the one written before them.
#[tokio::test]
async fn n_a_lifecycle_rule_legacy_rustfs_refuses_is_malformed_and_replaces_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    accepted(
        &send(&service, http::Method::PUT, "/documents?lifecycle", LIFECYCLE_KEPT, LIFECYCLE_KEPT_MD5).await,
        "the kept configuration",
    );

    for (document, md5) in [
        (LIFECYCLE_UNKNOWN_IN_RULE, LIFECYCLE_UNKNOWN_IN_RULE_MD5),
        (LIFECYCLE_REPEATED_STATUS, LIFECYCLE_REPEATED_STATUS_MD5),
        (LIFECYCLE_PREFIXED_STATUS, LIFECYCLE_PREFIXED_STATUS_MD5),
        (LIFECYCLE_UNREADABLE_BOOLEAN, LIFECYCLE_UNREADABLE_BOOLEAN_MD5),
    ] {
        let response = send(&service, http::Method::PUT, "/documents?lifecycle", document, md5).await;
        refused_as_malformed(&response, document);
        let body = body_of(&response);
        assert!(!body.contains("<Resource>LifecycleConfiguration</Resource>"), "{body}");
    }

    for (document, md5) in [
        (
            "<LifecycleConfiguration><Rule><Filter><Tag><Value>v</Value></Tag></Filter><Status>Enabled</Status><Expiration><Days>7</Days></Expiration></Rule></LifecycleConfiguration>",
            "feUtQwD++UAwgj1TPD9JWQ==",
        ),
        (
            "<LifecycleConfiguration><Rule><Filter><And><Prefix>logs/</Prefix><Tag><Value>v</Value></Tag></And></Filter><Status>Enabled</Status><Expiration><Days>7</Days></Expiration></Rule></LifecycleConfiguration>",
            "cxvZBwNvqTfRxuIn43wnZQ==",
        ),
    ] {
        let response = send(&service, http::Method::PUT, "/documents?lifecycle", document, md5).await;
        refused_as_malformed(&response, document);
        let body = body_of(&response);
        assert!(
            body.contains("<Message>the body omits a member the schema requires</Message><Resource>Key</Resource>"),
            "{body}"
        );
    }

    for (document, md5) in [
        ("<BucketLifecycleConfiguration/>", "ZCsaxoGabV0d5LTJETKU5A=="),
        ("<Other/>", "TMiNJ0k9JkrBHC0kaxl7CQ=="),
    ] {
        let response = send(&service, http::Method::PUT, "/documents?lifecycle", document, md5).await;
        refused_as_malformed(&response, document);
        let body = body_of(&response);
        assert!(
            body.contains(
                "<Message>the request body has the wrong root element</Message><Resource>LifecycleConfiguration</Resource>"
            ),
            "{body}"
        );
    }

    let ruleless = send(
        &service,
        http::Method::PUT,
        "/documents?lifecycle",
        "<LifecycleConfiguration/>",
        "j9VfG/p/L54O4f1X84gDLQ==",
    )
    .await;
    refused_as_malformed(&ruleless, "missing rules");
    let body = body_of(&ruleless);
    assert!(
        body.contains("<Message>the body carries no entry for a member that requires one</Message><Resource>Rules</Resource>"),
        "{body}"
    );

    let read = get(&service, "/documents?lifecycle").await;
    let body = body_of(&read);
    assert_eq!(read.status(), 200, "{body}");
    assert!(body.contains("<ID>kept</ID>"), "{body}");
    assert!(!body.contains("<ID>refused</ID>"), "a refused document reached storage: {body}");
}

/// Negative — no lifecycle configuration is stored where none was when the only one sent is refused.
#[tokio::test]
async fn n_a_refused_first_lifecycle_configuration_stores_none() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    refused_as_malformed(
        &send(
            &service,
            http::Method::PUT,
            "/documents?lifecycle",
            LIFECYCLE_UNKNOWN_IN_RULE,
            LIFECYCLE_UNKNOWN_IN_RULE_MD5,
        )
        .await,
        "an unknown element in the rule",
    );
    let read = get(&service, "/documents?lifecycle").await;
    assert_eq!(read.status(), 404, "{}", body_of(&read));
}

/// Positive — an element the document's root does not know is skipped, as legacy RustFS skips it,
/// and the rest of the document is stored.
#[tokio::test]
async fn an_unknown_element_under_the_root_is_skipped_and_the_document_stored() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    accepted(
        &send(
            &service,
            http::Method::PUT,
            "/documents?lifecycle",
            LIFECYCLE_UNKNOWN_AT_ROOT,
            LIFECYCLE_UNKNOWN_AT_ROOT_MD5,
        )
        .await,
        "an unknown element under the root",
    );
    let body = body_of(&get(&service, "/documents?lifecycle").await);
    assert!(body.contains("<ID>root-unknown</ID>"), "{body}");
    assert!(!body.contains("FutureKnob"), "{body}");
}

/// Non-numeric days and numeric prefixes must both leave the existing rule intact.
#[tokio::test]
async fn n_invalid_lifecycle_numbers_never_replace_the_stored_rule() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let target = "/documents?lifecycle";
    accepted(
        &send(&service, http::Method::PUT, target, LIFECYCLE_KEPT, LIFECYCLE_KEPT_MD5).await,
        "the kept configuration",
    );
    let before = get(&service, target).await;
    accepted(&before, "the original rule");
    for (document, md5) in [
        (LIFECYCLE_UNREADABLE_DAYS, LIFECYCLE_UNREADABLE_DAYS_MD5),
        (LIFECYCLE_LEADING_DIGITS, LIFECYCLE_LEADING_DIGITS_MD5),
    ] {
        let response = send(&service, http::Method::PUT, target, document, md5).await;
        let body = body_of(&response);
        assert_eq!(response.status(), 400, "{body}");
        assert!(body.contains("<Code>InvalidArgument</Code>"), "{body}");
        let after = get(&service, target).await;
        accepted(&after, "the preserved rule");
        assert_eq!(body_of(&after), body_of(&before));
    }
}

/// Negative — a repeated `TagSet` and an unknown element inside a `Tag` are `400 MalformedXML`,
/// and the stored tag set is still the one written before them.
#[tokio::test]
async fn n_a_tag_set_legacy_rustfs_refuses_is_malformed_and_replaces_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    accepted(
        &send(&service, http::Method::PUT, "/documents?tagging", TAGGING_KEPT, TAGGING_KEPT_MD5).await,
        "the kept tag set",
    );
    for (document, md5) in [
        (TAGGING_REPEATED_TAG_SET, TAGGING_REPEATED_TAG_SET_MD5),
        (TAGGING_UNKNOWN_IN_TAG, TAGGING_UNKNOWN_IN_TAG_MD5),
    ] {
        refused_as_malformed(&send(&service, http::Method::PUT, "/documents?tagging", document, md5).await, document);
    }
    let body = body_of(&get(&service, "/documents?tagging").await);
    assert!(body.contains("<Key>kept</Key>"), "{body}");
    assert!(!body.contains("<Key>a</Key>") && !body.contains("<Key>b</Key>"), "{body}");
}

/// Positive — an element inside a wrapped list that is not the list's entry is skipped, as legacy
/// RustFS skips it, and the entries are stored.
#[tokio::test]
async fn an_unknown_element_inside_a_wrapped_list_is_skipped_and_the_entries_stored() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    accepted(
        &send(
            &service,
            http::Method::PUT,
            "/documents?tagging",
            TAGGING_UNKNOWN_IN_TAG_SET,
            TAGGING_UNKNOWN_IN_TAG_SET_MD5,
        )
        .await,
        "an unknown element inside the tag set",
    );
    let body = body_of(&get(&service, "/documents?tagging").await);
    assert!(body.contains("<Key>entry-skipped</Key>"), "{body}");
}

/// Negative — a batch delete whose object carries an unknown element or a second `Key`, or whose
/// `Quiet` is not a boolean legacy RustFS reads, is `400 MalformedXML` and deletes nothing: the
/// object is still there, byte for byte.
#[tokio::test]
async fn n_a_batch_delete_legacy_rustfs_refuses_is_malformed_and_deletes_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let stored = exchange(&service, as_main(http::Method::PUT, "/documents/kept", Bytes::from_static(b"hello"))).await;
    accepted(&stored, "the object");

    for (document, md5) in [
        (DELETE_UNKNOWN_IN_OBJECT, DELETE_UNKNOWN_IN_OBJECT_MD5),
        (DELETE_REPEATED_KEY, DELETE_REPEATED_KEY_MD5),
        (DELETE_UNREADABLE_QUIET, DELETE_UNREADABLE_QUIET_MD5),
        (DELETE_FORBIDDEN_KEY_CHARACTER, DELETE_FORBIDDEN_KEY_CHARACTER_MD5),
    ] {
        refused_as_malformed(&send(&service, http::Method::POST, "/documents?delete", document, md5).await, document);
        let read = get(&service, "/documents/kept").await;
        assert_eq!(read.status(), 200, "{document} deleted the object");
        assert_eq!(body_of(&read), "hello", "{document}");
    }
}

/// Positive — an element the batch delete's root does not know is skipped, as legacy RustFS skips
/// it, and the named object is deleted.
#[tokio::test]
async fn an_unknown_element_under_the_delete_root_is_skipped_and_the_object_deleted() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let stored = exchange(&service, as_main(http::Method::PUT, "/documents/kept", Bytes::from_static(b"hello"))).await;
    accepted(&stored, "the object");

    let deleted = send(
        &service,
        http::Method::POST,
        "/documents?delete",
        DELETE_UNKNOWN_AT_ROOT,
        DELETE_UNKNOWN_AT_ROOT_MD5,
    )
    .await;
    accepted(&deleted, "an unknown element under the root");
    assert!(body_of(&deleted).contains("<Deleted><Key>kept</Key>"), "{}", body_of(&deleted));
    assert_eq!(get(&service, "/documents/kept").await.status(), 404);
}

/// Negative — a grant whose grantee carries no literal `xsi:type` (none at all, or the schema
/// instance namespace under another prefix) is `400 MalformedXML`, as legacy RustFS refuses it,
/// and the bucket's ACL is left as it was.
#[tokio::test]
async fn n_a_grantee_without_the_literal_type_attribute_is_malformed_and_grants_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    for (document, md5) in [
        (ACL_WITHOUT_TYPE, ACL_WITHOUT_TYPE_MD5),
        (ACL_OTHER_PREFIX, ACL_OTHER_PREFIX_MD5),
    ] {
        refused_as_malformed(&send(&service, http::Method::PUT, "/documents?acl", document, md5).await, document);
    }
    let read = get(&service, "/documents?acl").await;
    let body = body_of(&read);
    assert_eq!(read.status(), 200, "{body}");
    assert!(!body.contains("refused-grantee"), "a refused grant reached storage: {body}");
}

// ── an empty body ─────────────────────────────────────────────────────────────────────────────

/// `body` without the per-request ids an error document carries.
fn without_request_ids(body: &str) -> String {
    let mut out = body.to_owned();
    for element in ["RequestId", "HostId"] {
        let (open, close) = (format!("<{element}>"), format!("</{element}>"));
        if let Some((head, rest)) = out.split_once(&open)
            && let Some((_, tail)) = rest.split_once(&close)
        {
            out = format!("{head}{tail}");
        }
    }
    out
}

/// What every read-back an empty-body write could have changed answers: the bucket's
/// configurations, the object's tag set and the listing.
async fn read_backs(service: &S3Service) -> Vec<(u16, String)> {
    let mut out = Vec::new();
    for target in [
        "/documents?cors",
        "/documents?encryption",
        "/documents?publicAccessBlock",
        "/documents?tagging",
        "/documents?versioning",
        "/documents?lifecycle",
        "/documents/key?tagging",
        "/documents",
    ] {
        let read = get(service, target).await;
        out.push((read.status().as_u16(), without_request_ids(&body_of(&read))));
    }
    out
}

/// An empty CORS document is malformed under the S3 model. Other required documents
/// keep the legacy missing-body error. No refusal may change the stored configuration.
#[tokio::test]
async fn n_an_empty_required_document_is_refused_and_changes_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    accepted(
        &exchange(&service, as_main(http::Method::PUT, "/documents/key", Bytes::from_static(b"x"))).await,
        "the object",
    );
    accepted(
        &send(&service, http::Method::PUT, "/documents?tagging", TAGGING_KEPT, TAGGING_KEPT_MD5).await,
        "the kept tag set",
    );
    accepted(
        &send(&service, http::Method::PUT, "/documents/key?tagging", TAGGING_KEPT, TAGGING_KEPT_MD5).await,
        "the kept object tag set",
    );
    accepted(
        &send(
            &service,
            http::Method::PUT,
            "/documents?versioning",
            VERSIONING_ENABLED,
            VERSIONING_ENABLED_MD5,
        )
        .await,
        "versioning",
    );
    let before = read_backs(&service).await;
    let cors = send(&service, http::Method::PUT, "/documents?cors", "", EMPTY_MD5).await;
    refused_as_malformed(&cors, "empty CORS document");
    for (method, target) in [
        (http::Method::POST, "/documents?delete"),
        (http::Method::PUT, "/documents?encryption"),
        (http::Method::PUT, "/documents?publicAccessBlock"),
        (http::Method::PUT, "/documents?tagging"),
        (http::Method::PUT, "/documents?versioning"),
        (http::Method::PUT, "/documents/key?tagging"),
    ] {
        let response = send(&service, method, target, "", EMPTY_MD5).await;
        let body = body_of(&response);
        assert_eq!(response.status(), 400, "{target}: {body}");
        assert!(body.contains("<Code>MissingRequestBodyError</Code>"), "{target}: {body}");
    }
    assert_eq!(read_backs(&service).await, before, "an empty body changed storage");
}

/// Negative — an empty multipart completion is `400 MalformedXML`, as the legacy stack reads it,
/// and the upload stays open with no object written.
#[tokio::test]
async fn n_an_empty_multipart_completion_is_malformed_and_completes_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let created = exchange(&service, as_main(http::Method::POST, "/documents/parts?uploads", Bytes::new())).await;
    let created = body_of(&created);
    let upload_id = created
        .split_once("<UploadId>")
        .and_then(|(_, rest)| rest.split_once("</UploadId>"))
        .map(|(id, _)| id.to_owned())
        .unwrap_or_else(|| panic!("no upload id: {created}"));
    let target = format!("/documents/parts?uploadId={upload_id}");
    let response = exchange(
        &service,
        signed(
            MAIN_KEY,
            MAIN_SECRET,
            http::Method::POST,
            &target,
            Bytes::new(),
            &[("content-md5", EMPTY_MD5)],
        ),
    )
    .await;
    refused_as_malformed(&response, "an empty completion");
    let uploads = body_of(&get(&service, "/documents?uploads").await);
    assert!(uploads.contains(&upload_id), "the upload closed: {uploads}");
    assert_eq!(get(&service, "/documents/parts").await.status(), 404, "an object was written");
}

/// A missing lifecycle body is distinct from a document with no rules. Neither clears the policy.
#[tokio::test]
async fn n_an_empty_lifecycle_write_reports_a_missing_body_and_replaces_nothing() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    accepted(
        &send(&service, http::Method::PUT, "/documents?lifecycle", LIFECYCLE_KEPT, LIFECYCLE_KEPT_MD5).await,
        "the kept configuration",
    );
    let response = send(&service, http::Method::PUT, "/documents?lifecycle", "", EMPTY_MD5).await;
    let body = body_of(&response);
    assert_eq!(response.status(), 400, "{body}");
    assert!(body.contains("<Code>MissingRequestBodyError</Code>"), "{body}");
    assert!(body.contains("<Message>Request body is empty.</Message>"), "{body}");
    let read = get(&service, "/documents?lifecycle").await;
    assert!(body_of(&read).contains("<ID>kept</ID>"), "{}", body_of(&read));
}

#[tokio::test]
async fn refused_delete_entries_keep_protected_objects_and_allow_valid_siblings() {
    let root = TestRoot::new();
    let service = bucket(&root).await;
    for key in ["protected", "first", "quiet"] {
        let target = format!("/documents/{key}");
        let stored = exchange(&service, as_main(http::Method::PUT, &target, Bytes::from_static(b"original"))).await;
        accepted(&stored, key);
        assert_eq!(body_of(&get(&service, &target).await), "original", "{key}");
    }

    let long = "é".repeat(512);
    let long_xml = format!("{long}&amp;");
    let entries = format!(
        r#"<Object><Key></Key></Object><Object><Key>{long_xml}</Key></Object><Object><Key>protected</Key><ETag>""</ETag></Object><Object><Key/></Object>"#
    );
    for (sibling, quiet, md5) in [
        ("first", false, "gFciNxg26ASnN2uCJtekBg=="),
        ("quiet", true, "bnW7jldewbez3DS6Ie7UhQ=="),
    ] {
        let document = format!("<Delete><Quiet>{quiet}</Quiet>{entries}<Object><Key>{sibling}</Key></Object></Delete>");
        let response = send(&service, http::Method::POST, "/documents?delete", &document, md5).await;
        accepted(&response, &document);
        let kept = get(&service, "/documents/protected").await;
        assert_eq!(kept.status(), 200);
        assert_eq!(body_of(&kept), "original");
        let removed = get(&service, &format!("/documents/{sibling}")).await;
        assert_eq!(removed.status(), 404);
        assert!(body_of(&removed).contains("<Code>NoSuchKey</Code>"));
        let body = body_of(&response);
        assert_eq!(body.matches("<Error>").count(), 4, "{body}");
        assert_eq!(body.matches("<Key></Key>").count(), 2, "{body}");
        assert!(
            body.contains(&format!("<Error><Code>InvalidArgument</Code><Key>{long_xml}</Key>")),
            "{body}"
        );
        assert!(body.contains("<Error><Code>InvalidArgument</Code><Key>protected</Key>"), "{body}");
        assert_eq!(body.contains(&format!("<Deleted><Key>{sibling}</Key>")), !quiet, "{body}");
    }
}

#[tokio::test]
async fn all_rejected_delete_keys_still_require_request_integrity_and_authentication() {
    const DOCUMENT: &str = "<Delete><Object><Key/></Object></Delete>";
    let root = TestRoot::new();
    let service = bucket(&root).await;
    let md5 = "cwZIEkS/o7fhb/Mr+igcnA==";
    let wrong_digest = send(&service, http::Method::POST, "/documents?delete", DOCUMENT, EMPTY_MD5).await;
    assert_eq!(wrong_digest.status(), 400);
    assert!(body_of(&wrong_digest).contains("<Code>BadDigest</Code>"));

    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("/documents?delete")
        .header("host", "s3.example.com")
        .header("content-md5", md5)
        .body(Bytes::from_static(DOCUMENT.as_bytes()))
        .expect("request");
    let anonymous = exchange(&service, request).await;
    assert_eq!(anonymous.status(), 403, "{}", body_of(&anonymous));

    let signed = send(&service, http::Method::POST, "/documents?delete", DOCUMENT, md5).await;
    accepted(&signed, DOCUMENT);
    assert!(body_of(&signed).contains("<Error><Code>InvalidArgument</Code><Key></Key>"));
}
