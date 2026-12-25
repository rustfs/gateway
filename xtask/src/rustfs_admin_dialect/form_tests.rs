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

//! The generator's account-permission rule and form routes (ADR-0041). The inventory supplies the
//! authorization class for both and the facts needed to render each form route.
//!
//! Responsible for: those assertions. NOT responsible for: the fixtures (`tests.rs`), or what the
//! generated operation does (the dialect crate's `sts_form` tests and goldens'
//! `rustfs_admin_dialect::sts_tests`).
//! Upstream: `super`, `super::form` and `super::tests`. Downstream: nothing.

#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use super::form::{EVIDENCE, STEM};
use super::rulings::{FORMS, FormRuling};
use super::tests::{inventory, recorded_plan, route};
use super::{Route, plan};

/// RustFS's STS route as the inventory records it.
fn sts() -> Route {
    let mut sts = route("POST", "/", "sts", "anonymous", None);
    sts.auth_detail = Some("StsFormPost".to_owned());
    sts.minio_admin_alias = false;
    sts.handler = "AssumeRoleHandle".to_owned();
    sts.handler_file = "rustfs/src/admin/handlers/sts.rs".to_owned();
    sts.request_body = "buffered".to_owned();
    sts
}

/// The ruling's reason for handing the secret over, as a fixture.
const WHY: &str = "the handler compares the caller's secret.";

const STS_FORM: &[FormRuling] = &[FormRuling {
    method: "POST",
    path: "/",
    auth_detail: "StsFormPost",
    caller_secret: Some(WHY),
}];

/// The same ruling without the opt-in.
const NO_SECRET: &[FormRuling] = &[FormRuling {
    caller_secret: None,
    ..STS_FORM[0]
}];

/// The rendered module of `sts()` under `rulings`, or the refusal.
fn rendered(rulings: &[FormRuling]) -> Result<String, String> {
    let plan = plan(&inventory(vec![sts()]), &[], &[], &[], rulings, &[])?;
    Ok(plan.forms[0].render(super::render::LICENSE))
}

const OPTED_IN: &str = "static SPEC: OperationSpec = admin::spec_over_a_signed_body(NAME, AUTH);";
/// The unconditional opt-in, which a form route never renders: its body carries every parameter.
const UNCONDITIONAL: &str = "admin::spec(NAME, AUTH, true)";
const OPTED_OUT: &str = "static SPEC: OperationSpec = admin::spec(NAME, AUTH, false);";

/// Positive — a listed form route is planned behind its form claim, as no declared operation and no
/// staying route, and rendered from the inventory's handler, file and commit with the floor, the
/// vendor label and the Legacy-compat record ADR-0041 decides; the recorded inventory has exactly
/// the STS endpoint.
#[test]
fn a_form_route_is_planned_and_rendered_behind_its_form_claim() {
    let plan = plan(&inventory(vec![sts()]), &[], &[], &[], STS_FORM, &[]).expect("the form route plans");
    assert!(plan.declared.is_empty());
    assert!(plan.staying.is_empty());
    assert_eq!(plan.forms.len(), 1);
    let formed = &plan.forms[0];
    assert_eq!(
        (
            formed.method.as_str(),
            formed.path.as_str(),
            formed.group.as_str(),
            formed.handler.as_str()
        ),
        ("POST", "/", "sts", "AssumeRoleHandle")
    );
    let source = formed.render(super::render::LICENSE);
    for expected in [
        "pub const NAME: &str = \"rustfs:StsFormPost\";",
        "AuthRequirement::new(\"rustfs:AssumeRoleHandle\", ResourceShape::Service)",
        "    path: \"/\",\n    reason:",
        "OperationFloor::builtin(NAME, SigService::Sts)\n    .allow_anonymous_after_listing_in_the_posture_report()\n    .refuse_sigv2_under_every_policy();",
        "//! `AssumeRole` additionally requires that credential in the Authorization header.",
        "const REQUEST_BODY: RequestBodyMode = RequestBodyMode::Full;",
        "selector: \"FormClaim(POST \\\"/\\\")\",",
        "anonymous: true,",
        "\"https://github.com/rustfs/rustfs/blob/c/rustfs/src/admin/handlers/sts.rs\"",
        "\"https://github.com/rustfs/rustfs/blob/c/rustfs/src/server/layer.rs\"",
        EVIDENCE,
        "/// Handed the caller's secret (ADR-0022) only when a SigV4 header signature covers the form body,\n\
         /// since the body carries every parameter: the handler compares the caller's secret.\nstatic SPEC",
        OPTED_IN,
        "    response_body: BodyKind::Buffered,\n    caller_secret: true,\n}",
    ] {
        assert!(source.contains(expected), "{expected}\n{source}");
    }
    assert!(!source.contains("OperationFloor::custom"), "the floor is not privileged");
    assert!(!source.contains(OPTED_OUT), "{source}");
    assert!(!source.contains(UNCONDITIONAL), "a form route's secret needs a signed body: {source}");
    assert_eq!(STEM, "sts_form_post");

    let recorded = recorded_plan();
    let formed: Vec<(&str, &str, &str)> = recorded
        .forms
        .iter()
        .map(|formed| (formed.method.as_str(), formed.path.as_str(), formed.handler.as_str()))
        .collect();
    assert_eq!(formed, [("POST", "/", "AssumeRoleHandle")]);
    assert_eq!(
        FORMS
            .iter()
            .map(|ruling| (ruling.method, ruling.path, ruling.auth_detail))
            .collect::<Vec<_>>(),
        [("POST", "/", "StsFormPost")]
    );
    // The recorded STS endpoint opts in from the ruling, while its inventory row seals no body.
    assert!(
        recorded.forms[0]
            .caller_secret
            .as_deref()
            .is_some_and(|why| why.contains("AssumeRole"))
    );
    assert!(recorded.forms[0].render(super::render::LICENSE).contains(OPTED_IN));
    assert!(
        !recorded
            .staying
            .iter()
            .any(|(method, path, ..)| method == "POST" && path == "/")
    );
}

/// Negative — a listed form route the fully migrated inventory does not record is refused.
#[test]
fn n_a_stale_form_route_is_refused() {
    let mut other = route("GET", "/profile/cpu", "health", "sigv4-admin", Some("admin:Profiling"));
    other.minio_admin_alias = false;
    let stale = plan(&inventory(vec![other]), &[], &[], &[], STS_FORM, &[])
        .err()
        .expect("a stale form route");
    assert!(stale.contains("the form route POST / is not in the inventory"), "{stale}");
}

/// Negative — an inventory row that no longer matches the ruling reopens it: another auth mode or
/// class, a body read differently, a caller secret, or a route other than RustFS's STS endpoint.
#[test]
fn n_a_form_route_the_inventory_records_differently_is_refused() {
    let mut signed = sts();
    signed.auth_mode = "custom".to_owned();
    let mut reclassed = sts();
    reclassed.auth_detail = Some("CredentialOnly".to_owned());
    let mut streamed = sts();
    streamed.request_body = "streamed".to_owned();
    let mut sealed = sts();
    sealed.caller_secret_body = "request-on-minio-alias".to_owned();
    for (changed, why) in [
        (signed, "ruled as an anonymous \"StsFormPost\" route"),
        (reclassed, "ruled as an anonymous \"StsFormPost\" route"),
        (streamed, "no longer records a buffered request and response"),
        (sealed, "no longer records a buffered request and response"),
    ] {
        let refused = plan(&inventory(vec![changed]), &[], &[], &[], STS_FORM, &[])
            .err()
            .expect("a changed row is refused");
        assert!(refused.contains(why), "{refused}");
    }
    let mut elsewhere = sts();
    elsewhere.path = "/sts".to_owned();
    let moved = [FormRuling {
        path: "/sts",
        ..STS_FORM[0]
    }];
    let refused = plan(&inventory(vec![elsewhere]), &[], &[], &[], &moved, &[])
        .err()
        .expect("only the STS endpoint");
    assert!(refused.contains("only RustFS's STS endpoint"), "{refused}");
}

/// Negative — a ruling without the opt-in renders an operation that is never handed the secret,
/// and says nothing about one.
#[test]
fn n_a_form_route_ruled_without_the_opt_in_is_not_handed_the_secret() {
    let source = rendered(NO_SECRET).expect("the form route plans");
    assert!(source.contains(OPTED_OUT), "{source}");
    assert!(!source.contains(OPTED_IN), "{source}");
    assert!(!source.contains("Handed the caller's secret"), "{source}");
    assert!(source.contains("    caller_secret: false,\n}"), "the record shows no opt-in: {source}");
}

/// Negative — only each documentation line's prefix is rewritten: a `//!` inside the reason
/// survives as written, and no line of the rendered comment is module documentation.
#[test]
fn n_a_module_doc_marker_inside_the_reason_is_not_rewritten() {
    let ruling = [FormRuling {
        caller_secret: Some("the reason quotes `//!` once."),
        ..STS_FORM[0]
    }];
    let source = rendered(&ruling).expect("the form route plans");
    assert!(source.contains("`//!`"), "{source}");
    assert!(!source.contains("`///`"), "{source}");
}

/// Negative — an opt-in that does not say why the handler needs the secret is refused, whether
/// empty or blank.
#[test]
fn n_a_caller_secret_opt_in_without_a_reason_is_refused() {
    for why in ["", " \n\t"] {
        let ruling = [FormRuling {
            caller_secret: Some(why),
            ..STS_FORM[0]
        }];
        let refused = rendered(&ruling).expect_err("a reasonless opt-in");
        assert!(refused.contains("must say why the handler needs the secret"), "{refused}");
    }
}

/// Negative — the opt-in is the ruling's, not the inventory's: an inventory row that starts
/// sealing a body with the secret still reopens the ruling, with or without the opt-in.
#[test]
fn n_a_sealed_form_row_is_refused_under_either_ruling() {
    let mut sealed = sts();
    sealed.caller_secret_body = "response-on-minio-alias".to_owned();
    for rulings in [STS_FORM, NO_SECRET] {
        let refused = plan(&inventory(vec![sealed.clone()]), &[], &[], &[], rulings, &[])
            .err()
            .expect("a sealed form row");
        assert!(
            refused.contains("no longer records a buffered request and response with no secret"),
            "{refused}"
        );
    }
}

/// Permission checks in the JSON body report decisions for the caller. No action in that
/// body is a prerequisite to asking the question.
#[test]
fn native_account_permissions_is_about_the_authenticated_caller() {
    let mut route = route("POST", "/rustfs/admin/v4/account/permissions", "account_permissions", "custom", None);
    route.auth_detail = Some("CredentialOnly".to_owned());
    let (forms, _) = super::forms(&route, &route.path, &super::rulings::native_rulings(), &mut Default::default())
        .expect("the native account permission rule");
    let [(None, false, rule, _)] = forms.as_slice() else {
        panic!("one unconditional route rule");
    };
    assert_eq!(rule.render(), "rustfs:AccountPermissions about caller");
    assert!(!rule.anonymous);

    for (mode, detail, reason) in [
        ("anonymous", "CredentialOnly", "anonymous"),
        ("custom", "MultipleActions", "ruled as"),
        ("sigv4-admin", "CredentialOnly", "inventory authorises itself"),
    ] {
        route.auth_mode = mode.to_owned();
        route.auth_detail = Some(detail.to_owned());
        let result = super::forms(&route, &route.path, &super::rulings::native_rulings(), &mut Default::default());
        assert!(result.is_err_and(|error| error.contains(reason)), "{mode} / {detail}");
    }
}

/// The host still decides explicit denies before it reads mutation data.
#[test]
fn native_self_service_mutations_keep_the_host_policy_checks() {
    let rulings = super::rulings::native_rulings();
    let retained = super::rulings::native_retained();
    for (operation, check, buffered) in [
        ("password", "deny-only:admin:ChangeOwnPassword", true),
        ("mfa/activate", "deny-only:admin:ManageOwnMFA", true),
        ("mfa/disable", "deny-only:admin:ManageOwnMFA", true),
        ("mfa/enroll", "deny-only:admin:ManageOwnMFA", true),
        ("mfa/recovery-codes", "deny-only:admin:ManageOwnMFA", true),
    ] {
        let path = format!("/rustfs/admin/v3/account/{operation}");
        let mut route = route("POST", &path, "user", "custom", None);
        route.auth_detail = Some("ContextualAuthorization".to_owned());
        let (forms, _) = super::forms(&route, &path, &rulings, &mut Default::default()).expect("native self-service rule");
        let [(None, false, rule, _)] = forms.as_slice() else {
            panic!("one route-stage caller rule for {path}");
        };
        assert_eq!(rule.subject_expression().as_deref(), Some("SubjectRule::Caller"));
        assert!(!rule.anonymous);
        let guard = retained
            .iter()
            .find(|r| r.method == "POST" && r.path == path)
            .expect("handler-retained deny");
        assert!(guard.checks.contains(&check));
        assert_eq!(guard.checks.contains(&"deny-only:admin:CreateUser"), operation == "password");
        assert_eq!(guard.hand_on_body, buffered);
        assert!(super::forms(&route, &path, super::RULINGS, &mut Default::default()).is_err());
    }
}

/// Pool maintenance status shares the dual-action read gate (`admin:ServerInfo` or
/// `admin:Decommission`) in the native inventory, and is absent from the frozen v1 rulings.
#[test]
fn native_pool_maintenance_status_is_any_of_server_info_and_decommission() {
    let mut route = route("GET", "/rustfs/admin/v3/pools/maintenance/status", "pools", "custom", None);
    route.auth_detail = Some("MultipleActions".to_owned());
    let (forms, _) = super::forms(&route, &route.path, &super::rulings::native_rulings(), &mut Default::default())
        .expect("the native pool maintenance status rule");
    let [(None, false, rule, ruled)] = forms.as_slice() else {
        panic!("one unconditional route rule");
    };
    assert_eq!(rule.render(), "anyOf(admin:ServerInfo, admin:Decommission)");
    assert_eq!(ruled.as_deref(), Some("MultipleActions"));
    assert!(!rule.anonymous);
    assert!(rule.about.is_none());
    assert!(super::forms(&route, &route.path, super::RULINGS, &mut Default::default()).is_err());

    for (mode, detail, reason) in [
        ("anonymous", "MultipleActions", "anonymous"),
        ("custom", "CredentialOnly", "ruled as"),
        ("sigv4-admin", "MultipleActions", "inventory authorises itself"),
    ] {
        route.auth_mode = mode.to_owned();
        route.auth_detail = Some(detail.to_owned());
        let result = super::forms(&route, &route.path, &super::rulings::native_rulings(), &mut Default::default());
        assert!(result.is_err_and(|error| error.contains(reason)), "{mode} / {detail}");
    }
}
