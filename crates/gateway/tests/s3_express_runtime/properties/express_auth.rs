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

//! The `express_auth` property (FUZZ-01): S3 Express security floors, signing scope enforcement,
//! session token isolation, `CredentialLookupContext` redaction, and `SigV4Authenticator` fail-closed
//! behavior under mutated headers, query tokens, duplicate headers, and wrong scopes/credentials.
//!
//! Responsible for: constructing mutated SigV4 header and presigned requests across strict Express
//! operations (`CreateSession`, `ListDirectoryBuckets`, `RenameObject`), shared operations
//! (`GetObject`), and standard-only operations (`ListBuckets`), then asserting floor admission,
//! dual-service scope matching, credential lookup isolation, and redaction.
//! NOT responsible for: libFuzzer entry points (`fuzz/fuzz_targets/express_auth.rs`), host
//! resolution (`express_host.rs`), or XML codecs.
//! Upstream: libFuzzer bytes, committed seeds under `fuzz/seeds/express_auth/`, or the stable
//! replay suite. Downstream: `fuzz/fuzz_targets/express_auth.rs` and `express_fuzz_replay.rs`.

#![allow(dead_code, unreachable_pub)]

use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use rustfs_gateway::{
    Authentication, Authenticator, CredentialLookupContext, Credentials, HostClass, RegionSet, SessionSurface,
    SigV4Authenticator, StaticCredentials,
};
use rustfs_gateway_core::Operation;
use rustfs_gateway_sig::{
    Admission, AmzDate, OperationFloor, PayloadMode, RawHost, RawQuery, RequestNow, SecurityFloor, SigService, SigV4Signer,
    SigningCredentials, SigningRequest, SigningScope, WireView,
};
use rustfs_gateway_types::dto;

const NOW: i64 = 1_767_225_600;
const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET_KEY: &[u8] = b"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const WRONG_SECRET: &[u8] = b"wrongSecretKeyForExpressAuthFuzzing00000";

const SERVICES: [SigService; 4] = [SigService::S3, SigService::S3Express, SigService::S3Control, SigService::Sts];

/// Summary returned by [`check`] for seed replay assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthCheckOutcome {
    /// Operation floor exercised.
    pub operation: &'static str,
    /// Whether `SecurityFloor::admit` returned `Ok(Admission::Sealed(_))`.
    pub floor_sealed: bool,
    /// Whether `SigV4Authenticator::authenticate` succeeded.
    pub auth_succeeded: bool,
}

fn take_str(input: &mut &[u8], max_len: usize) -> String {
    let Some((&len, rest)) = input.split_first() else {
        return String::new();
    };
    let n = usize::from(len).min(max_len).min(rest.len());
    let (head, tail) = rest.split_at(n);
    *input = tail;
    String::from_utf8_lossy(head).into_owned()
}

fn op_floor(idx: u8) -> (&'static str, &'static OperationFloor, Method, &'static str, &'static str) {
    match idx % 5 {
        0 => ("CreateSession", <dto::CreateSession as Operation>::floor(), Method::GET, "/", "session"),
        1 => (
            "ListDirectoryBuckets",
            <dto::ListDirectoryBuckets as Operation>::floor(),
            Method::GET,
            "/",
            "",
        ),
        2 => (
            "RenameObject",
            <dto::RenameObject as Operation>::floor(),
            Method::PUT,
            "/dst.txt",
            "renameObject",
        ),
        3 => ("GetObject", <dto::GetObject as Operation>::floor(), Method::GET, "/obj.txt", ""),
        _ => ("ListBuckets", <dto::ListBuckets as Operation>::floor(), Method::GET, "/", ""),
    }
}

/// Runs the `express_auth` property over arbitrary bytes.
pub fn check(input: &[u8]) -> AuthCheckOutcome {
    let mut rest = input;
    let op_idx = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();
    let svc_idx = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();
    let flags = rest.first().copied().unwrap_or(0);
    rest = rest.get(1..).unwrap_or_default();

    let token_a = take_str(&mut rest, 80);
    let token_b = take_str(&mut rest, 80);
    let extra_service = take_str(&mut rest, 32);

    // 1. SigService::parse round-trips every known service without panicking on arbitrary text.
    assert_eq!(SigService::parse("s3control"), Ok(SigService::S3Control));
    assert_eq!(SigService::parse("s3express"), Ok(SigService::S3Express));
    let _ = SigService::parse(&extra_service);

    // 2. CredentialLookupContext Debug MUST redact any non-trivial session token.
    let service = SERVICES[usize::from(svc_idx) % SERVICES.len()];
    let host_class = if flags & 1 != 0 {
        HostClass::S3Express
    } else {
        HostClass::Standard
    };
    let surface = if flags & 2 != 0 {
        Some(SessionSurface::S3Express)
    } else if flags & 4 != 0 {
        Some(SessionSurface::Sts)
    } else {
        None
    };
    let secret_marker = format!("EXPRESS_SECRET_TOKEN_{token_a}");
    let lookup_ctx = CredentialLookupContext {
        access_key_id: ACCESS_KEY,
        session_token: Some(&secret_marker),
        session_surface: surface,
        sig_service: service,
        bucket: Some("alpha--usw2-az1--x-s3"),
        host_class,
    };
    let rendered = format!("{lookup_ctx:?}");
    assert!(
        !rendered.contains(&secret_marker),
        "CredentialLookupContext Debug leaked raw session token"
    );

    // 3. Build a signed (or presigned/tampered) request for the chosen operation.
    let (op_name, floor, method, path, base_query) = op_floor(op_idx);
    let use_presigned = flags & 8 != 0;
    let use_wrong_secret = flags & 16 != 0;
    let add_express_token = flags & 32 != 0;
    let add_sts_token = flags & 64 != 0;
    let duplicate_express_token = flags & 128 != 0;

    let mut headers = HeaderMap::new();
    let host_str = "alpha--usw2-az1--x-s3.s3express-usw2-az1.us-east-1.example.com";
    headers.insert(HeaderName::from_static("host"), HeaderValue::from_static(host_str));

    if add_express_token && let Ok(v) = HeaderValue::from_str(if token_a.is_empty() { "tok-a" } else { &token_a }) {
        headers.append(HeaderName::from_static("x-amz-s3session-token"), v);
    }
    if duplicate_express_token && let Ok(v) = HeaderValue::from_str(if token_b.is_empty() { "tok-b" } else { &token_b }) {
        headers.append(HeaderName::from_static("x-amz-s3session-token"), v);
    }
    if add_sts_token && let Ok(v) = HeaderValue::from_str(if token_b.is_empty() { "sts-tok" } else { &token_b }) {
        headers.append(HeaderName::from_static("x-amz-security-token"), v);
    }

    let secret = if use_wrong_secret { WRONG_SECRET } else { SECRET_KEY };
    let creds = SigningCredentials::new(ACCESS_KEY, secret).expect("valid creds");
    let stamp = AmzDate::parse("20260101T000000Z").expect("valid stamp");
    let scope = SigningScope::new(stamp.day(), "us-east-1", service).expect("valid scope");
    let mut signer = SigV4Signer::new(creds, scope);
    let raw_host = RawHost::from_host_header(host_str.as_bytes()).expect("valid raw host");

    let payload_mode = if use_presigned {
        PayloadMode::Unsigned
    } else {
        PayloadMode::Empty
    };
    let raw_query_owned = if use_presigned {
        let req = SigningRequest::new(&method, path, base_query, &headers, &raw_host, payload_mode.clone(), stamp);
        let signed = signer.presign(&req, 300).expect("presign");
        signed.query().to_owned()
    } else {
        let req = SigningRequest::new(&method, path, base_query, &headers, &raw_host, payload_mode.clone(), stamp);
        let signed = signer.sign_headers(&req).expect("sign headers");
        for (name, value) in signed.headers() {
            headers.insert(name.clone(), value.clone());
        }
        base_query.to_owned()
    };

    let raw_query = RawQuery::new(&raw_query_owned);
    let view = WireView::new(&headers, raw_query);
    let now = RequestNow::from_unix_seconds(NOW);

    let security_floor = SecurityFloor::default();
    let admission = security_floor.admit(view, floor, now);

    // 4. Floor invariants.
    let express_token_count = headers.get_all("x-amz-s3session-token").iter().count();
    let sts_token_count = headers.get_all("x-amz-security-token").iter().count();

    if express_token_count > 1 || (express_token_count > 0 && sts_token_count > 0) {
        assert!(
            admission.is_err(),
            "duplicate or mixed session tokens must be refused by SecurityFloor on {op_name}"
        );
    }
    if op_name == "CreateSession" && (express_token_count > 0 || use_presigned) {
        assert!(admission.is_err(), "CreateSession must reject s3session tokens and presigned requests");
    }
    if op_name == "ListDirectoryBuckets" && express_token_count > 0 {
        assert!(admission.is_err(), "ListDirectoryBuckets must reject s3session tokens");
    }
    if op_name == "ListBuckets" && express_token_count > 0 {
        assert!(admission.is_err(), "non-Express S3 op ListBuckets must reject s3session tokens");
    }
    if use_presigned && express_token_count > 0 {
        assert!(admission.is_err(), "presigned query signature must reject header x-amz-s3session-token");
    }

    let Ok(Admission::Sealed(sealed)) = admission else {
        return AuthCheckOutcome {
            operation: op_name,
            floor_sealed: false,
            auth_succeeded: false,
        };
    };

    // Dual-service invariant: session token pins primary service to S3Express with no fallback.
    if express_token_count == 1 {
        assert_eq!(sealed.expected_service(), SigService::S3Express);
        assert!(!sealed.also_accepts_s3_express());
    } else if op_name == "GetObject" {
        assert_eq!(sealed.expected_service(), SigService::S3);
        assert!(sealed.also_accepts_s3_express());
    } else if matches!(op_name, "CreateSession" | "ListDirectoryBuckets" | "RenameObject") {
        assert_eq!(sealed.expected_service(), SigService::S3Express);
        assert!(!sealed.also_accepts_s3_express());
    } else if op_name == "ListBuckets" {
        assert_eq!(sealed.expected_service(), SigService::S3);
        assert!(!sealed.also_accepts_s3_express());
    }

    // 5. Run SigV4Authenticator against static IAM credentials and assert fail-closed behavior.
    let provider =
        Arc::new(StaticCredentials::new().with(Credentials::new(ACCESS_KEY, SECRET_KEY).expect("valid static credentials")));
    let regions = RegionSet::new(["us-east-1"]).expect("valid region");
    let authenticator = SigV4Authenticator::new(provider, regions);

    let auth_req = Authentication::new(&sealed, &method, path, &raw_host, &payload_mode, None)
        .with_bucket(Some("alpha--usw2-az1--x-s3"))
        .with_host_class(host_class);

    let auth_result = poll_ready_once(authenticator.authenticate(&auth_req));
    let auth_succeeded = matches!(auth_result, Ok(ref outcome) if outcome.verdict().identity().is_some());

    // Wrong secret must NEVER verify.
    if use_wrong_secret {
        assert!(!auth_succeeded, "wrong secret must never authenticate on {op_name}");
    }
    // Wrong signing service must NEVER verify.
    let service_permitted = if express_token_count == 1 {
        service == SigService::S3Express
    } else {
        match op_name {
            "CreateSession" | "ListDirectoryBuckets" | "RenameObject" => service == SigService::S3Express,
            "GetObject" => matches!(service, SigService::S3 | SigService::S3Express),
            _ => service == SigService::S3,
        }
    };
    if !service_permitted {
        assert!(
            !auth_succeeded,
            "service {service:?} must never verify for {op_name} (express_token={express_token_count})"
        );
    }

    AuthCheckOutcome {
        operation: op_name,
        floor_sealed: true,
        auth_succeeded,
    }
}

/// Polls an immediately-ready future (`StaticCredentials` never suspends) without spawning a runtime.
fn poll_ready_once<F: std::future::Future>(future: F) -> F::Output {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("StaticCredentials authentication unexpectedly returned Pending"),
    }
}
