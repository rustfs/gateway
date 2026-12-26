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

//! The POST-policy parser's focused unit suite.
//!
//! Responsible for: positive proof construction and malformed, expired, mismatched, and bounded
//! policy controls. NOT responsible for: service assembly or multipart transport.
//! Upstream: `super`. Downstream: Cargo's test harness.

use super::*;

const POLICY: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0=";

#[test]
fn c_sig_0417_valid_policy_produces_a_proof_and_final_receipt() {
    let key = SigningKey::from_array([7u8; 32]);
    let signature = hex_encode(&hmac_sha256(key.expose(), POLICY.as_bytes()));
    let fields = valid_fields(&signature);
    let policy = parse(&fields, "../report.txt").expect("valid policy");
    assert_eq!(policy.final_key(), "uploads/report.txt");
    assert!(policy.verify(&key).is_ok());
    assert!(policy.enforce_final("example-bucket", "uploads/report.txt", 1).is_ok());
}

#[test]
fn c_sig_0418_case_only_duplicate_fields_are_rejected() {
    let signature = "0".repeat(64);
    let mut fields = valid_fields(&signature);
    fields.push(("X-Amz-Date", "20150830T123600Z"));
    assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::Malformed));
}

#[test]
fn c_sig_0419_missing_filename_for_a_template_is_rejected() {
    let signature = "0".repeat(64);
    assert_eq!(parse(&valid_fields(&signature), "").err(), Some(PostPolicyError::ConditionFailed));
}

#[test]
fn c_sig_0420_control_character_in_filename_is_rejected() {
    let signature = "0".repeat(64);
    assert_eq!(parse(&valid_fields(&signature), "bad\0name").err(), Some(PostPolicyError::Malformed));
}

#[test]
fn c_sig_0421_wrong_field_value_is_rejected() {
    let signature = "0".repeat(64);
    let mut fields = valid_fields(&signature);
    fields[1].1 = "other-bucket";
    assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::ConditionFailed));
}

#[test]
fn c_sig_0422_bad_base64_padding_is_rejected() {
    let signature = "0".repeat(64);
    let mut fields = valid_fields(&signature);
    fields[6].1 = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0gIB==";
    assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::Malformed));
}

#[test]
fn c_sig_0423_duplicate_json_keys_are_rejected() {
    let signature = "0".repeat(64);
    let mut fields = valid_fields(&signature);
    fields[6].1 = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0=";
    assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::Malformed));
}

#[test]
fn c_sig_0424_unknown_condition_operators_are_rejected() {
    let signature = "0".repeat(64);
    let mut fields = valid_fields(&signature);
    fields[6].1 = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsiY29udGFpbnMiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0=";
    assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::Malformed));
}

#[test]
fn c_sig_0425_expired_policy_is_rejected() {
    let signature = "0".repeat(64);
    let fields = valid_fields(&signature);
    let result = PostPolicy::parse(
        &fields,
        "report.txt",
        PostPolicyLimits::default(),
        RequestNow::from_unix_seconds(1_440_941_761),
    );
    assert_eq!(result.err(), Some(PostPolicyError::Expired));
}

// The expiration is an ISO 8601 instant, and the documented policy example writes it with
// milliseconds (`2007-12-01T12:00:00.000Z`); minio-js and minio-java send that form
// (rustfs/gateway#756). The policies below are `POLICY` with only the expiration changed.
const POLICY_MILLISECONDS: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMC4wMDBaIiwiY29uZGl0aW9ucyI6W3siYnVja2V0IjoiZXhhbXBsZS1idWNrZXQifSxbInN0YXJ0cy13aXRoIiwiJGtleSIsInVwbG9hZHMvIl0seyJ4LWFtei1hbGdvcml0aG0iOiJBV1M0LUhNQUMtU0hBMjU2In0seyJ4LWFtei1jcmVkZW50aWFsIjoiQUtJREVYQU1QTEUvMjAxNTA4MzAvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LHsieC1hbXotZGF0ZSI6IjIwMTUwODMwVDEyMzYwMFoifV19";
const POLICY_HALF_SECOND: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMC41WiIsImNvbmRpdGlvbnMiOlt7ImJ1Y2tldCI6ImV4YW1wbGUtYnVja2V0In0sWyJzdGFydHMtd2l0aCIsIiRrZXkiLCJ1cGxvYWRzLyJdLHsieC1hbXotYWxnb3JpdGhtIjoiQVdTNC1ITUFDLVNIQTI1NiJ9LHsieC1hbXotY3JlZGVudGlhbCI6IkFLSURFWEFNUExFLzIwMTUwODMwL3VzLWVhc3QtMS9zMy9hd3M0X3JlcXVlc3QifSx7IngtYW16LWRhdGUiOiIyMDE1MDgzMFQxMjM2MDBaIn1dfQ==";
const POLICY_EMPTY_FRACTION: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMC5aIiwiY29uZGl0aW9ucyI6W3siYnVja2V0IjoiZXhhbXBsZS1idWNrZXQifSxbInN0YXJ0cy13aXRoIiwiJGtleSIsInVwbG9hZHMvIl0seyJ4LWFtei1hbGdvcml0aG0iOiJBV1M0LUhNQUMtU0hBMjU2In0seyJ4LWFtei1jcmVkZW50aWFsIjoiQUtJREVYQU1QTEUvMjAxNTA4MzAvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LHsieC1hbXotZGF0ZSI6IjIwMTUwODMwVDEyMzYwMFoifV19";
const POLICY_TEN_DIGIT_FRACTION: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMC4wMDAwMDAwMDAwWiIsImNvbmRpdGlvbnMiOlt7ImJ1Y2tldCI6ImV4YW1wbGUtYnVja2V0In0sWyJzdGFydHMtd2l0aCIsIiRrZXkiLCJ1cGxvYWRzLyJdLHsieC1hbXotYWxnb3JpdGhtIjoiQVdTNC1ITUFDLVNIQTI1NiJ9LHsieC1hbXotY3JlZGVudGlhbCI6IkFLSURFWEFNUExFLzIwMTUwODMwL3VzLWVhc3QtMS9zMy9hd3M0X3JlcXVlc3QifSx7IngtYW16LWRhdGUiOiIyMDE1MDgzMFQxMjM2MDBaIn1dfQ==";

fn fields_with_policy<'a>(signature: &'a str, policy: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut fields = valid_fields(signature);
    for field in &mut fields {
        if field.0 == "policy" {
            field.1 = policy;
        }
    }
    fields
}

#[test]
fn a_millisecond_expiration_is_accepted_and_verified() {
    let key = SigningKey::from_array([7u8; 32]);
    let signature = hex_encode(&hmac_sha256(key.expose(), POLICY_MILLISECONDS.as_bytes()));
    let policy = parse(&fields_with_policy(&signature, POLICY_MILLISECONDS), "report.txt").expect("a millisecond expiration");
    assert!(policy.verify(&key).is_ok());
    assert!(parse(&fields_with_policy(&signature, POLICY_HALF_SECOND), "report.txt").is_ok());
}

#[test]
fn n_a_fraction_does_not_extend_the_expiration() {
    // 13:36:00.5 expires at 13:36:00: the fraction is truncated, never rounded up, so a policy
    // is never honoured past the whole second it names.
    let signature = "0".repeat(64);
    let result = PostPolicy::parse(
        &fields_with_policy(&signature, POLICY_HALF_SECOND),
        "report.txt",
        PostPolicyLimits::default(),
        RequestNow::from_unix_seconds(1_440_941_760),
    );
    assert_eq!(result.err(), Some(PostPolicyError::Expired));
}

#[test]
fn n_an_empty_fraction_is_malformed() {
    let signature = "0".repeat(64);
    let result = parse(&fields_with_policy(&signature, POLICY_EMPTY_FRACTION), "report.txt");
    assert_eq!(result.err(), Some(PostPolicyError::Malformed));
}

#[test]
fn n_a_fraction_past_nanoseconds_is_malformed() {
    let signature = "0".repeat(64);
    let result = parse(&fields_with_policy(&signature, POLICY_TEN_DIGIT_FRACTION), "report.txt");
    assert_eq!(result.err(), Some(PostPolicyError::Malformed));
}

// A browser form names its bucket in the URL; the `bucket` form field is optional, and minio-java
// sends none (rustfs/gateway#756). A policy condition on `$bucket` then binds the bucket the
// request is routed to, checked when the route is known.
const POLICY_NO_BUCKET_CONDITION: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMC4wMDBaIiwiY29uZGl0aW9ucyI6W1sic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0=";
const POLICY_BUCKET_PREFIX: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMC4wMDBaIiwiY29uZGl0aW9ucyI6W1sic3RhcnRzLXdpdGgiLCIkYnVja2V0IiwiZXhhbXBsZS0iXSxbInN0YXJ0cy13aXRoIiwiJGtleSIsInVwbG9hZHMvIl0seyJ4LWFtei1hbGdvcml0aG0iOiJBV1M0LUhNQUMtU0hBMjU2In0seyJ4LWFtei1jcmVkZW50aWFsIjoiQUtJREVYQU1QTEUvMjAxNTA4MzAvdXMtZWFzdC0xL3MzL2F3czRfcmVxdWVzdCJ9LHsieC1hbXotZGF0ZSI6IjIwMTUwODMwVDEyMzYwMFoifV19";

fn fields_without_bucket<'a>(signature: &'a str, policy: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut fields = fields_with_policy(signature, policy);
    fields.retain(|field| field.0 != "bucket");
    fields
}

#[test]
fn a_form_without_a_bucket_field_is_bound_by_the_policy_condition() {
    let signature = "0".repeat(64);
    let policy = parse(&fields_without_bucket(&signature, POLICY_MILLISECONDS), "report.txt").expect("the URL names the bucket");
    assert!(policy.enforce_final("example-bucket", "uploads/report.txt", 1).is_ok());
    assert_eq!(
        policy.enforce_final("other-bucket", "uploads/report.txt", 1).err(),
        Some(PostPolicyError::ConditionFailed)
    );
}

#[test]
fn a_bucket_prefix_condition_is_checked_against_the_routed_bucket() {
    let signature = "0".repeat(64);
    let policy = parse(&fields_without_bucket(&signature, POLICY_BUCKET_PREFIX), "report.txt").expect("a bucket prefix");
    assert!(policy.enforce_final("example-one", "uploads/report.txt", 1).is_ok());
    assert_eq!(
        policy.enforce_final("sample-bucket", "uploads/report.txt", 1).err(),
        Some(PostPolicyError::ConditionFailed)
    );
}

#[test]
fn n_a_form_that_binds_no_bucket_is_refused() {
    // Neither a field nor a condition names a bucket: the signature would then authorize an upload
    // into any bucket the key may write, so the form is refused rather than left unbound.
    let signature = "0".repeat(64);
    let result = parse(&fields_without_bucket(&signature, POLICY_NO_BUCKET_CONDITION), "report.txt");
    assert_eq!(result.err(), Some(PostPolicyError::ConditionFailed));
}

#[test]
fn n_a_bucket_field_still_binds_the_routed_bucket() {
    let signature = "0".repeat(64);
    let policy = parse(&valid_fields(&signature), "report.txt").expect("policy shape is valid");
    assert_eq!(
        policy.enforce_final("other-bucket", "uploads/report.txt", 1).err(),
        Some(PostPolicyError::ConditionFailed)
    );
}

#[test]
fn c_sig_0426_wrong_signature_is_rejected() {
    let signature = "0".repeat(64);
    let policy = parse(&valid_fields(&signature), "report.txt").expect("policy shape is valid");
    assert_eq!(
        policy.verify(&SigningKey::from_array([7u8; 32])).err(),
        Some(PostPolicyError::SignatureMismatch)
    );
}

#[test]
fn c_sig_0427_final_size_bounds_are_enforced_both_ways() {
    let signature = "0".repeat(64);
    let mut policy = parse(&valid_fields(&signature), "report.txt").expect("policy shape is valid");
    policy.minimum_file_bytes = 2;
    policy.maximum_file_bytes = 3;
    assert_eq!(
        policy.enforce_final("example-bucket", "uploads/report.txt", 1).err(),
        Some(PostPolicyError::EntityTooSmall)
    );
    assert_eq!(
        policy.enforce_final("example-bucket", "uploads/report.txt", 4).err(),
        Some(PostPolicyError::EntityTooLarge)
    );
}

fn parse(fields: &[(&str, &str)], filename: &str) -> Result<PostPolicy, PostPolicyError> {
    PostPolicy::parse(
        fields,
        filename,
        PostPolicyLimits::default(),
        RequestNow::from_unix_seconds(1_440_938_160),
    )
}

fn valid_fields(signature: &str) -> Vec<(&str, &str)> {
    vec![
        ("key", "uploads/${filename}"),
        ("bucket", "example-bucket"),
        ("x-amz-algorithm", ALGORITHM),
        ("x-amz-credential", "AKIDEXAMPLE/20150830/us-east-1/s3/aws4_request"),
        ("x-amz-date", "20150830T123600Z"),
        ("x-amz-signature", signature),
        ("policy", POLICY),
    ]
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// `success_action_redirect` construction (rustfs/gateway#656). The helper promises a `Location`
// value a caller can emit without re-checking it, so an authority that is missing or malformed
// must be refused here rather than by every caller.

fn redirect(raw: &str) -> Result<String, PostPolicyError> {
    build_success_action_redirect(raw, "bucket", "key", "\"etag\"", None)
}

#[test]
fn a_redirect_with_an_authority_gains_its_parameters_before_the_fragment() {
    assert_eq!(
        redirect("https://example.com/done?x=1#top").expect("a valid redirect"),
        "https://example.com/done?x=1&bucket=bucket&key=key&etag=%22etag%22#top"
    );
    assert_eq!(
        redirect("http://example.com:8080").expect("a bare authority with a port"),
        "http://example.com:8080?bucket=bucket&key=key&etag=%22etag%22"
    );
    assert_eq!(
        redirect("https://[::1]:8443/cb").expect("an IPv6 literal with a port"),
        "https://[::1]:8443/cb?bucket=bucket&key=key&etag=%22etag%22"
    );
}

#[test]
fn a_redirect_without_an_authority_is_malformed() {
    for raw in [
        "https:///missing-host",
        "https://",
        "https://?x=1",
        "https://#top",
        "https://:8443/path",
        "http:///",
    ] {
        assert_eq!(redirect(raw).err(), Some(PostPolicyError::Malformed), "{raw}");
    }
}

#[test]
fn a_redirect_with_a_malformed_authority_is_malformed() {
    for raw in [
        "https://exa mple.com/",
        "https://example.com:port/",
        "https://example.com:80 80/",
        "https://[::1/",
        "https://[]/",
        "https://[::1]x/",
        "https://exam<ple.com/",
        "https://exam\"ple.com/",
        "https://exam^ple.com/",
        "https://exam|ple.com/",
        "https://exam{ple}.com/",
    ] {
        assert_eq!(redirect(raw).err(), Some(PostPolicyError::Malformed), "{raw}");
    }
}

#[test]
fn a_redirect_with_userinfo_is_malformed() {
    // `allowed.example:x@evil.com` reads as host `allowed.example` to a naive port split while a
    // browser goes to `evil.com`; userinfo has no place in a redirect target, so it is refused.
    for raw in [
        "https://user@example.com/",
        "https://user:secret@example.com/",
        "https://allowed.example:x@evil.com/",
    ] {
        assert_eq!(redirect(raw).err(), Some(PostPolicyError::Malformed), "{raw}");
    }
}

#[test]
fn the_host_allowlist_compares_the_host_alone() {
    let allowed = Some(["Example.COM", "[::1]"].as_slice());
    let permitted = |raw: &str| build_success_action_redirect(raw, "b", "k", "e", allowed);
    assert!(permitted("https://example.com:8443/cb").is_ok());
    assert!(permitted("https://[::1]/cb").is_ok());
    assert!(permitted("https://[::1]:8443/cb").is_ok());
    assert_eq!(permitted("https://example.com.evil/cb").err(), Some(PostPolicyError::Malformed));
    assert_eq!(permitted("https://[::2]/cb").err(), Some(PostPolicyError::Malformed));
    assert_eq!(permitted("https://example.com:x@evil.com/cb").err(), Some(PostPolicyError::Malformed));
}

const POLICY_CONTENT_TYPE: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9LFsic3RhcnRzLXdpdGgiLCIkQ29udGVudC1UeXBlIiwiaW1hZ2UvIl1dfQ==";
const POLICY_COMMA_METADATA: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMzozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9LFsic3RhcnRzLXdpdGgiLCIkeC1hbXotbWV0YS1jYXB0aW9uIiwiaW1hZ2UvIl1dfQ==";

fn prefix_policy_accepts(name: &str, value: &str, encoded: &str) -> Result<(), PostPolicyError> {
    let key = SigningKey::from_array([7u8; 32]);
    let signature = hex_encode(&hmac_sha256(key.expose(), encoded.as_bytes()));
    let mut fields = fields_with_policy(&signature, encoded);
    fields.push((name, value));
    parse(&fields, "report.txt")?.verify(&key)?;
    Ok(())
}

#[test]
fn n_content_type_prefix_refuses_a_disallowed_later_item() {
    for value in ["image/png,text/html", "image/png,image/jpeg,text/html"] {
        assert_eq!(
            prefix_policy_accepts("Content-Type", value, POLICY_CONTENT_TYPE),
            Err(PostPolicyError::ConditionFailed)
        );
    }
}

#[test]
fn n_content_type_prefix_refuses_a_disallowed_first_item() {
    assert_eq!(
        prefix_policy_accepts("Content-Type", "text/html,image/png", POLICY_CONTENT_TYPE),
        Err(PostPolicyError::ConditionFailed)
    );
}

#[test]
fn n_content_type_prefix_refuses_an_empty_item() {
    for value in ["image/png,", "image/png,,image/jpeg", ",image/png"] {
        assert_eq!(
            prefix_policy_accepts("Content-Type", value, POLICY_CONTENT_TYPE),
            Err(PostPolicyError::ConditionFailed)
        );
    }
}

#[test]
fn content_type_prefix_accepts_every_matching_item() {
    for value in ["image/png", "image/png,image/jpeg"] {
        assert!(prefix_policy_accepts("cOnTeNt-TyPe", value, POLICY_CONTENT_TYPE).is_ok());
    }
}

#[test]
fn a_metadata_prefix_keeps_commas_as_literal_content() {
    assert!(prefix_policy_accepts("x-amz-meta-caption", "image/png,text/html", POLICY_COMMA_METADATA).is_ok());
}

// https://docs.aws.amazon.com/AmazonS3/latest/developerguide/HTTPPOSTForms.html
// Fields with the x-ignore- prefix do not need a matching policy condition.
#[test]
fn ignored_form_fields_do_not_need_policy_conditions() {
    let signature = "0".repeat(64);
    for name in ["x-ignore-", "x-ignore-extra", "X-Ignore-Extra"] {
        let mut fields = valid_fields(&signature);
        fields.push((name, "client-only data"));
        assert!(parse(&fields, "report.txt").is_ok());
    }
}

#[test]
fn ignored_field_lookalikes_still_need_conditions() {
    let signature = "0".repeat(64);
    for name in ["ignore-extra", "x-ignore", "x-ignoreextra", "x-ignored-extra"] {
        let mut fields = valid_fields(&signature);
        fields.push((name, "client-only data"));
        assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::ConditionFailed));
    }
}

#[test]
fn ignored_field_duplicates_still_fail_admission() {
    let signature = "0".repeat(64);
    let mut fields = valid_fields(&signature);
    fields.extend([("x-ignore-extra", "one"), ("X-Ignore-Extra", "two")]);
    assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::Malformed));
}

#[test]
fn ignored_fields_still_obey_explicit_conditions() {
    let fields =
        FieldSet::parse(&[("key", "upload"), ("bucket", "example-bucket"), ("x-ignore-extra", "sent")]).expect("unique fields");
    for condition in [
        Condition::Exact("x-ignore-extra".to_owned(), "other".to_owned()),
        Condition::StartsWith("x-ignore-extra".to_owned(), "other".to_owned()),
    ] {
        let conditions = [
            Condition::Exact("key".to_owned(), "upload".to_owned()),
            Condition::Exact("bucket".to_owned(), "example-bucket".to_owned()),
            condition,
        ];
        assert_eq!(
            enforce_policy_fields(
                &fields,
                "",
                PostPolicyLimits::default(),
                String::new(),
                &conditions,
                PolicyReading::Strict
            )
            .map_err(PostPolicyError::from)
            .err(),
            Some(PostPolicyError::ConditionFailed)
        );
    }
}

#[test]
fn n_calendar_policy_expiration_rejects_impossible_days() {
    for raw in [
        "2030-02-30T12:00:00Z",
        "2028-02-30T12:00:00.123Z",
        "2026-02-29T12:00:00Z",
        "1900-02-29T12:00:00Z",
        "2100-02-29T12:00:00Z",
        "2030-04-31T12:00:00Z",
        "2030-06-31T12:00:00Z",
        "2030-09-31T12:00:00Z",
        "2030-11-31T12:00:00Z",
    ] {
        assert_eq!(parse_expiration(raw).err(), Some(PostPolicyError::Malformed), "{raw}");
    }
}

#[test]
fn calendar_policy_expiration_accepts_real_month_ends() {
    for raw in [
        "2000-02-29T12:00:00Z",
        "2028-02-29T12:00:00.123Z",
        "2400-02-29T12:00:00Z",
        "2030-02-28T12:00:00Z",
        "2030-04-30T12:00:00Z",
        "2030-01-31T12:00:00Z",
        "2030-12-31T12:00:00Z",
    ] {
        assert!(parse_expiration(raw).is_ok(), "{raw}");
    }
}

#[test]
fn sigv2_encoded_proof_checks_both_resource_boundaries() {
    let secret = SecretBytes::new(b"secret");
    let encoded = "e30=";
    let preimage = crate::sig_v2::SigV2StringToSign::from_post_policy(encoded);
    let presented = preimage.sign(&secret);
    let limits = PostPolicyLimits {
        max_encoded_bytes: 4,
        max_decoded_bytes: 2,
        ..PostPolicyLimits::default()
    };
    assert!(SigV2PostPolicy::verify_encoded(encoded, limits, &secret, &presented).is_ok());
    for limits in [
        PostPolicyLimits {
            max_encoded_bytes: 3,
            ..limits
        },
        PostPolicyLimits {
            max_decoded_bytes: 1,
            ..limits
        },
    ] {
        assert_eq!(
            SigV2PostPolicy::verify_encoded(encoded, limits, &secret, &presented).err(),
            Some(PostPolicyError::Malformed)
        );
    }
}

#[test]
fn sigv4_default_parser_still_refuses_mixed_case_operators() {
    let decoded = String::from_utf8(decode_base64(POLICY, 4096).expect("fixture base64")).expect("fixture UTF-8");
    for operator in ["Starts-With", "STARTS-WITH", "StArTs-WiTh"] {
        let encoded: String = decoded
            .replace("starts-with", operator)
            .as_bytes()
            .chunks(3)
            .map(|chunk| match chunk {
                [a, b, c] => crate::codec::encode_base64_exact(&[*a, *b, *c]),
                [a, b] => crate::codec::encode_base64_exact(&[*a, *b]),
                [a] => crate::codec::encode_base64_exact(&[*a]),
                _ => unreachable!("chunks of three bytes are nonempty"),
            })
            .collect();
        let signature = "0".repeat(64);
        let mut fields = valid_fields(&signature);
        for (name, value) in &mut fields {
            if *name == "policy" {
                *value = &encoded;
            }
        }
        assert_eq!(parse(&fields, "report.txt").err(), Some(PostPolicyError::Malformed));
    }
}

#[test]
fn n_expiration_compatibility_is_not_enabled_by_operator_folding() {
    let encoded = crate::codec::encode_base64_exact(
        br#"{"expiration":"2030-01-02T12:34:56+00:00","conditions":[{"bucket":"example-bucket"},{"key":"upload"}]}"#,
    );
    let fields = [
        ("awsaccesskeyid", "fixture"),
        ("signature", "fixture"),
        ("key", "upload"),
        ("policy", encoded.as_str()),
    ];
    let limits = PostPolicyLimits::default();
    let now = RequestNow::from_unix_seconds(0);
    assert!(SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", limits, now).is_ok());
    assert_eq!(SigV2PostPolicy::parse(&fields, "", limits, now).err(), Some(PostPolicyError::Malformed));
    assert_eq!(
        SigV2PostPolicy::parse_with_case_insensitive_operators(&fields, "", limits, now).err(),
        Some(PostPolicyError::Malformed)
    );
}

/// A SigV2 form over `{"bucket":"example-bucket"},{"key":"upload"},["content-length-range",1,16]`,
/// carrying `extra` besides its credential, key, bucket and policy fields.
fn sigv2_form_with<'a>(encoded: &'a str, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        ("awsaccesskeyid", "fixture"),
        ("signature", "fixture"),
        ("key", "upload"),
        ("bucket", "example-bucket"),
        ("policy", encoded),
    ];
    fields.extend_from_slice(extra);
    fields
}

const COVERAGE_POLICY: &[u8; 127] = br#"{"expiration":"2030-01-02T12:34:56Z","conditions":[{"bucket":"example-bucket"},{"key":"upload"},["content-length-range",1,16]]}"#;

/// Positive and negative — legacy RustFS's coverage under its reading only: `submit` and the
/// encryption fields need no condition there, while the gateway's readings refuse them at once;
/// a session token or an algorithm field needs one there, refused only by the final check, while
/// the gateway's readings exempt them (rustfs/gateway#1185).
#[test]
fn legacy_coverage_is_the_legacy_readings_alone() {
    let encoded = crate::codec::encode_base64_exact(COVERAGE_POLICY);
    let limits = PostPolicyLimits::default();
    let now = RequestNow::from_unix_seconds(0);
    for extra in [("submit", "Upload"), ("x-amz-server-side-encryption-customer-key", "k")] {
        let fields = sigv2_form_with(&encoded, &[extra]);
        let legacy = SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", limits, now).expect("legacy exempts it");
        assert!(legacy.enforce_final("example-bucket", "upload", 4).is_ok(), "{extra:?}");
        assert_eq!(
            SigV2PostPolicy::parse(&fields, "", limits, now).err(),
            Some(PostPolicyError::ConditionFailed),
            "{extra:?}"
        );
    }
    for extra in [("x-amz-security-token", "token"), ("x-amz-algorithm", "AWS4-HMAC-SHA256")] {
        let fields = sigv2_form_with(&encoded, &[extra]);
        let legacy = SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", limits, now).expect("refused only at the end");
        assert_eq!(
            legacy.enforce_final("example-bucket", "upload", 4).err(),
            Some(PostPolicyError::FieldNotInPolicy),
            "{extra:?}"
        );
        let generic = SigV2PostPolicy::parse(&fields, "", limits, now).expect("the gateway exempts it");
        assert!(generic.enforce_final("example-bucket", "upload", 4).is_ok(), "{extra:?}");
    }
}

/// Negative — under legacy RustFS's reading an unnamed field is refused after the routed bucket
/// and the size range, as legacy checks coverage last: their own refusals come first.
#[test]
fn n_an_unnamed_field_is_refused_after_the_bucket_and_the_size() {
    let encoded = crate::codec::encode_base64_exact(COVERAGE_POLICY);
    let fields = sigv2_form_with(&encoded, &[("x-amz-meta-color", "red")]);
    let policy =
        SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", PostPolicyLimits::default(), RequestNow::from_unix_seconds(0))
            .expect("coverage is deferred");
    assert_eq!(
        policy.enforce_final("another-bucket", "upload", 4).err(),
        Some(PostPolicyError::ConditionFailed)
    );
    // `matches!`, so `c-sig-0427`'s size assertions stay the coverage guard's only `Some(…)` ones.
    assert!(matches!(
        policy.enforce_final("example-bucket", "upload", 0),
        Err(PostPolicyError::EntityTooSmall)
    ));
    assert!(matches!(
        policy.enforce_final("example-bucket", "upload", 17),
        Err(PostPolicyError::EntityTooLarge)
    ));
    assert_eq!(
        policy.enforce_final("example-bucket", "upload", 4).err(),
        Some(PostPolicyError::FieldNotInPolicy)
    );
}

fn encoded_with_key_conditions(replacement: &str) -> String {
    let decoded = String::from_utf8(decode_base64(POLICY, 4096).expect("fixture policy")).expect("UTF-8 policy");
    let original = r#"["starts-with","$key","uploads/"]"#;
    assert!(decoded.contains(original), "fixture has a key condition");
    decoded
        .replace(original, replacement)
        .as_bytes()
        .chunks(3)
        .map(|chunk| match chunk {
            [a, b, c] => crate::codec::encode_base64_exact(&[*a, *b, *c]),
            [a, b] => crate::codec::encode_base64_exact(&[*a, *b]),
            [a] => crate::codec::encode_base64_exact(&[*a]),
            _ => unreachable!("chunks of three are nonempty"),
        })
        .collect()
}

#[test]
fn post_key_constraints_keep_exact_key_boundaries() {
    let encoded = encoded_with_key_conditions(r#"{"key":"uploads/report.txt"}"#);
    let signature = "0".repeat(64);
    let policy = parse(&fields_with_policy(&signature, &encoded), "report.txt").expect("exact key policy");
    let constraints = policy.key_constraints();
    assert!(constraints.permits("uploads/report.txt"));
    for key in ["uploads/other.txt", "uploads/report.txt/child", "Uploads/report.txt", ""] {
        assert!(!constraints.permits(key), "{key}");
    }
}

#[test]
fn post_key_constraints_intersect_all_prefixes_without_changing_final_key() {
    let encoded = encoded_with_key_conditions(r#"["starts-with","$key","uploads/"],["starts-with","$key","uploads/report"]"#);
    let signature = "0".repeat(64);
    let policy = parse(&fields_with_policy(&signature, &encoded), "report.txt").expect("intersecting prefixes");
    let constraints = policy.key_constraints();
    assert!(constraints.permits("uploads/report-other"));
    for key in ["uploads/other", "upload/report.txt", "Uploads/report.txt", ""] {
        assert!(!constraints.permits(key), "{key}");
    }
    assert_eq!(
        policy.enforce_final("example-bucket", "uploads/report-other", 1).err(),
        Some(PostPolicyError::ConditionFailed),
        "the existing single-object final check must remain exact"
    );
}

#[test]
fn post_key_constraints_intersect_exact_and_prefix_rules() {
    let encoded = encoded_with_key_conditions(r#"{"key":"uploads/report.txt"},["starts-with","$key","uploads/"]"#);
    let signature = "0".repeat(64);
    let policy = parse(&fields_with_policy(&signature, &encoded), "report.txt").expect("intersecting key rules");
    let constraints = policy.key_constraints();
    assert!(constraints.permits("uploads/report.txt"));
    assert!(!constraints.permits("uploads/another"));
    assert!(!constraints.permits("outside/report.txt"));
}

#[test]
fn post_key_constraints_for_sigv2_follow_the_same_exact_rule() {
    let encoded = crate::codec::encode_base64_exact(COVERAGE_POLICY);
    let fields = sigv2_form_with(&encoded, &[]);
    let policy =
        SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", PostPolicyLimits::default(), RequestNow::from_unix_seconds(0))
            .expect("legacy SigV2 policy");
    let constraints = policy.key_constraints();
    assert!(constraints.permits("upload"));
    assert!(!constraints.permits("upload/child"));
    assert!(!constraints.permits("other"));
}

#[test]
fn post_key_constraints_for_sigv2_intersect_prefixes() {
    let encoded = crate::codec::encode_base64_exact(
        br#"{"expiration":"2030-01-02T12:34:56Z","conditions":[{"bucket":"example-bucket"},["starts-with","$key","upl"],["starts-with","$key","upload"]]}"#,
    );
    let fields = sigv2_form_with(&encoded, &[]);
    let policy =
        SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", PostPolicyLimits::default(), RequestNow::from_unix_seconds(0))
            .expect("legacy SigV2 prefix policy");
    let constraints = policy.key_constraints();
    assert!(constraints.permits("upload/member"));
    assert!(!constraints.permits("upl-other"));
    assert!(!constraints.permits("outside"));
}

#[test]
fn post_key_constraints_without_a_key_rule_deny_every_member() {
    let encoded =
        crate::codec::encode_base64_exact(br#"{"expiration":"2030-01-02T12:34:56Z","conditions":[{"bucket":"example-bucket"}]}"#);
    let fields = sigv2_form_with(&encoded, &[]);
    let policy =
        SigV2PostPolicy::parse_as_legacy_rustfs(&fields, "", PostPolicyLimits::default(), RequestNow::from_unix_seconds(0))
            .expect("legacy defers unlisted field refusal");
    assert!(!policy.key_constraints().permits("upload"));
    assert!(!policy.key_constraints().permits("other"));
    assert_eq!(
        policy.enforce_final("example-bucket", "upload", 1).err(),
        Some(PostPolicyError::FieldNotInPolicy)
    );
}

#[test]
fn post_key_constraints_debug_does_not_reveal_key_values() {
    let signature = "0".repeat(64);
    let policy = parse(&valid_fields(&signature), "report.txt").expect("prefix policy");
    let debug = format!("{:?}", policy.key_constraints());
    assert!(!debug.contains("uploads"), "{debug}");
    assert!(!debug.contains("report"), "{debug}");
}

const POLICY_FAR_FUTURE: &str = "eyJleHBpcmF0aW9uIjoiMjA5OS0xMi0zMVQyMzo1OTo1OVoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0=";
const POLICY_AT_SIGNING: &str = "eyJleHBpcmF0aW9uIjoiMjAxNS0wOC0zMFQxMjozNjowMFoiLCJjb25kaXRpb25zIjpbeyJidWNrZXQiOiJleGFtcGxlLWJ1Y2tldCJ9LFsic3RhcnRzLXdpdGgiLCIka2V5IiwidXBsb2Fkcy8iXSx7IngtYW16LWFsZ29yaXRobSI6IkFXUzQtSE1BQy1TSEEyNTYifSx7IngtYW16LWNyZWRlbnRpYWwiOiJBS0lERVhBTVBMRS8yMDE1MDgzMC91cy1lYXN0LTEvczMvYXdzNF9yZXF1ZXN0In0seyJ4LWFtei1kYXRlIjoiMjAxNTA4MzBUMTIzNjAwWiJ9XX0=";

#[test]
fn n_post_policy_enforces_seven_day_signing_key_ceiling_and_positive_ttl() {
    let signature = "0".repeat(64);
    let signed_at: i64 = 1_440_938_160;
    let seven_days = i64::try_from(crate::MAX_PRESIGNED_EXPIRY_SECONDS).expect("seven days fits i64");
    let far = fields_with_policy(&signature, POLICY_FAR_FUTURE);
    assert!(
        PostPolicy::parse(
            &far,
            "report.txt",
            PostPolicyLimits::default(),
            RequestNow::from_unix_seconds(signed_at + seven_days)
        )
        .is_ok()
    );
    assert_eq!(
        PostPolicy::parse(
            &far,
            "report.txt",
            PostPolicyLimits::default(),
            RequestNow::from_unix_seconds(signed_at + seven_days + 1)
        )
        .err(),
        Some(PostPolicyError::Expired)
    );
    // A zero-TTL policy (expiration == signed_at) must fail even under slight negative clock skew.
    let zero_ttl = fields_with_policy(&signature, POLICY_AT_SIGNING);
    assert_eq!(
        PostPolicy::parse(
            &zero_ttl,
            "report.txt",
            PostPolicyLimits::default(),
            RequestNow::from_unix_seconds(signed_at - 10)
        )
        .err(),
        Some(PostPolicyError::Expired)
    );
}
