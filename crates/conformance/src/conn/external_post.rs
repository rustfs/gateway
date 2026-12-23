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

//! Move signed POST fixtures to the external request clock without changing the uploaded file.
//! This does not parse arbitrary client uploads. Only the external connection driver calls it,
//! after reading a structured case and before preparing the outbound request.

use super::external_clock::ExternalClock;
use crate::inprocess::{ChunkStep, VALID_ACCESS_KEY, VALID_SECRET, Wire};
use crate::time::{Instant, parse_fixed_time};
use crate::token::{ct_eq, encode_hex, hmac_sha256};
use crate::value::Value;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustfs_gateway::{Timestamp, TimestampFormat};

/// Only a structured, single-frame fixture can be moved without changing authored framing.
pub(super) fn remap(wire: &mut Wire, clock: &ExternalClock) {
    let Some(authored) = &clock.authored_request_time else { return };
    if wire.method != "POST"
        || wire.sign.as_ref().and_then(|s| s.get("mode")).and_then(Value::as_str) != Some("anonymous")
        || wire.raw_head.is_some()
        || !wire.h2_frames.is_empty()
        || authored == &clock.request_time
    {
        return;
    }
    let ([(header, content_type)], [frame], [ChunkStep::Data(data, 0)]) =
        (&wire.headers[..], &mut wire.frames[..], &mut wire.steps[..])
    else {
        return;
    };
    if !header.eq_ignore_ascii_case("content-type") {
        return;
    }
    let Some(boundary) = content_type.strip_prefix("multipart/form-data; boundary=") else { return };
    if let Some(body) = moved_form(&wire.body, boundary, authored, &clock.request_time) {
        frame.clone_from(&body);
        data.clone_from(&body);
        wire.body = body;
    }
}

fn signature(date: &str, policy: &str) -> String {
    let key = [b"AWS4".as_slice(), VALID_SECRET].concat();
    let mut derived = hmac_sha256(&key, date.as_bytes());
    for part in ["us-east-1", "s3", "aws4_request"] {
        derived = hmac_sha256(&derived, part.as_bytes());
    }
    encode_hex(&hmac_sha256(&derived, policy.as_bytes()))
}

/// Match only the canonical fixture grammar. Never re-sign a broken signature or normalize an
/// invalid expiration. The file part is opaque, even when it contains text resembling a field.
fn moved_form(body: &[u8], boundary: &str, old: &Instant, new: &Instant) -> Option<Vec<u8>> {
    let part = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"");
    let file = format!("\r\n{part}file\";");
    let end = body.windows(file.len()).position(|s| s == file.as_bytes())? + 2;
    let form = std::str::from_utf8(&body[..end]).ok()?;
    let field = |name: &str| {
        let prefix = format!("{part}{name}\"\r\n\r\n");
        let (head, rest) = form.split_once(&prefix)?;
        let (value, tail) = rest.split_once("\r\n")?;
        let start = head.len() + prefix.len();
        (!tail.contains(&prefix)).then_some((start..start + value.len(), value))
    };
    let old_date = old.amz_stamp.get(..8)?;
    let new_date = new.amz_stamp.get(..8)?;
    let scope = |date: &str| format!("{VALID_ACCESS_KEY}/{date}/us-east-1/s3/aws4_request");
    let credential = scope(old_date);
    let (policy_range, encoded) = field("policy")?;
    let (date_range, stamp) = field("x-amz-date")?;
    let (credential_range, scope_field) = field("x-amz-credential")?;
    let (signature_range, signed) = field("x-amz-signature")?;
    if field("x-amz-algorithm")?.1 != "AWS4-HMAC-SHA256"
        || stamp != old.amz_stamp
        || !ct_eq(scope_field.as_bytes(), credential.as_bytes())
        || !ct_eq(signed.as_bytes(), signature(old_date, encoded).as_bytes())
    {
        return None;
    }

    let policy = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let parsed = crate::json::parse(&policy).ok()?;
    let expires = parsed.get("expiration")?.as_str()?;
    let delta = parse_fixed_time(expires).ok()?.unix_seconds.checked_sub(old.unix_seconds)?;
    let expiry = Timestamp::from_secs(new.unix_seconds.checked_add(delta)?)
        .render(TimestampFormat::Iso8601)
        .ok()?
        .replace(".000Z", "Z");
    let next = scope(new_date);
    let mut updated = policy;
    for (name, before, after) in [
        ("expiration", expires, expiry.as_str()),
        ("x-amz-date", &old.amz_stamp, &new.amz_stamp),
        ("x-amz-credential", &credential, &next),
    ] {
        let needle = format!("\"{name}\":\"{before}\"");
        if updated.matches(&needle).count() != 1 {
            return None;
        }
        updated = updated.replace(&needle, &format!("\"{name}\":\"{after}\""));
    }

    let moved = STANDARD.encode(updated);
    let proof = signature(new_date, &moved);
    let mut output = body.to_vec();
    for (range, after) in [
        (date_range, new.amz_stamp.as_str()),
        (credential_range, next.as_str()),
        (policy_range, moved.as_str()),
        (signature_range, proof.as_str()),
    ] {
        if range.len() != after.len() {
            return None;
        }
        output.get_mut(range)?.copy_from_slice(after.as_bytes());
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inprocess::InProcess;

    fn upload(case: &str) -> (Wire, ExternalClock) {
        let root = crate::toml::parse(case).expect("case");
        let request = root.get("exchanges").unwrap().as_array().unwrap()[0].get("request").unwrap();
        let wire = InProcess::new(Default::default()).read_wire(request).expect("wire");
        let now = parse_fixed_time("2027-02-28T23:31:02Z").unwrap();
        let clock = super::super::external_clock::external_clock(root.get("clock"), now, None).unwrap();
        (wire, clock)
    }

    const UPLOAD: &str = include_str!("../../../../conformance/cases/post/c-post-0011.toml");

    #[test]
    fn a_valid_post_moves_across_midnight_and_back_without_changing_the_upload() {
        let (mut wire, mut clock) = upload(UPLOAD);
        let original = wire.body.clone();
        remap(&mut wire, &clock);
        assert!(wire.body.windows(16).any(|s| s == b"20270228T233102Z"));
        assert!(matches!(&wire.frames[..], [frame] if ct_eq(frame, &wire.body)));
        assert!(matches!(&wire.steps[..], [ChunkStep::Data(data, 0)] if ct_eq(data, &wire.body)));
        let text = std::str::from_utf8(&wire.body).unwrap();
        let policy = text.split_once("name=\"policy\"\r\n\r\n").unwrap().1.lines().next().unwrap();
        let json = String::from_utf8(STANDARD.decode(policy).unwrap()).unwrap();
        let parsed = crate::json::parse(&json).unwrap();
        assert!(parsed.get("expiration").and_then(Value::as_str) == Some("2027-03-01T00:31:02Z"));
        std::mem::swap(&mut clock.request_time, clock.authored_request_time.as_mut().unwrap());
        remap(&mut wire, &clock);
        assert!(ct_eq(&wire.body, &original));
    }

    #[test]
    fn a_raw_head_or_another_signing_mode_is_not_a_fixture() {
        let (mut wire, clock) = upload(UPLOAD);
        let original = wire.body.clone();
        wire.raw_head = Some(Vec::new());
        remap(&mut wire, &clock);
        assert!(ct_eq(&wire.body, &original));
        wire.raw_head = None;
        wire.sign = None;
        remap(&mut wire, &clock);
        assert!(ct_eq(&wire.body, &original));
    }

    #[test]
    fn a_different_date_or_a_broken_signature_is_never_repaired() {
        for name in ["x-amz-date", "x-amz-credential", "x-amz-signature"] {
            let (mut wire, clock) = upload(UPLOAD);
            let prefix = format!("name=\"{name}\"\r\n\r\n");
            let index = std::str::from_utf8(&wire.body).unwrap().find(&prefix).unwrap() + prefix.len();
            wire.body[index] = b'!';
            let changed = wire.body.clone();
            remap(&mut wire, &clock);
            assert!(ct_eq(&wire.body, &changed), "{name}");
        }
    }

    #[test]
    fn malformed_expiration_and_delayed_uploads_keep_their_bytes() {
        let (mut wire, clock) = upload(include_str!("../../../../conformance/cases/post/c-post-0014.toml"));
        let original = wire.body.clone();
        remap(&mut wire, &clock);
        assert!(ct_eq(&wire.body, &original));
        let (mut wire, clock) = upload(UPLOAD);
        let original = wire.body.clone();
        wire.steps = vec![ChunkStep::Data(original.clone(), 1)];
        remap(&mut wire, &clock);
        assert!(ct_eq(&wire.body, &original));
    }
}
