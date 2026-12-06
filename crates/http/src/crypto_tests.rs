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

//! Known-answer and refusal tests for [`super`], run unchanged against both backends.
//!
//! Responsible for: proving every primitive returns the published bytes (FIPS 180-4, RFC 4231,
//! RFC 2202, RFC 6979 A.2.5) whichever backend is compiled in, and that the P-256 surface refuses
//! malformed keys, scalars and signatures identically. Negative cases outnumber positive ones.
//! NOT responsible for: protocol use of the primitives; the SigV4, SigV4a, SigV2 and chunk-chain
//! suites in their own crates own that.
//! Upstream: [`super`]. Downstream: none.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use super::*;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "even-length hex");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

fn unhex32(text: &str) -> [u8; 32] {
    unhex(text).try_into().expect("32 bytes")
}

// RFC 6979 A.2.5, P-256 with SHA-256 over the message "sample".
const RFC6979_X: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
const RFC6979_UX: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
const RFC6979_UY: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const RFC6979_R: &str = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
// `s > n/2`: the published vector is itself a high-S signature.
const RFC6979_S: &str = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";

const P256_N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P256_GX: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";

fn rfc6979_der() -> Vec<u8> {
    // Both scalars have their top bit set, so each INTEGER carries a leading zero octet.
    let mut der = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    der.extend(unhex(RFC6979_R));
    der.extend([0x02, 0x21, 0x00]);
    der.extend(unhex(RFC6979_S));
    der
}

fn rfc6979_public() -> P256VerifyingKey {
    let mut sec1 = vec![0x04];
    sec1.extend(unhex(RFC6979_UX));
    sec1.extend(unhex(RFC6979_UY));
    P256VerifyingKey::from_sec1(&sec1).expect("the published public key is on the curve")
}

// ---------------------------------------------------------------------------
// Positive known-answer cases (9 total; 8 under `fips`)
// ---------------------------------------------------------------------------

#[test]
fn sha256_reproduces_the_fips_180_4_vectors() {
    assert_eq!(
        sha256(b"abc").to_vec(),
        unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(b"").to_vec(),
        unhex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
}

#[test]
fn incremental_sha256_equals_one_shot_across_every_split_and_clone() {
    let data: Vec<u8> = (0u16..300).map(|value| (value % 251) as u8).collect();
    let expected = sha256(&data);
    for split in [0, 1, 63, 64, 65, 299, 300] {
        let mut hasher = Sha256::default();
        hasher.update(&data[..split]);
        let forked = hasher.clone();
        hasher.update(&data[split..]);
        assert_eq!(hasher.finalize(), expected, "split at {split}");
        let mut forked = forked;
        forked.update(&data[split..]);
        assert_eq!(forked.finalize(), expected, "clone taken at {split}");
    }
    assert_eq!(format!("{:?}", Sha256::new()), "Sha256(..)");
}

#[test]
fn hmac_sha256_reproduces_rfc_4231_and_rfc_2104_key_normalization() {
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?").to_vec(),
        unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    );
    assert_eq!(
        hmac_sha256(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First").to_vec(),
        unhex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    );
    let mut incremental = HmacSha256::new(b"key");
    incremental.update(b"chunk-one");
    incremental.update(b"|");
    incremental.update(b"chunk-two");
    assert_eq!(incremental.finalize(), hmac_sha256(b"key", b"chunk-one|chunk-two"));
    assert_eq!(hmac_sha256(b"", b"x"), hmac_sha256(b"\0", b"x"), "a short key is zero-padded");
    let long_key = [0x5au8; 65];
    assert_eq!(
        hmac_sha256(&long_key, b"x"),
        hmac_sha256(&sha256(&long_key), b"x"),
        "a long key is hashed first"
    );
}

#[test]
fn hmac_sha1_reproduces_rfc_2202() {
    assert_eq!(
        hmac_sha1(b"Jefe", b"what do ya want for nothing?").to_vec(),
        unhex("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")
    );
    assert_eq!(
        hmac_sha1(&[0xaa; 80], b"Test Using Larger Than Block-Size Key - Hash Key First").to_vec(),
        unhex("aa4ae5e15272d00e95705637ce8a3b55ed402112")
    );
}

#[test]
fn the_published_high_s_signature_verifies_and_its_low_s_twin_does_too() {
    let key = rfc6979_public();
    let der = P256DerSignature::from_der(&rfc6979_der()).expect("the published signature is strict DER");
    assert!(key.verify_der(b"sample", der.as_bytes()));
    let twin = der.to_low_s();
    assert_ne!(twin.as_bytes(), der.as_bytes(), "the published s is high, so the twin differs");
    assert!(key.verify_der(b"sample", twin.as_bytes()));
    assert_eq!(twin.to_low_s().as_bytes(), twin.as_bytes(), "low-S is a fixed point");
}

#[test]
fn a_scalar_derives_its_published_public_point() {
    let one = {
        let mut scalar = [0u8; 32];
        scalar[31] = 1;
        scalar
    };
    let generator = P256SigningKey::from_scalar(&one).expect("1 is in range").verifying_key();
    let mut expected = vec![0x03];
    expected.extend(unhex(P256_GX));
    assert_eq!(generator.to_sec1_compressed().to_vec(), expected, "1 * G is G, whose y is odd");

    let derived = P256SigningKey::from_scalar(&unhex32(RFC6979_X))
        .expect("in range")
        .verifying_key();
    assert_eq!(derived.to_sec1_uncompressed(), rfc6979_public().to_sec1_uncompressed());
    assert_eq!(derived.to_sec1_compressed()[0], 0x03, "Uy ends in 0x99, which is odd");
    assert_eq!(&derived.to_sec1_compressed()[1..], unhex(RFC6979_UX).as_slice());
}

#[test]
fn a_public_key_round_trips_through_both_encodings() {
    let key = rfc6979_public();
    let compressed = P256VerifyingKey::from_sec1(&key.to_sec1_compressed()).expect("compressed form parses");
    assert_eq!(compressed.to_sec1_uncompressed(), key.to_sec1_uncompressed());
    assert!(compressed.verify_der(b"sample", &rfc6979_der()));
    assert_eq!(format!("{key:?}"), "P256VerifyingKey(<public>)");
}

#[test]
fn a_signature_made_here_verifies_under_both_key_sources() {
    let signer = P256SigningKey::from_scalar(&unhex32(RFC6979_X)).expect("in range");
    let signature = signer.sign_der(b"message").expect("signs");
    assert!(P256DerSignature::from_der(signature.as_bytes()).is_some(), "the output is strict DER");
    assert!(signer.verifying_key().verify_der(b"message", signature.as_bytes()));
    assert!(rfc6979_public().verify_der(b"message", signature.as_bytes()));
    assert!(signer.clone().verifying_key().verify_der(b"message", signature.as_bytes()));
}

#[cfg(not(feature = "fips"))]
#[test]
fn the_default_signer_is_rfc_6979_deterministic() {
    let signer = P256SigningKey::from_scalar(&unhex32(RFC6979_X)).expect("in range");
    assert_eq!(signer.sign_der(b"sample").expect("signs").as_bytes(), rfc6979_der().as_slice());
}

// ---------------------------------------------------------------------------
// Negative and boundary-violation cases (13 total)
// ---------------------------------------------------------------------------

/// Negative: a build claiming the wrong backend name is caught immediately.
#[test]
fn backend_mismatch_against_the_compiled_feature_is_rejected() {
    assert_eq!(BACKEND, if cfg!(feature = "fips") { "aws-lc-fips" } else { "rustcrypto" });
}

/// Negative: a FIPS build whose module self-test did not activate, or a default build claiming
/// FIPS, fails.
#[test]
fn fips_mode_report_disagreeing_with_the_compiled_feature_is_rejected() {
    assert_eq!(fips_mode_active(), cfg!(feature = "fips"));
}

/// Negative: SHA-256 distinguishes an empty state and any single-bit input mutation.
#[test]
fn sha256_distinguishes_empty_state_and_single_bit_mutations() {
    let baseline = sha256(b"abc");
    assert_ne!(Sha256::new().finalize(), baseline);
    assert_ne!(sha256(b"abd"), baseline);
}

/// Negative: HMAC-SHA256 changes on any key or message mutation.
#[test]
fn hmac_sha256_distinguishes_mutated_keys_and_messages() {
    let baseline = hmac_sha256(b"key", b"chunk-one|chunk-two");
    assert_ne!(hmac_sha256(b"kez", b"chunk-one|chunk-two"), baseline, "the key is bound");
    assert_ne!(hmac_sha256(b"key", b"chunk-one|chunk-twp"), baseline, "the data is bound");
}

/// Negative: HMAC-SHA1 changes on any key or message mutation.
#[test]
fn hmac_sha1_distinguishes_mutated_keys_and_messages() {
    let baseline = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
    assert_ne!(hmac_sha1(b"Jeff", b"what do ya want for nothing?"), baseline);
    assert_ne!(hmac_sha1(b"Jefe", b"what do ya want for nothing!"), baseline);
}

/// Negative: ECDSA verification rejects another message or an empty message.
#[test]
fn verification_refuses_mutated_or_empty_messages() {
    let key = rfc6979_public();
    let der = rfc6979_der();
    assert!(!key.verify_der(b"samplf", &der));
    assert!(!key.verify_der(b"", &der));
    let signer = P256SigningKey::from_scalar(&unhex32(RFC6979_X)).expect("in range");
    let signature = signer.sign_der(b"message").expect("signs");
    assert!(!signer.verifying_key().verify_der(b"messagf", signature.as_bytes()));
}

/// Negative: ECDSA verification rejects a signature made under a different key or with flipped DER
/// bits.
#[test]
fn verification_refuses_another_key_and_flipped_der_bits() {
    let key = rfc6979_public();
    let der = rfc6979_der();
    let other = P256SigningKey::from_scalar(&[0x11; 32]).expect("in range").verifying_key();
    assert!(!other.verify_der(b"sample", &der));
    for at in [6, 30, 40, 69] {
        let mut flipped = der.clone();
        flipped[at] ^= 0x01;
        assert!(!key.verify_der(b"sample", &flipped), "bit flip at {at}");
    }
}

/// Negative: ECDSA verification rejects trailing bytes, BER long-form lengths, raw `r||s`,
/// truncation, and empty input.
#[test]
fn verification_refuses_malformed_der() {
    let key = rfc6979_public();
    let der = rfc6979_der();
    let mut trailing = der.clone();
    trailing.push(0x00);
    let mut long_form = vec![0x30, 0x81, 0x46];
    long_form.extend_from_slice(&der[2..]);
    let mut raw = unhex(RFC6979_R);
    raw.extend(unhex(RFC6979_S));
    for (label, bytes) in [
        ("trailing byte", trailing.as_slice()),
        ("long-form length", long_form.as_slice()),
        ("raw r||s", raw.as_slice()),
        ("truncated", &der[..der.len() - 1]),
        ("empty", &[][..]),
    ] {
        assert!(!key.verify_der(b"sample", bytes), "{label} verifies");
    }
}

/// Negative: `P256DerSignature` refuses trailing bytes, BER lengths, and non-minimal integers even
/// when the byte length stays inside `P256_MIN_DER_LEN..=P256_MAX_DER_LEN`.
#[test]
fn der_grammar_refuses_non_canonical_lengths_and_padding() {
    // Canonical 8-byte `(r = 1, s = 1)` control so every 9-byte mutation below stays well inside
    // `8..=72` and cannot be rejected merely by the outer length bound.
    let compact = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    assert!(P256DerSignature::from_der(&compact).is_some(), "canonical 8-byte control");

    let trailing = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00];
    let long_form = [0x30u8, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    let padded_r = [0x30u8, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01];
    let oversized = [0x30u8; P256_MAX_DER_LEN + 1];
    for (label, bytes) in [
        ("trailing byte", &trailing[..]),
        ("long-form length", &long_form[..]),
        ("non-minimal integer", &padded_r[..]),
        ("too short", &compact[..P256_MIN_DER_LEN - 1]),
        ("too long", &oversized[..]),
    ] {
        assert!(P256DerSignature::from_der(bytes).is_none(), "{label} parses");
    }
}

/// Negative: `P256DerSignature` refuses `r` or `s` equal to `0` or the curve order `n`.
#[test]
fn der_grammar_refuses_zero_and_group_order_scalars() {
    let mut zero_s = vec![0x30, 0x26, 0x02, 0x21, 0x00];
    zero_s.extend(unhex(RFC6979_R));
    zero_s.extend([0x02, 0x01, 0x00]);
    let mut s_is_n = vec![0x30, 0x46, 0x02, 0x21, 0x00];
    s_is_n.extend(unhex(RFC6979_R));
    s_is_n.extend([0x02, 0x21, 0x00]);
    s_is_n.extend(unhex(P256_N));
    assert!(P256DerSignature::from_der(&zero_s).is_none(), "s = 0 parses");
    assert!(P256DerSignature::from_der(&s_is_n).is_none(), "s = n parses");
}

/// Negative: private scalars `0`, `n`, `n + 1`, and `2^256 - 1` are refused, while `n - 1` marks
/// the exact upper boundary.
#[test]
fn scalars_outside_one_to_n_minus_one_are_refused() {
    let mut n_minus_one = unhex32(P256_N);
    n_minus_one[31] -= 1;
    let mut n_plus_one = unhex32(P256_N);
    n_plus_one[31] += 1;
    assert!(P256SigningKey::from_scalar(&n_minus_one).is_some(), "n - 1 is in range");
    assert!(P256SigningKey::from_scalar(&[0u8; 32]).is_none(), "zero");
    assert!(P256SigningKey::from_scalar(&unhex32(P256_N)).is_none(), "n");
    assert!(P256SigningKey::from_scalar(&n_plus_one).is_none(), "n + 1");
    assert!(P256SigningKey::from_scalar(&[0xff; 32]).is_none(), "2^256 - 1");
}

/// Negative: off-curve points, invalid SEC1 tags, and `x >= p` coordinates are refused.
#[test]
fn off_curve_and_invalid_tag_public_keys_are_refused() {
    let key = rfc6979_public();
    let mut off_curve = key.to_sec1_uncompressed();
    off_curve[64] ^= 0x01;
    let mut bad_tag = key.to_sec1_compressed();
    bad_tag[0] = 0x05;
    let mut x_not_on_curve = [0xffu8; P256_COMPRESSED_LEN];
    x_not_on_curve[0] = 0x02;
    for (label, bytes) in [
        ("off curve", off_curve.as_slice()),
        ("bad tag", bad_tag.as_slice()),
        ("x >= p", x_not_on_curve.as_slice()),
    ] {
        assert!(P256VerifyingKey::from_sec1(bytes).is_none(), "{label} parses");
    }
}

/// Negative: point at infinity, truncated, x-only, and empty SEC1 inputs are refused.
#[test]
fn truncated_infinity_and_empty_public_keys_are_refused() {
    let uncompressed = rfc6979_public().to_sec1_uncompressed();
    for (label, bytes) in [
        ("infinity", &[0x00][..]),
        ("truncated", &uncompressed[..64]),
        ("x only", &uncompressed[1..33]),
        ("empty", &[][..]),
    ] {
        assert!(P256VerifyingKey::from_sec1(bytes).is_none(), "{label} parses");
    }
}
