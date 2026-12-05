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

//! The one place the request-authentication cryptography is implemented (ADR-0057).
//!
//! Responsible for: SHA-256 (one-shot and incremental), HMAC-SHA256 (one-shot and incremental),
//! HMAC-SHA1 (SigV2's only primitive), and NIST P-256 ECDSA (public-key derivation from a scalar,
//! signing, verification) for SigV4a. Each primitive is one function or one type here, and the
//! `fips` Cargo feature selects its implementation in exactly one `backend` module below: the
//! RustCrypto crates by default, AWS-LC's FIPS module (`aws-lc-rs` with `fips`) when the feature is
//! on. Also the strict ASN.1 DER grammar of a P-256 signature ([`P256DerSignature`]), which is
//! encoding, not cryptography, and is therefore the same code in both builds.
//! NOT responsible for: deciding what is hashed, MACed or signed — canonical requests, the four-step
//! SigV4 derivation, the SigV4a KDF and the chunk chains stay with their protocols in
//! `rustfs-gateway-sig` and `ingest`; constant-time comparison (`subtle`, at the callers); or the
//! keyless `x-amz-checksum-*` integrity algorithms in `rustfs-gateway-types`.
//! Upstream: `sha2`, `hmac`, `sha1`, `p256` by default; `aws-lc-rs` under `fips`.
//! Downstream: `ingest::signer`, `ingest::signer_ecdsa`, `rustfs-gateway-sig` and `rustfs-gateway`.
//!
//! # Why one module, and why here
//!
//! A FIPS build is only as good as the one call site that forgot to switch. Seven files in three
//! crates used to name `sha2`, `hmac`, `sha1` or `p256` directly; a `cfg(feature = "fips")` at each
//! of them is seven chances to miss one, and a miss is silent — the request still authenticates,
//! with an unvalidated implementation. With every caller going through this module the backend
//! is chosen once, and a test can ask which one was compiled in ([`BACKEND`]).
//!
//! It lives in `rustfs-gateway-http` because that is the lowest crate every user already depends
//! on: `ingest` is here, `rustfs-gateway-sig` depends on this crate, and `rustfs-gateway` depends
//! on both. No dependency edge is added.
//!
//! # What does not change between the builds
//!
//! Every function returns the same bytes for the same input in both builds, except
//! [`P256SigningKey::sign_der`]: ECDSA signatures are randomised under AWS-LC and RFC 6979
//! deterministic under RustCrypto. Both verify under either backend, which is the only property a
//! verifier may rely on. Verification accepts a high-S signature in both builds, because compliant
//! AWS signers emit them (ADR-0055).

use core::fmt;

/// Width of a SHA-256 digest and of an HMAC-SHA256 tag.
pub const SHA256_LEN: usize = 32;

/// Width of an HMAC-SHA1 tag.
pub const HMAC_SHA1_LEN: usize = 20;

/// Width of a SEC1 compressed P-256 point.
pub const P256_COMPRESSED_LEN: usize = 33;

/// Width of a SEC1 uncompressed P-256 point.
pub const P256_UNCOMPRESSED_LEN: usize = 65;

/// Longest strict ASN.1 DER encoding of a P-256 ECDSA signature.
pub const P256_MAX_DER_LEN: usize = 72;

/// Shortest strict ASN.1 DER encoding of a P-256 ECDSA signature.
pub const P256_MIN_DER_LEN: usize = 8;

/// Which implementation this build compiled in: `"rustcrypto"` by default, `"aws-lc-fips"` under
/// the `fips` feature.
pub const BACKEND: &str = backend::NAME;

/// Whether the compiled backend is AWS-LC **and** its FIPS module reports itself operational.
///
/// Always `false` in a default build. Under `fips` this is AWS-LC's own power-on self-test verdict,
/// not a restatement of the feature flag.
#[must_use]
pub fn fips_mode_active() -> bool {
    backend::fips_mode_active()
}

/// SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    backend::sha256(data)
}

/// An incremental SHA-256.
///
/// `Debug` prints no state: a running payload hash is not secret, but it is not useful in a log
/// either.
#[derive(Clone)]
pub struct Sha256(backend::Sha256);

impl Sha256 {
    /// An empty hash state.
    #[must_use]
    pub fn new() -> Self {
        Self(backend::Sha256::new())
    }

    /// Feeds `data` into the hash.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The digest of everything fed so far.
    #[must_use]
    pub fn finalize(self) -> [u8; SHA256_LEN] {
        self.0.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256(..)")
    }
}

/// HMAC-SHA256 of `data` under `key`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; SHA256_LEN] {
    let mut mac = HmacSha256::new(key);
    mac.update(data);
    mac.finalize()
}

/// An incremental HMAC-SHA256.
///
/// No `Clone`, no `Debug`, no `PartialEq`: the state is key-equivalent.
pub struct HmacSha256(backend::HmacSha256);

impl HmacSha256 {
    /// A MAC keyed with `key`. HMAC accepts a key of any length.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        Self(backend::HmacSha256::new(key))
    }

    /// Feeds `data` into the MAC.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The tag over everything fed so far.
    #[must_use]
    pub fn finalize(self) -> [u8; SHA256_LEN] {
        self.0.finalize()
    }
}

/// HMAC-SHA1 of `data` under `key`: SigV2's signature, and nothing else.
///
/// HMAC-SHA1 remains an approved keyed-hash construction; AWS-LC exposes it under the name
/// `HMAC_SHA1_FOR_LEGACY_USE_ONLY`, which is what SigV2 is.
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA1_LEN] {
    backend::hmac_sha1(key, data)
}

/// A P-256 public key that verifies ECDSA-SHA256 signatures.
///
/// Holds only the public point. `Copy`, because a public key is not worth an allocation per chunk
/// chain, and `Debug` prints no coordinates.
#[derive(Clone, Copy)]
pub struct P256VerifyingKey(backend::P256Public);

impl P256VerifyingKey {
    /// Adopts a SEC1-encoded point, compressed (33 bytes) or uncompressed (65 bytes).
    ///
    /// `None` for any other length, an invalid SEC1 tag, a point not on the curve, or the point at
    /// infinity.
    #[must_use]
    pub fn from_sec1(bytes: &[u8]) -> Option<Self> {
        let valid_sec1_tag = match bytes.first().copied() {
            Some(0x02 | 0x03) => bytes.len() == P256_COMPRESSED_LEN,
            Some(0x04) => bytes.len() == P256_UNCOMPRESSED_LEN,
            _ => false,
        };
        if !valid_sec1_tag {
            return None;
        }
        backend::P256Public::from_sec1(bytes).map(Self)
    }

    /// The SEC1 compressed encoding.
    #[must_use]
    pub fn to_sec1_compressed(self) -> [u8; P256_COMPRESSED_LEN] {
        self.0.to_sec1_compressed()
    }

    /// The SEC1 uncompressed encoding.
    #[must_use]
    pub fn to_sec1_uncompressed(self) -> [u8; P256_UNCOMPRESSED_LEN] {
        self.0.to_sec1_uncompressed()
    }

    /// Whether `der` is a valid ECDSA-SHA256 signature over `message` under this key.
    ///
    /// `der` must be strict ASN.1 DER. A high-S signature (`s > n/2`) verifies, as AWS signers emit
    /// them.
    #[must_use]
    pub fn verify_der(&self, message: &[u8], der: &[u8]) -> bool {
        self.0.verify_der(message, der)
    }
}

impl fmt::Debug for P256VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("P256VerifyingKey(<public>)")
    }
}

/// A P-256 private key that produces ECDSA-SHA256 signatures.
///
/// Client-side only: the gateway never signs, it derives a scalar to obtain the public key and
/// drops this value. No `Debug`, no `PartialEq`, and no accessor for the scalar.
#[derive(Clone)]
pub struct P256SigningKey(backend::P256Secret);

impl P256SigningKey {
    /// Adopts a big-endian private scalar.
    ///
    /// `None` unless `1 <= scalar <= n - 1`.
    #[must_use]
    pub fn from_scalar(scalar: &[u8; 32]) -> Option<Self> {
        backend::P256Secret::from_scalar(scalar).map(Self)
    }

    /// The public key `scalar * G`.
    #[must_use]
    pub fn verifying_key(&self) -> P256VerifyingKey {
        P256VerifyingKey(self.0.verifying_key())
    }

    /// An ECDSA-SHA256 signature over `message`, in strict ASN.1 DER.
    ///
    /// `None` only if the backend fails internally.
    #[must_use]
    pub fn sign_der(&self, message: &[u8]) -> Option<P256DerSignature> {
        self.0.sign_der(message)
    }
}

/// A strict ASN.1 DER P-256 ECDSA signature, stack-resident.
///
/// No `Debug`, no `PartialEq`: a signature is compared only by verifying it.
#[derive(Clone, Copy)]
pub struct P256DerSignature {
    der: [u8; P256_MAX_DER_LEN],
    len: u8,
}

impl P256DerSignature {
    /// Validates `bytes` as a strict, canonical DER `ECDSA-Sig-Value` with `r` and `s` in
    /// `[1, n - 1]`.
    ///
    /// `None` for BER length forms, trailing bytes, a non-minimal integer, an out-of-range scalar, or
    /// a length outside `8..=72`.
    #[must_use]
    pub fn from_der(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < P256_MIN_DER_LEN || bytes.len() > P256_MAX_DER_LEN {
            return None;
        }
        let parsed = p256::ecdsa::Signature::from_der(bytes).ok()?;
        // Re-encoding must reproduce the presented length, so a non-canonical length form or a
        // trailing byte is refused here rather than accepted with a second spelling.
        if parsed.to_der().as_bytes().len() != bytes.len() {
            return None;
        }
        Self::copy_of(bytes)
    }

    /// The DER bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.der.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The low-S twin of this signature, in DER: `(r, s)` if `s <= n/2`, else `(r, n - s)`.
    ///
    /// Both spellings verify; the low-S one is the canonical form a replay fingerprint is taken
    /// over, so the two cannot be replayed as distinct requests.
    #[must_use]
    pub fn to_low_s(self) -> Self {
        let Ok(parsed) = p256::ecdsa::Signature::from_der(self.as_bytes()) else {
            return self;
        };
        Self::copy_of(parsed.normalize_s().to_der().as_bytes()).unwrap_or(self)
    }

    fn copy_of(bytes: &[u8]) -> Option<Self> {
        let mut der = [0u8; P256_MAX_DER_LEN];
        der.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(Self {
            der,
            len: u8::try_from(bytes.len()).ok()?,
        })
    }
}

/// The RustCrypto backend: the default build, unchanged from before ADR-0057.
#[cfg(not(feature = "fips"))]
mod backend {
    use hmac::{Hmac, KeyInit as _, Mac as _};
    use p256::ecdsa::signature::{Signer as _, Verifier as _};
    use sha2::Digest as _;

    use super::{HMAC_SHA1_LEN, P256_COMPRESSED_LEN, P256_UNCOMPRESSED_LEN, P256DerSignature, SHA256_LEN};

    pub(super) const NAME: &str = "rustcrypto";

    pub(super) fn fips_mode_active() -> bool {
        false
    }

    pub(super) fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
        sha2::Sha256::digest(data).into()
    }

    #[derive(Clone)]
    pub(super) struct Sha256(sha2::Sha256);

    impl Sha256 {
        pub(super) fn new() -> Self {
            Self(sha2::Sha256::new())
        }

        pub(super) fn update(&mut self, data: &[u8]) {
            sha2::Digest::update(&mut self.0, data);
        }

        pub(super) fn finalize(self) -> [u8; SHA256_LEN] {
            self.0.finalize().into()
        }
    }

    pub(super) struct HmacSha256(Hmac<sha2::Sha256>);

    impl HmacSha256 {
        pub(super) fn new(key: &[u8]) -> Self {
            #[allow(clippy::expect_used)] // HMAC accepts a key of any length, so this construction cannot fail.
            let mac = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
            Self(mac)
        }

        pub(super) fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub(super) fn finalize(self) -> [u8; SHA256_LEN] {
            self.0.finalize().into_bytes().into()
        }
    }

    pub(super) fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA1_LEN] {
        #[allow(clippy::expect_used)] // HMAC accepts a key of any length, so this construction cannot fail.
        let mut mac = Hmac::<sha1::Sha1>::new_from_slice(key).expect("HMAC-SHA1 accepts any key length");
        mac.update(data);
        mac.finalize().into_bytes().into()
    }

    #[derive(Clone, Copy)]
    pub(super) struct P256Public(p256::ecdsa::VerifyingKey);

    impl P256Public {
        pub(super) fn from_sec1(bytes: &[u8]) -> Option<Self> {
            if bytes.len() != P256_COMPRESSED_LEN && bytes.len() != P256_UNCOMPRESSED_LEN {
                return None;
            }
            p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).ok().map(Self)
        }

        pub(super) fn to_sec1_compressed(self) -> [u8; P256_COMPRESSED_LEN] {
            let mut out = [0u8; P256_COMPRESSED_LEN];
            out.copy_from_slice(self.0.to_sec1_point(true).as_bytes());
            out
        }

        pub(super) fn to_sec1_uncompressed(self) -> [u8; P256_UNCOMPRESSED_LEN] {
            let mut out = [0u8; P256_UNCOMPRESSED_LEN];
            out.copy_from_slice(self.0.to_sec1_point(false).as_bytes());
            out
        }

        pub(super) fn verify_der(&self, message: &[u8], der: &[u8]) -> bool {
            let Ok(parsed) = p256::ecdsa::Signature::from_der(der) else {
                return false;
            };
            // `p256` refuses a high-S signature; AWS signers emit them, so normalise first.
            self.0.verify(message, &parsed.normalize_s()).is_ok()
        }
    }

    #[derive(Clone)]
    pub(super) struct P256Secret(p256::ecdsa::SigningKey);

    impl P256Secret {
        pub(super) fn from_scalar(scalar: &[u8; 32]) -> Option<Self> {
            p256::ecdsa::SigningKey::from_bytes(scalar.into()).ok().map(Self)
        }

        pub(super) fn verifying_key(&self) -> P256Public {
            P256Public(*self.0.verifying_key())
        }

        pub(super) fn sign_der(&self, message: &[u8]) -> Option<P256DerSignature> {
            let signature: p256::ecdsa::Signature = self.0.sign(message);
            P256DerSignature::copy_of(signature.to_der().as_bytes())
        }
    }
}

/// The AWS-LC FIPS backend (ADR-0057): every primitive is computed inside the AWS-LC FIPS module.
#[cfg(feature = "fips")]
mod backend {
    use std::sync::Arc;

    use aws_lc_rs::encoding::AsDer as _;
    use aws_lc_rs::signature::{self, KeyPair as _};
    use aws_lc_rs::{digest, hmac, rand};
    use zeroize::Zeroizing;

    use super::{HMAC_SHA1_LEN, P256_COMPRESSED_LEN, P256_UNCOMPRESSED_LEN, P256DerSignature, SHA256_LEN};

    pub(super) const NAME: &str = "aws-lc-fips";

    /// RFC 5915 `ECPrivateKey` for P-256 without the optional public key, up to the scalar.
    const RFC5915_P256_PREFIX: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];

    /// RFC 5915 `[0] parameters`: the `prime256v1` OID.
    const RFC5915_P256_SUFFIX: [u8; 12] = [0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

    const RFC5915_P256_LEN: usize = RFC5915_P256_PREFIX.len() + 32 + RFC5915_P256_SUFFIX.len();

    pub(super) fn fips_mode_active() -> bool {
        aws_lc_rs::try_fips_mode().is_ok()
    }

    /// Copies a fixed-width output. Every caller passes the output of an algorithm whose width is
    /// the array's, so the zero-filled fallback is unreachable rather than silently short.
    fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        if let Some(head) = bytes.get(..N) {
            out.copy_from_slice(head);
        }
        out
    }

    pub(super) fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
        fixed(digest::digest(&digest::SHA256, data).as_ref())
    }

    #[derive(Clone)]
    pub(super) struct Sha256(digest::Context);

    impl Sha256 {
        pub(super) fn new() -> Self {
            Self(digest::Context::new(&digest::SHA256))
        }

        pub(super) fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub(super) fn finalize(self) -> [u8; SHA256_LEN] {
            fixed(self.0.finish().as_ref())
        }
    }

    pub(super) struct HmacSha256(hmac::Context);

    impl HmacSha256 {
        pub(super) fn new(key: &[u8]) -> Self {
            Self(hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, key)))
        }

        pub(super) fn update(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        pub(super) fn finalize(self) -> [u8; SHA256_LEN] {
            fixed(self.0.sign().as_ref())
        }
    }

    pub(super) fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA1_LEN] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        fixed(hmac::sign(&key, data).as_ref())
    }

    /// The public point, uncompressed. Kept as bytes so the key stays `Copy`; AWS-LC validated the
    /// point when it was adopted and parses it again for each verification.
    #[derive(Clone, Copy)]
    pub(super) struct P256Public([u8; P256_UNCOMPRESSED_LEN]);

    impl P256Public {
        pub(super) fn from_sec1(bytes: &[u8]) -> Option<Self> {
            if bytes.len() != P256_COMPRESSED_LEN && bytes.len() != P256_UNCOMPRESSED_LEN {
                return None;
            }
            let parsed = signature::ParsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, bytes).ok()?;
            // SubjectPublicKeyInfo for P-256 ends in the uncompressed point.
            let spki = parsed.as_der().ok()?;
            let spki = spki.as_ref();
            let start = spki.len().checked_sub(P256_UNCOMPRESSED_LEN)?;
            Some(Self(fixed(spki.get(start..)?)))
        }

        pub(super) fn to_sec1_compressed(self) -> [u8; P256_COMPRESSED_LEN] {
            let mut out = [0u8; P256_COMPRESSED_LEN];
            let y_is_odd = self.0.last().is_some_and(|byte| byte & 1 == 1);
            if let (Some((tag, x_out)), Some(x)) = (out.split_first_mut(), self.0.get(1..P256_COMPRESSED_LEN)) {
                *tag = if y_is_odd { 0x03 } else { 0x02 };
                x_out.copy_from_slice(x);
            }
            out
        }

        pub(super) fn to_sec1_uncompressed(self) -> [u8; P256_UNCOMPRESSED_LEN] {
            self.0
        }

        pub(super) fn verify_der(&self, message: &[u8], der: &[u8]) -> bool {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, &self.0)
                .verify(message, der)
                .is_ok()
        }
    }

    /// `Arc` because `EcdsaKeyPair` is not `Clone` and a client signer hands its key to each chunk
    /// signer it creates; the key is never copied out of AWS-LC.
    #[derive(Clone)]
    pub(super) struct P256Secret(Arc<signature::EcdsaKeyPair>);

    impl P256Secret {
        pub(super) fn from_scalar(scalar: &[u8; 32]) -> Option<Self> {
            let mut der = Zeroizing::new([0u8; RFC5915_P256_LEN]);
            let (prefix, rest) = der.split_at_mut(RFC5915_P256_PREFIX.len());
            let (key, suffix) = rest.split_at_mut(32);
            prefix.copy_from_slice(&RFC5915_P256_PREFIX);
            key.copy_from_slice(scalar);
            suffix.copy_from_slice(&RFC5915_P256_SUFFIX);
            // AWS-LC computes the public point from the scalar and, in FIPS mode, runs its pairwise
            // consistency test before returning the pair. A zero or out-of-range scalar is refused.
            signature::EcdsaKeyPair::from_private_key_der(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der.as_slice())
                .ok()
                .map(|pair| Self(Arc::new(pair)))
        }

        pub(super) fn verifying_key(&self) -> P256Public {
            P256Public(fixed(self.0.public_key().as_ref()))
        }

        pub(super) fn sign_der(&self, message: &[u8]) -> Option<P256DerSignature> {
            let signature = self.0.sign(&rand::SystemRandom::new(), message).ok()?;
            P256DerSignature::copy_of(signature.as_ref())
        }
    }
}

#[cfg(test)]
#[path = "crypto_tests.rs"]
mod tests;
