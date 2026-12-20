// SPDX-License-Identifier: GPL-2.0-only
//! Kernel-side cryptographic primitives.
//!
//! Keeps only the minimal set required for the handshake: HMAC-SHA256 tag verification,
//! HKDF-SHA256 derivation, and constant-time comparison. Memory-hard KDF (Argon2id) runs at
//! install time in `crypto-host`; the kernel side never touches the master key.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Tag length (SHA-256 output).
pub const TAG_LEN: usize = 32;

/// Cryptographic primitive error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Invalid HMAC key length (`hmac` only rejects extreme cases beyond empty keys).
    BadKey,
    /// HKDF output length exceeds the `255 * 32` byte limit.
    HkdfTooLong,
}

/// Compute `HMAC-SHA256(key, parts[0] || parts[1] || ...)`.
///
/// Accepts segmented slices to avoid allocating a concatenated buffer in a `no_std` environment.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CryptoError::BadKey)?;
    for part in parts {
        mac.update(part);
    }
    let out = mac.finalize().into_bytes();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&out);
    Ok(tag)
}

/// Constant-time comparison: check lengths first (length is non-secret), then compare byte-by-byte.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Verify an HMAC tag in constant time.
pub fn verify_tag(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    match hmac_sha256(key, parts) {
        Ok(expected) => ct_eq(&expected, tag),
        Err(_) => false,
    }
}

/// HKDF-SHA256 derivation. An empty `salt` means all-zero salt (RFC 5869 semantics).
pub fn hkdf_sha256(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand(info, out).map_err(|_| CryptoError::HkdfTooLong)
}

/// Derive a fixed-length 32-byte key material block.
///
/// On error, partial output is zeroized before returning; on success, the caller is responsible
/// for calling `zeroize` once done (uniformly via [`zeroize::Zeroize`] on the kernel side).
pub fn derive_32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<[u8; TAG_LEN], CryptoError> {
    let mut out = [0u8; TAG_LEN];
    if let Err(e) = hkdf_sha256(salt, ikm, info, &mut out) {
        out.zeroize();
        return Err(e);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 Test Case 2.
    #[test]
    fn hmac_rfc4231_case2() {
        let tag = hmac_sha256(b"Jefe", &[b"what do ya want for nothing?"]).unwrap();
        let expect = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        assert_eq!(tag, expect);
    }

    /// RFC 5869 Test Case 1.
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm = [0u8; 42];
        hkdf_sha256(&salt, &ikm, &info, &mut okm).unwrap();
        let expect = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        assert_eq!(&okm[..], &expect[..]);
    }

    #[test]
    fn tag_verification_is_strict() {
        let key = [7u8; 32];
        let msg = b"challenge-nonce";
        let tag = hmac_sha256(&key, &[msg]).unwrap();
        assert!(verify_tag(&key, &[msg], &tag));
        assert!(!verify_tag(&key, &[b"challenge-nonc3"], &tag));
        let mut bad = tag;
        bad[31] ^= 1;
        assert!(!verify_tag(&key, &[msg], &bad));
        assert!(!verify_tag(&key, &[msg], &tag[..31]));
    }

    #[test]
    fn ct_eq_matches_semantics() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn derive_is_deterministic_and_salt_separated() {
        let a = derive_32(b"salt-a", b"master", b"verify").unwrap();
        let b = derive_32(b"salt-a", b"master", b"verify").unwrap();
        let c = derive_32(b"salt-b", b"master", b"verify").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    /// RFC 5869: an empty salt is equivalent to `HashLen` zero bytes.
    #[test]
    fn empty_salt_equals_hashlen_zeros() {
        let mut a = [0u8; TAG_LEN];
        let mut b = [0u8; TAG_LEN];
        hkdf_sha256(&[], b"ikm", b"info", &mut a).unwrap();
        hkdf_sha256(&[0u8; 32], b"ikm", b"info", &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn rejects_oversized_hkdf_output() {
        let mut big = [0u8; 255 * 32 + 1];
        assert_eq!(
            hkdf_sha256(b"salt", b"ikm", b"info", &mut big),
            Err(CryptoError::HkdfTooLong)
        );
        assert_eq!(derive_32(b"salt", b"ikm", b"info").unwrap().len(), TAG_LEN);
    }
}
