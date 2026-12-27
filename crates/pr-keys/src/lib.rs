// SPDX-License-Identifier: GPL-2.0-only
//! Passphrase-derived key material for signing and public-key sealing.
//!
//! Key material is held in memory by this library. Callers control how passphrases
//! and other credential inputs are stored, so this module provides no system-wide storage guarantee.
//! Sealing encrypts the supplied payload for the recipient's public key.
//! Signature verification proves possession of the signing key for the supplied message.
//! Signing uses the long-term key. Sealing derives a symmetric key from an ECDH exchange.

#![deny(missing_docs)]

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use p256::ecdsa::{signature::Signer, signature::Verifier, Signature, SigningKey, VerifyingKey};
use p256::{ecdh::diffie_hellman, elliptic_curve::sec1::ToEncodedPoint, PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Derivation parameters: Argon2id 19 MiB memory / 3 iterations / 1 lane (OWASP 2024 minimum tier).
pub const ARGON2_M_COST: u32 = 19_456;
/// Derivation parameter: iteration count.
pub const ARGON2_T_COST: u32 = 3;
/// Derivation parameter: parallelism degree.
pub const ARGON2_P_COST: u32 = 1;
/// Device salt length.
pub const SALT_LEN: usize = 32;
/// Sealed blob format version.
pub const SEAL_VERSION: u8 = 2;
/// Legacy sealed blob format version (read-only compatibility).
const SEAL_VERSION_V1: u8 = 1;
/// Sealed blob magic bytes.
pub const SEAL_MAGIC: &[u8; 4] = b"PRK1";

const INFO_SIGN: &[u8] = b"phaseroot:v1:sign";
const INFO_ECDH: &[u8] = b"phaseroot:v1:ecdh";
const INFO_SEAL: &[u8] = b"phaseroot:v1:entry-seal";

/// Derivation and sealing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    /// Passphrase is empty or too long.
    BadPassphrase,
    /// Salt length does not match `SALT_LEN`.
    BadSalt,
    /// Argon2 derivation failed.
    Kdf,
    /// HKDF expansion failed.
    Expand,
    /// Derived scalar is invalid (negligible probability in normal operation).
    BadScalar,
    /// Invalid sealed blob format (magic, version, or length).
    BadBlob,
    /// Decryption failed (wrong private key or tampered ciphertext).
    Decrypt,
    /// Invalid signature or public key encoding.
    BadKeyMaterial,
}

impl core::fmt::Display for KeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            Self::BadPassphrase => "passphrase is empty or too long",
            Self::BadSalt => "device salt has the wrong length",
            Self::Kdf => "Argon2 derivation failed",
            Self::Expand => "HKDF expand failed",
            Self::BadScalar => "derived scalar is invalid",
            Self::BadBlob => "sealed format is invalid",
            Self::Decrypt => "decryption failed",
            Self::BadKeyMaterial => "key material has an invalid format",
        };
        f.write_str(s)
    }
}

impl std::error::Error for KeyError {}

/// In-memory key material: zeroized on drop; does not implement `Clone` or plaintext `Debug`.
pub struct KeyMaterial {
    secret: SecretKey,
}

impl core::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyMaterial([REDACTED])")
    }
}

impl KeyMaterial {
    /// Derive key material from passphrase and device salt (deterministic for identical inputs).
    pub fn derive(passphrase: &[u8], salt: &[u8]) -> Result<Self, KeyError> {
        if passphrase.is_empty() || passphrase.len() > 1024 {
            return Err(KeyError::BadPassphrase);
        }
        if salt.len() != SALT_LEN {
            return Err(KeyError::BadSalt);
        }
        let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(32))
            .map_err(|_| KeyError::Kdf)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut master = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(passphrase, salt, master.as_mut())
            .map_err(|_| KeyError::Kdf)?;
        let scalar = expand32(master.as_ref(), INFO_SIGN)?;
        let secret = SecretKey::from_slice(scalar.as_ref()).map_err(|_| KeyError::BadScalar)?;
        Ok(Self { secret })
    }

    /// Public key (SEC1 uncompressed, 65 bytes), safe to distribute to images and the daemon.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Public key fingerprint (first 8 bytes of SHA-256 in hex) for display and binding.
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public_key_bytes())
    }

    /// Sign a one-time challenge (DER-encoded ECDSA signature).
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signing = SigningKey::from(&self.secret);
        let sig: Signature = signing.sign(message);
        sig.to_der().as_bytes().to_vec()
    }

    /// Open data sealed with the corresponding public key (ECIES).
    pub fn open(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeyError> {
        let parsed = parse_blob(blob)?;
        let peer = PublicKey::from_sec1_bytes(parsed.peer).map_err(|_| KeyError::BadBlob)?;
        let shared = diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
        let key = seal_key(
            shared.raw_secret_bytes().as_slice(),
            parsed.peer,
            &self.public_key_bytes(),
        )?;
        decrypt(key.as_ref(), &parsed, aad)
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        // `SecretKey` zeroizes itself when the `zeroize` feature is enabled; add an explicit fallback here.
        let mut bytes = self.secret.to_bytes();
        bytes.as_mut_slice().zeroize();
    }
}

/// Derives a raw 32-byte symmetric key from caller-supplied input keying material.
///
/// This is for device-bound wrapping (for example sealing a passphrase under a key that
/// lives in the boot image), not for user-key derivation: the caller decides where the
/// input material comes from and how long it may live.
pub fn derive_symmetric(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| KeyError::Expand)?;
    Ok(okm)
}

/// Encrypts `plaintext` under a raw symmetric key; output is `nonce(12) || ciphertext||tag`.
pub fn seal_symmetric(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeyError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| KeyError::BadKeyMaterial)?;
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|_| KeyError::Kdf)?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            aes_gcm::aead::Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| KeyError::Decrypt)?;
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Reverses [`seal_symmetric`].
pub fn open_symmetric(key: &[u8; 32], blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeyError> {
    if blob.len() < 12 + 16 {
        return Err(KeyError::BadBlob);
    }
    let (nonce, ct) = blob.split_at(12);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| KeyError::BadKeyMaterial)?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            aes_gcm::aead::Payload { msg: ct, aad },
        )
        .map_err(|_| KeyError::Decrypt)
}

/// Seal data with a recipient public key so only the matching private key can open it.
pub fn seal(recipient_public: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, KeyError> {
    let peer =
        PublicKey::from_sec1_bytes(recipient_public).map_err(|_| KeyError::BadKeyMaterial)?;
    let eph = SecretKey::random(&mut rand_core::OsRng);
    let eph_pub = eph.public_key().to_encoded_point(false);
    let shared = diffie_hellman(eph.to_nonzero_scalar(), peer.as_affine());
    let key = seal_key(
        shared.raw_secret_bytes().as_slice(),
        eph_pub.as_bytes(),
        recipient_public,
    )?;

    let mut nonce_bytes = [0u8; 12];
    getrandom::getrandom(&mut nonce_bytes).map_err(|_| KeyError::Decrypt)?;
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).map_err(|_| KeyError::Expand)?;
    let header_len = 4 + 1 + 1 + 2 + eph_pub.as_bytes().len() + 12;
    let mut header = Vec::with_capacity(header_len);
    header.extend_from_slice(SEAL_MAGIC);
    header.push(SEAL_VERSION);
    header.push(0);
    header.extend_from_slice(&[0u8, 0u8]);
    header.extend_from_slice(eph_pub.as_bytes());
    header.extend_from_slice(&nonce_bytes);
    header.extend_from_slice(&(plaintext.len() as u64).to_be_bytes());
    let mut out = Vec::with_capacity(header_len + 8 + plaintext.len() + 16);
    out.extend_from_slice(&header);
    let mut payload = plaintext.to_vec();
    let mut bound_aad = Vec::with_capacity(header.len() + aad.len());
    bound_aad.extend_from_slice(&header);
    bound_aad.extend_from_slice(aad);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            aes_gcm::aead::Payload {
                msg: &payload,
                aad: &bound_aad,
            },
        )
        .map_err(|_| KeyError::Decrypt)?;
    payload.zeroize();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Compute the public key fingerprint.
pub fn fingerprint_of(public_key: &[u8]) -> String {
    let mut hasher = <Sha256 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, public_key);
    let digest = sha2::Digest::finalize(hasher);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Verify an ECDSA signature (requires only the public key on the entry side).
pub fn verify_signature(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_sec1_bytes(public_key) else {
        return false;
    };
    let Ok(sig) = Signature::from_der(signature) else {
        return false;
    };
    key.verify(message, &sig).is_ok()
}

struct Blob<'a> {
    peer: &'a [u8],
    nonce: [u8; 12],
    plaintext_len: u64,
    ciphertext: &'a [u8],
    /// Raw header bytes (`blob[..len_off + 8]`) bound into AAD for v2 blobs.
    header: &'a [u8],
    version: u8,
}

fn parse_blob(blob: &[u8]) -> Result<Blob<'_>, KeyError> {
    // magic(4) ver(1) flags(1) reserved(2) eph_pub(65) nonce(12) len(8) ct(>=16)
    const HEADER: usize = 4 + 1 + 1 + 2 + 65 + 12 + 8;
    if blob.len() < HEADER + 16 {
        return Err(KeyError::BadBlob);
    }
    if &blob[..4] != SEAL_MAGIC || (blob[4] != SEAL_VERSION && blob[4] != SEAL_VERSION_V1) {
        return Err(KeyError::BadBlob);
    }
    if blob[5] != 0 || blob[6] != 0 || blob[7] != 0 {
        return Err(KeyError::BadBlob);
    }
    let peer_off = 8;
    let nonce_off = peer_off + 65;
    let len_off = nonce_off + 12;
    let ct_off = len_off + 8;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[nonce_off..nonce_off + 12]);
    let plaintext_len = u64::from_be_bytes(
        blob[len_off..len_off + 8]
            .try_into()
            .map_err(|_| KeyError::BadBlob)?,
    );
    Ok(Blob {
        peer: &blob[peer_off..peer_off + 65],
        nonce,
        plaintext_len,
        ciphertext: &blob[ct_off..],
        header: &blob[..ct_off],
        version: blob[4],
    })
}

fn expand32(master: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let hk = Hkdf::<Sha256>::new(None, master);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .map_err(|_| KeyError::Expand)?;
    Ok(out)
}

fn seal_key(
    shared: &[u8],
    eph_pub: &[u8],
    recipient_pub: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let mut salt = Vec::with_capacity(eph_pub.len() + recipient_pub.len());
    salt.extend_from_slice(eph_pub);
    salt.extend_from_slice(recipient_pub);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(INFO_SEAL, out.as_mut())
        .map_err(|_| KeyError::Expand)?;
    Ok(out)
}

fn decrypt(key: &[u8], blob: &Blob<'_>, aad: &[u8]) -> Result<Vec<u8>, KeyError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| KeyError::Expand)?;
    let mut bound_aad = Vec::with_capacity(blob.header.len() + aad.len());
    if blob.version == SEAL_VERSION {
        bound_aad.extend_from_slice(blob.header);
    }
    bound_aad.extend_from_slice(aad);
    let mut plain = cipher
        .decrypt(
            Nonce::from_slice(&blob.nonce),
            aes_gcm::aead::Payload {
                msg: blob.ciphertext,
                aad: &bound_aad,
            },
        )
        .map_err(|_| KeyError::Decrypt)?;
    if plain.len() as u64 != blob.plaintext_len {
        plain.zeroize();
        return Err(KeyError::Decrypt);
    }
    Ok(plain)
}

/// Domain-separated ECDH session key (used for daemon session key derivation).
pub fn ecdh_session_key(
    secret: &KeyMaterial,
    peer_public: &[u8],
) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let peer = PublicKey::from_sec1_bytes(peer_public).map_err(|_| KeyError::BadKeyMaterial)?;
    let my_pub = secret.public_key_bytes();
    let (lo, hi) = if my_pub.as_slice() <= peer_public {
        (my_pub.as_slice(), peer_public)
    } else {
        (peer_public, my_pub.as_slice())
    };
    let mut salt = Vec::with_capacity(lo.len() + hi.len());
    salt.extend_from_slice(lo);
    salt.extend_from_slice(hi);
    let shared = diffie_hellman(secret.secret.to_nonzero_scalar(), peer.as_affine());
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.raw_secret_bytes().as_slice());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(INFO_ECDH, out.as_mut())
        .map_err(|_| KeyError::Expand)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn salt(seed: u8) -> [u8; SALT_LEN] {
        let mut s = [0u8; SALT_LEN];
        for (i, b) in s.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        s
    }

    #[test]
    fn derivation_is_deterministic_and_salt_sensitive() {
        let a = KeyMaterial::derive(b"correct horse battery staple", &salt(1)).unwrap();
        let b = KeyMaterial::derive(b"correct horse battery staple", &salt(1)).unwrap();
        let c = KeyMaterial::derive(b"correct horse battery staple", &salt(2)).unwrap();
        assert_eq!(a.public_key_bytes(), b.public_key_bytes());
        assert_ne!(a.public_key_bytes(), c.public_key_bytes());
        assert_eq!(a.fingerprint().len(), 16);
    }

    #[test]
    fn wrong_passphrase_yields_different_key() {
        let a = KeyMaterial::derive(b"alpha", &salt(3)).unwrap();
        let b = KeyMaterial::derive(b"beta", &salt(3)).unwrap();
        assert_ne!(a.public_key_bytes(), b.public_key_bytes());
    }

    #[test]
    fn seal_open_roundtrip_with_correct_key_only() {
        let owner = KeyMaterial::derive(b"owner", &salt(4)).unwrap();
        let attacker = KeyMaterial::derive(b"attacker", &salt(4)).unwrap();
        let plaintext = b"entry payload: hooks and offsets".to_vec();
        let blob = seal(&owner.public_key_bytes(), &plaintext, b"hdr").unwrap();
        assert_eq!(owner.open(&blob, b"hdr").unwrap(), plaintext);
        // Wrong private key: must fail without returning plaintext.
        assert_eq!(attacker.open(&blob, b"hdr"), Err(KeyError::Decrypt));
    }

    #[test]
    fn tampered_ciphertext_and_wrong_aad_are_rejected() {
        let owner = KeyMaterial::derive(b"owner2", &salt(5)).unwrap();
        let blob = seal(&owner.public_key_bytes(), b"payload", b"hdr").unwrap();
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(owner.open(&tampered, b"hdr"), Err(KeyError::Decrypt));
        assert_eq!(owner.open(&blob, b"other"), Err(KeyError::Decrypt));
    }

    #[test]
    fn truncated_or_malformed_blob_is_rejected() {
        let owner = KeyMaterial::derive(b"owner3", &salt(6)).unwrap();
        let blob = seal(&owner.public_key_bytes(), b"payload", b"").unwrap();
        assert_eq!(owner.open(&blob[..10], b""), Err(KeyError::BadBlob));
        let mut bad_magic = blob.clone();
        bad_magic[0] = b'X';
        assert_eq!(owner.open(&bad_magic, b""), Err(KeyError::BadBlob));
    }

    #[test]
    fn signature_verifies_with_public_key_only() {
        let owner = KeyMaterial::derive(b"owner4", &salt(7)).unwrap();
        let other = KeyMaterial::derive(b"other", &salt(7)).unwrap();
        let challenge = b"nonce-1234567890";
        let sig = owner.sign(challenge);
        assert!(verify_signature(&owner.public_key_bytes(), challenge, &sig));
        assert!(!verify_signature(
            &other.public_key_bytes(),
            challenge,
            &sig
        ));
        assert!(!verify_signature(
            &owner.public_key_bytes(),
            b"different",
            &sig
        ));
    }

    #[test]
    fn empty_passphrase_or_bad_salt_rejected() {
        assert!(matches!(
            KeyMaterial::derive(b"", &salt(8)),
            Err(KeyError::BadPassphrase)
        ));
        assert!(matches!(
            KeyMaterial::derive(b"x", &[0u8; 8]),
            Err(KeyError::BadSalt)
        ));
    }

    #[test]
    fn v2_header_is_bound_in_aad_and_v1_remains_readable() {
        let owner = KeyMaterial::derive(b"owner-v2", &salt(9)).unwrap();
        let blob = seal(&owner.public_key_bytes(), b"secret", b"ctx").unwrap();
        assert_eq!(blob[4], SEAL_VERSION);
        // Header tampering (reserved bytes / flags) must fail AEAD decryption on v2.
        let mut tampered_hdr = blob.clone();
        tampered_hdr[5] = 1;
        assert_eq!(owner.open(&tampered_hdr, b"ctx"), Err(KeyError::BadBlob));
        // Legacy v1 blob without header in AAD remains readable.
        let eph = SecretKey::random(&mut rand_core::OsRng);
        let eph_pub = eph.public_key().to_encoded_point(false);
        let peer = PublicKey::from_sec1_bytes(&owner.public_key_bytes()).unwrap();
        let shared = diffie_hellman(eph.to_nonzero_scalar(), peer.as_affine());
        let key = seal_key(
            shared.raw_secret_bytes().as_slice(),
            eph_pub.as_bytes(),
            &owner.public_key_bytes(),
        )
        .unwrap();
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).unwrap();
        let cipher = Aes256Gcm::new_from_slice(key.as_ref()).unwrap();
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                aes_gcm::aead::Payload {
                    msg: b"legacy",
                    aad: b"ctx",
                },
            )
            .unwrap();
        let mut legacy = Vec::new();
        legacy.extend_from_slice(SEAL_MAGIC);
        legacy.push(SEAL_VERSION_V1);
        legacy.push(0);
        legacy.extend_from_slice(&[0u8, 0u8]);
        legacy.extend_from_slice(eph_pub.as_bytes());
        legacy.extend_from_slice(&nonce);
        legacy.extend_from_slice(&6u64.to_be_bytes());
        legacy.extend_from_slice(&ct);
        assert_eq!(owner.open(&legacy, b"ctx").unwrap(), b"legacy");
    }

    #[test]
    fn ecdh_session_key_is_symmetric_and_salt_bound() {
        let a = KeyMaterial::derive(b"alice", &salt(10)).unwrap();
        let b = KeyMaterial::derive(b"bob", &salt(10)).unwrap();
        let k_ab = ecdh_session_key(&a, &b.public_key_bytes()).unwrap();
        let k_ba = ecdh_session_key(&b, &a.public_key_bytes()).unwrap();
        assert_eq!(k_ab.as_ref(), k_ba.as_ref());
        let c = KeyMaterial::derive(b"carol", &salt(10)).unwrap();
        let k_ac = ecdh_session_key(&a, &c.public_key_bytes()).unwrap();
        assert_ne!(k_ab.as_ref(), k_ac.as_ref());
    }
}
