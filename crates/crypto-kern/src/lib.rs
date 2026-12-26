// SPDX-License-Identifier: GPL-2.0-only
//! Kernel-side cryptographic primitives.
//!
//! Keeps only the minimal set required for the handshake: HMAC-SHA256 tag verification,
//! HKDF-SHA256 derivation, and constant-time comparison. Memory-hard KDF (Argon2id) runs at
//! install time in `crypto-host`; the kernel side never touches the master key.
//!
//! Uses a compact single-loop FIPS 180-4 SHA-256 implementation instead of unrolled crate
//! routines so the EL1 payload fits comfortably inside 32 KiB `.text` code caves.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Tag length (SHA-256 output).
pub const TAG_LEN: usize = 32;

const BLOCK_LEN: usize = 64;

const INIT_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Compact zero-alloc SHA-256 hasher (FIPS 180-4).
struct Sha256 {
    state: [u32; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: INIT_STATE,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            total_len: 0,
        }
    }

    #[inline(never)]
    fn compress(&mut self, block: &[u8; BLOCK_LEN]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let o = i * 4;
            *word = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
        w.zeroize();
    }

    #[inline(never)]
    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let space = BLOCK_LEN - self.buf_len;
            let take = data.len().min(space);
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == BLOCK_LEN {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    #[inline(never)]
    fn finalize(mut self) -> [u8; TAG_LEN] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; TAG_LEN];
        for (chunk, &word) in out.as_chunks_mut::<4>().0.iter_mut().zip(self.state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        self.buf.zeroize();
        self.state.zeroize();
        out
    }
}

/// Cryptographic primitive error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    /// Invalid HMAC key length (retained for API compatibility).
    BadKey,
    /// HKDF output length exceeds the `255 * 32` byte limit.
    HkdfTooLong,
}

/// Compute `HMAC-SHA256(key, parts[0] || parts[1] || ...)`.
///
/// Accepts segmented slices to avoid allocating a concatenated buffer in a `no_std` environment.
#[inline(never)]
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError> {
    let mut key_block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        let mut hk = Sha256::new();
        hk.update(key);
        let hashed = hk.finalize();
        key_block[..TAG_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let mut inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_digest);
    let tag = outer.finalize();

    key_block.zeroize();
    ipad.zeroize();
    opad.zeroize();
    inner_digest.zeroize();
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
    if out.len() > 255 * TAG_LEN {
        return Err(CryptoError::HkdfTooLong);
    }
    let zero_salt = [0u8; TAG_LEN];
    let effective_salt = if salt.is_empty() { &zero_salt } else { salt };
    let mut prk = hmac_sha256(effective_salt, &[ikm])?;
    let mut prev = [0u8; TAG_LEN];
    let mut prev_len = 0usize;
    let mut written = 0usize;
    let mut counter: u8 = 1;
    while written < out.len() {
        let mut t = hmac_sha256(&prk, &[&prev[..prev_len], info, &[counter]])?;
        let take = (out.len() - written).min(TAG_LEN);
        out[written..written + take].copy_from_slice(&t[..take]);
        prev = t;
        prev_len = TAG_LEN;
        written += take;
        t.zeroize();
        counter = counter.wrapping_add(1);
    }
    prk.zeroize();
    prev.zeroize();
    Ok(())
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

    /// RFC 4231 Test Case 6 (131-byte key > SHA-256 block size).
    #[test]
    fn hmac_rfc4231_case6_long_key() {
        let key = [0xaa_u8; 131];
        let data = b"Test Using Larger Than Block-Size Key - Hash Key First";
        let tag = hmac_sha256(&key, &[data]).unwrap();
        let expect = [
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
            0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
            0x0e, 0xe3, 0x7f, 0x54,
        ];
        assert_eq!(tag, expect);
    }

    /// Cross-check our compact SHA-256 / HMAC / HKDF against upstream crates.
    #[test]
    fn cross_checks_against_rustcrypto_crates() {
        use hkdf::Hkdf;
        use hmac::{Hmac, Mac};
        use sha2::Sha256 as CrateSha256;

        let keys: [&[u8]; 4] = [b"", b"short", &[0x42u8; 64], &[0x99u8; 131]];
        let msgs: [&[u8]; 3] = [b"", b"phaseroot/response/v1", &[0x5au8; 137]];
        for key in keys {
            for msg in msgs {
                let ours = hmac_sha256(key, &[msg]).unwrap();
                let mut mac = <Hmac<CrateSha256> as Mac>::new_from_slice(key).unwrap();
                mac.update(msg);
                let ref_tag = mac.finalize().into_bytes();
                assert_eq!(&ours[..], ref_tag.as_slice());

                let mut our_okm = [0u8; 77];
                let mut ref_okm = [0u8; 77];
                hkdf_sha256(key, msg, b"ctx", &mut our_okm).unwrap();
                let salt = if key.is_empty() { None } else { Some(key) };
                Hkdf::<CrateSha256>::new(salt, msg)
                    .expand(b"ctx", &mut ref_okm)
                    .unwrap();
                assert_eq!(our_okm, ref_okm);
            }
        }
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
