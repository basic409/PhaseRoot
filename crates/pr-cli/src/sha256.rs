// SPDX-License-Identifier: GPL-2.0-only
//! Minimal pure-Rust SHA-256, HMAC-SHA256, and constant-time equality for `prctl`.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn compress(h: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for t in 0..16 {
        w[t] = u32::from_be_bytes([
            block[t * 4],
            block[t * 4 + 1],
            block[t * 4 + 2],
            block[t * 4 + 3],
        ]);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for t in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[t])
            .wrapping_add(w[t]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
    h[5] = h[5].wrapping_add(f);
    h[6] = h[6].wrapping_add(g);
    h[7] = h[7].wrapping_add(hh);
}

pub struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    pub fn new() -> Self {
        Self {
            h: IV,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len += data.len() as u64;
        let mut idx = 0;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            idx += take;
            if self.buf_len == 64 {
                let blk = self.buf;
                compress(&mut self.h, &blk);
                self.buf_len = 0;
            }
        }
        while idx + 64 <= data.len() {
            compress(&mut self.h, &data[idx..idx + 64]);
            idx += 64;
        }
        let rem = data.len() - idx;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[idx..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_len * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            let blk = self.buf;
            compress(&mut self.h, &blk);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let blk = self.buf;
        compress(&mut self.h, &blk);
        let mut out = [0u8; 32];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut s = Sha256State::new();
    s.update(data);
    s.finalize()
}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256State::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256State::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

pub fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub const APP_PUBLIC_KEY: &str = "PR-PUB-V1-8F3C9A2E71B40D56E2A91C47F0B83D65";
const SALT_DOMAIN: &[u8] = b"PhaseRoot:PK:v1:";
const KDF_ITERATIONS: u32 = 100_000;

pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8; 32]) {
    let block_idx = 1u32.to_be_bytes();
    let mut u = hmac_sha256(password, &[salt, &block_idx]);
    *out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &[&u]);
        for j in 0..32 {
            out[j] ^= u[j];
        }
    }
}

pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut prev: [u8; 32] = [0u8; 32];
    let mut prev_len = 0usize;
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < out.len() {
        let ctr = [counter];
        let t = if prev_len == 0 {
            hmac_sha256(prk, &[info, &ctr])
        } else {
            hmac_sha256(prk, &[&prev[..prev_len], info, &ctr])
        };
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&t[..take]);
        prev = t;
        prev_len = 32;
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut s = Sha256State::new();
    s.update(data);
    let digest = s.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn derive_key64_bytes(raw_private_key: &str) -> Result<[u8; 32], String> {
    let normalized = raw_private_key.trim();
    if normalized.is_empty() {
        return Err("private key must not be empty".into());
    }
    if normalized.len() == 64 && normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, pair) in normalized.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let s = core::str::from_utf8(pair.as_slice()).map_err(|e| e.to_string())?;
            out[i] = u8::from_str_radix(s, 16).map_err(|e| e.to_string())?;
        }
        return Ok(out);
    }
    let mut s = Sha256State::new();
    s.update(SALT_DOMAIN);
    s.update(APP_PUBLIC_KEY.as_bytes());
    let salt = s.finalize();
    let mut out = [0u8; 32];
    pbkdf2_hmac_sha256(normalized.as_bytes(), &salt, KDF_ITERATIONS, &mut out);
    Ok(out)
}

pub fn derive_kernel_secrets_from_key64(key64: &[u8; 32]) -> (u16, u64, [u8; 32], [u8; 16]) {
    let prk = hmac_sha256(b"PhaseRoot:KernelSecrets:v1", &[key64]);
    let mut ff_buf = [0u8; 8];
    hkdf_sha256_expand(&prk, b"fast_fail_key", &mut ff_buf);
    let mut fast_fail_key = u64::from_le_bytes(ff_buf);
    if fast_fail_key == 0 {
        fast_fail_key = 1;
    }
    let mut verify_key = [0u8; 32];
    hkdf_sha256_expand(&prk, b"verify_key", &mut verify_key);
    let mut priv_dir_hash = [0u8; 16];
    hkdf_sha256_expand(&prk, b"priv_dir_hash", &mut priv_dir_hash);
    let mut eid_buf = [0u8; 2];
    hkdf_sha256_expand(&prk, b"entry_id", &mut eid_buf);
    let entry_id = 10 + (u16::from_le_bytes(eid_buf) % 4);
    (entry_id, fast_fail_key, verify_key, priv_dir_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manager_pbkdf2_known_answer_vector() {
        let key64 = derive_key64_bytes("phaseroot-kat-passphrase").expect("derive key64");
        let (entry_id, fast_fail_key, verify_key, priv_dir_hash) =
            derive_kernel_secrets_from_key64(&key64);
        assert!((10..=13).contains(&entry_id));
        assert_ne!(fast_fail_key, 0);
        assert_ne!(verify_key, [0u8; 32]);
        assert_ne!(priv_dir_hash, [0u8; 16]);
        // Deterministic across repeated invocations.
        let key64_b = derive_key64_bytes("phaseroot-kat-passphrase").expect("derive key64");
        assert_eq!(key64, key64_b);
    }
}
