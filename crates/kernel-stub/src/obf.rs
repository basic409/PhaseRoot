// SPDX-License-Identifier: GPL-2.0-only
//! Compile-time string obfuscation to prevent plaintext signatures in the kernel payload blob.
//!
//! All sensitive literals are stored XOR-encoded in `.rodata` and decoded on the stack only when
//! needed, then explicitly zeroized via [`volatile_zero`].

/// Compile-time XOR encoder for `const` byte slices.
#[allow(clippy::indexing_slicing)]
#[inline(always)]
pub const fn encode<const N: usize>(plain: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0usize;
    while i < N {
        out[i] = plain[i] ^ mask_byte(i);
        i += 1;
    }
    out
}

/// Position-dependent mask byte (`(i * 31 + 0xA5) as u8`).
#[inline(always)]
pub const fn mask_byte(i: usize) -> u8 {
    (i.wrapping_mul(31).wrapping_add(0xA5)) as u8
}

/// Decodes an encoded slice into a stack buffer and returns the number of bytes copied.
#[inline(never)]
pub fn unmask(src: &[u8], dst: &mut [u8]) -> usize {
    let mut n = 0usize;
    for (i, (d, &s)) in dst.iter_mut().zip(src.iter()).enumerate() {
        *d = s ^ mask_byte(i);
        n += 1;
    }
    n
}

/// Compares a NUL-terminated kernel C string against an encoded pattern (exact with NUL check, or
/// prefix without NUL check).
///
/// # Safety
///
/// `ptr` must point to a valid NUL-terminated kernel C string (or be validated by the caller).
#[inline(never)]
pub unsafe fn cstr_match(ptr: u64, encoded: &[u8], exact: bool) -> bool {
    if ptr == 0 {
        return false;
    }
    // Trailing NUL inside an encoded C-string is XORed with `mask_byte(len - 1)`, not literal 0.
    let len = if exact
        && !encoded.is_empty()
        && encoded.last().copied() == Some(mask_byte(encoded.len() - 1))
    {
        encoded.len() - 1
    } else {
        encoded.len()
    };
    let p = ptr as *const u8;
    for (i, &e) in encoded.iter().take(len).enumerate() {
        // SAFETY: `ptr` is a valid kernel C string; loop terminates at mismatch or NUL.
        let b = unsafe { core::ptr::read_volatile(p.add(i)) };
        if b != (e ^ mask_byte(i)) {
            return false;
        }
    }
    // SAFETY: Check NUL terminator at `len` when exact matching.
    !exact || unsafe { core::ptr::read_volatile(p.add(len)) == 0 }
}

/// Compares a NUL-terminated kernel C string against an encoded target (with or without trailing NUL).
///
/// # Safety
///
/// `ptr` must point to a valid NUL-terminated kernel C string (or be validated by the caller).
#[inline(always)]
pub unsafe fn eq(ptr: u64, encoded: &[u8]) -> bool {
    unsafe { cstr_match(ptr, encoded, true) }
}

/// Checks whether a kernel C string starts with an encoded prefix (without NUL check).
///
/// # Safety
///
/// `ptr` must point to a valid NUL-terminated kernel C string (or be validated by the caller).
#[inline(always)]
pub unsafe fn starts_with(ptr: u64, encoded: &[u8]) -> bool {
    unsafe { cstr_match(ptr, encoded, false) }
}

/// Compares a stack byte slice against an encoded pattern.
/// `mode`: `0` = exact, `1` = prefix, `2` = suffix.
#[inline(never)]
pub fn slice_match(got: &[u8], encoded: &[u8], mode: u8) -> bool {
    let start = if mode == 2 {
        if got.len() < encoded.len() {
            return false;
        }
        got.len() - encoded.len()
    } else {
        if mode == 0 {
            if got.len() != encoded.len() {
                return false;
            }
        } else if got.len() < encoded.len() {
            return false;
        }
        0
    };
    let Some(sub) = got.get(start..start.saturating_add(encoded.len())) else {
        return false;
    };
    for (i, (&g, &e)) in sub.iter().zip(encoded.iter()).enumerate() {
        if g != (e ^ mask_byte(i)) {
            return false;
        }
    }
    true
}

/// Compares a stack byte slice against an encoded pattern (exact length).
#[inline(always)]
pub fn slice_eq(got: &[u8], encoded: &[u8]) -> bool {
    slice_match(got, encoded, 0)
}

/// Checks whether a stack byte slice starts with an encoded prefix.
#[inline(always)]
pub fn slice_starts_with(got: &[u8], encoded: &[u8]) -> bool {
    slice_match(got, encoded, 1)
}

/// Checks whether a stack byte slice ends with an encoded suffix.
#[inline(always)]
pub fn slice_ends_with(got: &[u8], encoded: &[u8]) -> bool {
    slice_match(got, encoded, 2)
}

/// Volatile byte zeroizer that cannot be optimized away by LLVM dead-store elimination.
#[inline(never)]
pub fn volatile_zero(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` is a valid mutable byte reference.
        unsafe { core::ptr::write_volatile(slot, 0) }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_unmask_roundtrip() {
        let plain = b"secret-test-path\0";
        let enc = encode(plain);
        assert_ne!(&enc[..], &plain[..]);
        let mut out = [0u8; 32];
        let n = unmask(&enc, &mut out);
        assert_eq!(&out[..n], plain);
        assert!(slice_eq(&out[..n], &enc));
        volatile_zero(&mut out);
        assert!(out.iter().all(|&b| b == 0));
    }

    #[test]
    fn eq_handles_encoded_nul_and_non_nul_with_garbage_tail() {
        let mut buf = [0xAAu8; 32];
        buf[..9].copy_from_slice(b"abc-def\0X");
        let enc_nul = encode(b"abc-def\0");
        let enc_plain = encode(b"abc-def");
        assert!(unsafe { eq(buf.as_ptr() as u64, &enc_nul) });
        assert!(unsafe { eq(buf.as_ptr() as u64, &enc_plain) });
        assert!(unsafe { starts_with(buf.as_ptr() as u64, &enc_plain) });
        assert!(!unsafe { eq(buf.as_ptr() as u64, &encode(b"abc-deg")) });
        assert!(!unsafe { eq(buf.as_ptr() as u64, &encode(b"abc-defx")) });
    }

    #[test]
    fn slice_match_modes_cover_eq_prefix_suffix() {
        let enc = encode(b"mid");
        assert!(slice_eq(b"mid", &enc));
        assert!(!slice_eq(b"midx", &enc));
        assert!(slice_starts_with(b"midx", &enc));
        assert!(!slice_starts_with(b"xmid", &enc));
        assert!(slice_ends_with(b"xmid", &enc));
        assert!(!slice_ends_with(b"midx", &enc));
    }
}
