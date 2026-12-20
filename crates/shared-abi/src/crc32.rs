// SPDX-License-Identifier: GPL-2.0-only
//! CRC-32 (IEEE 802.3, reflected polynomial `0xEDB88320`).
//!
//! Used only to verify the 512-byte [`PatchConfig`](crate::PatchConfig), so throughput is not
//! critical; implemented table-free with bitwise arithmetic for easy line-by-line review and
//! zero-dependency kernel reuse.

/// Reflected polynomial for CRC-32/IEEE.
const POLY: u32 = 0xEDB8_8320;

/// Compute the CRC-32/IEEE checksum of `data`.
///
/// ```
/// assert_eq!(shared_abi::crc32::crc32_ieee(b"123456789"), 0xCBF4_3926);
/// ```
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::crc32_ieee;

    #[test]
    fn known_vectors() {
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(
            crc32_ieee(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn single_bit_flip_changes_value() {
        let a = crc32_ieee(&[0u8; 64]);
        let mut b = [0u8; 64];
        b[7] = 1;
        assert_ne!(a, crc32_ieee(&b));
    }
}
