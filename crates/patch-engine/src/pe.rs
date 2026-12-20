// SPDX-License-Identifier: GPL-2.0-only
//! Minimal PE/COFF header parser.
//!
//! Android `boot.img` files frequently contain an **EFI-stub-wrapped arm64 kernel**: the file begins
//! with a DOS header (`MZ`), `e_lfanew` points to `PE\0\0`, and the ARM64 `Image` header fields are
//! embedded inside the DOS header. In this case, two authoritative sources define the kernel's memory footprint:
//!
//! * `Image` header `image_size` (offset 0x10) — read by non-UEFI bootloaders such as ABL / U-Boot;
//! * PE optional header `SizeOfImage` — read by UEFI / EFI stub `AllocatePages`.
//!
//! The injector must take the **maximum** of both values and the actual payload length; otherwise an appended
//! segment could fall within one loader's declared footprint and be overwritten or zeroed by `head.S`.

/// Memory-layout-relevant fields from the PE header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeImage {
    /// `SizeOfImage`: contiguous memory bytes occupied by the loaded image.
    pub size_of_image: u64,
    /// `AddressOfEntryPoint` (RVA, not a file offset).
    pub address_of_entry: u32,
    /// File offset of the `SizeOfImage` field in the input buffer, for injector write-back.
    pub size_of_image_offset: usize,
    /// Optional header `SectionAlignment` (0 indicates a malformed header, treated as 4 KiB).
    pub section_alignment: u64,
}

/// Offset of `e_lfanew` within the DOS header.
const E_LFANEW_OFF: usize = 0x3C;
/// Offset of `SizeOfImage` within the PE32+ optional header.
const SIZE_OF_IMAGE_IN_OPT: usize = 0x38;
/// Offset of `AddressOfEntryPoint` within the optional header.
const ENTRY_IN_OPT: usize = 0x10;
/// Offset of `SectionAlignment` within the optional header.
const SECTION_ALIGNMENT_IN_OPT: usize = 0x20;
/// Offset of `SizeOfOptionalHeader` within the COFF header.
const SIZE_OF_OPT_HEADER_IN_COFF: usize = 16;
/// Minimum optional header size required for parsing (must cover `SizeOfImage`).
const MIN_OPT_HEADER: u16 = 0x40;
/// PE32+ `Magic` value.
const PE32_PLUS_MAGIC: u16 = 0x020B;

fn u16_at(data: &[u8], off: usize) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(data: &[u8], off: usize) -> Option<u32> {
    let s = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parses key fields from a PE header; returns `None` if the input is not PE32+.
#[must_use]
pub fn parse(data: &[u8]) -> Option<PeImage> {
    if data.get(0..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32_at(data, E_LFANEW_OFF)? as usize;
    if data.get(lfanew..lfanew.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    // COFF file header is 20 bytes, immediately followed by the optional header.
    let coff = lfanew.checked_add(4)?;
    let opt_size = u16_at(data, coff.checked_add(SIZE_OF_OPT_HEADER_IN_COFF)?)?;
    if opt_size < MIN_OPT_HEADER {
        // Optional header does not even cover `SizeOfImage`; any read value is meaningless.
        return None;
    }
    let opt = coff.checked_add(20)?;
    data.get(opt..opt.checked_add(opt_size as usize)?)?;
    if u16_at(data, opt)? != PE32_PLUS_MAGIC {
        return None;
    }
    let size_off = opt.checked_add(SIZE_OF_IMAGE_IN_OPT)?;
    let size_of_image = u32_at(data, size_off)? as u64;
    let address_of_entry = u32_at(data, opt.checked_add(ENTRY_IN_OPT)?)?;
    let section_alignment = u32_at(data, opt.checked_add(SECTION_ALIGNMENT_IN_OPT)?)? as u64;
    // `SectionAlignment` has only two valid forms: 0 (malformed header, caller treats as 4 KiB) or a power of two.
    // The injector aligns via bitmask (`x & !(align - 1)`); a non-power-of-two would silently compute a smaller
    // `SizeOfImage` than the page boundary, causing UEFI to omit mapping the appended segment's pages.
    if section_alignment != 0 && !section_alignment.is_power_of_two() {
        return None;
    }
    Some(PeImage {
        size_of_image,
        address_of_entry,
        size_of_image_offset: size_off,
        section_alignment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal PE32+ header: DOS header + `PE\0\0` + COFF + first 0x40 bytes of optional header.
    fn synth(size_of_image: u32, entry: u32) -> Vec<u8> {
        let mut v = vec![0u8; 0x200];
        v[0..2].copy_from_slice(b"MZ");
        v[E_LFANEW_OFF..E_LFANEW_OFF + 4].copy_from_slice(&0x40u32.to_le_bytes());
        v[0x40..0x44].copy_from_slice(b"PE\0\0");
        v[0x54..0x56].copy_from_slice(&MIN_OPT_HEADER.to_le_bytes());
        let opt = 0x40 + 4 + 20;
        v[opt..opt + 2].copy_from_slice(&PE32_PLUS_MAGIC.to_le_bytes());
        v[opt + ENTRY_IN_OPT..opt + ENTRY_IN_OPT + 4].copy_from_slice(&entry.to_le_bytes());
        v[opt + SECTION_ALIGNMENT_IN_OPT..opt + SECTION_ALIGNMENT_IN_OPT + 4]
            .copy_from_slice(&0x1000u32.to_le_bytes());
        v[opt + SIZE_OF_IMAGE_IN_OPT..opt + SIZE_OF_IMAGE_IN_OPT + 4]
            .copy_from_slice(&size_of_image.to_le_bytes());
        v
    }

    #[test]
    fn parses_size_of_image_and_entry() {
        let raw = synth(0x2340000, 0x1000);
        let pe = parse(&raw).expect("should parse");
        assert_eq!(pe.size_of_image, 0x2340000);
        assert_eq!(pe.address_of_entry, 0x1000);
        assert_eq!(pe.section_alignment, 0x1000);
        assert_eq!(
            pe.size_of_image_offset,
            0x40 + 4 + 20 + SIZE_OF_IMAGE_IN_OPT
        );
    }

    #[test]
    fn rejects_optional_header_too_short() {
        let mut raw = synth(0x1000, 0);
        raw[0x54..0x56].copy_from_slice(&0x10u16.to_le_bytes());
        assert!(parse(&raw).is_none());
    }

    /// Real-device `boot.img` uses `SectionAlignment = 0x10000`, which must be passed through verbatim.
    #[test]
    fn accepts_page_sized_and_larger_power_of_two_alignments() {
        let mut raw = synth(0x2340000, 0);
        let opt = 0x40 + 4 + 20;
        raw[opt + SECTION_ALIGNMENT_IN_OPT..opt + SECTION_ALIGNMENT_IN_OPT + 4]
            .copy_from_slice(&0x10000u32.to_le_bytes());
        assert_eq!(parse(&raw).unwrap().section_alignment, 0x10000);
    }

    /// `0x3000` is not a power of two: bitmask alignment would compute a `SizeOfImage` smaller than a page boundary; must reject.
    #[test]
    fn rejects_non_power_of_two_section_alignment() {
        let mut raw = synth(0x1000, 0);
        let opt = 0x40 + 4 + 20;
        raw[opt + SECTION_ALIGNMENT_IN_OPT..opt + SECTION_ALIGNMENT_IN_OPT + 4]
            .copy_from_slice(&0x3000u32.to_le_bytes());
        assert!(
            parse(&raw).is_none(),
            "0x3000 is not a power of two and must be rejected"
        );
    }

    #[test]
    fn rejects_non_pe() {
        assert!(parse(b"ANDROID!").is_none());
        assert!(parse(&[0u8; 128]).is_none());
        let mut raw = synth(0x1000, 0);
        raw[0x40..0x44].copy_from_slice(b"NE\0\0");
        assert!(parse(&raw).is_none());
    }
}
