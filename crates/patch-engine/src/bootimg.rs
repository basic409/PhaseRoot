// SPDX-License-Identifier: GPL-2.0-only
//! Android `boot.img` / `init_boot.img` (header v3 / v4) parser and repacker.
//!
//! Only Android 11+ v3 / v4 headers are supported: v3 is 1580 B, v4 is 1584 B, and payloads
//! follow in the order `kernel` -> `ramdisk` (v3 dropped `second` / `recovery_dtbo`).
//!
//! AOSP specifies payloads immediately following the header, but many vendor images
//! zero-pad after the header to push payloads to a 4 KiB page boundary; [`BootImage::parse`]
//! detects this padding automatically and records it in [`BootHeader::padding`], which
//! [`BootImage::rebuild`] preserves verbatim.

use crate::image::{Compression, ImageHeader};

/// `boot.img` magic bytes.
pub const BOOT_MAGIC: &[u8; 8] = b"ANDROID!";

/// v3 header length.
pub const HEADER_LEN_V3: usize = 1580;

/// v4 header length (v3 + `signature_size`).
pub const HEADER_LEN_V4: usize = 1584;

/// Parsed boot image header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootHeader {
    /// Header version (3 or 4).
    pub header_version: u32,
    /// Header size in bytes (1580 / 1584).
    pub header_size: usize,
    /// `kernel` payload length.
    pub kernel_size: u32,
    /// `ramdisk` payload length.
    pub ramdisk_size: u32,
    /// Packed `os_version` value.
    pub os_version: u32,
    /// Kernel command line (trailing NULs stripped).
    pub cmdline: String,
    /// v4 boot signature length (always 0 for v3).
    pub signature_size: u32,
    /// Zero-padding bytes between header and kernel payload (common 4096-byte alignment in vendor images).
    pub padding: usize,
}

impl BootHeader {
    /// Unpack `os_version` into `(major, minor, patch, year, month)`.
    pub fn os_version_parts(&self) -> (u32, u32, u32, u32, u32) {
        let v = self.os_version;
        let major = (v >> 25) & 0x7F;
        let minor = (v >> 18) & 0x7F;
        let patch = (v >> 11) & 0x7F;
        let year = ((v >> 4) & 0x7F) + 2000;
        let month = v & 0xF;
        (major, minor, patch, year, month)
    }
}

/// Boot image parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootError {
    /// Magic is not `ANDROID!`.
    NotBootImage,
    /// Declared header version is unsupported (only 3 / 4 are supported).
    UnsupportedVersion(u32),
    /// Declared header size does not match the header version.
    BadHeaderSize {
        /// Declared header version.
        version: u32,
        /// Declared header size.
        size: u32,
    },
    /// File is too short to hold the declared payload.
    Truncated {
        /// Required byte length.
        need: usize,
        /// Actual byte length.
        have: usize,
    },
    /// Arithmetic overflow when summing header sizes (malformed sizes; reachable on 32-bit platforms).
    SizeOverflow(&'static str),
}

impl core::fmt::Display for BootError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotBootImage => f.write_str("not an Android boot image (magic mismatch)"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported header version {v} (only 3/4 are supported)")
            }
            Self::BadHeaderSize { version, size } => {
                write!(
                    f,
                    "header version {version} has an invalid length field: {size}"
                )
            }
            Self::Truncated { need, have } => {
                write!(f, "image truncated: {need} B needed, {have} B present")
            }
            Self::SizeOverflow(what) => write!(f, "size computation overflowed: {what}"),
        }
    }
}

impl std::error::Error for BootError {}

/// A parsed boot image (zero-copy borrow of the underlying bytes).
#[derive(Debug)]
pub struct BootImage<'a> {
    /// Parsed header.
    pub header: BootHeader,
    /// `kernel` payload (possibly compressed).
    pub kernel: &'a [u8],
    /// `ramdisk` payload (possibly compressed).
    pub ramdisk: &'a [u8],
    /// 4 KiB alignment padding length between `kernel` and `ramdisk`.
    pub kernel_pad: usize,
    /// 4 KiB alignment padding length between `ramdisk` and v4 `boot_signature`.
    ///
    /// In v4, `boot_signature` is also page-aligned, so a zero gap appears whenever
    /// `ramdisk` is not a multiple of 4096 bytes. Ignoring this gap miscomputes the
    /// signature start, copying padding as signature bytes and truncating the real tail.
    pub ramdisk_pad: usize,
    /// v4 `boot_signature` (empty slice when `signature_size == 0`).
    ///
    /// Distinct from `trailing`: `boot_signature` is explicitly sized in the AOSP header
    /// and must be written back verbatim when repacking to keep the header consistent.
    pub boot_signature: &'a [u8],
    /// **All** remaining bytes after `boot_signature`.
    ///
    /// May contain AVB vbmeta/hash descriptors, the 64 B `AVBf` footer, and vendor
    /// trailers; preserved byte-for-byte during rebuild.
    pub trailing: &'a [u8],
}

fn u32_at(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
}

/// Round `v` up to a multiple of `align` (`align` must be a power of two).
fn align_up(v: usize, align: usize) -> usize {
    match v.checked_add(align - 1) {
        Some(x) => x & !(align - 1),
        // Malformed size: let the caller treat padding as unknown rather than panicking here.
        None => v,
    }
}

/// Check whether `slice` starts with a recognizable payload (kernel `Image` header,
/// known compression magic, or uncompressed CPIO).
///
/// Uncompressed CPIO (`070701` newc / `070702` crc) must also be recognized because
/// `detect_kernel_pad` uses this to tell whether an aligned offset starts a ramdisk;
/// checking only `Image` and compression magics would miss page padding before an
/// uncompressed ramdisk.
fn looks_like_payload(slice: &[u8]) -> bool {
    if ImageHeader::parse(slice).is_some() {
        return true;
    }
    if !matches!(Compression::detect(slice), Compression::Unknown) {
        return true;
    }
    // CPIO magic: `070701` (newc) and `070702` (crc), 6 ASCII bytes.
    slice.len() >= 6 && (&slice[..6] == b"070701" || &slice[..6] == b"070702")
}

/// Detect zero-padding between the header and the kernel payload.
///
/// AOSP v3/v4 places payloads right after the header, but many vendor images pad to
/// a 4 KiB boundary with zeros. Compare the tight offset against the page-aligned offset:
/// padding is recognized only if the gap is all zeros and only the aligned offset looks
/// like a payload.
fn detect_padding(data: &[u8], hdr_len: usize) -> usize {
    const PAGE: usize = 4096;
    let aligned = align_up(hdr_len, PAGE);
    if aligned <= hdr_len || data.len() < aligned {
        return 0;
    }
    if !data[hdr_len..aligned].iter().all(|&b| b == 0) {
        return 0;
    }
    if looks_like_payload(&data[aligned..]) && !looks_like_payload(&data[hdr_len..]) {
        aligned - hdr_len
    } else {
        0
    }
}

/// Detect 4 KiB alignment padding between `kernel` and `ramdisk`.
///
/// AOSP allows `ramdisk` to immediately follow an unaligned `kernel_size`, while many
/// vendor images push `ramdisk` to a page boundary. Only recognizes the combination
/// "unaligned + all-zero gap + tight offset does not look like a payload while aligned
/// offset does", avoiding false positives on tightly packed images.
///
/// Returns 0 immediately when `ramdisk_size == 0`: with no ramdisk there is nothing to
/// align, and scanning further would misclassify arbitrary trailing zeros as padding.
fn detect_kernel_pad(
    data: &[u8],
    kernel_start: usize,
    kernel_size: usize,
    ramdisk_size: usize,
) -> usize {
    const PAGE: usize = 4096;
    // Do **not** short-circuit on `kernel_size % PAGE == 0`: padding aligns to the
    // absolute file offset, and `kernel_start` itself need not be page-aligned (when
    // `padding == 0`, it equals `header_size`, i.e., 1580/1584). `if pad == 0` below
    // already covers the case where the absolute offset is aligned.
    if ramdisk_size == 0 || kernel_size == 0 {
        return 0;
    }
    // Align to the **absolute file offset** so semantics match `detect_ramdisk_pad`
    // and `rebuild`.
    let tight = kernel_start + kernel_size;
    let pad = align_up(tight, PAGE) - tight;
    if pad == 0 || data.len() < tight + pad {
        return 0;
    }
    if !data[tight..tight + pad].iter().all(|&b| b == 0) {
        return 0;
    }
    if looks_like_payload(&data[tight + pad..]) && !looks_like_payload(&data[tight..]) {
        pad
    } else {
        0
    }
}

/// Detect 4 KiB alignment padding between `ramdisk` and v4 `boot_signature`.
///
/// Unlike `kernel_pad`, this checks only "not page-aligned + all-zero gap":
/// `boot_signature` has no magic bytes to match. Always 0 when `signature_size == 0`.
fn detect_ramdisk_pad(data: &[u8], ramdisk_end: usize, signature_size: usize) -> usize {
    const PAGE: usize = 4096;
    if signature_size == 0 || ramdisk_end == 0 || ramdisk_end.is_multiple_of(PAGE) {
        return 0;
    }
    let pad = PAGE - ramdisk_end % PAGE;
    let to = match ramdisk_end.checked_add(pad) {
        Some(v) => v,
        None => return 0,
    };
    if data.len() < to {
        return 0;
    }
    if data[ramdisk_end..to].iter().all(|&b| b == 0) {
        pad
    } else {
        0
    }
}

impl<'a> BootImage<'a> {
    /// File offset where the `kernel` payload starts (`header_size + padding`).
    #[must_use]
    pub fn payload_start(&self) -> usize {
        self.header.header_size + self.header.padding
    }

    /// File offset where the `kernel` payload ends (excluding `kernel_pad`).
    #[must_use]
    pub fn kernel_end(&self) -> usize {
        self.payload_start()
            .saturating_add(self.header.kernel_size as usize)
    }

    /// File offset where `ramdisk` starts (including `kernel_pad`).
    #[must_use]
    pub fn ramdisk_start(&self) -> usize {
        self.kernel_end().saturating_add(self.kernel_pad)
    }

    /// File offset where `ramdisk` ends (excluding `ramdisk_pad`).
    #[must_use]
    pub fn ramdisk_end(&self) -> usize {
        self.ramdisk_start()
            .saturating_add(self.header.ramdisk_size as usize)
    }

    /// File offset where v4 `boot_signature` starts (including `ramdisk_pad`).
    #[must_use]
    pub fn signature_start(&self) -> usize {
        self.ramdisk_end().saturating_add(self.ramdisk_pad)
    }

    /// File offset where trailing data begins (after `kernel`/`ramdisk`/`boot_signature`).
    #[must_use]
    pub fn payload_end(&self) -> usize {
        self.signature_start()
            .saturating_add(self.header.signature_size as usize)
    }

    /// Parse a boot image from raw bytes.
    ///
    /// Length guards run in three stages: fixed header prefix, full versioned header,
    /// and declared payloads; any shortfall returns [`BootError::Truncated`] without
    /// out-of-bounds indexing.
    pub fn parse(data: &'a [u8]) -> Result<Self, BootError> {
        if data.len() < 8 || &data[0..8] != BOOT_MAGIC {
            return Err(BootError::NotBootImage);
        }
        if data.len() < 44 {
            return Err(BootError::Truncated {
                need: 44,
                have: data.len(),
            });
        }
        let kernel_size = u32_at(data, 8);
        let ramdisk_size = u32_at(data, 12);
        let os_version = u32_at(data, 16);
        let header_size = u32_at(data, 20);
        let header_version = u32_at(data, 40);

        let expected = match header_version {
            3 => HEADER_LEN_V3,
            4 => HEADER_LEN_V4,
            other => return Err(BootError::UnsupportedVersion(other)),
        };
        if header_size as usize != expected {
            return Err(BootError::BadHeaderSize {
                version: header_version,
                size: header_size,
            });
        }
        let hdr_len = expected;
        if data.len() < hdr_len {
            return Err(BootError::Truncated {
                need: hdr_len,
                have: data.len(),
            });
        }

        let signature_size = if header_version == 4 {
            u32_at(data, HEADER_LEN_V3)
        } else {
            0
        };

        let cmdline_bytes = &data[44..44 + 1536];
        let cmdline_end = cmdline_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(cmdline_bytes.len());
        let cmdline = String::from_utf8_lossy(&cmdline_bytes[..cmdline_end]).into_owned();

        let padding = detect_padding(data, hdr_len);
        let kernel_start = hdr_len
            .checked_add(padding)
            .ok_or(BootError::SizeOverflow("kernel_start"))?;
        let kernel_pad = detect_kernel_pad(
            data,
            kernel_start,
            kernel_size as usize,
            ramdisk_size as usize,
        );
        let ramdisk_start = kernel_start
            .checked_add(kernel_size as usize)
            .and_then(|v| v.checked_add(kernel_pad))
            .ok_or(BootError::SizeOverflow("ramdisk_start"))?;
        let ramdisk_end = ramdisk_start
            .checked_add(ramdisk_size as usize)
            .ok_or(BootError::SizeOverflow("ramdisk_end"))?;
        let ramdisk_pad = detect_ramdisk_pad(data, ramdisk_end, signature_size as usize);
        let signature_start = ramdisk_end
            .checked_add(ramdisk_pad)
            .ok_or(BootError::SizeOverflow("signature_start"))?;
        let payload_end = signature_start
            .checked_add(signature_size as usize)
            .ok_or(BootError::SizeOverflow("payload_end"))?;

        if data.len() < payload_end {
            return Err(BootError::Truncated {
                need: payload_end,
                have: data.len(),
            });
        }

        Ok(Self {
            header: BootHeader {
                header_version,
                header_size: hdr_len,
                kernel_size,
                ramdisk_size,
                os_version,
                cmdline,
                signature_size,
                padding,
            },
            kernel: &data[kernel_start..kernel_start + kernel_size as usize],
            kernel_pad,
            ramdisk: &data[ramdisk_start..ramdisk_end],
            ramdisk_pad,
            boot_signature: &data[signature_start..payload_end],
            trailing: &data[payload_end..],
        })
    }

    /// Repack with new `kernel` / `ramdisk` payloads while preserving all other header
    /// fields, alignment padding semantics, `boot_signature`, and trailing bytes.
    ///
    /// If the original image used a page-aligned layout (`padding > 0` or `kernel_pad > 0`),
    /// padding is **recomputed** for the new payload sizes so `ramdisk` remains page-aligned;
    /// conversely, tightly packed images (`padding == 0 && kernel_pad == 0`) stay tight
    /// without injecting spurious padding. The same rule applies to `ramdisk_pad`.
    pub fn rebuild(&self, original: &[u8], kernel: &[u8], ramdisk: &[u8]) -> Vec<u8> {
        const PAGE: usize = 4096;
        let pad = self.header.padding;
        // Keep the signature unchanged (`rebuild` expects the original partition bytes),
        // enforcing preconditions via `assert!` instead of panicking on slice bounds or
        // silently truncating `as u32`.
        assert!(
            original.len() >= self.header.header_size + pad,
            "rebuild needs raw partition data covering at least the header and its padding"
        );
        assert!(
            kernel.len() <= u32::MAX as usize && ramdisk.len() <= u32::MAX as usize,
            "kernel/ramdisk length exceeds what the u32 header fields can represent"
        );
        let paged_layout = self.header.padding > 0 || self.kernel_pad > 0;
        // Compute padding from the **absolute offset**: `kernel` starts at `header_size + padding`, not 0.
        let kernel_start_new = self.header.header_size + pad;
        let kernel_end_new = kernel_start_new + kernel.len();
        // Something follows `kernel` if either `ramdisk` **or** `boot_signature` is present:
        // when `ramdisk_size == 0` and `signature_size > 0`, the signature must still be page-aligned.
        let has_tail = !ramdisk.is_empty() || self.header.signature_size > 0;
        let kernel_pad = if paged_layout && has_tail {
            align_up(kernel_end_new, PAGE) - kernel_end_new
        } else {
            0
        };
        let ramdisk_end_new = kernel_end_new + kernel_pad + ramdisk.len();
        let ramdisk_pad =
            if self.header.signature_size == 0 || (!paged_layout && self.ramdisk_pad == 0) {
                0
            } else {
                // Whenever a v4 `boot_signature` is present in a paged layout, recompute
                // page alignment from the new ramdisk end rather than reusing the old pad.
                align_up(ramdisk_end_new, PAGE) - ramdisk_end_new
            };
        let mut out = Vec::with_capacity(
            self.header.header_size
                + pad
                + kernel.len()
                + kernel_pad
                + ramdisk.len()
                + ramdisk_pad
                + self.boot_signature.len()
                + self.trailing.len(),
        );
        out.extend_from_slice(&original[..self.header.header_size]);
        out[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(kernel);
        out.resize(out.len() + kernel_pad, 0);
        out.extend_from_slice(ramdisk);
        out.resize(out.len() + ramdisk_pad, 0);
        // `boot_signature` is an independent header-sized region and must be written back
        // explicitly so the repacked image matches the non-zero `signature_size` field.
        out.extend_from_slice(self.boot_signature);
        out.extend_from_slice(self.trailing);
        out
    }

    /// Repack with new `kernel` / `ramdisk` payloads into exactly `target_len` bytes,
    /// preserving any 64-byte `AVBf` footer pinned at the end of the original partition
    /// and absorbing payload growth from the trailing zero slack before it.
    pub fn rebuild_to_size(
        &self,
        original: &[u8],
        kernel: &[u8],
        ramdisk: &[u8],
        target_len: usize,
    ) -> Result<Vec<u8>, BootError> {
        const PAGE: usize = 4096;
        let pad = self.header.padding;
        if original.len() < self.header.header_size + pad {
            return Err(BootError::Truncated {
                need: self.header.header_size + pad,
                have: original.len(),
            });
        }
        let paged_layout = self.header.padding > 0 || self.kernel_pad > 0;
        let kernel_start_new = self.header.header_size + pad;
        let kernel_end_new = kernel_start_new + kernel.len();
        let has_tail = !ramdisk.is_empty() || self.header.signature_size > 0;
        let kernel_pad = if paged_layout && has_tail {
            align_up(kernel_end_new, PAGE) - kernel_end_new
        } else {
            0
        };
        let ramdisk_end_new = kernel_end_new + kernel_pad + ramdisk.len();
        let ramdisk_pad =
            if self.header.signature_size == 0 || (!paged_layout && self.ramdisk_pad == 0) {
                0
            } else {
                align_up(ramdisk_end_new, PAGE) - ramdisk_end_new
            };

        // Split trailing region into (mid, optional 64-byte AVBf footer).
        let (trail_mid, avb_footer) = if self.trailing.len() >= 64
            && &self.trailing[self.trailing.len() - 64..self.trailing.len() - 60] == b"AVBf"
        {
            let split = self.trailing.len() - 64;
            (&self.trailing[..split], &self.trailing[split..])
        } else {
            (self.trailing, &[][..])
        };
        let prefix_len = self.header.header_size
            + pad
            + kernel.len()
            + kernel_pad
            + ramdisk.len()
            + ramdisk_pad
            + self.boot_signature.len();

        fn be_u64(b: &[u8]) -> u64 {
            let mut a = [0u8; 8];
            a.copy_from_slice(&b[..8]);
            u64::from_be_bytes(a)
        }

        // When a valid AVB0 vbmeta block sits at AVBf.vbmeta_offset, preserve its placement:
        // collapse only leading slack before vbmeta when payload growth demands it, keep vbmeta
        // 4 KiB-aligned, and rewrite AVBf.vbmeta_offset (plus original_image_size when it equals
        // vbmeta_offset) so libavb and avbtool never read zeros or stale offsets.
        if avb_footer.len() == 64 {
            let orig_img_sz = be_u64(&avb_footer[12..20]) as usize;
            let vbm_off_u64 = be_u64(&avb_footer[20..28]);
            let vbm_sz_u64 = be_u64(&avb_footer[28..36]);
            let footer_start = original.len().saturating_sub(64);
            if let Ok(vbm_off) = usize::try_from(vbm_off_u64) {
                if let Ok(vbm_sz) = usize::try_from(vbm_sz_u64) {
                    let valid = vbm_off >= self.payload_end()
                        && vbm_off >= self.header.header_size + pad
                        && vbm_sz >= 64
                        && original.get(vbm_off..vbm_off + 4) == Some(b"AVB0")
                        && vbm_off.checked_add(vbm_sz).is_some_and(|vbm_end| {
                            vbm_end <= footer_start
                                && trail_mid
                                    .get(vbm_end - self.payload_end()..)
                                    .is_some_and(|tail| tail.iter().all(|&b| b == 0))
                        });
                    if valid {
                        let pre_live_len = trail_mid[..vbm_off - self.payload_end()]
                            .iter()
                            .rposition(|&b| b != 0)
                            .map_or(0, |i| i + 1);
                        let pre_live = &trail_mid[..pre_live_len];
                        let after_pre = prefix_len
                            .checked_add(pre_live_len)
                            .ok_or(BootError::SizeOverflow("avb pre-vbmeta prefix"))?;
                        let new_vbm_off = if after_pre <= vbm_off {
                            vbm_off
                        } else {
                            align_up(after_pre, PAGE)
                        };
                        let new_vbm_end = new_vbm_off
                            .checked_add(vbm_sz)
                            .ok_or(BootError::SizeOverflow("avb vbmeta end"))?;
                        let need = new_vbm_end
                            .checked_add(avb_footer.len())
                            .ok_or(BootError::SizeOverflow("avb footer end"))?;
                        if need > target_len {
                            return Err(BootError::Truncated {
                                need,
                                have: target_len,
                            });
                        }
                        let mut out = Vec::with_capacity(target_len);
                        out.extend_from_slice(&original[..self.header.header_size]);
                        out[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
                        out[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
                        out.resize(out.len() + pad, 0);
                        out.extend_from_slice(kernel);
                        out.resize(out.len() + kernel_pad, 0);
                        out.extend_from_slice(ramdisk);
                        out.resize(out.len() + ramdisk_pad, 0);
                        out.extend_from_slice(self.boot_signature);
                        out.extend_from_slice(pre_live);
                        out.resize(new_vbm_off, 0);
                        out.extend_from_slice(&original[vbm_off..vbm_off + vbm_sz]);
                        out.resize(target_len - avb_footer.len(), 0);
                        let mut footer_copy = [0u8; 64];
                        footer_copy.copy_from_slice(avb_footer);
                        footer_copy[20..28].copy_from_slice(&(new_vbm_off as u64).to_be_bytes());
                        if orig_img_sz == vbm_off {
                            footer_copy[12..20]
                                .copy_from_slice(&(new_vbm_off as u64).to_be_bytes());
                        }
                        out.extend_from_slice(&footer_copy);
                        return Ok(out);
                    }
                }
            }
        }

        let live_len = trail_mid.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let trail_live = &trail_mid[..live_len];
        let need = prefix_len + trail_live.len() + avb_footer.len();
        if need > target_len {
            return Err(BootError::Truncated {
                need,
                have: target_len,
            });
        }
        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&original[..self.header.header_size]);
        out[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        out[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        out.resize(out.len() + pad, 0);
        out.extend_from_slice(kernel);
        out.resize(out.len() + kernel_pad, 0);
        out.extend_from_slice(ramdisk);
        out.resize(out.len() + ramdisk_pad, 0);
        out.extend_from_slice(self.boot_signature);
        out.extend_from_slice(trail_live);
        out.resize(target_len - avb_footer.len(), 0);
        out.extend_from_slice(avb_footer);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Construct a minimal v3/v4 image for parsing tests.
    fn synth(version: u32, kernel: &[u8], ramdisk: &[u8], cmdline: &str) -> Vec<u8> {
        let hdr_len = if version == 4 {
            HEADER_LEN_V4
        } else {
            HEADER_LEN_V3
        };
        let mut v = vec![0u8; hdr_len];
        v[0..8].copy_from_slice(BOOT_MAGIC);
        v[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        v[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        // Packed per Android convention: major<<25 | minor<<18 | patch<<11 | (year-2000)<<4 | month
        let os_version = (12u32 << 25) | (23u32 << 4) | 12;
        v[16..20].copy_from_slice(&os_version.to_le_bytes());
        v[20..24].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        v[40..44].copy_from_slice(&version.to_le_bytes());
        v[44..44 + cmdline.len()].copy_from_slice(cmdline.as_bytes());
        v.extend_from_slice(kernel);
        v.extend_from_slice(ramdisk);
        v
    }

    #[test]
    fn parses_v3_image() {
        let kernel = vec![0xAAu8; 128];
        let ramdisk = vec![0xBBu8; 64];
        let raw = synth(3, &kernel, &ramdisk, "androidboot.hardware=qcom");
        let img = BootImage::parse(&raw).unwrap();

        assert_eq!(img.header.header_version, 3);
        assert_eq!(img.header.header_size, HEADER_LEN_V3);
        assert_eq!(img.header.kernel_size, 128);
        assert_eq!(img.header.ramdisk_size, 64);
        assert_eq!(img.header.cmdline, "androidboot.hardware=qcom");
        assert_eq!(img.kernel, &kernel[..]);
        assert_eq!(img.ramdisk, &ramdisk[..]);
        assert!(img.trailing.is_empty());
    }

    #[test]
    fn parses_v4_with_signature_size_and_trailing() {
        let raw = synth(4, &[1, 2, 3], &[4, 5], "");
        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.header_version, 4);
        assert_eq!(img.header.header_size, HEADER_LEN_V4);
        assert!(img.boot_signature.is_empty());
        assert_eq!(img.trailing.len(), 0);
    }

    /// v4 with non-zero `signature_size`: signature must reside in its own field and round-trip verbatim.
    #[test]
    fn round_trips_v4_boot_signature() {
        let kernel = vec![0xAAu8; 128];
        let mut raw = synth(4, &kernel, &[0xBB; 64], "");
        let signature = [0x5Au8; 32];
        raw[HEADER_LEN_V3..HEADER_LEN_V3 + 4]
            .copy_from_slice(&(signature.len() as u32).to_le_bytes());
        // Page-align `boot_signature` after `ramdisk` per AOSP convention.
        let pad = align_up(raw.len(), 4096) - raw.len();
        raw.resize(raw.len() + pad, 0);
        let signature_at = raw.len();
        raw.extend_from_slice(&signature);
        raw.extend_from_slice(b"AVBf__trailer");

        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.signature_size, 32);
        assert_eq!(img.ramdisk_pad, pad);
        assert_eq!(img.signature_start(), signature_at);
        assert_eq!(img.boot_signature, &signature[..]);
        assert_eq!(img.trailing, b"AVBf__trailer");

        let again = img.rebuild(&raw, &kernel, &[0xBB; 64]);
        assert_eq!(
            again.len(),
            raw.len(),
            "repacking must not change the total length"
        );
        let reparsed = BootImage::parse(&again).unwrap();
        assert_eq!(
            reparsed.boot_signature,
            &signature[..],
            "the signature was dropped or written at the wrong offset"
        );
        assert_eq!(reparsed.trailing, b"AVBf__trailer");
    }

    /// `ramdisk_size == 0` with `signature_size > 0`: signature must still be page-aligned.
    ///
    /// Guards against zeroing out pre-signature padding when `ramdisk.is_empty()`, which
    /// would place the signature right after an unaligned kernel and violate `detect_ramdisk_pad`.
    #[test]
    fn realigns_signature_when_ramdisk_is_absent() {
        let kernel = arm64_image(130); // intentionally unaligned, with a valid Image header
        let signature = [0x77u8; 24];
        let mut raw = synth_padded(4, &kernel, &[]);
        raw.resize(align_up(raw.len(), 4096), 0);
        raw.extend_from_slice(&signature);
        raw[1580..1584].copy_from_slice(&(signature.len() as u32).to_le_bytes());

        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.ramdisk_size, 0);
        assert_eq!(img.header.signature_size, 24);
        assert_eq!(
            img.signature_start() % 4096,
            0,
            "the parsed signature is not page aligned"
        );

        let again = img.rebuild(&raw, &kernel, &[]);
        let reparsed = BootImage::parse(&again).unwrap();
        assert_eq!(
            reparsed.signature_start() % 4096,
            0,
            "the signature lost page alignment after repacking"
        );
        assert_eq!(reparsed.boot_signature, &signature[..]);
        assert_eq!(reparsed.ramdisk.len(), 0);
    }

    #[test]
    fn rejects_foreign_and_old_images() {
        let mut raw = synth(3, &[0; 8], &[0; 8], "");
        assert_eq!(
            BootImage::parse(&[0u8; 32]).unwrap_err(),
            BootError::NotBootImage
        );

        raw[40..44].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            BootImage::parse(&raw).unwrap_err(),
            BootError::UnsupportedVersion(2)
        );

        let mut bad_size = synth(3, &[0; 8], &[0; 8], "");
        bad_size[20..24].copy_from_slice(&1234u32.to_le_bytes());
        assert_eq!(
            BootImage::parse(&bad_size).unwrap_err(),
            BootError::BadHeaderSize {
                version: 3,
                size: 1234
            }
        );
    }

    #[test]
    fn detects_truncation() {
        let mut raw = synth(3, &[0u8; 32], &[0u8; 32], "");
        raw.truncate(HEADER_LEN_V3 + 40);
        match BootImage::parse(&raw) {
            Err(BootError::Truncated { need, have }) => {
                assert_eq!(need, HEADER_LEN_V3 + 64);
                assert_eq!(have, HEADER_LEN_V3 + 40);
            }
            other => panic!("truncation was expected, got {other:?}"),
        }
    }

    #[test]
    fn rebuild_updates_sizes_and_keeps_header() {
        let raw = synth(3, &[9u8; 16], &[8u8; 16], "console=ttyMSM0");
        let img = BootImage::parse(&raw).unwrap();
        let new_kernel = vec![0x55u8; 40];
        let new_ramdisk = vec![0x66u8; 24];
        let out = img.rebuild(&raw, &new_kernel, &new_ramdisk);

        let again = BootImage::parse(&out).unwrap();
        assert_eq!(again.header.kernel_size, 40);
        assert_eq!(again.header.ramdisk_size, 24);
        assert_eq!(again.header.cmdline, "console=ttyMSM0");
        assert_eq!(again.kernel, &new_kernel[..]);
        assert_eq!(again.ramdisk, &new_ramdisk[..]);
    }

    #[test]
    fn os_version_decoding() {
        let raw = synth(3, &[0; 4], &[0; 4], "");
        let img = BootImage::parse(&raw).unwrap();
        let (major, minor, patch, year, month) = img.header.os_version_parts();
        assert_eq!((major, minor, patch), (12, 0, 0));
        assert_eq!((year, month), (2023, 12));
    }

    /// Construct a page-aligned image (common vendor layout).
    fn synth_padded(version: u32, kernel: &[u8], ramdisk: &[u8]) -> Vec<u8> {
        let hdr_len = if version == 4 {
            HEADER_LEN_V4
        } else {
            HEADER_LEN_V3
        };
        let mut v = vec![0u8; hdr_len];
        v[0..8].copy_from_slice(BOOT_MAGIC);
        v[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        v[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        v[20..24].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        v[40..44].copy_from_slice(&version.to_le_bytes());
        v.resize(4096, 0);
        v.extend_from_slice(kernel);
        v.extend_from_slice(ramdisk);
        v
    }

    /// Minimal recognizable ARM64 `Image`: `ARM\x64` magic at offset 0x38.
    fn arm64_image(size: usize) -> Vec<u8> {
        let mut k = vec![0u8; size];
        k[0x38..0x3C].copy_from_slice(b"ARM\x64");
        k[16..24].copy_from_slice(&0x4000u64.to_le_bytes());
        k
    }

    #[test]
    fn detects_page_aligned_padding() {
        let kernel = arm64_image(256);
        let ramdisk = [0x1fu8, 0x8b, 0x08, 0x00];
        let raw = synth_padded(4, &kernel, &ramdisk);
        let img = BootImage::parse(&raw).unwrap();

        assert_eq!(img.header.padding, 4096 - HEADER_LEN_V4);
        assert_eq!(img.kernel, &kernel[..]);
        assert_eq!(img.ramdisk, &ramdisk[..]);
        assert!(img.trailing.is_empty());
    }

    #[test]
    fn no_false_positive_padding_without_zero_gap() {
        // Payload immediately follows header with ARM64 magic: must not falsely detect padding.
        let kernel = arm64_image(128);
        let raw = synth(4, &kernel, &[0u8; 4], "");
        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.padding, 0);
        assert_eq!(img.kernel, &kernel[..]);
    }

    #[test]
    fn rebuild_preserves_padding() {
        // Vendor page-aligned layout: zero-padded after header and between kernel and ramdisk.
        let raw = synth_padded(4, &arm64_image(128), &[0x1F, 0x8B, 0x08, 0x00, 7, 7, 7, 7]);
        let img = BootImage::parse(&raw).unwrap();
        let out = img.rebuild(&raw, &arm64_image(64), &[0x1F, 0x8B, 0x08, 0x00]);
        let again = BootImage::parse(&out).unwrap();

        assert_eq!(again.header.padding, 4096 - HEADER_LEN_V4);
        assert_eq!(again.header.kernel_size, 64);
        // New kernel is unaligned; must re-pad so ramdisk stays page-aligned for the bootloader.
        assert_eq!(again.ramdisk_start() % 4096, 0);
        assert!(again.trailing.is_empty());
        assert_eq!(again.kernel, &arm64_image(64)[..]);
    }

    /// Regression (Round 3 Critical #3): when `padding > 0` (page-aligned layout) but the
    /// original `kernel_size` happened to be page-aligned (`kernel_pad == 0`), replacing it
    /// with an unaligned kernel must still page-align `ramdisk`, while an empty ramdisk must
    /// leave zero padding.
    #[test]
    fn rebuild_realigns_ramdisk_when_kernel_pad_was_zero() {
        let mut ramdisk = vec![0x77u8; 0x100];
        ramdisk[..4].copy_from_slice(&crate::image::LZ4_LEGACY_MAGIC.to_le_bytes());
        let raw = synth_padded(4, &arm64_image(0x2000), &ramdisk);
        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.padding, 4096 - HEADER_LEN_V4);
        assert_eq!(img.kernel_pad, 0);
        assert_eq!(img.ramdisk_start() % 4096, 0);

        let out = img.rebuild(&raw, &arm64_image(0x1234), img.ramdisk);
        let again = BootImage::parse(&out).unwrap();
        assert_eq!(
            again.ramdisk_start() % 4096,
            0,
            "ramdisk lost page alignment"
        );
        assert_eq!(again.ramdisk, &ramdisk[..]);

        // Empty ramdisk: `kernel_pad` must become 0 with no leftover padding after kernel.
        let out = img.rebuild(&raw, &arm64_image(0x1234), &[]);
        let again = BootImage::parse(&out).unwrap();
        assert_eq!(again.kernel_pad, 0);
        assert!(again.ramdisk.is_empty());
    }

    #[test]
    fn rebuild_to_size_absorbs_growth_and_preserves_avb_footer() {
        let mut raw = synth_padded(4, &arm64_image(0x2000), &[]);
        raw.resize(raw.len() + 0x10000 + 64, 0);
        let avb_off = raw.len() - 64;
        raw[avb_off..avb_off + 4].copy_from_slice(b"AVBf");
        let img = BootImage::parse(&raw).unwrap();

        // Grow kernel by 0x4000 bytes: must fit in slack, keep exact partition length,
        // and pin AVBf at the end.
        let grown = img
            .rebuild_to_size(&raw, &arm64_image(0x6000), &[], raw.len())
            .expect("grow should fit");
        assert_eq!(grown.len(), raw.len());
        assert_eq!(&grown[grown.len() - 64..grown.len() - 60], b"AVBf");

        // Shrink back to original kernel length: zero slack restored, AVBf intact.
        let restored = img
            .rebuild_to_size(&raw, &arm64_image(0x2000), &[], raw.len())
            .expect("shrink should succeed");
        assert_eq!(restored.len(), raw.len());
        assert_eq!(&restored[restored.len() - 64..restored.len() - 60], b"AVBf");
    }

    fn synth_with_avb(vbm_off: usize, vbm_sz: usize, part_len: usize) -> Vec<u8> {
        let mut raw = synth_padded(4, &arm64_image(0x2000), &[]);
        assert!(vbm_off + vbm_sz + 64 <= part_len);
        raw.resize(part_len, 0);
        let vb = &mut raw[vbm_off..vbm_off + vbm_sz];
        vb[0..4].copy_from_slice(b"AVB0");
        vb[4] = 1;
        for b in vb.iter_mut().skip(5) {
            *b = 0x5A;
        }
        let ft = part_len - 64;
        raw[ft..ft + 4].copy_from_slice(b"AVBf");
        raw[ft + 4..ft + 8].copy_from_slice(&1u32.to_be_bytes());
        raw[ft + 12..ft + 20].copy_from_slice(&(vbm_off as u64).to_be_bytes());
        raw[ft + 20..ft + 28].copy_from_slice(&(vbm_off as u64).to_be_bytes());
        raw[ft + 28..ft + 36].copy_from_slice(&(vbm_sz as u64).to_be_bytes());
        raw
    }

    #[test]
    fn rebuild_to_size_keeps_avb0_at_vbmeta_offset_and_footer_unchanged() {
        let vbm_off = 0x8000;
        let vbm_sz = 0x680;
        let raw = synth_with_avb(vbm_off, vbm_sz, 0x10000);
        let img = BootImage::parse(&raw).unwrap();

        let grown = img
            .rebuild_to_size(&raw, &arm64_image(0x3000), &[], raw.len())
            .expect("grow within slack should succeed");
        assert_eq!(grown.len(), raw.len());
        assert_eq!(
            &grown[vbm_off..vbm_off + vbm_sz],
            &raw[vbm_off..vbm_off + vbm_sz]
        );
        assert_eq!(&grown[raw.len() - 64..], &raw[raw.len() - 64..]);
        assert!(grown[img.payload_end() + 0x100..vbm_off]
            .iter()
            .all(|&b| b == 0));
    }

    #[test]
    fn rebuild_to_size_realigns_avb0_and_updates_avbf_when_prefix_crosses_vbmeta_offset() {
        let vbm_off = 0x8000;
        let vbm_sz = 0x680;
        let raw = synth_with_avb(vbm_off, vbm_sz, 0x40000);
        let img = BootImage::parse(&raw).unwrap();

        let big_kernel = arm64_image(0x8100);
        let out = img
            .rebuild_to_size(&raw, &big_kernel, &[], raw.len())
            .expect("relocatable vbmeta should fit in partition slack");
        assert_eq!(out.len(), raw.len());
        let reparsed = BootImage::parse(&out).unwrap();
        let ft = raw.len() - 64;
        assert_eq!(&out[ft..ft + 4], b"AVBf");
        let new_vbm_off = u64::from_be_bytes(out[ft + 20..ft + 28].try_into().unwrap()) as usize;
        let new_orig_sz = u64::from_be_bytes(out[ft + 12..ft + 20].try_into().unwrap()) as usize;
        let new_vbm_sz = u64::from_be_bytes(out[ft + 28..ft + 36].try_into().unwrap()) as usize;
        assert!(new_vbm_off >= reparsed.payload_end());
        assert_eq!(new_vbm_off % 4096, 0);
        assert_eq!(new_orig_sz, new_vbm_off);
        assert_eq!(new_vbm_sz, vbm_sz);
        assert_ne!(new_vbm_off, vbm_off);
        assert_eq!(
            &out[new_vbm_off..new_vbm_off + vbm_sz],
            &raw[vbm_off..vbm_off + vbm_sz]
        );
    }
}
