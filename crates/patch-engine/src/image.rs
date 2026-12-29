// SPDX-License-Identifier: GPL-2.0-only
//! ARM64 kernel `Image` header and compression format detection.
//!
//! The first 64 bytes of an ARM64 Linux kernel image are `struct arm64_image_header`:
//! `code0..code3` (16-byte branch instructions), `text_offset`, `image_size`, `flags`, reserved fields,
//! and the magic `"ARM\x64"` at offset `0x38`.

/// Length of the ARM64 `Image` header.
pub const IMAGE_HEADER_LEN: usize = 64;

/// File offset of the `Image` header magic.
const MAGIC_OFFSET: usize = 56;

/// Magic value `0x644d5241`, little-endian bytes `41 52 4d 64` (`"ARMd"` as u32).
pub const IMAGE_MAGIC: u32 = 0x644d_5241;

/// Parsed ARM64 `Image` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageHeader {
    /// Load offset relative to the kernel physical base.
    pub text_offset: u64,
    /// Image size (uncompressed).
    pub image_size: u64,
    /// Flags: bit 0 indicates endianness, bit 3 indicates physical placement alignment requirements.
    pub flags: u64,
}

impl ImageHeader {
    /// Parses from raw bytes; returns `None` if too short or if magic does not match.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < IMAGE_HEADER_LEN {
            return None;
        }
        let magic = u32::from_le_bytes([
            data[MAGIC_OFFSET],
            data[MAGIC_OFFSET + 1],
            data[MAGIC_OFFSET + 2],
            data[MAGIC_OFFSET + 3],
        ]);
        if magic != IMAGE_MAGIC {
            return None;
        }
        Some(Self {
            text_offset: u64::from_le_bytes(data[8..16].try_into().ok()?),
            image_size: u64::from_le_bytes(data[16..24].try_into().ok()?),
            flags: u64::from_le_bytes(data[24..32].try_into().ok()?),
        })
    }
}

/// Compression format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Uncompressed `Image`.
    Raw,
    /// gzip (magic `1F 8B`).
    Gzip,
    /// Legacy lz4 (magic `02 21 4C 18`, common in older Android `boot.img`).
    Lz4Legacy,
    /// lz4 frame (magic `04 22 4D 18`).
    Lz4Frame,
    /// zstd (magic `28 B5 2F FD`); no built-in decompressor currently.
    Zstd,
    /// Unrecognized format.
    Unknown,
}

impl Compression {
    /// Detects the compression format from leading magic bytes.
    pub fn detect(data: &[u8]) -> Self {
        match data {
            [0x1F, 0x8B, ..] => Self::Gzip,
            [0x02, 0x21, 0x4C, 0x18, ..] => Self::Lz4Legacy,
            [0x04, 0x22, 0x4D, 0x18, ..] => Self::Lz4Frame,
            [0x28, 0xB5, 0x2F, 0xFD, ..] => Self::Zstd,
            d if ImageHeader::parse(d).is_some() => Self::Raw,
            _ => Self::Unknown,
        }
    }

    /// Human-readable format name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Gzip => "gzip",
            Self::Lz4Legacy => "lz4-legacy",
            Self::Lz4Frame => "lz4-frame",
            Self::Zstd => "zstd",
            Self::Unknown => "unknown",
        }
    }
}

/// Decompression error.
#[derive(Debug)]
pub enum DecompressError {
    /// No built-in decompressor for this format.
    Unsupported(Compression),
    /// Decompression failed.
    Corrupt(String),
    /// Decompressed output exceeded the configured budget.
    TooLarge {
        /// Maximum accepted output size in bytes.
        limit: usize,
    },
}

impl core::fmt::Display for DecompressError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unsupported(c) => write!(f, "unsupported compression format: {}", c.as_str()),
            Self::Corrupt(e) => write!(f, "decompression failed: {e}"),
            Self::TooLarge { limit } => {
                write!(f, "decompressed output exceeds the {limit}-byte limit")
            }
        }
    }
}

impl std::error::Error for DecompressError {}

/// Hard ceiling on the total decompressed size accepted from any single payload.
///
/// Both streaming decoders below are bounded by this value; the legacy path accumulates and
/// checks per block. Without it a small crafted frame could expand until the process dies.
pub const MAX_DECOMPRESSED: usize = 512 * 1024 * 1024;

/// Decompresses a kernel payload (`Raw` is cloned directly).
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, DecompressError> {
    use std::io::Read;

    let limit = MAX_DECOMPRESSED as u64 + 1;
    match Compression::detect(data) {
        Compression::Raw => Ok(data.to_vec()),
        Compression::Gzip => {
            let mut out = Vec::new();
            flate2::read::MultiGzDecoder::new(data)
                .take(limit)
                .read_to_end(&mut out)
                .map_err(|e| DecompressError::Corrupt(e.to_string()))?;
            if out.len() > MAX_DECOMPRESSED {
                return Err(DecompressError::TooLarge {
                    limit: MAX_DECOMPRESSED,
                });
            }
            Ok(out)
        }
        Compression::Lz4Frame => {
            let mut out = Vec::new();
            lz4_flex::frame::FrameDecoder::new(data)
                .take(limit)
                .read_to_end(&mut out)
                .map_err(|e| DecompressError::Corrupt(e.to_string()))?;
            if out.len() > MAX_DECOMPRESSED {
                return Err(DecompressError::TooLarge {
                    limit: MAX_DECOMPRESSED,
                });
            }
            Ok(out)
        }
        Compression::Lz4Legacy => lz4_legacy_decompress(data),
        Compression::Zstd => Err(DecompressError::Unsupported(Compression::Zstd)),
        Compression::Unknown => Err(DecompressError::Unsupported(Compression::Unknown)),
    }
}

/// Compresses a kernel payload using the same format detected by [`Compression::detect`].
///
/// Supports `Raw`, `Gzip`, `Lz4Frame`, and `Lz4Legacy`; `Zstd`/`Unknown` fail closed.
pub fn compress(data: &[u8], kind: Compression) -> Result<Vec<u8>, DecompressError> {
    use std::io::Write;

    match kind {
        Compression::Raw => Ok(data.to_vec()),
        Compression::Gzip => {
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            enc.write_all(data)
                .map_err(|e| DecompressError::Corrupt(e.to_string()))?;
            enc.finish()
                .map_err(|e| DecompressError::Corrupt(e.to_string()))
        }
        Compression::Lz4Frame => {
            let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
            enc.write_all(data)
                .map_err(|e| DecompressError::Corrupt(e.to_string()))?;
            enc.finish()
                .map_err(|e| DecompressError::Corrupt(e.to_string()))
        }
        Compression::Lz4Legacy => {
            let mut out = Vec::new();
            out.extend_from_slice(&LZ4_LEGACY_MAGIC.to_le_bytes());
            let mut chunk_buf = Vec::new();
            for chunk in data.chunks(LZ4_MAX_BLOCK) {
                chunk_buf.resize(lz4_flex::block::get_maximum_output_size(chunk.len()), 0);
                let n = lz4_flex::block::compress_into(chunk, &mut chunk_buf)
                    .map_err(|e| DecompressError::Corrupt(e.to_string()))?;
                out.extend_from_slice(&(n as u32).to_le_bytes());
                out.extend_from_slice(&chunk_buf[..n]);
            }
            Ok(out)
        }
        Compression::Zstd => Err(DecompressError::Unsupported(Compression::Zstd)),
        Compression::Unknown => Err(DecompressError::Unsupported(Compression::Unknown)),
    }
}

/// Trailing marker style of a legacy LZ4 frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lz4LegacyTrailer {
    /// Standard `lz4 -l` frame with no trailing bytes after the final block.
    None,
    /// `lz4 -B4 --content-size` style trailing 4-byte uncompressed total length.
    SizeAppend,
    /// Explicit 4-byte zero block-length terminator.
    ZeroTerminator,
}

/// Detects the trailing marker style of a legacy LZ4 payload.
pub fn detect_lz4_legacy_trailer(data: &[u8]) -> Lz4LegacyTrailer {
    if data.len() < 4 {
        return Lz4LegacyTrailer::None;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != LZ4_LEGACY_MAGIC {
        return Lz4LegacyTrailer::None;
    }
    let max_compressed = lz4_flex::block::get_maximum_output_size(LZ4_MAX_BLOCK);
    let mut pos = 4usize;
    while data.len() - pos > 4 {
        let block_len =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if block_len == LZ4_LEGACY_MAGIC as usize {
            continue;
        }
        if block_len == 0 {
            return Lz4LegacyTrailer::ZeroTerminator;
        }
        if block_len > max_compressed || block_len > data.len() - pos {
            return Lz4LegacyTrailer::None;
        }
        pos += block_len;
    }
    if data.len() - pos == 4 {
        let tail = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        if tail == 0 {
            Lz4LegacyTrailer::ZeroTerminator
        } else {
            Lz4LegacyTrailer::SizeAppend
        }
    } else {
        Lz4LegacyTrailer::None
    }
}

/// Compresses a payload while preserving the source stream's framing (notably legacy LZ4 trailers).
pub fn compress_matching_source(
    data: &[u8],
    source: &[u8],
    kind: Compression,
) -> Result<Vec<u8>, DecompressError> {
    if kind == Compression::Lz4Legacy {
        let mut out = compress(data, Compression::Lz4Legacy)?;
        match detect_lz4_legacy_trailer(source) {
            Lz4LegacyTrailer::None => {}
            Lz4LegacyTrailer::SizeAppend => {
                let len_u32 = u32::try_from(data.len()).map_err(|_| DecompressError::TooLarge {
                    limit: u32::MAX as usize,
                })?;
                out.extend_from_slice(&len_u32.to_le_bytes());
            }
            Lz4LegacyTrailer::ZeroTerminator => {
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        Ok(out)
    } else {
        compress(data, kind)
    }
}

/// Legacy LZ4 frame magic (old format used by `lz4 -l` / Android `mkbootimg`).
pub const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;

/// Maximum **uncompressed** output size per legacy frame block (`liblz4` `LEGACY_BLOCKSIZE` = 8 MiB).
///
/// Do not confuse with `LZ4_MAX_INPUT_SIZE` (`0x7E000000`, ~2 GiB), which is the generic
/// compression API input limit and unrelated to the legacy frame block size.
const LZ4_MAX_BLOCK: usize = 8 * 1024 * 1024;

/// Decompresses a legacy LZ4 frame: `magic` followed by `[u32 compressed_len][compressed_block]` pairs
/// until a zero length or end of input.
///
/// The block prefix is the **compressed length** (verified against a real-device `init_boot.img` ramdisk:
/// `4 + (4+2718903) + (4+764)` equals the exact 2719679-byte payload). It is not the uncompressed length,
/// nor can it be passed to `lz4_flex::block::decompress_size_prepended` (which treats the magic as a length).
///
/// If exactly 4 bytes remain at the end, treat them as the `lz4 -B4 --content-size` style total
/// uncompressed length and verify the decompressed output against it.
pub fn lz4_legacy_decompress(data: &[u8]) -> Result<Vec<u8>, DecompressError> {
    if data.len() < 4 {
        return Err(DecompressError::Corrupt(
            "legacy LZ4 frame too short".into(),
        ));
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != LZ4_LEGACY_MAGIC {
        return Err(DecompressError::Corrupt(format!(
            "legacy LZ4 magic mismatch: 0x{magic:08x}"
        )));
    }

    // Incompressible blocks can expand slightly when compressed; bound by compressBound rather than block size.
    let max_compressed = lz4_flex::block::get_maximum_output_size(LZ4_MAX_BLOCK);
    let mut pos = 4usize;
    let mut out: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; LZ4_MAX_BLOCK];
    let mut terminated = false;
    // The final 4 bytes may be an end marker or the total uncompressed size appended by `lz4_with_size`;
    // defer inspection until after the loop rather than treating them as a block header.
    while data.len() - pos > 4 {
        let block_len =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if block_len == LZ4_LEGACY_MAGIC as usize {
            continue;
        }
        if block_len == 0 {
            terminated = true;
            break;
        }
        if block_len > max_compressed {
            return Err(DecompressError::Corrupt(format!(
                "legacy block length {block_len} exceeds the compressed limit {max_compressed}"
            )));
        }
        if block_len > data.len() - pos {
            return Err(DecompressError::Corrupt(format!(
                "legacy block length {block_len} exceeds the remaining data {}",
                data.len() - pos
            )));
        }
        let produced = lz4_flex::block::decompress_into(&data[pos..pos + block_len], &mut buf)
            .map_err(|e| {
                DecompressError::Corrupt(format!("legacy block decompression failed: {e}"))
            })?;
        out.extend_from_slice(&buf[..produced]);
        if out.len() > MAX_DECOMPRESSED {
            return Err(DecompressError::TooLarge {
                limit: MAX_DECOMPRESSED,
            });
        }
        pos += block_len;
    }

    if terminated {
        // Only zero bytes are allowed after an explicit terminator: real images pad ramdisks to 4096-byte
        // boundaries, so trailing page-alignment zeros are common; non-zero bytes indicate truncation or corruption.
        if let Some(off) = data[pos..].iter().position(|&b| b != 0) {
            return Err(DecompressError::Corrupt(format!(
                "non-zero data remains after the legacy terminator (byte {off})"
            )));
        }
        return Ok(out);
    }

    if data.len() - pos == 4 {
        let tail =
            u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        if tail != 0 && tail != out.len() {
            return Err(DecompressError::Corrupt(format!(
                "legacy total length mismatch: declared {tail} B, decompressed {} B",
                out.len()
            )));
        }
    } else if data.len() != pos {
        // Only two valid trailing counts exist: 0 bytes, or 4 bytes for the end marker / total length.
        // 1–3 leftover bytes can only be a truncated header or corrupt tail; failing silently would miss image corruption.
        return Err(DecompressError::Corrupt(format!(
            "unexplained {}-byte tail in the legacy output (expected 0 or 4)",
            data.len() - pos
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image_with_magic() -> Vec<u8> {
        let mut v = vec![0u8; IMAGE_HEADER_LEN];
        v[8..16].copy_from_slice(&0x80000u64.to_le_bytes());
        v[16..24].copy_from_slice(&0x1_0000u64.to_le_bytes());
        v[24..32].copy_from_slice(&0xAu64.to_le_bytes());
        v[56..60].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        v
    }

    #[test]
    fn parses_arm64_image_header() {
        let h = ImageHeader::parse(&image_with_magic()).expect("should parse");
        assert_eq!(h.text_offset, 0x80000);
        assert_eq!(h.image_size, 0x1_0000);
        assert_eq!(h.flags, 0xA);
    }

    #[test]
    fn rejects_short_or_foreign_buffers() {
        assert!(ImageHeader::parse(&[0u8; 63]).is_none());
        assert!(ImageHeader::parse(&[0u8; 64]).is_none());
    }

    #[test]
    fn detects_compression_by_magic() {
        assert_eq!(Compression::detect(&[0x1F, 0x8B, 0x08]), Compression::Gzip);
        assert_eq!(
            Compression::detect(&[0x02, 0x21, 0x4C, 0x18, 0x00]),
            Compression::Lz4Legacy
        );
        assert_eq!(
            Compression::detect(&[0x04, 0x22, 0x4D, 0x18, 0x00]),
            Compression::Lz4Frame
        );
        assert_eq!(
            Compression::detect(&[0x28, 0xB5, 0x2F, 0xFD]),
            Compression::Zstd
        );
        assert_eq!(Compression::detect(&image_with_magic()), Compression::Raw);
        assert_eq!(Compression::detect(&[0xde, 0xad]), Compression::Unknown);
    }

    #[test]
    fn raw_decompress_is_identity() {
        let img = image_with_magic();
        assert_eq!(decompress(&img).unwrap(), img);
    }

    #[test]
    fn gzip_roundtrip() {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"kernel-payload").unwrap();
        let packed = enc.finish().unwrap();

        assert_eq!(Compression::detect(&packed), Compression::Gzip);
        assert_eq!(decompress(&packed).unwrap(), b"kernel-payload");
    }

    #[test]
    fn zstd_reports_unsupported() {
        let e = decompress(&[0x28, 0xB5, 0x2F, 0xFD, 0, 0]).unwrap_err();
        assert!(matches!(e, DecompressError::Unsupported(Compression::Zstd)));
    }

    #[test]
    fn compress_roundtrips_all_supported_formats() {
        let mut payload = image_with_magic();
        payload.resize(200_000, 0x5A);
        for (i, b) in payload.iter_mut().enumerate().take(1024) {
            *b = (i % 251) as u8;
        }
        // Restore the ARM64 Image magic so Compression::detect recognizes Raw.
        let hdr = image_with_magic();
        payload[..IMAGE_HEADER_LEN].copy_from_slice(&hdr);
        for kind in [
            Compression::Raw,
            Compression::Gzip,
            Compression::Lz4Frame,
            Compression::Lz4Legacy,
        ] {
            let packed = compress(&payload, kind).unwrap();
            assert_eq!(Compression::detect(&packed), kind, "magic for {kind:?}");
            assert_eq!(decompress(&packed).unwrap(), payload, "roundtrip {kind:?}");
        }
    }

    #[test]
    fn lz4_legacy_compress_has_no_zero_terminator_and_matches_source_trailer() {
        let payload = b"lz4-legacy-trailer-preservation-test-".repeat(256);
        let plain_packed = compress(&payload, Compression::Lz4Legacy).unwrap();
        assert_eq!(
            detect_lz4_legacy_trailer(&plain_packed),
            Lz4LegacyTrailer::None
        );
        assert_eq!(decompress(&plain_packed).unwrap(), payload);

        let mut with_zero = plain_packed.clone();
        with_zero.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            detect_lz4_legacy_trailer(&with_zero),
            Lz4LegacyTrailer::ZeroTerminator
        );
        let re_zero =
            compress_matching_source(&payload, &with_zero, Compression::Lz4Legacy).unwrap();
        assert_eq!(
            detect_lz4_legacy_trailer(&re_zero),
            Lz4LegacyTrailer::ZeroTerminator
        );
        assert!(re_zero.ends_with(&0u32.to_le_bytes()));
        assert_eq!(decompress(&re_zero).unwrap(), payload);

        let mut with_size = plain_packed.clone();
        with_size.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        assert_eq!(
            detect_lz4_legacy_trailer(&with_size),
            Lz4LegacyTrailer::SizeAppend
        );
        let new_payload = b"updated-payload-size-".repeat(300);
        let re_size =
            compress_matching_source(&new_payload, &with_size, Compression::Lz4Legacy).unwrap();
        assert_eq!(
            detect_lz4_legacy_trailer(&re_size),
            Lz4LegacyTrailer::SizeAppend
        );
        assert!(re_size.ends_with(&(new_payload.len() as u32).to_le_bytes()));
        assert_eq!(decompress(&re_size).unwrap(), new_payload);
    }

    #[test]
    fn decompress_supports_concatenated_lz4_legacy_and_multi_member_gzip() {
        let part_a = b"first-stream-part-".repeat(32);
        let part_b = b"second-stream-part-".repeat(48);

        let mut lz4_cat = compress(&part_a, Compression::Lz4Legacy).unwrap();
        lz4_cat.extend_from_slice(&compress(&part_b, Compression::Lz4Legacy).unwrap());
        let mut want = Vec::new();
        want.extend_from_slice(&part_a);
        want.extend_from_slice(&part_b);
        assert_eq!(decompress(&lz4_cat).unwrap(), want);

        use std::io::Write;
        let mut gz_cat = Vec::new();
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz_cat, flate2::Compression::fast());
            enc.write_all(&part_a).unwrap();
            enc.finish().unwrap();
        }
        {
            let mut enc = flate2::write::GzEncoder::new(&mut gz_cat, flate2::Compression::fast());
            enc.write_all(&part_b).unwrap();
            enc.finish().unwrap();
        }
        assert_eq!(decompress(&gz_cat).unwrap(), want);
    }
}
