// SPDX-License-Identifier: GPL-2.0-only
//! Legacy LZ4 frame decoding must round-trip hand-packed frames losslessly.
//!
//! Block prefix semantics reverse-engineered from real-device `init_boot.img`:
//! `[u32 compressed_len][compressed_block]`.

use patch_engine::image::{lz4_legacy_decompress, LZ4_LEGACY_MAGIC};

/// Pack blocks in legacy format: `magic` + `[u32 compressed_len][compressed_block]`* + `0` terminator.
fn wrap_legacy(blocks: &[&[u8]]) -> Vec<u8> {
    let mut out = LZ4_LEGACY_MAGIC.to_le_bytes().to_vec();
    for b in blocks {
        let mut comp = vec![0u8; lz4_flex::block::get_maximum_output_size(b.len())];
        let n = lz4_flex::block::compress_into(b, &mut comp).expect("compression failed");
        out.extend_from_slice(&(n as u32).to_le_bytes());
        out.extend_from_slice(&comp[..n]);
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

#[test]
fn round_trips_multi_block_frame() {
    let a: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let b = b"phaseroot-legacy-lz4".repeat(64);
    let frame = wrap_legacy(&[&a, &b]);
    let out = lz4_legacy_decompress(&frame).expect("should decompress");
    assert_eq!(out.len(), a.len() + b.len());
    assert_eq!(&out[..a.len()], &a[..]);
    assert_eq!(&out[a.len()..], &b[..]);
}

#[test]
fn round_trips_without_terminator() {
    let payload = b"no-terminator-block".repeat(8);
    let mut frame = wrap_legacy(&[&payload]);
    frame.truncate(frame.len() - 4);
    assert_eq!(lz4_legacy_decompress(&frame).unwrap(), payload);
}

#[test]
fn round_trips_block_larger_than_64_kib() {
    // Real ramdisk single blocks can reach several MB; decode buffer must use the upper bound rather than guessing from prefix.
    let payload: Vec<u8> = (0..600_000u32).map(|i| (i % 97) as u8).collect();
    let frame = wrap_legacy(&[&payload]);
    assert_eq!(lz4_legacy_decompress(&frame).unwrap(), payload);
}

#[test]
fn rejects_foreign_magic() {
    let err = lz4_legacy_decompress(&[0x04, 0x22, 0x4D, 0x18, 0, 0, 0, 0]).unwrap_err();
    assert!(format!("{err}").contains("legacy LZ4 magic mismatch"));
}

#[test]
fn rejects_truncated_block() {
    let mut frame = LZ4_LEGACY_MAGIC.to_le_bytes().to_vec();
    frame.extend_from_slice(&64u32.to_le_bytes());
    frame.extend_from_slice(&[0xFF; 4]);
    let err = lz4_legacy_decompress(&frame).unwrap_err();
    assert!(format!("{err}").contains("exceeds the remaining data"));
}

#[test]
fn rejects_absurd_block_length() {
    let mut frame = LZ4_LEGACY_MAGIC.to_le_bytes().to_vec();
    frame.extend_from_slice(&(16 * 1024 * 1024u32).to_le_bytes());
    frame.extend_from_slice(&[0u8; 16]);
    let err = lz4_legacy_decompress(&frame).unwrap_err();
    assert!(format!("{err}").contains("exceeds the compressed limit"));
}

#[test]
fn round_trips_lz4_frame() {
    // Modern LZ4 frames are handled by `lz4_flex::frame::FrameDecoder`; verify this branch works.
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 256) as u8).collect();
    let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
    std::io::Write::write_all(&mut enc, &payload).unwrap();
    let frame = enc.finish().unwrap();
    let out = patch_engine::image::decompress(&frame).expect("the frame should decompress");
    assert_eq!(out, payload);
}

#[test]
fn rejects_corrupt_block_payload() {
    // Valid prefix + garbage block: must return an error rather than silently returning partial data.
    let mut frame = LZ4_LEGACY_MAGIC.to_le_bytes().to_vec();
    frame.extend_from_slice(&4u32.to_le_bytes());
    frame.extend_from_slice(&[0xF0, 0x01, 0x00, 0x00]);
    let err = lz4_legacy_decompress(&frame).unwrap_err();
    assert!(format!("{err}").contains("legacy block decompression failed"));
}

#[test]
fn rejects_trailing_content_size_mismatch() {
    // Trailing 4 bytes acting as total uncompressed content size must be validated.
    let payload = b"content-size-check".repeat(4);
    let mut frame = wrap_legacy(&[&payload]);
    frame.truncate(frame.len() - 4); // Replace 0 terminator with declared total length.
    frame.extend_from_slice(&((payload.len() + 1) as u32).to_le_bytes());
    let err = lz4_legacy_decompress(&frame).unwrap_err();
    assert!(format!("{err}").contains("legacy total length mismatch"));
}

#[test]
fn rejects_dirty_tail_shorter_than_marker() {
    // Only 1–3 bytes left at the end: neither a terminator nor a content-size trailer, must be truncated or dirty.
    let payload = b"dirty-tail".repeat(4);
    let mut frame = wrap_legacy(&[&payload]);
    frame.truncate(frame.len() - 4);
    frame.extend_from_slice(&[0xAA, 0xBB]);
    let err = lz4_legacy_decompress(&frame).unwrap_err();
    assert!(
        format!("{err}").contains("unexplained 2-byte tail"),
        "actual error: {err}"
    );
}

#[test]
fn accepts_zero_padding_after_terminator() {
    // Real images pad ramdisks to 4096-byte boundaries, leaving trailing zero padding after the legacy stream.
    let payload = b"padded-after-terminator".repeat(8);
    let mut frame = wrap_legacy(&[&payload]);
    frame.extend_from_slice(&[0u8; 8]);
    let out =
        lz4_legacy_decompress(&frame).expect("zero padding after the terminator must be accepted");
    assert_eq!(out, payload);
}

#[test]
fn rejects_nonzero_junk_after_terminator() {
    let payload = b"junk-after-terminator".repeat(8);
    let mut frame = wrap_legacy(&[&payload]);
    frame.extend_from_slice(&[0u8; 4]);
    frame.extend_from_slice(&[0x11, 0x22]);
    let err = lz4_legacy_decompress(&frame).unwrap_err();
    assert!(
        format!("{err}").contains("non-zero data remains after the legacy terminator"),
        "actual error: {err}"
    );
}
