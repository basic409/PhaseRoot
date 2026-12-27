// SPDX-License-Identifier: GPL-2.0-only
//! Reads the current signing certificate set from the APK Signing Block (v2 / v3) for pre-authorization identity verification.
//
//! Why this is needed: package manager diagnostic output only exposes a 32-bit certificate hashCode,
//! which is insufficient as an identity basis, and neither the kernel nor the CLI can invoke package
//! manager APIs. The signing block sits immediately before the ZIP Central Directory **uncompressed**,
//! allowing direct length-prefixed parsing of X.509 certificates and SHA-256 computation to match
//! the digests computed on the Manager side.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const EOCD_SIG: u32 = 0x0605_4b50;
const SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const V2_ID: u32 = 0x7109_871a;
const V3_ID: u32 = 0xf053_68c0;
/// Upper bound on the APK Signing Block size we are willing to read into memory (16 MiB).
const MAX_SIG_BLOCK_SIZE: u64 = 16 * 1024 * 1024;

fn u16_le(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_le(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn u64_le(buf: &[u8], at: usize) -> Option<u64> {
    let b = buf.get(at..at + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Reads a length-prefixed slice and returns `(content_slice, next_offset)`.
fn length_prefixed(buf: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let len = u32_le(buf, at)? as usize;
    let start = at + 4;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[start..end], end))
}

/// Parses the DER certificate set from a signing block and returns a sorted, deduplicated list of SHA-256 hex digests.
fn certs_from_block(block: &[u8]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let (signers, _) = length_prefixed(block, 0).ok_or("signers slice truncated")?;
    let mut at = 0usize;
    while at < signers.len() {
        let (signer, next) = length_prefixed(signers, at).ok_or("signer slice truncated")?;
        at = next;
        let (signed_data, _) = length_prefixed(signer, 0).ok_or("signed_data truncated")?;
        // signed_data: digests, certificates, [minSdk, maxSdk], additional_attributes
        let (_digests, after_digests) =
            length_prefixed(signed_data, 0).ok_or("digests truncated")?;
        let (certs, _) =
            length_prefixed(signed_data, after_digests).ok_or("certificates truncated")?;
        let mut cat = 0usize;
        while cat < certs.len() {
            let (cert, cnext) = length_prefixed(certs, cat).ok_or("certificate truncated")?;
            cat = cnext;
            let digest = crate::sha256::sha256(cert);
            out.push(crate::verify::hex_encode(&digest));
        }
    }
    out.sort();
    out.dedup();
    if out.is_empty() {
        return Err("no certificates in signing block".into());
    }
    Ok(out)
}

/// Reads the sorted hex SHA-256 digests of the APK's current signing certificate set.
pub fn cert_digests(apk: &Path) -> Result<Vec<String>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(apk)
        .map_err(|e| format!("open {}: {e}", apk.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {}: {e}", apk.display()))?;
    if !meta.file_type().is_file() {
        return Err("apk is not a regular file".into());
    }
    let len = meta.len();
    if len < 64 {
        return Err("apk too small".into());
    }
    // 1. Locate EOCD (allowing a ZIP comment up to 64 KiB).
    let tail_len = len.min(65_557) as usize;
    let tail_start = len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))
        .map_err(|e| format!("seek tail: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("read tail: {e}"))?;
    let mut eocd = None;
    let mut i = tail_len.saturating_sub(22);
    loop {
        if u32_le(&tail, i) == Some(EOCD_SIG) {
            if let Some(comment_len) = u16_le(&tail, i + 20) {
                if i + 22 + comment_len as usize == tail_len {
                    eocd = Some(i);
                    break;
                }
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or("EOCD not found")?;
    let cd_size = u32_le(&tail, eocd + 12).ok_or("EOCD truncated")? as u64;
    let cd_offset = u32_le(&tail, eocd + 16).ok_or("EOCD truncated")? as u64;
    if cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF {
        return Err("zip64 central directory is not supported".into());
    }
    if cd_offset.checked_add(cd_size).is_none_or(|end| end > len) {
        return Err("central directory out of range".into());
    }
    // 2. Signing block footer: 24 bytes immediately preceding the Central Directory (size + magic).
    if cd_offset < 32 {
        return Err("no room for signing block".into());
    }
    file.seek(SeekFrom::Start(cd_offset - 24))
        .map_err(|e| format!("seek block footer: {e}"))?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer)
        .map_err(|e| format!("read block footer: {e}"))?;
    if &footer[8..24] != SIG_BLOCK_MAGIC {
        return Err("APK signing block not present".into());
    }
    let block_size = u64::from_le_bytes([
        footer[0], footer[1], footer[2], footer[3], footer[4], footer[5], footer[6], footer[7],
    ]);
    // The trailing size field excludes the leading 8-byte size field; total block length = block_size + 8.
    let total = block_size.checked_add(8).ok_or("block size overflow")?;
    if total < 32 {
        return Err("signing block shorter than its footer".into());
    }
    if total > MAX_SIG_BLOCK_SIZE {
        return Err("signing block too large".into());
    }
    if total > cd_offset {
        return Err("signing block larger than file prefix".into());
    }
    let block_start = cd_offset - total;
    file.seek(SeekFrom::Start(block_start))
        .map_err(|e| format!("seek block: {e}"))?;
    let mut block = vec![0u8; total as usize];
    file.read_exact(&mut block)
        .map_err(|e| format!("read block: {e}"))?;
    if u64_le(&block, 0) != Some(block_size) {
        return Err("signing block leading size mismatch".into());
    }
    // 3. Iterate through ID-value pairs and extract v2 or v3.
    //
    // The footer (8-byte size + 16-byte magic) is not part of the pair area. A block smaller than
    // the footer is a malformed file, not an empty pair list: subtracting 24 from a shorter block
    // would underflow here, so the length is checked instead of assumed.
    let pairs_end = block
        .len()
        .checked_sub(24)
        .ok_or("signing block shorter than its footer")?;
    let mut at = 8usize;
    while at + 12 <= pairs_end {
        let pair_len = u64_le(&block, at).ok_or("pair header truncated")? as usize;
        if pair_len < 4 {
            return Err("invalid pair length".into());
        }
        let id = u32_le(&block, at + 8).ok_or("pair id truncated")?;
        let value_start = at + 12;
        let value_end = at
            .checked_add(8)
            .and_then(|v| v.checked_add(pair_len))
            .ok_or("pair size overflow")?;
        if value_end > pairs_end {
            return Err("pair value out of range".into());
        }
        if id == V2_ID || id == V3_ID {
            return certs_from_block(&block[value_start..value_end]);
        }
        at = value_end;
    }
    Err("no v2/v3 signature block".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn debug_apk() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../android/app/build/outputs/apk/debug/app-debug.apk")
    }

    #[test]
    fn malformed_apks_are_rejected_without_panicking() {
        // The identity pre-check parses whatever APK sits at a package path; a malformed one must be
        // an error, never a panic (a short signing block used to underflow the length arithmetic).
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!("pr-apk-fuzz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fuzz.apk");
        let mut state = 0x0bad_f00d_dead_1010u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200 {
            let len = (next() % 4096) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| (next() & 0xff) as u8).collect();
            std::fs::write(&path, &bytes).unwrap();
            assert!(cert_digests(&path).is_err(), "garbage must not parse");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_certificates_from_built_apk() {
        let apk = debug_apk();
        if !apk.is_file() {
            eprintln!("skip: {} not built", apk.display());
            return;
        }
        let certs = cert_digests(&apk).expect("cert_digests");
        assert!(!certs.is_empty());
        for c in &certs {
            assert_eq!(c.len(), 64, "digest must be sha256 hex");
            assert!(c.chars().all(|ch| ch.is_ascii_hexdigit()));
        }
    }

    #[test]
    fn rejects_non_apk() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(cert_digests(&path).is_err());
    }

    /// Builds a ZIP-shaped file whose signing-block footer claims a block shorter than the footer
    /// itself. That is malformed input from an untrusted APK, so it must be reported, not panic.
    fn truncated_signing_block_apk(dir: &std::path::Path, block_size: u64) -> std::path::PathBuf {
        let mut file = vec![0u8; 128];
        // EOCD at 128 - 22, no comment.
        let eocd = file.len() - 22;
        file[eocd..eocd + 4].copy_from_slice(&EOCD_SIG.to_le_bytes());
        // Central directory placed after the block so the footer has room: cd_offset = 64.
        let cd_offset = 64u32;
        file[eocd + 12..eocd + 16].copy_from_slice(&8u32.to_le_bytes());
        file[eocd + 16..eocd + 20].copy_from_slice(&cd_offset.to_le_bytes());
        // Signing-block footer: 8-byte size then the magic, immediately before the central directory.
        let footer = cd_offset as usize - 24;
        file[footer..footer + 8].copy_from_slice(&block_size.to_le_bytes());
        file[footer + 8..footer + 24].copy_from_slice(SIG_BLOCK_MAGIC);
        let path = dir.join(format!("truncated-block-{block_size}.apk"));
        std::fs::write(&path, &file).expect("write fixture apk");
        path
    }

    #[test]
    fn signing_block_shorter_than_its_footer_is_rejected() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/test-tmp")
            .join(format!("pr-apk-sig-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        // 0 -> block of 8 bytes, 7 -> 15 bytes: both are smaller than the 24-byte footer.
        for block_size in [0u64, 7] {
            let apk = truncated_signing_block_apk(&dir, block_size);
            let err = cert_digests(&apk).expect_err("must be refused");
            assert!(err.contains("footer"), "{err}");
            let _ = std::fs::remove_file(&apk);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
