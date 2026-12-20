// SPDX-License-Identifier: GPL-2.0-only
//! Payload scanning: vendor image headers often disagree with the actual payload start,
//! so this module scans by magic bytes to locate ARM64 `Image` headers and compressed streams.

use crate::image::{Compression, IMAGE_MAGIC};

/// Maximum hits per magic type to prevent pathological inputs from stalling the scan.
const MAX_HITS: usize = 8;

/// Payload scan results.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ScanReport {
    /// Offset of the first non-zero byte (`None` if the entire window is zero).
    pub first_nonzero: Option<usize>,
    /// Offsets of ARM64 `Image` header magic matches.
    pub arm64_image: Vec<usize>,
    /// Offsets of gzip stream matches.
    pub gzip: Vec<usize>,
    /// Offsets of lz4 legacy stream matches.
    pub lz4_legacy: Vec<usize>,
    /// Offsets of lz4 frame stream matches.
    pub lz4_frame: Vec<usize>,
    /// Offsets of zstd stream matches.
    pub zstd: Vec<usize>,
}

fn find_all(data: &[u8], magic: &[u8]) -> Vec<usize> {
    let mut hits = Vec::new();
    if magic.is_empty() || data.len() < magic.len() {
        return hits;
    }
    let mut i = 0;
    while i + magic.len() <= data.len() {
        if &data[i..i + magic.len()] == magic {
            hits.push(i);
            if hits.len() >= MAX_HITS {
                break;
            }
            i += magic.len();
        } else {
            i += 1;
        }
    }
    hits
}

/// Scans the first `limit` bytes of the payload.
pub fn scan_payload(data: &[u8], limit: usize) -> ScanReport {
    let end = data.len().min(limit);
    let window = &data[..end];

    let mut report = ScanReport {
        first_nonzero: window.iter().position(|&b| b != 0),
        ..ScanReport::default()
    };

    report.arm64_image = find_all(window, &IMAGE_MAGIC.to_le_bytes());
    report.gzip = find_all(window, &[0x1F, 0x8B, 0x08]);
    report.lz4_legacy = find_all(window, &[0x02, 0x21, 0x4C, 0x18]);
    report.lz4_frame = find_all(window, &[0x04, 0x22, 0x4D, 0x18]);
    report.zstd = find_all(window, &[0x28, 0xB5, 0x2F, 0xFD]);
    report
}

/// Formats the scan report as a single summary line.
pub fn summarize(report: &ScanReport) -> String {
    let fmt = |v: &Vec<usize>| {
        if v.is_empty() {
            "-".to_string()
        } else {
            v.iter()
                .map(|o| format!("0x{o:x}"))
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let first = match report.first_nonzero {
        Some(o) => format!("0x{o:x}"),
        None => "all zero".to_string(),
    };
    format!(
        "first_nonzero={first} arm64={} gzip={} lz4L={} lz4F={} zstd={}",
        fmt(&report.arm64_image),
        fmt(&report.gzip),
        fmt(&report.lz4_legacy),
        fmt(&report.lz4_frame),
        fmt(&report.zstd)
    )
}

/// Prefers detecting the format at offset 0; if unknown, picks the earliest candidate compressed stream offset.
///
/// Do not use a fixed gzip -> lz4 -> zstd priority order: real images frequently contain false magic hits
/// inside a compressed stream, so fixed priority would mistake an interior hit for the true payload start.
pub fn guess_compression(report: &ScanReport, data: &[u8]) -> Compression {
    let at_start = Compression::detect(data);
    if at_start != Compression::Unknown {
        return at_start;
    }
    let candidates = [
        &report.gzip,
        &report.lz4_legacy,
        &report.lz4_frame,
        &report.zstd,
    ];
    match candidates.iter().filter_map(|v| v.first()).min() {
        Some(&off) => Compression::detect(data.get(off..).unwrap_or(&[])),
        None => Compression::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_arm64_magic_and_leading_zeros() {
        let mut data = vec![0u8; 4096];
        data[2048 + 56..2048 + 60].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        let r = scan_payload(&data, 4096);
        assert_eq!(r.first_nonzero, Some(2104));
        assert_eq!(r.arm64_image, vec![2048 + 56]);
    }

    #[test]
    fn all_zero_buffer_reports_none() {
        let r = scan_payload(&vec![0u8; 1024], 1024);
        assert_eq!(r.first_nonzero, None);
        assert!(r.arm64_image.is_empty());
    }

    #[test]
    fn finds_compression_streams() {
        let mut data = vec![0u8; 1024];
        data[100..104].copy_from_slice(&[0x1F, 0x8B, 0x08, 0x00]);
        data[500..504].copy_from_slice(&[0x04, 0x22, 0x4D, 0x18]);
        let r = scan_payload(&data, 1024);
        assert_eq!(r.gzip, vec![100]);
        assert_eq!(r.lz4_frame, vec![500]);
        assert!(summarize(&r).contains("gzip=0x64"));
    }

    #[test]
    fn limit_truncates_window() {
        let mut data = vec![0u8; 1024];
        data[900..904].copy_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
        assert!(scan_payload(&data, 512).zstd.is_empty());
        assert_eq!(scan_payload(&data, 1024).zstd, vec![900]);
    }

    #[test]
    fn compression_guess_uses_earliest_offset() {
        let mut data = vec![0u8; 4096];
        // gzip appears later (likely a false hit inside a stream), while lz4 legacy appears earlier.
        data[600..604].copy_from_slice(&[0x1F, 0x8B, 0x08, 0x00]);
        data[100..104].copy_from_slice(&[0x02, 0x21, 0x4C, 0x18]);
        let r = scan_payload(&data, 4096);
        assert_eq!(guess_compression(&r, &data), Compression::Lz4Legacy);
    }

    #[test]
    fn raw_arm64_header_takes_precedence_over_embedded_magic() {
        let mut data = vec![0u8; 256];
        data[56..60].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        data[100..103].copy_from_slice(&[0x1F, 0x8B, 0x08]);
        let report = scan_payload(&data, data.len());
        assert_eq!(report.gzip, vec![100]);
        assert_eq!(guess_compression(&report, &data), Compression::Raw);
    }
}
