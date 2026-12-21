// SPDX-License-Identifier: GPL-2.0-only
//! Detect and cleanly strip KernelSU modifications from an `init_boot.img` / `boot.img` ramdisk.
//!
//! KernelSU patches `init_boot` (on GKI 5.10+/Android 13+ devices) by:
//! - renaming the stock `/init` to `/init.real`
//! - installing `ksuinit` as `/init`
//! - adding `kernelsu.ko` (or `<kmi>_kernelsu.ko`), `ksu_config`, `ksu_block_modules`, and `stock_image.sha1`
//!
//! This module provides a self-contained pure-Rust `newc` CPIO parser/serializer plus
//! `inspect_ksu_boot` and `restore_ksu_boot` that preserve the partition length, `boot_signature`,
//! and trailing `AVBf` footer verbatim.

use crate::bootimg::BootImage;
use crate::image::{self, Compression};

/// Failure reasons for KernelSU ramdisk inspection / restoration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KsuRamdiskError {
    /// Boot image could not be parsed.
    BadBootImage(String),
    /// Ramdisk is empty or unsupported compression / corrupt.
    BadRamdisk(String),
    /// CPIO archive is malformed or lacks `TRAILER!!!`.
    BadCpio(String),
    /// Input `init_boot` image is not patched by KernelSU.
    NotKsuPatched,
    /// Restored image would exceed the original partition size.
    Overflow {
        /// Required byte size.
        need: usize,
        /// Original partition size.
        have: usize,
    },
}

impl core::fmt::Display for KsuRamdiskError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadBootImage(m) => write!(f, "bad boot image: {m}"),
            Self::BadRamdisk(m) => write!(f, "bad ramdisk: {m}"),
            Self::BadCpio(m) => write!(f, "bad cpio: {m}"),
            Self::NotKsuPatched => f.write_str("ramdisk is not patched by KernelSU"),
            Self::Overflow { need, have } => {
                write!(
                    f,
                    "restored image needs {need} B, exceeding partition size {have} B"
                )
            }
        }
    }
}

impl std::error::Error for KsuRamdiskError {}

/// Result of inspecting a boot image's ramdisk for KernelSU artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsuInspectReport {
    /// Whether KernelSU artifacts are present.
    pub ksu_patched: bool,
    /// Whether `/init.real` is present in the ramdisk.
    pub has_init_real: bool,
    /// Contents of `stock_image.sha1` if present and valid 40-hex SHA-1.
    pub stock_sha1: Option<String>,
    /// Ramdisk compression format name.
    pub compression: &'static str,
    /// Decompressed ramdisk byte length.
    pub ramdisk_bytes: usize,
}

/// Result of restoring a KernelSU-patched `init_boot` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsuRestoreReport {
    /// Entries removed from the CPIO archive.
    pub removed: Vec<String>,
    /// Whether `init.real` was renamed back to `init`.
    pub restored_init_real: bool,
    /// Output image byte length.
    pub bytes: usize,
}

/// A single entry in a `newc` (`070701`) CPIO archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry {
    /// Inode number (`c_ino`).
    pub ino: u32,
    /// File mode (`c_mode`).
    pub mode: u32,
    /// User ID (`c_uid`).
    pub uid: u32,
    /// Group ID (`c_gid`).
    pub gid: u32,
    /// Link count (`c_nlink`).
    pub nlink: u32,
    /// Modification time (`c_mtime`).
    pub mtime: u32,
    /// File size in bytes (`c_filesize`).
    pub filesize: u32,
    /// Device major (`c_devmajor`).
    pub devmajor: u32,
    /// Device minor (`c_devminor`).
    pub devminor: u32,
    /// Rdev major (`c_rdevmajor`).
    pub rdevmajor: u32,
    /// Rdev minor (`c_rdevminor`).
    pub rdevminor: u32,
    /// Entry name as raw bytes (preserves non-UTF-8 names verbatim across round-trips).
    pub name: Vec<u8>,
    /// Entry contents.
    pub data: Vec<u8>,
}

fn strip_leading_prefix(mut name: &[u8]) -> &[u8] {
    loop {
        if let Some(rest) = name.strip_prefix(b"./") {
            name = rest;
        } else if let Some(rest) = name.strip_prefix(b"/") {
            name = rest;
        } else {
            return name;
        }
    }
}

fn is_ksu_ko_name(raw: &[u8]) -> bool {
    let name = strip_leading_prefix(raw);
    if name == b"kernelsu.ko" {
        return true;
    }
    if let Some(prefix) = name.strip_suffix(b"_kernelsu.ko") {
        return !prefix.is_empty()
            && prefix
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    }
    false
}

/// Parsed `newc` CPIO archive (`TRAILER!!!` excluded from `entries`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioArchive {
    /// Entries in archive order.
    pub entries: Vec<CpioEntry>,
}

fn parse_hex8(bytes: &[u8]) -> Result<u32, KsuRamdiskError> {
    let s =
        core::str::from_utf8(bytes).map_err(|_| KsuRamdiskError::BadCpio("non-utf8 hex".into()))?;
    u32::from_str_radix(s.trim(), 16)
        .map_err(|_| KsuRamdiskError::BadCpio("invalid hex field".into()))
}

fn align4(pos: usize) -> usize {
    (pos + 3) & !3
}

impl CpioArchive {
    /// Parses a `newc` (`070701`) CPIO image.
    pub fn parse(bytes: &[u8]) -> Result<Self, KsuRamdiskError> {
        let mut entries = Vec::new();
        let mut pos = 0usize;
        let mut saw_trailer = false;
        while pos + 110 <= bytes.len() {
            let hdr = &bytes[pos..pos + 110];
            if &hdr[0..6] != b"070701" {
                return Err(KsuRamdiskError::BadCpio(format!(
                    "unexpected CPIO magic at offset 0x{pos:x}"
                )));
            }
            let ino = parse_hex8(&hdr[6..14])?;
            let mode = parse_hex8(&hdr[14..22])?;
            let uid = parse_hex8(&hdr[22..30])?;
            let gid = parse_hex8(&hdr[30..38])?;
            let nlink = parse_hex8(&hdr[38..46])?;
            let mtime = parse_hex8(&hdr[46..54])?;
            let filesize = parse_hex8(&hdr[54..62])? as usize;
            let devmajor = parse_hex8(&hdr[62..70])?;
            let devminor = parse_hex8(&hdr[70..78])?;
            let rdevmajor = parse_hex8(&hdr[78..86])?;
            let rdevminor = parse_hex8(&hdr[86..94])?;
            let namesize = parse_hex8(&hdr[94..102])? as usize;
            if namesize == 0 {
                return Err(KsuRamdiskError::BadCpio("zero namesize".into()));
            }
            let name_start = pos + 110;
            let name_end = name_start
                .checked_add(namesize)
                .ok_or_else(|| KsuRamdiskError::BadCpio("name overflow".into()))?;
            if name_end > bytes.len() {
                return Err(KsuRamdiskError::BadCpio("name truncated".into()));
            }
            let name_bytes = &bytes[name_start..name_end];
            let nul = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let name = name_bytes[..nul].to_vec();
            let data_start = align4(name_end);
            let data_end = data_start
                .checked_add(filesize)
                .ok_or_else(|| KsuRamdiskError::BadCpio("data overflow".into()))?;
            if data_end > bytes.len() {
                return Err(KsuRamdiskError::BadCpio(format!(
                    "data truncated for entry {} (need 0x{data_end:x}, have 0x{:x})",
                    String::from_utf8_lossy(&name),
                    bytes.len()
                )));
            }
            let data = bytes[data_start..data_end].to_vec();
            pos = align4(data_end);
            if name == b"TRAILER!!!" {
                saw_trailer = true;
                break;
            }
            entries.push(CpioEntry {
                ino,
                mode,
                uid,
                gid,
                nlink,
                mtime,
                filesize: filesize as u32,
                devmajor,
                devminor,
                rdevmajor,
                rdevminor,
                name,
                data,
            });
        }
        if !saw_trailer {
            return Err(KsuRamdiskError::BadCpio("missing TRAILER!!!".into()));
        }
        Ok(Self { entries })
    }

    /// Serializes entries back into a `newc` (`070701`) CPIO archive with `TRAILER!!!`.
    pub fn serialize(&self) -> Vec<u8> {
        let est: usize = self
            .entries
            .iter()
            .map(|e| 110 + e.name.len() + 1 + 3 + e.data.len() + 3)
            .sum::<usize>()
            + 128;
        let mut out = Vec::with_capacity(est);
        let write_entry = |out: &mut Vec<u8>, e: &CpioEntry| {
            let name_bytes = e.name.as_slice();
            let namesize = name_bytes.len() + 1;
            let filesize = if (e.mode & 0o170000) == 0o040000 {
                0u32
            } else {
                e.data.len() as u32
            };
            let hdr = format!(
                "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
                e.ino,
                e.mode,
                e.uid,
                e.gid,
                e.nlink,
                e.mtime,
                filesize,
                e.devmajor,
                e.devminor,
                e.rdevmajor,
                e.rdevminor,
                namesize,
                0u32
            );
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(name_bytes);
            out.push(0);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            if filesize > 0 {
                out.extend_from_slice(&e.data);
                while !out.len().is_multiple_of(4) {
                    out.push(0);
                }
            }
        };
        for e in &self.entries {
            write_entry(&mut out, e);
        }
        let trailer = CpioEntry {
            ino: 0,
            mode: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            filesize: 0,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            name: b"TRAILER!!!".to_vec(),
            data: Vec::new(),
        };
        write_entry(&mut out, &trailer);
        while !out.len().is_multiple_of(4096) {
            out.push(0);
        }
        out
    }

    fn find(&self, name: &str) -> Option<&CpioEntry> {
        let target = name.as_bytes();
        self.entries
            .iter()
            .find(|e| strip_leading_prefix(&e.name) == target)
    }

    fn is_ksu_patched(&self) -> bool {
        self.entries.iter().any(|e| is_ksu_ko_name(&e.name))
            || (self.find("init.real").is_some()
                && (self.find("ksu_config").is_some()
                    || self.find("stock_image.sha1").is_some()
                    || self.find("ksu_block_modules").is_some()))
    }
}

fn valid_sha1_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_ramdisk(
    img: &BootImage<'_>,
) -> Result<(Compression, Vec<u8>, CpioArchive), KsuRamdiskError> {
    if img.ramdisk.is_empty() {
        return Err(KsuRamdiskError::BadRamdisk(
            "boot image has an empty ramdisk".into(),
        ));
    }
    let comp = Compression::detect(img.ramdisk);
    let plain =
        image::decompress(img.ramdisk).map_err(|e| KsuRamdiskError::BadRamdisk(e.to_string()))?;
    let cpio = CpioArchive::parse(&plain)?;
    Ok((comp, plain, cpio))
}

/// Inspects a boot / `init_boot` image for KernelSU ramdisk modifications.
pub fn inspect_ksu_boot(data: &[u8]) -> Result<KsuInspectReport, KsuRamdiskError> {
    let img = BootImage::parse(data).map_err(|e| KsuRamdiskError::BadBootImage(e.to_string()))?;
    if img.ramdisk.is_empty() {
        return Ok(KsuInspectReport {
            ksu_patched: false,
            has_init_real: false,
            stock_sha1: None,
            compression: Compression::detect(img.ramdisk).as_str(),
            ramdisk_bytes: 0,
        });
    }
    let (comp, plain, cpio) = parse_ramdisk(&img)?;
    let has_init_real = cpio.find("init.real").is_some();
    let stock_sha1 = cpio.find("stock_image.sha1").and_then(|e| {
        let s = String::from_utf8_lossy(&e.data).trim().to_string();
        valid_sha1_hex(&s).then_some(s)
    });
    Ok(KsuInspectReport {
        ksu_patched: cpio.is_ksu_patched(),
        has_init_real,
        stock_sha1,
        compression: comp.as_str(),
        ramdisk_bytes: plain.len(),
    })
}

/// Strips KernelSU modifications from a boot / `init_boot` ramdisk and preserves image length.
pub fn restore_ksu_boot(data: &[u8]) -> Result<(Vec<u8>, KsuRestoreReport), KsuRamdiskError> {
    let img = BootImage::parse(data).map_err(|e| KsuRamdiskError::BadBootImage(e.to_string()))?;
    let (comp, _plain, mut cpio) = parse_ramdisk(&img)?;
    if !cpio.is_ksu_patched() {
        return Err(KsuRamdiskError::NotKsuPatched);
    }

    const REMOVE_NAMES: &[&str] = &[
        "kernelsu.ko",
        "ksu_config",
        "ksu_block_modules",
        "allow_shell",
        "stock_image.sha1",
    ];
    let mut removed = Vec::new();
    let has_init_real = cpio.find("init.real").is_some();
    let mut restored_init_real = false;

    if has_init_real {
        // Remove stock `init` (KernelSU's ksuinit) so `init.real` can be renamed back to `init`.
        let before_init = cpio.entries.len();
        cpio.entries
            .retain(|e| strip_leading_prefix(&e.name) != b"init");
        if cpio.entries.len() < before_init {
            removed.push("init".to_string());
        }
    }

    cpio.entries.retain(|e| {
        let normalized = strip_leading_prefix(&e.name);
        let keep =
            !is_ksu_ko_name(&e.name) && !REMOVE_NAMES.iter().any(|n| normalized == n.as_bytes());
        if !keep {
            removed.push(String::from_utf8_lossy(&e.name).into_owned());
        }
        keep
    });

    if has_init_real {
        if let Some(entry) = cpio
            .entries
            .iter_mut()
            .find(|e| strip_leading_prefix(&e.name) == b"init.real")
        {
            entry.name = b"init".to_vec();
            restored_init_real = true;
        }
    }

    let new_plain = cpio.serialize();
    let recompressed = image::compress(&new_plain, comp)
        .map_err(|e| KsuRamdiskError::BadRamdisk(e.to_string()))?;

    // Prefer in-place overwrite when the new ramdisk fits in the existing ramdisk slot (plus its
    // alignment padding): this preserves the absolute offset of `boot_signature`, `trailing`, and
    // the 64-byte `AVBf` footer automatically.
    let ramdisk_slot = (img.header.ramdisk_size as usize).saturating_add(img.ramdisk_pad);
    let out =
        if recompressed.len() <= ramdisk_slot && img.ramdisk_start() + ramdisk_slot <= data.len() {
            let mut out = data.to_vec();
            out[12..16].copy_from_slice(&(recompressed.len() as u32).to_le_bytes());
            let start = img.ramdisk_start();
            out[start..start + recompressed.len()].copy_from_slice(&recompressed);
            out[start + recompressed.len()..start + ramdisk_slot].fill(0);
            out
        } else {
            let rebuilt = img.rebuild(data, img.kernel, &recompressed);
            if rebuilt.len() > data.len() {
                return Err(KsuRamdiskError::Overflow {
                    need: rebuilt.len(),
                    have: data.len(),
                });
            }
            let mut padded = rebuilt;
            padded.resize(data.len(), 0);
            padded
        };

    let report = KsuRestoreReport {
        removed,
        restored_init_real,
        bytes: out.len(),
    };
    Ok((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(name: &str, mode: u32, data: &[u8]) -> CpioEntry {
        CpioEntry {
            ino: 1,
            mode,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            filesize: data.len() as u32,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            name: name.as_bytes().to_vec(),
            data: data.to_vec(),
        }
    }

    fn mk_raw_entry(name: &[u8], mode: u32, data: &[u8]) -> CpioEntry {
        CpioEntry {
            ino: 1,
            mode,
            uid: 0,
            gid: 0,
            nlink: 1,
            mtime: 0,
            filesize: data.len() as u32,
            devmajor: 0,
            devminor: 0,
            rdevmajor: 0,
            rdevminor: 0,
            name: name.to_vec(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn cpio_roundtrips_entries() {
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init", 0o100755, b"#!/init-real"),
                mk_entry("kernelsu.ko", 0o100755, b"KO"),
                mk_entry("ksu_config", 0o100644, b"allow_shell=1"),
            ],
        };
        let raw = archive.serialize();
        let parsed = CpioArchive::parse(&raw).expect("parse should succeed");
        assert_eq!(parsed.entries.len(), 3);
        assert_eq!(parsed.entries[0].name, b"init");
        assert_eq!(parsed.entries[0].data, b"#!/init-real");
        assert_eq!(parsed.entries[1].name, b"kernelsu.ko");
        assert!(parsed.is_ksu_patched());
    }

    #[test]
    fn restore_strips_ksu_and_restores_init_real() {
        // Build a minimal v4 boot image with an lz4-legacy compressed ramdisk carrying KernelSU.
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init.real", 0o100755, b"STOCK_INIT"),
                mk_entry("init", 0o100755, b"KSU_INIT"),
                mk_entry("kernelsu.ko", 0o100755, b"KSU_KO"),
                mk_entry("ksu_config", 0o100644, b"block_modules=vr"),
                mk_entry(
                    "stock_image.sha1",
                    0o100644,
                    b"0123456789abcdef0123456789abcdef01234567",
                ),
            ],
        };
        let plain = archive.serialize();
        let comp_ram = image::compress(&plain, Compression::Lz4Legacy).expect("compress");
        let mut ramdisk_pad = vec![0u8; 256];
        let hdr_len = 1584usize;
        let mut img_bytes = vec![0u8; hdr_len];
        img_bytes[0..8].copy_from_slice(b"ANDROID!");
        img_bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        img_bytes[12..16].copy_from_slice(&(comp_ram.len() as u32).to_le_bytes());
        img_bytes[20..24].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        img_bytes[40..44].copy_from_slice(&4u32.to_le_bytes());
        // Align ramdisk start to 4096 like vendor images.
        img_bytes.resize(4096, 0);
        img_bytes.extend_from_slice(&comp_ram);
        ramdisk_pad.resize(0x200, 0);
        img_bytes.extend_from_slice(&ramdisk_pad);
        // Place AVBf 64 bytes from end.
        img_bytes.resize(8192, 0);
        img_bytes[8192 - 64..8192 - 60].copy_from_slice(b"AVBf");

        let rep = inspect_ksu_boot(&img_bytes).expect("inspect");
        assert!(rep.ksu_patched);
        assert!(rep.has_init_real);
        assert_eq!(
            rep.stock_sha1.as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );

        let (restored, rrep) = restore_ksu_boot(&img_bytes).expect("restore");
        assert_eq!(restored.len(), 8192);
        assert_eq!(&restored[8192 - 64..8192 - 60], b"AVBf");
        assert!(rrep.restored_init_real);
        assert!(rrep.removed.contains(&"kernelsu.ko".to_string()));
        let after = inspect_ksu_boot(&restored).expect("inspect restored");
        assert!(!after.ksu_patched);
        assert!(!after.has_init_real);

        let parsed = BootImage::parse(&restored).unwrap();
        let plain_after = image::decompress(parsed.ramdisk).unwrap();
        let cpio = CpioArchive::parse(&plain_after).unwrap();
        assert_eq!(cpio.find("init").unwrap().data, b"STOCK_INIT");
        assert!(cpio.find("kernelsu.ko").is_none());
        assert!(cpio.find("init.real").is_none());
    }

    fn build_v4_with_ramdisk(archive: &CpioArchive) -> Vec<u8> {
        let plain = archive.serialize();
        let comp_ram = image::compress(&plain, Compression::Lz4Legacy).expect("compress");
        let hdr_len = 1584usize;
        let mut img_bytes = vec![0u8; hdr_len];
        img_bytes[0..8].copy_from_slice(b"ANDROID!");
        img_bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        img_bytes[12..16].copy_from_slice(&(comp_ram.len() as u32).to_le_bytes());
        img_bytes[20..24].copy_from_slice(&(hdr_len as u32).to_le_bytes());
        img_bytes[40..44].copy_from_slice(&4u32.to_le_bytes());
        img_bytes.resize(4096, 0);
        img_bytes.extend_from_slice(&comp_ram);
        img_bytes.resize(16384, 0);
        img_bytes[16384 - 64..16384 - 60].copy_from_slice(b"AVBf");
        img_bytes
    }

    #[test]
    fn detects_and_strips_kmi_prefixed_kernelsu_ko() {
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init.real", 0o100755, b"STOCK_INIT"),
                mk_entry("init", 0o100755, b"KSU_INIT"),
                mk_entry("android14-6.1_kernelsu.ko", 0o100755, b"KMI_KO"),
            ],
        };
        let img = build_v4_with_ramdisk(&archive);
        let before = inspect_ksu_boot(&img).expect("inspect");
        assert!(before.ksu_patched, "KMI kernelsu.ko must be detected");

        let (restored, report) = restore_ksu_boot(&img).expect("restore");
        assert!(report.restored_init_real);
        assert!(
            report
                .removed
                .contains(&"android14-6.1_kernelsu.ko".to_string()),
            "removed={:?}",
            report.removed
        );
        let after = inspect_ksu_boot(&restored).expect("inspect restored");
        assert!(!after.ksu_patched);
        assert!(!after.has_init_real);
        let parsed = BootImage::parse(&restored).unwrap();
        let plain_after = image::decompress(parsed.ramdisk).unwrap();
        let cpio = CpioArchive::parse(&plain_after).unwrap();
        assert_eq!(cpio.find("init").unwrap().data, b"STOCK_INIT");
        assert!(cpio.find("android14-6.1_kernelsu.ko").is_none());
    }

    #[test]
    fn preserves_non_utf8_cpio_filenames_verbatim() {
        let raw_name = b"vendor/\xff\xfe_raw.bin";
        let archive = CpioArchive {
            entries: vec![
                mk_raw_entry(raw_name, 0o100644, b"RAW_PAYLOAD"),
                mk_entry("init.real", 0o100755, b"STOCK_INIT"),
                mk_entry("init", 0o100755, b"KSU_INIT"),
                mk_entry("kernelsu.ko", 0o100755, b"KO"),
            ],
        };
        let img = build_v4_with_ramdisk(&archive);
        let (restored, _) = restore_ksu_boot(&img).expect("restore");
        let parsed = BootImage::parse(&restored).unwrap();
        let plain_after = image::decompress(parsed.ramdisk).unwrap();
        let cpio = CpioArchive::parse(&plain_after).unwrap();
        let found = cpio
            .entries
            .iter()
            .find(|e| e.name == raw_name)
            .expect("non-utf8 entry name must be preserved verbatim");
        assert_eq!(found.data, b"RAW_PAYLOAD");
    }
}
