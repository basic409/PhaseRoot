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

/// Result of inspecting a boot image's ramdisk and kernel for foreign root manager artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsuInspectReport {
    /// Whether KernelSU / fork ramdisk artifacts are present.
    pub ksu_patched: bool,
    /// Whether Magisk (including Alpha / Kitsune / Delta) artifacts are present.
    pub magisk_patched: bool,
    /// Whether APatch / KernelPatch / FolkPatch kernel artifacts are present.
    pub apatch_patched: bool,
    /// Whether KernelSU / SukiSU GKI built-in kernel symbols are present.
    pub ksu_gki_patched: bool,
    /// Detected foreign ramdisk manager: `"kernelsu"`, `"magisk"`, `"both"`, or `"none"`.
    pub foreign_manager: &'static str,
    /// Detected foreign kernel manager: `"apatch"`, `"kernelsu-gki"`, or `"none"`.
    pub foreign_kernel_manager: &'static str,
    /// Matched KernelSU GKI symbol name when `ksu_gki_patched` is true.
    pub ksu_gki_symbol: Option<&'static str>,
    /// Whether `/init.real` (KernelSU backup init) is present in the ramdisk.
    pub has_init_real: bool,
    /// Whether `/.backup/init` (Magisk backup init) is present in the ramdisk.
    pub has_magisk_backup_init: bool,
    /// Contents of `stock_image.sha1` or `.backup/.magisk` `SHA1=` if valid 40-hex SHA-1.
    pub stock_sha1: Option<String>,
    /// Ramdisk compression format name.
    pub compression: &'static str,
    /// Decompressed ramdisk byte length.
    pub ramdisk_bytes: usize,
}

/// Result of restoring a KernelSU-, Magisk-, or APatch-patched `init_boot` / `boot` image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsuRestoreReport {
    /// Entries removed from the CPIO archive.
    pub removed: Vec<String>,
    /// Whether `init.real` (or `.backup/init`) was renamed back to `init`.
    pub restored_init_real: bool,
    /// Whether any Magisk `.backup/<entry>` file was restored.
    pub restored_magisk_backup: bool,
    /// Whether an APatch / KernelPatch kernel patch was stripped in-place.
    pub restored_apatch: bool,
    /// Detected foreign ramdisk manager prior to restoration.
    pub foreign_manager: &'static str,
    /// Output image byte length.
    pub bytes: usize,
}

/// Metadata recovered from an APatch / KernelPatch / FolkPatch patched ARM64 kernel image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApatchKernelInfo {
    /// Byte offset inside the uncompressed kernel `Image` where the appended `kpimg` begins.
    pub kp_offset: usize,
    /// Original 64-byte ARM64 `Image` header backed up inside the `kpimg` preset.
    pub header_backup: [u8; 64],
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
    const FORK_KO_NAMES: &[&[u8]] = &[
        b"kernelsu.ko",
        b"sukisu.ko",
        b"ksun.ko",
        b"rksu.ko",
        b"wildksu.ko",
        b"mksu.ko",
        b"kowsu.ko",
    ];
    let name = strip_leading_prefix(raw);
    if FORK_KO_NAMES.contains(&name) {
        return true;
    }
    for base in FORK_KO_NAMES {
        if let Some(without_ext) = name.strip_suffix(*base) {
            if let Some(prefix) = without_ext.strip_suffix(b"_") {
                if !prefix.is_empty()
                    && prefix
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                {
                    return true;
                }
            }
        }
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

fn is_raw_cpio(data: &[u8]) -> bool {
    data.len() >= 6 && (&data[..6] == b"070701" || &data[..6] == b"070702")
}

impl CpioArchive {
    /// Parses a `newc` (`070701`) or `crc` (`070702`) CPIO image, including concatenated archives.
    pub fn parse(bytes: &[u8]) -> Result<Self, KsuRamdiskError> {
        let mut entries = Vec::new();
        let mut pos = 0usize;
        let mut saw_trailer = false;
        while pos + 110 <= bytes.len() {
            let hdr = &bytes[pos..pos + 110];
            if &hdr[0..6] != b"070701" && &hdr[0..6] != b"070702" {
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
                while pos < bytes.len() && bytes[pos] == 0 {
                    pos += 1;
                }
                if is_raw_cpio(&bytes[pos..]) {
                    continue;
                }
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

    fn is_magisk_patched(&self) -> bool {
        if self.find(".backup/.magisk").is_some() {
            return true;
        }
        if self.find(".backup/.rmlist").is_some()
            && (self.find(".backup/init").is_some() || self.find("overlay.d").is_some())
        {
            return true;
        }
        if self.find(".backup/init").is_some() && self.find("init").is_some() {
            return true;
        }
        self.entries.iter().any(|e| {
            let n = strip_leading_prefix(&e.name);
            n.starts_with(b"overlay.d/sbin/magisk")
                || n.starts_with(b"overlay.d/sbin/kitsune")
                || n.starts_with(b"overlay.d/sbin/stub.xz")
                || n.starts_with(b"overlay.d/sbin/init-ld.xz")
                || n.starts_with(b"overlay.d/sbin/hidelist")
                || n == b"overlay.d/init.magisk.rc"
                || n == b"overlay.d/init.kitsune.rc"
                || n == b"overlay.d/init.alpha.rc"
                || n == b"sbin/magisk"
                || n == b"sbin/magisk32"
                || n == b"sbin/magisk64"
        })
    }

    fn magisk_stock_sha1(&self) -> Option<String> {
        let entry = self.find(".backup/.magisk")?;
        let text = String::from_utf8_lossy(&entry.data);
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("SHA1=") {
                let cleaned = rest.trim().trim_matches('"').trim_matches('\'');
                if valid_sha1_hex(cleaned) {
                    return Some(cleaned.to_ascii_lowercase());
                }
            }
        }
        None
    }
}

fn foreign_manager_label(ksu: bool, magisk: bool) -> &'static str {
    match (ksu, magisk) {
        (true, true) => "both",
        (true, false) => "kernelsu",
        (false, true) => "magisk",
        (false, false) => "none",
    }
}

fn parse_magisk_rmlist(data: &[u8]) -> Vec<Vec<u8>> {
    data.split(|&b| b == 0 || b == b'\n')
        .filter(|s| !s.is_empty())
        .map(|s| strip_leading_prefix(s).to_vec())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_kp_magic(b: &[u8]) -> bool {
    b.len() >= 6
        && b[0] == b'K'
        && b[1] == b'P'
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'k'
        && b[5] == 0
}

fn decode_b_imm26(insn: u32) -> Option<usize> {
    if (insn & 0xFC00_0000) != 0x1400_0000 {
        return None;
    }
    let raw = (insn & 0x03FF_FFFF) as i64;
    let signed = if (raw & 0x0200_0000) != 0 {
        raw - 0x0400_0000
    } else {
        raw
    };
    let off = signed.checked_mul(4)?;
    if off < 0x1000 {
        return None;
    }
    usize::try_from(off).ok()
}

/// Detects an APatch / KernelPatch / FolkPatch patched ARM64 kernel `Image` and recovers its
/// original 64-byte header backup and appended `kpimg` offset.
pub fn detect_apatch_kernel(plain: &[u8]) -> Option<ApatchKernelInfo> {
    if plain.len() < 0x2000 {
        return None;
    }
    let code0 = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
    let kp_offset = decode_b_imm26(code0)?;
    if kp_offset >= plain.len() || kp_offset < 0x1000 || !kp_offset.is_multiple_of(4) {
        return None;
    }
    let hdr_end = (kp_offset + 0x200).min(plain.len());
    let has_kp_magic = plain[kp_offset..hdr_end].windows(6).any(is_kp_magic);
    if !has_kp_magic {
        return None;
    }
    let preset_end = (kp_offset + 0x1000).min(plain.len());
    let mut at = kp_offset;
    while at + 64 <= preset_end {
        let cand = &plain[at..at + 64];
        if &cand[0x38..0x3C] == b"ARM\x64" && cand[0..4] != plain[0..4] {
            let img_sz = u64::from_le_bytes([
                cand[0x10], cand[0x11], cand[0x12], cand[0x13], cand[0x14], cand[0x15], cand[0x16],
                cand[0x17],
            ]);
            if (0x1000..=0x4000_0000).contains(&img_sz) {
                let mut header_backup = [0u8; 64];
                header_backup.copy_from_slice(cand);
                return Some(ApatchKernelInfo {
                    kp_offset,
                    header_backup,
                });
            }
        }
        at += 4;
    }
    None
}

/// Strips an APatch / KernelPatch / FolkPatch patch from an uncompressed ARM64 kernel `Image` in place.
pub fn unpatch_apatch_kernel(plain: &mut Vec<u8>) -> Option<ApatchKernelInfo> {
    let info = detect_apatch_kernel(plain)?;
    plain[0..64].copy_from_slice(&info.header_backup);
    plain.truncate(info.kp_offset);
    if let Some(pe_hdr) = crate::pe::parse(plain) {
        if let Some(img_hdr) = image::ImageHeader::parse(plain) {
            if let Ok(orig_sz) = u32::try_from(img_hdr.image_size) {
                let off = pe_hdr.size_of_image_offset;
                if off + 4 <= plain.len() {
                    let cur = u32::from_le_bytes([
                        plain[off],
                        plain[off + 1],
                        plain[off + 2],
                        plain[off + 3],
                    ]);
                    if cur > orig_sz {
                        plain[off..off + 4].copy_from_slice(&orig_sz.to_le_bytes());
                    }
                }
            }
        }
    }
    Some(info)
}

const KSU_GKI_SYMBOLS: &[&str] = &[
    "ksu_init",
    "ksu_core_exit",
    "ksu_handle_execveat",
    "ksu_handle_execveat_sucompat",
    "ksu_handle_faccessat",
    "ksu_handle_stat",
    "ksu_handle_setuid",
    "ksu_allowlist_init",
    "is_ksu_domain",
    "sukisu_init",
    "ksu_kpm_init",
    "ksu_handle_prctl",
];

/// Checks a parsed `Kallsyms` table for built-in KernelSU / SukiSU GKI symbols.
pub fn detect_ksu_gki_in_kallsyms(ks: &crate::kallsyms::Kallsyms) -> Option<&'static str> {
    KSU_GKI_SYMBOLS
        .iter()
        .copied()
        .find(|sym| ks.value_of(sym).is_some())
}

/// Checks an uncompressed ARM64 kernel `Image` for built-in KernelSU / SukiSU GKI symbols.
pub fn detect_ksu_gki_kernel(plain: &[u8]) -> Option<&'static str> {
    let tab = crate::ksymtab::Ksymtab::parse(plain).ok()?;
    let ks = crate::kallsyms::Kallsyms::parse(plain, &tab).ok()?;
    detect_ksu_gki_in_kallsyms(&ks)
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
    let (comp, plain) = if is_raw_cpio(img.ramdisk) {
        (Compression::Raw, img.ramdisk.to_vec())
    } else {
        let comp = Compression::detect(img.ramdisk);
        let plain = image::decompress(img.ramdisk)
            .map_err(|e| KsuRamdiskError::BadRamdisk(e.to_string()))?;
        (comp, plain)
    };
    let cpio = CpioArchive::parse(&plain)?;
    Ok((comp, plain, cpio))
}

/// Inspects a boot / `init_boot` image for KernelSU / Magisk / APatch / KSU-GKI modifications.
pub fn inspect_ksu_boot(data: &[u8]) -> Result<KsuInspectReport, KsuRamdiskError> {
    let img = BootImage::parse(data).map_err(|e| KsuRamdiskError::BadBootImage(e.to_string()))?;

    let mut apatch_patched = false;
    let mut ksu_gki_symbol: Option<&'static str> = None;
    if !img.kernel.is_empty() {
        let k_comp = Compression::detect(img.kernel);
        let plain_k = match k_comp {
            Compression::Raw => Some(std::borrow::Cow::Borrowed(img.kernel)),
            Compression::Gzip | Compression::Lz4Legacy | Compression::Lz4Frame => {
                image::decompress(img.kernel)
                    .ok()
                    .map(std::borrow::Cow::Owned)
            }
            _ => None,
        };
        if let Some(pk) = plain_k {
            if detect_apatch_kernel(&pk).is_some() {
                apatch_patched = true;
            } else {
                ksu_gki_symbol = detect_ksu_gki_kernel(&pk);
            }
        }
    }
    let ksu_gki_patched = ksu_gki_symbol.is_some();
    let foreign_kernel_manager = if apatch_patched {
        "apatch"
    } else if ksu_gki_patched {
        "kernelsu-gki"
    } else {
        "none"
    };

    if img.ramdisk.is_empty() {
        return Ok(KsuInspectReport {
            ksu_patched: false,
            magisk_patched: false,
            apatch_patched,
            ksu_gki_patched,
            foreign_manager: "none",
            foreign_kernel_manager,
            ksu_gki_symbol,
            has_init_real: false,
            has_magisk_backup_init: false,
            stock_sha1: None,
            compression: Compression::detect(img.ramdisk).as_str(),
            ramdisk_bytes: 0,
        });
    }
    let (comp, plain, cpio) = parse_ramdisk(&img)?;
    let ksu_patched = cpio.is_ksu_patched();
    let magisk_patched = cpio.is_magisk_patched();
    let has_init_real = cpio.find("init.real").is_some();
    let has_magisk_backup_init = cpio.find(".backup/init").is_some();
    let ksu_sha1 = cpio.find("stock_image.sha1").and_then(|e| {
        let s = String::from_utf8_lossy(&e.data).trim().to_string();
        valid_sha1_hex(&s).then_some(s)
    });
    let stock_sha1 = ksu_sha1.or_else(|| cpio.magisk_stock_sha1());
    Ok(KsuInspectReport {
        ksu_patched,
        magisk_patched,
        apatch_patched,
        ksu_gki_patched,
        foreign_manager: foreign_manager_label(ksu_patched, magisk_patched),
        foreign_kernel_manager,
        ksu_gki_symbol,
        has_init_real,
        has_magisk_backup_init,
        stock_sha1,
        compression: comp.as_str(),
        ramdisk_bytes: plain.len(),
    })
}

/// Strips KernelSU / Magisk / APatch modifications from a boot / `init_boot` image and preserves length.
pub fn restore_ksu_boot(data: &[u8]) -> Result<(Vec<u8>, KsuRestoreReport), KsuRamdiskError> {
    let img = BootImage::parse(data).map_err(|e| KsuRamdiskError::BadBootImage(e.to_string()))?;

    let mut restored_apatch = false;
    let mut new_kernel_buf: Option<Vec<u8>> = None;
    let mut ksu_gki_only = false;
    if !img.kernel.is_empty() {
        let k_comp = Compression::detect(img.kernel);
        let plain_k_opt = match k_comp {
            Compression::Raw => Some(img.kernel.to_vec()),
            Compression::Gzip | Compression::Lz4Legacy | Compression::Lz4Frame => {
                image::decompress(img.kernel).ok()
            }
            _ => None,
        };
        if let Some(mut plain_k) = plain_k_opt {
            if unpatch_apatch_kernel(&mut plain_k).is_some() {
                let recompressed = if matches!(k_comp, Compression::Raw) {
                    plain_k
                } else {
                    image::compress_matching_source(&plain_k, img.kernel, k_comp)
                        .map_err(|e| KsuRamdiskError::BadBootImage(e.to_string()))?
                };
                new_kernel_buf = Some(recompressed);
                restored_apatch = true;
            } else if detect_ksu_gki_kernel(&plain_k).is_some() {
                ksu_gki_only = true;
            }
        }
    }

    let (ramdisk_comp, mut cpio_opt, was_ksu, was_magisk) = if !img.ramdisk.is_empty() {
        match parse_ramdisk(&img) {
            Ok((comp, _plain, cpio)) => {
                let k = cpio.is_ksu_patched();
                let m = cpio.is_magisk_patched();
                (Some(comp), Some(cpio), k, m)
            }
            Err(e) if !restored_apatch => return Err(e),
            Err(_) => (None, None, false, false),
        }
    } else {
        (None, None, false, false)
    };

    if !was_ksu && !was_magisk && !restored_apatch {
        if ksu_gki_only {
            return Err(KsuRamdiskError::BadBootImage(
                "KernelSU GKI built-in kernel cannot be stripped in-place; provide a stock boot.img"
                    .into(),
            ));
        }
        return Err(KsuRamdiskError::NotKsuPatched);
    }

    let mut removed = Vec::new();
    let mut restored_init_real = false;
    let mut restored_magisk_backup = false;

    let mut new_ramdisk_buf: Option<Vec<u8>> = None;
    let mut ramdisk_emptied = false;

    if (was_ksu || was_magisk) && cpio_opt.is_some() {
        let mut cpio = cpio_opt.take().unwrap();
        if was_ksu {
            const REMOVE_NAMES: &[&str] = &[
                "kernelsu.ko",
                "sukisu.ko",
                "ksun.ko",
                "rksu.ko",
                "wildksu.ko",
                "mksu.ko",
                "kowsu.ko",
                "ksu_config",
                "ksu_block_modules",
                "allow_shell",
                "stock_image.sha1",
            ];
            let has_init_real = cpio.find("init.real").is_some();

            if has_init_real {
                let before_init = cpio.entries.len();
                cpio.entries
                    .retain(|e| strip_leading_prefix(&e.name) != b"init");
                if cpio.entries.len() < before_init {
                    removed.push("init".to_string());
                }
            }

            cpio.entries.retain(|e| {
                let normalized = strip_leading_prefix(&e.name);
                let keep = !is_ksu_ko_name(&e.name)
                    && !REMOVE_NAMES.iter().any(|n| normalized == n.as_bytes());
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
        }

        if was_magisk {
            let rm_paths = cpio
                .find(".backup/.rmlist")
                .map(|e| parse_magisk_rmlist(&e.data))
                .unwrap_or_default();

            let restore_targets: Vec<Vec<u8>> = cpio
                .entries
                .iter()
                .filter_map(|e| {
                    let norm = strip_leading_prefix(&e.name);
                    let rest = norm.strip_prefix(b".backup/")?;
                    if rest.is_empty() || rest == b".magisk" || rest == b".rmlist" {
                        return None;
                    }
                    Some(rest.to_vec())
                })
                .collect();

            const MAGISK_BIN_NAMES: &[&[u8]] = &[
                b"magisk",
                b"magisk32",
                b"magisk64",
                b"magiskinit",
                b"magiskpolicy",
                b"supolicy",
            ];

            cpio.entries.retain(|e| {
                let norm = strip_leading_prefix(&e.name);
                if let Some(rest) = norm.strip_prefix(b".backup/") {
                    let keep_backup = !rest.is_empty() && rest != b".magisk" && rest != b".rmlist";
                    if !keep_backup {
                        removed.push(String::from_utf8_lossy(&e.name).into_owned());
                    }
                    return keep_backup;
                }
                let drop_entry = norm == b".backup"
                    || norm == b"overlay.d"
                    || norm.starts_with(b"overlay.d/")
                    || MAGISK_BIN_NAMES.contains(&norm)
                    || rm_paths.iter().any(|r| r.as_slice() == norm)
                    || restore_targets.iter().any(|t| t.as_slice() == norm);
                if drop_entry {
                    removed.push(String::from_utf8_lossy(&e.name).into_owned());
                }
                !drop_entry
            });

            for entry in &mut cpio.entries {
                let norm = strip_leading_prefix(&entry.name);
                if let Some(rest) = norm.strip_prefix(b".backup/") {
                    let rest_owned = rest.to_vec();
                    if rest_owned == b"init" {
                        restored_init_real = true;
                    }
                    entry.name = rest_owned;
                    restored_magisk_backup = true;
                }
            }
        }

        if cpio.entries.is_empty() && img.header.kernel_size > 0 {
            ramdisk_emptied = true;
        } else if let Some(comp) = ramdisk_comp {
            let new_plain = cpio.serialize();
            let recompressed = image::compress_matching_source(&new_plain, img.ramdisk, comp)
                .map_err(|e| KsuRamdiskError::BadRamdisk(e.to_string()))?;
            new_ramdisk_buf = Some(recompressed);
        }
    }

    let out = if !restored_apatch && !ramdisk_emptied {
        if let Some(recompressed) = &new_ramdisk_buf {
            let ramdisk_slot = (img.header.ramdisk_size as usize).saturating_add(img.ramdisk_pad);
            if recompressed.len() <= ramdisk_slot
                && img.ramdisk_start() + ramdisk_slot <= data.len()
            {
                let mut out = data.to_vec();
                out[12..16].copy_from_slice(&(recompressed.len() as u32).to_le_bytes());
                let start = img.ramdisk_start();
                out[start..start + recompressed.len()].copy_from_slice(recompressed);
                out[start + recompressed.len()..start + ramdisk_slot].fill(0);
                out
            } else {
                img.rebuild_to_size(data, img.kernel, recompressed, data.len())
                    .map_err(|e| match e {
                        crate::bootimg::BootError::Truncated { need, have } => {
                            KsuRamdiskError::Overflow { need, have }
                        }
                        other => KsuRamdiskError::BadBootImage(other.to_string()),
                    })?
            }
        } else {
            data.to_vec()
        }
    } else {
        let k_slice = new_kernel_buf.as_deref().unwrap_or(img.kernel);
        let r_slice = if ramdisk_emptied {
            &[]
        } else {
            new_ramdisk_buf.as_deref().unwrap_or(img.ramdisk)
        };
        img.rebuild_to_size(data, k_slice, r_slice, data.len())
            .map_err(|e| match e {
                crate::bootimg::BootError::Truncated { need, have } => {
                    KsuRamdiskError::Overflow { need, have }
                }
                other => KsuRamdiskError::BadBootImage(other.to_string()),
            })?
    };

    let report = KsuRestoreReport {
        removed,
        restored_init_real,
        restored_magisk_backup,
        restored_apatch,
        foreign_manager: foreign_manager_label(was_ksu, was_magisk),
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

    fn build_v4_with_raw_ramdisk(ramdisk: &[u8]) -> Vec<u8> {
        let mut img_bytes = vec![0u8; 4096];
        img_bytes[0..8].copy_from_slice(b"ANDROID!");
        img_bytes[8..12].copy_from_slice(&0u32.to_le_bytes());
        img_bytes[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img_bytes[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img_bytes[40..44].copy_from_slice(&4u32.to_le_bytes());
        img_bytes.extend_from_slice(ramdisk);
        let pad_len = (4096 - (img_bytes.len() % 4096)) % 4096;
        img_bytes.resize(img_bytes.len() + pad_len + 4096, 0);
        let avb_off = img_bytes.len() - 64;
        img_bytes[avb_off..avb_off + 4].copy_from_slice(b"AVBf");
        img_bytes
    }

    #[test]
    fn inspects_and_restores_uncompressed_cpio_ramdisk() {
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init.real", 0o100755, b"STOCK_INIT"),
                mk_entry("init", 0o100755, b"KSU_INIT"),
                mk_entry("kernelsu.ko", 0o100755, b"KO"),
            ],
        };
        let raw_cpio = archive.serialize();
        let img = build_v4_with_raw_ramdisk(&raw_cpio);
        let before = inspect_ksu_boot(&img).expect("inspect raw cpio");
        assert!(before.ksu_patched);
        assert_eq!(before.compression, "raw");

        let (restored, report) = restore_ksu_boot(&img).expect("restore raw cpio");
        assert!(report.restored_init_real);
        let after = inspect_ksu_boot(&restored).expect("inspect restored raw cpio");
        assert!(!after.ksu_patched);
        assert_eq!(after.compression, "raw");
        let parsed = BootImage::parse(&restored).unwrap();
        assert!(is_raw_cpio(parsed.ramdisk));
        let cpio = CpioArchive::parse(parsed.ramdisk).unwrap();
        assert_eq!(cpio.find("init").unwrap().data, b"STOCK_INIT");
    }

    #[test]
    fn parses_and_preserves_concatenated_cpio_archives() {
        let first = CpioArchive {
            entries: vec![
                mk_entry("init.real", 0o100755, b"STOCK_INIT"),
                mk_entry("init", 0o100755, b"KSU_INIT"),
            ],
        };
        let second = CpioArchive {
            entries: vec![
                mk_entry("extra.txt", 0o100644, b"SECOND_ARCHIVE"),
                mk_entry("kernelsu.ko", 0o100755, b"KO"),
            ],
        };
        let mut combined = first.serialize();
        combined.extend_from_slice(&second.serialize());
        let img = build_v4_with_raw_ramdisk(&combined);
        let before = inspect_ksu_boot(&img).expect("inspect concatenated cpio");
        assert!(before.ksu_patched);

        let (restored, _) = restore_ksu_boot(&img).expect("restore concatenated cpio");
        let parsed = BootImage::parse(&restored).unwrap();
        let cpio = CpioArchive::parse(parsed.ramdisk).unwrap();
        assert_eq!(cpio.find("init").unwrap().data, b"STOCK_INIT");
        assert_eq!(cpio.find("extra.txt").unwrap().data, b"SECOND_ARCHIVE");
        assert!(cpio.find("kernelsu.ko").is_none());
    }

    #[test]
    fn parses_070702_cpio_magic() {
        let archive = CpioArchive {
            entries: vec![mk_entry("hello", 0o100644, b"CRC")],
        };
        let mut raw = archive.serialize();
        let mut i = 0usize;
        while i + 6 <= raw.len() {
            if &raw[i..i + 6] == b"070701" {
                raw[i..i + 6].copy_from_slice(b"070702");
            }
            i += 1;
        }
        let parsed = CpioArchive::parse(&raw).expect("070702 should parse");
        assert_eq!(parsed.find("hello").unwrap().data, b"CRC");
    }

    #[test]
    fn detects_and_strips_magisk_from_init_boot() {
        let sha1 = "0123456789abcdef0123456789abcdef01234567";
        let magisk_cfg = format!("KEEPVERITY=true\nKEEPFORCEENCRYPT=true\nSHA1={sha1}\n");
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init", 0o100755, b"MAGISKINIT"),
                mk_entry("init.magisk.rc", 0o100644, b"REMOVE_ME"),
                mk_entry("overlay.d", 0o040755, b""),
                mk_entry("overlay.d/init.magisk.rc", 0o100644, b"MAGISK_RC"),
                mk_entry("overlay.d/sbin/magisk64.xz", 0o100644, b"MAGISK64"),
                mk_entry(".backup", 0o040755, b""),
                mk_entry(".backup/.magisk", 0o100644, magisk_cfg.as_bytes()),
                mk_entry(".backup/.rmlist", 0o100644, b"init.magisk.rc\0"),
                mk_entry(".backup/init", 0o100755, b"STOCK_INIT"),
            ],
        };
        let img = build_v4_with_ramdisk(&archive);
        let before = inspect_ksu_boot(&img).expect("inspect magisk init_boot");
        assert!(!before.ksu_patched);
        assert!(before.magisk_patched);
        assert_eq!(before.foreign_manager, "magisk");
        assert!(before.has_magisk_backup_init);
        assert_eq!(before.stock_sha1.as_deref(), Some(sha1));

        let (restored, report) = restore_ksu_boot(&img).expect("restore magisk init_boot");
        assert!(report.restored_init_real);
        assert!(report.restored_magisk_backup);
        assert_eq!(report.foreign_manager, "magisk");

        let after = inspect_ksu_boot(&restored).expect("inspect restored magisk init_boot");
        assert!(!after.ksu_patched);
        assert!(!after.magisk_patched);
        assert_eq!(after.foreign_manager, "none");

        let parsed = BootImage::parse(&restored).unwrap();
        let plain = image::decompress(parsed.ramdisk).unwrap();
        let cpio = CpioArchive::parse(&plain).unwrap();
        assert_eq!(cpio.find("init").unwrap().data, b"STOCK_INIT");
        assert!(cpio.find(".backup/.magisk").is_none());
        assert!(cpio.find("overlay.d/sbin/magisk64.xz").is_none());
        assert!(cpio.find("init.magisk.rc").is_none());
    }

    #[test]
    fn strips_magisk_added_ramdisk_back_to_empty_on_boot_img() {
        let mut kernel = vec![0u8; 4096];
        kernel[0x38..0x3C].copy_from_slice(b"ARMd");
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init", 0o100755, b"MAGISKINIT"),
                mk_entry("overlay.d/sbin/magisk64.xz", 0o100644, b"MAGISK"),
                mk_entry(".backup", 0o040755, b""),
                mk_entry(".backup/.magisk", 0o100644, b"KEEPVERITY=true\n"),
                mk_entry(".backup/.rmlist", 0o100644, b"init\0"),
            ],
        };
        let ramdisk = archive.serialize();
        let mut img_bytes = vec![0u8; 4096];
        img_bytes[0..8].copy_from_slice(b"ANDROID!");
        img_bytes[8..12].copy_from_slice(&(kernel.len() as u32).to_le_bytes());
        img_bytes[12..16].copy_from_slice(&(ramdisk.len() as u32).to_le_bytes());
        img_bytes[20..24].copy_from_slice(&1584u32.to_le_bytes());
        img_bytes[40..44].copy_from_slice(&4u32.to_le_bytes());
        img_bytes.extend_from_slice(&kernel);
        img_bytes.extend_from_slice(&ramdisk);
        let pad = (4096 - (img_bytes.len() % 4096)) % 4096;
        img_bytes.resize(img_bytes.len() + pad + 4096, 0);
        let avb_off = img_bytes.len() - 64;
        img_bytes[avb_off..avb_off + 4].copy_from_slice(b"AVBf");

        let before = inspect_ksu_boot(&img_bytes).expect("inspect magisk boot");
        assert!(before.magisk_patched);

        let (restored, _) = restore_ksu_boot(&img_bytes).expect("restore magisk boot");
        assert_eq!(restored.len(), img_bytes.len());
        let parsed = BootImage::parse(&restored).unwrap();
        assert_eq!(parsed.header.ramdisk_size, 0);
        assert_eq!(parsed.kernel, &kernel[..]);
        let after = inspect_ksu_boot(&restored).expect("inspect restored boot");
        assert!(!after.magisk_patched);
        assert_eq!(after.foreign_manager, "none");
    }

    #[test]
    fn detects_and_strips_kitsune_magisk_variant() {
        let archive = CpioArchive {
            entries: vec![
                mk_entry("init", 0o100755, b"KITSUNE_INIT"),
                mk_entry("overlay.d/init.kitsune.rc", 0o100644, b"RC"),
                mk_entry(".backup/init", 0o100755, b"STOCK_INIT"),
            ],
        };
        let img = build_v4_with_ramdisk(&archive);
        let before = inspect_ksu_boot(&img).expect("inspect kitsune");
        assert!(before.magisk_patched);
        assert_eq!(before.foreign_manager, "magisk");

        let (restored, report) = restore_ksu_boot(&img).expect("restore kitsune");
        assert!(report.restored_magisk_backup);
        let after = inspect_ksu_boot(&restored).expect("inspect restored kitsune");
        assert_eq!(after.foreign_manager, "none");
    }

    #[test]
    fn detects_all_ksu_fork_ko_names() {
        for name in [
            "kernelsu.ko",
            "sukisu.ko",
            "ksun.ko",
            "rksu.ko",
            "wildksu.ko",
            "mksu.ko",
            "kowsu.ko",
            "android15-6.6_ksun.ko",
            "android14-6.1_sukisu.ko",
        ] {
            assert!(is_ksu_ko_name(name.as_bytes()), "expected match for {name}");
        }
        assert!(!is_ksu_ko_name(b"vendor_module.ko"));
    }

    #[test]
    fn detects_ksu_gki_symbols_in_kallsyms() {
        let stock = crate::kallsyms::Kallsyms::from_pairs(&[("_stext", 0x10000)]);
        assert_eq!(detect_ksu_gki_in_kallsyms(&stock), None);
        let gki = crate::kallsyms::Kallsyms::from_pairs(&[
            ("_stext", 0x10000),
            ("ksu_handle_execveat", 0x20000),
        ]);
        assert_eq!(
            detect_ksu_gki_in_kallsyms(&gki),
            Some("ksu_handle_execveat")
        );
    }

    #[test]
    fn detects_and_unpatches_apatch_kernel_in_boot_img() {
        let kp_offset = 0x4000usize;
        let mut stock_k = vec![0u8; kp_offset];
        stock_k[0..4].copy_from_slice(&0x1400_0001u32.to_le_bytes()); // original branch
        stock_k[0x10..0x18].copy_from_slice(&(kp_offset as u64).to_le_bytes());
        stock_k[0x38..0x3C].copy_from_slice(b"ARMd");
        let stock_hdr: [u8; 64] = stock_k[0..64].try_into().unwrap();

        let mut patched_k = stock_k.clone();
        patched_k.resize(kp_offset + 0x1000, 0);
        let b_insn = 0x1400_0000u32 | ((kp_offset as u32) / 4);
        patched_k[0..4].copy_from_slice(&b_insn.to_le_bytes());
        patched_k[kp_offset..kp_offset + 6].copy_from_slice(b"KP11k\0");
        patched_k[kp_offset + 0x100..kp_offset + 0x140].copy_from_slice(&stock_hdr);

        for comp in [Compression::Raw, Compression::Lz4Legacy] {
            let k_bytes = image::compress(&patched_k, comp).unwrap();
            let mut img = vec![0u8; 4096];
            img[0..8].copy_from_slice(b"ANDROID!");
            img[8..12].copy_from_slice(&(k_bytes.len() as u32).to_le_bytes());
            img[20..24].copy_from_slice(&1584u32.to_le_bytes());
            img[40..44].copy_from_slice(&4u32.to_le_bytes());
            img.extend_from_slice(&k_bytes);
            let pad = (4096 - (img.len() % 4096)) % 4096;
            img.resize(img.len() + pad + 4096, 0);
            let avb_off = img.len() - 64;
            img[avb_off..avb_off + 4].copy_from_slice(b"AVBf");

            let before = inspect_ksu_boot(&img).expect("inspect apatch");
            assert!(before.apatch_patched, "{comp:?}");
            assert_eq!(before.foreign_kernel_manager, "apatch");

            let (restored, rep) = restore_ksu_boot(&img).expect("restore apatch");
            assert!(rep.restored_apatch, "{comp:?}");
            assert_eq!(restored.len(), img.len());

            let after = inspect_ksu_boot(&restored).expect("inspect restored apatch");
            assert!(!after.apatch_patched, "{comp:?}");
            assert_eq!(after.foreign_kernel_manager, "none");

            let parsed = BootImage::parse(&restored).unwrap();
            let plain_after = image::decompress(parsed.kernel).unwrap();
            assert_eq!(plain_after.len(), stock_k.len());
            assert_eq!(&plain_after[0..64], &stock_hdr[..]);
        }
    }
}
