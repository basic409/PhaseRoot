// SPDX-License-Identifier: GPL-2.0-only
//! Exact, reversible removal of PhaseRoot patches from a kernel image or `boot.img`.
//!
//! In-place self-update without a stored stock image requires taking an already-patched
//! `boot.img`, restoring every entry hook and wiping the stub cave back to its original zeroed
//! bytes, and then injecting the new payload. This module performs that restoration without
//! relying on any offline backup.

use shared_abi::config::PatchConfig;

use crate::bootimg::BootImage;
use crate::hook::ADR_X10_IMM8;
use crate::image::{Compression, ImageHeader};
use crate::kallsyms::Kallsyms;
use crate::pe;

/// Reason an unpatch operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnpatchError {
    /// Input does not contain a valid `PatchConfig`.
    NotPatched,
    /// The embedded `PatchConfig` lacks a valid stub placement RVA.
    InvalidStubRva,
    /// The patch header has an invalid or unexpected layout.
    BadHeader,
    /// The kernel uses a compression format with no built-in encoder/decoder.
    UnsupportedCompression(&'static str),
    /// An I/O or image parsing / rebuilding error.
    ImageError(String),
}

impl core::fmt::Display for UnpatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotPatched => f.write_str("input image is not patched (no valid PatchConfig)"),
            Self::InvalidStubRva => f.write_str("PatchConfig has an invalid or unaligned stub_rva"),
            Self::BadHeader => f.write_str("kernel image header or symbol table is malformed"),
            Self::UnsupportedCompression(c) => write!(f, "unsupported kernel compression: {c}"),
            Self::ImageError(e) => write!(f, "image error: {e}"),
        }
    }
}

impl std::error::Error for UnpatchError {}

/// Summary of what an unpatch operation restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpatchReport {
    /// Stub placement RVA that was cleared.
    pub stub_rva: usize,
    /// Size in bytes of the cave region cleared.
    pub cave_len: usize,
    /// Whether the restored cave was a `.text` cave (`true`) or `.rodata` tail (`false`).
    pub is_text_cave: bool,
    /// Number of entry hooks restored (main + auxiliary).
    pub hooks_restored: usize,
    /// Whether `avc_denied + 0x24` was restored.
    pub avc_restored: bool,
    /// Whether boot-time ROX mapping patches were reverted.
    pub rox_reverted: bool,
}

/// Locate a valid sealed `PatchConfig` in `plain`, returning `(offset, config)`.
pub fn find_patch_config(plain: &[u8]) -> Option<(usize, PatchConfig)> {
    let magic = shared_abi::MAGIC.to_le_bytes();
    let size = shared_abi::SIZE;
    let mut at = 0usize;
    while at + size <= plain.len() {
        if plain[at..at + 4] == magic {
            if let Ok(cfg) = PatchConfig::from_bytes(&plain[at..at + size]) {
                return Some((at, cfg));
            }
        }
        at += 4;
    }
    None
}

fn rd_u32(buf: &[u8], at: usize) -> Option<u32> {
    let b = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn wr_u32(buf: &mut [u8], at: usize, val: u32) -> bool {
    if at + 4 <= buf.len() {
        buf[at..at + 4].copy_from_slice(&val.to_le_bytes());
        true
    } else {
        false
    }
}

fn decode_b_target(pc: usize, insn: u32) -> Option<usize> {
    if (insn & 0xFC00_0000) != 0x1400_0000 {
        return None;
    }
    let imm = (insn & 0x03FF_FFFF) as i64;
    let signed = if imm & 0x0200_0000 != 0 {
        imm - 0x0400_0000
    } else {
        imm
    };
    let target = (pc as i64).checked_add(signed * 4)?;
    usize::try_from(target).ok()
}

fn decode_bl_target(pc: usize, insn: u32) -> Option<usize> {
    if (insn & 0xFC00_0000) != 0x9400_0000 {
        return None;
    }
    let imm = (insn & 0x03FF_FFFF) as i64;
    let signed = if imm & 0x0200_0000 != 0 {
        imm - 0x0400_0000
    } else {
        imm
    };
    let target = (pc as i64).checked_add(signed * 4)?;
    usize::try_from(target).ok()
}

fn decode_adrp(pc: usize, insn: u32) -> Option<usize> {
    if (insn & 0x9F00_0000) != 0x9000_0000 {
        return None;
    }
    let immlo = ((insn >> 29) & 3) as i64;
    let immhi = ((insn >> 5) & 0x7FFFF) as i64;
    let mut imm = (immhi << 2) | immlo;
    if imm & (1 << 20) != 0 {
        imm -= 1 << 21;
    }
    let target = (pc as i64 & !0xFFF).checked_add(imm << 12)?;
    usize::try_from(target).ok()
}

fn encode_bl(pc: usize, target: usize) -> Option<u32> {
    let diff = (target as i64).checked_sub(pc as i64)?;
    if diff % 4 != 0 {
        return None;
    }
    let off = diff / 4;
    if !(-(1 << 25)..(1 << 25)).contains(&off) {
        return None;
    }
    Some(0x9400_0000 | ((off as u32) & 0x03FF_FFFF))
}

fn encode_adrp(pc: usize, target: usize, rd: u32) -> Option<u32> {
    let diff = (target as i64).checked_sub((pc as i64) & !0xFFF)?;
    if diff & 0xFFF != 0 {
        return None;
    }
    let pages = diff >> 12;
    if !(-(1 << 20)..(1 << 20)).contains(&pages) {
        return None;
    }
    let immlo = ((pages & 3) as u32) << 29;
    let immhi = (((pages >> 2) & 0x7FFFF) as u32) << 5;
    Some(0x9000_0000 | immlo | immhi | (rd & 0x1F))
}

fn fn_end(ks: &Kallsyms, start: usize) -> usize {
    ks.next_code_symbol(start)
        .unwrap_or(start.saturating_add(0x10000))
}

/// Reverses the `RodataTail` boot-time ROX mapping patches applied by [`crate::rox_map`].
fn revert_rodata_rox(plain: &mut [u8], ks: &Kallsyms, stub_rva: usize) -> bool {
    let get = |name: &str| ks.value_of(name).map(|v| v as usize);
    let (Some(map_kernel), Some(map_kernel_segment), Some(mark_rodata_ro)) = (
        get("map_kernel").or_else(|| get("paging_init")),
        get("map_kernel_segment"),
        get("mark_rodata_ro"),
    ) else {
        return false;
    };
    let init_begin = get("__init_begin").or_else(|| get("__inittext_begin"));
    let (Some(init_begin), Some(inittext_begin), Some(inittext_end)) =
        (init_begin, get("__inittext_begin"), get("__inittext_end"))
    else {
        return false;
    };
    if inittext_end <= inittext_begin
        || inittext_end - inittext_begin < crate::rox_map::TRAMPOLINE_SIZE
    {
        return false;
    }
    let slot = (inittext_end - crate::rox_map::TRAMPOLINE_SIZE) & !0xF;

    let mut reverted_any = false;

    // 1. Restore `BL slot` inside `map_kernel` back to `BL map_kernel_segment`.
    if map_kernel > 0 && map_kernel < plain.len() {
        let end = fn_end(ks, map_kernel).min(plain.len());
        let mut hits = Vec::new();
        let mut pc = map_kernel;
        while pc + 4 <= end {
            if let Some(insn) = rd_u32(plain, pc) {
                if decode_bl_target(pc, insn) == Some(slot) {
                    hits.push(pc);
                }
            }
            pc += 4;
        }
        if hits.len() == 1 {
            if let Some(restored) = encode_bl(hits[0], map_kernel_segment) {
                if wr_u32(plain, hits[0], restored) {
                    reverted_any = true;
                }
            }
        }
    }

    // 2. Restore `ADRP rd, stub_rva` inside `mark_rodata_ro` back to `ADRP rd, __init_begin`.
    if mark_rodata_ro > 0 && mark_rodata_ro < plain.len() {
        let end = fn_end(ks, mark_rodata_ro).min(plain.len());
        let mut hits = Vec::new();
        let mut pc = mark_rodata_ro;
        while pc + 4 <= end {
            if let Some(insn) = rd_u32(plain, pc) {
                if decode_adrp(pc, insn) == Some(stub_rva) {
                    hits.push((pc, insn & 0x1F));
                }
            }
            pc += 4;
        }
        if hits.len() == 1 {
            let (site, rd) = hits[0];
            if let Some(restored) = encode_adrp(site, init_begin, rd) {
                if wr_u32(plain, site, restored) {
                    reverted_any = true;
                }
            }
        }
    }

    // 3. Zero the init.text trampoline slot.
    if slot + crate::rox_map::TRAMPOLINE_SIZE <= plain.len() {
        for b in &mut plain[slot..slot + crate::rox_map::TRAMPOLINE_SIZE] {
            *b = 0;
        }
        reverted_any = true;
    }
    reverted_any
}

/// Restores a patched uncompressed kernel image in place to its pre-patch state.
pub fn unpatch_kernel(plain: &mut [u8], ks: &Kallsyms) -> Result<UnpatchReport, UnpatchError> {
    let (cfg_off, cfg) = find_patch_config(plain).ok_or(UnpatchError::NotPatched)?;
    let stub_rva = usize::try_from(cfg.stub_rva()).map_err(|_| UnpatchError::InvalidStubRva)?;
    if stub_rva == 0 || stub_rva % 4 != 0 || stub_rva >= plain.len() {
        return Err(UnpatchError::InvalidStubRva);
    }
    if cfg_off + shared_abi::SIZE > plain.len() {
        return Err(UnpatchError::InvalidStubRva);
    }

    let text_lo = ks
        .value_of("_stext")
        .map(|v| v as usize)
        .ok_or(UnpatchError::BadHeader)?;
    let text_hi = ks
        .value_of("__start_rodata")
        .map(|v| v as usize)
        .ok_or(UnpatchError::BadHeader)?;
    if text_hi <= text_lo || text_hi > plain.len() {
        return Err(UnpatchError::BadHeader);
    }

    let init_begin = ks
        .value_of("__init_begin")
        .or_else(|| ks.value_of("__inittext_begin"))
        .map(|v| v as usize)
        .ok_or(UnpatchError::BadHeader)?;
    let end_sym = ks.value_of("_end").map(|v| v as usize);
    let edata_sym = ks.value_of("_edata").map(|v| v as usize);
    let is_tail_append = end_sym.is_some_and(|e| stub_rva >= e);
    let cfi_jt_start = ks.value_of("__cfi_jt_start").map(|v| v as usize);

    let (hole_end, is_text_cave) = if is_tail_append {
        (plain.len(), true)
    } else if stub_rva >= text_lo && stub_rva < text_hi {
        let bound = match cfi_jt_start {
            Some(jt) if stub_rva < jt && jt <= text_hi => jt,
            _ => text_hi,
        };
        (bound, true)
    } else if stub_rva >= text_hi && stub_rva < init_begin {
        (init_begin, false)
    } else if stub_rva + 64 <= plain.len() {
        // Synthetic fixtures without `.text`/`.rodata` layout symbols: derive bound from stub_rva.
        ((stub_rva + 4096).min(plain.len()), true)
    } else {
        return Err(UnpatchError::InvalidStubRva);
    };

    // Ensure `cave_end` spans the entire hole (Text: `__start_rodata`; RodataTail: `__init_begin`).
    let cave_end = hole_end;
    if cave_end <= stub_rva || cave_end > plain.len() {
        return Err(UnpatchError::InvalidStubRva);
    }

    let mut hooks_restored = 0usize;

    // 1. Restore the primary entry hook recorded in `PatchConfig::hook()`.
    let hook = cfg.hook();
    if hook.is_configured() {
        let entry = hook.entry_rva as usize;
        if entry + 8 <= plain.len() {
            let w0 = rd_u32(plain, entry).unwrap_or(0);
            let w1 = rd_u32(plain, entry + 4).unwrap_or(0);
            if w0 == ADR_X10_IMM8 {
                if let Some(tgt) = decode_b_target(entry + 4, w1) {
                    if tgt >= stub_rva && tgt < cave_end {
                        if !wr_u32(plain, entry, hook.displaced0)
                            || !wr_u32(plain, entry + 4, hook.displaced1)
                        {
                            return Err(UnpatchError::BadHeader);
                        }
                        hooks_restored += 1;
                    }
                }
            }
        }
    }

    // 2. Restore `avc_denied + 0x24` if it branches into the cave and matches V64InlineDeny24 shape.
    let mut avc_restored = false;
    if let Some(avc_rva) = ks.value_of("avc_denied").map(|v| v as usize) {
        let site = avc_rva + 0x24;
        let has_ret_shape = rd_u32(plain, avc_rva + 0x20) == Some(0xD65F_03C0)
            || rd_u32(plain, avc_rva + 0x28) == Some(0xD65F_03C0);
        if has_ret_shape && site + 4 <= plain.len() {
            if let Some(insn) = rd_u32(plain, site) {
                if let Some(tgt) = decode_b_target(site, insn) {
                    if tgt >= stub_rva && tgt < cave_end && wr_u32(plain, site, 0x1280_0180) {
                        avc_restored = true;
                    }
                }
            }
        }
        // Shape B (9-arg avc_denied): entry hooked via `adr x10,#8; b stub` and restored by step 3.
        if !avc_restored
            && avc_rva + 8 <= plain.len()
            && rd_u32(plain, avc_rva) == Some(ADR_X10_IMM8)
        {
            if let Some(insn) = rd_u32(plain, avc_rva + 4) {
                if let Some(tgt) = decode_b_target(avc_rva + 4, insn) {
                    if tgt >= stub_rva && tgt < cave_end {
                        avc_restored = true;
                    }
                }
            }
        }
    }

    // 3. Restore every auxiliary entry hook by scanning stock-resume trampoline templates in
    //    the cave: `[bti c, displaced0, displaced1, b <resume>]`.
    let mut pc = stub_rva;
    while pc + 16 <= cave_end {
        let w0 = rd_u32(plain, pc).unwrap_or(0);
        if w0 == 0xD503_245F {
            let w1 = rd_u32(plain, pc + 4).unwrap_or(0);
            let w2 = rd_u32(plain, pc + 8).unwrap_or(0);
            let w3 = rd_u32(plain, pc + 12).unwrap_or(0);
            if let Some(resume) = decode_b_target(pc + 12, w3) {
                if resume >= 8 {
                    let entry = resume - 8;
                    let in_text = (entry >= text_lo && entry < text_hi)
                        || (text_lo == 0 && entry + 8 <= plain.len());
                    let outside_cave = entry + 8 <= stub_rva || entry >= cave_end;
                    if in_text && outside_cave && entry + 8 <= plain.len() {
                        let e0 = rd_u32(plain, entry).unwrap_or(0);
                        let e1 = rd_u32(plain, entry + 4).unwrap_or(0);
                        if e0 == ADR_X10_IMM8 {
                            if let Some(tgt) = decode_b_target(entry + 4, e1) {
                                if tgt >= stub_rva && tgt < cave_end {
                                    wr_u32(plain, entry, w1);
                                    wr_u32(plain, entry + 4, w2);
                                    hooks_restored += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        pc += 4;
    }

    // 4. Revert boot-time ROX mapping patches for `.rodata`-tail or tail-append caves.
    let rox_reverted = if is_tail_append {
        revert_tail_rox(plain, ks)
    } else if !is_text_cave {
        revert_rodata_rox(plain, ks, stub_rva)
    } else {
        false
    };

    // 5. Clear the entire cave region back to zero bytes.
    for b in &mut plain[stub_rva..cave_end] {
        *b = 0;
    }

    // 5b. TailAppend: restore ImageHeader.image_size and PE SizeOfImage to `_end`, then truncate
    //     back to `_edata`.
    let mut out_len = plain.len();
    if is_tail_append {
        if let Some(end_val) = end_sym {
            if let Some(ih) = ImageHeader::parse(plain) {
                let _ = ih;
            }
            if plain.len() >= 0x18 {
                plain[0x10..0x18].copy_from_slice(&(end_val as u64).to_le_bytes());
            }
            if let Some(p) = pe::parse(plain) {
                let pe_off = p.size_of_image_offset;
                if pe_off + 4 <= plain.len() {
                    plain[pe_off..pe_off + 4].copy_from_slice(&(end_val as u32).to_le_bytes());
                }
            }
        }
        if let Some(edata) = edata_sym {
            if edata <= plain.len() {
                out_len = edata;
            }
        }
    }

    // 6. Double-check no valid PatchConfig remains.
    if find_patch_config(&plain[..out_len]).is_some() {
        return Err(UnpatchError::NotPatched);
    }

    Ok(UnpatchReport {
        stub_rva,
        cave_len: cave_end - stub_rva,
        is_text_cave,
        hooks_restored,
        avc_restored,
        rox_reverted,
    })
}

/// Reverses the `TailAppend` boot-time ROX mapping patches applied by
/// [`crate::rox_map::plan_tail_rox_patches`].
fn revert_tail_rox(plain: &mut [u8], ks: &Kallsyms) -> bool {
    let get = |name: &str| ks.value_of(name).map(|v| v as usize);
    let (Some(map_kernel), Some(map_kernel_segment)) = (
        get("map_kernel").or_else(|| get("paging_init")),
        get("map_kernel_segment"),
    ) else {
        return false;
    };
    let (Some(inittext_begin), Some(inittext_end)) =
        (get("__inittext_begin"), get("__inittext_end"))
    else {
        return false;
    };
    if inittext_end <= inittext_begin
        || inittext_end - inittext_begin < crate::rox_map::TAIL_TRAMPOLINE_SIZE
    {
        return false;
    }
    let slot = (inittext_end - crate::rox_map::TAIL_TRAMPOLINE_SIZE) & !0xF;
    let mut reverted_any = false;

    if map_kernel > 0 && map_kernel < plain.len() {
        let end = fn_end(ks, map_kernel).min(plain.len());
        let mut hits = Vec::new();
        let mut pc = map_kernel;
        while pc + 4 <= end {
            if let Some(insn) = rd_u32(plain, pc) {
                if decode_bl_target(pc, insn) == Some(slot) {
                    hits.push(pc);
                }
            }
            pc += 4;
        }
        if hits.len() == 1 {
            if let Some(restored) = encode_bl(hits[0], map_kernel_segment) {
                if wr_u32(plain, hits[0], restored) {
                    reverted_any = true;
                }
            }
        }
    }
    if slot + crate::rox_map::TAIL_TRAMPOLINE_SIZE <= plain.len() {
        for b in &mut plain[slot..slot + crate::rox_map::TAIL_TRAMPOLINE_SIZE] {
            *b = 0;
        }
        reverted_any = true;
    }
    reverted_any
}

/// Restores a patched full `boot.img` back to its pre-patch state, preserving exact length.
pub fn unpatch_boot_image(data: &[u8]) -> Result<(Vec<u8>, UnpatchReport), UnpatchError> {
    let img = BootImage::parse(data).map_err(|e| UnpatchError::ImageError(e.to_string()))?;
    if img.kernel.is_empty() {
        return Err(UnpatchError::NotPatched);
    }
    let comp = Compression::detect(img.kernel);
    let plain_cow = match comp {
        Compression::Raw => std::borrow::Cow::Borrowed(img.kernel),
        Compression::Gzip | Compression::Lz4Frame | Compression::Lz4Legacy => {
            let plain = crate::image::decompress(img.kernel)
                .map_err(|e| UnpatchError::ImageError(e.to_string()))?;
            std::borrow::Cow::Owned(plain)
        }
        other => return Err(UnpatchError::UnsupportedCompression(other.as_str())),
    };
    let mut patched_kernel = plain_cow.into_owned();
    let tab = crate::ksymtab::Ksymtab::parse(&patched_kernel)
        .map_err(|e| UnpatchError::ImageError(e.to_string()))?;
    let ks = Kallsyms::parse(&patched_kernel, &tab)
        .map_err(|e| UnpatchError::ImageError(e.to_string()))?;
    let report = unpatch_kernel(&mut patched_kernel, &ks)?;
    if let Some(end_val) = ks.value_of("_end") {
        if report.stub_rva >= end_val as usize {
            if let Some(edata) = ks.value_of("_edata") {
                if (edata as usize) <= patched_kernel.len() {
                    patched_kernel.truncate(edata as usize);
                }
            }
        }
    }

    let out = if matches!(comp, Compression::Raw) {
        img.rebuild_to_size(data, &patched_kernel, img.ramdisk, data.len())
            .map_err(|e| UnpatchError::ImageError(e.to_string()))?
    } else {
        let recompressed =
            crate::image::compress_matching_source(&patched_kernel, img.kernel, comp)
                .map_err(|e| UnpatchError::ImageError(e.to_string()))?;
        img.rebuild_to_size(data, &recompressed, img.ramdisk, data.len())
            .map_err(|e| UnpatchError::ImageError(e.to_string()))?
    };

    Ok((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hook::encode_b;

    #[test]
    fn rejects_unpatched_buffer() {
        let buf = vec![0u8; 8192];
        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x1000),
            ("__start_rodata", 0x4000),
            ("__init_begin", 0x5000),
        ]);
        assert_eq!(
            unpatch_kernel(&mut { buf }, &ks),
            Err(UnpatchError::NotPatched)
        );
    }

    #[test]
    fn restores_main_and_aux_hooks_and_clears_cave() {
        let mut plain = vec![0u8; 0x8000];
        // Layout: _stext=0x1000, __start_rodata=0x4000, cave 0x3000..0x4000
        let stub = 0x3000usize;
        let main_entry = 0x1100usize;
        let aux_entry = 0x1200usize;
        let displaced_main = [0xD503_233Fu32, 0xD105_43FFu32];
        let displaced_aux = [0xD503_233Fu32, 0xA9BF_7BFDu32];

        // Write sealed PatchConfig at stub + 0x100
        let mut cfg = PatchConfig::placeholder();
        cfg.fast_fail_key = 0x1234_5678_9ABC_DEF0;
        cfg.verify_key = [7u8; 32];
        cfg.set_stub_rva(stub as u64);
        cfg.set_hook(&shared_abi::config::HookDescriptor {
            entry_rva: main_entry as u64,
            displaced0: displaced_main[0],
            displaced1: displaced_main[1],
            resume_rva: (main_entry + 8) as u64,
        });
        cfg.seal();
        plain[stub + 0x100..stub + 0x100 + shared_abi::SIZE].copy_from_slice(&cfg.to_bytes());

        // Patch main entry: adr x10, #8; b stub
        let b_main = encode_b(main_entry + 4, stub).unwrap();
        plain[main_entry..main_entry + 4].copy_from_slice(&ADR_X10_IMM8.to_le_bytes());
        plain[main_entry + 4..main_entry + 8].copy_from_slice(&b_main.to_le_bytes());

        // Patch aux entry: adr x10, #8; b (stub + 0x40)
        let aux_stub = stub + 0x40;
        wr_u32(&mut plain, aux_stub, 0xD503_245F);
        wr_u32(&mut plain, aux_stub + 4, displaced_aux[0]);
        wr_u32(&mut plain, aux_stub + 8, displaced_aux[1]);
        let resume_b = encode_b(aux_stub + 12, aux_entry + 8).unwrap();
        wr_u32(&mut plain, aux_stub + 12, resume_b);
        let b_aux = encode_b(aux_entry + 4, aux_stub).unwrap();
        wr_u32(&mut plain, aux_entry, ADR_X10_IMM8);
        wr_u32(&mut plain, aux_entry + 4, b_aux);

        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x1000),
            ("__start_rodata", 0x4000),
            ("__init_begin", 0x5000),
        ]);
        let rep = unpatch_kernel(&mut plain, &ks).expect("unpatch should succeed");
        assert_eq!(rep.stub_rva, stub);
        assert_eq!(rep.cave_len, 0x1000);
        assert_eq!(rep.hooks_restored, 2);
        assert!(rep.is_text_cave);
        assert_eq!(rd_u32(&plain, main_entry), Some(displaced_main[0]));
        assert_eq!(rd_u32(&plain, main_entry + 4), Some(displaced_main[1]));
        assert_eq!(rd_u32(&plain, aux_entry), Some(displaced_aux[0]));
        assert_eq!(rd_u32(&plain, aux_entry + 4), Some(displaced_aux[1]));
        assert!(plain[stub..0x4000].iter().all(|&b| b == 0));
        assert!(find_patch_config(&plain).is_none());
    }

    #[test]
    fn restores_bti_shifted_hook_at_plus_four() {
        let mut plain = vec![0u8; 0x8000];
        let stub = 0x3000usize;
        let fn_entry = 0x1100usize;
        let hook_at = fn_entry + 4;
        let displaced = [0xD503_233Fu32, 0xD101_03FFu32];

        // Leading `bti c` stays untouched at fn_entry.
        wr_u32(&mut plain, fn_entry, 0xD503_245F);
        let b_main = encode_b(hook_at + 4, stub).unwrap();
        wr_u32(&mut plain, hook_at, ADR_X10_IMM8);
        wr_u32(&mut plain, hook_at + 4, b_main);

        let mut cfg = PatchConfig::placeholder();
        cfg.fast_fail_key = 0x1234_5678_9ABC_DEF0;
        cfg.verify_key = [7u8; 32];
        cfg.set_stub_rva(stub as u64);
        cfg.set_hook(&shared_abi::config::HookDescriptor {
            entry_rva: hook_at as u64,
            displaced0: displaced[0],
            displaced1: displaced[1],
            resume_rva: (hook_at + 8) as u64,
        });
        cfg.seal();
        plain[stub + 0x100..stub + 0x100 + shared_abi::SIZE].copy_from_slice(&cfg.to_bytes());

        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x1000),
            ("__start_rodata", 0x4000),
            ("__init_begin", 0x5000),
        ]);
        let rep = unpatch_kernel(&mut plain, &ks).expect("unpatch should succeed");
        assert_eq!(rep.hooks_restored, 1);
        assert_eq!(rd_u32(&plain, fn_entry), Some(0xD503_245F));
        assert_eq!(rd_u32(&plain, hook_at), Some(displaced[0]));
        assert_eq!(rd_u32(&plain, hook_at + 4), Some(displaced[1]));
    }
}
