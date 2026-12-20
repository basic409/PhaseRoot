// SPDX-License-Identifier: GPL-2.0-only
//! Inject the kernel payload (stub) and device-specific configuration into `boot.img`.
//!
//! # Three invariants that must hold simultaneously
//!
//! 1. **Avoid `.bss` zeroing**: The stub must land on a page boundary **after** the
//!    kernel's memory footprint (the maximum of `Image` header `image_size`, PE
//!    `SizeOfImage`, and on-file `kernel_size`), otherwise `head.S` will wipe it
//!    when zeroing `__bss_start..__bss_stop`.
//! 2. **Raise `image_size`**: This step ensures early page tables / bootloaders
//!    include the stub's pages in contiguous kernel memory; it is separate from
//!    "avoiding zeroing" above and must not be conflated with it.
//! 3. **Overwrite config in place**: The trampoline references the `__patch_config`
//!    symbol directly via `adrp`+`add`, so the config must be written into the slot
//!    **inside** the payload; appending it after the payload writes dead data that
//!    nothing ever reads.
//!
//! # Total partition length
//!
//! The tail of `boot.img` may contain AVB structures and a 64 B footer; growing
//! the image breaks both partition length and hash verification. Therefore this
//! module guarantees `out.len() == original.len()`:
//!
//! * Without ramdisk: The stub and its page-alignment padding directly overwrite
//!   existing trailing zero padding, leaving all other bytes at their exact offsets;
//! * With ramdisk: The ramdisk (and v4 `boot_signature`) shift backward by `growth`,
//!   consuming space strictly from the pure-zero region after the ramdisk and before
//!   trailing metadata; if insufficient space exists, injection is rejected.

use shared_abi::config::{PatchConfig, SIZE as CONFIG_SIZE};

use crate::bootimg::BootImage;
use crate::image::{Compression, ImageHeader};
use crate::pe;

/// Minimum injection alignment (also the default). Anything below one page breaks the `Image` page-granularity contract.
pub const DEFAULT_ALIGN: usize = 4096;

/// Offset of the `image_size` field in the kernel `Image` header.
const IMAGE_SIZE_OFF: usize = 16;

/// Injection plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectPlan {
    /// Start offset of the `kernel` payload in the image file.
    pub payload_start: usize,
    /// `kernel_size` before injection.
    pub kernel_size_before: u32,
    /// `kernel_size` after injection (excluding page-alignment padding).
    pub kernel_size_after: u32,
    /// Stub offset within the `kernel` payload (page-aligned).
    pub stub_offset: usize,
    /// Config block offset within the `kernel` payload (`= stub_offset + config_slot`).
    pub config_offset: usize,
    /// Config block offset inside the stub.
    pub config_slot: usize,
    /// `image_size` before injection (max of `Image` header and PE `SizeOfImage`).
    pub image_size_before: u64,
    /// `image_size` after injection.
    pub image_size_after: u64,
    /// Page-alignment zero padding appended after the stub to position the ramdisk.
    pub new_kernel_pad: usize,
    /// Original padding between `kernel` and ramdisk in the input image.
    pub old_kernel_pad: usize,
    /// Recomputed page-alignment padding between ramdisk and v4 `boot_signature` after injection.
    pub new_ramdisk_pad: usize,
    /// Original padding between ramdisk and `boot_signature` in the input image.
    pub old_ramdisk_pad: usize,
    /// Trailing zero padding consumed after the ramdisk to absorb growth and preserve partition length.
    pub consumed_tail_pad: usize,
    /// Offset of PE `SizeOfImage` within the payload (`Some` when a PE header is present).
    pub pe_size_offset: Option<usize>,
}

impl InjectPlan {
    /// Net growth of the kernel region (`kernel_size` + both page-alignment pads).
    #[must_use]
    pub fn growth(&self) -> usize {
        let after = self.kernel_size_after as usize + self.new_kernel_pad + self.new_ramdisk_pad;
        let before = self.kernel_size_before as usize + self.old_kernel_pad + self.old_ramdisk_pad;
        after.saturating_sub(before)
    }
}

/// Injection error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InjectError {
    /// Image has no kernel payload.
    NoKernel,
    /// Invalid alignment (must be >= 4096 and a power of two).
    BadAlign(usize),
    /// Kernel is a compressed stream; cannot append raw payload directly.
    CompressedKernel(&'static str),
    /// Config slot signature not found in stub.
    NoConfigSlot,
    /// Multiple config slot signatures found in stub; cannot determine where to overwrite.
    AmbiguousConfigSlot,
    /// Config slot extends beyond stub bounds.
    ConfigSlotOutOfRange,
    /// The 8-byte signature in the stub lands on a non-8-byte-aligned offset.
    ConfigSlotMisaligned(usize),
    /// Config block length is not 512 B.
    BadConfigLength(usize),
    /// Size calculation overflow (malformed `Image`/PE header).
    Overflow(&'static str),
    /// Entry hook address exceeds kernel payload bounds.
    EntryOutOfKernel {
        /// Entry address (RVA within payload).
        entry: usize,
        /// Kernel payload length.
        kernel_size: usize,
    },
    /// Entry hook stub target does not match the injection plan.
    HookStubMismatch {
        /// Stub target recorded in the hook patch.
        hook_stub: usize,
        /// Stub target computed by the injection plan.
        planned_stub: usize,
    },
    /// `.text` hole start is not page-aligned.
    HoleMisaligned {
        /// Hole start offset.
        at: usize,
    },
    /// `.text` hole capacity is insufficient.
    HoleTooSmall {
        /// Hole start offset.
        at: usize,
        /// Required payload length.
        need: usize,
        /// Available hole length.
        have: usize,
    },
    /// Entry falls inside the `.text` hole (patch would overwrite itself).
    EntryInHole {
        /// Entry address.
        entry: usize,
        /// Hole start offset.
        hole_at: usize,
    },
    /// Displaced instructions recorded in the entry hook do not match the actual bytes in the image.
    HookDisplacedMismatch {
        /// Entry address.
        entry: usize,
        /// Actual instructions in the image.
        image: [u32; 2],
        /// Instructions recorded in the hook patch.
        hook: [u32; 2],
    },
    /// Extra kernel hook expected original instructions do not match actual image bytes.
    ExtraHookMismatch {
        /// Hook name.
        name: String,
        /// RVA within payload.
        at: usize,
    },
    /// `kernel_size` exceeds 32-bit field range.
    KernelSizeTooLarge(usize),
    /// Target write region is non-zero in the original image; proceeding would overwrite stock metadata.
    TargetNotZero {
        /// Relative offset within payload.
        offset: usize,
        /// Relative offset of the first non-zero byte in that region.
        first_nonzero: usize,
    },
    /// Insufficient trailing zero padding after ramdisk to absorb growth; forcing would corrupt trailing structures.
    NoRoomForGrowth {
        /// Required bytes.
        need: usize,
        /// Contiguous zero bytes actually available.
        gap: usize,
    },
    /// Partition is shorter than the content to be written.
    PartitionTooShort {
        /// Required bytes.
        need: usize,
        /// Actual partition length.
        have: usize,
    },
    /// Assembled output length differs from original partition length: indicates an offset calculation bug; fail rather than silently pad/truncate.
    LengthMismatch {
        /// Original partition length.
        expected: usize,
        /// Assembled output length.
        actual: usize,
    },
}

impl core::fmt::Display for InjectError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoKernel => f.write_str("the image has no kernel payload"),
            Self::BadAlign(a) => write!(f, "invalid alignment: {a} (must be >= 4096 and a power of two)"),
            Self::CompressedKernel(c) => write!(f, "the kernel is a {c} stream; a plaintext payload cannot be appended"),
            Self::NoConfigSlot => f.write_str("the stub has no config-slot signature"),
            Self::AmbiguousConfigSlot => f.write_str("the config-slot signature in the stub is not unique"),
            Self::ConfigSlotOutOfRange => f.write_str("the config slot falls outside the stub"),
            Self::ConfigSlotMisaligned(off) => {
                write!(
                    f,
                    "config slot 0x{off:X} is not 8-byte aligned (PatchConfig requires align(8))"
                )
            }
            Self::BadConfigLength(n) => write!(f, "config block length {n}, expected {CONFIG_SIZE}"),
            Self::Overflow(what) => write!(f, "size computation overflowed: {what}"),
            Self::EntryOutOfKernel { entry, kernel_size } => write!(
                f,
                "entry 0x{entry:x} is outside the kernel payload (kernel_size = {kernel_size})"
            ),
            Self::HookStubMismatch {
                hook_stub,
                planned_stub,
            } => write!(
                f,
                "the entry-patch stub site 0x{hook_stub:x} does not match the injection plan 0x{planned_stub:x}"
            ),
            Self::HoleMisaligned { at } => {
                write!(f, "code-hole start 0x{at:x} is not page aligned")
            }
            Self::HoleTooSmall { at, need, have } => write!(
                f,
                "code hole 0x{at:x} holds {have} B, short of the {need} B the payload needs"
            ),
            Self::EntryInHole { entry, hole_at } => write!(
                f,
                "entry 0x{entry:x} falls inside the code hole 0x{hole_at:x}; the patch would overwrite itself"
            ),
            Self::HookDisplacedMismatch { entry, image, hook } => write!(
                f,
                "the bytes overwritten at entry 0x{entry:x} do not match the patch: image {image:08x?}, patch {hook:08x?}"
            ),
            Self::ExtraHookMismatch { name, at } => {
                write!(f, "the auxiliary hook {name} @ 0x{at:x} has unexpected original instructions or is out of bounds")
            }
            Self::KernelSizeTooLarge(n) => write!(f, "new kernel_size {n} exceeds the u32 range"),
            Self::TargetNotZero {
                offset,
                first_nonzero,
            } => write!(
                f,
                "the target range is not zero (offset {offset}, first non-zero {first_nonzero}); refusing to overwrite vendor data"
            ),
            Self::NoRoomForGrowth { need, gap } => {
                write!(f, "only {gap} B of zero padding after the ramdisk, {need} B needed")
            }
            Self::PartitionTooShort { need, have } => {
                write!(f, "partition too short: {need} B needed, {have} B present")
            }
            Self::LengthMismatch { expected, actual } => write!(
                f,
                "the assembled length {actual} B does not match the original partition {expected} B (offset arithmetic is wrong)"
            ),
        }
    }
}

impl std::error::Error for InjectError {}

fn align_up(v: u64, align: u64) -> Option<u64> {
    v.checked_add(align - 1).map(|x| x & !(align - 1))
}

/// Locate the `__patch_config` slot in the stub by scanning for the 8-byte [`PatchConfig::SIGNATURE`].
///
/// Requires a unique match: multiple hits indicate an unexpected constant substring
/// in the payload, and continuing would overwrite the wrong location.
pub fn find_config_slot(stub: &[u8]) -> Result<usize, InjectError> {
    let sig = PatchConfig::SIGNATURE;
    let mut hit: Option<usize> = None;
    let mut i = 0usize;
    while i + sig.len() <= stub.len() {
        if stub[i..i + sig.len()] == sig[..] {
            if hit.is_some() {
                return Err(InjectError::AmbiguousConfigSlot);
            }
            hit = Some(i);
        }
        i += 1;
    }
    hit.ok_or(InjectError::NoConfigSlot)
}

/// Extract the kernel's self-declared memory footprint from `image.kernel`.
///
/// The second tuple element is the PE header (if present); the injector needs its
/// `SectionAlignment` to align the updated `SizeOfImage` value.
fn declared_footprint(image: &BootImage<'_>, kernel_size: u32) -> (u64, Option<pe::PeImage>) {
    let mut footprint = kernel_size as u64;
    if let Some(h) = ImageHeader::parse(image.kernel) {
        footprint = footprint.max(h.image_size);
    }
    let parsed = pe::parse(image.kernel);
    if let Some(p) = parsed {
        footprint = footprint.max(p.size_of_image);
    }
    (footprint, parsed)
}

/// Compute an injection plan without modifying any data.
pub fn plan(
    image: &BootImage<'_>,
    original: &[u8],
    stub: &[u8],
    align: usize,
) -> Result<InjectPlan, InjectError> {
    if align < DEFAULT_ALIGN || !align.is_power_of_two() {
        return Err(InjectError::BadAlign(align));
    }
    if image.header.kernel_size == 0 || image.kernel.is_empty() {
        return Err(InjectError::NoKernel);
    }
    let compression = Compression::detect(image.kernel);
    if !matches!(compression, Compression::Raw) {
        return Err(InjectError::CompressedKernel(compression.as_str()));
    }

    let config_slot = find_config_slot(stub)?;
    if config_slot % 8 != 0 {
        // `PatchConfig` is `#[repr(C, align(8))]`: both trampoline `ldr` and Rust
        // reference reads require 8-byte alignment; unaligned access faults when
        // `SCTLR_EL1.A` is set.
        return Err(InjectError::ConfigSlotMisaligned(config_slot));
    }
    if config_slot + CONFIG_SIZE > stub.len() {
        return Err(InjectError::ConfigSlotOutOfRange);
    }

    let payload_start = image.payload_start();
    let kernel_size_before = image.header.kernel_size;
    let old_kernel_pad = image.kernel_pad;
    let (image_size_before, pe_image) = declared_footprint(image, kernel_size_before);
    let has_tail = image.header.ramdisk_size > 0 || image.header.signature_size > 0;

    // PE `SizeOfImage` must be aligned to the Optional Header's `SectionAlignment`
    // (UEFI rejects unaligned values), which may exceed 4 KiB.
    let pe_align = pe_image.map_or(0, |p| p.section_alignment.max(DEFAULT_ALIGN as u64));

    let align64 = align as u64;
    // `image_size_before` is already the max of kernel_size and Image/PE headers
    // (see `declared_footprint`); another `.max(kernel_size_before)` would be redundant.
    let stub_offset = align_up(image_size_before, align64)
        .ok_or(InjectError::Overflow("stub offset alignment"))?;
    let stub_offset_usize =
        usize::try_from(stub_offset).map_err(|_| InjectError::Overflow("stub offset to usize"))?;
    let kernel_size_after = stub_offset_usize
        .checked_add(stub.len())
        .ok_or(InjectError::Overflow("kernel_size_after"))?;
    let kernel_size_after_u32 = u32::try_from(kernel_size_after)
        .map_err(|_| InjectError::KernelSizeTooLarge(kernel_size_after))?;

    // AOSP v3/v4 layout page size is fixed at 4096: the bootloader locates the ramdisk
    // at `4096 + align_up(kernel_size, 4096)`. The caller's `--align` only governs the
    // stub landing offset and `image_size` granularity, and must never be used as the
    // layout page size—otherwise the ramdisk would be padded to an offset the bootloader
    // does not expect, causing a boot failure.
    const AOSP_PAGE: u64 = DEFAULT_ALIGN as u64;
    let payload_start_u64 = payload_start as u64;
    let kernel_end_abs = payload_start_u64
        .checked_add(kernel_size_after as u64)
        .ok_or(InjectError::Overflow("kernel end absolute offset"))?;
    // Compute padding from the **absolute file offset**: `payload_start` itself may not
    // be page-aligned, so using relative lengths would miscalculate.
    let kernel_aligned =
        align_up(kernel_end_abs, AOSP_PAGE).ok_or(InjectError::Overflow("blob page alignment"))?;
    let new_kernel_pad = if has_tail {
        usize::try_from(kernel_aligned - kernel_end_abs)
            .map_err(|_| InjectError::Overflow("new_kernel_pad"))?
    } else {
        0
    };

    // `image_size` is the kernel's in-memory footprint, independent of layout pages:
    // aligning to the max of all three covers the blob, satisfies 4096, and stays
    // compatible with `--align` and PE `SectionAlignment`.
    let extent_align = align64.max(pe_align).max(AOSP_PAGE);
    let image_size_after = align_up(kernel_size_after as u64, extent_align)
        .ok_or(InjectError::Overflow("image_size_after"))?;
    if pe_image.is_some() && image_size_after > u64::from(u32::MAX) {
        // PE field is only 32 bits: prefer failing over writing an unaligned 0xFFFF_FFFF.
        return Err(InjectError::Overflow("PE SizeOfImage exceeds u32"));
    }

    // Once the ramdisk start moves, the `boot_signature` page boundary must be
    // recomputed for the new position; the old `ramdisk_pad` was computed for the old
    // layout and cannot be reused verbatim.
    let ramdisk_size = image.header.ramdisk_size as usize;
    let signature_size = image.header.signature_size as usize;
    let new_ramdisk_pad = if ramdisk_size > 0 && signature_size > 0 {
        let ramdisk_end_abs = kernel_aligned
            .checked_add(ramdisk_size as u64)
            .ok_or(InjectError::Overflow("new ramdisk end"))?;
        let aligned =
            align_up(ramdisk_end_abs, AOSP_PAGE).ok_or(InjectError::Overflow("new ramdisk_pad"))?;
        usize::try_from(aligned - ramdisk_end_abs)
            .map_err(|_| InjectError::Overflow("new_ramdisk_pad"))?
    } else {
        0
    };
    let old_ramdisk_pad = image.ramdisk_pad;

    // Compute growth directly from the payload span: the tail (ramdisk + `boot_signature`)
    // shifts backward as a whole, and the difference between new and old spans is the
    // number of bytes to consume from trailing zero padding, regardless of `payload_start` alignment.
    let mut after_span = u64::try_from(kernel_size_after)
        .map_err(|_| InjectError::Overflow("after_span"))?
        .checked_add(new_kernel_pad as u64)
        .ok_or(InjectError::Overflow("after_span+pad"))?;
    if has_tail {
        after_span = after_span
            .checked_add(ramdisk_size as u64)
            .and_then(|v| v.checked_add(new_ramdisk_pad as u64))
            .and_then(|v| v.checked_add(signature_size as u64))
            .ok_or(InjectError::Overflow("after_span + tail"))?;
    }
    let before_span = u64::try_from(image.payload_end() - payload_start)
        .map_err(|_| InjectError::Overflow("before_span"))?;
    if after_span < before_span {
        // New layout is shorter than old layout: preserving total partition length would
        // require inserting arbitrary bytes, which would alter trailing structures.
        return Err(InjectError::Overflow("the new layout is shorter than the old one, so the partition length cannot be preserved"));
    }
    let growth =
        usize::try_from(after_span - before_span).map_err(|_| InjectError::Overflow("growth"))?;

    // Without a trailing payload, the region overwritten by the blob must be all zeros,
    // otherwise stock metadata (such as AVB descriptors) would be overwritten with machine
    // code. With a trailing payload, that region originally holds the old ramdisk bytes—
    // which are shifted backward as a whole—so it must **not** be required to be zero,
    // or any normal image whose ramdisk crosses the stub offset would be rejected.
    let overwrite_end = kernel_size_after
        .checked_add(new_kernel_pad)
        .ok_or(InjectError::Overflow("overwrite_end"))?;
    if !has_tail {
        zero_region(original, payload_start, stub_offset_usize, overwrite_end)?;
    }

    let consumed_tail_pad = if !has_tail {
        // No ramdisk: remaining bytes resume at their absolute offset; no tail padding consumed.
        0
    } else {
        let payload_end = image.payload_end();
        let head_end = payload_end
            .checked_add(growth)
            .ok_or(InjectError::Overflow("payload_end+growth"))?;
        if head_end > original.len() {
            return Err(InjectError::PartitionTooShort {
                need: head_end,
                have: original.len(),
            });
        }
        let gap = original[payload_end..head_end]
            .iter()
            .take_while(|&&b| b == 0)
            .count();
        if gap != growth {
            return Err(InjectError::NoRoomForGrowth { need: growth, gap });
        }
        growth
    };

    Ok(InjectPlan {
        payload_start,
        kernel_size_before,
        kernel_size_after: kernel_size_after_u32,
        stub_offset: stub_offset_usize,
        config_offset: stub_offset_usize + config_slot,
        config_slot,
        image_size_before,
        image_size_after,
        new_kernel_pad,
        old_kernel_pad,
        new_ramdisk_pad,
        old_ramdisk_pad,
        consumed_tail_pad,
        pe_size_offset: pe_image.map(|p| p.size_of_image_offset),
    })
}

/// Verify that `[payload_start + begin, payload_start + end)` is all zeros in the original image and within bounds.
fn zero_region(
    original: &[u8],
    payload_start: usize,
    begin: usize,
    end: usize,
) -> Result<(), InjectError> {
    let from = payload_start
        .checked_add(begin)
        .ok_or(InjectError::Overflow("zero_region.from"))?;
    let to = payload_start
        .checked_add(end)
        .ok_or(InjectError::Overflow("zero_region.to"))?;
    if to > original.len() {
        return Err(InjectError::PartitionTooShort {
            need: to,
            have: original.len(),
        });
    }
    if let Some(pos) = original[from..to].iter().position(|&b| b != 0) {
        return Err(InjectError::TargetNotZero {
            offset: begin,
            first_nonzero: begin + pos,
        });
    }
    Ok(())
}

/// Write the stub and config into a **`.text` code hole**, returning the new image bytes.
///
/// Unlike [`inject`], the hole path performs no tail append and does not raise
/// `image_size` or PE `SizeOfImage`—the payload lands in a region already mapped
/// executable, requiring no additional kernel-side mapping.
///
/// `hole_at` is the hole start offset (RVA within payload), which must be page-aligned,
/// all-zero, and inside `[_stext, _etext)` (guaranteed by [`crate::hole::verify_hole`]).
///
/// # Why tail-append is not used (Full Audit F4)
///
/// `map_kernel()` only creates kernel VA mappings for `[_stext,_etext)` /
/// `[__start_rodata,__inittext_begin)` / `[__inittext_begin,__inittext_end)` /
/// `[__initdata_begin,__initdata_end)` / `[_data,_end)`; `init.c` only calls
/// `memblock_reserve(__pa_symbol(_stext), _end - _stext)`.
/// A tail-appended region has **neither a VA mapping nor a memblock reservation**—
/// the `Image` header's `image_size` is read only by the bootloader, not by `head.S` /
/// `paging_init` / memblock. After flashing, the entry patch's `b <stub>` would jump to
/// an unmapped address, causing an Instruction Abort.
pub fn inject_into_hole(
    image: &BootImage<'_>,
    original: &[u8],
    stub: &[u8],
    config: &[u8],
    hook: &crate::hook::HookPatch,
    hole_at: usize,
    sizes: (usize, usize), // (binary_size, bss_size)
) -> Result<Vec<u8>, InjectError> {
    let (binary_size, bss_size) = sizes;
    if image.header.kernel_size == 0 || image.kernel.is_empty() {
        return Err(InjectError::NoKernel);
    }
    let compression = Compression::detect(image.kernel);
    if !matches!(compression, Compression::Raw) {
        return Err(InjectError::CompressedKernel(compression.as_str()));
    }
    if config.len() != CONFIG_SIZE {
        return Err(InjectError::BadConfigLength(config.len()));
    }

    let config_slot = find_config_slot(stub)?;
    if config_slot % 8 != 0 {
        return Err(InjectError::ConfigSlotMisaligned(config_slot));
    }
    if config_slot + CONFIG_SIZE > stub.len() {
        return Err(InjectError::ConfigSlotOutOfRange);
    }

    let payload_start = image.payload_start();
    let kernel_size = image.header.kernel_size as usize;

    // Total footprint = binary size + .bss size
    let total_footprint = binary_size
        .checked_add(bss_size)
        .ok_or(InjectError::Overflow("total footprint"))?;

    // Landing offset must be inside the payload, page-aligned, and in bounds.
    if !hole_at.is_multiple_of(4096) {
        return Err(InjectError::HoleMisaligned { at: hole_at });
    }
    if hole_at
        .checked_add(total_footprint)
        .is_none_or(|e| e > kernel_size)
    {
        return Err(InjectError::HoleTooSmall {
            at: hole_at,
            need: total_footprint,
            have: kernel_size.saturating_sub(hole_at),
        });
    }
    // Entry must not fall inside the hole (otherwise the patch overwrites itself).
    if hook.entry >= hole_at && hook.entry < hole_at + total_footprint {
        return Err(InjectError::EntryInHole {
            entry: hook.entry,
            hole_at,
        });
    }
    if hook.entry + 8 > kernel_size {
        return Err(InjectError::EntryOutOfKernel {
            entry: hook.entry,
            kernel_size,
        });
    }
    if hook.stub != hole_at {
        return Err(InjectError::HookStubMismatch {
            hook_stub: hook.stub,
            planned_stub: hole_at,
        });
    }

    // Hole must be all zeros (verified across the **full footprint**, including `.bss`):
    // overwriting non-zero bytes corrupts stock code, and the zeroed `.bss` region is
    // the sole guarantee that the `SLOTS` state table starts zero-initialized.
    let file_at = payload_start + hole_at;
    if file_at + total_footprint > original.len() {
        return Err(InjectError::PartitionTooShort {
            need: file_at + total_footprint,
            have: original.len(),
        });
    }
    if let Some(off) = original[file_at..file_at + total_footprint]
        .iter()
        .position(|&b| b != 0)
    {
        return Err(InjectError::TargetNotZero {
            offset: hole_at,
            first_nonzero: hole_at + off,
        });
    }

    // Verify displaced bytes before writing the entry patch (F14): if `HookPatch` does
    // not match the image, the trampoline would replay the wrong two instructions
    // (causing stack imbalance or PAC authentication failure).
    let entry_file = payload_start + hook.entry;
    let displaced = [
        u32::from_le_bytes([
            original[entry_file],
            original[entry_file + 1],
            original[entry_file + 2],
            original[entry_file + 3],
        ]),
        u32::from_le_bytes([
            original[entry_file + 4],
            original[entry_file + 5],
            original[entry_file + 6],
            original[entry_file + 7],
        ]),
    ];
    if displaced != hook.displaced {
        return Err(InjectError::HookDisplacedMismatch {
            entry: hook.entry,
            image: displaced,
            hook: hook.displaced,
        });
    }

    let mut blob = stub.to_vec();
    blob[config_slot..config_slot + CONFIG_SIZE].copy_from_slice(config);

    let mut out = original.to_vec();
    // Write only the binary portion (`.bss` relies on the hole's existing zero bytes).
    out[file_at..file_at + binary_size].copy_from_slice(&blob[..binary_size]);
    out[entry_file..entry_file + 4].copy_from_slice(&hook.insns[0].to_le_bytes());
    out[entry_file + 4..entry_file + 8].copy_from_slice(&hook.insns[1].to_le_bytes());
    Ok(out)
}

/// Extra kernel hook descriptor (e.g., `avc_denied + 0x24`, `filename_lookup`, `do_filp_open`).
#[derive(Debug, Clone)]
pub struct ExtraHookPatch {
    /// Hook name (for error reporting).
    pub name: String,
    /// RVA within payload.
    pub at: usize,
    /// Expected original instruction sequence (strictly verified before writing).
    pub expect: Vec<u32>,
    /// Replacement instruction sequence (must have the same length as `expect`).
    pub patch: Vec<u32>,
}

/// Verify and apply extra kernel hooks to the output image (atomic check: verify all before writing any).
pub fn apply_extra_hooks(
    out: &mut [u8],
    payload_start: usize,
    extra: &[ExtraHookPatch],
) -> Result<(), InjectError> {
    for h in extra {
        if h.expect.len() != h.patch.len() {
            return Err(InjectError::ExtraHookMismatch {
                name: h.name.clone(),
                at: h.at,
            });
        }
        let byte_len = h.expect.len() * 4;
        let file_at = payload_start
            .checked_add(h.at)
            .ok_or(InjectError::Overflow("extra hook offset"))?;
        if file_at + byte_len > out.len() {
            return Err(InjectError::ExtraHookMismatch {
                name: h.name.clone(),
                at: h.at,
            });
        }
        for (idx, &exp) in h.expect.iter().enumerate() {
            let off = file_at + idx * 4;
            let got = u32::from_le_bytes(out[off..off + 4].try_into().unwrap());
            if got != exp {
                return Err(InjectError::ExtraHookMismatch {
                    name: h.name.clone(),
                    at: h.at + idx * 4,
                });
            }
        }
    }
    for h in extra {
        let file_at = payload_start + h.at;
        for (idx, &insn) in h.patch.iter().enumerate() {
            let off = file_at + idx * 4;
            out[off..off + 4].copy_from_slice(&insn.to_le_bytes());
        }
    }
    Ok(())
}

/// Patches a raw (uncompressed) kernel byte buffer in place for a code-hole landing.
///
/// Shared by [`inject_into_hole`] (raw kernel) and the compressed-kernel path in `cmd_patch`.
/// Validates the landing offset, full-footprint zero region, and displaced entry instructions
/// before writing the payload and the 8-byte entry patch.
pub fn patch_kernel_in_hole(
    kernel: &mut [u8],
    stub: &[u8],
    config: &[u8],
    hook: &crate::hook::HookPatch,
    hole_at: usize,
    sizes: (usize, usize),
) -> Result<(), InjectError> {
    let (binary_size, bss_size) = sizes;
    if config.len() != CONFIG_SIZE {
        return Err(InjectError::BadConfigLength(config.len()));
    }
    let config_slot = find_config_slot(stub)?;
    if config_slot % 8 != 0 {
        return Err(InjectError::ConfigSlotMisaligned(config_slot));
    }
    if config_slot + CONFIG_SIZE > stub.len() {
        return Err(InjectError::ConfigSlotOutOfRange);
    }
    let total_footprint = binary_size
        .checked_add(bss_size)
        .ok_or(InjectError::Overflow("total footprint"))?;
    if !hole_at.is_multiple_of(4096) {
        return Err(InjectError::HoleMisaligned { at: hole_at });
    }
    if hole_at
        .checked_add(total_footprint)
        .is_none_or(|e| e > kernel.len())
    {
        return Err(InjectError::HoleTooSmall {
            at: hole_at,
            need: total_footprint,
            have: kernel.len().saturating_sub(hole_at),
        });
    }
    if hook.entry >= hole_at && hook.entry < hole_at + total_footprint {
        return Err(InjectError::EntryInHole {
            entry: hook.entry,
            hole_at,
        });
    }
    if hook.entry + 8 > kernel.len() {
        return Err(InjectError::EntryOutOfKernel {
            entry: hook.entry,
            kernel_size: kernel.len(),
        });
    }
    if hook.stub != hole_at {
        return Err(InjectError::HookStubMismatch {
            hook_stub: hook.stub,
            planned_stub: hole_at,
        });
    }
    if let Some(off) = kernel[hole_at..hole_at + total_footprint]
        .iter()
        .position(|&b| b != 0)
    {
        return Err(InjectError::TargetNotZero {
            offset: hole_at,
            first_nonzero: hole_at + off,
        });
    }
    let displaced = [
        u32::from_le_bytes([
            kernel[hook.entry],
            kernel[hook.entry + 1],
            kernel[hook.entry + 2],
            kernel[hook.entry + 3],
        ]),
        u32::from_le_bytes([
            kernel[hook.entry + 4],
            kernel[hook.entry + 5],
            kernel[hook.entry + 6],
            kernel[hook.entry + 7],
        ]),
    ];
    if displaced != hook.displaced {
        return Err(InjectError::HookDisplacedMismatch {
            entry: hook.entry,
            image: displaced,
            hook: hook.displaced,
        });
    }
    let mut blob = stub.to_vec();
    blob[config_slot..config_slot + CONFIG_SIZE].copy_from_slice(config);
    kernel[hole_at..hole_at + binary_size].copy_from_slice(&blob[..binary_size]);
    kernel[hook.entry..hook.entry + 4].copy_from_slice(&hook.insns[0].to_le_bytes());
    kernel[hook.entry + 4..hook.entry + 8].copy_from_slice(&hook.insns[1].to_le_bytes());
    Ok(())
}

/// Write the stub and config into the image, returning the new image bytes and injection plan.
///
/// When `hook` is `Some`, also writes the entry patch (`adr x10, #8` + `b <stub>`)
/// into the first 8 bytes of the entry. Omitting `hook` only appends the blob—that is
/// M1 behavior, producing an image **without** an active entry takeover (it only occupies
/// trailing kernel space).
pub fn inject(
    image: &BootImage<'_>,
    original: &[u8],
    stub: &[u8],
    config: &[u8],
    align: usize,
    hook: Option<&crate::hook::HookPatch>,
) -> Result<(Vec<u8>, InjectPlan), InjectError> {
    let planned = plan(image, original, stub, align)?;
    if config.len() != CONFIG_SIZE {
        return Err(InjectError::BadConfigLength(config.len()));
    }

    // Validate entry hook legality before mutating data: entry must be within the kernel
    // payload and must not overlap the stub.
    if let Some(h) = hook {
        let entry_file = planned
            .payload_start
            .checked_add(h.entry)
            .ok_or(InjectError::Overflow("entry file offset"))?;
        if h.entry + 8 > planned.kernel_size_before as usize {
            return Err(InjectError::EntryOutOfKernel {
                entry: h.entry,
                kernel_size: planned.kernel_size_before as usize,
            });
        }
        if h.stub != planned.stub_offset {
            return Err(InjectError::HookStubMismatch {
                hook_stub: h.stub,
                planned_stub: planned.stub_offset,
            });
        }
        if entry_file + 8 > original.len() {
            return Err(InjectError::PartitionTooShort {
                need: entry_file + 8,
                have: original.len(),
            });
        }
    }

    // Config must be overwritten in place inside the payload; the trampoline reads it directly by symbol address.
    let mut blob = stub.to_vec();
    blob[planned.config_slot..planned.config_slot + CONFIG_SIZE].copy_from_slice(config);

    let payload_start = planned.payload_start;
    let has_tail = image.header.ramdisk_size > 0 || image.header.signature_size > 0;
    let mut out: Vec<u8> = Vec::with_capacity(original.len());
    out.extend_from_slice(&original[..payload_start]);
    out[8..12].copy_from_slice(&planned.kernel_size_after.to_le_bytes());

    let kernel_end = payload_start + planned.kernel_size_before as usize;
    if kernel_end > original.len() {
        return Err(InjectError::PartitionTooShort {
            need: kernel_end,
            have: original.len(),
        });
    }
    let stub_file = payload_start + planned.stub_offset;
    if stub_file > original.len() {
        return Err(InjectError::PartitionTooShort {
            need: stub_file,
            have: original.len(),
        });
    }

    // Copy kernel body verbatim.
    out.extend_from_slice(&original[payload_start..kernel_end]);

    // Entry patch: overwrite the first 8 bytes of the entry with `adr x10, #8` + `b <stub>`.
    //
    // The displaced original instructions are recorded in `HookDescriptor` inside the
    // config block and replayed in order before returning; the trampoline `ret`s via
    // `x10` (`= entry + 8`) to resume the original function.
    if let Some(h) = hook {
        let at = payload_start + h.entry;
        out[at..at + 4].copy_from_slice(&h.insns[0].to_le_bytes());
        out[at + 4..at + 8].copy_from_slice(&h.insns[1].to_le_bytes());
    }

    if has_tail {
        // The old ramdisk will be shifted backward by `growth`, so its old bytes are
        // obsolete: zero-fill up to the stub offset to avoid leaking old ramdisk data
        // into kernel `.bss` or duplicating the ramdisk in the output. `plan` has
        // already verified that the shifted tail fits.
        out.resize(stub_file, 0);
    } else {
        // Without ramdisk: never zero `kernel_end..stub`—real-device `boot.img` embeds
        // AVB vbmeta/hash descriptors in this region (0x600 before `AVBf`), so zeroing
        // would destroy verification metadata. `zero_region` has already proven the
        // blob's actual landing range is all zeros; copy verbatim and overwrite.
        out.extend_from_slice(&original[kernel_end..stub_file]);
    }
    out.extend_from_slice(&blob);
    out.resize(
        payload_start + planned.kernel_size_after as usize + planned.new_kernel_pad,
        0,
    );

    if has_tail {
        // Explicitly rewrite the tail under the new layout rather than copying raw bytes:
        // - ramdisk shifts backward and `ramdisk_pad` must be recomputed for the new offset;
        // - v4 `boot_signature` is written explicitly—it is not in `trailing`, and omitting
        //   it would yield an inconsistent image with non-zero `signature_size` but missing data;
        // - finally resume copying the original tail (AVB structures, `AVBf`, vendor trailer)
        //   from after the consumed zero padding.
        if image.header.ramdisk_size > 0 {
            out.extend_from_slice(image.ramdisk);
            out.resize(out.len() + planned.new_ramdisk_pad, 0);
        }
        out.extend_from_slice(image.boot_signature);
        let resume = image
            .payload_end()
            .checked_add(planned.consumed_tail_pad)
            .ok_or(InjectError::Overflow("tail resume point"))?;
        if resume > original.len() {
            return Err(InjectError::PartitionTooShort {
                need: resume,
                have: original.len(),
            });
        }
        out.extend_from_slice(&original[resume..]);
    } else {
        let resume = stub_file + blob.len();
        out.extend_from_slice(&original[resume..]);
    }

    if out.len() != original.len() {
        // Never pad or truncate: a length mismatch means a layout calculation bug;
        // silently resizing would push `AVBf` off the end or truncate it, turning the
        // failure into an image that flashes but fails verification.
        return Err(InjectError::LengthMismatch {
            expected: original.len(),
            actual: out.len(),
        });
    }

    // Raise `image_size` (and PE `SizeOfImage`) so the bootloader / early page tables cover the stub pages.
    let at = payload_start + IMAGE_SIZE_OFF;
    if at + 8 <= out.len() {
        out[at..at + 8].copy_from_slice(&planned.image_size_after.to_le_bytes());
    }
    if let Some(off) = planned.pe_size_offset {
        let at = payload_start + off;
        let value = u32::try_from(planned.image_size_after)
            .map_err(|_| InjectError::Overflow("PE SizeOfImage"))?;
        if at + 4 <= out.len() {
            out[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    Ok((out, planned))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootimg::{BootImage, HEADER_LEN_V4};

    const IMAGE_MAGIC: u32 = 0x644d_5241;

    /// Build a synthetic v4 image: `kernel` is an uncompressed payload with a valid `Image` header starting at offset 4096.
    fn synth(
        kernel_len: usize,
        ramdisk_len: usize,
        signature_len: usize,
        tail_len: usize,
    ) -> Vec<u8> {
        let mut raw = vec![0u8; 4096 + kernel_len + ramdisk_len + signature_len + tail_len];
        raw[0..8].copy_from_slice(b"ANDROID!");
        raw[8..12].copy_from_slice(&(kernel_len as u32).to_le_bytes());
        raw[12..16].copy_from_slice(&(ramdisk_len as u32).to_le_bytes());
        raw[20..24].copy_from_slice(&(HEADER_LEN_V4 as u32).to_le_bytes());
        raw[40..44].copy_from_slice(&4u32.to_le_bytes());
        raw[1580..1584].copy_from_slice(&(signature_len as u32).to_le_bytes());
        let k = 4096;
        raw[k + 8..k + 16].copy_from_slice(&0u64.to_le_bytes());
        raw[k + 16..k + 24].copy_from_slice(&(kernel_len as u64).to_le_bytes());
        raw[k + 56..k + 60].copy_from_slice(&IMAGE_MAGIC.to_le_bytes());
        raw
    }

    fn stub_with_slot() -> Vec<u8> {
        let mut s = vec![0u8; 576];
        s[32..40].copy_from_slice(&PatchConfig::SIGNATURE);
        s
    }

    fn config_bytes() -> Vec<u8> {
        let mut c = PatchConfig::placeholder();
        c.entry_id = 2;
        c.fast_fail_key = 0x1122_3344_5566_7788;
        c.seal();
        c.to_bytes().to_vec()
    }

    #[test]
    fn writes_config_inside_the_blob() {
        let raw = synth(0x2000, 0, 0, 0x4000);
        let img = BootImage::parse(&raw).unwrap();
        let stub = stub_with_slot();
        let cfg = config_bytes();
        let (out, plan) = inject(&img, &raw, &stub, &cfg, DEFAULT_ALIGN, None).unwrap();

        let at = plan.payload_start + plan.config_offset;
        assert_eq!(&out[at..at + CONFIG_SIZE], &cfg[..]);
        assert_eq!(
            PatchConfig::from_bytes(&out[at..at + CONFIG_SIZE])
                .unwrap()
                .entry_id,
            2
        );
        assert_eq!(out.len(), raw.len());
    }

    #[test]
    fn stub_sits_outside_declared_footprint() {
        let raw = synth(0x2000, 0, 0, 0x4000);
        let img = BootImage::parse(&raw).unwrap();
        let (_, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert!(plan.stub_offset as u64 >= plan.image_size_before);
        assert!(plan.image_size_after >= plan.kernel_size_after as u64);
    }

    #[test]
    fn keeps_total_length_without_ramdisk() {
        let mut raw = synth(0x2000, 0, 0, 0x4000);
        // The trailing AVBf footer at the end of the partition must stay in place verbatim.
        let marker_at = raw.len() - 64;
        raw[marker_at..marker_at + 4].copy_from_slice(b"AVBf");
        let img = BootImage::parse(&raw).unwrap();
        let (out, _) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(out.len(), raw.len());
        assert_eq!(&out[marker_at..marker_at + 4], b"AVBf");
    }

    /// Real-device baseline layout: unaligned `kernel_size` + non-empty ramdisk + trailing zero pad.
    #[test]
    fn ramdisk_stays_page_aligned_and_total_length_fixed() {
        let raw = synth(0x1001, 0x200, 0, 0x4000);
        let img = BootImage::parse(&raw).unwrap();
        let (out, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(out.len(), raw.len());
        assert_eq!(
            plan.new_kernel_pad,
            DEFAULT_ALIGN - (576 % DEFAULT_ALIGN) % DEFAULT_ALIGN
        );
        let ramdisk_at = 4096 + plan.kernel_size_after as usize + plan.new_kernel_pad;
        assert_eq!(ramdisk_at % DEFAULT_ALIGN, 0);
        assert_eq!(
            &out[ramdisk_at..ramdisk_at + 0x200],
            &raw[4096 + 0x1001..][..0x200]
        );
    }

    /// Regression (Round 3 Critical #2): `image_size > kernel_size` and `ramdisk` **crosses**
    /// `stub_offset`. In such images the stub landing spot originally holds ramdisk bytes,
    /// so the ramdisk must be shifted first before writing the blob; the old implementation
    /// falsely reported `TargetNotZero` or duplicated the ramdisk.
    #[test]
    fn handles_ramdisk_crossing_the_stub_offset() {
        let mut ramdisk = vec![0x5Au8; 0x4000];
        // Real ramdisks start with a compression magic; `detect_kernel_pad` relies on this to detect payload at alignment.
        ramdisk[..4].copy_from_slice(&crate::image::LZ4_LEGACY_MAGIC.to_le_bytes());
        let mut raw = synth(0x1001, ramdisk.len(), 0, 0x8000);
        raw[4096 + 0x1001..4096 + 0x1001 + ramdisk.len()].copy_from_slice(&ramdisk);
        // Raise `image_size` to 0x3000 so stub lands at 0x3000 while ramdisk starts at 0x2001.
        raw[4096 + 16..4096 + 24].copy_from_slice(&0x3000u64.to_le_bytes());

        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.ramdisk_start(), 4096 + 0x1001);
        assert!(
            img.ramdisk_end() > 4096 + 0x3000,
            "the ramdisk must span the stub site"
        );

        let (out, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(plan.stub_offset, 0x3000);
        assert_eq!(out.len(), raw.len());
        let again = BootImage::parse(&out).unwrap();
        assert_eq!(
            again.ramdisk,
            &ramdisk[..],
            "ramdisk content was rewritten or lost"
        );
        assert_eq!(again.header.ramdisk_size as usize, ramdisk.len());
    }

    #[test]
    fn refuses_when_tail_pad_is_not_zero() {
        let mut raw = synth(0x1001, 0x200, 0, 0x4000);
        // Dirty the first byte after ramdisk to simulate vendor metadata immediately following ramdisk.
        let at = 4096 + 0x1001 + 0x200;
        raw[at] = 0xAA;
        let img = BootImage::parse(&raw).unwrap();
        let err = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, InjectError::NoRoomForGrowth { .. }));
    }

    #[test]
    fn refuses_overwriting_metadata_after_kernel_without_ramdisk() {
        let mut raw = synth(0x2000, 0, 0, 0x4000);
        // Put a non-zero byte at the blob landing spot to simulate v4 `boot_signature` / AVB metadata.
        raw[4096 + 0x2000 + 8] = 0x7F;
        let img = BootImage::parse(&raw).unwrap();
        let err = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, InjectError::TargetNotZero { .. }));
    }

    /// Real-device `boot.img` embeds AVB vbmeta/hash descriptors after `kernel_size` and
    /// before `image_size` (0x600 before `AVBf`). Injection only allows landing the blob in
    /// an all-zero region; this metadata must be preserved byte-for-byte rather than zeroed.
    #[test]
    fn preserves_metadata_between_kernel_end_and_stub() {
        let mut raw = synth(0x1000, 0, 0, 0x8000);
        // Raise `image_size` to 0x3000 so the stub lands well past `kernel_end`.
        raw[4096 + 16..4096 + 24].copy_from_slice(&0x3000u64.to_le_bytes());
        raw[0x2010] = 0xA5;
        raw[0x2011] = 0x5A;
        let img = BootImage::parse(&raw).unwrap();
        let (out, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(plan.stub_offset, 0x3000);
        assert_eq!(
            &out[0x2010..0x2012],
            &[0xA5, 0x5A],
            "AVB metadata was zeroed"
        );
        assert_eq!(out.len(), raw.len());
    }

    #[test]
    fn rejects_compressed_kernel() {
        let mut raw = synth(0x2000, 0, 0, 0x4000);
        raw[4096..4099].copy_from_slice(&[0x1F, 0x8B, 0x08]);
        let img = BootImage::parse(&raw).unwrap();
        let err = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, InjectError::CompressedKernel(_)));
    }

    #[test]
    fn rejects_bad_align() {
        let raw = synth(0x2000, 0, 0, 0x4000);
        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(injection_align(&img, &raw, 24), InjectError::BadAlign(24));
        assert_eq!(
            injection_align(&img, &raw, 2048),
            InjectError::BadAlign(2048)
        );
    }

    fn injection_align(img: &BootImage<'_>, raw: &[u8], align: usize) -> InjectError {
        plan(img, raw, &stub_with_slot(), align).unwrap_err()
    }

    #[test]
    fn detects_ambiguous_and_missing_slots() {
        let two = {
            let mut s = stub_with_slot();
            s[200..208].copy_from_slice(&PatchConfig::SIGNATURE);
            s
        };
        assert_eq!(
            find_config_slot(&two).unwrap_err(),
            InjectError::AmbiguousConfigSlot
        );
        assert_eq!(
            find_config_slot(&[0u8; 64]).unwrap_err(),
            InjectError::NoConfigSlot
        );
        assert_eq!(find_config_slot(&stub_with_slot()).unwrap(), 32);
    }

    #[test]
    fn rejects_wrong_config_length() {
        let raw = synth(0x2000, 0, 0, 0x4000);
        let img = BootImage::parse(&raw).unwrap();
        let err = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &[0u8; 16],
            DEFAULT_ALIGN,
            None,
        )
        .unwrap_err();
        assert_eq!(err, InjectError::BadConfigLength(16));
    }

    #[test]
    fn rejects_missing_kernel() {
        let raw = synth(0, 0x100, 0, 0x100);
        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(
            plan(&img, &raw, &stub_with_slot(), DEFAULT_ALIGN).unwrap_err(),
            InjectError::NoKernel
        );
    }

    #[test]
    fn rejects_absurd_image_size_without_panic() {
        let mut raw = synth(0x2000, 0, 0, 0x4000);
        raw[4096 + 16..4096 + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        let img = BootImage::parse(&raw).unwrap();
        let err = plan(&img, &raw, &stub_with_slot(), DEFAULT_ALIGN).unwrap_err();
        assert!(matches!(err, InjectError::Overflow(_)));
    }

    /// Regression (Round 4 Critical #3): no ramdisk, v4 `boot_signature` present, and
    /// `kernel_size` is not a multiple of 4096. The signature must be preserved byte-for-byte
    /// and re-aligned to a page boundary—the old implementation copied the old `ramdisk_pad`
    /// verbatim before the signature, misaligning it while total length cancelled out so
    /// `LengthMismatch` failed to catch it.
    #[test]
    fn keeps_signature_aligned_when_ramdisk_is_absent() {
        let kernel_len = 0x1001;
        let mut raw = synth(kernel_len, 0, 32, 0x6000);
        // `detect_ramdisk_pad` pushes the signature to a page boundary: `align_up(4096 + 0x1001)`.
        let sig_at = 0x3000;
        raw[sig_at..sig_at + 32].copy_from_slice(&[0x5A; 32]);

        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.signature_size, 32);
        assert_eq!(img.ramdisk_pad, DEFAULT_ALIGN - kernel_len % DEFAULT_ALIGN);
        assert_eq!(img.boot_signature, &[0x5A; 32][..]);
        assert_eq!(img.signature_start(), sig_at);

        let (out, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(out.len(), raw.len(), "the total length must stay unchanged");

        let again = BootImage::parse(&out).unwrap();
        assert_eq!(
            again.boot_signature,
            &[0x5A; 32][..],
            "boot_signature was rewritten or lost"
        );
        assert_eq!(
            again.signature_start() % DEFAULT_ALIGN,
            0,
            "the signature must be page aligned"
        );
        assert_eq!(
            plan.new_ramdisk_pad, 0,
            "there must be no signature padding without a ramdisk"
        );
    }

    /// `--align 65536` should only govern the stub landing offset and `image_size` granularity,
    /// never stretching the fixed 4096 AOSP layout page—otherwise the ramdisk is padded to an
    /// offset the bootloader does not recognize, causing a boot failure.
    #[test]
    fn honors_aosp_page_padding_with_large_align() {
        let kernel_len = 0x2100usize;
        let ramdisk_len = 0x800usize;
        let signature_len = 32usize;
        // Real v4 layout: kernel and ramdisk are both pushed to 4096-byte page boundaries,
        // and the signature is page-aligned (`detect_kernel_pad` only recognizes padding when
        // the immediate offset does not look like a payload and the aligned offset does, so
        // the ramdisk must carry a recognizable compression magic).
        let mut raw = synth(kernel_len, 0, 0, 0);
        let ramdisk_at = (raw.len() + 4095) & !4095usize;
        raw.resize(ramdisk_at, 0);
        raw.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00]);
        raw.resize(ramdisk_at + ramdisk_len, 0);
        raw[12..16].copy_from_slice(&(ramdisk_len as u32).to_le_bytes());
        let sig_at = (raw.len() + 4095) & !4095usize;
        raw.resize(sig_at, 0);
        raw.extend_from_slice(&[0x5Au8; 32]);
        raw[1580..1584].copy_from_slice(&(signature_len as u32).to_le_bytes());
        raw.resize(raw.len() + 0x20000, 0);

        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(img.header.signature_size, signature_len as u32);
        assert_eq!(img.ramdisk_start(), ramdisk_at);
        assert_eq!(img.signature_start(), sig_at);

        let (out, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            0x1_0000,
            None,
        )
        .unwrap();
        assert_eq!(
            plan.stub_offset % 0x1_0000,
            0,
            "the stub still lands on --align"
        );
        assert!(
            plan.new_kernel_pad < 4096,
            "layout padding must use 4096-byte pages and must not be widened by --align"
        );
        assert_eq!(plan.image_size_after % 0x1_0000, 0);
        assert_eq!(out.len(), raw.len(), "the total length must stay unchanged");

        let again = BootImage::parse(&out).unwrap();
        assert_eq!(again.ramdisk.len(), ramdisk_len);
        assert_eq!(
            again.ramdisk_start() % 4096,
            0,
            "the ramdisk was pushed off a page boundary by zero fill"
        );
        assert_eq!(
            again.signature_start() % 4096,
            0,
            "the signature was pushed off a page boundary by zero fill"
        );
    }

    /// Real-device PE header `SectionAlignment` is `0x10000`: `image_size` must also align
    /// up to 64 KiB, otherwise UEFI allocates pages using a smaller `SizeOfImage` and fails
    /// to map the stub pages.
    #[test]
    fn aligns_image_size_to_pe_section_alignment() {
        let mut raw = synth(0x2000, 0, 0, 0x40000);
        let k = 4096;
        raw[k..k + 2].copy_from_slice(b"MZ");
        raw[k + 0x3C..k + 0x40].copy_from_slice(&0x40u32.to_le_bytes());
        raw[k + 0x40..k + 0x44].copy_from_slice(b"PE\0\0");
        raw[k + 0x54..k + 0x56].copy_from_slice(&0x40u16.to_le_bytes());
        let opt = k + 0x58;
        raw[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        raw[opt + 0x20..opt + 0x24].copy_from_slice(&0x10000u32.to_le_bytes());
        raw[opt + 0x38..opt + 0x3C].copy_from_slice(&0x2000u32.to_le_bytes());

        let img = BootImage::parse(&raw).unwrap();
        assert_eq!(
            crate::pe::parse(img.kernel).unwrap().section_alignment,
            0x10000
        );

        let (out, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(
            plan.image_size_after % 0x10000,
            0,
            "image_size is not PE aligned"
        );
        assert_eq!(out.len(), raw.len());

        let at = k + 0x90;
        let written = u32::from_le_bytes([out[at], out[at + 1], out[at + 2], out[at + 3]]);
        assert_eq!(
            u64::from(written),
            plan.image_size_after,
            "PE SizeOfImage was not updated"
        );
    }

    /// A non-power-of-two `SectionAlignment` would make bitmask alignment compute a value
    /// smaller than a page boundary; `pe::parse` must reject it as "not PE", and the injector
    /// falls back to 4 KiB alignment.
    #[test]
    fn ignores_pe_header_with_bogus_section_alignment() {
        let mut raw = synth(0x2000, 0, 0, 0x40000);
        let k = 4096;
        raw[k..k + 2].copy_from_slice(b"MZ");
        raw[k + 0x3C..k + 0x40].copy_from_slice(&0x40u32.to_le_bytes());
        raw[k + 0x40..k + 0x44].copy_from_slice(b"PE\0\0");
        raw[k + 0x54..k + 0x56].copy_from_slice(&0x40u16.to_le_bytes());
        let opt = k + 0x58;
        raw[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        raw[opt + 0x20..opt + 0x24].copy_from_slice(&0x3000u32.to_le_bytes());

        let img = BootImage::parse(&raw).unwrap();
        assert!(
            crate::pe::parse(img.kernel).is_none(),
            "0x3000 is not a power of two"
        );
        let (_, plan) = inject(
            &img,
            &raw,
            &stub_with_slot(),
            &config_bytes(),
            DEFAULT_ALIGN,
            None,
        )
        .unwrap();
        assert_eq!(plan.pe_size_offset, None);
        assert_eq!(plan.image_size_after % DEFAULT_ALIGN as u64, 0);
    }
}
