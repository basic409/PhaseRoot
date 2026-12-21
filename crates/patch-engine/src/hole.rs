// SPDX-License-Identifier: GPL-2.0-only
//! Text-section code cave: place the payload inside an unused region already mapped executable.
//!
//! # Why this module exists
//!
//! Appending the payload to the tail of the image (after `_end`) lands in a **non-executable
//! data mapping**—early page tables only map `_text .. __start_rodata` as executable, so the
//! tail append region lacks execute permission. Making it executable has two drawbacks:
//! splitting 2 MiB block mappings to change page permissions (`set_memory_x`) is expensive
//! and may fail under `CONFIG_STRICT_KERNEL_RWX`, while allocating new executable memory
//! requires a runtime trigger—which itself would need to execute from the appended region,
//! creating a chicken-and-egg deadlock.
//!
//! This module takes a third path: **reuse an existing executable mapping at the end of `.text`**.
//! No runtime page-permission changes or bootstrap triggers are required.
//!
//! # Measured layout (6.6.57-android15)
//!
//! ```text
//! _stext          0x10000      start of .text
//! __start_rodata  0x1070000    end of .text (right boundary of executable mapping)
//! __hyp_text_end  0x1068000    end marker of KVM hypervisor code
//! ```
//!
//! `0x1068000 .. 0x1070000` is **8 pages (32 KiB) of contiguous zeros** satisfying four
//! safety criteria (see [`verify_hole`]):
//!
//! 1. Lies within `_stext .. __start_rodata` -> already mapped executable;
//! 2. All-zero contents -> overwriting destroys no stock data;
//! 3. Lies **outside** `__hyp_text_end` -> not freed by `free_reserved_area`
//!    (whose `end` argument is an exclusive upper bound `[start, end)`);
//! 4. No data-section pointers reference it -> no code reads its contents.
//!
//! The sole code reference to `0x1068000` (`0x37f8c`) passes it as a **boundary argument**
//! to `free_reserved_area(__hyp_text_start, __hyp_text_end, ...)` without reading or writing
//! its contents.
//!
//! # Trade-offs vs. tail append
//!
//! | Aspect | Text code cave | Tail append |
//! | --- | --- | --- |
//! | Runtime page-permission change | **Not needed** | Required (`set_memory_x` or exec alloc) |
//! | Runtime bootstrap trigger | **Not needed** | Required (deadlock risk with trampoline) |
//! | Image diff location | End of `.text` | Tail zero-padding area |
//! | `image_size` patch-back | **Not needed** | Must bump by one page |
//! | Risk | Cave mistaken for live code | Page permissions non-executable |

use crate::kallsyms::Kallsyms;

/// AOSP page size (`docs/SPEC.md` §9.11: layout page size is fixed at 4096).
pub const PAGE: usize = 4096;

/// Reason for code-cave localization failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoleError {
    /// Boundary symbol for the executable mapping was not found.
    MissingBoundary {
        /// Missing symbol name.
        name: &'static str,
    },
    /// Payload is larger than the available cave.
    TooSmall {
        /// Required payload size.
        need: usize,
        /// Available cave size.
        have: usize,
    },
    /// Cave lies outside the executable mapping range.
    NotExecutable {
        /// Cave start offset.
        start: usize,
        /// Executable range `(start, end)`.
        text: (usize, usize),
    },
    /// Cave start offset is not page-aligned.
    Misaligned {
        /// Cave start offset.
        start: usize,
    },
    /// Cave contents are not all zero (overwriting would corrupt stock data).
    NotZero {
        /// Offset of the first non-zero byte.
        first_nonzero: usize,
    },
    /// A kernel symbol lies inside the cave (indicating the region is in use).
    HasSymbol {
        /// Symbol name.
        name: String,
        /// Symbol address.
        addr: usize,
    },
    /// Cave is referenced by a pointer in the data section.
    Referenced {
        /// Address where the pointer resides.
        from: usize,
    },
}

impl core::fmt::Display for HoleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingBoundary { name } => write!(f, "boundary symbol {name} not found"),
            Self::TooSmall { need, have } => {
                write!(f, "payload {need} B exceeds the hole of {have} B")
            }
            Self::NotExecutable { start, text } => write!(
                f,
                "hole 0x{start:x} is outside the executable range [0x{:x}, 0x{:x})",
                text.0, text.1
            ),
            Self::Misaligned { start } => write!(f, "hole start 0x{start:x} is not page aligned"),
            Self::NotZero { first_nonzero } => write!(
                f,
                "hole is not all zero: vendor data at 0x{first_nonzero:x} would be destroyed"
            ),
            Self::HasSymbol { name, addr } => {
                write!(
                    f,
                    "symbol {name} @0x{addr:x} lives inside the hole, so it is in use"
                )
            }
            Self::Referenced { from } => {
                write!(f, "the hole is referenced by a data-section pointer (0x{from:x}); some code reads its content")
            }
        }
    }
}

impl std::error::Error for HoleError {}

/// Which kernel mapping tier the located cave belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoleKind {
    /// Already mapped read-only executable inside `[_stext, __start_rodata)`.
    Text,
    /// Trailing zero padding inside `[__start_rodata, __init_begin)` after all static
    /// page tables; requires a boot-time `mark_rodata_ro` ROX mapping patch.
    RodataTail,
    /// Append after `_end` (extending image size / PE SizeOfImage) and reserve + map
    /// the stub pages ROX during boot via an `.init.text` trampoline.
    TailAppend,
}

/// A usable code cave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hole {
    /// Cave start offset (RVA within payload, page-aligned).
    pub start: usize,
    /// Cave end offset (exclusive).
    pub end: usize,
    /// Upper-bound symbol name (the cave sits immediately **before** it).
    pub bound_symbol: &'static str,
    /// Mapping tier the cave belongs to.
    pub kind: HoleKind,
}

impl Hole {
    /// Cave length in bytes.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Whether the cave is empty.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

fn align_up(v: usize, align: usize) -> usize {
    (v + align - 1) & !(align - 1)
}

/// Locate an all-zero code cave.
///
/// Tier 1: scan **backward** from `__start_rodata` (right boundary of the executable
/// mapping) across all-zero pages inside `[_stext, __start_rodata)`. Also checks
/// backward from `__cfi_jt_start` when present (Linux 5.10/5.15 jump-table CFI).
///
/// Tier 2 fallback (when `.text` has no cave large enough, as on kernels whose `.text`
/// ends immediately with hypervisor code): scan **backward** from `__init_begin` across
/// all-zero pages inside `[__start_rodata, __init_begin)`, strictly after all static page
/// tables (`swapper_pg_dir`/`idmap_pg_dir`/`tramp_pg_dir`/`reserved_pg_dir`). This region
/// is mapped RO at boot and made ROX by `mark_rodata_ro` via the boot-time trampoline.
///
/// Tier 3 fallback: append after `_end` (extending `ImageHeader.image_size` and PE
/// `SizeOfImage`), reserving and mapping the stub pages ROX in `map_kernel`.
///
/// `need` is the payload size to place; the returned cave is at least `need` bytes.
pub fn find_hole(image: &[u8], ks: &Kallsyms, need: usize) -> Result<Hole, HoleError> {
    let text_lo = ks
        .value_of("_stext")
        .ok_or(HoleError::MissingBoundary { name: "_stext" })? as usize;
    let text_hi = ks
        .value_of("__start_rodata")
        .ok_or(HoleError::MissingBoundary {
            name: "__start_rodata",
        })? as usize;
    if text_hi <= text_lo || text_hi > image.len() {
        return Err(HoleError::MissingBoundary {
            name: "__start_rodata",
        });
    }

    // Tier 1: scan backward from the right boundary across all-zero pages.
    if let Some(hole) = find_text_tail_hole(image, ks, text_lo, text_hi, "__start_rodata", need) {
        return Ok(hole);
    }
    // Tier 1b: Linux 5.10/5.15 jump-table CFI reserves `__cfi_jt_start..` for the
    // jump table, with a large zero cave immediately before `__cfi_jt_start`.
    if let Some(jt) = ks.value_of("__cfi_jt_start").map(|v| v as usize) {
        if jt > text_lo && jt < text_hi && jt <= image.len() {
            if let Some(hole) = find_text_tail_hole(image, ks, text_lo, jt, "__cfi_jt_start", need)
            {
                return Ok(hole);
            }
        }
    }

    // Tier 2: trailing zero padding inside [__start_rodata, __init_begin) after static page tables.
    if let Some(hole) = find_rodata_tail_hole(image, ks, need) {
        return Ok(hole);
    }

    // Tier 3: append after `_end`.
    find_tail_append_hole(image, ks, need).ok_or(HoleError::TooSmall { need, have: 0 })
}

fn find_text_tail_hole(
    image: &[u8],
    ks: &Kallsyms,
    text_lo: usize,
    text_hi: usize,
    bound_symbol: &'static str,
    need: usize,
) -> Option<Hole> {
    let mut start = text_hi;
    while start >= text_lo + PAGE {
        let page_lo = start - PAGE;
        if image[page_lo..start].iter().all(|&b| b == 0) {
            start = page_lo;
        } else {
            break;
        }
    }
    if start == text_hi {
        return None;
    }
    let hole = Hole {
        start,
        end: text_hi,
        bound_symbol,
        kind: HoleKind::Text,
    };
    verify_hole(image, ks, &hole, need).ok()?;
    Some(hole)
}

/// Find a Tier-3 `HoleKind::TailAppend` landing region after `_end`.
///
/// Requires `_end` page-aligned, `_edata <= image.len() <= _end` with zero bytes after
/// `_edata`, and branch reachability from `_stext` (`< +/-128 MiB`). Allocates
/// `align_up(need, 0x10000)` bytes.
pub fn find_tail_append_hole(image: &[u8], ks: &Kallsyms, need: usize) -> Option<Hole> {
    let text_lo = ks.value_of("_stext")? as usize;
    let _data = ks.value_of("_data")? as usize;
    let edata = ks.value_of("_edata")? as usize;
    let end = ks.value_of("_end")? as usize;
    if !end.is_multiple_of(PAGE) || edata > end || edata > image.len() || image.len() > end {
        return None;
    }
    if image[edata..].iter().any(|&b| b != 0) {
        return None;
    }
    // 64 KiB segment alignment (matches kernel linker script).
    let alloc = align_up(need, 0x10000);
    let new_end = end.checked_add(alloc)?;
    // Branch reachability from _stext (B imm26 +/-128 MiB).
    if new_end.saturating_sub(text_lo) >= 0x0780_0000 {
        return None;
    }
    let hole = Hole {
        start: end,
        end: new_end,
        bound_symbol: "_end",
        kind: HoleKind::TailAppend,
    };
    verify_hole(image, ks, &hole, need).ok()?;
    Some(hole)
}

fn find_rodata_tail_hole(image: &[u8], ks: &Kallsyms, need: usize) -> Option<Hole> {
    let text_lo = ks.value_of("_stext")? as usize;
    let rodata_lo = ks.value_of("__start_rodata")? as usize;
    let init_begin = ks
        .value_of("__init_begin")
        .or_else(|| ks.value_of("__inittext_begin"))? as usize;
    if init_begin <= rodata_lo || init_begin > image.len() {
        return None;
    }

    // Must have static page tables located and leave them untouched.
    let mut min_safe_lo = rodata_lo;
    if let Some(v) = ks.value_of("swapper_pg_end").map(|v| v as usize) {
        if v >= rodata_lo && v <= init_begin {
            min_safe_lo = min_safe_lo.max(v);
        }
    } else if let Some(v) = ks.value_of("swapper_pg_dir").map(|v| v as usize) {
        if v >= rodata_lo && v < init_begin {
            min_safe_lo = min_safe_lo.max(v + PAGE);
        }
    }
    for sym in [
        "idmap_pg_dir",
        "tramp_pg_dir",
        "reserved_pg_dir",
        "init_idmap_pg_dir",
    ] {
        if let Some(v) = ks.value_of(sym).map(|v| v as usize) {
            if v >= rodata_lo && v < init_begin {
                min_safe_lo = min_safe_lo.max(v + PAGE);
            }
        }
    }
    for sym in [
        "__end_rodata",
        "__idmap_text_end",
        "__entry_tramp_text_end",
        "__hyp_rodata_end",
    ] {
        if let Some(v) = ks.value_of(sym).map(|v| v as usize) {
            if v >= rodata_lo && v <= init_begin {
                min_safe_lo = min_safe_lo.max(align_up(v, PAGE));
            }
        }
    }
    if min_safe_lo <= rodata_lo || min_safe_lo >= init_begin {
        return None;
    }

    // Branch reachability from _stext (payload is jumped to via B imm26 +/-128 MiB).
    if init_begin.saturating_sub(text_lo) >= 0x0780_0000 {
        return None;
    }

    let mut start = init_begin;
    while start >= min_safe_lo + PAGE {
        let page_lo = start - PAGE;
        if image[page_lo..start].iter().all(|&b| b == 0) {
            start = page_lo;
        } else {
            break;
        }
    }
    if start == init_begin {
        return None;
    }
    let hole = Hole {
        start,
        end: init_begin,
        bound_symbol: "__init_begin",
        kind: HoleKind::RodataTail,
    };
    verify_hole(image, ks, &hole, need).ok()?;
    Some(hole)
}

/// Verify that a code cave satisfies all safety criteria.
///
/// `need` is the payload size to write; the cave must be at least that large.
pub fn verify_hole(image: &[u8], ks: &Kallsyms, hole: &Hole, need: usize) -> Result<(), HoleError> {
    // 1. Capacity.
    if hole.len() < need {
        return Err(HoleError::TooSmall {
            need,
            have: hole.len(),
        });
    }
    // 2. Page alignment.
    if !hole.start.is_multiple_of(PAGE) {
        return Err(HoleError::Misaligned { start: hole.start });
    }
    // 3. Within the expected mapping range for this tier.
    let text_lo = ks
        .value_of("_stext")
        .ok_or(HoleError::MissingBoundary { name: "_stext" })? as usize;
    let rodata_lo = ks
        .value_of("__start_rodata")
        .ok_or(HoleError::MissingBoundary {
            name: "__start_rodata",
        })? as usize;
    match hole.kind {
        HoleKind::Text => {
            let upper = match hole.bound_symbol {
                "__cfi_jt_start" => ks
                    .value_of("__cfi_jt_start")
                    .map(|v| v as usize)
                    .unwrap_or(rodata_lo),
                _ => rodata_lo,
            };
            if hole.start < text_lo || hole.end > upper {
                return Err(HoleError::NotExecutable {
                    start: hole.start,
                    text: (text_lo, upper),
                });
            }
        }
        HoleKind::TailAppend => {
            let end_sym =
                ks.value_of("_end")
                    .ok_or(HoleError::MissingBoundary { name: "_end" })? as usize;
            if hole.start != end_sym || hole.end <= hole.start {
                return Err(HoleError::NotExecutable {
                    start: hole.start,
                    text: (end_sym, end_sym),
                });
            }
            if hole.end.saturating_sub(text_lo) >= 0x0780_0000 {
                return Err(HoleError::NotExecutable {
                    start: hole.start,
                    text: (text_lo, text_lo + 0x0780_0000),
                });
            }
        }
        HoleKind::RodataTail => {
            let init_begin = ks
                .value_of("__init_begin")
                .or_else(|| ks.value_of("__inittext_begin"))
                .ok_or(HoleError::MissingBoundary {
                    name: "__init_begin",
                })? as usize;
            if hole.start < rodata_lo || hole.end > init_begin {
                return Err(HoleError::NotExecutable {
                    start: hole.start,
                    text: (rodata_lo, init_begin),
                });
            }
            // Never overlap static page tables.
            let swapper_pg = match ks.value_of("swapper_pg_end").map(|v| v as usize) {
                Some(v) if v >= rodata_lo && v <= init_begin => Some(v),
                _ => ks
                    .value_of("swapper_pg_dir")
                    .map(|v| v as usize)
                    .filter(|&v| v >= rodata_lo && v < init_begin)
                    .map(|v| v + PAGE),
            };
            let Some(swapper_pg) = swapper_pg else {
                return Err(HoleError::MissingBoundary {
                    name: "swapper_pg_dir",
                });
            };
            if hole.start < swapper_pg {
                return Err(HoleError::NotExecutable {
                    start: hole.start,
                    text: (swapper_pg, init_begin),
                });
            }
            for sym in [
                "idmap_pg_dir",
                "tramp_pg_dir",
                "reserved_pg_dir",
                "init_idmap_pg_dir",
            ] {
                if let Some(v) = ks.value_of(sym).map(|v| v as usize) {
                    if v >= rodata_lo && v < init_begin && hole.start < v + PAGE {
                        return Err(HoleError::NotExecutable {
                            start: hole.start,
                            text: (v + PAGE, init_begin),
                        });
                    }
                }
            }
        }
    }
    // 4. All-zero contents (overwriting destroys no stock data).
    if hole.kind != HoleKind::TailAppend {
        let region = image
            .get(hole.start..hole.end)
            .ok_or(HoleError::TooSmall { need, have: 0 })?;
        if let Some(off) = region.iter().position(|&b| b != 0) {
            return Err(HoleError::NotZero {
                first_nonzero: hole.start + off,
            });
        }
    }
    // 5. No kernel symbols inside the cave.
    //
    // Boundary markers sitting exactly at `hole.start` are exempt: symbols like
    // `__hyp_text_end` or `swapper_pg_end` mark the end of the preceding region rather than the
    // start of data inside the cave. Code referencing them only passes the address as an
    // exclusive boundary without reading or writing its contents. Only symbols strictly
    // **inside** the cave indicate use.
    for sym in ks.symbols() {
        let v = sym.value as usize;
        if v > hole.start && v < hole.end {
            return Err(HoleError::HasSymbol {
                name: sym.name.clone(),
                addr: v,
            });
        }
    }
    if hole.kind == HoleKind::TailAppend {
        return Ok(());
    }
    // 6. No data-section pointers pointing into the cave (which would imply reads).
    let data_lo = ks.value_of("_data").unwrap_or(rodata_lo as u64) as usize;
    let mut p = data_lo;
    while p + 8 <= image.len() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&image[p..p + 8]);
        let v = u64::from_le_bytes(b) as usize;
        if v >= hole.start && v < hole.end {
            return Err(HoleError::Referenced { from: p });
        }
        p += 8;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a synthetic payload with a text-section code cave.
    ///
    /// Layout: `.text` 0x10000..0x20000 with an 8-page all-zero cave at 0x18000..0x20000;
    /// `__start_rodata` = 0x20000; `_data` = 0x30000.
    fn synth() -> (Vec<u8>, Kallsyms) {
        let mut buf = vec![0xAAu8; 0x40000];
        // Text section: non-zero contents.
        for b in buf[0x10000..0x18000].iter_mut() {
            *b = 0x11;
        }
        // Code cave: 8 pages (32 KiB) of zeros.
        for b in buf[0x18000..0x20000].iter_mut() {
            *b = 0;
        }
        // rodata / data: non-zero.
        for b in buf[0x20000..0x40000].iter_mut() {
            *b = 0x22;
        }
        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x10000),
            ("__start_rodata", 0x20000),
            ("_data", 0x30000),
            ("some_func", 0x10000),
        ]);
        (buf, ks)
    }

    #[test]
    fn finds_the_trailing_zero_hole() {
        let (buf, ks) = synth();
        let hole = find_hole(&buf, &ks, 2048).expect("should find a hole");
        assert_eq!(hole.start, 0x18000);
        assert_eq!(hole.end, 0x20000);
        assert_eq!(hole.len(), 8 * PAGE);
        assert_eq!(hole.bound_symbol, "__start_rodata");
        assert_eq!(hole.kind, HoleKind::Text);
    }

    #[test]
    fn rejects_hole_smaller_than_payload() {
        let (buf, ks) = synth();
        let hole = Hole {
            start: 0x18000,
            end: 0x19000,
            bound_symbol: "__start_rodata",
            kind: HoleKind::Text,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 8 * PAGE),
            Err(HoleError::TooSmall { .. })
        ));
    }

    #[test]
    fn rejects_non_zero_hole() {
        let (mut buf, ks) = synth();
        // Write one non-zero byte into the cave: overwriting would destroy stock data.
        buf[0x18800] = 0x7F;
        let hole = Hole {
            start: 0x18000,
            end: 0x20000,
            bound_symbol: "__start_rodata",
            kind: HoleKind::Text,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 1024),
            Err(HoleError::NotZero {
                first_nonzero: 0x18800
            })
        ));
    }

    #[test]
    fn rejects_hole_outside_executable_range() {
        let (buf, ks) = synth();
        // Cave falls inside rodata: not executable.
        let hole = Hole {
            start: 0x20000,
            end: 0x21000,
            bound_symbol: "__start_rodata",
            kind: HoleKind::Text,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 1024),
            Err(HoleError::NotExecutable { .. })
        ));
    }

    #[test]
    fn rejects_misaligned_hole() {
        let (mut buf, ks) = synth();
        for b in buf[0x18100..0x20000].iter_mut() {
            *b = 0;
        }
        let hole = Hole {
            start: 0x18100,
            end: 0x20000,
            bound_symbol: "__start_rodata",
            kind: HoleKind::Text,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 1024),
            Err(HoleError::Misaligned { .. })
        ));
    }

    #[test]
    fn rejects_hole_containing_a_symbol() {
        let (buf, _) = synth();
        // Symbol inside the cave: region is occupied.
        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x10000),
            ("__start_rodata", 0x20000),
            ("_data", 0x30000),
            ("occupied", 0x19000), // inside the cave
        ]);
        let hole = Hole {
            start: 0x18000,
            end: 0x20000,
            bound_symbol: "__start_rodata",
            kind: HoleKind::Text,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 1024),
            Err(HoleError::HasSymbol { .. })
        ));
    }

    #[test]
    fn rejects_hole_referenced_from_data() {
        let (mut buf, ks) = synth();
        // Place a pointer in `.data` pointing into the cave.
        buf[0x30000..0x30008].copy_from_slice(&(0x18000u64).to_le_bytes());
        let hole = Hole {
            start: 0x18000,
            end: 0x20000,
            bound_symbol: "__start_rodata",
            kind: HoleKind::Text,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 1024),
            Err(HoleError::Referenced { from: 0x30000 })
        ));
    }

    #[test]
    fn missing_boundary_symbol_fails() {
        let (buf, _) = synth();
        let ks = Kallsyms::from_pairs(&[("_stext", 0x10000)]);
        assert!(matches!(
            find_hole(&buf, &ks, 2048),
            Err(HoleError::MissingBoundary {
                name: "__start_rodata"
            })
        ));
    }

    /// Synthetic layout like 1+13boot.img: `.text` ends with hyp code (zero cave),
    /// `__start_rodata`..`__init_begin` has rodata, static page tables, then zero padding.
    fn synth_rodata_tail() -> (Vec<u8>, Kallsyms) {
        let mut buf = vec![0xAAu8; 0x100000];
        // .text 0x10000..0x20000 all non-zero
        for b in buf[0x10000..0x20000].iter_mut() {
            *b = 0x11;
        }
        // rodata 0x20000..0x28000 non-zero
        for b in buf[0x20000..0x28000].iter_mut() {
            *b = 0x22;
        }
        // static page tables 0x28000..0x2c000 non-zero
        for b in buf[0x28000..0x2c000].iter_mut() {
            *b = 0x33;
        }
        // tail padding 0x2c000..0x30000 all zero (16 KiB = 4 pages)
        for b in buf[0x2c000..0x30000].iter_mut() {
            *b = 0;
        }
        // inittext 0x30000..0x40000 non-zero
        for b in buf[0x30000..0x40000].iter_mut() {
            *b = 0x44;
        }
        let ks = Kallsyms::from_pairs(&[
            ("_stext", 0x10000),
            ("__start_rodata", 0x20000),
            ("__end_rodata", 0x28000),
            ("swapper_pg_dir", 0x28000),
            ("swapper_pg_end", 0x2c000),
            ("__init_begin", 0x30000),
            ("_data", 0x38000),
        ]);
        (buf, ks)
    }

    #[test]
    fn falls_back_to_rodata_tail_when_text_has_no_cave() {
        let (buf, ks) = synth_rodata_tail();
        let hole = find_hole(&buf, &ks, 8192).expect("should find rodata tail cave");
        assert_eq!(hole.kind, HoleKind::RodataTail);
        assert_eq!(hole.start, 0x2c000);
        assert_eq!(hole.end, 0x30000);
        assert_eq!(hole.len(), 4 * PAGE);
        assert_eq!(hole.bound_symbol, "__init_begin");
    }

    #[test]
    fn rodata_tail_ignores_pg_dirs_outside_rodata_region() {
        let (buf, mut ks) = synth_rodata_tail();
        // Add init_idmap_pg_dir after __init_begin (in .init.data): it must not
        // push the lower bound past the actual rodata tail cave.
        let mut pairs: Vec<(&str, u64)> = ks
            .symbols()
            .iter()
            .map(|s| (s.name.as_str(), s.value))
            .collect();
        pairs.push(("init_idmap_pg_dir", 0x34000));
        ks = Kallsyms::from_pairs(&pairs);
        let hole = find_hole(&buf, &ks, 8192).expect("should find rodata tail cave");
        assert_eq!(hole.kind, HoleKind::RodataTail);
        assert_eq!(hole.start, 0x2c000);
        assert_eq!(hole.end, 0x30000);
    }

    #[test]
    fn rodata_tail_never_overlaps_swapper_pg_dir() {
        let (mut buf, ks) = synth_rodata_tail();
        // Zero the static page tables too; without swapper_pg_end guard the scan would
        // swallow them, but verify_hole must still reject a hole overlapping swapper_pg_dir.
        for b in buf[0x28000..0x2c000].iter_mut() {
            *b = 0;
        }
        let hole = Hole {
            start: 0x28000,
            end: 0x30000,
            bound_symbol: "__init_begin",
            kind: HoleKind::RodataTail,
        };
        assert!(matches!(
            verify_hole(&buf, &ks, &hole, 1024),
            Err(HoleError::NotExecutable { .. })
        ));
    }
}
