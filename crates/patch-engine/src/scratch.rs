// SPDX-License-Identifier: GPL-2.0-only
//! Two-segment placement: code/read-only data in a `.text` hole, writable state in tail alignment padding.
//!
//! # Why two segments are required (Round 13 review prerequisite)
//!
//! A `.text` hole lies within `[_stext, _etext)`, which `map_kernel()` maps with `kernel_exec_prot()`,
//! defaulting to `PAGE_KERNEL_ROX`—**read-only executable**. Placing `.data` / `.bss` there causes
//! a Permission Fault on the very first `NONCE_SEQ.fetch_add` or `try_claim` CAS.
//!
//! Zero-filled holes only solve the **initial value**, not **writability**.
//!
//! # Writable region: `[init_pg_end, _end)`
//!
//! In `vmlinux.lds.S`, this is pure alignment padding between `init_pg_end` and `ALIGN(SEGMENT_ALIGN)`:
//!
//! ```text
//! init_pg_dir   0x2333000  B
//! init_pg_end   0x2336000  B
//! _end          0x2340000  B   -> 40 KiB writable region, zero symbols
//! ```
//!
//! `[_data, _end)` is mapped **writable** with `PAGE_KERNEL` and permanently reserved via
//! `memblock_reserve(__pa_symbol(_stext), _end - _stext)` in `init.c`.
//!
//! **Never use `init_pg_dir .. init_pg_end`**: `paging_init()` returns those 3 pages to the page
//! allocator, so anything written there can be overwritten at any time.
//!
//! # Three caveats
//!
//! 1. Contents at boot are **uninitialized** (not guaranteed zero)—the payload must initialize on first use;
//! 2. The injector must record its RVA in the config block;
//! 3. Other kernels may have less padding; verify `_end - init_pg_end >= need`, or fail closed.

use crate::kallsyms::Kallsyms;

/// Failure reasons when locating the writable scratch region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScratchError {
    /// A required boundary symbol is missing.
    MissingSymbol {
        /// Name of the missing symbol.
        name: &'static str,
    },
    /// Writable region capacity is insufficient.
    TooSmall {
        /// Required byte count.
        need: usize,
        /// Available byte count.
        have: usize,
    },
    /// Writable region start is not page-aligned.
    Misaligned {
        /// Region start offset.
        start: usize,
    },
    /// A kernel symbol resides inside the region (indicating it is in use).
    HasSymbol {
        /// Symbol name.
        name: String,
        /// Symbol address.
        addr: usize,
    },
    /// Region falls outside `[_data, _end)` (not in the writable mapping).
    NotWritable {
        /// Region start offset.
        start: usize,
        /// Writable mapping range.
        writable: (usize, usize),
    },
}

impl core::fmt::Display for ScratchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingSymbol { name } => write!(f, "boundary symbol {name} not found"),
            Self::TooSmall { need, have } => {
                write!(
                    f,
                    "writable region is {have} B, short of the {need} B needed"
                )
            }
            Self::Misaligned { start } => {
                write!(f, "writable region start 0x{start:x} is not page aligned")
            }
            Self::HasSymbol { name, addr } => {
                write!(
                    f,
                    "symbol {name} @0x{addr:x} lives inside the writable region, so it is in use"
                )
            }
            Self::NotWritable { start, writable } => write!(
                f,
                "writable region 0x{start:x} is outside the writable mapping [0x{:x}, 0x{:x})",
                writable.0, writable.1
            ),
        }
    }
}

impl std::error::Error for ScratchError {}

/// A writable scratch region (tail alignment padding).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scratch {
    /// Start offset (payload-relative RVA, page-aligned).
    pub start: usize,
    /// End offset (exclusive, equal to `_end`).
    pub end: usize,
}

impl Scratch {
    /// Capacity in bytes.
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    /// Returns true if the region is empty.
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

/// AOSP page size.
pub const PAGE: usize = 4096;

/// Runtime state capacity shared with the device.
pub const STATE_SIZE: usize = shared_abi::RUNTIME_STATE_BYTES;

/// Locates the writable region `[init_pg_end, _end)` (Linux 5.10–6.6) or falls back to
/// `[align_up(__bss_stop, PAGE), _end)` (Linux 6.9/6.12/6.18+, where `init_pg_end` was removed).
///
/// `need` is the required byte count; fails closed if capacity is insufficient.
pub fn find_scratch(ks: &Kallsyms, need: usize) -> Result<Scratch, ScratchError> {
    let start = ks
        .value_of("init_pg_end")
        .or_else(|| ks.value_of("__bss_stop"))
        .ok_or(ScratchError::MissingSymbol {
            name: "init_pg_end",
        })? as usize;
    let end = ks
        .value_of("_end")
        .ok_or(ScratchError::MissingSymbol { name: "_end" })? as usize;
    // Only `[_data, _end)` is mapped writable; `init_pg_end` must lie within it.
    let data = ks
        .value_of("_data")
        .ok_or(ScratchError::MissingSymbol { name: "_data" })? as usize;
    if end <= start || start < data {
        return Err(ScratchError::NotWritable {
            start,
            writable: (data, end),
        });
    }
    // Page-align the start upward (`init_pg_end` is `init_pg_dir + 3 pages`, typically already aligned).
    let start = start.div_ceil(PAGE) * PAGE;
    if start >= end {
        return Err(ScratchError::TooSmall { need, have: 0 });
    }
    let scratch = Scratch { start, end };
    verify_scratch(ks, &scratch, need)?;
    Ok(scratch)
}

/// Verifies that the writable region satisfies all invariants.
pub fn verify_scratch(ks: &Kallsyms, s: &Scratch, need: usize) -> Result<(), ScratchError> {
    if s.len() < need {
        return Err(ScratchError::TooSmall {
            need,
            have: s.len(),
        });
    }
    if !s.start.is_multiple_of(PAGE) {
        return Err(ScratchError::Misaligned { start: s.start });
    }
    let data = ks
        .value_of("_data")
        .ok_or(ScratchError::MissingSymbol { name: "_data" })? as usize;
    let end = ks
        .value_of("_end")
        .ok_or(ScratchError::MissingSymbol { name: "_end" })? as usize;
    if s.start < data || s.end > end {
        return Err(ScratchError::NotWritable {
            start: s.start,
            writable: (data, end),
        });
    }
    // No kernel symbols may lie inside the region; `init_pg_end` and `_end` themselves are boundary markers and exempt.
    for sym in ks.symbols() {
        let v = sym.value as usize;
        if v > s.start && v < s.end {
            return Err(ScratchError::HasSymbol {
                name: sym.name.clone(),
                addr: v,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ks() -> Kallsyms {
        Kallsyms::from_pairs(&[
            ("_data", 0x20a_0000),
            ("init_pg_dir", 0x233_3000),
            ("init_pg_end", 0x233_6000),
            ("_end", 0x234_0000),
        ])
    }

    #[test]
    fn locates_the_tail_padding_region() {
        let s = find_scratch(&ks(), 1024).expect("should find a writable region");
        assert_eq!(s.start, 0x233_6000);
        assert_eq!(s.end, 0x234_0000);
        assert_eq!(s.len(), 40 * 1024);
    }

    #[test]
    fn rejects_when_too_small() {
        assert!(matches!(
            find_scratch(&ks(), 64 * 1024),
            Err(ScratchError::TooSmall { .. })
        ));
    }

    #[test]
    fn rejects_region_outside_writable_mapping() {
        // `init_pg_end` precedes `_data`: outside the writable mapping.
        let bad = Kallsyms::from_pairs(&[
            ("_data", 0x234_0000),
            ("init_pg_end", 0x233_6000),
            ("_end", 0x234_1000),
        ]);
        assert!(matches!(
            find_scratch(&bad, 1024),
            Err(ScratchError::NotWritable { .. })
        ));
    }

    #[test]
    fn rejects_region_containing_a_symbol() {
        let bad = Kallsyms::from_pairs(&[
            ("_data", 0x20a_0000),
            ("init_pg_end", 0x233_6000),
            ("_end", 0x234_0000),
            ("something", 0x233_8000),
        ]);
        assert!(matches!(
            find_scratch(&bad, 1024),
            Err(ScratchError::HasSymbol { .. })
        ));
    }

    #[test]
    fn boundary_symbols_on_the_edges_are_exempt() {
        // `init_pg_end` equals start and `_end` equals end: both are boundary markers and exempt.
        let k = ks();
        let s = Scratch {
            start: 0x233_6000,
            end: 0x234_0000,
        };
        assert!(verify_scratch(&k, &s, 1024).is_ok());
    }

    #[test]
    fn missing_symbol_fails() {
        let bad = Kallsyms::from_pairs(&[("_data", 0x20a_0000), ("_end", 0x234_0000)]);
        assert!(matches!(
            find_scratch(&bad, 1024),
            Err(ScratchError::MissingSymbol {
                name: "init_pg_end"
            })
        ));
    }

    #[test]
    fn falls_back_to_bss_stop_on_6_12_plus_kernels() {
        let ks_612 = Kallsyms::from_pairs(&[
            ("_data", 0x20a_0000),
            ("__bss_stop", 0x233_5800),
            ("_end", 0x234_0000),
        ]);
        let s = find_scratch(&ks_612, 1024).expect("should fall back to __bss_stop");
        assert_eq!(s.start, 0x233_6000);
        assert_eq!(s.end, 0x234_0000);
        assert_eq!(s.len(), 40 * 1024);
    }
}
