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

/// A usable text-section code cave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hole {
    /// Cave start offset (RVA within payload, page-aligned).
    pub start: usize,
    /// Cave end offset (exclusive).
    pub end: usize,
    /// Upper-bound symbol name (the cave sits immediately **before** it).
    pub bound_symbol: &'static str,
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

/// Locate an all-zero code cave at the end of `.text`.
///
/// Strategy: scan **backward** from `__start_rodata` (right boundary of the executable
/// mapping) across all-zero pages to find the maximal contiguous zero region, bounded
/// on the left by `_stext`.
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

    // Scan backward from the right boundary across all-zero pages.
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
        // Not even a single all-zero page exists.
        return Err(HoleError::TooSmall { need, have: 0 });
    }

    let hole = Hole {
        start,
        end: text_hi,
        bound_symbol: "__start_rodata",
    };
    verify_hole(image, ks, &hole, need)?;
    Ok(hole)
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
    // 3. Within executable mapping.
    let text_lo = ks
        .value_of("_stext")
        .ok_or(HoleError::MissingBoundary { name: "_stext" })? as usize;
    let text_hi = ks
        .value_of("__start_rodata")
        .ok_or(HoleError::MissingBoundary {
            name: "__start_rodata",
        })? as usize;
    if hole.start < text_lo || hole.end > text_hi {
        return Err(HoleError::NotExecutable {
            start: hole.start,
            text: (text_lo, text_hi),
        });
    }
    // 4. All-zero contents (overwriting destroys no stock data).
    let region = image
        .get(hole.start..hole.end)
        .ok_or(HoleError::TooSmall { need, have: 0 })?;
    if let Some(off) = region.iter().position(|&b| b != 0) {
        return Err(HoleError::NotZero {
            first_nonzero: hole.start + off,
        });
    }
    // 5. No kernel symbols inside the cave.
    //
    // Boundary markers sitting exactly at `hole.start` are exempt: symbols like
    // `__hyp_text_end` mark the end of the preceding region rather than the start
    // of data inside the cave. Code referencing them only passes the address as an
    // exclusive boundary (e.g., `end` in `free_reserved_area`) without reading or
    // writing its contents. Only symbols strictly **inside** the cave indicate use.
    for sym in ks.symbols() {
        let v = sym.value as usize;
        if v > hole.start && v < hole.end {
            return Err(HoleError::HasSymbol {
                name: sym.name.clone(),
                addr: v,
            });
        }
    }
    // 6. No data-section pointers pointing into the cave (which would imply reads).
    let data_lo = ks.value_of("_data").unwrap_or(text_hi as u64) as usize;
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
    }

    #[test]
    fn rejects_hole_smaller_than_payload() {
        let (buf, ks) = synth();
        let hole = Hole {
            start: 0x18000,
            end: 0x19000,
            bound_symbol: "__start_rodata",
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
}
