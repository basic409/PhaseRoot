// SPDX-License-Identifier: GPL-2.0-only
//! `__ksymtab` parser: exported symbol table for GKI kernels.
//!
//! Entry layout (`include/linux/export-internal.h`):
//!
//! ```c
//! struct kernel_symbol {
//!     int value_offset;     // PREL32: target = field address + offset
//!     int name_offset;      // PREL32
//!     int namespace_offset; // PREL32
//! };
//! ```
//!
//! Four empirically verified rules (real `boot.img`, 6.6.57-android15 GKI):
//!
//! 1. **PREL32 is relative to the field's own address**, not the entry start. The
//!    lookup condition is `field + i32(field) == target`; writing `field + 4 + i32(field)`
//!    would make `value_target == entry` hold trivially and classify the entire table as junk.
//! 2. **Symbol values can exceed the payload length**: data symbols live in `.bss` and
//!    have no file bytes (e.g., `fs_bio_set` has value `0x22f7778` while the payload is
//!    only `0x22a1a00`). Thus the value upper bound is
//!    `max(payload_len, Image.image_size, PE SizeOfImage)`: bare `Image` (`CONFIG_EFI=n`)
//!    has no PE header, while PE-wrapped images tuck `Image` fields into the DOS header,
//!    so both must be checked.
//! 3. **Symbol values are not guaranteed 4-byte aligned**: `EXPORT_SYMBOL` can export
//!    unaligned global data symbols (`bool` / `u8` / `u16` / `char[]`). Enforcing alignment
//!    would split a contiguous table in half and silently drop up to 63 valid function symbols
//!    when either side falls below `MIN_RUN`.
//! 4. **Empty namespaces have two encodings**: 5.10–6.3 (before the GKI `EXPORT_SYMBOL`
//!    refactor) writes `namespace_offset` as literal `0`; 6.4+ writes a PREL32 pointing to
//!    a NUL byte in the string section—note that LLD's `SHF_MERGE | SHF_STRINGS` tail-merges
//!    this single NUL onto the trailing NUL of a preceding symbol name, so the "previous byte
//!    must not be an identifier char" start-of-string check **must not** be applied to empty
//!    strings.
//!
//! This module only covers **exported** symbols. Unexported kernel functions (such as
//! `commit_creds`) are not in this table—empirically their names have no PREL32 references
//! anywhere in the payload—and must be resolved separately via `kallsyms`.

use std::collections::HashMap;

/// Entry stride (`sizeof(struct kernel_symbol)`).
pub const STRIDE: usize = 12;

/// Maximum length for symbol names and namespaces; longer strings are rejected.
const MAX_NAME: usize = 160;

/// Minimum contiguous entries required to recognize a table run (far above random coincidence).
const MIN_RUN: usize = 64;

/// A single exported symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymEntry {
    /// Symbol value. On local images (`image_base == 0`, `.text` `RawPtr == VA`),
    /// this is simultaneously the payload offset and pre-KASLR link address.
    pub value: u64,
    /// Symbol name.
    pub name: String,
    /// Symbol namespace; empty string if none.
    pub namespace: String,
}

/// Reason for `__ksymtab` parse failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KsymtabError {
    /// No sufficiently long symbol table run was found.
    NoTable,
}

impl core::fmt::Display for KsymtabError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoTable => f.write_str("no __ksymtab in the payload"),
        }
    }
}

impl std::error::Error for KsymtabError {}

/// Parsed exported symbol table.
#[derive(Debug, Clone, Default)]
pub struct Ksymtab {
    spans: Vec<(usize, usize)>,
    entries: Vec<SymEntry>,
    index: HashMap<String, usize>,
}

fn rd_i32(payload: &[u8], off: usize) -> Option<i32> {
    let b = payload.get(off..off + 4)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read a NUL-terminated identifier at `off`.
///
/// When `allow_empty` is true, a leading NUL byte is treated as an empty string—**the
/// empty check must precede `require_start`**: an empty string is a single NUL byte and
/// cannot be a "suffix fragment", whereas LLD's `SHF_MERGE | SHF_STRINGS` tail-merges
/// empty strings onto the trailing NUL of the previous symbol name (whose preceding byte
/// is an identifier character); checking `require_start` first would reject the whole table.
///
/// When `require_start` is true, the byte immediately before `off` must **not** be an
/// identifier character: real table entries point to the start of a string, whereas
/// coincidental hits inside the string section yield **suffix fragments** (e.g., `u` / `d` /
/// `e_detach`) whose preceding byte is alphabetic.
fn ident_at(payload: &[u8], off: usize, allow_empty: bool, require_start: bool) -> Option<&str> {
    let rest = payload.get(off..)?;
    if rest.is_empty() {
        return None;
    }
    if rest[0] == 0 {
        return if allow_empty { Some("") } else { None };
    }
    if require_start {
        let prev = *payload.get(off.checked_sub(1)?)?;
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' || prev == b'$' {
            return None;
        }
    }
    let end = rest.iter().take(MAX_NAME).position(|&b| b == 0)?;
    let s = &rest[..end];
    let valid_char = |c: u8| {
        c.is_ascii_alphanumeric()
            || c == b'_'
            || c == b'.'
            || c == b'$'
            || (allow_empty && matches!(c, b':' | b'-'))
    };
    if !s.iter().all(|&c| valid_char(c)) {
        return None;
    }
    core::str::from_utf8(s).ok()
}

/// Parse one table entry at `e`; returns `None` if invalid.
///
/// **Does not require 4-byte alignment of symbol values**: `EXPORT_SYMBOL` can export
/// unaligned global data symbols (`bool`/`u8`/`u16`/`char[]`), and requiring alignment
/// would split the table in the middle.
///
/// Accepts both `namespace_offset` encodings:
/// * literal `0` (5.10–6.3, prior to the 6.4 `EXPORT_SYMBOL` refactor);
/// * PREL32 pointing to a NUL byte or identifier in the string section (6.4+).
fn entry_at(payload: &[u8], e: usize, vmax: u64) -> Option<SymEntry> {
    if e.checked_add(STRIDE)? > payload.len() {
        return None;
    }
    let v = (e as i64).checked_add(i64::from(rd_i32(payload, e)?))?;
    if v < 0 || (v as u64) >= vmax {
        return None;
    }
    let nm = (e as i64 + 4).checked_add(i64::from(rd_i32(payload, e + 4)?))?;
    let name = ident_at(payload, usize::try_from(nm).ok()?, false, true)?;
    let ns_raw = rd_i32(payload, e + 8)?;
    let namespace = if ns_raw == 0 {
        ""
    } else {
        let ns = (e as i64 + 8).checked_add(i64::from(ns_raw))?;
        ident_at(payload, usize::try_from(ns).ok()?, true, true)?
    };
    Some(SymEntry {
        value: v as u64,
        name: name.to_owned(),
        namespace: namespace.to_owned(),
    })
}

impl Ksymtab {
    /// Parse the exported symbol table from a kernel payload.
    ///
    /// The value upper bound is the maximum of payload length, `Image` header `image_size`,
    /// and PE `SizeOfImage`: data symbols live in `.bss` (no file bytes) and bare `Image`
    /// (`CONFIG_EFI=n`) has no PE header, so all three must be considered—matching
    /// `inject::declared_footprint`.
    pub fn parse(payload: &[u8]) -> Result<Self, KsymtabError> {
        let mut vmax = payload.len() as u64;
        if let Some(h) = crate::image::ImageHeader::parse(payload) {
            vmax = vmax.max(h.image_size);
        }
        if let Some(p) = crate::pe::parse(payload) {
            vmax = vmax.max(p.size_of_image);
        }
        Self::parse_with_limit(payload, vmax)
    }

    /// Like [`Ksymtab::parse`], with an explicit upper bound on symbol values.
    pub fn parse_with_limit(payload: &[u8], vmax: u64) -> Result<Self, KsymtabError> {
        // `struct kernel_symbol` consists of three `i32`s and is naturally 4-byte aligned,
        // so entries can only lie at phases `0 / 4 / 8`. Scanning the other 9 phases wastes
        // 4x time and risks false-positive unaligned tables.
        //
        // Single-pass O(n) state machine: step by 4 bytes and select the lattice slot via
        // `(e / 4) % 3`, tracking contiguous run lengths independently per slot. This is
        // strictly equivalent to three separate stride-12 passes, but touches memory once
        // sequentially (cache-friendly).
        let mut spans: Vec<(usize, usize)> = Vec::new();
        let mut run_start: [Option<usize>; 3] = [None; 3];
        let mut run_len = [0usize; 3];
        let limit = payload.len().saturating_sub(STRIDE);
        let mut e = 0usize;
        while e <= limit {
            let slot = (e / 4) % 3;
            if entry_at(payload, e, vmax).is_some() {
                if run_start[slot].is_none() {
                    run_start[slot] = Some(e);
                    run_len[slot] = 1;
                } else {
                    run_len[slot] += 1;
                }
            } else if let Some(s) = run_start[slot].take() {
                if run_len[slot] >= MIN_RUN {
                    spans.push((s, e - STRIDE));
                }
                run_len[slot] = 0;
            }
            e += 4;
        }
        for slot in 0..3 {
            if let Some(s) = run_start[slot] {
                if run_len[slot] >= MIN_RUN {
                    spans.push((s, s + (run_len[slot] - 1) * STRIDE));
                }
            }
        }
        if spans.is_empty() {
            return Err(KsymtabError::NoTable);
        }
        spans.sort_unstable();
        spans.dedup();

        let mut entries: Vec<SymEntry> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        for &(lo, hi) in &spans {
            let mut at = lo;
            while at <= hi {
                if let Some(sym) = entry_at(payload, at, vmax) {
                    if !index.contains_key(&sym.name) {
                        index.insert(sym.name.clone(), entries.len());
                        entries.push(sym);
                    }
                }
                at += STRIDE;
            }
        }
        Ok(Self {
            spans,
            entries,
            index,
        })
    }

    /// Start/end offsets (within payload) of each discovered table span.
    pub fn spans(&self) -> &[(usize, usize)] {
        &self.spans
    }

    /// Number of deduplicated symbols.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no symbols were parsed.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All symbols (in table order, unique by name).
    pub fn entries(&self) -> &[SymEntry] {
        &self.entries
    }

    /// Look up a symbol by name.
    pub fn lookup(&self, name: &str) -> Option<&SymEntry> {
        self.index.get(name).map(|&i| &self.entries[i])
    }

    /// All symbol names starting with `prefix` (sorted ascending), useful for manual checks.
    pub fn names_with_prefix(&self, prefix: &str) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .entries
            .iter()
            .map(|e| e.name.as_str())
            .filter(|n| n.starts_with(prefix))
            .collect();
        out.sort_unstable();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES_AT: usize = 0x1000;
    const TABLE_AT: usize = 0x4000;
    const TOTAL: usize = 0x8000;

    /// A synthetic table plus string area inside a single buffer.
    struct Fixture {
        buf: Vec<u8>,
        count: usize,
        /// Write cursor in the string area. Must advance monotonically: scanning from
        /// `NAMES_AT` for the first zero byte would stop on the previous string's NUL
        /// terminator and overwrite the next name.
        name_cursor: usize,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                buf: vec![0u8; TOTAL],
                count: 0,
                name_cursor: NAMES_AT,
            }
        }

        /// Append one entry; `ns = None` means no namespace.
        fn push(&mut self, value: u64, name: &str, ns: Option<&str>) {
            let e = TABLE_AT + self.count * STRIDE;
            let name_at = self.bump_name(name);
            let ns_at = self.bump_name(ns.unwrap_or(""));
            self.buf[e..e + 4].copy_from_slice(&prel(value as usize, e).to_le_bytes());
            self.buf[e + 4..e + 8].copy_from_slice(&prel(name_at, e + 4).to_le_bytes());
            self.buf[e + 8..e + 12].copy_from_slice(&prel(ns_at, e + 8).to_le_bytes());
            self.count += 1;
        }

        /// Write a string into the name area and return its offset.
        fn bump_name(&mut self, s: &str) -> usize {
            let at = self.name_cursor;
            assert!(
                at + s.len() + 1 < TABLE_AT,
                "the name region overflowed into the table region"
            );
            self.buf[at..at + s.len()].copy_from_slice(s.as_bytes());
            self.buf[at + s.len()] = 0;
            self.name_cursor = at + s.len() + 1;
            at
        }

        fn table_end(&self) -> usize {
            TABLE_AT + (self.count - 1) * STRIDE
        }
    }

    fn prel(target: usize, field: usize) -> i32 {
        (target as i64 - field as i64) as i32
    }

    /// Append `n` regular entries named `sym_0000`, etc.
    fn fill(fx: &mut Fixture, n: usize) {
        for i in 0..n {
            fx.push(0x100 + (i as u64) * 4, &format!("sym_{i:04}"), None);
        }
    }

    /// LLD's `SHF_MERGE | SHF_STRINGS` tail-merges empty-namespace NUL bytes onto the
    /// trailing NUL of the preceding symbol name (whose preceding byte is an identifier
    /// character). If `require_start` ran before the empty-string check, the entire table
    /// would be rejected as invalid.
    #[test]
    fn empty_namespace_merged_onto_previous_name_tail_is_accepted() {
        let mut fx = Fixture::new();
        // Place one namespaced entry first so `MYNS\0` exists in the string area.
        fx.push(0x100, "with_ns", Some("MYNS"));
        fill(&mut fx, MIN_RUN + 4);

        // Point all empty-namespace entries' `namespace_offset` to the NUL at the end of `MYNS`.
        let tail_nul = NAMES_AT + b"with_ns\0".len() + b"MYNS".len();
        assert_eq!(fx.buf[tail_nul], 0, "the target must be a NUL byte");
        assert!(
            fx.buf[tail_nul - 1].is_ascii_alphanumeric(),
            "the byte before the NUL must be an identifier character (LLD tail merging)"
        );
        for i in 1..fx.count {
            let e = TABLE_AT + i * STRIDE;
            fx.buf[e + 8..e + 12].copy_from_slice(&prel(tail_nul, e + 8).to_le_bytes());
        }

        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(
            tab.spans().len(),
            1,
            "an empty namespace from tail merging must not break the table; spans={:?}",
            tab.spans()
        );
        assert_eq!(tab.len(), fx.count);
        assert_eq!(tab.lookup("with_ns").unwrap().namespace, "MYNS");
        assert_eq!(tab.lookup("sym_0000").unwrap().namespace, "");
    }

    /// 5.10–6.3 GKI encodes no-namespace entries with literal `namespace_offset = 0`.
    /// Decoding that as PREL32 would point near the entry itself, where bytes are often ASCII.
    #[test]
    fn literal_zero_namespace_offset_is_accepted() {
        let mut fx = Fixture::new();
        fill(&mut fx, MIN_RUN + 4);
        for i in 0..fx.count {
            let e = TABLE_AT + i * STRIDE;
            fx.buf[e + 8..e + 12].copy_from_slice(&0i32.to_le_bytes());
        }

        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(
            tab.spans().len(),
            1,
            "a literal 0 must not break the table; spans={:?}",
            tab.spans()
        );
        assert_eq!(tab.len(), fx.count);
        assert_eq!(tab.lookup("sym_0000").unwrap().namespace, "");
    }

    /// `EXPORT_SYMBOL` can export unaligned global data symbols (`bool` / `u8` / `u16` /
    /// `char[]`). Enforcing alignment would split a contiguous run and silently drop symbols
    /// if either side falls below `MIN_RUN`.
    #[test]
    fn unaligned_exported_data_symbols_do_not_split_the_table() {
        let mut fx = Fixture::new();
        // Insert entries with non-4-byte-aligned values (`0x101`, `0x102`).
        fx.push(0x100, "sym_head", None);
        fx.push(0x101, "flag_byte", None);
        fx.push(0x102, "count_u16", None);
        fill(&mut fx, MIN_RUN + 4);

        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(
            tab.spans().len(),
            1,
            "an unaligned symbol must not break the table; spans={:?}",
            tab.spans()
        );
        assert_eq!(tab.lookup("flag_byte").unwrap().value, 0x101);
        assert_eq!(tab.lookup("count_u16").unwrap().value, 0x102);
        assert_eq!(tab.len(), fx.count);
    }

    /// Bare `Image` (`CONFIG_EFI=n`) has no PE header, yet `Image.image_size` still
    /// declares the memory footprint; `.bss` symbol upper bounds must include it.
    #[test]
    fn bare_image_header_supplies_the_upper_bound() {
        let mut fx = Fixture::new();
        // Mark the payload as a bare Image via magic, placing `image_size` past the name area.
        fx.buf[0x38..0x3C].copy_from_slice(&crate::image::IMAGE_MAGIC.to_le_bytes());
        let image_size = (TOTAL as u64) + 0x8000;
        fx.buf[0x10..0x18].copy_from_slice(&image_size.to_le_bytes());
        assert!(
            crate::image::ImageHeader::parse(&fx.buf).is_some(),
            "the fixture must be a valid Image header"
        );
        assert!(
            crate::pe::parse(&fx.buf).is_none(),
            "the fixture must not carry a PE header"
        );

        let bss = TOTAL as u64 + 0x400;
        for i in 0..MIN_RUN + 4 {
            fx.push(bss + (i as u64) * 8, &format!("var_{i:04}"), None);
        }

        let tab = Ksymtab::parse(&fx.buf).unwrap();
        assert_eq!(tab.len(), fx.count);
        assert_eq!(tab.lookup("var_0000").unwrap().value, bss);
    }

    #[test]
    fn parses_a_long_run_and_resolves_values() {
        let mut fx = Fixture::new();
        fill(&mut fx, MIN_RUN + 8);
        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();

        assert_eq!(tab.spans().len(), 1);
        assert_eq!(tab.spans()[0], (TABLE_AT, fx.table_end()));
        assert_eq!(tab.len(), fx.count);
        assert_eq!(tab.lookup("sym_0000").unwrap().value, 0x100);
        assert_eq!(
            tab.lookup(&format!("sym_{:04}", fx.count - 1))
                .unwrap()
                .value,
            0x100 + (fx.count as u64 - 1) * 4
        );
        assert!(tab.lookup("sym_9999").is_none());
    }

    #[test]
    fn empty_namespace_points_at_a_nul_byte() {
        // Real-device encoding: `namespace_offset` points to a NUL byte in the string area, not itself.
        let mut fx = Fixture::new();
        fx.push(0x100, "with_ns", Some("MYNS"));
        fill(&mut fx, MIN_RUN + 4);
        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();

        let hit = tab
            .lookup("with_ns")
            .unwrap_or_else(|| panic!("with_ns did not resolve; spans={:?}", tab.spans()));
        assert_eq!(hit.namespace, "MYNS");
        assert_eq!(hit.value, 0x100);
        assert_eq!(tab.lookup("sym_0000").unwrap().namespace, "");
        assert_eq!(tab.len(), fx.count);
    }

    #[test]
    fn accepts_value_offsets_that_reach_backwards() {
        // Table at higher address, symbol values at lower address: negative `value_offset` must be accepted.
        let mut fx = Fixture::new();
        for i in 0..MIN_RUN + 4 {
            fx.push(0x100 + (i as u64) * 4, &format!("sym_{i:04}"), None);
        }
        let e = TABLE_AT;
        let raw = i32::from_le_bytes(fx.buf[e..e + 4].try_into().unwrap());
        assert!(
            raw < 0,
            "the fixture should produce a negative offset, got {raw}"
        );
        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(tab.len(), fx.count);
        assert_eq!(tab.lookup("sym_0000").unwrap().value, 0x100);
    }

    #[test]
    fn bss_symbols_need_the_image_size_as_upper_bound() {
        // Data symbols live in `.bss`: values exceed payload length but stay within `SizeOfImage`.
        let bss = TOTAL as u64 + 0x400;
        let mut fx = Fixture::new();
        for i in 0..MIN_RUN + 4 {
            fx.push(bss + (i as u64) * 8, &format!("var_{i:04}"), None);
        }
        assert!(
            Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).is_err(),
            "using the payload length as the upper bound must find no table"
        );
        let tab = Ksymtab::parse_with_limit(&fx.buf, bss + 0x1000).unwrap();
        assert_eq!(tab.len(), fx.count);
        assert_eq!(tab.lookup("var_0000").unwrap().value, bss);
    }

    #[test]
    fn one_out_of_range_value_splits_the_table() {
        let mut fx = Fixture::new();
        fill(&mut fx, MIN_RUN + 8);
        // Set entry 1's value past the upper bound so it becomes invalid.
        let e = TABLE_AT + STRIDE;
        fx.buf[e..e + 4].copy_from_slice(&prel(TOTAL + 0x1000, e).to_le_bytes());

        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert!(
            tab.lookup("sym_0001").is_none(),
            "an out-of-range entry must be dropped"
        );
        assert!(
            tab.lookup("sym_0000").is_none(),
            "an isolated single entry is below MIN_RUN"
        );
        assert!(tab.lookup("sym_0002").is_some());
        assert_eq!(tab.spans().len(), 1);
    }

    #[test]
    fn a_bad_name_in_the_middle_splits_the_table() {
        let mut fx = Fixture::new();
        fill(&mut fx, 2 * MIN_RUN + 4);
        // Replace the middle entry's name with an invalid string.
        let e = TABLE_AT + MIN_RUN * STRIDE;
        fx.buf[e + 4..e + 8].copy_from_slice(&prel(0, e + 4).to_le_bytes());
        fx.buf[0] = b' '; // non-identifier leading byte in the name area

        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(
            tab.spans().len(),
            2,
            "each side of the break should form a span"
        );
        assert!(tab.lookup("sym_0000").is_some());
        assert!(tab.lookup(&format!("sym_{:04}", 2 * MIN_RUN + 3)).is_some());
    }

    #[test]
    fn short_runs_are_not_tables() {
        let mut fx = Fixture::new();
        fill(&mut fx, MIN_RUN - 1);
        assert!(matches!(
            Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64),
            Err(KsymtabError::NoTable)
        ));
    }

    #[test]
    fn prefix_search_is_sorted() {
        let mut fx = Fixture::new();
        for i in 0..MIN_RUN {
            let name = if i % 2 == 0 {
                format!("creds_{i:04}")
            } else {
                format!("other_{i:04}")
            };
            fx.push(0x100 + (i as u64) * 4, &name, None);
        }
        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        let hits = tab.names_with_prefix("creds_");
        assert_eq!(hits.len(), MIN_RUN / 2);
        assert!(hits.windows(2).all(|w| w[0] <= w[1]));
        assert!(tab.names_with_prefix("zzz_").is_empty());
    }

    #[test]
    fn duplicate_names_keep_the_first_entry() {
        let mut fx = Fixture::new();
        fill(&mut fx, MIN_RUN);
        // Append a duplicate name with a different value.
        fx.push(0xDEAD, "sym_0000", None);
        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(
            tab.len(),
            fx.count - 1,
            "a duplicate name must not add an entry"
        );
        assert_eq!(tab.lookup("sym_0000").unwrap().value, 0x100);
    }

    #[test]
    fn suffix_fragments_inside_the_string_section_are_rejected() {
        // Real-device artifact: the string section contains a bogus run whose value/name
        // both point into the string section itself, yielding suffix fragments (`u` / `d` /
        // `e_detach`). Because their preceding byte is an identifier char, the whole run is rejected.
        let mut fx = Fixture::new();
        fill(&mut fx, MIN_RUN + 4);

        // Plant a printable suffix at the end of the name area and add a fake table entry.
        let frag_at = fx.name_cursor + 16;
        fx.buf[frag_at..frag_at + 9].copy_from_slice(b"re_detach");
        fx.buf[frag_at + 9] = 0;
        let frag_name = frag_at + 2; // "e_detach", preceded by 'r'
        assert!(fx.buf[frag_name - 1].is_ascii_alphabetic());

        let fake_at = TABLE_AT + (fx.count + 8) * STRIDE;
        fx.buf[fake_at..fake_at + 4].copy_from_slice(&prel(frag_name, fake_at).to_le_bytes());
        fx.buf[fake_at + 4..fake_at + 8]
            .copy_from_slice(&prel(frag_name, fake_at + 4).to_le_bytes());
        fx.buf[fake_at + 8..fake_at + 12]
            .copy_from_slice(&prel(frag_at + 9, fake_at + 8).to_le_bytes());

        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert!(
            tab.lookup("e_detach").is_none(),
            "a suffix fragment must be rejected; spans={:?}",
            tab.spans()
        );
        assert_eq!(
            tab.spans().len(),
            1,
            "a fake table must not form a new span"
        );
    }

    #[test]
    fn empty_or_tiny_payload_yields_no_table() {
        assert!(matches!(
            Ksymtab::parse_with_limit(&[], 0),
            Err(KsymtabError::NoTable)
        ));
        assert!(matches!(
            Ksymtab::parse_with_limit(&[0u8; 64], 64),
            Err(KsymtabError::NoTable)
        ));
    }

    #[test]
    fn namespace_accepts_colon_and_hyphen_for_6_13_plus() {
        let mut fx = Fixture::new();
        fx.push(0x100, "ns_sym", Some("module:my-ns"));
        fill(&mut fx, MIN_RUN + 4);
        let tab = Ksymtab::parse_with_limit(&fx.buf, TOTAL as u64).unwrap();
        assert_eq!(tab.lookup("ns_sym").unwrap().namespace, "module:my-ns");
    }
}
