// SPDX-License-Identifier: GPL-2.0-only
//! `kallsyms` reconstruction: the sole source for unexported kernel symbols.
//!
//! `__ksymtab` (see [`crate::ksymtab`]) covers only exported symbols; unexported symbols
//! such as `commit_creds`, `module_alloc`, and `aarch64_insn_patch_text_nosync` must come
//! from here.
//!
//! # No hardcoded offsets
//!
//! The **relative order** of tables varies across kernel builds (on the local image it is
//! `offsets` -> `token_index` -> `token_table` -> `markers` -> `names`, nearly inverted
//! relative to typical source order), so the implementation assumes no fixed offsets and
//! locates each table by structural self-verification:
//!
//! 1. `token_index`: 256 `u16` values, strictly increasing with `idx[0] == 0`.
//! 2. `token_table`: immediately before `token_index`. Token `i` must occupy **exactly**
//!    `[S + idx[i], S + idx[i+1])`, end with NUL, and contain only printable ASCII. False
//!    candidates (all-zero tables with `idx[i] == i`) are rejected here because empty tokens
//!    begin with NUL.
//! 3. `markers`: immediately before `token_table`, strictly increasing `u32`s with
//!    `v[0] == 0` and at least `MIN_MARKERS` entries.
//! 4. `names`: start `T` must be 8-byte aligned; sequential decoding from `T` must reach
//!    `markers` exactly (allowing trailing zero alignment padding), and `T + markers[k]` must
//!    land on entry `k * 256` with **zero mismatches**.
//! 5. `offsets`: `i32` x `num_syms`, located and exhaustively cross-checked against exported symbols.
//!
//! # Three empirically verified rules
//!
//! 1. **Name length prefix is ULEB128, not a single byte**. When `b0 & 0x80 != 0`, it is
//!    two bytes: `len = (b0 & 0x7f) | (b1 << 7)` with a **2-byte** prefix; otherwise `len = b0`
//!    with a 1-byte prefix. Android 15 + LTO kernels have many compressed names >= 128 bytes;
//!    single-byte decoding immediately loses sync.
//! 2. **`markers[k]` is the byte offset of symbol `k * 256` within `names`**: `markers[-1]`
//!    points to symbol `(NMARK - 1) * 256`, **not** the end of `names`.
//! 3. **Offset decoding**: `rva = o >= 0 ? o : -1 - o`. On this image `ImageBase = 0` and
//!    `kallsyms_relative_base = 0`, so decoding yields RVAs directly without searching for
//!    runtime virtual base constants like `0xffffffc080000000`.
//!
//! # Duplicate symbol names
//!
//! `kallsyms` permits duplicate names (1352 names occur multiple times on the local image,
//! e.g., `local_bh_enable` 56x, `dev_open` 2x). Name lookups return the **first** match;
//! cross-checking against `__ksymtab` therefore checks whether the exported value matches
//! **any** entry of that name rather than only the first.

use std::collections::HashMap;

use crate::ksymtab::Ksymtab;

/// One `markers` entry per 256 symbols.
pub const MARKER_STRIDE: usize = 256;

/// Number of entries in `token_index` / `token_table`.
const TOKEN_COUNT: usize = 256;

/// Maximum `token_table` size; measured 0x390 (912 B) on real device with ample headroom.
const MAX_TOKEN_TABLE: usize = 0x1000;

/// Minimum `markers` entries (small counts match zeros by coincidence; real device has 422).
const MIN_MARKERS: usize = 4;

/// Maximum `markers` entries (up to `2048 * 256` = 524,288 symbols for GKI 6.12/6.18+).
const MAX_MARKERS: usize = 2048;

/// Search slack for locating the start of `names` before `markers[-1]`.
const NAMES_SEARCH_SLACK: usize = 0x8000;

/// Reason for `kallsyms` parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KallsymsError {
    /// No valid `token_index` / `token_table` pair found in the payload.
    NoTokenTable,
    /// No valid `markers` table found in the payload.
    NoMarkers,
    /// Could not uniquely determine the start of `names` (zero or multiple candidates passed checks).
    AmbiguousNamesStart {
        /// Candidate start offsets (within payload) that passed verification.
        candidates: Vec<usize>,
    },
    /// `offsets` table could not be located or disagreed with exported symbols.
    OffsetsMismatch {
        /// Number of exported symbols that failed verification.
        bad: usize,
        /// Total exported symbols checked.
        checked: usize,
        /// Located `offsets` table start (within payload).
        offsets_at: usize,
        /// Total decoded symbols.
        num_syms: usize,
        /// Sample of mismatched symbol names for diagnosis.
        samples: Vec<String>,
    },
}

impl core::fmt::Display for KallsymsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoTokenTable => f.write_str("no kallsyms token table in the payload"),
            Self::NoMarkers => f.write_str("no kallsyms markers in the payload"),
            Self::AmbiguousNamesStart { candidates } => write!(
                f,
                "kallsyms names start is ambiguous: {} candidates {:?}",
                candidates.len(),
                candidates
                    .iter()
                    .map(|c| format!("0x{c:x}"))
                    .collect::<Vec<_>>()
            ),
            Self::OffsetsMismatch {
                bad,
                checked,
                offsets_at,
                num_syms,
                samples,
            } => write!(
                f,
                "kallsyms offsets disagree with the exported symbols: {bad}/{checked} \
                 （offsets_at=0x{offsets_at:x}, num_syms={num_syms}），samples {samples:?}"
            ),
        }
    }
}

impl std::error::Error for KallsymsError {}

/// A single `kallsyms` symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KallSym {
    /// Symbol value (RVA within payload; equals link address when `kallsyms_relative_base == 0`).
    pub value: u64,
    /// Symbol name (without the leading type character).
    pub name: String,
    /// Leading type character (`T`/`t`/`D`/`d`/`B`/`b`/`W`/`w`, etc.).
    pub kind: char,
    /// Raw token index sequence in `names` (including type token), for diagnostics only.
    pub raw_tokens: Vec<u8>,
}

/// Parsed `kallsyms` tables.
#[derive(Debug, Clone)]
pub struct Kallsyms {
    names_at: usize,
    markers_at: usize,
    marker_count: usize,
    token_table_at: usize,
    token_index_at: usize,
    offsets_at: usize,
    /// `kallsyms_relative_base`: base address for decoding symbol values (`u64` right after `offsets`).
    link_base: Option<u64>,
    symbols: Vec<KallSym>,
    /// Name -> index of the **first** matching symbol.
    index: HashMap<String, usize>,
}

/// Discovered locations of each `kallsyms` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KallsymsLayout {
    /// Start offset of `kallsyms_names`.
    pub names_at: usize,
    /// Start offset of `kallsyms_markers`.
    pub markers_at: usize,
    /// Number of entries in `markers`.
    pub marker_count: usize,
    /// Start offset of `kallsyms_token_table`.
    pub token_table_at: usize,
    /// Start offset of `kallsyms_token_index`.
    pub token_index_at: usize,
    /// Start offset of `kallsyms_offsets`.
    pub offsets_at: usize,
    /// Total number of symbols.
    pub symbol_count: usize,
}

fn rd_u16(payload: &[u8], off: usize) -> Option<u16> {
    let b = payload.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn rd_u32(payload: &[u8], off: usize) -> Option<u32> {
    let b = payload.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rd_i32(payload: &[u8], off: usize) -> Option<i32> {
    let b = payload.get(off..off.checked_add(4)?)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn rd_u64(payload: &[u8], off: usize) -> Option<u64> {
    let b = payload.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

/// Decoding rule for `kallsyms_offsets`: `o >= 0 ? o : -1 - o`.
fn decode_offset(o: i32) -> u64 {
    (if o >= 0 { o as i64 } else { -1 - o as i64 }) as u64
}

/// Read the ULEB128 length prefix at `off`, returning `(length, prefix_bytes)`.
///
/// Rule 1: when the high bit of `b0` is set, read 2 bytes (prefix consumes **2** bytes).
/// Only 2-byte prefixes are implemented since compressed symbol names never exceed 14 bits.
fn read_uleb_len(payload: &[u8], off: usize) -> Option<(usize, usize)> {
    let b0 = *payload.get(off)?;
    if b0 & 0x80 == 0 {
        return Some((b0 as usize, 1));
    }
    let b1 = *payload.get(off.checked_add(1)?)?;
    Some((((b0 & 0x7f) as usize) | ((b1 as usize) << 7), 2))
}

/// Candidate `token_index` start offsets: 256 strictly increasing `u16`s with `idx[0] == 0`.
fn find_token_index(payload: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let Some(end) = payload.len().checked_sub(TOKEN_COUNT * 2) else {
        return out;
    };
    let mut p = 0usize;
    while p <= end {
        if rd_u16(payload, p) == Some(0) {
            let mut ok = true;
            let mut prev = 0u16;
            for i in 1..TOKEN_COUNT {
                match rd_u16(payload, p + i * 2) {
                    Some(v) if v > prev => prev = v,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                out.push(p);
            }
        }
        p += 8;
    }
    out
}

/// Given a `token_index` start offset, locate the immediately preceding `token_table`.
///
/// Token `i` must occupy `[S + idx[i], S + idx[i+1])`, end with NUL, and be printable ASCII;
/// trailing alignment padding is allowed after the last token as long as it NUL-terminates
/// before `idx_base`.
fn token_table_before(payload: &[u8], idx_base: usize) -> Option<usize> {
    let mut idx = [0u16; TOKEN_COUNT];
    for (i, slot) in idx.iter_mut().enumerate() {
        *slot = rd_u16(payload, idx_base + i * 2)?;
    }
    let mut back = 8usize;
    while back <= MAX_TOKEN_TABLE {
        let Some(s) = idx_base.checked_sub(back) else {
            break;
        };
        if payload.get(s).is_none_or(|&b| b == 0) {
            back += 8;
            continue;
        }
        let mut good = true;
        for i in 0..TOKEN_COUNT {
            let t0 = s + idx[i] as usize;
            let body: &[u8] = if i + 1 < TOKEN_COUNT {
                let t1 = s + idx[i + 1] as usize;
                if t1 > idx_base || t0 >= t1 || payload.get(t1 - 1) != Some(&0) {
                    good = false;
                    break;
                }
                &payload[t0..t1 - 1]
            } else {
                match payload.get(t0..idx_base)?.iter().position(|&b| b == 0) {
                    Some(0) | None => {
                        good = false;
                        break;
                    }
                    Some(e) => &payload[t0..t0 + e],
                }
            };
            if body.is_empty() || !body.iter().all(|&c| (32..127).contains(&c)) {
                good = false;
                break;
            }
        }
        if good {
            return Some(s);
        }
        back += 8;
    }
    None
}

/// Locate `markers` immediately before `token_table`: strictly increasing `u32`s with
/// `v[0] == 0` and at least `MIN_MARKERS` entries. Odd counts have 4 bytes of zero
/// padding before `token_table` for 8-byte alignment. Returns `(start, count)` pairs.
fn markers_before(payload: &[u8], token_table_at: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for pad in [0usize, 4usize] {
        if pad == 4
            && token_table_at
                .checked_sub(4)
                .and_then(|p| rd_u32(payload, p))
                != Some(0)
        {
            continue;
        }
        let Some(end) = token_table_at.checked_sub(pad) else {
            continue;
        };
        for cnt in MIN_MARKERS..=MAX_MARKERS {
            let Some(mk) = end.checked_sub(cnt * 4) else {
                break;
            };
            if rd_u32(payload, mk) != Some(0) {
                continue;
            }
            let mut ok = true;
            let mut prev = 0u32;
            for i in 1..cnt {
                match rd_u32(payload, mk + i * 4) {
                    Some(v) if v > prev => prev = v,
                    _ => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                out.push((mk, cnt));
            }
        }
    }
    out
}

/// Fallback scan for `markers` when another table (such as Linux 6.1/6.2+ `kallsyms_seqs_of_names`,
/// 3 or 4 bytes per symbol) sits between `kallsyms_markers` and `kallsyms_token_table`.
///
/// Scans 4-byte aligned offsets in `[lo..hi)` for maximal strictly-increasing `u32` arrays
/// starting with `0` (`cnt >= min_cnt`, step `< 0x20000`, `last < start`).
fn find_markers_in_range(
    payload: &[u8],
    lo: usize,
    hi: usize,
    min_cnt: usize,
) -> Vec<(usize, usize)> {
    const MAX_STEP: u32 = 0x20000;
    let mut out = Vec::new();
    let end = hi.min(payload.len());
    let mut q = lo & !3;
    while q + min_cnt * 4 <= end {
        if rd_u32(payload, q) != Some(0) {
            q += 4;
            continue;
        }
        let (Some(v1), Some(v2), Some(v3), Some(v4)) = (
            rd_u32(payload, q + 4),
            rd_u32(payload, q + 8),
            rd_u32(payload, q + 12),
            rd_u32(payload, q + 16),
        ) else {
            break;
        };
        if v1 == 0
            || v1 >= MAX_STEP
            || v2 <= v1
            || v2 - v1 >= MAX_STEP
            || v3 <= v2
            || v3 - v2 >= MAX_STEP
            || v4 <= v3
            || v4 - v3 >= MAX_STEP
        {
            q += 4;
            continue;
        }
        let mut prev = v4;
        let mut cnt = 5usize;
        while cnt < MAX_MARKERS && q + (cnt + 1) * 4 <= end {
            let Some(nv) = rd_u32(payload, q + cnt * 4) else {
                break;
            };
            if nv > prev && nv - prev < MAX_STEP {
                prev = nv;
                cnt += 1;
            } else {
                break;
            }
        }
        if cnt >= min_cnt && (prev as usize) < q {
            out.push((q, cnt));
            q += cnt * 4;
        } else {
            q += 4;
        }
    }
    out
}

/// Search for `markers` in a window before `token_table_at`, falling back to the full payload.
fn find_markers_nearby(payload: &[u8], token_table_at: usize) -> Vec<(usize, usize)> {
    let lo = token_table_at.saturating_sub(0x800_000);
    let mut hits = find_markers_in_range(payload, lo, token_table_at, 32);
    if hits.is_empty() {
        hits = find_markers_in_range(payload, lo, token_table_at, MIN_MARKERS);
    }
    if hits.is_empty() {
        hits = find_markers_in_range(payload, 0, payload.len(), 32);
    }
    hits
}

/// Decoded token table.
struct Tokens {
    table: Vec<u8>,
    /// `(start, end)` offsets of each token relative to `table` (excluding trailing NUL).
    spans: Vec<(usize, usize)>,
}

impl Tokens {
    fn decode(&self, bytes: &[u8]) -> Option<String> {
        let mut s = String::with_capacity(bytes.len() * 2);
        for &c in bytes {
            let &(start, end) = self.spans.get(c as usize)?;
            s.push_str(core::str::from_utf8(self.table.get(start..end)?).ok()?);
        }
        Some(s)
    }
}

fn build_tokens(payload: &[u8], table_at: usize, index_at: usize) -> Option<Tokens> {
    let mut spans = Vec::with_capacity(TOKEN_COUNT);
    for i in 0..TOKEN_COUNT {
        let start = rd_u16(payload, index_at + i * 2)? as usize;
        let t0 = table_at.checked_add(start)?;
        let end = payload.get(t0..index_at)?.iter().position(|&b| b == 0)?;
        spans.push((start, start + end));
    }
    Some(Tokens {
        table: payload.get(table_at..index_at)?.to_vec(),
        spans,
    })
}
/// Sequentially parse `names` from `t` up to `limit`, returning all entries.
///
/// Must reach `limit` exactly (allowing trailing zero alignment padding); any non-zero
/// residue fails.
fn parse_names(payload: &[u8], tokens: &Tokens, t: usize, limit: usize) -> Option<Vec<KallSym>> {
    let mut out = Vec::new();
    let mut pos = t;
    while pos < limit {
        let Some((len, prefix)) = read_uleb_len(payload, pos) else {
            // Only 1 zero byte left: trailing padding.
            return if payload[pos..limit].iter().all(|&b| b == 0) {
                Some(out)
            } else {
                None
            };
        };
        if len == 0 {
            return if payload[pos..limit].iter().all(|&b| b == 0) {
                Some(out)
            } else {
                None
            };
        }
        let body_at = pos.checked_add(prefix)?;
        let end = body_at.checked_add(len)?;
        if end > limit {
            return None;
        }
        let raw = &payload[body_at..end];
        // Decode the full token sequence first, then split off the leading type char:
        // the type char is **not** always a standalone 1-byte token and is often merged
        // with leading name characters (e.g., token 184 = `T__`). Decoding the first token
        // separately would drop `__`, turning `__ClearPageMovable` into `ClearPageMovable`.
        let full = tokens.decode(raw)?;
        let mut chars = full.chars();
        let kind = chars.next()?;
        let name: String = chars.collect();
        if name.is_empty() || !kind.is_ascii_alphabetic() {
            return None;
        }
        out.push(KallSym {
            value: 0,
            name,
            kind,
            raw_tokens: raw.to_vec(),
        });
        pos = end;
    }
    Some(out)
}

/// Verify that `markers[k]` points to entry `k * MARKER_STRIDE` with zero mismatches.
fn markers_align(
    payload: &[u8],
    t: usize,
    limit: usize,
    markers_at: usize,
    marker_count: usize,
) -> bool {
    let mut pos = t;
    let mut i = 0usize;
    let mut k = 0usize;
    while pos < limit && k < marker_count {
        if i == k * MARKER_STRIDE {
            let Some(want) =
                rd_u32(payload, markers_at + k * 4).and_then(|v| t.checked_add(v as usize))
            else {
                return false;
            };
            if pos != want {
                return false;
            }
            k += 1;
            if k == marker_count {
                break;
            }
            continue;
        }
        let Some((len, prefix)) = read_uleb_len(payload, pos) else {
            return false;
        };
        if len == 0 {
            return false;
        }
        let Some(next) = pos
            .checked_add(prefix)
            .and_then(|p| p.checked_add(len))
            .filter(|&n| n <= limit)
        else {
            return false;
        };
        pos = next;
        i += 1;
    }
    k == marker_count
}

/// Scan 4-byte aligned candidate `offsets` bases where all `probe` exported symbols match.
///
/// Uses "value matches any duplicate entry" because duplicate names can be local or global.
fn find_offsets(payload: &[u8], num: usize, probe: &[(Vec<usize>, u64)]) -> Option<usize> {
    let span = num.checked_mul(4)?;
    let limit = payload.len().checked_sub(span)?;
    let mut base = 0usize;
    while base <= limit {
        let hit = probe.iter().all(|(idxs, want)| {
            idxs.iter()
                .any(|&i| rd_i32(payload, base + i * 4).is_some_and(|o| decode_offset(o) == *want))
        });
        if hit {
            return Some(base);
        }
        base += 4;
    }
    None
}

impl Kallsyms {
    /// Construct a table directly from `(name, value)` pairs (**tests only**).
    ///
    /// Production code must use [`Kallsyms::parse`], which enforces structural self-checks
    /// and exhaustive `__ksymtab` cross-verification.
    ///
    /// `link_base` defaults to `None`; use [`Kallsyms::from_pairs_with_base`] when a non-zero
    /// base is needed.
    #[cfg(test)]
    pub fn from_pairs(pairs: &[(&str, u64)]) -> Self {
        Self::from_pairs_with_base(pairs, None)
    }

    /// Like [`Kallsyms::from_pairs`], with an explicit `kallsyms_relative_base`.
    ///
    /// In real [`Kallsyms::parse`], `link_base` comes from the `u64` immediately after
    /// `offsets` (e.g., `0xffffffc080000000`), whereas `value_of("_text")` is always 0
    /// (Full Audit F3).
    #[cfg(test)]
    pub fn from_pairs_with_base(pairs: &[(&str, u64)], link_base: Option<u64>) -> Self {
        let mut symbols = Vec::with_capacity(pairs.len());
        let mut index = HashMap::with_capacity(pairs.len());
        for (i, (name, value)) in pairs.iter().enumerate() {
            index.entry((*name).to_owned()).or_insert(i);
            symbols.push(KallSym {
                value: *value,
                name: (*name).to_owned(),
                kind: 'T',
                raw_tokens: Vec::new(),
            });
        }
        Self {
            names_at: 0,
            markers_at: 0,
            marker_count: 0,
            token_table_at: 0,
            token_index_at: 0,
            offsets_at: 0,
            link_base,
            symbols,
            index,
        }
    }

    /// Parse `kallsyms` from a kernel payload.
    ///
    /// `ksymtab` is used for cross-verification: every exported symbol must match at least
    /// one `kallsyms` entry of the same name, otherwise `offsets` was mislocated and
    /// [`KallsymsError::OffsetsMismatch`] is returned.
    pub fn parse(payload: &[u8], ksymtab: &Ksymtab) -> Result<Self, KallsymsError> {
        // 1. token_index + token_table (multiple candidates possible; resolved by names checks).
        let pairs: Vec<(usize, usize)> = find_token_index(payload)
            .into_iter()
            .filter_map(|idx_at| token_table_before(payload, idx_at).map(|t| (t, idx_at)))
            .collect();
        if pairs.is_empty() {
            return Err(KallsymsError::NoTokenTable);
        }

        // 2. markers + 3. names start: 8-byte aligned, zero marker mismatches, exact end at markers.
        //
        // Run `markers_align` (zero allocations) before decoding names so wrong starts fail
        // immediately on the first marker without allocating thousands of `String`s.
        let mut solutions: Vec<(usize, usize, usize, usize, usize, Vec<KallSym>)> = Vec::new();
        type Solutions = Vec<(usize, usize, usize, usize, usize, Vec<KallSym>)>;
        let mut saw_markers = false;
        let try_markers = |markers_list: &[(usize, usize)],
                           token_table_at: usize,
                           token_index_at: usize,
                           tokens: &Tokens,
                           saw_markers: &mut bool,
                           solutions: &mut Solutions| {
            for &(markers_at, marker_count) in markers_list {
                *saw_markers = true;
                let Some(last) = rd_u32(payload, markers_at + (marker_count - 1) * 4) else {
                    continue;
                };
                let Some(hi) = markers_at.checked_sub(last as usize) else {
                    continue;
                };
                // True start lies a few symbols before `markers[-1]` (3 entries on real device).
                // Size the search window as a multiple of the last block so large tails fit.
                let slack = (last as usize)
                    .saturating_mul(4)
                    .max(NAMES_SEARCH_SLACK)
                    .min(markers_at);
                let lo = hi.saturating_sub(slack);
                let mut t = lo - (lo % 8);
                while t <= hi {
                    if markers_align(payload, t, markers_at, markers_at, marker_count) {
                        if let Some(syms) = parse_names(payload, tokens, t, markers_at) {
                            solutions.push((
                                t,
                                markers_at,
                                marker_count,
                                token_table_at,
                                token_index_at,
                                syms,
                            ));
                            break;
                        }
                    }
                    t += 8;
                }
            }
        };
        for &(token_table_at, token_index_at) in &pairs {
            let Some(tokens) = build_tokens(payload, token_table_at, token_index_at) else {
                continue;
            };
            let adjacent = markers_before(payload, token_table_at);
            try_markers(
                &adjacent,
                token_table_at,
                token_index_at,
                &tokens,
                &mut saw_markers,
                &mut solutions,
            );
        }
        if solutions.is_empty() {
            for &(token_table_at, token_index_at) in &pairs {
                let Some(tokens) = build_tokens(payload, token_table_at, token_index_at) else {
                    continue;
                };
                let nearby = find_markers_nearby(payload, token_table_at);
                try_markers(
                    &nearby,
                    token_table_at,
                    token_index_at,
                    &tokens,
                    &mut saw_markers,
                    &mut solutions,
                );
            }
        }
        if solutions.is_empty() {
            return Err(if saw_markers {
                KallsymsError::AmbiguousNamesStart {
                    candidates: Vec::new(),
                }
            } else {
                KallsymsError::NoMarkers
            });
        }
        if solutions.len() > 1 {
            return Err(KallsymsError::AmbiguousNamesStart {
                candidates: solutions.iter().map(|s| s.0).collect(),
            });
        }
        let (names_at, markers_at, marker_count, token_table_at, token_index_at, mut symbols) =
            solutions
                .pop()
                .expect("exactly one solution was just confirmed");

        // 4. offsets: locate and exhaustively cross-verify against all exported symbols.
        let num = symbols.len();
        let mut by_name: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, s) in symbols.iter().enumerate() {
            by_name.entry(s.name.as_str()).or_default().push(i);
        }
        let checks: Vec<(Vec<usize>, u64)> = ksymtab
            .entries()
            .iter()
            .filter_map(|e| {
                by_name
                    .get(e.name.as_str())
                    .map(|idxs| (idxs.clone(), e.value))
            })
            .collect();
        if checks.is_empty() {
            return Err(KallsymsError::OffsetsMismatch {
                bad: 0,
                checked: 0,
                offsets_at: usize::MAX,
                num_syms: num,
                samples: Vec::new(),
            });
        }

        let probe: Vec<(Vec<usize>, u64)> = checks.iter().take(16).cloned().collect();
        let Some(offsets_at) = find_offsets(payload, num, &probe) else {
            return Err(KallsymsError::OffsetsMismatch {
                bad: checks.len(),
                checked: checks.len(),
                offsets_at: usize::MAX,
                num_syms: num,
                samples: Vec::new(),
            });
        };

        let mut bad = 0usize;
        let mut bad_names: Vec<String> = Vec::new();
        for (idxs, want) in &checks {
            let hit = idxs.iter().any(|&i| {
                rd_i32(payload, offsets_at + i * 4).is_some_and(|o| decode_offset(o) == *want)
            });
            if !hit {
                bad += 1;
                if bad_names.len() < 32 {
                    bad_names.push(symbols[idxs[0]].name.clone());
                }
            }
        }
        if bad != 0 {
            return Err(KallsymsError::OffsetsMismatch {
                bad,
                checked: checks.len(),
                offsets_at,
                num_syms: num,
                samples: bad_names,
            });
        }
        for (i, s) in symbols.iter_mut().enumerate() {
            s.value = rd_i32(payload, offsets_at + i * 4).map_or(0, decode_offset);
        }
        let mut index = HashMap::with_capacity(symbols.len());
        for (i, s) in symbols.iter().enumerate() {
            index.entry(s.name.clone()).or_insert(i);
        }

        // `kallsyms_relative_base` sits immediately after the offsets table as a `u64`.
        // If unreadable, leave `None` so callers fail-closed instead of treating VAs as RVAs.
        let link_base = num
            .checked_mul(4)
            .and_then(|span| offsets_at.checked_add(span))
            .and_then(|at| rd_u64(payload, at));

        Ok(Self {
            names_at,
            markers_at,
            marker_count,
            token_table_at,
            token_index_at,
            offsets_at,
            link_base,
            symbols,
            index,
        })
    }

    /// Total number of symbols (including duplicates).
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Whether no symbols were parsed.
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// All symbols (in `names` table order).
    pub fn symbols(&self) -> &[KallSym] {
        &self.symbols
    }

    /// Look up a symbol's **value** by name (first match if duplicated).
    pub fn value_of(&self, name: &str) -> Option<u64> {
        self.index.get(name).map(|&i| self.symbols[i].value)
    }

    /// Look up a symbol by name (first match if duplicated).
    pub fn lookup(&self, name: &str) -> Option<&KallSym> {
        self.index.get(name).map(|&i| &self.symbols[i])
    }

    /// All entries with the given name (sorted ascending by value), for handling duplicates.
    pub fn all_named(&self, name: &str) -> Vec<&KallSym> {
        let mut v: Vec<&KallSym> = self.symbols.iter().filter(|s| s.name == name).collect();
        v.sort_unstable_by_key(|s| s.value);
        v
    }

    /// Address of the first code symbol **strictly greater than** `addr`.
    ///
    /// Serves as the scan upper bound for anchor functions: symbols are ordered by address,
    /// so the next code symbol marks the end of the current function (aliases at `addr` are
    /// excluded by strict inequality).
    ///
    /// Only considers code kinds `T`/`t`/`W`/`w`: data symbols (`D`/`d`/`B`/`b`/`R`/`r`) may
    /// interleave with function bodies. Weak code symbols (`W`/`w`) must be included (Full
    /// Audit F13), while ARM64 mapping symbols (`$x` / `$d`) must be skipped.
    pub fn next_code_symbol(&self, addr: usize) -> Option<usize> {
        self.symbols
            .iter()
            .filter(|s| matches!(s.kind, 'T' | 't' | 'W' | 'w'))
            .filter(|s| !s.name.starts_with("$x") && !s.name.starts_with("$d"))
            .map(|s| s.value as usize)
            .filter(|&v| v > addr)
            .min()
    }

    /// `kallsyms_relative_base`: base address for decoding symbol values.
    ///
    /// Located immediately after the `offsets` table (`offsets_at + num_syms * 4`) as a `u64`
    /// (measured `0xffffffc080000000` on local image).
    ///
    /// **Must not be substituted with `value_of("_text")`** (Full Audit F3): symbol values are
    /// relative to this base, so `_text` always decodes to 0, whereas tables like `__mcount_loc`
    /// store **link-time VAs** that require subtracting this base to obtain RVAs.
    pub fn link_base(&self) -> Option<u64> {
        self.link_base
    }

    /// Payload offsets of each `kallsyms` table, for reporting and regression assertions.
    pub fn layout(&self) -> KallsymsLayout {
        KallsymsLayout {
            names_at: self.names_at,
            markers_at: self.markers_at,
            marker_count: self.marker_count,
            token_table_at: self.token_table_at,
            token_index_at: self.token_index_at,
            offsets_at: self.offsets_at,
            symbol_count: self.symbols.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NUM: usize = 2100;
    const NAMES_AT: usize = 0x1000;
    const TOKEN_TABLE_AT: usize = 0x20400;
    const TOKEN_INDEX_AT: usize = 0x20C00;
    /// `markers` sits **immediately** before `token_table` (as measured on real images), so compute backwards.
    const OFFSETS_AT: usize = 0x21000;
    const KSYM_NAMES_AT: usize = 0x23000;
    const KSYM_TABLE_AT: usize = 0x27000;
    const KSYM_SLOT: usize = 256;
    const KSYM_COUNT: usize = 64;
    const TOTAL: usize = 0x2A000;

    /// Build a parseable synthetic `kallsyms` payload.
    ///
    /// Names are assembled from token sequences, with every 7th entry >= 128 bytes to
    /// exercise 2-byte ULEB128 prefixes; offsets alternate positive and negative encodings.
    struct Fixture {
        buf: Vec<u8>,
        syms: Vec<(String, u64)>,
    }

    impl Fixture {
        /// Exported symbol name length: must be <= `ksymtab::MAX_NAME` (160).
        const SHORT: usize = 12;
        /// Type-char token: `'t'` corresponds to index 19 (`b't' - b'a'`).
        const TYPE_TOKEN: u8 = 19;
        /// Expected decoded type character.
        const TYPE_CHAR: char = 't';

        fn build() -> Self {
            let mut buf = vec![0u8; TOTAL];

            // 256 tokens: token `c` decodes to single char `'a' + (c % 26)`.
            let toks: Vec<String> = (0..TOKEN_COUNT)
                .map(|c| ((b'a' + (c % 26) as u8) as char).to_string())
                .collect();
            let mut at = TOKEN_TABLE_AT;
            let mut idx = [0u16; TOKEN_COUNT];
            for (i, t) in toks.iter().enumerate() {
                idx[i] = (at - TOKEN_TABLE_AT) as u16;
                buf[at..at + t.len()].copy_from_slice(t.as_bytes());
                at += t.len();
                buf[at] = 0;
                at += 1;
            }
            assert!(at <= TOKEN_INDEX_AT, "token table overflow");
            for (i, v) in idx.iter().enumerate() {
                buf[TOKEN_INDEX_AT + i * 2..TOKEN_INDEX_AT + i * 2 + 2]
                    .copy_from_slice(&v.to_le_bytes());
            }

            // Names: each entry = ULEB128(compressed_len) + type token + name tokens.
            // Keep the first KSYM_COUNT short (for __ksymtab); make every 7th remaining entry long
            // to exercise 2-byte ULEB128 prefixes.
            let mut names: Vec<String> = Vec::with_capacity(NUM);
            let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(NUM);
            for i in 0..NUM {
                let long = i >= KSYM_COUNT && i % 7 == 0;
                let n = if long { 200 } else { Self::SHORT };
                let mut toks_of: Vec<u8> = Vec::with_capacity(n + 8);
                toks_of.push(Self::TYPE_TOKEN);
                for k in 0..n {
                    toks_of.push((k % 26) as u8);
                }
                // Append decimal digits of `i` so every name is unique.
                let tail = format!("{i}");
                for b in tail.bytes() {
                    toks_of.push(b - b'0');
                }
                // Expected decoded name: type char + body + tail (matching `Tokens::decode`).
                let mut name = String::with_capacity(toks_of.len());
                for &t in &toks_of {
                    name.push((b'a' + t) as char);
                }
                names.push(name);
                encoded.push(toks_of);
            }

            let mut pos = NAMES_AT;
            let mut starts = Vec::with_capacity(NUM);
            for toks_of in &encoded {
                starts.push(pos);
                let len = toks_of.len();
                if len < 128 {
                    buf[pos] = len as u8;
                    pos += 1;
                } else {
                    buf[pos] = (len & 0x7f) as u8 | 0x80;
                    buf[pos + 1] = (len >> 7) as u8;
                    pos += 2;
                }
                buf[pos..pos + len].copy_from_slice(toks_of);
                pos += len;
            }
            assert!(pos <= MARKERS_AT, "names region overflow");

            // markers[k] = byte offset of entry k*256 relative to NAMES_AT.
            let mut nm = 0usize;
            while nm * MARKER_STRIDE < NUM {
                let rel = (starts[nm * MARKER_STRIDE] - NAMES_AT) as u32;
                buf[MARKERS_AT + nm * 4..MARKERS_AT + nm * 4 + 4]
                    .copy_from_slice(&rel.to_le_bytes());
                nm += 1;
            }

            // offsets: alternate positive and negative encodings.
            let mut syms = Vec::with_capacity(NUM);
            for (i, name) in names.iter().enumerate() {
                let v = 0x1000u64 + (i as u64) * 0x10;
                let o: i32 = if i % 2 == 0 { v as i32 } else { -1 - v as i32 };
                buf[OFFSETS_AT + i * 4..OFFSETS_AT + i * 4 + 4].copy_from_slice(&o.to_le_bytes());
                syms.push((name.clone(), v));
            }
            Self { buf, syms }
        }

        /// Write the first `KSYM_COUNT` symbols into a `__ksymtab` for cross-verification.
        fn with_ksymtab(&self) -> Vec<u8> {
            let mut buf = self.buf.clone();
            for (i, (name, v)) in self.syms.iter().take(KSYM_COUNT).enumerate() {
                let e = KSYM_TABLE_AT + i * 12;
                let bare = &name[1..];
                let nm_at = KSYM_NAMES_AT + i * KSYM_SLOT;
                buf[nm_at..nm_at + bare.len()].copy_from_slice(bare.as_bytes());
                buf[nm_at + bare.len()] = 0;
                let vrel = (*v as i64 - e as i64) as i32;
                let nrel = (nm_at as i64 - (e + 4) as i64) as i32;
                buf[e..e + 4].copy_from_slice(&vrel.to_le_bytes());
                buf[e + 4..e + 8].copy_from_slice(&nrel.to_le_bytes());
                // Empty namespace: literal 0 (5.10–6.3 encoding).
                buf[e + 8..e + 12].copy_from_slice(&0i32.to_le_bytes());
            }
            buf
        }
    }

    /// Number of `markers` entries corresponding to `NUM` symbols.
    const NMARK: usize = NUM.div_ceil(MARKER_STRIDE);
    /// Start of `markers`: immediately before `token_table`.
    const MARKERS_AT: usize = TOKEN_TABLE_AT - NMARK * 4;

    #[test]
    fn type_char_merged_into_first_name_token_keeps_leading_underscores() {
        // Real-device token 184 is `T__`: the type char and the two leading underscores
        // are merged into the same token. Decoding the type token separately and then
        // `raw[1..]` would drop `__`, turning `__ClearPageMovable` into
        // `ClearPageMovable` and breaking 2,560 exported symbol matches.
        let mut buf = vec![0u8; 0x400];
        let table_at = 0x100;
        let index_at = 0x200;
        // token 0 = "T__", token 1 = "ab"
        buf[table_at..table_at + 4].copy_from_slice(b"T__\0");
        buf[table_at + 4..table_at + 7].copy_from_slice(b"ab\0");
        let mut idx = [0u16; TOKEN_COUNT];
        idx[0] = 0;
        idx[1] = 4;
        for (i, v) in idx.iter_mut().enumerate() {
            if i >= 2 {
                *v = 7;
            }
            buf[index_at + i * 2..index_at + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        let tokens = build_tokens(&buf, table_at, index_at).unwrap();
        assert_eq!(tokens.decode(&[0]).unwrap(), "T__");

        // Single name: type token 0 + name token 1 -> should decode kind='T', name="__ab"
        let names_at = 0x300;
        buf[names_at] = 2; // Compressed length = 2 tokens
        buf[names_at + 1] = 0;
        buf[names_at + 2] = 1;
        let syms = parse_names(&buf, &tokens, names_at, names_at + 3).unwrap();
        assert_eq!(syms.len(), 1);
        assert_eq!(syms[0].kind, 'T');
        assert_eq!(syms[0].name, "__ab");
    }

    #[test]
    fn uleb_len_reads_two_byte_prefix() {
        let mut p = vec![0u8; 4];
        p[0] = 0x05;
        assert_eq!(read_uleb_len(&p, 0), Some((5, 1)));
        p[0] = 0x80 | 0x7f;
        p[1] = 0x01;
        assert_eq!(read_uleb_len(&p, 0), Some((255, 2)));
        p[0] = 0x80;
        p[1] = 0x00;
        assert_eq!(read_uleb_len(&p, 0), Some((0, 2)));
        assert_eq!(read_uleb_len(&p, 4), None);
    }

    #[test]
    fn decodes_negative_and_positive_offsets() {
        assert_eq!(decode_offset(0x1234), 0x1234);
        assert_eq!(decode_offset(-1 - 0x1234), 0x1234);
        assert_eq!(decode_offset(0), 0);
        assert_eq!(decode_offset(-1), 0);
    }

    #[test]
    fn all_zero_token_index_is_not_a_table() {
        // False candidate where `idx[i] == i`: all tokens are zero; must be rejected by token_table validation.
        let mut buf = vec![0u8; 0x1000];
        for i in 0..TOKEN_COUNT {
            buf[0x800 + i * 2..0x800 + i * 2 + 2].copy_from_slice(&(i as u16).to_le_bytes());
        }
        assert_eq!(token_table_before(&buf, 0x800), None);
    }

    #[test]
    fn locates_every_table_by_structure() {
        let fx = Fixture::build();
        assert_eq!(find_token_index(&fx.buf), vec![TOKEN_INDEX_AT]);
        assert_eq!(
            token_table_before(&fx.buf, TOKEN_INDEX_AT),
            Some(TOKEN_TABLE_AT)
        );
        let mk = markers_before(&fx.buf, TOKEN_TABLE_AT);
        assert_eq!(mk, vec![(MARKERS_AT, NMARK)]);
        let tokens = build_tokens(&fx.buf, TOKEN_TABLE_AT, TOKEN_INDEX_AT).unwrap();
        let syms = parse_names(&fx.buf, &tokens, NAMES_AT, MARKERS_AT).unwrap();
        assert_eq!(syms.len(), NUM);
        // Expected name includes the type char (`KallSym::name` is the full decoded token sequence minus the first char).
        assert_eq!(syms[0].kind, Fixture::TYPE_CHAR);
        assert_eq!(syms[0].name, fx.syms[0].0[1..]);
        assert!(markers_align(
            &fx.buf, NAMES_AT, MARKERS_AT, MARKERS_AT, NMARK
        ));
    }

    #[test]
    fn rejects_wrong_names_start() {
        let fx = Fixture::build();
        let tokens = build_tokens(&fx.buf, TOKEN_TABLE_AT, TOKEN_INDEX_AT).unwrap();
        // Start offset shifted by 8 bytes: must either fail to parse or fail marker alignment.
        let ok = parse_names(&fx.buf, &tokens, NAMES_AT + 8, MARKERS_AT)
            .map(|_| markers_align(&fx.buf, NAMES_AT + 8, MARKERS_AT, MARKERS_AT, NMARK))
            .unwrap_or(false);
        assert!(!ok);
    }

    #[test]
    fn single_marker_run_is_not_a_table() {
        // A run with only 1 zero cannot be treated as markers.
        let buf = vec![0u8; 0x1000];
        assert!(markers_before(&buf, 0x800).is_empty());
    }

    #[test]
    fn full_parse_validates_against_ksymtab() {
        let fx = Fixture::build();
        let buf = fx.with_ksymtab();
        let tab = Ksymtab::parse_with_limit(&buf, TOTAL as u64).expect("fixture ksymtab");
        assert!(tab.len() >= KSYM_COUNT);
        let ks = Kallsyms::parse(&buf, &tab).expect("kallsyms should parse");
        assert_eq!(ks.len(), NUM);
        let lay = ks.layout();
        assert_eq!(lay.names_at, NAMES_AT);
        assert_eq!(lay.markers_at, MARKERS_AT);
        assert_eq!(lay.token_table_at, TOKEN_TABLE_AT);
        assert_eq!(lay.token_index_at, TOKEN_INDEX_AT);
        assert_eq!(lay.offsets_at, OFFSETS_AT);
        assert_eq!(lay.symbol_count, NUM);
        for (name, v) in fx.syms.iter().take(KSYM_COUNT) {
            assert_eq!(ks.value_of(&name[1..]), Some(*v), "{name}");
        }
    }

    #[test]
    fn tampered_offset_fails_validation() {
        let fx = Fixture::build();
        let mut buf = fx.with_ksymtab();
        let tab = Ksymtab::parse_with_limit(&buf, TOTAL as u64).expect("fixture ksymtab");
        // Corrupt the first exported symbol's offset: offsets table no longer matches ksymtab.
        buf[OFFSETS_AT..OFFSETS_AT + 4].copy_from_slice(&0x7777i32.to_le_bytes());
        assert!(matches!(
            Kallsyms::parse(&buf, &tab),
            Err(KallsymsError::OffsetsMismatch { .. })
        ));
    }

    #[test]
    fn markers_before_handles_odd_count_with_four_byte_pad() {
        // 5 u32 markers (20 B) + 4 B zero padding -> token_table 8-byte aligned
        let token_table_at = 0x100usize;
        let mut buf = vec![0xAAu8; 0x200];
        let mk_start = token_table_at - 4 - 5 * 4;
        for (i, v) in [0u32, 0x100, 0x220, 0x350, 0x480].iter().enumerate() {
            buf[mk_start + i * 4..mk_start + (i + 1) * 4].copy_from_slice(&v.to_le_bytes());
        }
        buf[token_table_at - 4..token_table_at].copy_from_slice(&0u32.to_le_bytes());
        let found = markers_before(&buf, token_table_at);
        assert!(found.contains(&(mk_start, 5)), "found={found:?}");
    }

    #[test]
    fn parses_when_seqs_of_names_sits_between_markers_and_token_table() {
        // Simulate Linux 6.1/6.2+ layout: insert a 3*NUM-byte `kallsyms_seqs_of_names` gap
        // between `kallsyms_markers` and `kallsyms_token_table`.
        let fx = Fixture::build();
        let src = fx.with_ksymtab();
        let seqs_gap = ((NUM * 3) + 7) & !7;
        let mut buf = vec![0u8; src.len() + seqs_gap];
        buf[..TOKEN_TABLE_AT].copy_from_slice(&src[..TOKEN_TABLE_AT]);
        for (i, b) in buf[TOKEN_TABLE_AT..TOKEN_TABLE_AT + seqs_gap]
            .iter_mut()
            .enumerate()
        {
            *b = ((i * 7 + 1) & 0xff) as u8;
        }
        buf[TOKEN_TABLE_AT + seqs_gap..].copy_from_slice(&src[TOKEN_TABLE_AT..]);
        for (i, sym) in fx.syms.iter().enumerate().take(KSYM_COUNT) {
            let e = KSYM_TABLE_AT + seqs_gap + i * 12;
            let v = sym.1;
            let vrel = (v as i64 - e as i64) as i32;
            buf[e..e + 4].copy_from_slice(&vrel.to_le_bytes());
        }
        let tab = Ksymtab::parse_with_limit(&buf, buf.len() as u64).expect("ksymtab");
        let ks = Kallsyms::parse(&buf, &tab).expect("kallsyms with seqs_of_names gap should parse");
        assert_eq!(ks.len(), NUM);
        let lay = ks.layout();
        assert_eq!(lay.names_at, NAMES_AT);
        assert_eq!(lay.markers_at, MARKERS_AT);
        assert_eq!(lay.token_table_at, TOKEN_TABLE_AT + seqs_gap);
        assert_eq!(lay.token_index_at, TOKEN_INDEX_AT + seqs_gap);
        assert_eq!(lay.offsets_at, OFFSETS_AT + seqs_gap);
        for (name, v) in fx.syms.iter().take(KSYM_COUNT) {
            assert_eq!(ks.value_of(&name[1..]), Some(*v), "{name}");
        }
    }
}
