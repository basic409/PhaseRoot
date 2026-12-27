// SPDX-License-Identifier: GPL-2.0-only
//! Path rules for the management tree: normalization and alias-aware prefix matching.
//!
//! These live outside the aarch64-only hook module so that the part of tree hiding which *can* be
//! verified off-device gets verified there. The caller string reaches the hook verbatim, so
//! /data//adb, /data/./adb and /proc/self/root/data/adb all resolve to the same directory while
//! comparing differently against a naive prefix.

/// Maximum length of a normalized caller path considered by the management-tree rules.
pub const MAX_NORM_PATH: usize = 512;

/// Cap on scanned input bytes (matches Linux PATH_MAX).
const MAX_INPUT_BYTES: usize = 4096;

/// Cap on nested `/proc/.../root` prefixes stripped during alias resolution.
const MAX_PROC_ROOT_STRIPS: usize = 32;

// Encoded path fragments (no plaintext sensitive strings in `.rodata`).
const ENC_PROC_SELF: &[u8] = &crate::obf::encode(b"/proc/self");
const ENC_PROC_THREAD_SELF: &[u8] = &crate::obf::encode(b"/proc/thread-self");
#[allow(dead_code)]
const ENC_PROC: &[u8] = &crate::obf::encode(b"/proc");
const ENC_PROC_SLASH: &[u8] = &crate::obf::encode(b"/proc/");
const ENC_ROOT: &[u8] = &crate::obf::encode(b"/root");
const ENC_TASK: &[u8] = &crate::obf::encode(b"/task/");
#[allow(dead_code)]
const ENC_DATA_LOCAL_TMP: &[u8] = &crate::obf::encode(b"/data/local/tmp/");
#[allow(dead_code)]
const ENC_PRS_DOT: &[u8] = &crate::obf::encode(b".prs.");
#[allow(dead_code)]
const ENC_PR_UNDER: &[u8] = &crate::obf::encode(b".pr_");
#[allow(dead_code)]
const ENC_SU: &[u8] = &crate::obf::encode(b"su");
#[allow(dead_code)]
const ENC_SVE: &[u8] = &crate::obf::encode(b"sve");
#[allow(dead_code)]
const ENC_SVE_SHIM: &[u8] = &crate::obf::encode(b"sve_shim");
#[allow(dead_code)]
const ENC_SVE_VIEW: &[u8] = &crate::obf::encode(b"sve_view");
#[allow(dead_code)]
const ENC_TEESIM: &[u8] = &crate::obf::encode(b".teesim");
#[allow(dead_code)]
const ENC_TEESIM_CTL: &[u8] = &crate::obf::encode(b".teesim-ctl");
#[allow(dead_code)]
const ENC_MISC: &[u8] = &crate::obf::encode(b"misc/");
#[allow(dead_code)]
const ENC_KEYSTORE: &[u8] = &crate::obf::encode(b"keystore/");
#[allow(dead_code)]
const ENC_PERSISTENT: &[u8] = &crate::obf::encode(b"persistent.sqlite");
#[allow(dead_code)]
const ENC_PERBOOT: &[u8] = &crate::obf::encode(b"perboot.sqlite");
#[allow(dead_code)]
const ENC_MASTERKEY: &[u8] = &crate::obf::encode(b".masterkey");
#[allow(dead_code)]
const ENC_USER_UNDER: &[u8] = &crate::obf::encode(b"user_");
#[allow(dead_code)]
const ENC_METADATA: &[u8] = &crate::obf::encode(b"/metadata/vendor-helper");
#[allow(dead_code)]
const ENC_SYS: &[u8] = &crate::obf::encode(b"/sys/");
#[allow(dead_code)]
const ENC_GPUBUSY: &[u8] = &crate::obf::encode(b"gpubusy");
#[allow(dead_code)]
const ENC_GPUCLK: &[u8] = &crate::obf::encode(b"gpuclk");
#[allow(dead_code)]
const ENC_GPU_BUSY_PCT: &[u8] = &crate::obf::encode(b"gpu_busy_percentage");
#[allow(dead_code)]
const ENC_KGSL_3D0: &[u8] = &crate::obf::encode(b"/kgsl-3d0/");

/// Checks whether `s` starts with an encoded prefix and returns the remainder.
#[inline(never)]
fn strip_enc_prefix<'a>(s: &'a [u8], enc: &[u8]) -> Option<&'a [u8]> {
    if crate::obf::slice_starts_with(s, enc) {
        s.get(enc.len()..)
    } else {
        None
    }
}

/// Strips an encoded suffix from `s`, returning the remainder.
#[allow(dead_code)]
#[inline(never)]
fn strip_enc_suffix<'a>(s: &'a [u8], enc: &[u8]) -> Option<&'a [u8]> {
    if crate::obf::slice_ends_with(s, enc) {
        s.get(..s.len().wrapping_sub(enc.len()))
    } else {
        None
    }
}

/// Checks whether `s` equals an encoded slice.
#[allow(dead_code)]
#[inline(always)]
fn eq_enc(s: &[u8], enc: &[u8]) -> bool {
    crate::obf::slice_eq(s, enc)
}

/// Strips a single leading `/` from `s`.
#[allow(dead_code)]
#[inline(always)]
fn strip_slash(s: &[u8]) -> Option<&[u8]> {
    if s.first() == Some(&b'/') {
        s.get(1..)
    } else {
        None
    }
}

/// Strips an optional `/task/<digits>` segment followed by `/root` from `after` (the bytes
/// immediately following `/proc/self`, `/proc/thread-self`, or `/proc/<digits>`).
fn strip_proc_root_suffix(after: &[u8]) -> Option<&[u8]> {
    let is_boundary = |s: &[u8]| s.is_empty() || s.first() == Some(&b'/');
    if let Some(rest) = strip_enc_prefix(after, ENC_ROOT) {
        if is_boundary(rest) {
            return Some(if rest.is_empty() { b"/" } else { rest });
        }
        return None;
    }
    let task = strip_enc_prefix(after, ENC_TASK)?;
    let digits = task.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 {
        return None;
    }
    let rest = task
        .get(digits..)
        .and_then(|s| strip_enc_prefix(s, ENC_ROOT))?;
    if is_boundary(rest) {
        Some(if rest.is_empty() { b"/" } else { rest })
    } else {
        None
    }
}

/// Outcome of [`normalize_path_into`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Normalized {
    /// Bytes written to the output buffer, **including** the NUL terminator.
    pub len: usize,
    /// The path did not fit: the text is a faithful resolution of the components that did, and the
    /// components past the buffer were dropped.
    ///
    /// A truncated text is still usable for a prefix decision (the management tree is matched by its
    /// leading components, which are exactly the ones that survive), but never for rebuilding a
    /// full path.
    pub truncated: bool,
}

impl Normalized {
    /// The written text without its NUL terminator.
    pub fn text<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        buf.get(..self.len.saturating_sub(1)).unwrap_or_default()
    }
}

/// Reads one byte of the caller path.
///
/// # Safety
///
/// `name_ptr` must address a NUL-terminated string valid for the duration of the call.
#[inline]
unsafe fn byte_at(name_ptr: u64, at: usize) -> u8 {
    // SAFETY: Caller guarantees a NUL-terminated kernel string; the loop stops at its NUL.
    unsafe { core::ptr::read_volatile((name_ptr as *const u8).add(at)) }
}

/// Normalizes a caller path: collapses duplicate separators, drops `.` components and resolves
/// `..` against the components already written.
///
/// Returns the length written (including the NUL) and whether the path was truncated. Truncation is
/// **not** a failure: callers that decide on a prefix keep using the text, and callers that need the
/// whole path must refuse when `truncated` is set.
///
/// # Safety
///
/// `name_ptr` must address a NUL-terminated string valid for the duration of the call.
pub unsafe fn normalize_path_into(name_ptr: u64, out: &mut [u8]) -> Normalized {
    let truncated_out = Normalized {
        len: 0,
        truncated: true,
    };
    // One byte is reserved for the terminator so `len` always indexes a writable byte below it.
    let Some(usable) = out.len().checked_sub(1) else {
        return truncated_out;
    };
    let absolute = unsafe { byte_at(name_ptr, 0) } == b'/';
    let root = usize::from(absolute);
    let mut len = 0usize;
    if absolute {
        let Some(first) = out.get_mut(0) else {
            return truncated_out;
        };
        *first = b'/';
        len = 1;
    }

    let mut overflow_depth: usize = 0;
    let mut hit_input_cap = false;
    let mut i = 0usize;
    loop {
        if i >= MAX_INPUT_BYTES {
            hit_input_cap = true;
            break;
        }
        // Skip separators between components.
        let mut c = unsafe { byte_at(name_ptr, i) };
        while c == b'/' {
            i += 1;
            if i >= MAX_INPUT_BYTES {
                hit_input_cap = true;
                break;
            }
            c = unsafe { byte_at(name_ptr, i) };
        }
        if hit_input_cap || c == 0 {
            break;
        }
        // Measure the component without copying it yet.
        let start = i;
        while c != 0 && c != b'/' {
            i += 1;
            if i >= MAX_INPUT_BYTES {
                hit_input_cap = true;
                break;
            }
            c = unsafe { byte_at(name_ptr, i) };
        }
        if hit_input_cap {
            break;
        }
        let comp_len = i - start;
        let first = unsafe { byte_at(name_ptr, start) };
        let is_dot = comp_len == 1 && first == b'.';
        let is_dot_dot =
            comp_len == 2 && first == b'.' && unsafe { byte_at(name_ptr, start + 1) } == b'.';
        if is_dot {
            continue;
        }
        if is_dot_dot {
            // Unwind overflowing components first so trailing `..` segments always resolve.
            if overflow_depth > 0 {
                overflow_depth -= 1;
                continue;
            }
            // Pop the previous component, never above the root: `..` is a no-op at "/".
            if len > root {
                let mut cut = len;
                while cut > root {
                    cut -= 1;
                    if out.get(cut) == Some(&b'/') {
                        break;
                    }
                }
                len = if cut > root { cut } else { root };
            }
            continue;
        }
        let sep = usize::from(len > root);
        let need = comp_len.saturating_add(sep);
        if overflow_depth == 0 && len.saturating_add(need) <= usable {
            if sep == 1 {
                if let Some(dst) = out.get_mut(len) {
                    *dst = b'/';
                    len += 1;
                }
            }
            for k in 0..comp_len {
                if let Some(dst) = out.get_mut(len) {
                    *dst = unsafe { byte_at(name_ptr, start + k) };
                    len += 1;
                }
            }
            // Collapse `/proc/<pid|self|thread-self>/root` to `/` just like Linux VFS magic links,
            // preventing stacked-prefix bypasses and keeping normalized form compact.
            if absolute && strip_one_proc_root(out.get(..len).unwrap_or_default()) == Some(b"/") {
                len = root;
            }
        } else {
            overflow_depth = overflow_depth.saturating_add(1);
        }
    }

    let truncated = overflow_depth > 0 || hit_input_cap;
    if let Some(dst) = out.get_mut(len) {
        *dst = 0;
        Normalized {
            len: len + 1,
            truncated,
        }
    } else {
        truncated_out
    }
}

/// Normalizes a caller path and fails when it does not fit the buffer.
///
/// Returns the length written including the NUL, or None when the path does not fit. Callers that
/// must not fail open on a long path use [`normalize_path_into`] and inspect `truncated`.
///
/// # Safety
///
/// `name_ptr` must address a NUL-terminated string valid for the duration of the call.
pub unsafe fn normalize_path(name_ptr: u64, out: &mut [u8]) -> Option<usize> {
    let normalized = unsafe { normalize_path_into(name_ptr, out) };
    (!normalized.truncated).then_some(normalized.len)
}

/// Offset of the management-tree tail inside a normalized path (encoded prefix), or None when it
/// does not address it.
///
/// Same semantics as [`tree_tail_offset`] but takes the obfuscated prefix directly so callers on
/// `aarch64` never need a plaintext stack buffer.
pub fn tree_tail_offset_enc(enc_prefix: &[u8], norm: &[u8]) -> Option<usize> {
    let mut cur = norm.split(|b| *b == 0).next().unwrap_or_default();
    let mut offset = 0usize;
    let is_tail = |s: &[u8]| s.is_empty() || s.first() == Some(&b'/');
    for _ in 0..=MAX_PROC_ROOT_STRIPS + 1 {
        if let Some(rest) = strip_enc_prefix(cur, enc_prefix) {
            if is_tail(rest) {
                return Some(offset + enc_prefix.len());
            }
        }
        let Some(after) = strip_one_proc_root(cur) else {
            break;
        };
        offset += cur.len().saturating_sub(after.len());
        cur = after;
    }
    None
}

/// Offset of the management-tree tail inside a normalized path, or None when it does not address it.
///
/// Accepted forms: the tree itself, the tree reached through the caller's own process root, and
/// through any other PID's root (`/proc/<pid>/root/data/adb`). Lookalikes such as /data/adbd or
/// /proc/1/rootx/data/adb are rejected, so the rule cannot be widened by a similar prefix.
#[cfg(test)]
pub fn tree_tail_offset(prefix: &[u8], norm: &[u8]) -> Option<usize> {
    let mut cur = norm.split(|b| *b == 0).next().unwrap_or_default();
    let mut offset = 0usize;
    let is_tail = |s: &[u8]| s.is_empty() || s.first() == Some(&b'/');
    for _ in 0..=MAX_PROC_ROOT_STRIPS {
        if let Some(rest) = cur.strip_prefix(prefix) {
            if is_tail(rest) {
                return Some(offset + prefix.len());
            }
        }
        let Some(after) = strip_one_proc_root(cur) else {
            break;
        };
        let consumed = cur.len().saturating_sub(after.len());
        if let Some(rest) = after.strip_prefix(prefix) {
            if is_tail(rest) {
                return Some(offset + consumed + prefix.len());
            }
        }
        offset += consumed;
        cur = after;
    }
    None
}

/// Builds a view-tree path from a normalized tail (view root + the caller tail).
///
/// Returns the length written including the NUL, or None when it does not fit.
pub fn build_view_path_from_tail(
    root: &[u8],
    norm: &[u8],
    tail: usize,
    out: &mut [u8],
) -> Option<usize> {
    let mut len = 0usize;
    for b in root.iter() {
        *out.get_mut(len)? = *b;
        len += 1;
    }
    for b in norm.get(tail..)? {
        if *b == 0 {
            break;
        }
        if len + 2 > out.len() {
            return None;
        }
        *out.get_mut(len)? = *b;
        len += 1;
    }
    *out.get_mut(len)? = 0;
    Some(len + 1)
}

/// Strips a `/proc/self/root`, `/proc/thread-self/root`, or `/proc/<digits>/root` prefix when
/// followed by `/` or end-of-path, returning the underlying root-relative path.
///
/// Leaves lookalikes such as `/proc/1/rootx/...` untouched.
fn strip_one_proc_root(text: &[u8]) -> Option<&[u8]> {
    if let Some(after) = strip_enc_prefix(text, ENC_PROC_SELF) {
        return strip_proc_root_suffix(after);
    }
    if let Some(after) = strip_enc_prefix(text, ENC_PROC_THREAD_SELF) {
        return strip_proc_root_suffix(after);
    }
    if let Some(rest) = strip_enc_prefix(text, ENC_PROC_SLASH) {
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            if let Some(after) = rest.get(digits..) {
                return strip_proc_root_suffix(after);
            }
        }
    }
    None
}

#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn strip_proc_root(norm: &[u8]) -> &[u8] {
    let mut text = norm.split(|b| *b == 0).next().unwrap_or_default();
    for _ in 0..MAX_PROC_ROOT_STRIPS {
        let Some(next) = strip_one_proc_root(text) else {
            break;
        };
        text = next;
    }
    text
}

/// Whether a normalized path targets any standard `su` entry path (including `/proc/<pid>/root` aliases).
///
/// Uses compile-time 32-bit FNV-1a hashes so `.rodata` holds no plaintext paths or relocatable pointers.
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn is_su_target_path(norm: &[u8]) -> bool {
    const SU_PATH_HASHES: [u32; 16] = [
        fnv1a_32(b"/product/bin/su"),
        fnv1a_32(b"/system/bin/su"),
        fnv1a_32(b"/system/xbin/su"),
        fnv1a_32(b"/system/sbin/su"),
        fnv1a_32(b"/system_ext/bin/su"),
        fnv1a_32(b"/vendor/bin/su"),
        fnv1a_32(b"/vendor/xbin/su"),
        fnv1a_32(b"/odm/bin/su"),
        fnv1a_32(b"/sbin/su"),
        fnv1a_32(b"/su/bin/su"),
        fnv1a_32(b"/debug_ramdisk/su"),
        fnv1a_32(b"/system/product/bin/su"),
        fnv1a_32(b"/system/vendor/bin/su"),
        fnv1a_32(b"/system/vendor/xbin/su"),
        fnv1a_32(b"/system/odm/bin/su"),
        fnv1a_32(b"/system/system_ext/bin/su"),
    ];
    SU_PATH_HASHES.contains(&fnv1a_32(strip_proc_root(norm)))
}

/// Classifies a `/data/local/tmp/...` path (already passed through `strip_proc_root`):
/// `0` = normal, `1` = `.pr_su`, `2` = `.pr_sve`, `3` = decoy dir (`.pr_sve_shim`/`.pr_sve_view`),
/// `4` = hidden internal artifact (`.pr_*` / `.prs.*`).
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn classify_tmp_path(stripped: &[u8]) -> u8 {
    if stripped.len() <= ENC_DATA_LOCAL_TMP.len() {
        return 0;
    }
    let Some(name) = strip_enc_prefix(stripped, ENC_DATA_LOCAL_TMP) else {
        return 0;
    };
    if crate::obf::slice_starts_with(name, ENC_PRS_DOT) {
        return 4;
    }
    let Some(rest) = strip_enc_prefix(name, ENC_PR_UNDER) else {
        return 0;
    };
    if eq_enc(rest, ENC_SU) {
        return 1;
    }
    if eq_enc(rest, ENC_SVE) {
        return 2;
    }
    if crate::obf::slice_starts_with(rest, ENC_SVE_SHIM) {
        let tail = rest.get(8..).unwrap_or_default();
        if tail.is_empty() || tail.first() == Some(&b'/') {
            return 3;
        }
    }
    if crate::obf::slice_starts_with(rest, ENC_SVE_VIEW) {
        let tail = rest.get(8..).unwrap_or_default();
        if tail.is_empty() || tail.first() == Some(&b'/') {
            return 3;
        }
    }
    4
}

/// Whether a normalized path points to the real `su` backing binary.
#[cfg(test)]
pub(crate) fn is_real_backing_path(norm: &[u8]) -> bool {
    classify_tmp_path(strip_proc_root(norm)) == 1
}

/// Whether a normalized absolute path points inside `/data/misc/keystore` (the entire subtree,
/// including `user_*` directories, `.masterkey`, SQLite journals, and the root directory itself),
/// excluding PhaseTEE's own `.teesim` / `.teesim-ctl` control artifacts.
///
/// Write opens from `trusted_avc` / `trusted_kernel_sid` root tasks run with `avc_denied`
/// bypassed and would otherwise create or rewrite files as `root:root` with foreign MCS
/// categories, causing stock `keystore2` (uid 1017, no `CAP_DAC_OVERRIDE`) to fail on next boot.
#[cfg(any(target_arch = "aarch64", test))]
pub(crate) fn is_protected_keystore_db_path(norm: &[u8]) -> bool {
    const KS_DB_ENC: &[u8] = &crate::obf::encode(b"/data/misc/keystore");
    let p = strip_proc_root(norm);
    let Some(rest) = strip_enc_prefix(p, KS_DB_ENC) else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(rest) = strip_slash(rest) else {
        return false;
    };
    !(eq_enc(rest, ENC_TEESIM_CTL)
        || eq_enc(rest, ENC_TEESIM)
        || strip_enc_prefix(rest, ENC_TEESIM).is_some_and(|t| t.starts_with(b"/")))
}

/// Whether a normalized relative path (e.g. after `chdir("/data/misc/keystore")` or
/// `openat(dirfd, ...)`) targets keystore databases, `.masterkey`, or `user_*` entries.
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn is_protected_keystore_relative_path(norm: &[u8]) -> bool {
    let p = norm.split(|&b| b == 0).next().unwrap_or_default();
    if p.is_empty() || p.first() == Some(&b'/') {
        return false;
    }
    let r = strip_enc_prefix(p, ENC_MISC).unwrap_or(p);
    let r = strip_enc_prefix(r, ENC_KEYSTORE).unwrap_or(r);
    if crate::obf::slice_starts_with(r, ENC_PERSISTENT)
        || crate::obf::slice_starts_with(r, ENC_PERBOOT)
        || crate::obf::slice_starts_with(r, ENC_MASTERKEY)
    {
        return true;
    }
    let Some(after) = strip_enc_prefix(r, ENC_USER_UNDER) else {
        return false;
    };
    let digits = after.iter().take_while(|b| b.is_ascii_digit()).count();
    digits > 0 && after.get(digits).is_none_or(|&b| b == b'/')
}

/// Whether a normalized path points to the SVE emulation entry binary.
#[cfg(test)]
pub(crate) fn is_sve_backing_path(norm: &[u8]) -> bool {
    classify_tmp_path(strip_proc_root(norm)) == 2
}

/// Whether a normalized path targets a raw framebuffer device node.
#[cfg(any(target_arch = "aarch64", test))]
#[allow(dead_code)]
pub(crate) fn is_raw_fb_path(norm: &[u8]) -> bool {
    let p = strip_proc_root(norm);
    p.starts_with(b"/dev/graphics/fb") || p.starts_with(b"/dev/fb")
}

#[cfg(any(target_arch = "aarch64", test))]
/// Whether a normalized path targets the staged `init.rc` artifact under `/metadata/vendor-helper`.
pub(crate) fn is_hidden_initrc_artifact(norm: &[u8]) -> bool {
    let p = strip_proc_root(norm);
    strip_enc_prefix(p, ENC_METADATA).is_some_and(|r| r.is_empty() || r.first() == Some(&b'/'))
}

#[cfg(test)]
/// Whether a normalized path targets an internal PhaseRoot staging/log/temp artifact under `/data/local/tmp`.
pub(crate) fn is_hidden_tmp_artifact(norm: &[u8]) -> bool {
    classify_tmp_path(strip_proc_root(norm)) == 4
}

#[cfg(test)]
/// Whether a normalized path targets the SVE shim or view directory (needed only by decoy view subjects).
pub(crate) fn is_decoy_runtime_dir(norm: &[u8]) -> bool {
    classify_tmp_path(strip_proc_root(norm)) == 3
}

/// Whether a normalized path points to KGSL GPU utilization/clock sysfs telemetry nodes.
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn is_kgsl_sysfs_telemetry_path(norm: &[u8]) -> bool {
    let p = strip_proc_root(norm);
    if !crate::obf::slice_starts_with(p, ENC_SYS) {
        return false;
    }
    let base = strip_enc_suffix(p, ENC_GPUBUSY)
        .or_else(|| strip_enc_suffix(p, ENC_GPUCLK))
        .or_else(|| strip_enc_suffix(p, ENC_GPU_BUSY_PCT));
    base.is_some_and(|b| crate::obf::slice_ends_with(b, ENC_KGSL_3D0))
}

/// Parses a numeric `/proc/<pid>` or `/proc/<pid>/...` path after stripping `/proc/.../root`.
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub(crate) fn parse_proc_pid_path(norm: &[u8]) -> Option<u32> {
    let rest = strip_enc_prefix(strip_proc_root(norm), ENC_PROC_SLASH)?;
    let mut pid: u32 = 0;
    let mut digits = 0usize;
    for &b in rest {
        if b.is_ascii_digit() {
            pid = pid.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
            digits += 1;
        } else if b == b'/' {
            break;
        } else {
            return None;
        }
    }
    (digits > 0 && pid > 0).then_some(pid)
}

#[cfg(any(target_arch = "aarch64", test))]
const fn fnv1a_32(mut bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    while let Some((&b, rest)) = bytes.split_first() {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
        bytes = rest;
    }
    h
}

/// Returns whether a raw Android Binder Parcel header carries one of the exact OEM vendor
/// extension AIDL interface descriptors (matched by 32-bit FNV-1a hash, zero plaintext strings).
// Test-only after the binder_transaction hook was removed (it was a confirmed detection
// fingerprint); kept to pin the descriptor hashes against accidental future drift.
#[cfg(test)]
#[inline(never)]
pub(crate) fn parcel_has_oem_vendor_descriptor(buf: &[u8]) -> bool {
    let rd_u32 = |off: usize| -> Option<u32> {
        let s = buf.get(off..off + 4)?;
        Some(u32::from_le_bytes([
            *s.first()?,
            *s.get(1)?,
            *s.get(2)?,
            *s.get(3)?,
        ]))
    };
    let Some(hdr2) = rd_u32(8) else {
        return false;
    };
    // Android 11+ interface header includes `"SYSH"` (0x53595348 LE) at +8, then char_len at +12.
    let (char_len, str_off) = if hdr2 == 0x5359_5348 {
        match rd_u32(12) {
            Some(len) => (len, 16usize),
            None => return false,
        }
    } else if (8..=128).contains(&hdr2) {
        (hdr2, 12usize)
    } else {
        match rd_u32(12) {
            Some(len) if (8..=128).contains(&len) => (len, 16usize),
            _ => return false,
        }
    };
    if !(8..=64).contains(&char_len) {
        return false;
    }
    let mut h: u32 = 0x811c_9dc5;
    for i in 0..(char_len as usize) {
        let off = str_off + i * 2;
        let (Some(&lo), Some(&hi)) = (buf.get(off), buf.get(off + 1)) else {
            return false;
        };
        if hi != 0 {
            return false;
        }
        h ^= u32::from(lo);
        h = h.wrapping_mul(0x0100_0193);
    }
    const OEM_DESCRIPTOR_HASHES: [u32; 10] = [
        fnv1a_32(b"android.app.IOplusActivityManager"),
        fnv1a_32(b"android.app.IOplusActivityTaskManager"),
        fnv1a_32(b"android.view.IOplusWindowManager"),
        fnv1a_32(b"com.oplus.app.IOplusAppSwitchObserver"),
        fnv1a_32(b"com.oplus.os.IOplusScreenStatusListener"),
        fnv1a_32(b"com.oplus.screenshot.IOplusLongshotController"),
        fnv1a_32(b"cn.nubia.game.IGameModeService"),
        fnv1a_32(b"com.zui.safecenter.ISafeCenterService"),
        fnv1a_32(b"miui.security.ISecurityManager"),
        fnv1a_32(b"vivo.app.security.ISecurityManager"),
    ];
    OEM_DESCRIPTOR_HASHES.contains(&h)
}

#[cfg(any(target_arch = "aarch64", test))]
#[allow(dead_code)]
/// Pure decision for the /proc rule: the directory itself, or another pid, is someone else state.
///
/// Directory granularity is deliberate: denying the listing and the per-pid lookup together is what
/// keeps readdir and lookup consistent for an isolated subject.
pub(crate) fn proc_state_is_someone_elses(text: &[u8]) -> bool {
    let text = strip_proc_root(text);
    if eq_enc(text, ENC_PROC) {
        return true;
    }
    let Some(rest) = strip_enc_prefix(text, ENC_PROC_SLASH) else {
        return false;
    };
    if rest == b"self"
        || rest.starts_with(b"self/")
        || rest == b"thread-self"
        || rest.starts_with(b"thread-self/")
    {
        return false;
    }
    rest.first().is_some_and(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    #[test]
    fn keystore_db_paths_match_sqlite_and_journal_siblings_only() {
        use super::{
            is_protected_keystore_db_path as protected, is_protected_keystore_relative_path as rel,
        };
        assert!(protected(b"/data/misc/keystore"));
        assert!(protected(b"/data/misc/keystore/"));
        assert!(protected(b"/data/misc/keystore/persistent.sqlite"));
        assert!(protected(b"/data/misc/keystore/persistent.sqlite-wal"));
        assert!(protected(b"/data/misc/keystore/persistent.sqlite-shm"));
        assert!(protected(b"/data/misc/keystore/persistent.sqlite-journal"));
        assert!(protected(b"/data/misc/keystore/perboot.sqlite"));
        assert!(protected(b"/data/misc/keystore/user_0/.masterkey"));
        assert!(protected(b"/data/misc/keystore/user_0/1000_USRPKEY_x"));
        assert!(protected(
            b"/data/misc/keystore/perboot.sqlite-wal\0ignored"
        ));
        assert!(protected(
            b"/proc/self/root/data/misc/keystore/persistent.sqlite-wal"
        ));
        assert!(protected(
            b"/proc/self/task/1234/root/data/misc/keystore/persistent.sqlite-wal"
        ));
        assert!(protected(
            b"/proc/1/root/data/misc/keystore/perboot.sqlite-shm"
        ));
        assert!(!protected(b"/data/misc/keystore/.teesim-ctl"));
        assert!(!protected(b"/data/misc/keystore/.teesim"));
        assert!(!protected(b"/data/misc/keystore/.teesim/foo"));
        assert!(!protected(b"/data/misc/keystore2/persistent.sqlite"));

        assert!(rel(b"persistent.sqlite-wal"));
        assert!(rel(b"perboot.sqlite-shm"));
        assert!(rel(b".masterkey"));
        assert!(rel(b"user_0/.masterkey"));
        assert!(rel(b"keystore/persistent.sqlite"));
        assert!(!rel(b"/data/misc/keystore/persistent.sqlite"));
        assert!(!rel(b"other.txt"));
    }

    #[test]
    fn proc_state_rule_denies_the_directory_and_other_pids_but_not_self() {
        use super::proc_state_is_someone_elses as deny;
        // The directory itself is denied so a listing cannot contradict the per-pid rule.
        assert!(deny(b"/proc"));
        assert!(deny(b"/proc/1234"));
        assert!(deny(b"/proc/1234/status"));
        assert!(deny(b"/proc/1/cmdline"));
        // Self must keep working: every app reads its own state.
        assert!(!deny(b"/proc/self"));
        assert!(!deny(b"/proc/self/status"));
        assert!(!deny(b"/proc/thread-self/maps"));
        // Anything outside /proc is not this rule business.
        assert!(!deny(b"/data/local/tmp/x"));
        assert!(!deny(b"/procfoo"));
        assert!(!deny(b"/proc/version"));
    }

    use super::{build_view_path_from_tail, normalize_path, tree_tail_offset};

    fn norm_of(text: &str) -> Vec<u8> {
        // The hook always sees a NUL-terminated kernel string; a Rust literal is not one, so the
        // test builds the same shape the hook actually receives.
        let mut c = text.as_bytes().to_vec();
        c.push(0);
        let mut buf = [0u8; 256];
        // SAFETY: c is NUL-terminated and alive for the duration of the call.
        // A failure here yields an empty normalization, which every caller asserts against.
        let n = unsafe { normalize_path(c.as_ptr() as u64, &mut buf) }.unwrap_or(0);
        buf.get(..n).unwrap_or_default().to_vec()
    }

    fn tail_of(text: &str) -> Option<usize> {
        tree_tail_offset(b"/data/adb", &norm_of(text))
    }

    #[test]
    fn tree_tail_offset_enc_matches_plaintext_rule() {
        let enc = crate::obf::encode(b"/data/adb");
        for text in [
            "/data/adb",
            "/data/adb/ksu",
            "/proc/self/root/data/adb/ksu",
            "/proc/1/root/data/adb/ksu",
            "/proc/thread-self/root/data//adb",
            "/data/adbd",
            "/proc/1/rootx/data/adb",
        ] {
            let n = norm_of(text);
            assert_eq!(
                super::tree_tail_offset_enc(&enc, &n),
                tree_tail_offset(b"/data/adb", &n),
                "mismatch for {text}"
            );
        }
    }

    #[test]
    fn debug_dump() {
        for t in [
            "/proc/thread-self/root/data//adb",
            "/proc/self/root/data//adb/./phaseroot/policy.json",
        ] {
            let n = norm_of(t);
            println!("IN {t}");
            println!("NORM {n:?}");
            println!("TAIL {:?}", tree_tail_offset(b"/data/adb", &n));
        }
    }

    #[test]
    fn every_alias_form_addresses_the_management_tree() {
        for text in [
            "/data/adb",
            "/data//adb",
            "/data/./adb",
            "/data/adb/",
            "/data/adb/ksu",
            "/data/./adb/./magisk",
            "/proc/self/root/data/adb",
            "/proc/self/root/data/adb/ksu",
            "/proc/1/root/data/adb/ksu",
            "/proc/thread-self/root/data//adb",
            // A component above the tree must not hide it: the kernel resolves `..` and lands here.
            "/data/adb2/../adb",
            "/data/x/../../data/adb",
            "/data/adb/ksu/../ksu",
            "/../data/adb",
            "/./data/./adb/.",
        ] {
            assert!(tail_of(text).is_some(), "{text} must address the tree");
        }
    }

    #[test]
    fn lookalike_paths_are_not_the_management_tree() {
        for text in [
            "/data/adbd",
            "/data/adb2",
            "/data/ad",
            "/system/bin/su",
            "/proc/self/status",
            "/proc/1/root/data/adbd",
            "/proc/1/rootx/data/adb",
            // `..` may not *create* the tree either: this resolves to /data/adb2.
            "/data/adb/../adb2",
            "/data/adb2/../adb2",
        ] {
            assert!(tail_of(text).is_none(), "{text} must not address the tree");
        }
    }

    fn norm_text(text: &str) -> Vec<u8> {
        let n = norm_of(text);
        n.get(..n.len().saturating_sub(1))
            .unwrap_or_default()
            .to_vec()
    }

    #[test]
    fn dot_dot_at_the_root_is_a_no_op() {
        assert_eq!(norm_text("/.."), b"/");
        assert_eq!(norm_text("/../.."), b"/");
        assert_eq!(norm_text("/data/../.."), b"/");
        assert_eq!(norm_text(".."), b"");
        assert_eq!(norm_text("a/../b"), b"b");
        assert_eq!(norm_text("a/../../b"), b"b");
        assert_eq!(norm_text("../data/adb"), b"data/adb");
        assert_eq!(norm_text("a/../../data/adb"), b"data/adb");
        // Trailing separators are collapsed, which keeps the view-path build byte-identical.
        assert_eq!(norm_text("/data/adb/"), b"/data/adb");
    }

    #[test]
    fn a_long_path_is_truncated_instead_of_rejected() {
        let mut c = Vec::new();
        c.extend_from_slice(b"/data/adb/phaseroot/");
        for _ in 0..200 {
            c.extend_from_slice(b"pad/");
        }
        c.push(0);
        let mut buf = [0u8; super::MAX_NORM_PATH];
        // SAFETY: c is NUL-terminated and alive for the duration of the call.
        let n = unsafe { super::normalize_path_into(c.as_ptr() as u64, &mut buf) };
        assert!(n.truncated, "an over-long path must be marked truncated");
        assert!(n.len <= super::MAX_NORM_PATH);
        assert!(n.len > b"/data/adb".len());
        assert_eq!(buf.get(n.len - 1), Some(&0), "the last byte must be NUL");
        assert_eq!(
            tree_tail_offset(b"/data/adb", n.text(&buf)),
            Some(9),
            "the management-tree prefix must still be recognised after truncation"
        );
        let mut strict = [0u8; super::MAX_NORM_PATH];
        // SAFETY: same NUL-terminated input.
        assert_eq!(
            unsafe { super::normalize_path(c.as_ptr() as u64, &mut strict) },
            None
        );
    }

    #[test]
    fn long_exact_dot_dot_unwinds_without_truncation_bypass() {
        let pad = "a".repeat(300);
        let text = format!("/{pad}/../../data/adb");
        let norm = norm_of(&text);
        assert_eq!(norm_text(&text), b"/data/adb");
        assert_eq!(tree_tail_offset(b"/data/adb", &norm), Some(9));

        let benign = format!("/tmp/{pad}/../foo");
        assert_eq!(norm_text(&benign), b"/tmp/foo");
    }

    #[test]
    fn nested_proc_root_prefixes_are_stripped_and_self_cannot_escape() {
        use super::proc_state_is_someone_elses as deny;
        let nested = "/proc/self/root/proc/self/root/proc/1/root/data/adb/ksu";
        assert!(tail_of(nested).is_some());
        assert!(super::is_su_target_path(&norm_of(
            "/proc/self/root/proc/self/root/proc/1/root/system/bin/su"
        )));
        let deep = format!("{}/data/local/tmp/.pr_su", "/proc/self/root/".repeat(30));
        assert!(super::is_real_backing_path(&norm_of(&deep)));
        assert!(deny(b"/proc/self/root/proc/1/cmdline"));
        assert!(!deny(b"/proc/self/root/proc/self/status"));
        assert!(tail_of("/proc/self/task/1234/root/data/adb/ksu").is_some());
        assert!(super::is_su_target_path(&norm_of(
            "/proc/1/task/2/root/product/bin/su"
        )));
    }

    #[test]
    fn the_view_path_is_rebuilt_from_the_normalized_tail() {
        let norm = norm_of("/proc/self/root/data//adb/./phaseroot/policy.json");
        // A failure here yields empty inputs, which the assertion below reports.
        let tail = tree_tail_offset(b"/data/adb", &norm).unwrap_or(0);
        let mut out = [0u8; 200];
        let n = build_view_path_from_tail(b"/data/local/tmp/.pr_sve_view", &norm, tail, &mut out)
            .unwrap_or(0);
        assert_eq!(
            core::str::from_utf8(out.get(..n.saturating_sub(1)).unwrap_or_default())
                .unwrap_or_default(),
            "/data/local/tmp/.pr_sve_view/phaseroot/policy.json"
        );
    }

    #[test]
    fn normalized_su_backing_and_confined_paths_resist_aliases() {
        use super::{is_raw_fb_path, is_real_backing_path, is_su_target_path, is_sve_backing_path};
        for alias in [
            "/system/bin//su",
            "/system/bin/./su",
            "/system/xbin/../bin/su",
            "/proc/self/root/system/bin/su",
            "/proc/thread-self/root/product/bin/su",
            "/proc/1234/root/vendor/bin//su",
            "/vendor/xbin/su",
            "/system_ext/bin/su",
            "/system/product/bin/su",
            "/system/vendor/bin/su",
            "/system/vendor/xbin/su",
            "/system/odm/bin/su",
            "/system/system_ext/bin/su",
            "/sbin/su",
            "/debug_ramdisk/su",
        ] {
            let norm = norm_of(alias);
            assert!(is_su_target_path(&norm), "must match su alias: {alias}");
        }
        assert!(!is_su_target_path(&norm_of("/system/bin/sux")));
        assert!(!is_su_target_path(&norm_of("/proc/1/rootx/system/bin/su")));

        assert!(is_real_backing_path(&norm_of(
            "/proc/1234/root/data/local/tmp//.pr_su"
        )));
        assert!(is_sve_backing_path(&norm_of("/data/local/tmp/./.pr_sve")));

        assert!(is_raw_fb_path(&norm_of("/dev/graphics//fb0")));
        assert!(is_raw_fb_path(&norm_of("/proc/self/root/dev/fb0")));
        assert!(!is_raw_fb_path(&norm_of("/dev/null")));

        for hidden in [
            "/data/local/tmp/.pr_su.fingerprint",
            "/data/local/tmp/.pr_su.tmp.999",
            "/data/local/tmp/.pr_sve.bak",
            "/data/local/tmp/.pr_sve.log",
            "/data/local/tmp/.pr_sve.tmp.123",
            "/data/local/tmp/.pr_bootstrap",
            "/data/local/tmp/.prs.sock.lock",
            "/data/local/tmp/.prs.sock.log",
        ] {
            assert!(
                super::is_hidden_tmp_artifact(&norm_of(hidden)),
                "must hide {hidden}"
            );
        }
        assert!(!super::is_hidden_tmp_artifact(&norm_of(
            "/data/local/tmp/other"
        )));
        assert!(!super::is_hidden_tmp_artifact(&norm_of(
            "/data/local/tmp/.pr_su"
        )));
        assert!(!super::is_hidden_tmp_artifact(&norm_of(
            "/data/local/tmp/.pr_sve"
        )));
        assert!(super::is_hidden_initrc_artifact(&norm_of(
            "/metadata/vendor-helper"
        )));
        assert!(super::is_hidden_initrc_artifact(&norm_of(
            "/proc/self/root/metadata/vendor-helper/vold.rc"
        )));
        assert!(!super::is_hidden_initrc_artifact(&norm_of(
            "/metadata/vendor-helper2/vold.rc"
        )));
        assert!(super::is_decoy_runtime_dir(&norm_of(
            "/data/local/tmp/.pr_sve_shim"
        )));
        assert!(super::is_decoy_runtime_dir(&norm_of(
            "/data/local/tmp/.pr_sve_shim/.sysenv"
        )));
        assert!(super::is_decoy_runtime_dir(&norm_of(
            "/data/local/tmp/.pr_sve_view/phaseroot"
        )));
        assert!(!super::is_decoy_runtime_dir(&norm_of(
            "/data/local/tmp/.pr_sve_shim2"
        )));
    }

    #[test]
    fn kgsl_sysfs_proc_pid_and_oem_binder_descriptor_match_precisely() {
        use super::{
            is_kgsl_sysfs_telemetry_path, parcel_has_oem_vendor_descriptor, parse_proc_pid_path,
        };
        assert!(is_kgsl_sysfs_telemetry_path(&norm_of(
            "/sys/class/kgsl/kgsl-3d0/gpubusy"
        )));
        assert!(is_kgsl_sysfs_telemetry_path(&norm_of(
            "/sys/class/kgsl/kgsl-3d0/gpu_busy_percentage"
        )));
        assert!(is_kgsl_sysfs_telemetry_path(&norm_of(
            "/sys/devices/platform/soc/3d00000.qcom,kgsl-3d0/kgsl/kgsl-3d0/gpuclk"
        )));
        assert!(!is_kgsl_sysfs_telemetry_path(&norm_of(
            "/sys/class/kgsl/kgsl-3d0/name"
        )));

        assert_eq!(parse_proc_pid_path(&norm_of("/proc/1234")), Some(1234));
        assert_eq!(parse_proc_pid_path(&norm_of("/proc/5678/stat")), Some(5678));
        assert_eq!(
            parse_proc_pid_path(&norm_of("/proc/self/root/proc/42/cmdline")),
            Some(42)
        );
        assert_eq!(parse_proc_pid_path(&norm_of("/proc/self/status")), None);
        assert_eq!(parse_proc_pid_path(&norm_of("/proc/version")), None);
        assert_eq!(parse_proc_pid_path(&norm_of("/proc/0/stat")), None);

        let build_parcel = |desc: &str| -> Vec<u8> {
            let mut p = Vec::new();
            p.extend_from_slice(&0u32.to_le_bytes()); // strict mode
            p.extend_from_slice(&0u32.to_le_bytes()); // worksource
            p.extend_from_slice(&0x5359_5348u32.to_le_bytes()); // "SYSH"
            p.extend_from_slice(&(desc.len() as u32).to_le_bytes());
            for b in desc.bytes() {
                p.extend_from_slice(&(b as u16).to_le_bytes());
            }
            p.extend_from_slice(&0u16.to_le_bytes());
            p
        };
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "android.app.IOplusActivityManager"
        )));
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "android.app.IOplusActivityTaskManager"
        )));
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "com.oplus.screenshot.IOplusLongshotController"
        )));
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "cn.nubia.game.IGameModeService"
        )));
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "com.zui.safecenter.ISafeCenterService"
        )));
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "miui.security.ISecurityManager"
        )));
        assert!(parcel_has_oem_vendor_descriptor(&build_parcel(
            "vivo.app.security.ISecurityManager"
        )));
        assert!(!parcel_has_oem_vendor_descriptor(&build_parcel(
            "com.oplus.phaseprobe.Canary"
        )));
        assert!(!parcel_has_oem_vendor_descriptor(&build_parcel(
            "android.app.IActivityManager"
        )));
        assert!(!parcel_has_oem_vendor_descriptor(&build_parcel(
            "android.view.IWindowManager"
        )));
        assert!(!parcel_has_oem_vendor_descriptor(&[0u8; 8]));
    }
}
