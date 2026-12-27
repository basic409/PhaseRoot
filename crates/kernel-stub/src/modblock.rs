// SPDX-License-Identifier: GPL-2.0-only
//! Runtime kernel module blacklist enforcement at module-load time.
//!
//! Anti-root vendor modules (vivo `vr` / `vklp`, OPPO/OnePlus `oplus_secure_guard` /
//! `oplus_secure_guard_new`, `mkp`) are blocked by temporarily pointing the kernel's
//! `module_blacklist` string pointer to a merged buffer in the writable scratch region for
//! the duration of the module-load syscall, then restoring the original pointer immediately.
//!
//! Key properties:
//! - Only root callers with `CAP_SYS_MODULE` are intercepted: unprivileged probes of
//!   `finit_module(-1, "", 0)` still receive the stock `-EPERM`, so there is no detection oracle.
//! - `/sys/module/kernel/parameters/module_blacklist` stays at the stock `(null)` outside the
//!   short module-load window.
//! - `libmodprobe` in first-stage init treats a non-zero return as a fatal error; `-EPERM`
//!   from the blacklist is translated to `0` so userspace continues normally.

#![cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]

#[cfg(target_arch = "aarch64")]
use core::sync::atomic::Ordering;
use core::sync::atomic::{AtomicU32, AtomicU64};

/// Default anti-root kernel modules blocked at load time (mirrors KernelSU #3655 defaults).
#[cfg(test)]
pub const DEFAULT_BLOCK_MODULES: &[u8] = b"vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp";

/// Capacity of the inline `__block_modules` configuration slot and merged buffer.
pub const BLOCK_MODULES_CAP: usize = 256;

/// Byte offset of [`ModBlockState`] inside the writable scratch region page 0.
///
/// `State` occupies `[0..3272)` and `KgslTable` starts at page 1 (`4096`), leaving `[3280..4096)`
/// for `ModBlockState` (552 B), `BootReplayCtl` (16 B), and `SveRuntimeExt` (240 B).
pub const MOD_BLOCK_OFFSET: u64 = 3280;

/// State magic mixed with `fast_fail_key ^ kernel_base`.
#[allow(dead_code)]
const MOD_BLOCK_MAGIC: u64 = 0x5042_4C4B_5631_4D42; // "PBLKV1MB"

/// `CAP_SYS_MODULE` bit in `cred->cap_effective`.
#[cfg(any(target_arch = "aarch64", test))]
const CAP_SYS_MODULE: u64 = 1 << 16;

/// Maximum merged string length (excluding trailing NUL).
pub const MERGED_MAX_LEN: usize = 511;

/// Inline configuration slot compiled into the payload's read-only section.
///
/// Contains a masked header `[MAGIC ^ m(0), len ^ m(1), payload[i] ^ m(2+i)]` written by
/// `patch-engine::write_block_modules_masked`; the default placeholder is the masked default list
/// under key 0 so no plaintext vendor module names exist in the blob.
#[cfg(target_arch = "aarch64")]
#[link_section = ".rodata.stub"]
#[no_mangle]
#[allow(clippy::indexing_slicing)]
pub static __block_modules: [u8; BLOCK_MODULES_CAP] = {
    let src = b"vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp";
    let mut buf = [0u8; BLOCK_MODULES_CAP];
    buf[0] =
        shared_abi::config::BLOCK_MODULES_MAGIC ^ shared_abi::config::block_modules_mask_byte(0, 0);
    buf[1] = (src.len() as u8) ^ shared_abi::config::block_modules_mask_byte(0, 1);
    let mut i = 0usize;
    while i < src.len() && 2 + i < BLOCK_MODULES_CAP {
        buf[2 + i] = src[i] ^ shared_abi::config::block_modules_mask_byte(0, 2 + i);
        i += 1;
    }
    buf
};

/// Decodes a masked `__block_modules` slot into `out` using `mask_key`.
/// Reads directly from `raw` with volatile loads so no 256-byte stack copy is made.
/// Returns decoded length (0 if empty or magic mismatch).
///
/// # Safety
///
/// `raw` must point to a readable `BLOCK_MODULES_CAP`-byte slot (e.g. `__block_modules`).
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub unsafe fn decode_block_modules_masked(
    raw: *const u8,
    mask_key: u64,
    out: &mut [u8; BLOCK_MODULES_CAP],
) -> usize {
    if raw.is_null() {
        return 0;
    }
    let r0 = unsafe { core::ptr::read_volatile(raw) };
    let r1 = unsafe { core::ptr::read_volatile(raw.add(1)) };
    if r0 == 0 && r1 == 0 {
        return 0;
    }
    let m0 = shared_abi::config::block_modules_mask_byte(mask_key, 0);
    if r0 ^ m0 != shared_abi::config::BLOCK_MODULES_MAGIC {
        return 0;
    }
    let len = (r1 ^ shared_abi::config::block_modules_mask_byte(mask_key, 1)) as usize;
    if len == 0 || len > 254 || len >= out.len() {
        return 0;
    }
    for (i, dst) in out.iter_mut().take(len).enumerate() {
        // SAFETY: `raw` points to a readable `BLOCK_MODULES_CAP`-byte slot and `2 + i < 2 + len <= 256`.
        let src = unsafe { core::ptr::read_volatile(raw.add(2 + i)) };
        *dst = src ^ shared_abi::config::block_modules_mask_byte(mask_key, 2 + i);
    }
    if let Some(nul) = out.get_mut(len) {
        *nul = 0;
    }
    len
}

/// Merges `existing` and `blocked` into `out` as a NUL-terminated comma-separated list.
///
/// Skips empty components and avoids duplicate commas, always NUL-terminating the result even at
/// maximum capacity. Returns the output byte length excluding the trailing NUL.
#[inline(never)]
pub fn merge_blacklist(existing: &[u8], blocked: &[u8], out: &mut [u8; 512]) -> usize {
    let mut len = 0usize;
    let max_payload = out.len().saturating_sub(1); // reserve 1 byte for NUL
    let mut any = false;

    for comp in [existing, blocked] {
        for entry in comp.split(|&b| b == b',' || b == 0) {
            if entry.is_empty() {
                continue;
            }
            if any && len < max_payload {
                if let Some(slot) = out.get_mut(len) {
                    *slot = b',';
                    len += 1;
                }
            }
            for &b in entry {
                if len >= max_payload {
                    break;
                }
                if let Some(slot) = out.get_mut(len) {
                    *slot = b;
                    len += 1;
                    any = true;
                }
            }
        }
    }

    if let Some(nul) = out.get_mut(len) {
        *nul = 0;
    }
    len
}

/// Writable state for the module-blacklist hook, living in the scratch region.
///
/// Lifecycle is tied to [`crate::init_or_get_state`], which zeroes `[State::SIZE .. clear_end)`
/// (covering `MOD_BLOCK_OFFSET`) on cold boot and warm-reboot staleness, so no magic/counter
/// fields are needed here.
#[repr(C, align(8))]
pub struct ModBlockState {
    /// Saved original `module_blacklist` pointer while an intercepted load is active.
    pub orig_ptr: AtomicU64,
    /// Short critical-section spin lock (0 = unlocked).
    pub lock: AtomicU32,
    /// Number of in-flight intercepted module-load syscalls.
    pub active: AtomicU32,
    /// Merged NUL-terminated blacklist buffer exposed to the kernel during the load call.
    pub buf: core::cell::UnsafeCell<[u8; 512]>,
}

// SAFETY: Access to `buf` is serialized by `lock` / `init_lock` inside this module.
unsafe impl Sync for ModBlockState {}

const _: () = assert!(core::mem::size_of::<ModBlockState>() <= (4096 - MOD_BLOCK_OFFSET) as usize);

#[cfg(any(target_arch = "aarch64", test))]
fn is_kernel_ptr(ptr: u64) -> bool {
    crate::protocol::is_valid_kernel_ptr(ptr)
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn read_cstr_volatile(src: u64, dst: &mut [u8]) -> usize {
    let mut len = 0usize;
    for (i, slot) in dst.iter_mut().enumerate() {
        let b = unsafe { core::ptr::read_volatile((src as *const u8).add(i)) };
        if b == 0 {
            break;
        }
        *slot = b;
        len = i + 1;
    }
    len
}

#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn acquire_spin(lock: &AtomicU32) -> bool {
    for _ in 0..100_000 {
        if lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Returns whether `module_name` matches an entry in comma-separated `blacklist` with kernel
/// module name normalization (`-` and `_` are equivalent; `.ko`, `.ko.zst`, `.ko.gz`, `.ko.xz`,
/// `.ko.lz4` suffixes are ignored).
#[cfg(any(target_arch = "aarch64", test))]
#[inline(never)]
pub fn module_name_matches_blacklist(blacklist: &[u8], module_name: &[u8]) -> bool {
    // Normalize module basename by taking the part before the first `.` (strips `.ko`/`.ko.*`)
    // or NUL terminator.
    let name = module_name
        .split(|&b| b == b'.' || b == 0)
        .next()
        .unwrap_or_default();
    if name.is_empty() {
        return false;
    }
    for entry in blacklist.split(|&b| b == b',' || b == 0) {
        if entry.len() == name.len()
            && entry.iter().zip(name.iter()).all(|(&a, &b)| {
                (if a == b'-' { b'_' } else { a }) == (if b == b'-' { b'_' } else { b })
            })
        {
            return true;
        }
    }
    false
}

#[cfg(target_arch = "aarch64")]
/// Root-only wrapper around `__arm64_sys_init_module` / `__arm64_sys_finit_module`.
///
/// `is_finit` is `1` for `finit_module(fd, params, flags)` (where `regs[0]` is the module fd) and
/// `0` for `init_module(umod, len, params)`.
///
/// For `finit_module`, a fast path inspects the module filename via `fget_raw` + `file_path` +
/// `fput`: if it matches the blacklist, returns `0` immediately without touching global
/// `module_blacklist`; if it does not match, calls the stock syscall untouched. This eliminates
/// both the global pointer race and the false `-EPERM -> 0` translation on legitimate modules.
///
/// # Safety
///
/// Must only be called from the module-load trampoline at EL1 with a valid `SP_EL1`, where
/// `regs` points to `struct pt_regs`, `orig_va` is the stock syscall entry, and `saved_x18`
/// holds the stock shadow call stack pointer.
#[no_mangle]
pub unsafe extern "C" fn rust_sys_module_load(
    regs: u64,
    orig_va: u64,
    saved_x18: u64,
    is_finit: u64,
) -> i64 {
    if let Some(ret) = unsafe { try_module_load_intercept(regs, orig_va, saved_x18, is_finit) } {
        return ret;
    }
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) }
}

#[cfg(target_arch = "aarch64")]
#[inline(never)]
unsafe fn try_module_load_intercept(
    regs: u64,
    orig_va: u64,
    saved_x18: u64,
    is_finit: u64,
) -> Option<i64> {
    const EPERM: i64 = -1;
    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }
    if !crate::fast_config_ready() {
        return None;
    }
    let mask_key = crate::fast_fail_key();
    let mut blocked = [0u8; BLOCK_MODULES_CAP];
    let blocked_len = unsafe {
        decode_block_modules_masked(
            &raw const __block_modules as *const u8,
            mask_key,
            &mut blocked,
        )
    };
    let ret = 'run: {
        if blocked_len == 0 {
            break 'run None;
        }
        let Some(kernel_base) = crate::handshake::stub_kernel_base_from(crate::fast_stub_rva())
        else {
            break 'run None;
        };
        if !unsafe { is_root_with_cap_sys_module() } {
            break 'run None;
        }

        // Fast path for `finit_module(fd, ...)`: inspect module path without touching global state.
        if is_finit != 0 {
            if let (Some(fget_raw), Some(fp_va), Some(fput)) = (
                crate::fast_sym_va(shared_abi::offsets::SymSlot::FgetRaw, kernel_base),
                crate::fast_sym_va(shared_abi::offsets::SymSlot::FilePath, kernel_base),
                crate::fast_sym_va(shared_abi::offsets::SymSlot::Fput, kernel_base),
            ) {
                let fd = unsafe { core::ptr::read_volatile(regs as *const u64) };
                let filp =
                    unsafe { call_kernel(fget_raw, saved_x18, fd as u32 as u64, 0, 0, 0) } as u64;
                if is_kernel_ptr(filp) {
                    let mut path_buf = [0u8; 192];
                    let mut matched = false;
                    let ok = unsafe {
                        crate::handshake::path_call_into(fp_va, saved_x18, filp, &mut path_buf)
                    };
                    if let Some((poff, plen)) = ok {
                        let tail = path_buf.get(poff..).unwrap_or_default();
                        let path = tail.get(..plen).unwrap_or_default();
                        let mut base = path;
                        for (i, &b) in path.iter().enumerate() {
                            if b == b'/' {
                                base = path.get(i + 1..).unwrap_or_default();
                            }
                        }
                        matched = module_name_matches_blacklist(
                            blocked.get(..blocked_len).unwrap_or_default(),
                            base,
                        );
                    }
                    unsafe {
                        let _ = call_kernel(fput, saved_x18, filp, 0, 0, 0);
                    }
                    if ok.is_some() {
                        break 'run if matched { Some(0) } else { None };
                    }
                }
            }
        }

        let Some(mb_va) =
            crate::fast_sym_va(shared_abi::offsets::SymSlot::ModuleBlacklist, kernel_base)
        else {
            break 'run None;
        };
        if !is_kernel_ptr(mb_va) {
            break 'run None;
        }
        // Ensures State (and the whole scratch tail, including ModBlockState) is zero-initialized
        // for this boot before we touch the module-blacklist swap state.
        if unsafe { crate::init_or_get_state(kernel_base) }.is_none() {
            break 'run None;
        }
        let Some(state_ptr) = (unsafe {
            crate::locate_scratch_region(
                kernel_base,
                MOD_BLOCK_OFFSET,
                core::mem::size_of::<ModBlockState>(),
            )
        }) else {
            break 'run None;
        };
        // SAFETY: `state_ptr` lies in the permanently reserved writable scratch region page 0 tail.
        let state = unsafe { &*(state_ptr as *const ModBlockState) };
        if !unsafe { acquire_spin(&state.lock) } {
            break 'run None;
        }

        let prev_active = state.active.load(Ordering::Relaxed);
        if prev_active == 0 {
            let orig = unsafe { core::ptr::read_volatile(mb_va as *const u64) };
            state.orig_ptr.store(orig, Ordering::Relaxed);
            let mut existing = [0u8; 240];
            let existing_len = if is_kernel_ptr(orig) {
                unsafe { read_cstr_volatile(orig, &mut existing) }
            } else {
                0
            };
            // SAFETY: `state.lock` is held, serializing all writes/reads of `state.buf`.
            let merged_buf = unsafe { &mut *state.buf.get() };
            let merged_len = merge_blacklist(
                existing.get(..existing_len).unwrap_or(&[]),
                blocked.get(..blocked_len).unwrap_or(&[]),
                merged_buf,
            );
            let _ = merged_len;
            let merged_ptr = state.buf.get() as u64;
            unsafe {
                core::ptr::write_volatile(mb_va as *mut u64, merged_ptr);
            }
            state.active.store(1, Ordering::Relaxed);
        } else {
            state
                .active
                .store(prev_active.saturating_add(1), Ordering::Relaxed);
        }
        state.lock.store(0, Ordering::Release);

        let ret = unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };

        // Guaranteed restoration: spin until acquired so the global pointer never leaks.
        while !unsafe { acquire_spin(&state.lock) } {
            core::hint::spin_loop();
        }
        let active = state.active.load(Ordering::Relaxed);
        if active <= 1 {
            state.active.store(0, Ordering::Relaxed);
            let orig = state.orig_ptr.load(Ordering::Relaxed);
            unsafe {
                core::ptr::write_volatile(mb_va as *mut u64, orig);
            }
        } else {
            state.active.store(active - 1, Ordering::Relaxed);
        }
        state.lock.store(0, Ordering::Release);

        Some(if ret == EPERM { 0 } else { ret })
    };
    crate::obf::volatile_zero(&mut blocked);
    ret
}

#[cfg(target_arch = "aarch64")]
unsafe fn is_root_with_cap_sys_module() -> bool {
    use shared_abi::offsets::OffsetSlot;
    let (Some(cred_off), Some(uid_off), Some(cap_eff_off)) = (
        crate::fast_offset(OffsetSlot::TaskCred),
        crate::fast_offset(OffsetSlot::CredUid),
        crate::fast_offset(OffsetSlot::CredCapEff),
    ) else {
        return false;
    };
    let task: u64;
    // SAFETY: `mrs sp_el0` is valid at EL1 and reads the current task pointer.
    unsafe {
        core::arch::asm!("mrs {}, sp_el0", out(reg) task, options(nomem, nostack, preserves_flags));
    }
    let cred = unsafe { core::ptr::read_volatile((task as *const u8).add(cred_off) as *const u64) };
    if !is_kernel_ptr(cred) {
        return false;
    }
    let uid = unsafe { core::ptr::read_volatile((cred as *const u8).add(uid_off) as *const u32) };
    if uid != 0 {
        return false;
    }
    let cap =
        unsafe { core::ptr::read_volatile((cred as *const u8).add(cap_eff_off) as *const u64) };
    (cap & CAP_SYS_MODULE) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_empty_existing_and_default() {
        let mut out = [0u8; 512];
        let n = merge_blacklist(&[], DEFAULT_BLOCK_MODULES, &mut out);
        assert_eq!(
            out.get(..n).unwrap_or(&[]),
            b"vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp"
        );
        assert_eq!(out.get(n), Some(&0));
    }

    #[test]
    fn merge_non_empty_existing_and_extra() {
        let mut out = [0u8; 512];
        let n = merge_blacklist(b"foo,bar", b"vr,vklp", &mut out);
        assert_eq!(out.get(..n).unwrap_or(&[]), b"foo,bar,vr,vklp");
        assert_eq!(out.get(n), Some(&0));
    }

    #[test]
    fn merge_empty_blocked_keeps_existing() {
        let mut out = [0u8; 512];
        let n = merge_blacklist(b"foo,bar", &[], &mut out);
        assert_eq!(out.get(..n).unwrap_or(&[]), b"foo,bar");
        assert_eq!(out.get(n), Some(&0));
    }

    #[test]
    fn merge_both_empty_produces_empty_nul() {
        let mut out = [0xffu8; 512];
        let n = merge_blacklist(&[], &[], &mut out);
        assert_eq!(n, 0);
        assert_eq!(out.first(), Some(&0));
    }

    #[test]
    fn merge_truncates_cleanly_and_terminates() {
        let mut out = [0u8; 512];
        let existing = [b'a'; 400];
        let blocked = [b'b'; 400];
        let n = merge_blacklist(&existing, &blocked, &mut out);
        assert_eq!(n, MERGED_MAX_LEN);
        assert_eq!(out.get(n), Some(&0));
        assert_eq!(out.get(n - 1), Some(&b'b'));
        assert_eq!(out.get(400), Some(&b','));
    }

    #[test]
    fn state_fits_in_scratch_tail() {
        let max = (4096 - MOD_BLOCK_OFFSET) as usize;
        assert!(core::mem::size_of::<ModBlockState>() <= max);
    }

    #[allow(clippy::indexing_slicing)]
    #[test]
    fn masked_block_modules_decodes_and_matches_normalized_names() {
        let mut raw = [0u8; BLOCK_MODULES_CAP];
        let key = 0x1122_3344_5566_7788u64;
        let src = b"vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp";
        raw[0] = shared_abi::config::BLOCK_MODULES_MAGIC
            ^ shared_abi::config::block_modules_mask_byte(key, 0);
        raw[1] = (src.len() as u8) ^ shared_abi::config::block_modules_mask_byte(key, 1);
        for (i, &b) in src.iter().enumerate() {
            raw[2 + i] = b ^ shared_abi::config::block_modules_mask_byte(key, 2 + i);
        }
        let mut out = [0u8; BLOCK_MODULES_CAP];
        let n = unsafe { decode_block_modules_masked(raw.as_ptr(), key, &mut out) };
        assert_eq!(n, src.len());
        assert_eq!(out.get(..n).unwrap_or_default(), src);
        assert!(module_name_matches_blacklist(&out[..n], b"vr.ko"));
        assert!(module_name_matches_blacklist(
            &out[..n],
            b"oplus-secure-guard.ko.zst"
        ));
        assert!(module_name_matches_blacklist(
            &out[..n],
            b"oplus_secure_guard_new"
        ));
        assert!(!module_name_matches_blacklist(
            &out[..n],
            b"binder_linux.ko"
        ));
    }
}
