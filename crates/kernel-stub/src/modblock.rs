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
pub const DEFAULT_BLOCK_MODULES: &[u8] = b"vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp";

/// Capacity of the inline `__block_modules` configuration slot and merged buffer.
pub const BLOCK_MODULES_CAP: usize = 256;

/// Byte offset of [`ModBlockState`] inside the writable scratch region page 0.
///
/// `State` occupies `[0..3184)` and `KgslTable` starts at page 1 (`4096`), leaving `[3200..4096)`
/// (896 bytes) free for `ModBlockState`.
pub const MOD_BLOCK_OFFSET: u64 = 3200;

/// State magic mixed with `fast_fail_key ^ kernel_base`.
const MOD_BLOCK_MAGIC: u64 = 0x5042_4C4B_5631_4D42; // "PBLKV1MB"

/// `CAP_SYS_MODULE` bit in `cred->cap_effective`.
#[cfg(any(target_arch = "aarch64", test))]
const CAP_SYS_MODULE: u64 = 1 << 16;

/// Maximum merged string length (excluding trailing NUL).
pub const MERGED_MAX_LEN: usize = 511;

/// Inline configuration slot compiled into the payload's read-only section.
///
/// Filled offline by `patch-engine` via `write_block_modules`; empty (first byte `0`) disables
/// the interception while leaving the hooks harmlessly pass-through.
#[cfg(target_arch = "aarch64")]
#[link_section = ".rodata.stub"]
#[no_mangle]
#[allow(clippy::indexing_slicing)]
pub static __block_modules: [u8; BLOCK_MODULES_CAP] = {
    let src = b"vr,vklp,oplus_secure_guard,oplus_secure_guard_new,mkp";
    let mut buf = [0u8; BLOCK_MODULES_CAP];
    let mut i = 0usize;
    while i < src.len() && i < BLOCK_MODULES_CAP {
        buf[i] = src[i];
        i += 1;
    }
    buf
};

/// Merges `existing` and `blocked` into `out` as a NUL-terminated comma-separated list.
///
/// Skips empty components and avoids duplicate commas, always NUL-terminating the result even at
/// maximum capacity. Returns the output byte length excluding the trailing NUL.
pub fn merge_blacklist(existing: &[u8], blocked: &[u8], out: &mut [u8; 512]) -> usize {
    let mut len = 0usize;
    let max_payload = out.len().saturating_sub(1); // reserve 1 byte for NUL
    let mut any = false;

    let mut push_component = |comp: &[u8], len: &mut usize, any: &mut bool| {
        let start = comp
            .iter()
            .position(|&b| b != b',' && b != 0)
            .unwrap_or(comp.len());
        let end = comp
            .iter()
            .rposition(|&b| b != b',' && b != 0)
            .map(|p| p + 1)
            .unwrap_or(start);
        let mut comp = comp.get(start..end).unwrap_or(&[]);
        if comp.is_empty() {
            return;
        }
        // Trim leading/trailing commas from the slice.
        while let Some((&b',', rest)) = comp.split_first() {
            comp = rest;
            let _ = b',';
        }
        while let Some((&b',', rest)) = comp.split_last() {
            comp = rest;
            let _ = b',';
        }
        if comp.is_empty() {
            return;
        }
        if *any && *len < max_payload {
            if let Some(slot) = out.get_mut(*len) {
                *slot = b',';
                *len += 1;
            }
        }
        for &b in comp {
            if *len >= max_payload || b == 0 {
                break;
            }
            if let Some(slot) = out.get_mut(*len) {
                *slot = b;
                *len += 1;
                *any = true;
            }
        }
    };

    push_component(existing, &mut len, &mut any);
    push_component(blocked, &mut len, &mut any);

    if let Some(nul) = out.get_mut(len) {
        *nul = 0;
    }
    len
}

/// Writable state for the module-blacklist hook, living in the scratch region.
#[repr(C, align(8))]
pub struct ModBlockState {
    /// `MOD_BLOCK_MAGIC ^ fast_fail_key ^ kernel_base` when initialized for the current boot.
    pub init_magic: AtomicU64,
    /// `CNTVCT_EL0` at initialization (guards against warm-reboot stale state).
    pub boot_cntvct: AtomicU64,
    /// Saved original `module_blacklist` pointer while an intercepted load is active.
    pub orig_ptr: AtomicU64,
    /// Initialization spin lock (0 = unlocked).
    pub init_lock: AtomicU32,
    /// Short critical-section spin lock (0 = unlocked).
    pub lock: AtomicU32,
    /// Number of in-flight intercepted module-load syscalls.
    pub active: AtomicU32,
    /// Alignment padding.
    pub _pad: AtomicU32,
    /// Merged NUL-terminated blacklist buffer exposed to the kernel during the load call.
    pub buf: core::cell::UnsafeCell<[u8; 512]>,
}

// SAFETY: Access to `buf` is serialized by `lock` / `init_lock` inside this module.
unsafe impl Sync for ModBlockState {}

const _: () = assert!(core::mem::size_of::<ModBlockState>() <= (4096 - MOD_BLOCK_OFFSET) as usize);

#[cfg(any(target_arch = "aarch64", test))]
fn is_kernel_ptr(ptr: u64) -> bool {
    (ptr >> 48) == 0xffff
}

#[cfg(target_arch = "aarch64")]
unsafe fn read_block_modules() -> ([u8; BLOCK_MODULES_CAP], usize) {
    let src = &raw const __block_modules as *const u8;
    let mut buf = [0u8; BLOCK_MODULES_CAP];
    let mut len = 0usize;
    for (i, slot) in buf.iter_mut().enumerate() {
        let b = unsafe { core::ptr::read_volatile(src.add(i)) };
        if b == 0 {
            break;
        }
        *slot = b;
        len = i + 1;
    }
    (buf, len)
}

#[cfg(target_arch = "aarch64")]
unsafe fn read_existing_cstr(ptr: u64) -> ([u8; 240], usize) {
    let mut buf = [0u8; 240];
    let mut len = 0usize;
    if !is_kernel_ptr(ptr) {
        return (buf, 0);
    }
    for (i, slot) in buf.iter_mut().enumerate() {
        let b = unsafe { core::ptr::read_volatile((ptr as *const u8).add(i)) };
        if b == 0 {
            break;
        }
        *slot = b;
        len = i + 1;
    }
    (buf, len)
}

#[cfg(target_arch = "aarch64")]
unsafe fn init_block_state(
    cfg: &shared_abi::PatchConfig,
    kernel_base: u64,
) -> Option<&'static ModBlockState> {
    let scratch = cfg.scratch();
    if scratch.scratch_rva == 0
        || !scratch.scratch_rva.is_multiple_of(4096)
        || scratch.scratch_size < 4096
    {
        return None;
    }
    let ptr = kernel_base
        .checked_add(scratch.scratch_rva)?
        .checked_add(MOD_BLOCK_OFFSET)?;
    // SAFETY: `ptr` lies in the permanently reserved writable scratch region page 0 tail.
    let st = unsafe { &*(ptr as *const ModBlockState) };
    let tag = MOD_BLOCK_MAGIC ^ cfg.fast_fail_key ^ kernel_base;
    let now = crate::handshake::read_cntvct();
    let stale = st.init_magic.load(Ordering::Acquire) != tag
        || now < st.boot_cntvct.load(Ordering::Acquire);
    if stale {
        let lock_tag = ((tag as u32) ^ ((tag >> 32) as u32)) | 1;
        let prev = st.init_lock.swap(lock_tag, Ordering::AcqRel);
        if prev == lock_tag {
            for _ in 0..10_000 {
                core::hint::spin_loop();
                if st.init_magic.load(Ordering::Acquire) == tag {
                    return Some(st);
                }
            }
            return None;
        }
        let still_stale = st.init_magic.load(Ordering::Acquire) != tag
            || now < st.boot_cntvct.load(Ordering::Acquire);
        if still_stale {
            st.init_magic.store(0, Ordering::Release);
            st.active.store(0, Ordering::Relaxed);
            st.lock.store(0, Ordering::Relaxed);
            st.orig_ptr.store(0, Ordering::Relaxed);
            // SAFETY: `buf` lies entirely within the valid writable scratch region.
            unsafe {
                core::ptr::write_bytes(st.buf.get() as *mut u8, 0, 512);
            }
            st.boot_cntvct.store(now, Ordering::Release);
            st.init_magic.store(tag, Ordering::Release);
        }
        st.init_lock.store(0, Ordering::Release);
    }
    Some(st)
}

#[cfg(target_arch = "aarch64")]
unsafe fn acquire_spin(lock: &AtomicU32) -> bool {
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

#[cfg(target_arch = "aarch64")]
/// Root-only wrapper around `__arm64_sys_init_module` / `__arm64_sys_finit_module`.
///
/// # Safety
///
/// Must only be called from the module-load trampoline at EL1 with a valid `SP_EL1`, where
/// `regs` points to `struct pt_regs`, `orig_va` is the stock syscall entry, and `saved_x18`
/// holds the stock shadow call stack pointer.
#[no_mangle]
pub unsafe extern "C" fn rust_sys_module_load(regs: u64, orig_va: u64, saved_x18: u64) -> i64 {
    const EPERM: i64 = -1;

    extern "C" {
        fn call_kernel(target: u64, saved_x18: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64;
    }

    let (blocked, blocked_len) = unsafe { read_block_modules() };
    if blocked_len == 0 {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    }

    let Some(cfg) = (unsafe { crate::config_snapshot() }) else {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    };
    let Some(kernel_base) = crate::handshake::stub_kernel_base(&cfg) else {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    };

    // Zero-oracle permission gate: only uid 0 with CAP_SYS_MODULE participates; every other
    // process passes straight through to the stock syscall.
    let Some(uid) = crate::handshake::current_uid(&cfg) else {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    };
    if uid != 0 {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    }
    let Some(cap_eff) = current_cap_effective(&cfg) else {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    };
    if (cap_eff & CAP_SYS_MODULE) == 0 {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    }

    let Some(mb_va) = cfg.symbol_va(
        shared_abi::offsets::SymSlot::ModuleBlacklist.index(),
        kernel_base,
    ) else {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    };
    if !is_kernel_ptr(mb_va) {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    }

    let Some(state) = (unsafe { init_block_state(&cfg, kernel_base) }) else {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    };

    if !unsafe { acquire_spin(&state.lock) } {
        return unsafe { call_kernel(orig_va, saved_x18, regs, 0, 0, 0) };
    }

    let prev_active = state.active.load(Ordering::Relaxed);
    if prev_active == 0 {
        let orig = unsafe { core::ptr::read_volatile(mb_va as *const u64) };
        state.orig_ptr.store(orig, Ordering::Relaxed);
        let (existing, existing_len) = unsafe { read_existing_cstr(orig) };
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

    if unsafe { acquire_spin(&state.lock) } {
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
    }

    if ret == EPERM {
        0
    } else {
        ret
    }
}

#[cfg(target_arch = "aarch64")]
fn current_cap_effective(cfg: &shared_abi::PatchConfig) -> Option<u64> {
    use shared_abi::offsets::OffsetSlot;
    let cred_off = cfg.offset_of_slot(OffsetSlot::TaskCred.index())? as usize;
    let cap_eff_off = cfg.offset_of_slot(OffsetSlot::CredCapEff.index())? as usize;
    let task: u64;
    // SAFETY: `mrs sp_el0` is valid at EL1 and reads the current task pointer.
    unsafe {
        core::arch::asm!("mrs {}, sp_el0", out(reg) task, options(nomem, nostack, preserves_flags));
    }
    let cred = unsafe { core::ptr::read_volatile((task as *const u8).add(cred_off) as *const u64) };
    if !is_kernel_ptr(cred) {
        return None;
    }
    Some(unsafe { core::ptr::read_volatile((cred as *const u8).add(cap_eff_off) as *const u64) })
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
}
