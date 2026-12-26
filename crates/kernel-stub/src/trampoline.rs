// SPDX-License-Identifier: GPL-2.0-only
//! Zero-memory-access trampoline and `no_std` `mem*` implementations.
//!
//! # Trampoline Calling Contract
//!
//! `__stub_slot` is written by the offline injector into the **function prologue** of a
//! cold-path kernel function (currently `__arm64_sys_reboot`), replacing its first two
//! instructions. Therefore:
//!
//! * The interception point is the direct target of `bl`; upon entry `x0` is
//!   `struct pt_regs *` per the `__arm64_sys_*` convention. The first userspace argument
//!   is at `[x0]` (`regs->regs[0]`), **not** `x0` itself.
//! * Scratch register `x10` holds the resume address after the displaced instructions
//!   (filled in by the offline injector according to instruction relocation); this file
//!   only reads it and never modifies it.
//! * Fast-fail check: `[x0] xor fast_fail_key`, using only a single constant-pool `ldr`
//!   and a single kernel stack load—no stack frame is created and no callee-saved or
//!   argument registers are clobbered.
//! * Fast-fail return uses `ret x10` rather than `br x10`: ARM64 BTI only enforces
//!   landing-pad checks on indirect branches (`br`/`blr`). With `CONFIG_ARM64_BTI_KERNEL`
//!   enabled, `br` to a stock resume point without `bti j` triggers a kernel panic, whereas
//!   `ret` is exempt from BTI checks.
//! * Hit path: builds a standard frame record `x29/x30` (`mov x29, sp` immediately
//!   following the first saved pair), saves `x0`–`x15` and `NZCV`, calls
//!   `stub_hit(resume_pc, token)`, and restores every register in reverse order.
//!   `x10` (resume PC) **must** be saved as well: `x10` is caller-saved, so `stub_hit`
//!   may freely clobber it, and `ret x10` would jump to garbage otherwise.
//!
//! `x16`/`x17` are AArch64 IP0/IP1 and are caller-clobberable by ABI, so they are not saved.
//! `x18` is the kernel Shadow Call Stack (SCS) pointer on Android GKI. rustc 1.100
//! downgraded `-C target-feature=+reserve-x18` to an ineffective warning (requiring
//! nightly `-Zfixed-x18`), so `x18` is **explicitly saved and restored here**: even if
//! LLVM uses `x18` as a scratch register inside `stub_hit`, the SCS pointer is guaranteed
//! to be intact upon returning to kernel context (SCS push/pop is handled by kernel
//! prologues/epilogues; we only perform a normal `bl` without unbalancing SCS).
//!
//! # Why `mem*` Live Here
//!
//! Kernel mode has no libc, yet `no_std` Rust still emits `memcpy` calls for struct copies.
//! These symbols must be weak and `hidden` so the linker does not pull in
//! `compiler_builtins`'s LSE-based implementations that depend on `__aarch64_have_lse_atomics`.

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
    // The trampoline must exclusively occupy `.text.stub`: link.ld pins it at offset 0
    // via `KEEP(*(.text.stub))`, which is the exact entry point the injector branches to.
    .section .text.stub,"ax",%progbits

    .globl __stub_slot
    .type  __stub_slot,%function
    .p2align 4
__stub_slot:
    .inst  0xd503245f                  // bti c
    ldr    x16, [x0]                   // x16 = regs->regs[0] (token)
    adrp   x17, __patch_config
    add    x17, x17, :lo12:__patch_config
    ldr    x17, [x17, #16]             // x17 = fast_fail_key
    cbz    x17, .Lstub_ret             // fast_fail_key == 0: unconfigured, fail-closed
    eor    x17, x16, x17               // x17 = token ^ fast_fail_key
    cbnz   x17, .Lstub_ret             // Miss: zero stack pushes, sp untouched

    // Hit path: save and mask IRQs first so an interrupt cannot observe LLVM-clobbered x18
    mrs    x17, daif                   // x17 = entry DAIF
    msr    daifset, #2                 // Mask IRQs

    // Strict LIFO 12-pair (192 B) stack frame: return-value placeholder pair at the bottom
    // (pushed first, popped last)
    stp    xzr, xzr, [sp, #-16]!       // [x29, #16]  = return-value placeholder (ret_val, takeover)
    stp    x29, x30, [sp, #-16]!       // [x29, #0]   = standard frame record (orig_x29, orig_x30)
    mov    x29, sp
    stp    x0, x1, [sp, #-16]!         // [x29, #-16] = (pt_regs_ptr, orig_x1)
    stp    x16, x17, [sp, #-16]!       // [x29, #-32] = (token, entry_daif)
    stp    x2, x3, [sp, #-16]!         // [x29, #-48]
    stp    x4, x5, [sp, #-16]!         // [x29, #-64]
    stp    x6, x7, [sp, #-16]!         // [x29, #-80]
    stp    x8, x11, [sp, #-16]!        // [x29, #-96]
    stp    x9, x12, [sp, #-16]!        // [x29, #-112]
    stp    x13, x14, [sp, #-16]!       // [x29, #-128]
    mrs    x16, nzcv
    stp    x15, x16, [sp, #-16]!       // [x29, #-144] = (orig_x15, entry_nzcv)
    stp    x10, x18, [sp, #-16]!       // [x29, #-160] = (resume_pc, orig_x18)

    mov    x0, x10                     // arg0 = resume_pc
    ldur   x1, [x29, #-16]             // arg1 = pt_regs_ptr
    ldur   x2, [x29, #-32]             // arg2 = token
    mov    x3, x18                     // arg3 = orig_x18 (stock kernel shadow stack pointer)
    bl     stub_hit                    // returns StubHitRet (x0 = value, x1 = takeover)

    // Store return pair into the bottom placeholder slot without touching sp
    stp    x0, x1, [x29, #16]

    // Pop all 12 pairs in strict reverse order
    ldp    x10, x18, [sp], #16         // Restore resume_pc and orig_x18 first (IRQs still masked)
    ldp    x15, x16, [sp], #16
    msr    nzcv, x16
    ldp    x13, x14, [sp], #16
    ldp    x9, x12, [sp], #16
    ldp    x8, x11, [sp], #16
    ldp    x6, x7, [sp], #16
    ldp    x4, x5, [sp], #16
    ldp    x2, x3, [sp], #16
    ldp    x16, x17, [sp], #16         // x17 = entry_daif
    msr    daif, x17                   // x18 is restored; symmetrically restore entry DAIF
    ldp    x0, x1, [sp], #16           // Restore original pt_regs_ptr and x1
    ldp    x29, x30, [sp], #16         // Restore frame record
    ldp    x16, x17, [sp], #16         // Pop bottom placeholder pair last: x16 = ret_val, x17 = takeover
    cbz    x17, .Lstub_ret

    // ---- Takeover exit ----
    //
    // x30 is the return address after `blr` in `invoke_syscall` (restored verbatim by the hit path).
    // Returning directly via `ret x30` skips the stock function body; `invoke_syscall` takes x0
    // and writes it into `regs[0]` via `syscall_set_return_value`—no need to touch `pt_regs`.
    //
    // Use `ret` instead of `br`: under `CONFIG_ARM64_BTI_KERNEL`, `br` requires a `bti j/jc`
    // landing pad, which `invoke_syscall`'s return site lacks; `ret` is exempt from BTI.
    //
    // PAC: the stock `paciasp` at function entry was overwritten by `adr x10, #8` and never
    // executed, so x30 is an **unsigned** raw return address that `ret` can use directly
    // (signing/authentication only happens in the stock function's own `paciasp`/`autiasp`,
    // which we bypass).
    mov    x0, x16                     // x0 = return value
    ret    x30

.Lstub_ret:
    // ---- Replay slot: the injector patches the two displaced prologue instructions here ----
    //
    // The first 8 bytes at entry were overwritten with `adr x10, #8` + `b <stub>`, so the
    // stock prologue's first two instructions (on this device: `paciasp` + `sub sp,sp,#imm` /
    // `stp x29,x30,[sp,#-16]!`) were **displaced** and will not run after jumping to `entry + 8`.
    // Skipping replay unbalances the stack frame and causes `autiasp` in the epilogue to fault.
    //
    // Ordering invariant (holds on both paths):
    //   - Fast-fail miss path **never modifies `sp`**, so replayed `paciasp` sees the original sp;
    //   - Hit-without-takeover path has restored `sp`, `x29`, and `x30` via `ldp` above, so
    //     replayed `paciasp` computes the exact same modifier as the original prologue.
    //
    // Takeover path **does not pass through here**: the stock function body never runs.
    //
    // No extra branch: fast-fail falls straight through to avoid an extra jump.
    // Placeholders are `nop`—when unpatched (`hook == None`), they are a no-op.
    .inst  0xd503201f                  // displaced0 slot (patched by injector)
    .inst  0xd503201f                  // displaced1 slot (patched by injector)
    ret    x10                         // Resume at entry + 8
    .size  __stub_slot, . - __stub_slot

    // ---- Weak mem* symbols: placed outside .text.stub and collected into .text via `*(.text .text.*)` ----
    // Emit only `.weak` (not `.globl`): using both triggers an assembler
    // `changed binding to STB_WEAK` warning; `.weak` alone already implies global weak binding.
    .section .text,"ax",%progbits

    .weak  memcpy
    .hidden memcpy
    .type  memcpy,%function
memcpy:
    .inst  0xd503245f
    mov    x4, x0
    b      .Lcopy_fwd
    .size  memcpy, . - memcpy

    .weak  memmove
    .hidden memmove
    .type  memmove,%function
memmove:
    .inst  0xd503245f
    mov    x4, x0
    cbz    x2, .Lcopy_done
    cmp    x0, x1
    b.ls   .Lcopy_fwd
    add    x0, x0, x2
    add    x1, x1, x2
.Lcopy_back:
    ldrb   w3, [x1, #-1]!
    strb   w3, [x0, #-1]!
    subs   x2, x2, #1
    b.ne   .Lcopy_back
    b      .Lcopy_done
    .size  memmove, . - memmove

.Lcopy_fwd:
    cbz    x2, .Lcopy_done
1:
    ldrb   w3, [x1], #1
    strb   w3, [x0], #1
    subs   x2, x2, #1
    b.ne   1b
.Lcopy_done:
    mov    x0, x4
    ret

    .weak  memset
    .hidden memset
    .type  memset,%function
memset:
    .inst  0xd503245f
    mov    x4, x0
    mov    w3, w1
    cbz    x2, .Lset_done
1:
    strb   w3, [x0], #1
    subs   x2, x2, #1
    b.ne   1b
.Lset_done:
    mov    x0, x4
    ret
    .size  memset, . - memset

    .weak  memcmp
    .hidden memcmp
    .type  memcmp,%function
memcmp:
    .inst  0xd503245f
    cbz    x2, .Lcmp_eq
1:
    ldrb   w3, [x0], #1
    ldrb   w5, [x1], #1
    cmp    w3, w5
    b.ne   .Lcmp_ne
    subs   x2, x2, #1
    b.ne   1b
.Lcmp_eq:
    mov    x0, #0
    ret
.Lcmp_ne:
    sub    x0, x3, x5
    ret
    .size  memcmp, . - memcmp

    // ---- Callback entry points (Round 13 audit, step 3) ----
    //
    // The payload constructs its own `file_operations`, which the kernel invokes indirectly.
    // The 4 bytes immediately preceding each callback must hold the exact kCFI type hash
    // (patched in by the injector).
    //
    // Type hashes are determined by C function signature and shared across same-signature functions.
    // Observed on target device:
    // - `unlocked_ioctl` = 0xe01408cd (`compat_ptr_ioctl`, `vfs_ioctl`, etc.)
    // - `release` = 0x8f07ca55 (`single_release`, `kvm_vm_release`, etc.)
    //
    // Dual-path extraction & cross-check (`patch-engine typehash`):
    // 1. Immediate in `movz`/`movk` at call sites
    // 2. 4-byte prefix before same-signature function entries
    // Mismatch is rejected (fail-closed).

    // `unlocked_ioctl` callback
    // Signature: `long (*)(struct file *, unsigned int, unsigned long)`
    //
    // Bug 3 fix: must save `x29, x30`, otherwise `bl cb_unlocked_ioctl` clobbers `x30`,
    // causing `ret` to loop infinitely and overflow the kernel stack.
    .balign 4
    .word  0x00000000                  // Type hash placeholder (injector fills 0xe01408cd)
    .globl callback_unlocked_ioctl
    .type  callback_unlocked_ioctl,%function
callback_unlocked_ioctl:
    bti    c                           // BTI landing pad (required for indirect calls)
    mrs    x16, daif                   // Save DAIF
    msr    daifset, #2                 // Mask IRQs while payload code runs
    stp    x29, x30, [sp, #-16]!       // Bug 3 fix: save frame pointer and return address
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!       // Save DAIF + x18
    // x0 = file*, x1 = cmd (u32), x2 = arg (u64), x3 = saved_x18
    // Call Rust body: cb_unlocked_ioctl(file, cmd, arg, saved_x18) -> i64
    mov    x3, x18
    bl     cb_unlocked_ioctl
    ldp    x16, x18, [sp], #16         // Restore DAIF + x18
    ldp    x29, x30, [sp], #16         // Bug 3 fix: restore frame pointer and return address
    msr    daif, x16                   // Restore DAIF (unmask IRQs)
    ret

    // `release` callback
    // Signature: `int (*)(struct inode *, struct file *)`
    .balign 4
    .word  0x00000000                  // Type hash placeholder (injector fills 0x8f07ca55)
    .globl callback_release
    .type  callback_release,%function
callback_release:
    bti    c                           // BTI landing pad
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!       // Bug 3 fix
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    // x0 = inode*, x1 = file*
    bl     cb_release
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16         // Bug 3 fix
    msr    daif, x16
    ret

    // ---- call_kernel wrapper stub ----
    //
    // Preparation before calling a kernel function (e.g., `anon_inode_getfd`):
    // 1. Restore stock x18 (shadow call stack pointer)
    // 2. Unmask IRQs (allow the kernel function to sleep)
    // 3. Invoke via blr
    // 4. Restore caller DAIF
    // 5. Return (result in x0)
    //
    // Calling convention:
    //   x0 = target function address
    //   x1 = saved stock x18
    //   x2 = arg 1
    //   x3 = arg 2
    //   x4 = arg 3
    //   x5 = arg 4
    .globl call_kernel
    .type  call_kernel,%function
call_kernel:
    // P0-2 fix: save x29/x30 and caller DAIF, restoring symmetrically to prevent IRQ state leaks
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    mrs    x17, daif
    str    x17, [sp, #-16]!            // Save caller DAIF (16-byte aligned)
    mov    x18, x1                     // Restore stock x18 (shadow stack pointer)
    mov    x16, x0                     // Stash target address
    mov    x0, x2                      // arg 1
    mov    x1, x3                      // arg 2
    mov    x2, x4                      // arg 3
    mov    x3, x5                      // arg 4
    msr    daifclr, #2                 // Unmask IRQs (sleep-safe; x18 holds stock value)
    blr    x16                         // Call kernel function
    ldr    x17, [sp], #16              // Reload caller DAIF
    msr    daif, x17                   // Symmetrically restore DAIF
    ldp    x29, x30, [sp], #16         // Restore frame pointer and return address
    ret                                // Return value in x0
    .size  call_kernel, . - call_kernel

    // 5-arg stock kernel / original trampoline safe caller: restore orig x18 -> unmask IRQ -> blr -> restore DAIF
    .globl call_kernel5
    .type  call_kernel5,%function
    .p2align 2
call_kernel5:
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    mrs    x17, daif
    str    x17, [sp, #-16]!
    mov    x18, x1
    mov    x16, x0
    mov    x0, x2
    mov    x1, x3
    mov    x2, x4
    mov    x3, x5
    mov    x4, x6
    msr    daifclr, #2
    blr    x16
    ldr    x17, [sp], #16
    msr    daif, x17
    ldp    x29, x30, [sp], #16
    ret
    .size  call_kernel5, . - call_kernel5

    // Auxiliary hooks and stock replay trampolines live in a dedicated `.text_hooks` section
    // (ordered after `.text.stub` and all `.text.*`), keeping `HASH_SLOTS` offsets inside
    // `.text.stub` (0x174 / 0x1a8) completely unchanged.
    .section .text_hooks,"ax",%progbits

    // Stateless SELinux AVC allow hook: reached via unconditional `b` from `avc_denied + 0x24`
    .globl __stub_avc_denied
    .type  __stub_avc_denied,%function
    .p2align 4
__stub_avc_denied:
    .inst  0xd503245f                  // bti c
    tbnz   w6, #0, .Lavc_deny
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    mov    w4, w6                      // flags
    mov    x5, x7                      // avd
    bl     rust_avc_denied
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
.Lavc_deny:
    mov    w0, #-13
    ret
    .size  __stub_avc_denied, . - __stub_avc_denied

    // 8-arg SELinux AVC allow entry hook for Linux >= 6.4 (`avc_denied` general shape):
    // x0=ssid, w1=tsid, w2=tclass, w3=requested, x4=driver, w5=xperm, w6=flags, x7=avd
    .globl __stub_avc_denied_v64
    .type  __stub_avc_denied_v64,%function
    .p2align 4
__stub_avc_denied_v64:
    .inst  0xd503245f                  // bti c
    tbnz   w6, #0, __orig_avc_denied   // AVC_STRICT -> fast pass-through
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    stp    x4, x5, [sp, #-16]!
    stp    x6, x7, [sp, #-16]!
    mov    w4, w6                      // flags
    mov    x5, x7                      // avd
    b      .Lavc_entry_call
    .size  __stub_avc_denied_v64, . - __stub_avc_denied_v64

    // 9-arg SELinux AVC allow hook for Linux 5.10/5.15/6.1/6.3 (`avc_denied` Shape B):
    // x0=state, w1=ssid, w2=tsid, w3=tclass, w4=requested, x5=driver, w6=xperm, w7=flags, [sp]=avd
    .globl __stub_avc_denied_v61
    .type  __stub_avc_denied_v61,%function
    .p2align 4
__stub_avc_denied_v61:
    .inst  0xd503245f                  // bti c
    tbnz   w7, #0, __orig_avc_denied   // AVC_STRICT -> fast pass-through
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    stp    x4, x5, [sp, #-16]!
    stp    x6, x7, [sp, #-16]!
    // 6 pairs = 96 B pushed -> 9th arg `avd` is at [sp, #96].
    mov    w0, w1                      // ssid
    mov    w1, w2                      // tsid
    mov    w2, w3                      // tclass
    mov    w3, w4                      // requested
    mov    w4, w7                      // flags
    ldr    x5, [sp, #96]               // avd
.Lavc_entry_call:
    bl     rust_avc_denied
    cbnz   w0, .Lavc61_orig
    add    sp, sp, #64
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
.Lavc61_orig:
    ldp    x6, x7, [sp], #16
    ldp    x4, x5, [sp], #16
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_avc_denied
    .size  __stub_avc_denied_v61, . - __stub_avc_denied_v61

    .globl __orig_avc_denied
    .type  __orig_avc_denied,%function
    .p2align 4
__orig_avc_denied:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_avc_denied, . - __orig_avc_denied

    // LLVM Jump-Table CFI slowpath allowlist (Linux 5.10 `__cfi_slowpath` / 5.15 `__cfi_slowpath_diag`).
    // x0 = 64-bit type ID, x1 = target function pointer, x2 = diag info.
    // Allows only `(callback_unlocked_ioctl, id0)` and `(callback_release, id1)`; everything
    // else falls through to the stock slowpath replay trampoline.
    .p2align 3
    .globl __cfi_allow_ids
__cfi_allow_ids:
    .quad  0                           // [0]: unlocked_ioctl 64-bit CFI type ID
    .quad  0                           // [8]: release 64-bit CFI type ID
    .size  __cfi_allow_ids, 16

    .globl __stub_cfi_slowpath
    .type  __stub_cfi_slowpath,%function
    .p2align 4
__stub_cfi_slowpath:
    .inst  0xd503245f                  // bti c
    adr    x9, __cfi_allow_ids
    adr    x10, callback_unlocked_ioctl
    cmp    x1, x10
    b.ne   .Lcfi_chk_rel
    ldr    x11, [x9]
    cbz    x11, __orig_cfi_slowpath
    cmp    x0, x11
    b.ne   __orig_cfi_slowpath
    ret
.Lcfi_chk_rel:
    adr    x10, callback_release
    cmp    x1, x10
    b.ne   __orig_cfi_slowpath
    ldr    x11, [x9, #8]
    cbz    x11, __orig_cfi_slowpath
    cmp    x0, x11
    b.ne   __orig_cfi_slowpath
    ret
    .size  __stub_cfi_slowpath, . - __stub_cfi_slowpath

    .globl __orig_cfi_slowpath
    .type  __orig_cfi_slowpath,%function
    .p2align 4
__orig_cfi_slowpath:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_cfi_slowpath, . - __orig_cfi_slowpath

    // `filename_lookup` entry hook: fast-path checks `struct filename->name` prefix;
    // otherwise falls through to the stock replay trampoline.
    .globl __stub_filename_lookup
    .type  __stub_filename_lookup,%function
    .p2align 4
__stub_filename_lookup:
    .inst  0xd503245f                  // bti c
    tbz    x1, #63, __orig_filename_lookup
    cmn    x1, #0xfff
    b.hs   __orig_filename_lookup
    ldr    x9, [x1]
    tbz    x9, #63, __orig_filename_lookup
    ldrb   w11, [x9]
    cmp    w11, #0x2f                  // '/'
    b.ne   __orig_filename_lookup
    // Fast-path pre-filter for entering Rust: skip any number of leading '/', admit every
    // protected prefix ('p'/'d'/'s'/'v'/'o'/'.'), and scan other absolute paths for `..`
    // (capped at 4096 bytes). Any path with `..` can alias a protected path via normalization.
    mov    x10, x9
    mov    w13, #4096
.Lfn_skip_slash:
    ldrb   w11, [x10], #1
    cmp    w11, #0x2f                  // consecutive '/'
    b.ne   .Lfn_slash_done
    subs   w13, w13, #1
    b.ne   .Lfn_skip_slash
    b      1f
.Lfn_slash_done:
    cbz    w11, __orig_filename_lookup
    cmp    w11, #0x70                  // 'p' /product/bin/su
    b.eq   1f
    cmp    w11, #0x64                  // 'd' /data/...
    b.eq   1f
    cmp    w11, #0x73                  // 's' /system/...
    b.eq   1f
    cmp    w11, #0x76                  // 'v' /vendor/bin/su
    b.eq   1f
    cmp    w11, #0x6f                  // 'o' /odm/bin/su
    b.eq   1f
    cmp    w11, #0x6d                  // 'm' /metadata/vendor-helper
    b.eq   1f
    cmp    w11, #0x2e                  // '.' /./ or /../
    b.eq   1f
    mov    w12, w11                    // prime previous byte
.Lfn_scan:
    ldrb   w11, [x10], #1
    cbz    w11, __orig_filename_lookup
    cmp    w11, #0x2e                  // '.'
    b.ne   .Lfn_not_dot
    cmp    w12, #0x2e                  // previous byte also '.', i.e. ".."
    b.eq   1f
.Lfn_not_dot:
    subs   w13, w13, #1
    b.eq   1f
    mov    w12, w11
    b      .Lfn_scan
1:

    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    stp    x4, x5, [sp, #-16]!
    mov    x5, x18                     // saved_x18
    adr    x6, __orig_filename_lookup
    bl     rust_filename_lookup
    cbz    x0, .Lfn_orig
    mov    x0, x1
    add    sp, sp, #48
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
.Lfn_orig:
    ldp    x4, x5, [sp], #16
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_filename_lookup
    .size  __stub_filename_lookup, . - __stub_filename_lookup

    // `do_filp_open` entry hook: same fast-path pre-filter as `__stub_filename_lookup`
    .globl __stub_do_filp_open
    .type  __stub_do_filp_open,%function
    .p2align 4
__stub_do_filp_open:
    .inst  0xd503245f                  // bti c
    tbz    x1, #63, __orig_do_filp_open
    cmn    x1, #0xfff
    b.hs   __orig_do_filp_open
    ldr    x9, [x1]
    tbz    x9, #63, __orig_do_filp_open
    ldrb   w11, [x9]
    cmp    w11, #0x2f                  // '/'
    b.eq   .Lfo_abs
    cbz    w11, __orig_do_filp_open
    // Relative-path pre-filter for keystore write guard:
    // admit 'persistent*'/'perboot*' ('pe'), 'user_*' ('us'), 'keystore/...' ('ke'),
    // 'misc/keystore/...' ('mi'), and './', '../', '.masterkey' ('.' followed by '/', '.', 'm').
    cmp    w11, #0x70                  // 'p'
    b.ne   .Lfo_rel_u
    ldrb   w11, [x9, #1]
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x65                  // 'e'
    b.eq   1f
    b      __orig_do_filp_open
.Lfo_rel_u:
    cmp    w11, #0x75                  // 'u'
    b.ne   .Lfo_rel_k
    ldrb   w11, [x9, #1]
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x73                  // 's'
    b.eq   1f
    b      __orig_do_filp_open
.Lfo_rel_k:
    cmp    w11, #0x6b                  // 'k'
    b.ne   .Lfo_rel_m
    ldrb   w11, [x9, #1]
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x65                  // 'e'
    b.eq   1f
    b      __orig_do_filp_open
.Lfo_rel_m:
    cmp    w11, #0x6d                  // 'm'
    b.ne   .Lfo_rel_dot
    ldrb   w11, [x9, #1]
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x69                  // 'i'
    b.eq   1f
    b      __orig_do_filp_open
.Lfo_rel_dot:
    cmp    w11, #0x2e                  // '.'
    b.ne   __orig_do_filp_open
    ldrb   w11, [x9, #1]
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x2f                  // '/' -> './'
    b.eq   1f
    cmp    w11, #0x2e                  // '.' -> '../'
    b.eq   1f
    cmp    w11, #0x6d                  // 'm' -> '.masterkey'
    b.eq   1f
    b      __orig_do_filp_open
.Lfo_abs:
    // Same as `__stub_filename_lookup`: skip repeated '/', admit protected prefixes or '.',
    // and scan remaining bytes (<= 4096) for `..` before falling through to stock.
    mov    x10, x9
    mov    w13, #4096
.Lfo_skip_slash:
    ldrb   w11, [x10], #1
    cmp    w11, #0x2f                  // consecutive '/'
    b.ne   .Lfo_slash_done
    subs   w13, w13, #1
    b.ne   .Lfo_skip_slash
    b      1f
.Lfo_slash_done:
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x70                  // 'p' /product/bin/su
    b.eq   1f
    cmp    w11, #0x64                  // 'd' /data/...
    b.eq   1f
    cmp    w11, #0x73                  // 's' /system/...
    b.eq   1f
    cmp    w11, #0x76                  // 'v' /vendor/bin/su
    b.eq   1f
    cmp    w11, #0x6f                  // 'o' /odm/bin/su
    b.eq   1f
    cmp    w11, #0x6d                  // 'm' /metadata/vendor-helper
    b.eq   1f
    cmp    w11, #0x2e                  // '.' /./ or /../
    b.eq   1f
    mov    w12, w11                    // prime previous byte
.Lfo_scan:
    ldrb   w11, [x10], #1
    cbz    w11, __orig_do_filp_open
    cmp    w11, #0x2e                  // '.'
    b.ne   .Lfo_not_dot
    cmp    w12, #0x2e                  // previous byte also '.', i.e. ".."
    b.eq   1f
.Lfo_not_dot:
    subs   w13, w13, #1
    b.eq   1f
    mov    w12, w11
    b      .Lfo_scan
1:

    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    mov    x3, x18                     // saved_x18
    adr    x4, __orig_do_filp_open
    bl     rust_do_filp_open
    cbz    x0, .Lfo_orig
    mov    x0, x1
    add    sp, sp, #32
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
.Lfo_orig:
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_do_filp_open
    .size  __stub_do_filp_open, . - __stub_do_filp_open

    // Audit suppression hook: `slow_avc_audit`. Trusted operations (cred with trusted AVC bit)
    // return immediately without emitting `avc: denied`; denials for other subjects are audited
    // normally so system-wide auditing is not silenced.
    .globl __stub_slow_avc_audit
    .type  __stub_slow_avc_audit,%function
    .p2align 4
__stub_slow_avc_audit:
    .inst  0xd503245f                  // bti c
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    stp    x4, x5, [sp, #-16]!
    mov    x5, x18                     // saved_x18
    bl     rust_slow_avc_audit
    cbnz   x0, .Lsav_quiet
    ldp    x4, x5, [sp], #16
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_slow_avc_audit
.Lsav_quiet:
    ldp    x4, x5, [sp], #16
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
    .size  __stub_slow_avc_audit, . - __stub_slow_avc_audit

    .globl __orig_slow_avc_audit
    .type  __orig_slow_avc_audit,%function
    .p2align 4
__orig_slow_avc_audit:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_slow_avc_audit, . - __orig_slow_avc_audit

    // Stock replay trampoline templates: injector patches displaced[0..2] + `b <resume_rva>` offline
    .globl __orig_filename_lookup
    .type  __orig_filename_lookup,%function
    .p2align 4
__orig_filename_lookup:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_filename_lookup, . - __orig_filename_lookup

    .globl __orig_do_filp_open
    .type  __orig_do_filp_open,%function
    .p2align 4
__orig_do_filp_open:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_do_filp_open, . - __orig_do_filp_open

    // `__arm64_sys_ioctl` entry hook: fast-path filters `_IOC_TYPE(cmd) == 0x09` AND the exact
    // 12 KGSL ioctl numbers participating in ownership/perfcounter isolation; everything else
    // (including GPU render/submit hot paths and other drivers) tail-calls stock with zero stack cost.
    .globl __stub_vfs_ioctl
    .type  __stub_vfs_ioctl,%function
    .p2align 4
__stub_vfs_ioctl:
    .inst  0xd503245f                  // bti c
    ldr    w9, [x0, #8]                // regs->regs[1] (cmd)
    ubfx   w10, w9, #8, #8             // _IOC_TYPE(cmd)
    cmp    w10, #0x09                  // KGSL_IOC_TYPE == 0x09
    b.ne   __orig_vfs_ioctl
    and    w10, w9, #0xff              // _IOC_NR(cmd)
    sub    w11, w10, #0x38             // 0x38..=0x3b
    cmp    w11, #3
    b.ls   .Lvio_hit
    cmp    w10, #0x13
    b.eq   .Lvio_hit
    cmp    w10, #0x14
    b.eq   .Lvio_hit
    cmp    w10, #0x33
    b.eq   .Lvio_hit
    cmp    w10, #0x34
    b.eq   .Lvio_hit
    cmp    w10, #0x36
    b.eq   .Lvio_hit
    cmp    w10, #0x4b
    b.eq   .Lvio_hit
    cmp    w10, #0x58
    b.eq   .Lvio_hit
    cmp    w10, #0x5a
    b.eq   .Lvio_hit
    cmp    w10, #0x5c
    b.eq   .Lvio_hit
    cmp    w10, #0x5d
    b.ne   __orig_vfs_ioctl
.Lvio_hit:
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    ldr    w1, [x0, #8]                // cmd
    ldr    x2, [x0, #16]               // arg
    mov    x3, x18                     // saved_x18
    adr    x4, __orig_vfs_ioctl
    bl     rust_vfs_ioctl
    cbz    x0, .Lvio_orig
    mov    x0, x1
    add    sp, sp, #32
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
.Lvio_orig:
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_vfs_ioctl
    .size  __stub_vfs_ioctl, . - __stub_vfs_ioctl

    .globl __orig_vfs_ioctl
    .type  __orig_vfs_ioctl,%function
    .p2align 4
__orig_vfs_ioctl:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_vfs_ioctl, . - __orig_vfs_ioctl

    // `__arm64_sys_clock_gettime` entry hook: skips all positive clocks (REALTIME/MONOTONIC/BOOTTIME),
    // FD clocks, and self-process/thread CPU clocks (`pid == 0`) with zero stack frame.
    // Only dynamic cross-PID/TID CPU clocks (`pid > 0`) enter Rust to enforce `/proc/<pid>` consistency.
    .globl __stub_clock_gettime
    .type  __stub_clock_gettime,%function
    .p2align 4
__stub_clock_gettime:
    .inst  0xd503245f                  // bti c
    ldr    x9, [x0]                    // regs->regs[0] = clockid_t
    tbz    w9, #31, __orig_clock_gettime
    and    w10, w9, #3
    cmp    w10, #3                     // FD clock -> pass through
    b.eq   __orig_clock_gettime
    mvn    w10, w9                     // ~which_clock
    lsr    w10, w10, #3                // target pid/tid
    cbz    w10, __orig_clock_gettime   // pid == 0 (self) -> pass through
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    mov    w0, w10
    bl     rust_clock_gettime
    cbnz   x0, .Lclk_deny
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_clock_gettime
.Lclk_deny:
    add    sp, sp, #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
    .size  __stub_clock_gettime, . - __stub_clock_gettime

    .globl __orig_clock_gettime
    .type  __orig_clock_gettime,%function
    .p2align 4
__orig_clock_gettime:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_clock_gettime, . - __orig_clock_gettime

    // `binder_transaction` entry hook: fast-path skips replies, servicemanager (`handle == 0`),
    // and all codes outside [19, 48, 58, 67, 128]; Rust verifies OEM Parcel UTF-16 interface descriptor.
    .globl __stub_binder_transaction
    .type  __stub_binder_transaction,%function
    .p2align 4
__stub_binder_transaction:
    .inst  0xd503245f                  // bti c
    cbnz   x3, __orig_binder_transaction
    tbz    x2, #63, __orig_binder_transaction
    ldr    x9, [x2]
    cbz    w9, __orig_binder_transaction
    ldr    x9, [x2, #16]
    cmp    w9, #19
    b.eq   .Lbnd_hit
    cmp    w9, #48
    b.eq   .Lbnd_hit
    cmp    w9, #58
    b.eq   .Lbnd_hit
    cmp    w9, #67
    b.eq   .Lbnd_hit
    cmp    w9, #128
    b.ne   __orig_binder_transaction
.Lbnd_hit:
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    stp    x0, x1, [sp, #-16]!
    stp    x2, x3, [sp, #-16]!
    stp    x4, x5, [sp, #-16]!
    mov    x0, x2                      // tr
    mov    x1, x18                     // saved_x18
    bl     rust_binder_transaction
    ldp    x4, x5, [sp], #16
    ldp    x2, x3, [sp], #16
    ldp    x0, x1, [sp], #16
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    b      __orig_binder_transaction
    .size  __stub_binder_transaction, . - __stub_binder_transaction

    .globl __orig_binder_transaction
    .type  __orig_binder_transaction,%function
    .p2align 4
__orig_binder_transaction:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_binder_transaction, . - __orig_binder_transaction

    // Entry hook dispatch for `__arm64_sys_init_module` / `__arm64_sys_finit_module`.
    // Plan produces `adr x10,#8; b stub`, so disassemble/emulate: stub does `bti c; adr x1, __orig_*;`
    // and Rust gets `x0=regs, x1=orig_va, x2=saved_x18`.
    .globl __stub_init_module
    .type  __stub_init_module,%function
    .p2align 4
__stub_init_module:
    .inst  0xd503245f                  // bti c
    adr    x1, __orig_init_module
    b      .Lmod_load_common
    .size  __stub_init_module, . - __stub_init_module

    .globl __stub_finit_module
    .type  __stub_finit_module,%function
    .p2align 4
__stub_finit_module:
    .inst  0xd503245f                  // bti c
    adr    x1, __orig_finit_module
.Lmod_load_common:
    mrs    x16, daif
    msr    daifset, #2
    stp    x29, x30, [sp, #-16]!
    mov    x29, sp
    stp    x16, x18, [sp, #-16]!
    mov    x2, x18                     // arg2 = saved_x18
    bl     rust_sys_module_load        // x0=regs, x1=orig_va, x2=saved_x18 -> i64
    ldp    x16, x18, [sp], #16
    ldp    x29, x30, [sp], #16
    msr    daif, x16
    ret
    .size  __stub_finit_module, . - __stub_finit_module

    .globl __orig_init_module
    .type  __orig_init_module,%function
    .p2align 4
__orig_init_module:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_init_module, . - __orig_init_module

    .globl __orig_finit_module
    .type  __orig_finit_module,%function
    .p2align 4
__orig_finit_module:
    .inst  0xd503245f                  // bti c
    .inst  0xd503201f                  // nop
    .inst  0xd503201f                  // nop
    .inst  0x14000000                  // b .
    .size  __orig_finit_module, . - __orig_finit_module
"#
);
