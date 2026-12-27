// SPDX-License-Identifier: GPL-2.0-only
//! Minimal zero-dependency `no_std` ARM64 JNI syscall bridge for PhaseRoot Android Client.

#![no_std]

use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("brk #1", options(noreturn));
    }
    #[cfg(not(target_arch = "aarch64"))]
    loop {
        core::hint::spin_loop();
    }
}

/// `JNIEXPORT jlong JNICALL Java_com_phaseroot_manager_data_bridge_NativeKernelBridge_nativeSyscall6(
///     JNIEnv *env, jclass clazz, jlong nr, jlong a0, jlong a1, jlong a2, jlong a3, jlong a4, jlong a5)`
///
/// AAPCS64 argument mapping:
/// - `x0` = `env`
/// - `x1` = `clazz`
/// - `x2` = `nr`
/// - `x3` = `a0`
/// - `x4` = `a1`
/// - `x5` = `a2`
/// - `x6` = `a3`
/// - `x7` = `a4`
/// - `[sp, #0]` = `a5`
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn Java_com_phaseroot_manager_data_bridge_NativeKernelBridge_nativeSyscall6(
    _env: usize,
    _clazz: usize,
    nr: i64,
    a0: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
) -> i64 {
    let ret: i64;
    // SAFETY: Caller supplies valid Linux AArch64 syscall number and arguments.
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") nr,
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            options(nostack)
        );
    }
    ret
}

#[cfg(not(target_arch = "aarch64"))]
#[no_mangle]
pub unsafe extern "C" fn Java_com_phaseroot_manager_data_bridge_NativeKernelBridge_nativeSyscall6(
    _env: usize,
    _clazz: usize,
    _nr: i64,
    _a0: i64,
    _a1: i64,
    _a2: i64,
    _a3: i64,
    _a4: i64,
    _a5: i64,
) -> i64 {
    -38
}
