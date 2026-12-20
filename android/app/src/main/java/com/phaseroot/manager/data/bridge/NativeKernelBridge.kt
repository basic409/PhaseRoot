// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

object NativeKernelBridge {
    init {
        System.loadLibrary("phaseroot_jni")
    }

    @JvmStatic
    external fun nativeSyscall6(
        nr: Long,
        a0: Long,
        a1: Long,
        a2: Long,
        a3: Long,
        a4: Long,
        a5: Long,
    ): Long
}
