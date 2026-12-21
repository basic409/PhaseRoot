// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import com.phaseroot.manager.util.BootSlotInfo
import com.phaseroot.manager.util.KernelUpdateState
import org.junit.Assert.assertEquals
import org.junit.Test

class DynamicSlotTest {
    private fun status(slotSuffix: String) = KernelStatus(
        apiVersion = 1,
        kernelActive = true,
        selinuxMode = "Enforcing",
        kernelsuActive = false,
        entryId = 12,
        bootBSha256 = "aa",
        initBootBSha256 = "bb",
        policyCount = 0,
        moduleCount = 0,
        slotSuffix = slotSuffix,
    )

    private fun slotInfo(
        isPatched: Boolean,
        installedFp: String = "",
        bundledFp: String = "5b4fed1dddfbce8f",
    ) = BootSlotInfo(
        slot = "b",
        slotSuffix = "_b",
        device = "/dev/block/by-name/boot_b",
        partitionBytes = 100663296L,
        isPatched = isPatched,
        entryId = if (isPatched) 12 else null,
        kdfProfile = if (isPatched) 1 else null,
        sha256 = "",
        hasStockBackup = false,
        backupPath = "",
        backupSha256 = "",
        hasInitBoot = true,
        initBootDevice = "/dev/block/by-name/init_boot_b",
        initBootBytes = 8388608L,
        installedStubFp = installedFp,
        bundledStubFp = bundledFp,
    )

    @Test
    fun bootPartitionNamesFollowActiveSlot() {
        assertEquals("boot_a", status("_a").bootPartitionName)
        assertEquals("init_boot_a", status("_a").initBootPartitionName)
        assertEquals("boot_b", status("_b").bootPartitionName)
        assertEquals("init_boot_b", status("_b").initBootPartitionName)
        assertEquals("boot", status("").bootPartitionName)
        assertEquals("init_boot", status("").initBootPartitionName)
    }

    @Test
    fun kernelUpdateStateMatchesInstalledStubFingerprint() {
        assertEquals(KernelUpdateState.NOT_INSTALLED, slotInfo(isPatched = false).updateState)
        assertEquals(
            KernelUpdateState.UPDATE_AVAILABLE,
            slotInfo(isPatched = true, installedFp = "").updateState,
        )
        assertEquals(
            KernelUpdateState.UPDATE_AVAILABLE,
            slotInfo(isPatched = true, installedFp = "1122334455667788").updateState,
        )
        assertEquals(
            KernelUpdateState.UP_TO_DATE,
            slotInfo(isPatched = true, installedFp = "5B4FED1DDDFBCE8F").updateState,
        )
    }
}
