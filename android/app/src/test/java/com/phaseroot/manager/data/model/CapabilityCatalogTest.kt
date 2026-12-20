// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The capability table is security-relevant: a wrong mask silently grants the wrong capability.
 * These are pure invariant checks, no Android or JSON dependency.
 */
class CapabilityCatalogTest {
    @Test
    fun every_capability_mask_is_its_bit() {
        for (cap in CapabilityCatalog.commonCapabilities) {
            assertTrue("bit out of range: ${cap.constantName}", cap.bit in 0..39)
            assertEquals(
                "mask does not match bit 1<<${cap.bit} for ${cap.constantName}",
                1L shl cap.bit,
                cap.mask,
            )
        }
    }

    @Test
    fun capability_bits_are_unique() {
        val bits = CapabilityCatalog.commonCapabilities.map { it.bit }
        assertEquals("duplicate capability bit", bits.size, bits.toSet().size)
    }

    @Test
    fun presets_are_composed_from_the_listed_capabilities() {
        // CAP_FULL_SET = bits 0..40.
        assertEquals((1L shl 41) - 1, CapabilityCatalog.PRESET_FULL_ROOT)
        assertEquals(0x200002L, CapabilityCatalog.PRESET_MINIMAL_FILE_MOUNT)
        val dac = CapabilityCatalog.commonCapabilities.first { it.constantName == "CAP_DAC_OVERRIDE" }.mask
        val admin = CapabilityCatalog.commonCapabilities.first { it.constantName == "CAP_SYS_ADMIN" }.mask
        assertEquals(CapabilityCatalog.PRESET_MINIMAL_FILE_MOUNT, dac or admin)
    }

    @Test
    fun all_valid_nonzero_capability_masks_are_enforced() {
        assertTrue(CapabilityCatalog.RESTRICTED_PRESETS_ENABLED)
        assertTrue(CapabilityCatalog.isEnforced(CapabilityCatalog.PRESET_FULL_ROOT))
        assertTrue(CapabilityCatalog.isEnforced(CapabilityCatalog.PRESET_MINIMAL_FILE_MOUNT))
        assertTrue(CapabilityCatalog.isEnforced(CapabilityCatalog.PRESET_NETWORK_DEBUG))
        assertFalse(CapabilityCatalog.isEnforced(0L))
        assertFalse(CapabilityCatalog.isEnforced(1L shl 50))
    }

    @Test
    fun preset_labels_are_stable() {
        assertEquals("完整 Root", CapabilityCatalog.presetLabel(CapabilityCatalog.PRESET_FULL_ROOT))
        assertEquals(
            "最小文件+挂载",
            CapabilityCatalog.presetLabel(CapabilityCatalog.PRESET_MINIMAL_FILE_MOUNT),
        )
        assertEquals(
            "网络+调试",
            CapabilityCatalog.presetLabel(CapabilityCatalog.PRESET_NETWORK_DEBUG),
        )
        assertEquals("自定义", CapabilityCatalog.presetLabel(0x2L))
    }

    @Test
    fun module_daemon_mode_is_case_insensitive() {
        val base = L0Module(
            id = "m", name = "m", version = "1", author = "", description = "",
            caps = 0, capsHex = "0x0", entry = "run.sh", enabled = true,
        )
        assertFalse(base.isDaemon)
        assertTrue(base.copy(mode = "daemon").isDaemon)
        assertTrue(base.copy(mode = "Daemon").isDaemon)
    }
}
