// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class BootExportNamingTest {

    private val fixedTime = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        .parse("2026-12-21 17:25:30")!!
        .time

    @Test
    fun patchedImageAlwaysUsesImgExtensionAndTimestamp() {
        val name = BootExportNaming.buildPatchedBootExportName("boot.img", "a3f91cdeadbeef", fixedTime)
        assertEquals("phaseroot_boot_20261221-172530_a3f91c.img", name)
        assertTrue(name.endsWith(".img"))
    }

    @Test
    fun binSourceIsNormalizedToImg() {
        val name = BootExportNaming.buildPatchedBootExportName("boot.bin", null, fixedTime)
        assertEquals("phaseroot_boot_20261221-172530.img", name)
        assertFalse(name.endsWith(".bin"))
    }

    @Test
    fun stripsDuplicatePhaserootPrefix() {
        val name = BootExportNaming.buildPatchedBootExportName(
            "phaseroot_patched_boot.img",
            "ABCDEF123456",
            fixedTime,
        )
        assertEquals("phaseroot_boot_20261221-172530_abcdef.img", name)
    }

    @Test
    fun emptySourceFallsBackToBoot() {
        val name = BootExportNaming.buildPatchedBootExportName("", "12", fixedTime)
        assertEquals("phaseroot_boot_20261221-172530.img", name)
    }

    @Test
    fun inspectionReportAndKeyFileNamesIncludeTimestamp() {
        assertEquals(
            "phaseroot_inspect_boot_20261221-172530.json",
            BootExportNaming.buildInspectionReportExportName("boot.img", fixedTime),
        )
        assertEquals(
            "phaseroot_key_20261221-172530.bin",
            BootExportNaming.buildKeyFileExportName(fixedTime),
        )
    }
}
