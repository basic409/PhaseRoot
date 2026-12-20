// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Test

class SelinuxModeTest {
    @Test
    fun reportsModeFromTheKernelValue() {
        assertEquals("Enforcing", readSelinuxMode { "1\n" })
        assertEquals("Permissive", readSelinuxMode { "0\n" })
    }

    @Test
    fun reportsUnknownForUnexpectedValues() {
        for (value in listOf("", "2", "invalid")) {
            assertEquals("Unknown", readSelinuxMode { value })
        }
    }

    @Test
    fun reportsUnknownWhenTheFileCannotBeRead() {
        assertEquals("Unknown", readSelinuxMode { throw IOException("read failed") })
        assertEquals("Unknown", readSelinuxMode { throw SecurityException("access denied") })
    }
}
