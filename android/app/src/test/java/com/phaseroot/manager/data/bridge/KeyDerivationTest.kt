// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyDerivationTest {
    @Test
    fun generatedKeysUseSingleSeparatorlessAlphabet() {
        val first = KeyDerivation.generateReadablePrivateKey()
        val second = KeyDerivation.generateReadablePrivateKey()
        val regex = Regex("^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{24}$")
        assertTrue(first, regex.matches(first))
        assertTrue(second, regex.matches(second))
        assertFalse(first.contains("-"))
        assertFalse(first.contains("="))
        assertEquals(first, KeyDerivation.normalizePrivateKey("  $first\n"))
    }
}
