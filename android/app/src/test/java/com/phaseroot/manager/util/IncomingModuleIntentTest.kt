// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IncomingModuleIntentTest {

    @Test
    fun accepts_content_and_file_schemes_case_insensitively() {
        assertTrue(isSupportedModuleZipScheme("content"))
        assertTrue(isSupportedModuleZipScheme("file"))
        assertTrue(isSupportedModuleZipScheme("CONTENT"))
        assertTrue(isSupportedModuleZipScheme("FILE"))
    }

    @Test
    fun rejects_unsupported_or_missing_schemes() {
        assertFalse(isSupportedModuleZipScheme(null))
        assertFalse(isSupportedModuleZipScheme(""))
        assertFalse(isSupportedModuleZipScheme("http"))
        assertFalse(isSupportedModuleZipScheme("https"))
        assertFalse(isSupportedModuleZipScheme("javascript"))
        assertFalse(isSupportedModuleZipScheme("package"))
    }
}
