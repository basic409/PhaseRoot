// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.modules

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ModuleWebUiSecurityTest {

    @Test
    fun trustedOriginRejectsLookalikesSchemesPortsAndUserInfo() {
        assertTrue(isTrustedWebUiUrlString("https://mui.kernelsu.org/index.html"))
        assertTrue(isTrustedWebUiUrlString("https://mui.kernelsu.org:443/assets/app.js"))

        assertFalse(isTrustedWebUiUrlString("https://mui.kernelsu.org.attacker/index.html"))
        assertFalse(isTrustedWebUiUrlString("https://mui.kernelsu.org@attacker.com/index.html"))
        assertFalse(isTrustedWebUiUrlString("http://mui.kernelsu.org/index.html"))
        assertFalse(isTrustedWebUiUrlString("https://mui.kernelsu.org:8443/index.html"))
        assertFalse(isTrustedWebUiUrlString("javascript:alert(1)"))
        assertFalse(isTrustedWebUiUrlString("file:///etc/passwd"))
        assertFalse(isTrustedWebUiUrlString(""))
        assertFalse(isTrustedWebUiUrlString(null))
    }

    @Test
    fun directoryContainmentRejectsSiblingPrefixAndTraversal() {
        val base = createTempDir(prefix = "pr-webui-test-")
        try {
            val root = File(base, "foo").apply { mkdirs() }
            val sibling = File(base, "foobar").apply { mkdirs() }
            val index = File(root, "index.html").apply { writeText("ok") }
            val secret = File(sibling, "secret.txt").apply { writeText("secret") }

            assertTrue(isPathContainedIn(root.canonicalFile, index.canonicalFile))
            assertFalse(isPathContainedIn(root.canonicalFile, secret.canonicalFile))

            assertNotNull(resolveSafeWebUiAsset(root, "/index.html"))
            assertNotNull(resolveSafeWebUiAsset(root, "/"))
            assertNull(resolveSafeWebUiAsset(root, "/../foobar/secret.txt"))
            assertNull(resolveSafeWebUiAsset(root, "/..\\foobar\\secret.txt"))
        } finally {
            base.deleteRecursively()
        }
    }

    @Test
    fun webUiDisablesZoomAndBlocksMultiTouch() {
        assertFalse(WebUiDisplayPolicy.SUPPORT_ZOOM)
        assertFalse(WebUiDisplayPolicy.BUILT_IN_ZOOM_CONTROLS)
        assertFalse(WebUiDisplayPolicy.DISPLAY_ZOOM_CONTROLS)
        assertFalse(WebUiDisplayPolicy.USE_WIDE_VIEWPORT)
        assertFalse(WebUiDisplayPolicy.LOAD_WITH_OVERVIEW_MODE)
        assertEquals(100, WebUiDisplayPolicy.TEXT_ZOOM)

        assertFalse(shouldBlockWebUiMultiTouch(android.view.MotionEvent.ACTION_DOWN, 1))
        assertFalse(shouldBlockWebUiMultiTouch(android.view.MotionEvent.ACTION_MOVE, 1))
        assertTrue(shouldBlockWebUiMultiTouch(android.view.MotionEvent.ACTION_POINTER_DOWN, 2))
        assertTrue(shouldBlockWebUiMultiTouch(android.view.MotionEvent.ACTION_MOVE, 2))
        assertTrue(shouldBlockWebUiMultiTouch(android.view.MotionEvent.ACTION_POINTER_UP, 2))
    }

    @Test
    fun callbackRegexAllowsIdentifiersAndRejectsInjection() {
        assertTrue(WEBUI_CALLBACK_RE.matches("cb_123\$ok"))
        assertFalse(WEBUI_CALLBACK_RE.matches(""))
        assertFalse(WEBUI_CALLBACK_RE.matches("a".repeat(129)))
        assertFalse(WEBUI_CALLBACK_RE.matches("cb;alert(1)"))
        assertFalse(WEBUI_CALLBACK_RE.matches("cb\"test"))
    }

    @Test
    fun takrPickerUrlValidatorsEnforceExactHostAndDownloadPath() {
        assertTrue(isAllowedTakrPageUrl("https://keybox.kowx712.cc/?id=84"))
        assertTrue(isAllowedTakrPageUrl("https://keybox.kowx712.cc/"))
        assertFalse(isAllowedTakrPageUrl("http://keybox.kowx712.cc/?id=84"))
        assertFalse(isAllowedTakrPageUrl("https://keybox.kowx712.cc.evil.test/?id=84"))
        assertFalse(isAllowedTakrPageUrl("https://keybox.kowx712.cc@evil.test/?id=84"))
        assertFalse(isAllowedTakrPageUrl("https://keybox.kowx712.cc:8443/?id=84"))

        assertTrue(isAllowedTakrDownloadUrl("https://keybox.kowx712.cc/api/download/tok123"))
        assertTrue(isAllowedTakrDownloadUrl("https://keybox.kowx712.cc/download/tok123"))
        assertTrue(isAllowedTakrDownloadUrl("https://keybox.kowx712.cc/d/tok123"))
        assertTrue(isAllowedTakrDownloadUrl("https://keybox.kowx712.cc/files/keybox.xml"))
        assertFalse(isAllowedTakrDownloadUrl("https://keybox.kowx712.cc/"))
        assertFalse(isAllowedTakrDownloadUrl("https://evil.test/api/download/tok123"))
    }
}
