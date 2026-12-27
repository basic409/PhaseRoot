// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import com.phaseroot.manager.data.model.L0Module
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ModuleUpdateCheckerTest {

    @Test
    fun parseManifest_extracts_fields_and_rejects_incomplete() {
        val m = ModuleUpdateChecker.parseManifest(
            """{"version":"1.0.1","versionCode":101,"zipUrl":"https://github.com/basic409/PhaseTEE/releases/download/v1.0.1/PhaseTEE-1.0.1-Release.zip","changelog":"https://raw.githubusercontent.com/basic409/PhaseTEE/main/module/changelog.md"}"""
        )
        assertNotNull(m)
        m!!
        assertEquals("1.0.1", m.version)
        assertEquals(101L, m.versionCode)
        assertTrue(m.zipUrl.endsWith("PhaseTEE-1.0.1-Release.zip"))
        assertTrue(m.changelog.endsWith("changelog.md"))

        assertNull(ModuleUpdateChecker.parseManifest("""{"version":"1.0.1"}"""))
        assertNull(ModuleUpdateChecker.parseManifest("not json"))
    }

    @Test
    fun hasUpdate_compares_versionCode_when_present_else_semver() {
        assertTrue(ModuleUpdateChecker.hasUpdate("1.0.0", 100L, "1.0.1", 101L))
        assertFalse(ModuleUpdateChecker.hasUpdate("1.0.1", 101L, "1.0.1", 101L))
        assertFalse(ModuleUpdateChecker.hasUpdate("1.0.1", 101L, "1.0.0", 100L))
        assertTrue(ModuleUpdateChecker.hasUpdate("1.0.0", null, "1.0.1", null))
        assertFalse(ModuleUpdateChecker.hasUpdate("1.0.1", null, "1.0.1", null))
        assertTrue(ModuleUpdateChecker.hasUpdate("0.2.0-beta1", null, "0.2.0", null))
    }

    @Test
    fun resolveUrl_routes_github_urls_through_mirror() {
        val gh = "https://github.com/basic409/PhaseTEE/releases/download/v1.0.1/PhaseTEE-1.0.1-Release.zip"
        assertEquals(gh, ModuleUpdateChecker.resolveUrl(gh, useMirror = false))
        assertEquals("https://gh-proxy.com/$gh", ModuleUpdateChecker.resolveUrl(gh, useMirror = true))
        val other = "https://example.com/update.json"
        assertEquals(other, ModuleUpdateChecker.resolveUrl(other, useMirror = true))
    }

    @Test
    fun candidateUrls_tries_direct_then_mirrors_and_vice_versa() {
        val gh = "https://github.com/basic409/PhaseTEE/releases/download/v1.0.1/PhaseTEE-1.0.1-Release.zip"
        val directFirst = ModuleUpdateChecker.candidateUrls(gh, useMirror = false)
        assertEquals(listOf(gh, "https://gh-proxy.com/$gh", "https://ghfast.top/$gh"), directFirst)
        val mirrorFirst = ModuleUpdateChecker.candidateUrls(gh, useMirror = true)
        assertEquals(listOf("https://gh-proxy.com/$gh", "https://ghfast.top/$gh", gh), mirrorFirst)
        val other = "https://example.com/update.json"
        assertEquals(listOf(other), ModuleUpdateChecker.candidateUrls(other, useMirror = false))
        assertEquals(listOf(other), ModuleUpdateChecker.candidateUrls(other, useMirror = true))
    }

    @Test
    fun checkModuleUpdate_returns_null_without_updateJson() {
        val mod = L0Module(
            id = "plain",
            name = "Plain",
            version = "1.0.0",
            author = "a",
            description = "d",
            caps = 0L,
            capsHex = "0x0",
            entry = "run.sh",
            enabled = true,
        )
        assertNull(ModuleUpdateChecker.effectiveUpdateJson(mod))
        assertNull(ModuleUpdateChecker.checkModuleUpdate(mod))
    }

    @Test
    fun effectiveUpdateJson_falls_back_for_official_phasetee_and_prefers_declared() {
        val legacyPhaseTee = L0Module(
            id = "phasetee",
            name = "PhaseTEE",
            version = "1.0.0",
            author = "basic409 (based on JingMatrix/TEESimulator)",
            description = "d",
            caps = 0L,
            capsHex = "0x0",
            entry = "run.sh",
            enabled = true,
        )
        assertEquals(
            "https://raw.githubusercontent.com/basic409/PhaseTEE/main/update.json",
            ModuleUpdateChecker.effectiveUpdateJson(legacyPhaseTee),
        )

        val declared = "https://example.com/custom-update.json"
        assertEquals(
            declared,
            ModuleUpdateChecker.effectiveUpdateJson(legacyPhaseTee.copy(updateJson = declared)),
        )

        val otherPhaseTee = legacyPhaseTee.copy(author = "someone-else")
        assertNull(ModuleUpdateChecker.effectiveUpdateJson(otherPhaseTee))

        // Reject plaintext http:// manifests and zip URLs.
        assertNull(ModuleUpdateChecker.effectiveUpdateJson(legacyPhaseTee.copy(author = "someone-else", updateJson = "http://example.com/update.json")))
        assertNull(ModuleUpdateChecker.parseManifest("""{"version":"1.0.1","versionCode":101,"zipUrl":"http://example.com/mod.zip"}"""))
    }
}
