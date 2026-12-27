// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import java.io.ByteArrayInputStream
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class GitHubUpdateCheckerTest {

    @Test
    fun compareVersions_orders_prerelease_and_stable_correctly() {
        assertTrue(GitHubUpdateChecker.compareVersions("0.1.0-beta4", "0.1.0-beta3") > 0)
        assertTrue(GitHubUpdateChecker.compareVersions("v0.1.0-beta10", "0.1.0-beta3") > 0)
        assertTrue(GitHubUpdateChecker.compareVersions("v0.1.0-rc1", "0.1.0-beta9") > 0)
        assertTrue(GitHubUpdateChecker.compareVersions("v0.1.0", "0.1.0-beta3") > 0)
        assertEquals(0, GitHubUpdateChecker.compareVersions("v0.1.0-beta3", "0.1.0-beta3"))
        assertTrue(GitHubUpdateChecker.compareVersions("v0.1.0-beta2", "0.1.0-beta3") < 0)
    }

    @Test
    fun parseReleasesJson_skips_drafts_picks_highest_and_extracts_apk() {
        val json = """
            [
              {"tag_name":"v0.1.0-beta9","name":"Draft","draft":true,"prerelease":true,"body":"draft","html_url":"https://example/draft","assets":[]},
              {"tag_name":"v0.1.0-beta2","name":"PhaseRoot v0.1.0-beta2","draft":false,"prerelease":true,"body":"old","html_url":"https://github.com/basic409/PhaseRoot/releases/tag/v0.1.0-beta2","assets":[{"name":"PhaseRootManager-v0.1.0-beta2-arm64-v8a.apk","browser_download_url":"https://dl/beta2.apk","size":5300000}]},
              {"tag_name":"v0.1.0-beta4","name":"PhaseRoot v0.1.0-beta4","draft":false,"prerelease":true,"body":"new release","html_url":"https://github.com/basic409/PhaseRoot/releases/tag/v0.1.0-beta4","assets":[{"name":"CHECKSUMS.txt","browser_download_url":"https://dl/CHECKSUMS.txt","size":200},{"name":"PhaseRootManager-v0.1.0-beta4-arm64-v8a.apk","browser_download_url":"https://dl/beta4.apk","size":5500000}]}
            ]
        """.trimIndent()
        val info = GitHubUpdateChecker.parseReleasesJson(json, "0.1.0-beta3")
        assertNotNull(info)
        info!!
        assertEquals("v0.1.0-beta4", info.tagName)
        assertEquals("https://dl/beta4.apk", info.apkDownloadUrl)
        assertEquals(5500000L, info.apkSizeBytes)
        assertTrue(info.hasUpdate)

        val same = GitHubUpdateChecker.parseReleasesJson(json, "0.1.0-beta4")
        assertFalse(same!!.hasUpdate)
    }

    @Test
    fun resolveDownloadUrl_routes_through_default_mirror_when_enabled() {
        val info = AppUpdateInfo(
            tagName = "v0.2.0-beta",
            versionName = "0.2.0-beta",
            title = "PhaseRoot v0.2.0-beta",
            isPrerelease = true,
            releaseNotes = "",
            htmlUrl = "https://github.com/basic409/PhaseRoot/releases/tag/v0.2.0-beta",
            apkDownloadUrl = "https://github.com/basic409/PhaseRoot/releases/download/v0.2.0-beta/PhaseRootManager-v0.2.0-beta-arm64-v8a.apk",
            apkSizeBytes = 100L,
            hasUpdate = true,
        )
        assertEquals(
            "https://github.com/basic409/PhaseRoot/releases/download/v0.2.0-beta/PhaseRootManager-v0.2.0-beta-arm64-v8a.apk",
            GitHubUpdateChecker.resolveDownloadUrl(info, useMirror = false),
        )
        assertEquals(
            "https://gh-proxy.com/https://github.com/basic409/PhaseRoot/releases/download/v0.2.0-beta/PhaseRootManager-v0.2.0-beta-arm64-v8a.apk",
            GitHubUpdateChecker.resolveDownloadUrl(info, useMirror = true),
        )
    }

    @Test
    fun parseReleasesAtom_extracts_tag_and_notes() {
        val atom = """
            <feed xmlns="http://www.w3.org/2005/Atom">
              <entry>
                <title>PhaseRoot v0.2.0-beta</title>
                <link rel="alternate" type="text/html" href="https://github.com/basic409/PhaseRoot/releases/tag/v0.2.0-beta"/>
                <content type="html">&lt;p&gt;Fixed &amp;amp; improved&lt;/p&gt;</content>
              </entry>
              <entry>
                <title>PhaseRoot v0.1.0-beta5</title>
                <link rel="alternate" type="text/html" href="https://github.com/basic409/PhaseRoot/releases/tag/v0.1.0-beta5"/>
                <content type="html">&lt;p&gt;Older&lt;/p&gt;</content>
              </entry>
            </feed>
        """.trimIndent()
        val info = GitHubUpdateChecker.parseReleasesAtom(atom, "0.1.0-beta5")
        assertNotNull(info)
        info!!
        assertEquals("v0.2.0-beta", info.tagName)
        assertEquals("0.2.0-beta", info.versionName)
        assertTrue(info.isPrerelease)
        assertTrue(info.hasUpdate)
        assertTrue(info.releaseNotes.contains("Fixed & improved"))
        assertEquals(
            "https://github.com/basic409/PhaseRoot/releases/download/v0.2.0-beta/PhaseRootManager-v0.2.0-beta-arm64-v8a.apk",
            info.apkDownloadUrl,
        )
    }

    @Test
    fun candidateUrls_orders_mirrors_and_direct() {
        val apk = "https://github.com/basic409/PhaseRoot/releases/download/v0.2.0-beta2/PhaseRootManager-v0.2.0-beta2-arm64-v8a.apk"
        val directFirst = GitHubUpdateChecker.candidateUrls(apk, useMirror = false)
        assertEquals(
            listOf(apk, "https://gh-proxy.com/$apk", "https://ghfast.top/$apk"),
            directFirst,
        )
        val mirrorFirst = GitHubUpdateChecker.candidateUrls(apk, useMirror = true)
        assertEquals(
            listOf("https://gh-proxy.com/$apk", "https://ghfast.top/$apk", apk),
            mirrorFirst,
        )
        assertEquals(listOf("https://example.com/a.apk"), GitHubUpdateChecker.candidateUrls("https://example.com/a.apk", useMirror = true))
    }

    @Test
    fun resolveHttpsRedirect_allows_https_and_rejects_downgrade() {
        assertEquals(
            "https://objects.githubusercontent.com/pkg.apk",
            GitHubUpdateChecker.resolveHttpsRedirect(
                "https://github.com/a/b/releases/download/v1/pkg.apk",
                "https://objects.githubusercontent.com/pkg.apk",
            ),
        )
        assertEquals(
            "https://github.com/a/b/next.apk",
            GitHubUpdateChecker.resolveHttpsRedirect(
                "https://github.com/a/b/releases/download/v1/pkg.apk",
                "/a/b/next.apk",
            ),
        )
        assertNull(
            GitHubUpdateChecker.resolveHttpsRedirect(
                "https://github.com/a/b/pkg.apk",
                "http://insecure.example.com/pkg.apk",
            ),
        )
        assertNull(GitHubUpdateChecker.resolveHttpsRedirect("https://github.com/a", ""))
    }

    @Test
    fun readBoundedText_enforces_size_limit() {
        assertEquals("hello", GitHubUpdateChecker.readBoundedText(ByteArrayInputStream("hello".toByteArray()), 16))
        var threw = false
        try {
            GitHubUpdateChecker.readBoundedText(ByteArrayInputStream(ByteArray(32)), 16)
        } catch (_: IOException) {
            threw = true
        }
        assertTrue(threw)
    }

    @Test
    fun verifyApkMetadata_checks_package_version_and_signer() {
        val sigA = setOf("aabbcc")
        val sigB = setOf("ddeeff")
        assertNull(AppUpdateManager.verifyApkMetadata("com.phaseroot.manager", "com.phaseroot.manager", 20L, 21L, sigA, sigA))
        assertNull(AppUpdateManager.verifyApkMetadata("com.phaseroot.manager", "com.phaseroot.manager", 20L, 20L, sigA, sigA))
        assertNotNull(AppUpdateManager.verifyApkMetadata("com.phaseroot.manager", "com.evil.manager", 20L, 21L, sigA, sigA))
        assertNotNull(AppUpdateManager.verifyApkMetadata("com.phaseroot.manager", "com.phaseroot.manager", 20L, 19L, sigA, sigA))
        assertNotNull(AppUpdateManager.verifyApkMetadata("com.phaseroot.manager", "com.phaseroot.manager", 20L, 21L, sigA, sigB))
        assertNotNull(AppUpdateManager.verifyApkMetadata("com.phaseroot.manager", "com.phaseroot.manager", 20L, 21L, emptySet(), emptySet()))
    }
}
