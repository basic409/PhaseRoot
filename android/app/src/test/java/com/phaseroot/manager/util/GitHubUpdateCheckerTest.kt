// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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
}
