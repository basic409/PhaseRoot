// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.superuser

import com.phaseroot.manager.data.model.CapabilityCatalog
import com.phaseroot.manager.data.model.PolicyRule
import com.phaseroot.manager.data.model.SveStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SuperuserFilterTest {

    @Test
    fun managerPackageFilterExcludesReleaseAndDebugOnly() {
        assertTrue(isManagerPackage("com.phaseroot.manager"))
        assertTrue(isManagerPackage("com.phaseroot.manager.debug"))
        assertFalse(isManagerPackage("com.phaseroot.managerhelper"))
        assertFalse(isManagerPackage("com.example.app"))
    }

    @Test
    fun effectiveSveUidsUsesConfirmedRuntimeUidsWhenEnabled() {
        val status = SveStatus(
            enabled = true,
            installed = true,
            entryReady = true,
            viewReady = true,
            uids = listOf(10310, 10311),
            runtimeUids = listOf(10311),
        )
        assertEquals(setOf(10311), effectiveSveUids(status))
        assertEquals(emptySet<Int>(), effectiveSveUids(status.copy(enabled = false)))
        assertEquals(emptySet<Int>(), effectiveSveUids(null))
    }

    @Test
    fun uninstalledUserAppRulesAreNotSynthesizedAsGhosts() {
        val revokedUserRule = PolicyRule(
            uid = 10399,
            packageName = "com.deleted.app",
            allowed = false,
            capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
            updatedAt = 100L,
            replayState = "revoked",
        )
        val staleAllowedUserRule = revokedUserRule.copy(allowed = true, replayState = "applied")
        val systemAllowedRule = PolicyRule(
            uid = 2000,
            packageName = "com.android.shell",
            allowed = true,
            capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
            updatedAt = 100L,
            kind = "system",
            replayState = "applied",
        )
        val systemRevokedRule = systemAllowedRule.copy(allowed = false, replayState = "revoked")
        val secondaryUserRule = staleAllowedUserRule.copy(uid = 1010399, userId = 10)

        assertFalse(shouldSynthesizeUninstalledRule(revokedUserRule, isMockMode = false, currentUserId = 0))
        assertFalse(shouldSynthesizeUninstalledRule(staleAllowedUserRule, isMockMode = false, currentUserId = 0))
        assertTrue(shouldSynthesizeUninstalledRule(revokedUserRule, isMockMode = true, currentUserId = 0))
        assertTrue(shouldSynthesizeUninstalledRule(systemAllowedRule, isMockMode = false, currentUserId = 0))
        assertFalse(shouldSynthesizeUninstalledRule(systemRevokedRule, isMockMode = false, currentUserId = 0))
        assertTrue(shouldSynthesizeUninstalledRule(secondaryUserRule, isMockMode = false, currentUserId = 0))
    }

    @Test
    fun newlyGrantedAppSortsToTopAheadOfOlderAllowedAndDeniedApps() {
        val alphaDenied = SuperuserAppItem(
            uid = 10100,
            packageName = "com.alpha",
            appName = "Alpha",
            isSystemApp = false,
            allowed = false,
            capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
            hasPolicyRecord = false,
        )
        val betaAllowedOld = SuperuserAppItem(
            uid = 10101,
            packageName = "com.beta",
            appName = "Beta",
            isSystemApp = false,
            allowed = true,
            capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
            hasPolicyRecord = true,
            promotedAtMs = 1000L,
        )
        val zetaGrantedJustNow = SuperuserAppItem(
            uid = 10102,
            packageName = "com.zeta",
            appName = "Zeta",
            isSystemApp = false,
            allowed = true,
            capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
            hasPolicyRecord = true,
            promotedAtMs = 5000L,
        )

        val sorted = sortSuperuserItems(listOf(alphaDenied, betaAllowedOld, zetaGrantedJustNow))
        assertEquals(listOf("com.zeta", "com.beta", "com.alpha"), sorted.map { it.packageName })

        val afterRevoke = sortSuperuserItems(
            sorted.map {
                if (it.packageName == "com.zeta") it.copy(allowed = false, promotedAtMs = 0L) else it
            },
        )
        assertEquals(listOf("com.beta", "com.zeta", "com.alpha"), afterRevoke.map { it.packageName })
    }
}
