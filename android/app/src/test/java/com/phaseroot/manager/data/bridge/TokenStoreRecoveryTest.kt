// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException

class TokenStoreRecoveryTest {

    private class StubPrefs : SharedPreferences {
        override fun getAll(): MutableMap<String, *> = mutableMapOf<String, Any?>()
        override fun getString(key: String?, defValue: String?): String? = defValue
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
        override fun getInt(key: String?, defValue: Int): Int = defValue
        override fun getLong(key: String?, defValue: Long): Long = defValue
        override fun getFloat(key: String?, defValue: Float): Float = defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = defValue
        override fun contains(key: String?): Boolean = false
        override fun edit(): SharedPreferences.Editor = throw UnsupportedOperationException()
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    @Test
    fun normal_open_returns_primary_without_reset() {
        val primary = StubPrefs()
        var resets = 0
        val opened = TokenStore.createPrefsWithRecovery(
            primary = { primary },
            resetCorruptStore = { resets++ },
            fallback = { StubPrefs() },
        )
        assertSame(primary, opened)
        assertEquals(0, resets)
    }

    @Test
    fun corrupt_store_triggers_single_reset_and_retry() {
        val recovered = StubPrefs()
        var attempts = 0
        var resets = 0
        val opened = TokenStore.createPrefsWithRecovery(
            primary = {
                attempts++
                if (attempts == 1) throw IOException("AEADBadTagException") else recovered
            },
            resetCorruptStore = { resets++ },
            fallback = { StubPrefs() },
        )
        assertSame(recovered, opened)
        assertEquals(2, attempts)
        assertEquals(1, resets)
    }

    @Test
    fun persistent_keystore_failure_falls_back_to_plain_prefs() {
        val fallback = StubPrefs()
        var resets = 0
        val opened = TokenStore.createPrefsWithRecovery(
            primary = { throw IllegalStateException("KeyStore unusable") },
            resetCorruptStore = { resets++ },
            fallback = { fallback },
        )
        assertSame(fallback, opened)
        assertEquals(1, resets)
        assertTrue(opened is StubPrefs)
    }
}
