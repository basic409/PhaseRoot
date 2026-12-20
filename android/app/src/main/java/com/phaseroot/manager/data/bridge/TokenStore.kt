// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.phaseroot.manager.data.model.AppPreferences
import com.phaseroot.manager.data.model.BridgeConfig
import com.phaseroot.manager.data.model.ThemeMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Stores user private key and derived 64-hex keyfile secret in Android Keystore-backed
 * EncryptedSharedPreferences.
 */
class TokenStore(context: Context) {

    private val prefs: SharedPreferences = createEncryptedPrefs(context.applicationContext)

    private val _bridgeConfig = MutableStateFlow(readBridgeConfig())
    val bridgeConfig: StateFlow<BridgeConfig> = _bridgeConfig.asStateFlow()

    private val _appPreferences = MutableStateFlow(readAppPreferences())
    val appPreferences: StateFlow<AppPreferences> = _appPreferences.asStateFlow()

    fun getTokenBytes(): ByteArray? {
        val hex64 = prefs.getString(KEY_DERIVED_64HEX, null)?.trim()
        if (!hex64.isNullOrEmpty()) {
            decodeHexToken(hex64)?.let { return it }
        }
        val raw = prefs.getString(KEY_RAW_PRIVATE, null)?.trim().orEmpty()
        if (raw.isEmpty()) return null
        return decodeHexToken(raw) ?: KeyDerivation.deriveKeyBytes(raw)
    }

    fun getRawPrivateKey(): String = prefs.getString(KEY_RAW_PRIVATE, "") ?: ""

    fun getDerivedKey64Hex(): String = prefs.getString(KEY_DERIVED_64HEX, "") ?: ""

    fun savePrivateKey(rawPrivateKey: String): DerivedKeyPair {
        val cleaned = rawPrivateKey.trim()
        val pair = if (cleaned.isEmpty()) {
            DerivedKeyPair("", KeyDerivation.APP_PUBLIC_KEY, "")
        } else if (decodeHexToken(cleaned) != null) {
            val lower = cleaned.lowercase()
            DerivedKeyPair(lower, KeyDerivation.APP_PUBLIC_KEY, lower)
        } else {
            KeyDerivation.deriveKeyPair(cleaned)
        }
        prefs.edit()
            .putString(KEY_RAW_PRIVATE, pair.rawPrivateKey)
            .putString(KEY_DERIVED_64HEX, pair.key64Hex)
            .apply()
        _bridgeConfig.value = readBridgeConfig()
        return pair
    }

    fun setMockMode(enabled: Boolean) {
        val _unused = enabled
        prefs.edit().putBoolean(KEY_MOCK_MODE, false).apply()
        _bridgeConfig.value = _bridgeConfig.value.copy(mockMode = false)
    }

    fun setThemeMode(mode: ThemeMode) {
        prefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
        _appPreferences.value = readAppPreferences()
    }

    fun setReducedMotion(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_REDUCED_MOTION, enabled).apply()
        _appPreferences.value = readAppPreferences()
    }

    private fun readBridgeConfig(): BridgeConfig {
        val key64 = prefs.getString(KEY_DERIVED_64HEX, "")?.trim().orEmpty()
        val hasValidKey = decodeHexToken(key64) != null
        val mockMode = false
        return BridgeConfig(
            host = DEFAULT_HOST,
            port = DEFAULT_PORT,
            hasToken = hasValidKey,
            tokenMaskedPreview = if (hasValidKey) "已配置" else "",
            mockMode = mockMode,
        )
    }

    private fun readAppPreferences(): AppPreferences {
        val modeName = prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.name) ?: ThemeMode.SYSTEM.name
        val mode = runCatching { ThemeMode.valueOf(modeName) }.getOrDefault(ThemeMode.SYSTEM)
        return AppPreferences(
            themeMode = mode,
            dynamicColor = false,
            reducedMotion = prefs.getBoolean(KEY_REDUCED_MOTION, false),
        )
    }

    companion object {
        private const val PREFS_FILE = "phaseroot_secure_store"
        private const val DEFAULT_HOST = "127.0.0.1"
        private const val DEFAULT_PORT = 18421

        private const val KEY_RAW_PRIVATE = "raw_private_key"
        private const val KEY_DERIVED_64HEX = "derived_key_64hex"
        private const val KEY_MOCK_MODE = "mock_mode"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_REDUCED_MOTION = "reduced_motion"

        fun decodeHexToken(hex: String): ByteArray? {
            val cleaned = hex.trim()
            if (cleaned.length != 64) return null
            val out = ByteArray(32)
            for (i in 0 until 32) {
                val hi = Character.digit(cleaned[i * 2], 16)
                val lo = Character.digit(cleaned[i * 2 + 1], 16)
                if (hi < 0 || lo < 0) return null
                out[i] = ((hi shl 4) or lo).toByte()
            }
            return out
        }

        private fun createEncryptedPrefs(context: Context): SharedPreferences {
            val masterKey = MasterKey.Builder(context)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build()
            return EncryptedSharedPreferences.create(
                context,
                PREFS_FILE,
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
            )
        }
    }
}
