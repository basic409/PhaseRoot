// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import android.content.Context
import android.content.SharedPreferences
import android.util.Log
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.phaseroot.manager.data.model.AppPreferences
import com.phaseroot.manager.data.model.BridgeConfig
import com.phaseroot.manager.data.model.ThemeMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.security.KeyStore

/**
 * Stores user private key and derived 64-hex keyfile secret in Android Keystore-backed
 * EncryptedSharedPreferences.
 *
 * Self-heals when Android Keystore / EncryptedSharedPreferences cannot decrypt the existing store
 * (for example after migrating from KernelSU/Magisk or KeyMint/TrickyStore modules invalidate the
 * KeyStore master key), avoiding a crash loop on first launch until the app is uninstalled.
 */
class TokenStore(context: Context) {

    private val appContext: Context = context.applicationContext
    private val keystoreFallback = java.util.concurrent.atomic.AtomicBoolean(false)
    private val prefs: SharedPreferences = createEncryptedPrefs(appContext, keystoreFallback)
    private val uiPrefs: SharedPreferences =
        appContext.getSharedPreferences(UI_PREFS_FILE, Context.MODE_PRIVATE)
            .also { migrateUiPrefsIfNeeded(it) }

    /** True when Android Keystore was unusable and secret storage degraded to volatile memory. */
    val keystoreDegraded: Boolean
        get() = keystoreFallback.get()

    private val _bridgeConfig = MutableStateFlow(readBridgeConfig())
    val bridgeConfig: StateFlow<BridgeConfig> = _bridgeConfig.asStateFlow()

    private val _appPreferences = MutableStateFlow(readAppPreferences())
    val appPreferences: StateFlow<AppPreferences> = _appPreferences.asStateFlow()

    fun getTokenBytes(): ByteArray? {
        val hex64 = runCatching { prefs.getString(KEY_DERIVED_64HEX, null)?.trim() }.getOrNull()
        if (!hex64.isNullOrEmpty()) {
            decodeHexToken(hex64)?.let { return it }
        }
        val raw = runCatching { prefs.getString(KEY_RAW_PRIVATE, null)?.trim().orEmpty() }.getOrDefault("")
        if (raw.isEmpty()) return null
        return decodeHexToken(raw) ?: KeyDerivation.deriveKeyBytes(raw)
    }

    fun getRawPrivateKey(): String =
        runCatching { prefs.getString(KEY_RAW_PRIVATE, "") ?: "" }.getOrDefault("")

    fun getDerivedKey64Hex(): String =
        runCatching { prefs.getString(KEY_DERIVED_64HEX, "") ?: "" }.getOrDefault("")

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

    fun clearPrivateKey() {
        runCatching {
            prefs.edit()
                .remove(KEY_RAW_PRIVATE)
                .remove(KEY_DERIVED_64HEX)
                .apply()
        }
        _bridgeConfig.value = readBridgeConfig()
    }

    fun setThemeMode(mode: ThemeMode) {
        uiPrefs.edit().putString(KEY_THEME_MODE, mode.name).apply()
        _appPreferences.value = readAppPreferences()
    }

    fun setReducedMotion(enabled: Boolean) {
        uiPrefs.edit().putBoolean(KEY_REDUCED_MOTION, enabled).apply()
        _appPreferences.value = readAppPreferences()
    }

    fun setGithubMirrorEnabled(enabled: Boolean) {
        uiPrefs.edit().putBoolean(KEY_GITHUB_MIRROR, enabled).apply()
        _appPreferences.value = readAppPreferences()
    }

    private fun migrateUiPrefsIfNeeded(target: SharedPreferences) {
        runCatching {
            val legacyTheme = prefs.getString(KEY_THEME_MODE, null)
            val legacyReduced = if (prefs.contains(KEY_REDUCED_MOTION)) prefs.getBoolean(KEY_REDUCED_MOTION, false) else null
            val legacyMirror = if (prefs.contains(KEY_GITHUB_MIRROR)) prefs.getBoolean(KEY_GITHUB_MIRROR, false) else null
            if (legacyTheme == null && legacyReduced == null && legacyMirror == null) return
            val editor = target.edit()
            if (!target.contains(KEY_THEME_MODE) && legacyTheme != null) editor.putString(KEY_THEME_MODE, legacyTheme)
            if (!target.contains(KEY_REDUCED_MOTION) && legacyReduced != null) editor.putBoolean(KEY_REDUCED_MOTION, legacyReduced)
            if (!target.contains(KEY_GITHUB_MIRROR) && legacyMirror != null) editor.putBoolean(KEY_GITHUB_MIRROR, legacyMirror)
            editor.apply()
            prefs.edit()
                .remove(KEY_THEME_MODE)
                .remove(KEY_REDUCED_MOTION)
                .remove(KEY_GITHUB_MIRROR)
                .apply()
        }
    }

    private fun readBridgeConfig(): BridgeConfig {
        val key64 = runCatching { prefs.getString(KEY_DERIVED_64HEX, "")?.trim().orEmpty() }.getOrDefault("")
        val hasValidKey = decodeHexToken(key64) != null
        return BridgeConfig(
            host = DEFAULT_HOST,
            port = DEFAULT_PORT,
            hasToken = hasValidKey,
            tokenMaskedPreview = if (hasValidKey) "已配置" else "",
        )
    }

    private fun readAppPreferences(): AppPreferences {
        val modeName = runCatching { uiPrefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.name) }
            .getOrNull() ?: ThemeMode.SYSTEM.name
        val mode = runCatching { ThemeMode.valueOf(modeName) }.getOrDefault(ThemeMode.SYSTEM)
        return AppPreferences(
            themeMode = mode,
            dynamicColor = false,
            reducedMotion = runCatching { uiPrefs.getBoolean(KEY_REDUCED_MOTION, false) }.getOrDefault(false),
            githubMirrorEnabled = runCatching { uiPrefs.getBoolean(KEY_GITHUB_MIRROR, false) }.getOrDefault(false),
        )
    }

    companion object {
        private const val TAG = "PhaseRootTokenStore"
        private const val PREFS_FILE = "phaseroot_secure_store"
        private const val UI_PREFS_FILE = "app_ui_prefs"
        private const val LEGACY_FALLBACK_PREFS_FILE = "phaseroot_plain_fallback"
        private const val DEFAULT_HOST = "127.0.0.1"
        private const val DEFAULT_PORT = 18421

        private const val KEY_RAW_PRIVATE = "raw_private_key"
        private const val KEY_DERIVED_64HEX = "derived_key_64hex"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_REDUCED_MOTION = "reduced_motion"
        private const val KEY_GITHUB_MIRROR = "github_mirror_enabled"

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

        private fun createEncryptedPrefs(
            context: Context,
            degradedFlag: java.util.concurrent.atomic.AtomicBoolean,
        ): SharedPreferences {
            purgeFallbackPrefs(context)
            return createPrefsWithRecovery(
                primary = { createEncryptedPrefsOnce(context) },
                resetCorruptStore = {
                    runCatching { context.deleteSharedPreferences(PREFS_FILE) }
                    runCatching {
                        val xml = File(File(context.applicationInfo.dataDir, "shared_prefs"), "$PREFS_FILE.xml")
                        if (xml.exists()) xml.delete()
                    }
                    runCatching {
                        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                        if (ks.containsAlias(MasterKey.DEFAULT_MASTER_KEY_ALIAS)) {
                            ks.deleteEntry(MasterKey.DEFAULT_MASTER_KEY_ALIAS)
                        }
                    }
                },
                fallback = { VolatileSharedPreferences() },
                onPrimarySuccess = { purgeFallbackPrefs(context) },
                onFallback = { degradedFlag.set(true) },
            )
        }

        private fun purgeFallbackPrefs(context: Context) {
            runCatching { context.deleteSharedPreferences(LEGACY_FALLBACK_PREFS_FILE) }
            runCatching {
                val xml = File(File(context.applicationInfo.dataDir, "shared_prefs"), "$LEGACY_FALLBACK_PREFS_FILE.xml")
                if (xml.exists()) xml.delete()
            }
        }

        private fun createEncryptedPrefsOnce(context: Context): SharedPreferences {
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

        /**
         * Opens encrypted prefs with one reset+retry on corruption/KeyStore failure, then falls back
         * to an in-memory volatile store (never written to disk) so startup never crashes and secrets
         * are never persisted in plaintext.
         */
        internal fun createPrefsWithRecovery(
            primary: () -> SharedPreferences,
            resetCorruptStore: () -> Unit,
            fallback: () -> SharedPreferences,
            onPrimarySuccess: () -> Unit = {},
            onFallback: () -> Unit = {},
        ): SharedPreferences {
            return try {
                primary().also { runCatching { onPrimarySuccess() } }
            } catch (first: Throwable) {
                runCatching { Log.w(TAG, "EncryptedSharedPreferences open failed, resetting corrupt store: ${first.message}") }
                runCatching { resetCorruptStore() }
                    .onFailure { err -> runCatching { Log.w(TAG, "resetCorruptStore failed: ${err.message}") } }
                try {
                    primary().also { runCatching { onPrimarySuccess() } }
                } catch (second: Throwable) {
                    runCatching { Log.w(TAG, "EncryptedSharedPreferences retry failed, using volatile in-memory store: ${second.message}") }
                    runCatching { onFallback() }
                    fallback()
                }
            }
        }
    }
}

/**
 * Non-persistent, in-memory [SharedPreferences] used only when Android Keystore is unusable.
 * Secrets placed here never touch disk and disappear when the process exits.
 */
internal class VolatileSharedPreferences : SharedPreferences {
    private val values = java.util.concurrent.ConcurrentHashMap<String, Any?>()
    private val removeSentinel = Any()

    override fun getAll(): MutableMap<String, *> = HashMap(values)

    override fun getString(key: String?, defValue: String?): String? =
        if (key == null) defValue else (values[key] as? String ?: defValue)

    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
        if (key == null) defValues else (values[key] as? Set<String>)?.toMutableSet() ?: defValues

    override fun getInt(key: String?, defValue: Int): Int =
        if (key == null) defValue else (values[key] as? Int ?: defValue)

    override fun getLong(key: String?, defValue: Long): Long =
        if (key == null) defValue else (values[key] as? Long ?: defValue)

    override fun getFloat(key: String?, defValue: Float): Float =
        if (key == null) defValue else (values[key] as? Float ?: defValue)

    override fun getBoolean(key: String?, defValue: Boolean): Boolean =
        if (key == null) defValue else (values[key] as? Boolean ?: defValue)

    override fun contains(key: String?): Boolean = key != null && values.containsKey(key)

    override fun edit(): SharedPreferences.Editor = VolatileEditor()

    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

    private inner class VolatileEditor : SharedPreferences.Editor {
        private val pending = LinkedHashMap<String, Any?>()
        private var clear = false

        override fun putString(key: String?, value: String?): SharedPreferences.Editor = applyPut(key, value)
        override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor =
            applyPut(key, values?.toSet())
        override fun putInt(key: String?, value: Int): SharedPreferences.Editor = applyPut(key, value)
        override fun putLong(key: String?, value: Long): SharedPreferences.Editor = applyPut(key, value)
        override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = applyPut(key, value)
        override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = applyPut(key, value)
        override fun remove(key: String?): SharedPreferences.Editor {
            if (key != null) pending[key] = removeSentinel
            return this
        }
        override fun clear(): SharedPreferences.Editor {
            clear = true
            pending.clear()
            return this
        }
        override fun commit(): Boolean {
            if (clear) values.clear()
            for ((k, v) in pending) {
                if (v === removeSentinel) values.remove(k) else values[k] = v
            }
            return true
        }
        override fun apply() {
            commit()
        }

        private fun applyPut(key: String?, value: Any?): SharedPreferences.Editor {
            if (key != null && value != null) pending[key] = value
            return this
        }
    }
}
