// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.debug

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.phaseroot.manager.data.security.KeystoreCipher
import com.phaseroot.manager.data.security.PassphraseVault
import java.io.File

/**
 * Debug builds only: drives [PassphraseVault] via broadcast to turn "does Keystore wrapping work on device"
 * into automated verifiable evidence.
 *
 * Usage:
 * ```
 * adb shell am broadcast -a com.phaseroot.manager.DEBUG_VAULT --es op seal --es pass owner-pass
 * adb shell am broadcast -a com.phaseroot.manager.DEBUG_VAULT --es op open
 * adb shell am broadcast -a com.phaseroot.manager.DEBUG_VAULT --es op tamper
 * adb shell am broadcast -a com.phaseroot.manager.DEBUG_VAULT --es op clear
 * ```
 */
class DebugVaultReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val vault = PassphraseVault(File(context.filesDir, "vault.bin"), KeystoreCipher())
        when (intent.getStringExtra("op")) {
            "seal" -> {
                val pass = intent.getStringExtra("pass").orEmpty()
                Log.i(TAG, "seal ok=${vault.seal(pass)} has=${vault.hasSecret()}")
            }
            "open" -> {
                val opened = vault.open()
                // Report only length and hit/miss; never log the passphrase itself.
                Log.i(TAG, "open result=${if (opened == null) "null" else "len=${opened.length}"}")
            }
            "tamper" -> {
                val f = File(context.filesDir, "vault.bin")
                val raw = f.readBytes()
                if (raw.isNotEmpty()) {
                    raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 1).toByte()
                    f.writeBytes(raw)
                }
                val opened = vault.open()
                Log.i(TAG, "tamper open=${if (opened == null) "null" else "unexpected"}")
            }
            "clear" -> Log.i(TAG, "clear ok=${vault.clear()} has=${vault.hasSecret()}")
            else -> Log.i(TAG, "unknown op")
        }
    }

    companion object {
        private const val TAG = "PhaseRootVault"
    }
}
