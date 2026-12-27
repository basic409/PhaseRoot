// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.security

import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties

/**
 * Encrypts the Manager's local passphrase copy with an Android Keystore key.
 *
 * This vault stores ciphertext and does not export its encryption key.
 * Its key is not configured for per-use authentication, so opening the vault
 * does not establish owner presence or approval of a particular operation.
 * This interface covers only the Manager's local copy, not any daemon-side
 * storage or temporary files used elsewhere in the startup flow.
 */
interface VaultCipher {
    fun encrypt(plain: ByteArray): ByteArray
    fun decrypt(blob: ByteArray): ByteArray
}

/** Android Keystore AES-256-GCM cipher. The IV is stored with the ciphertext. */
class KeystoreCipher(private val alias: String = "phaseroot.vault") : VaultCipher {
    private fun key(): SecretKey {
        val ks = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(alias, null) as? java.security.KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                // Permit noninteractive recovery; this is not an approval check.
                .setUserAuthenticationRequired(false)
                .build(),
        )
        return gen.generateKey()
    }

    override fun encrypt(plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key())
        val iv = cipher.iv
        val ct = cipher.doFinal(plain)
        return byteArrayOf(iv.size.toByte()) + iv + ct
    }

    override fun decrypt(blob: ByteArray): ByteArray {
        require(blob.isNotEmpty()) { "empty blob" }
        val ivLen = blob[0].toInt() and 0xFF
        require(blob.size > 1 + ivLen) { "truncated blob" }
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
        return cipher.doFinal(ct)
    }
}

/** Stores a versioned header and encrypted payload. Invalid input cannot be opened. */
class PassphraseVault(
    private val file: File,
    private val cipher: VaultCipher,
) {
    fun seal(passphrase: String): Boolean = runCatching {
        file.parentFile?.mkdirs()
        val plain = passphrase.toByteArray(Charsets.UTF_8)
        val body = try {
            MAGIC + cipher.encrypt(plain)
        } finally {
            // Do not leave the passphrase sitting in the heap longer than necessary.
            plain.fill(0)
        }
        val suffix = ByteArray(8).also { RANDOM.nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        val tmp = File(file.parentFile, ".${file.name}.${suffix}.tmp")
        try {
            tmp.delete()
            if (!tmp.createNewFile()) {
                throw java.io.IOException("cannot create temp vault file")
            }
            // The payload is encrypted, but a vault file has no reason to be group/world readable;
            // restrict before writing so there is no window with loose permissions.
            tmp.setReadable(false, false)
            tmp.setWritable(false, false)
            tmp.setReadable(true, true)
            tmp.setWritable(true, true)
            tmp.writeBytes(body)
            java.nio.file.Files.move(
                tmp.toPath(),
                file.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
        } finally {
            if (tmp.exists()) tmp.delete()
        }
        true
    }.getOrDefault(false)

    fun open(): String? = runCatching {
        if (!file.exists()) return@runCatching null
        val raw = file.readBytes()
        if (raw.size <= MAGIC.size) return@runCatching null
        if (!raw.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) return@runCatching null
        val plain = cipher.decrypt(raw.copyOfRange(MAGIC.size, raw.size))
        try {
            String(plain, Charsets.UTF_8)
        } finally {
            plain.fill(0)
        }
    }.getOrNull()

    fun hasSecret(): Boolean = file.exists() && file.length() > MAGIC.size

    fun clear(): Boolean = runCatching { file.delete() || !file.exists() }.getOrDefault(false)

    companion object {
        val MAGIC = byteArrayOf('P'.code.toByte(), 'R'.code.toByte(), 'V'.code.toByte(), 1)
        private val RANDOM = SecureRandom()
    }
}
