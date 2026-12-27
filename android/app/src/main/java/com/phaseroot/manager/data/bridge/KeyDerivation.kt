// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

data class DerivedKeyPair(
    val rawPrivateKey: String,
    val appPublicKey: String,
    val key64Hex: String,
) {
    override fun toString(): String = "DerivedKeyPair([REDACTED])"
}

/**
 * PhaseRoot Public/Private Key File Derivation Algorithm (PhaseRoot-PK-v1).
 *
 * Flow:
 * 1. User defines (or randomly generates) an arbitrary Private Key.
 * 2. Combined with the built-in App Public Key (`APP_PUBLIC_KEY`), this algorithm
 *    deterministically derives a 32-byte (64-hex) keyfile secret:
 *      - salt      = SHA-256("PhaseRoot:PK:v1:" || APP_PUBLIC_KEY)
 *      - key_bytes = PBKDF2-HMAC-SHA256(rawPrivateKey.trim(), salt, 100_000, 32 bytes)
 *      - key64Hex  = lowercase 64-char hex(key_bytes)
 * 3. During boot.img patching, the generated 64-hex keyfile is embedded/bound.
 * 4. To connect later, the user only inputs their Private Key — the client re-derives
 *    the exact 64-hex key using the built-in App Public Key, with zero manual 64-hex handling.
 *
 * See android/KEY_DERIVATION_SPEC.md for full backend Rust adaptation spec.
 */
object KeyDerivation {
    const val ALGO_VERSION = "PhaseRoot-PK-v1"
    const val APP_PUBLIC_KEY = "PR-PUB-V1-8F3C9A2E71B40D56E2A91C47F0B83D65"
    private const val SALT_DOMAIN = "PhaseRoot:PK:v1:"
    const val ITERATIONS = 100_000
    const val KEY_LENGTH_BITS = 256

    private const val PASSPHRASE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    private const val GENERATED_KEY_LENGTH = 24
    private val secureRandom = SecureRandom()

    /**
     * Generates the single UI key format used by both kernel connection and boot flashing:
     * 24 characters from an unambiguous uppercase alphabet, with no separators.
     */
    fun generateReadablePrivateKey(): String = buildString(GENERATED_KEY_LENGTH) {
        repeat(GENERATED_KEY_LENGTH) {
            append(PASSPHRASE_ALPHABET[secureRandom.nextInt(PASSPHRASE_ALPHABET.length)])
        }
    }

    /** Trims user input while preserving legacy manually-entered keys for compatibility. */
    fun normalizePrivateKey(rawPrivateKey: String): String = rawPrivateKey.trim()

    fun deriveSaltBytes(publicKey: String = APP_PUBLIC_KEY): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(SALT_DOMAIN.toByteArray(Charsets.UTF_8))
        md.update(publicKey.toByteArray(Charsets.UTF_8))
        return md.digest()
    }

    fun deriveKeyBytes(
        rawPrivateKey: String,
        publicKey: String = APP_PUBLIC_KEY,
    ): ByteArray {
        val normalized = normalizePrivateKey(rawPrivateKey)
        require(normalized.isNotEmpty()) { "私钥不能为空" }
        val salt = deriveSaltBytes(publicKey)
        val spec = PBEKeySpec(
            normalized.toCharArray(),
            salt,
            ITERATIONS,
            KEY_LENGTH_BITS,
        )
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun deriveKeyPair(
        rawPrivateKey: String,
        publicKey: String = APP_PUBLIC_KEY,
    ): DerivedKeyPair {
        val normalized = normalizePrivateKey(rawPrivateKey)
        val keyBytes = deriveKeyBytes(normalized, publicKey)
        return DerivedKeyPair(
            rawPrivateKey = normalized,
            appPublicKey = publicKey,
            key64Hex = keyBytes.joinToString("") { "%02x".format(it) },
        )
    }

    /**
     * Writes the derived 64-hex keyfile (`phaseroot_key.bin`) for boot.img patching and export.
     * Uses a random temp file created owner-only before writing, then atomically replaces the target.
     */
    fun writeKeyFile(targetDir: File, pair: DerivedKeyPair): File {
        targetDir.mkdirs()
        val out = File(targetDir, "phaseroot_key.bin")
        val suffix = ByteArray(8).also { secureRandom.nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        val tmp = File(targetDir, ".phaseroot_key.${suffix}.tmp")
        try {
            tmp.delete()
            if (!tmp.createNewFile()) {
                throw java.io.IOException("cannot create temp key file")
            }
            tmp.setReadable(false, false)
            tmp.setWritable(false, false)
            tmp.setReadable(true, true)
            tmp.setWritable(true, true)
            tmp.writeText("${pair.key64Hex}\n", Charsets.UTF_8)
            try {
                java.nio.file.Files.move(
                    tmp.toPath(),
                    out.toPath(),
                    java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
                java.nio.file.Files.move(
                    tmp.toPath(),
                    out.toPath(),
                    java.nio.file.StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } finally {
            if (tmp.exists()) tmp.delete()
        }
        return out
    }
}
