// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.security

import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** JVM-side test double: simulates Keystore with a fixed AES key to verify file format and fail-closed behavior. */
private class FakeCipher : VaultCipher {
    private val key = SecretKeySpec(ByteArray(32) { (it * 7 + 3).toByte() }, "AES")
    override fun encrypt(plain: ByteArray): ByteArray {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        return byteArrayOf(iv.size.toByte()) + iv + c.doFinal(plain)
    }

    override fun decrypt(blob: ByteArray): ByteArray {
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ct = blob.copyOfRange(1 + ivLen, blob.size)
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return c.doFinal(ct)
    }
}

class PassphraseVaultTest {
    private fun tempFile(): File =
        File.createTempFile("vault", ".bin").also { it.delete() }

    @Test
    fun sealed_file_is_owner_only() {
        org.junit.Assume.assumeTrue(
            "POSIX file attributes are not available on this host",
            java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix"),
        )
        val f = tempFile()
        val vault = PassphraseVault(f, FakeCipher())
        assertTrue(vault.seal("x"))
        val perms = java.nio.file.Files.getPosixFilePermissions(f.toPath())
        assertTrue(perms.contains(java.nio.file.attribute.PosixFilePermission.OWNER_READ))
        assertFalse(perms.contains(java.nio.file.attribute.PosixFilePermission.GROUP_READ))
        assertFalse(perms.contains(java.nio.file.attribute.PosixFilePermission.OTHERS_READ))
        assertFalse(perms.contains(java.nio.file.attribute.PosixFilePermission.OTHERS_WRITE))
    }

    @Test
    fun seal_then_open_roundtrip() {
        val f = tempFile()
        val vault = PassphraseVault(f, FakeCipher())
        assertTrue(vault.seal("correct horse"))
        assertEquals("correct horse", vault.open())
        assertTrue(vault.hasSecret())
        f.delete()
    }

    @Test
    fun tampered_blob_fails_closed() {
        val f = tempFile()
        val vault = PassphraseVault(f, FakeCipher())
        assertTrue(vault.seal("secret"))
        val raw = f.readBytes()
        raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 1).toByte()
        f.writeBytes(raw)
        assertNull(vault.open())
        f.delete()
    }

    @Test
    fun missing_or_bad_magic_returns_null() {
        val f = tempFile()
        val vault = PassphraseVault(f, FakeCipher())
        assertNull(vault.open())
        f.writeBytes(byteArrayOf(1, 2, 3, 4, 5))
        assertNull(vault.open())
        f.delete()
    }

    @Test
    fun clear_removes_secret() {
        val f = tempFile()
        val vault = PassphraseVault(f, FakeCipher())
        assertTrue(vault.seal("x"))
        assertTrue(vault.clear())
        assertFalse(vault.hasSecret())
        assertNull(vault.open())
    }
}
