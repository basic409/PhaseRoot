// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption.ATOMIC_MOVE
import java.nio.file.StandardCopyOption.REPLACE_EXISTING
import java.security.MessageDigest

data class ModulePackagePreview(val metadata: ModuleZipPreview, val sha256: String)

data class SavedModulePackage(val sha256: String, val metadata: ModuleZipPreview?)

private val packageHash = Regex("[a-f0-9]{64}")

internal class ModulePackageLibrary(private val directory: File, private val cache: File) {
    fun preview(input: InputStream): ModulePackagePreview = withTemporaryZip(cache, input) { file ->
        ModulePackagePreview(inspectModuleZip(file), digest(file))
    }

    fun save(input: InputStream, expectedHash: String): SavedModulePackage {
        val target = packageFile(expectedHash)
        Files.createDirectories(directory.toPath())
        return withTemporaryZip(directory, input) { file ->
            require(digest(file) == expectedHash) { "ZIP 在预览后发生变化，请重新选择文件" }
            val metadata = inspectModuleZip(file)
            if (!target.isFile || digest(target) != expectedHash) {
                Files.move(file.toPath(), target.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
            }
            SavedModulePackage(expectedHash, metadata)
        }
    }

    suspend fun <T> withInstallDirectory(
        sha256: String,
        install: suspend (File, ModuleZipPreview) -> T,
    ): T {
        val staging = Files.createTempDirectory(cache.toPath(), "module-install-").toFile()
        try {
            // Use a private snapshot so the digest and extraction refer to the same bytes.
            val snapshot = File(staging, "package.zip")
            packageFile(sha256).inputStream().use { copyModuleZip(it, snapshot) }
            require(digest(snapshot) == sha256) { "已保存的 ZIP 校验失败，请重新选择文件" }
            val source = Files.createDirectory(staging.toPath().resolve("source"))
            val metadata = extractModuleZip(snapshot, source)
            return install(source.toFile(), metadata)
        } finally {
            staging.deleteRecursively()
        }
    }

    fun list(): List<SavedModulePackage> {
        if (!directory.exists()) return emptyList()
        return Files.newDirectoryStream(directory.toPath(), "*.zip").use { entries ->
            entries.mapNotNull { path ->
                val file = path.toFile()
                val sha256 = file.nameWithoutExtension
                if (!packageHash.matches(sha256) || !file.isFile) return@mapNotNull null
                val metadata = try {
                    if (digest(file) == sha256) inspectModuleZip(file) else null
                } catch (_: IllegalArgumentException) {
                    null
                } catch (_: java.io.IOException) {
                    null
                }
                SavedModulePackage(sha256, metadata)
            }.sortedWith(compareBy({ it.metadata?.name ?: "" }, { it.sha256 }))
        }
    }

    fun remove(sha256: String) {
        Files.deleteIfExists(packageFile(sha256).toPath())
    }

    private fun packageFile(sha256: String): File {
        require(packageHash.matches(sha256)) { "模块包摘要无效" }
        return File(directory, "$sha256.zip")
    }

    private inline fun <T> withTemporaryZip(parent: File, input: InputStream, action: (File) -> T): T {
        val file = File.createTempFile("module-", ".tmp", parent)
        return try {
            copyModuleZip(input, file)
            action(file)
        } finally {
            file.delete()
        }
    }

    private fun digest(file: File): String {
        val hash = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(8192)
            while (true) {
                val size = input.read(buffer)
                if (size < 0) break
                hash.update(buffer, 0, size)
            }
        }
        return hash.digest().joinToString("") { "%02x".format(it) }
    }
}
