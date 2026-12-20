// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ModuleZipInstallTest {
    @get:Rule
    val folders = TemporaryFolder()

    private fun sample(vararg entries: Pair<String, String>): ByteArray = ByteArrayOutputStream().use { out ->
        ZipOutputStream(out).use { zip ->
            for ((name, contents) in entries) {
                zip.putNextEntry(ZipEntry(name))
                zip.write(contents.toByteArray())
                zip.closeEntry()
            }
        }
        out.toByteArray()
    }

    @Test
    fun passesVerifiedTreeToInstallerAndRemovesStaging() = runBlocking {
        val cache = folders.newFolder("cache")
        val library = ModulePackageLibrary(folders.newFolder("packages"), cache)
        val archive = sample(
            "module.prop" to "id=effect-demo\nname=Demo\nversion=1\n",
            "run.sh" to "cat input/message.txt > result.txt\n",
            "input/message.txt" to "module output\n",
        )
        val preview = archive.inputStream().use(library::preview)
        archive.inputStream().use { library.save(it, preview.sha256) }
        val result = library.withInstallDirectory(preview.sha256) { source, metadata ->
            assertEquals(preview.metadata, metadata)
            assertEquals("module output\n", File(source, "input/message.txt").readText())
            assertTrue(File(source, "run.sh").isFile)
            metadata.id
        }
        assertEquals("effect-demo", result)
        assertTrue(cache.listFiles().orEmpty().isEmpty())
    }

    @Test
    fun damagedSavedPackageNeverReachesInstaller() = runBlocking {
        val cache = folders.newFolder("cache")
        val packages = folders.newFolder("packages")
        val library = ModulePackageLibrary(packages, cache)
        val archive = sample("module.prop" to "id=demo\nname=Demo\nversion=1\n")
        val preview = archive.inputStream().use(library::preview)
        archive.inputStream().use { library.save(it, preview.sha256) }
        File(packages, "${preview.sha256}.zip").writeText("damaged")
        try {
            library.withInstallDirectory(preview.sha256) { _, _ -> fail("installer was called") }
            fail("damaged archive was accepted")
        } catch (_: IllegalArgumentException) {
            assertTrue(cache.listFiles().orEmpty().isEmpty())
        }
    }

    @Test
    fun rejectedPathCannotEscapeExtractionRoot() {
        val archive = sample("../escape" to "invalid", "module.prop" to "id=demo\nname=Demo\nversion=1\n")
        val zip = folders.newFile("package.zip").apply { writeBytes(archive) }
        val staging = folders.newFolder("staging")
        try {
            extractModuleZip(zip, staging.toPath())
            fail("traversal path was accepted")
        } catch (_: IllegalArgumentException) {
            assertFalse(File(folders.root, "escape").exists())
        }
    }
}
