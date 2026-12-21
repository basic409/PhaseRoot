// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Deterministic export filename builder for patched boot images, inspection reports, and key files.
 *
 * Always produces a `.img` suffix for patched boot images (never `.bin`), and appends a local
 * timestamp plus optional short SHA-256 fingerprint so multiple exports never collide or lose
 * their image extension across OEM DocumentsProviders.
 */
object BootExportNaming {

    fun buildPatchedBootExportName(
        sourceDisplayName: String?,
        artifactSha256: String?,
        nowMillis: Long = System.currentTimeMillis(),
    ): String {
        val stem = sanitizeStem(sourceDisplayName, defaultStem = "boot")
        val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(nowMillis))
        val sha6 = artifactSha256
            ?.trim()
            ?.lowercase(Locale.US)
            ?.filter { it in '0'..'9' || it in 'a'..'f' }
            ?.take(6)
            ?.takeIf { it.length == 6 }
            ?.let { "_$it" }
            ?: ""
        return "phaseroot_${stem}_${ts}${sha6}.img"
    }

    fun buildInspectionReportExportName(
        sourceDisplayName: String?,
        nowMillis: Long = System.currentTimeMillis(),
    ): String {
        val stem = sanitizeStem(sourceDisplayName, defaultStem = "boot")
        val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(nowMillis))
        return "phaseroot_inspect_${stem}_${ts}.json"
    }

    fun buildKeyFileExportName(
        nowMillis: Long = System.currentTimeMillis(),
    ): String {
        val ts = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(nowMillis))
        return "phaseroot_key_${ts}.bin"
    }

    private fun sanitizeStem(sourceDisplayName: String?, defaultStem: String): String {
        var raw = sourceDisplayName?.trim().orEmpty()
        raw = raw.substringBeforeLast('/').substringBeforeLast('\\')
        // Strip known image/binary extensions (case-insensitive) so `.bin` or `.img` never duplicates.
        val lower = raw.lowercase(Locale.US)
        for (ext in listOf(".img", ".bin", ".raw", ".lz4", ".gz")) {
            if (lower.endsWith(ext) && raw.length > ext.length) {
                raw = raw.dropLast(ext.length)
                break
            }
        }
        for (prefix in listOf("phaseroot_patched_", "phaseroot_")) {
            if (raw.lowercase(Locale.US).startsWith(prefix)) {
                raw = raw.drop(prefix.length)
            }
        }
        val cleaned = raw.replace(Regex("[^A-Za-z0-9._-]+"), "_").trim('_', '.')
        return cleaned.ifBlank { defaultStem }.take(40)
    }
}
