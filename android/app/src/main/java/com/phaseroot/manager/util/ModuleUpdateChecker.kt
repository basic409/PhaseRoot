// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import com.phaseroot.manager.data.model.L0Module
import java.net.HttpURLConnection
import java.net.URL

data class ModuleUpdateInfo(
    val moduleId: String,
    val moduleName: String,
    val currentVersion: String,
    val latestVersion: String,
    val latestVersionCode: Long?,
    val zipUrl: String,
    val changelog: String,
    val hasUpdate: Boolean,
)

data class ParsedModuleUpdateManifest(
    val version: String,
    val versionCode: Long?,
    val zipUrl: String,
    val changelog: String,
)

/**
 * Zero-dependency upstream update checker for PhaseRoot modules that optionally declare
 * `updateJson` in `module.prop`.
 */
object ModuleUpdateChecker {
    private const val DEFAULT_MIRROR = "https://gh-proxy.com/"

    fun resolveUrl(url: String, useMirror: Boolean, mirrorPrefix: String = DEFAULT_MIRROR): String {
        if (!useMirror) return url
        val trimmed = mirrorPrefix.trim().let { if (it.isEmpty() || it.endsWith("/")) it else "$it/" }
        if (trimmed.isEmpty() || url.startsWith(trimmed)) return url
        if (!(url.startsWith("https://github.com/") || url.startsWith("https://raw.githubusercontent.com/"))) return url
        return trimmed + url
    }

    fun parseManifest(rawJson: String): ParsedModuleUpdateManifest? {
        val obj = runCatching { MiniJson.parse(rawJson) }.getOrNull() as? Map<*, *> ?: return null
        val version = (obj["version"] as? String)?.trim().orEmpty()
        val zipUrl = (obj["zipUrl"] as? String)?.trim().orEmpty()
        if (version.isEmpty() || zipUrl.isEmpty()) return null
        val versionCode = (obj["versionCode"] as? Number)?.toLong()
        val changelog = (obj["changelog"] as? String)?.trim().orEmpty()
        return ParsedModuleUpdateManifest(
            version = version,
            versionCode = versionCode,
            zipUrl = zipUrl,
            changelog = changelog,
        )
    }

    fun hasUpdate(
        currentVersion: String,
        currentVersionCode: Long?,
        latestVersion: String,
        latestVersionCode: Long?,
    ): Boolean {
        if (currentVersionCode != null && latestVersionCode != null) {
            return latestVersionCode > currentVersionCode
        }
        return GitHubUpdateChecker.compareVersions(latestVersion, currentVersion) > 0
    }

    fun checkModuleUpdate(
        module: L0Module,
        useMirror: Boolean = false,
    ): ModuleUpdateInfo? {
        val manifestUrl = module.updateJson?.trim()?.takeIf { it.startsWith("https://") || it.startsWith("http://") }
            ?: return null
        val rawJson = fetchText(manifestUrl, useMirror) ?: return null
        val parsed = parseManifest(rawJson) ?: return null
        val notes = if (parsed.changelog.startsWith("https://") || parsed.changelog.startsWith("http://")) {
            fetchText(parsed.changelog, useMirror) ?: parsed.changelog
        } else {
            parsed.changelog
        }
        val update = hasUpdate(module.version, module.versionCode, parsed.version, parsed.versionCode)
        return ModuleUpdateInfo(
            moduleId = module.id,
            moduleName = module.name,
            currentVersion = module.version,
            latestVersion = parsed.version,
            latestVersionCode = parsed.versionCode,
            zipUrl = parsed.zipUrl,
            changelog = notes,
            hasUpdate = update,
        )
    }

    private fun fetchText(url: String, useMirror: Boolean): String? {
        val directUrl = resolveUrl(url, useMirror = false)
        val mirrorUrl = resolveUrl(url, useMirror = true)
        val candidates = if (useMirror && mirrorUrl != directUrl) listOf(mirrorUrl, directUrl) else listOf(directUrl)
        for (target in candidates) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(target).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = true
                    connectTimeout = 6000
                    readTimeout = 6000
                    setRequestProperty("User-Agent", "PhaseRootManager/${com.phaseroot.manager.BuildConfig.VERSION_NAME}")
                }
                if (conn.responseCode in 200..299) {
                    return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
                }
            } catch (_: Throwable) {
                // Try next candidate
            } finally {
                conn?.disconnect()
            }
        }
        return null
    }
}
