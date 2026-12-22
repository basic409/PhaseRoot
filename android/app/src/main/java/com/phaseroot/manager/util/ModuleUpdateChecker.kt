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
    private val MIRROR_PREFIXES = listOf("https://gh-proxy.com/", "https://ghfast.top/")
    private const val PHASETEE_DEFAULT_UPDATE_JSON =
        "https://raw.githubusercontent.com/basic409/PhaseTEE/main/update.json"

    /**
     * Returns the effective update manifest URL for a module.
     * Uses the module's own `updateJson` when present; older PhaseTEE builds (v1.0.0 and earlier)
     * published before `updateJson` existed fall back to the official PhaseTEE manifest.
     */
    fun effectiveUpdateJson(module: L0Module): String? {
        val declared = module.updateJson?.trim()?.takeIf {
            it.startsWith("https://") || it.startsWith("http://")
        }
        if (declared != null) return declared
        if (module.id == "phasetee" && module.author.contains("basic409", ignoreCase = true)) {
            return PHASETEE_DEFAULT_UPDATE_JSON
        }
        return null
    }

    fun resolveUrl(url: String, useMirror: Boolean, mirrorPrefix: String = DEFAULT_MIRROR): String {
        if (!useMirror) return url
        val trimmed = mirrorPrefix.trim().let { if (it.isEmpty() || it.endsWith("/")) it else "$it/" }
        if (trimmed.isEmpty() || url.startsWith(trimmed)) return url
        if (!(url.startsWith("https://github.com/") || url.startsWith("https://raw.githubusercontent.com/"))) return url
        return trimmed + url
    }

    internal fun candidateUrls(url: String, useMirror: Boolean): List<String> {
        if (!(url.startsWith("https://github.com/") || url.startsWith("https://raw.githubusercontent.com/"))) {
            return listOf(url)
        }
        val mirrors = MIRROR_PREFIXES.map { resolveUrl(url, useMirror = true, mirrorPrefix = it) }
        return if (useMirror) {
            (mirrors + url).distinct()
        } else {
            (listOf(url) + mirrors).distinct()
        }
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
        val manifestUrl = effectiveUpdateJson(module) ?: return null
        val rawJson = fetchText(manifestUrl, useMirror) ?: return null
        val parsed = parseManifest(rawJson) ?: return null
        val notes = if (parsed.changelog.startsWith("https://") || parsed.changelog.startsWith("http://")) {
            fetchText(parsed.changelog, useMirror) ?: ""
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
        val candidates = candidateUrls(url, useMirror)
        for (target in candidates) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(target).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = true
                    connectTimeout = 4500
                    readTimeout = 4500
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
