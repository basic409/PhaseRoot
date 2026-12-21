// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import com.phaseroot.manager.BuildConfig
import java.net.HttpURLConnection
import java.net.URL

data class AppUpdateInfo(
    val tagName: String,
    val versionName: String,
    val title: String,
    val isPrerelease: Boolean,
    val releaseNotes: String,
    val htmlUrl: String,
    val apkDownloadUrl: String?,
    val apkSizeBytes: Long,
    val hasUpdate: Boolean,
)

sealed class UpdateCheckResult {
    data class Success(val info: AppUpdateInfo) : UpdateCheckResult()
    data class Error(val message: String) : UpdateCheckResult()
}

/**
 * Zero-dependency GitHub Releases update checker for `basic409/PhaseRoot`.
 */
object GitHubUpdateChecker {
    private const val RELEASES_API_URL = "https://api.github.com/repos/basic409/PhaseRoot/releases?per_page=10"

    fun checkLatestRelease(currentVersion: String = BuildConfig.VERSION_NAME): UpdateCheckResult {
        var conn: HttpURLConnection? = null
        return try {
            conn = (URL(RELEASES_API_URL).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 6000
                readTimeout = 6000
                setRequestProperty("Accept", "application/vnd.github+json")
                setRequestProperty("User-Agent", "PhaseRootManager/$currentVersion")
            }
            val code = conn.responseCode
            if (code !in 200..299) {
                return UpdateCheckResult.Error("GitHub API 返回 HTTP $code")
            }
            val body = conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            val info = parseReleasesJson(body, currentVersion)
            if (info != null) {
                UpdateCheckResult.Success(info)
            } else {
                UpdateCheckResult.Error("未找到可用的发布版本")
            }
        } catch (t: Throwable) {
            UpdateCheckResult.Error(t.message ?: "检查更新失败")
        } finally {
            conn?.disconnect()
        }
    }

    internal fun parseReleasesJson(rawJson: String, currentVersion: String): AppUpdateInfo? {
        val root = runCatching { MiniJson.parse(rawJson) }.getOrNull() as? List<*> ?: return null
        data class Candidate(
            val tag: String,
            val versionName: String,
            val title: String,
            val prerelease: Boolean,
            val notes: String,
            val htmlUrl: String,
            val apkUrl: String?,
            val apkSize: Long,
        )
        val candidates = mutableListOf<Candidate>()
        for (item in root) {
            val obj = item as? Map<*, *> ?: continue
            if (obj["draft"] == true) continue
            val tag = (obj["tag_name"] as? String)?.trim().orEmpty()
            if (tag.isEmpty()) continue
            val versionName = tag.removePrefix("v").removePrefix("V")
            val title = (obj["name"] as? String)?.trim().orEmpty().ifEmpty { tag }
            val notes = (obj["body"] as? String)?.trim().orEmpty()
            val htmlUrl = (obj["html_url"] as? String)?.trim().orEmpty()
                .ifEmpty { "https://github.com/basic409/PhaseRoot/releases/tag/$tag" }
            var apkUrl: String? = null
            var apkSize = 0L
            val assets = obj["assets"] as? List<*>
            if (assets != null) {
                for (a in assets) {
                    val asset = a as? Map<*, *> ?: continue
                    val name = asset["name"] as? String ?: continue
                    if (name.endsWith(".apk", ignoreCase = true)) {
                        apkUrl = (asset["browser_download_url"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
                        apkSize = (asset["size"] as? Number)?.toLong() ?: 0L
                        break
                    }
                }
            }
            candidates += Candidate(
                tag = tag,
                versionName = versionName,
                title = title,
                prerelease = obj["prerelease"] == true,
                notes = notes,
                htmlUrl = htmlUrl,
                apkUrl = apkUrl,
                apkSize = apkSize,
            )
        }
        val best = candidates.maxWithOrNull { a, b -> compareVersions(a.versionName, b.versionName) } ?: return null
        val hasUpdate = compareVersions(best.versionName, currentVersion.removePrefix("v")) > 0
        return AppUpdateInfo(
            tagName = best.tag,
            versionName = best.versionName,
            title = best.title,
            isPrerelease = best.prerelease,
            releaseNotes = best.notes,
            htmlUrl = best.htmlUrl,
            apkDownloadUrl = best.apkUrl,
            apkSizeBytes = best.apkSize,
            hasUpdate = hasUpdate,
        )
    }

    internal fun compareVersions(a: String, b: String): Int {
        val pa = parseVersion(a)
        val pb = parseVersion(b)
        if (pa.major != pb.major) return pa.major.compareTo(pb.major)
        if (pa.minor != pb.minor) return pa.minor.compareTo(pb.minor)
        if (pa.patch != pb.patch) return pa.patch.compareTo(pb.patch)
        // Stable release (stage 3) > rc (2) > beta (1) > alpha (0)
        if (pa.stage != pb.stage) return pa.stage.compareTo(pb.stage)
        return pa.stageNum.compareTo(pb.stageNum)
    }

    private data class ParsedVersion(
        val major: Int,
        val minor: Int,
        val patch: Int,
        val stage: Int,
        val stageNum: Int,
    )

    private fun parseVersion(raw: String): ParsedVersion {
        val cleaned = raw.trim().removePrefix("v").removePrefix("V")
        val dashIdx = cleaned.indexOf('-')
        val core = if (dashIdx >= 0) cleaned.substring(0, dashIdx) else cleaned
        val pre = if (dashIdx >= 0) cleaned.substring(dashIdx + 1).lowercase() else ""
        val nums = core.split('.').map { it.toIntOrNull() ?: 0 }
        val major = nums.getOrElse(0) { 0 }
        val minor = nums.getOrElse(1) { 0 }
        val patch = nums.getOrElse(2) { 0 }
        val (stage, stageNum) = when {
            pre.isEmpty() -> 3 to 0
            pre.startsWith("alpha") -> 0 to (pre.removePrefix("alpha").toIntOrNull() ?: 0)
            pre.startsWith("beta") -> 1 to (pre.removePrefix("beta").toIntOrNull() ?: 0)
            pre.startsWith("rc") -> 2 to (pre.removePrefix("rc").toIntOrNull() ?: 0)
            else -> 1 to 0
        }
        return ParsedVersion(major, minor, patch, stage, stageNum)
    }
}

/** Minimal pure-Kotlin JSON parser so unit tests run identically on JVM without org.json stubs. */
internal object MiniJson {
    fun parse(text: String): Any? {
        val p = Parser(text)
        p.skipWs()
        return p.parseValue()
    }

    private class Parser(private val s: String) {
        private var i = 0

        fun skipWs() {
            while (i < s.length && s[i].isWhitespace()) i++
        }

        fun parseValue(): Any? {
            skipWs()
            if (i >= s.length) return null
            return when (s[i]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> { expect("true"); true }
                'f' -> { expect("false"); false }
                'n' -> { expect("null"); null }
                else -> parseNumber()
            }
        }

        private fun expect(lit: String) {
            if (!s.startsWith(lit, i)) error("expected $lit")
            i += lit.length
        }

        private fun parseObject(): Map<String, Any?> {
            val map = LinkedHashMap<String, Any?>()
            i++ // {
            skipWs()
            if (i < s.length && s[i] == '}') { i++; return map }
            while (i < s.length) {
                skipWs()
                val key = parseString()
                skipWs()
                if (i >= s.length || s[i] != ':') error("expected :")
                i++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (i < s.length && s[i] == ',') { i++; continue }
                if (i < s.length && s[i] == '}') { i++; break }
                error("expected , or }")
            }
            return map
        }

        private fun parseArray(): List<Any?> {
            val list = ArrayList<Any?>()
            i++ // [
            skipWs()
            if (i < s.length && s[i] == ']') { i++; return list }
            while (i < s.length) {
                list += parseValue()
                skipWs()
                if (i < s.length && s[i] == ',') { i++; continue }
                if (i < s.length && s[i] == ']') { i++; break }
                error("expected , or ]")
            }
            return list
        }

        private fun parseString(): String {
            if (i >= s.length || s[i] != '"') error("expected string")
            i++
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (i >= s.length) break
                        val esc = s[i++]
                        when (esc) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 <= s.length) {
                                    val code = s.substring(i, i + 4).toIntOrNull(16)
                                    if (code != null) {
                                        sb.append(code.toChar())
                                        i += 4
                                    }
                                }
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            return sb.toString()
        }

        private fun parseNumber(): Any? {
            val start = i
            while (i < s.length && (s[i].isDigit() || s[i] in "+-eE.")) i++
            if (start == i) return null
            val token = s.substring(start, i)
            return token.toLongOrNull() ?: token.toDoubleOrNull()
        }
    }
}
