// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import com.phaseroot.manager.BuildConfig
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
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
    private const val DEFAULT_MIRROR_PREFIX = "https://gh-proxy.com/"
    private val MIRROR_PREFIXES = listOf("https://gh-proxy.com/", "https://ghfast.top/")

    fun resolveDownloadUrl(
        info: AppUpdateInfo,
        useMirror: Boolean,
        mirrorPrefix: String = DEFAULT_MIRROR_PREFIX,
    ): String {
        val raw = info.apkDownloadUrl ?: info.htmlUrl
        if (!useMirror) return raw
        val trimmed = mirrorPrefix.trim().let {
            if (it.isEmpty()) "" else if (it.endsWith("/")) it else "$it/"
        }
        if (trimmed.isEmpty() || raw.startsWith(trimmed)) return raw
        if (!isMirrorableUrl(raw)) return raw
        return trimmed + raw
    }

    internal fun candidateUrls(url: String, useMirror: Boolean): List<String> {
        if (!isMirrorableUrl(url)) return listOf(url)
        val mirrors = MIRROR_PREFIXES.map { prefix ->
            if (url.startsWith(prefix)) url else prefix + url
        }
        return if (useMirror) {
            (mirrors + url).distinct()
        } else {
            (listOf(url) + mirrors).distinct()
        }
    }

    private fun isMirrorableUrl(url: String): Boolean =
        url.startsWith("https://github.com/") || url.startsWith("https://raw.githubusercontent.com/")

    internal fun resolveHttpsRedirect(currentUrl: String, location: String?): String? {
        val rawLocation = location?.trim().orEmpty()
        if (rawLocation.isEmpty()) return null
        val resolved = runCatching { URI(currentUrl).resolve(rawLocation).toString() }.getOrNull() ?: return null
        return resolved.takeIf { it.startsWith("https://", ignoreCase = true) }
    }

    internal fun openHttpsConnection(
        url: String,
        connectTimeoutMs: Int,
        readTimeoutMs: Int,
        headers: Map<String, String> = emptyMap(),
        maxRedirects: Int = 5,
    ): HttpURLConnection {
        var current = url.trim()
        var redirects = 0
        while (true) {
            if (!current.startsWith("https://", ignoreCase = true)) {
                throw IOException("仅允许 HTTPS 连接")
            }
            val conn = (URL(current).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = false
                connectTimeout = connectTimeoutMs
                readTimeout = readTimeoutMs
                headers.forEach { (k, v) -> setRequestProperty(k, v) }
            }
            val code = conn.responseCode
            if (code in setOf(301, 302, 303, 307, 308)) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (redirects >= maxRedirects) {
                    throw IOException("重定向次数过多")
                }
                val next = resolveHttpsRedirect(current, location)
                    ?: throw IOException("拒绝非 HTTPS 或无效重定向")
                current = next
                redirects++
                continue
            }
            return conn
        }
    }

    internal fun readBoundedText(input: InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = input.read(buf)
            if (n <= 0) break
            total += n
            if (total > maxBytes) {
                throw IOException("响应体积超过上限 (${maxBytes} B)")
            }
            out.write(buf, 0, n)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    fun checkLatestRelease(
        currentVersion: String = BuildConfig.VERSION_NAME,
        useMirror: Boolean = false,
        mirrorPrefix: String = DEFAULT_MIRROR_PREFIX,
    ): UpdateCheckResult {
        val atomUrl = RELEASES_API_URL
            .replace("api.github.com/repos/", "github.com/")
            .substringBefore('?') + ".atom"

        if (useMirror) {
            val normalizedMirror = mirrorPrefix.trim().let { if (it.isEmpty()) "" else if (it.endsWith("/")) it else "$it/" }
            val mirrorPrefixes = if (normalizedMirror.isNotEmpty()) {
                (listOf(normalizedMirror) + MIRROR_PREFIXES).distinct()
            } else {
                MIRROR_PREFIXES
            }
            for (prefix in mirrorPrefixes) {
                val mirrorRes = fetchAtom(prefix + atomUrl, currentVersion)
                if (mirrorRes is UpdateCheckResult.Success) return mirrorRes
            }
        }

        // Default: direct GitHub REST API first
        var conn: HttpURLConnection? = null
        var apiCode = -1
        try {
            conn = openHttpsConnection(
                url = RELEASES_API_URL,
                connectTimeoutMs = 7000,
                readTimeoutMs = 7000,
                headers = mapOf(
                    "Accept" to "application/vnd.github+json",
                    "X-GitHub-Api-Version" to "2022-11-28",
                    "User-Agent" to "PhaseRootManager/$currentVersion",
                ),
            )
            apiCode = conn.responseCode
            if (apiCode in 200..299) {
                val body = conn.inputStream.use { readBoundedText(it, MAX_METADATA_BYTES) }
                val info = parseReleasesJson(body, currentVersion)
                if (info != null) return UpdateCheckResult.Success(info)
            }
        } catch (_: Throwable) {
            // Fall through to rate-limit-free Atom feed
        } finally {
            conn?.disconnect()
        }

        // Shared VPN exit IPs frequently hit GitHub REST API's 60 req/hr 403/429 limit.
        // Fall back seamlessly to GitHub's public Atom feed which has no REST API rate limit.
        val atomRes = fetchAtom(atomUrl, currentVersion)
        if (atomRes is UpdateCheckResult.Success) return atomRes

        // Final fallback: try mirror Atom feeds even when mirror toggle is off (e.g. GFW network).
        if (!useMirror) {
            for (prefix in MIRROR_PREFIXES) {
                val mirrorRes = fetchAtom(prefix + atomUrl, currentVersion)
                if (mirrorRes is UpdateCheckResult.Success) return mirrorRes
            }
        }

        val hint = when {
            apiCode == 403 || apiCode == 429 ->
                "当前节点触发了 GitHub 频率限制，请稍后重试或切换 VPN 节点"
            apiCode > 0 ->
                "直连 GitHub 失败（HTTP $apiCode），未开 VPN 可在设置开启「GitHub 镜像加速」"
            else ->
                "无法连接 GitHub，如未开 VPN 可在设置开启「GitHub 镜像加速」"
        }
        return UpdateCheckResult.Error(hint)
    }

    private const val MAX_METADATA_BYTES = 2 * 1024 * 1024

    private fun fetchAtom(url: String, currentVersion: String): UpdateCheckResult {
        var conn: HttpURLConnection? = null
        return try {
            conn = openHttpsConnection(
                url = url,
                connectTimeoutMs = 7000,
                readTimeoutMs = 7000,
                headers = mapOf(
                    "Accept" to "application/atom+xml, application/xml, text/xml",
                    "User-Agent" to "PhaseRootManager/$currentVersion",
                ),
            )
            val code = conn.responseCode
            if (code !in 200..299) {
                return UpdateCheckResult.Error("HTTP $code")
            }
            val body = conn.inputStream.use { readBoundedText(it, MAX_METADATA_BYTES) }
            val info = parseReleasesAtom(body, currentVersion)
            if (info != null) UpdateCheckResult.Success(info) else UpdateCheckResult.Error("未找到发布版本")
        } catch (t: Throwable) {
            UpdateCheckResult.Error(t.message ?: "检查更新失败")
        } finally {
            conn?.disconnect()
        }
    }

    internal fun parseReleasesAtom(rawXml: String, currentVersion: String): AppUpdateInfo? {
        val entryRegex = Regex("<entry\\b[^>]*>(.*?)</entry>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
        val linkRegex = Regex("<link[^>]+href=\"([^\"]+)\"", RegexOption.IGNORE_CASE)
        val titleRegex = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
        val contentRegex = Regex("<content[^>]*>(.*?)</content>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE))
        val repoHtmlBase = RELEASES_API_URL.replace("api.github.com/repos/", "github.com/").substringBefore("/releases")

        data class AtomCandidate(
            val tag: String,
            val versionName: String,
            val title: String,
            val prerelease: Boolean,
            val notes: String,
            val htmlUrl: String,
        )

        val candidates = mutableListOf<AtomCandidate>()
        for (match in entryRegex.findAll(rawXml)) {
            val block = match.groupValues[1]
            val href = linkRegex.find(block)?.groupValues?.getOrNull(1)?.trim().orEmpty()
            val htmlUrl = when {
                href.startsWith("http") -> href
                href.startsWith("/") -> repoHtmlBase.substringBefore("/basic409") + href
                else -> ""
            }
            val tagFromUrl = htmlUrl.substringAfter("/releases/tag/", "").substringBefore('?').trim()
            val rawTitle = unescapeXml(titleRegex.find(block)?.groupValues?.getOrNull(1)?.trim().orEmpty())
            val tag = tagFromUrl.ifEmpty { rawTitle.substringBefore(' ').trim() }
            if (tag.isEmpty()) continue
            val versionName = tag.removePrefix("v").removePrefix("V")
            val rawContent = contentRegex.find(block)?.groupValues?.getOrNull(1)?.trim().orEmpty()
            val cleanNotes = unescapeXml(htmlToReadableText(unescapeXml(rawContent)))
            candidates += AtomCandidate(
                tag = tag,
                versionName = versionName,
                title = rawTitle.ifEmpty { tag },
                prerelease = versionName.contains('-'),
                notes = cleanNotes,
                htmlUrl = htmlUrl.ifEmpty { "$repoHtmlBase/releases/tag/$tag" },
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
            apkDownloadUrl = "https://github.com/basic409/PhaseRoot/releases/download/${best.tag}/PhaseRootManager-${best.tag}-arm64-v8a.apk",
            apkSizeBytes = 0L,
            hasUpdate = hasUpdate,
        )
    }

    private fun unescapeXml(s: String): String = s
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")

    private fun htmlToReadableText(html: String): String {
        if (html.isBlank()) return ""
        return html
            .replace(Regex("<h[1-3][^>]*>", RegexOption.IGNORE_CASE), "\n## ")
            .replace(Regex("<h[4-6][^>]*>", RegexOption.IGNORE_CASE), "\n### ")
            .replace(Regex("<li[^>]*>", RegexOption.IGNORE_CASE), "\n- ")
            .replace(Regex("<br\\s*/?>", RegexOption.IGNORE_CASE), "\n")
            .replace(Regex("</?(strong|b)[^>]*>", RegexOption.IGNORE_CASE), "**")
            .replace(Regex("</?code[^>]*>", RegexOption.IGNORE_CASE), "`")
            .replace(Regex("</(p|div|h[1-6]|li|ul|ol)>", RegexOption.IGNORE_CASE), "\n")
            .replace(Regex("<[^>]+>"), "")
            .lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .joinToString("\n")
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
            val rawHtmlUrl = (obj["html_url"] as? String)?.trim().orEmpty()
            val htmlUrl = rawHtmlUrl.takeIf { it.startsWith("https://", ignoreCase = true) }
                ?: "https://github.com/basic409/PhaseRoot/releases/tag/$tag"
            var apkUrl: String? = null
            var apkSize = 0L
            val assets = obj["assets"] as? List<*>
            if (assets != null) {
                for (a in assets) {
                    val asset = a as? Map<*, *> ?: continue
                    val name = asset["name"] as? String ?: continue
                    if (name.endsWith(".apk", ignoreCase = true)) {
                        apkUrl = (asset["browser_download_url"] as? String)?.trim()
                            ?.takeIf { it.startsWith("https://", ignoreCase = true) }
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
