// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.file.Files
import java.nio.file.Path
import java.util.Locale
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

data class ModuleZipPreview(
    val id: String,
    val name: String,
    val version: String,
    val versionCode: UInt?,
    val author: String?,
    val description: String?,
    /** Module type declared in the manifest (defaults to `l0`). */
    val moduleType: String = "l0",
    /** Capability requirements declared in the manifest. */
    val requires: List<String> = emptyList(),
    /** Execution SELinux domain declared in the manifest (requires pre-run verification). */
    val secontext: String? = null,
    /** Whether the module declares `trusted_avc=true` (kernel AVC allow). */
    val trustedAvc: Boolean = false,
    /** Optional upstream update manifest URL (`updateJson`). */
    val updateJson: String? = null,
) {
    /**
     * Pre-install compatibility verdict, aligned with the CLI capability table:
     * - Missing host-provided capability -> unavailable (lists capability names);
     * - Declares domain transition -> requires pre-run verification;
     * - Otherwise -> available.
     */
    /** Whether installation is allowed: disallowed whenever a host capability is missing or native injection (unimplemented) is declared. */
    val installable: Boolean
        get() = moduleType != "l1" && requires.none { it !in PROVIDED_CAPABILITIES }

    /** Preview only validates manifest fields; directory structure (`zygisk/`, `sepolicy.rule`, etc.) is verified by the installer. */
    val compatNote: String
        get() {
            val missing = requires.filter { it !in PROVIDED_CAPABILITIES }
            return when {
                moduleType == "l1" -> "不可用：缺少能力 native-inject"
                missing.isNotEmpty() -> "不可用：缺少能力 " + missing.joinToString(", ")
                secontext != null || requires.contains("selinux-domain") -> "需运行前验证（域切换）"
                trustedAvc -> "可用（L0 · 内核 AVC 放行）"
                else -> "可用（普通 L0）"
            }
        }

    companion object {
        /** Matches the CLI capability table: capabilities provided by the host. */
        val PROVIDED_CAPABILITIES = setOf("selinux-domain")
    }
}

private const val MAX_ZIP_BYTES = 32 * 1024 * 1024
private const val MAX_MANIFEST_BYTES = 64 * 1024
private const val MAX_ZIP_ENTRIES = 4096
private const val MAX_EXPANDED_BYTES = 128L * 1024 * 1024
private val moduleId = Regex("[A-Za-z][A-Za-z0-9_.-]{0,63}")
private val decimal = Regex("[0-9]+")
private val fields = setOf(
    "id", "name", "version", "versionCode", "author", "description", "type", "requires", "secontext", "trusted_avc", "updateJson",
)

internal fun inspectModuleZip(input: InputStream, cacheDir: File): ModuleZipPreview {
    val temp = File.createTempFile("module-preview-", ".zip", cacheDir)
    try {
        copyModuleZip(input, temp)
        return inspectModuleZip(temp)
    } finally {
        temp.delete()
    }
}

internal fun copyModuleZip(input: InputStream, target: File) {
    target.outputStream().use { output ->
        val buffer = ByteArray(8192)
        var total = 0
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            total += count
            require(total <= MAX_ZIP_BYTES) { "支持最大 32 MiB 的 ZIP 文件" }
            output.write(buffer, 0, count)
        }
    }
}

internal fun inspectModuleZip(file: File): ModuleZipPreview = readModuleZip(file)

/** Destination must be a fresh private staging directory. */
internal fun extractModuleZip(file: File, staging: Path): ModuleZipPreview = readModuleZip(file, staging)

private fun readModuleZip(file: File, staging: Path? = null): ModuleZipPreview = ZipFile(file).use { zip ->
    val paths = mutableSetOf<String>()
    val files = mutableSetOf<String>()
    val entries = mutableListOf<ZipEntry>()
    var declaredBytes = 0L
    var manifest: ZipEntry? = null
    zip.entries().asSequence().forEachIndexed { index, entry ->
        require(index < MAX_ZIP_ENTRIES) { "ZIP 条目超过 4096 个" }
        val name = entry.name.removeSuffix("/")
        val segments = name.split('/')
        require(segments.all { it.isNotEmpty() && it != "." && it != ".." } &&
            name.none { it == '\\' || it == ':' || it.isISOControl() }) {
            "ZIP 包含不安全的条目路径"
        }
        if (staging != null) {
            require(segments.size <= 32) { "模块包目录超过 32 层" }
        }
        val normalized = name.lowercase(Locale.ROOT)
        require(paths.add(normalized)) { "ZIP 包含重复或冲突的条目路径" }
        require(entry.size >= 0 && entry.size <= MAX_EXPANDED_BYTES - declaredBytes) {
            "ZIP 解压后的总大小超过 128 MiB 或条目长度无效"
        }
        declaredBytes += entry.size
        entries.add(entry)
        if (!entry.isDirectory) files.add(normalized)
        if (entry.name == "module.prop") manifest = entry
    }
    require(paths.none { path ->
        var parent = path.substringBeforeLast('/', "")
        while (parent.isNotEmpty() && parent !in files) {
            parent = parent.substringBeforeLast('/', "")
        }
        parent.isNotEmpty()
    }) { "ZIP 条目的父路径是普通文件" }
    val entry = requireNotNull(manifest) { "ZIP 根目录必须包含唯一的 module.prop" }
    require(entry.size in 0L..MAX_MANIFEST_BYTES.toLong()) { "module.prop 超过 64 KiB" }
    val output = ByteArrayOutputStream(entry.size.toInt())
    val buffer = ByteArray(8192)
    var actualBytes = 0L
    for (part in entries) {
        val crc = CRC32()
        var bytesRead = 0L
        val destination = staging?.resolve(part.name)?.normalize()
        require(destination == null || (destination != staging && destination.startsWith(staging))) {
            "ZIP 包含不安全的条目路径"
        }
        val stagedFile = if (destination == null) {
            null
        } else if (part.isDirectory) {
            Files.createDirectories(destination)
            null
        } else {
            Files.createDirectories(destination.parent)
            Files.newOutputStream(destination, java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE)
        }
        stagedFile.use { staged ->
            zip.getInputStream(part).use { stream ->
                while (true) {
                    val count = stream.read(buffer)
                    if (count < 0) break
                    bytesRead += count
                    actualBytes += count
                    require(bytesRead <= part.size && actualBytes <= MAX_EXPANDED_BYTES) {
                        "ZIP 条目长度无效或解压数据超过 128 MiB"
                    }
                    crc.update(buffer, 0, count)
                    if (part == entry) output.write(buffer, 0, count)
                    staged?.write(buffer, 0, count)
                }
            }
        }
        require(bytesRead == part.size && crc.value == part.crc) { "ZIP 条目校验失败：${part.name}" }
    }
    val bytes = output.toByteArray()
    val text = try {
        Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
    } catch (_: CharacterCodingException) {
        throw IllegalArgumentException("module.prop 必须使用 UTF-8")
    }
    parseManifest(text)
}

private fun parseManifest(text: String): ModuleZipPreview {
    val values = mutableMapOf<String, String>()
    text.removePrefix("\uFEFF").splitToSequence('\n').forEachIndexed { index, raw ->
        val line = raw.trim(::isManifestWhitespace)
        if (line.isEmpty() || line.startsWith('#')) return@forEachIndexed
        val separator = line.indexOf('=')
        require(separator > 0) { "module.prop 第 ${index + 1} 行应为 key=value" }
        val key = line.substring(0, separator).trim(::isManifestWhitespace)
        if (key in fields) {
            require(key !in values) { "module.prop 字段重复（$key）" }
            values[key] = line.substring(separator + 1).trim(::isManifestWhitespace)
        }
    }

    fun required(key: String): String =
        requireNotNull(values[key]?.takeIf { it.isNotEmpty() }) { "module.prop 缺少 $key" }

    val id = required("id")
    require(moduleId.matches(id)) { "模块 ID 格式无效" }
    val name = required("name")
    val version = required("version")
    val code = values["versionCode"]?.let { value ->
        val significant = value.trimStart('0').ifEmpty { "0" }
        require(value.matches(decimal)) { "versionCode 必须为十进制整数" }
        requireNotNull(significant.toUIntOrNull()) { "versionCode 超过 4294967295" }
    }
    val type = values["type"]?.takeIf { it.isNotEmpty() } ?: "l0"
    require(type == "l0" || type == "l1") { "module.prop 的 type 只能是 l0 或 l1" }
    val requires = values["requires"]
        ?.split(',')
        ?.map { it.trim() }
        ?.filter { it.isNotEmpty() }
        .orEmpty()
    val updateJson = values["updateJson"]?.takeIf { it.isNotEmpty() }?.also { url ->
        require(url.length <= 512 && url.none { it.isWhitespace() || it.isISOControl() } &&
            (url.startsWith("https://") || url.startsWith("http://"))
        ) { "module.prop 的 updateJson 必须为 http(s) URL（≤ 512 字符）" }
    }
    return ModuleZipPreview(
        id = id,
        name = name,
        version = version,
        versionCode = code,
        author = values["author"],
        description = values["description"],
        moduleType = type,
        requires = requires,
        secontext = values["secontext"]?.takeIf { it.isNotEmpty() },
        trustedAvc = values["trusted_avc"]?.trim()?.lowercase() in setOf("1", "true", "yes", "on"),
        updateJson = updateJson,
    )
}

// Unicode White_Space, matching Rust str::trim in prctl mod inspect.
private fun isManifestWhitespace(char: Char): Boolean = when (char) {
    in '\u0009'..'\u000D', '\u0020', '\u0085', '\u00A0', '\u1680',
    in '\u2000'..'\u200A', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000' -> true
    else -> false
}
