// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/**
 * Immutable output artifact of a single patch job: bundles file, digest, and length together.
 *
 * The UI retains only this tuple and no longer reads "file" and "digest" separately from state,
 * avoiding a race where another job overwrites them between reads (audit P2-1).
 */
data class PatchArtifact(
    val file: File,
    val sha256: String,
    val lengthBytes: Long,
)

data class PatchStageEvent(
    val stepIndex: Int,      // 1..6
    val totalSteps: Int,     // 6
    val stageTitle: String,
    val logLine: String,
    val completed: Boolean = false,
    val artifact: PatchArtifact? = null,
    val error: String? = null,
)

/**
 * Android-side Boot Image inspector and one-click patch coordinator aligned with
 * PhaseRoot's 6-stage `patch-engine patch` pipeline.
 */
class BootPatchEngine(
    private val context: Context,
) {
    @Volatile
    private var cachedBundledStubFp: String? = null

    private val nativePatcher: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libpatch_engine.so")

    fun hasNativePatcher(): Boolean = nativePatcher.canExecute()

    /** First 16 lowercase hex chars of `SHA-256(assets/patch/stub.bin)`, matching `PatchConfig::stub_fingerprint`. */
    fun bundledStubFingerprint(): String {
        cachedBundledStubFp?.let { return it }
        val fp = runCatching {
            val digest = MessageDigest.getInstance("SHA-256")
            context.assets.open("patch/stub.bin").use { input ->
                val buf = ByteArray(8192)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                }
            }
            digest.digest().take(8).joinToString("") { "%02x".format(it) }
        }.getOrDefault("")
        if (fp.isNotEmpty()) cachedBundledStubFp = fp
        return fp
    }

    suspend fun inspectBootImage(uri: Uri): BootImageMetadata = withContext(Dispatchers.IO) {
        val displayName = queryDisplayName(uri) ?: "boot.img"
        context.contentResolver.openInputStream(uri)?.use { input ->
            inspectBootImageStream(input, displayName) { ensureActive() }
        } ?: error("无法读取所选镜像文件")
    }

    suspend fun inspectSecretsFile(uri: Uri): Pair<String, String> = withContext(Dispatchers.IO) {
        val name = queryDisplayName(uri) ?: "secrets.bin"
        val digest = MessageDigest.getInstance("SHA-256")
        context.contentResolver.openInputStream(uri)?.use { input ->
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        } ?: error("无法读取主密钥文件")
        val fp = digest.digest().joinToString("") { "%02x".format(it) }
        name to fp
    }

    fun runOneClickPatch(
        bootUri: Uri,
        metadata: BootImageMetadata,
        entryId: Int,
        secretsName: String?,
        secretsRaw: ByteArray? = null,
        autoRepatch: Boolean = false,
        saveUnpatchedFile: File? = null,
    ): Flow<PatchStageEvent> = flow {
        if (!metadata.isValidAndroidBoot) {
            emit(
                PatchStageEvent(
                    stepIndex = 1,
                    totalSteps = 6,
                    stageTitle = "镜像校验失败",
                    logLine = metadata.issue ?: "请选择 v3 或 v4 的 Boot Image。",
                    error = "不是有效的 Android Boot 镜像",
                )
            )
            return@flow
        }
        val patcher = nativePatcher
        if (!patcher.canExecute()) {
            val message = "当前 APK 未内置镜像修补引擎。请在电脑上处理镜像。"
            emit(
                PatchStageEvent(
                    stepIndex = 1,
                    totalSteps = 6,
                    stageTitle = "镜像预检完成",
                    logLine = message,
                    error = message,
                )
            )
            return@flow
        }

        val patchRoot = File(context.cacheDir, "phaseroot-patch").apply { mkdirs() }
        pruneStaleWorkDirs(patchRoot)
        val workDir = File(patchRoot, "job-" + System.currentTimeMillis()).apply { mkdirs() }
        val stagedIn = File(workDir, "input_boot.img")
        val stubDir = File(workDir, "stub")
        val secretsFile = File(workDir, "secrets.raw")
        var keepWorkDir = false
        try {
            // Copy input image into private cache for deterministic processing / export
            context.contentResolver.openInputStream(bootUri)?.use { input ->
                stagedIn.outputStream().use { out -> input.copyTo(out) }
            } ?: error("无法读取所选镜像文件")
            emit(
                PatchStageEvent(
                    stepIndex = 1,
                    totalSteps = 6,
                    stageTitle = "载入输入镜像",
                    logLine = "输入镜像：${metadata.displayName} (${formatMiB(stagedIn.length())} MiB)",
                )
            )

            val out = File(workDir, "phaseroot_patched_${metadata.displayName}")
            if (secretsRaw == null) {
                emit(
                    PatchStageEvent(
                        stepIndex = 1,
                        totalSteps = 6,
                        stageTitle = "缺少派生材料",
                        logLine = "请先在「密钥连接」中完成一次连接，生成本地内核派生材料后再进行修补。",
                        error = "缺少派生材料",
                    )
                )
                return@flow
            }
            stubDir.mkdirs()
            copyAsset("patch/stub.bin", File(stubDir, "stub.bin"))
            copyAsset("patch/stub.elf", File(stubDir, "stub.elf"))
            secretsFile.writeBytes(secretsRaw)
            emit(
                PatchStageEvent(
                    stepIndex = 2,
                    totalSteps = 6,
                    stageTitle = "准备内核载荷",
                    logLine = "已就绪内核载荷与校验材料",
                )
            )
            emit(
                PatchStageEvent(
                    stepIndex = 3,
                    totalSteps = 6,
                    stageTitle = "执行内核修补",
                    logLine = "正在解析内核符号并注入补丁…",
                )
            )

            val result = invokePatchNative(
                inputFile = stagedIn,
                outFile = out,
                entryId = entryId,
                stubDir = stubDir,
                secretsRawFile = secretsFile,
                expectInputSha256 = metadata.sha256,
                autoRepatch = autoRepatch,
                saveUnpatchedFile = saveUnpatchedFile,
            )
            if (result.first != 0) {
                emit(
                    PatchStageEvent(
                        stepIndex = 6,
                        totalSteps = 6,
                        stageTitle = "修补失败",
                        logLine = result.second.ifBlank { "libpatch_engine.so 退出码 ${result.first}" },
                        error = "内核修补引擎返回错误码 ${result.first}",
                    )
                )
                return@flow
            }
            result.second.lineSequence()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .forEach { line ->
                    emit(
                        PatchStageEvent(
                            stepIndex = 5,
                            totalSteps = 6,
                            stageTitle = "修补输出",
                            logLine = line,
                        )
                    )
                }
            val outSha = sha256Of(out)
            keepWorkDir = true
            emit(
                PatchStageEvent(
                    stepIndex = 6,
                    totalSteps = 6,
                    stageTitle = "修补完成",
                    logLine = formatSuccessSummary(out, outSha),
                    completed = true,
                    artifact = PatchArtifact(
                        file = out,
                        sha256 = outSha,
                        lengthBytes = out.length(),
                    ),
                )
            )
        } finally {
            scrubAndDelete(secretsFile)
            runCatching { if (stagedIn.exists()) stagedIn.delete() }
            runCatching { if (stubDir.exists()) stubDir.deleteRecursively() }
            if (!keepWorkDir) {
                runCatching { if (workDir.exists()) workDir.deleteRecursively() }
            }
        }
    }.flowOn(Dispatchers.IO)

    /** Patches a local boot image file directly (used by on-device direct flash workflow). */
    fun patchLocalFile(
        inputFile: File,
        outFile: File,
        entryId: Int,
        secretsName: String?,
        secretsRaw: ByteArray?,
        autoRepatch: Boolean = false,
        saveUnpatchedFile: File? = null,
    ): Flow<PatchStageEvent> = flow {
        if (secretsRaw == null) {
            emit(
                PatchStageEvent(
                    stepIndex = 1, totalSteps = 6, stageTitle = "缺少派生材料",
                    logLine = "缺少派生密钥", error = "缺少派生材料",
                )
            )
            return@flow
        }
        val patcher = nativePatcher
        if (!patcher.canExecute()) {
            emit(
                PatchStageEvent(
                    stepIndex = 1, totalSteps = 6, stageTitle = "引擎不可用",
                    logLine = "当前 APK 缺少镜像修补引擎", error = "引擎不可用",
                )
            )
            return@flow
        }
        val patchRoot = File(context.cacheDir, "phaseroot-patch").apply { mkdirs() }
        val workDir = File(patchRoot, "direct-" + System.currentTimeMillis()).apply { mkdirs() }
        val stubDir = File(workDir, "stub").apply { mkdirs() }
        val secretsFile = File(workDir, "secrets.raw")
        try {
            copyAsset("patch/stub.bin", File(stubDir, "stub.bin"))
            copyAsset("patch/stub.elf", File(stubDir, "stub.elf"))
            secretsFile.writeBytes(secretsRaw)
            outFile.parentFile?.mkdirs()
            if (outFile.exists()) outFile.delete()

            emit(
                PatchStageEvent(
                    stepIndex = 3, totalSteps = 6, stageTitle = "执行内核修补",
                    logLine = "[3/6] libpatch_engine.so patch ${inputFile.name}",
                )
            )
            val res = invokePatchNative(
                inputFile = inputFile,
                outFile = outFile,
                entryId = entryId,
                stubDir = stubDir,
                secretsRawFile = secretsFile,
                expectInputSha256 = null,
                autoRepatch = autoRepatch,
                saveUnpatchedFile = saveUnpatchedFile,
            )
            if (res.first != 0) {
                emit(
                    PatchStageEvent(
                        stepIndex = 6, totalSteps = 6, stageTitle = "修补失败",
                        logLine = res.second.ifBlank { "libpatch_engine.so 退出码 ${res.first}" },
                        error = "内核修补引擎返回错误码 ${res.first}",
                    )
                )
                return@flow
            }
            val sha = sha256Of(outFile)
            emit(
                PatchStageEvent(
                    stepIndex = 6, totalSteps = 6, stageTitle = "修补完成",
                    logLine = formatSuccessSummary(outFile, sha),
                    completed = true,
                    artifact = PatchArtifact(file = outFile, sha256 = sha, lengthBytes = outFile.length()),
                )
            )
        } finally {
            scrubAndDelete(secretsFile)
            runCatching { if (workDir.exists()) workDir.deleteRecursively() }
        }
    }.flowOn(Dispatchers.IO)

    /** Invokes `libpatch_engine.so patch ...` with optional `--force-repatch` / `--save-unpatched`. */
    private fun invokePatchNative(
        inputFile: File,
        outFile: File,
        entryId: Int,
        stubDir: File,
        secretsRawFile: File,
        expectInputSha256: String?,
        autoRepatch: Boolean,
        saveUnpatchedFile: File?,
    ): Pair<Int, String> {
        val cmd = mutableListOf(
            nativePatcher.absolutePath,
            "patch",
            inputFile.absolutePath,
            "--out", outFile.absolutePath,
            "--entry-id", entryId.toString(),
            "--stub-dir", stubDir.absolutePath,
            "--secrets-raw", secretsRawFile.absolutePath,
            "--payload-version", com.phaseroot.manager.BuildConfig.VERSION_CODE.toString(),
            "--force-overwrite",
        )
        if (expectInputSha256 != null) {
            cmd += listOf("--expect-input", expectInputSha256)
        }
        if (autoRepatch) {
            cmd += "--force-repatch"
            if (saveUnpatchedFile != null) {
                cmd += listOf("--save-unpatched", saveUnpatchedFile.absolutePath)
            }
        }
        val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
        val stdout = StringBuilder()
        val reader = Thread {
            runCatching { proc.inputStream.bufferedReader().use { r -> stdout.append(r.readText()) } }
        }
        reader.start()
        val finished = proc.waitFor(120L, TimeUnit.SECONDS)
        if (!finished) {
            proc.destroyForcibly()
            reader.join(1000)
            return -2 to "patch-engine 执行超时"
        }
        reader.join(2000)
        return proc.exitValue() to stdout.toString()
    }

    /** Runs `libpatch_engine.so ksu-check <file>` on a dumped `boot` / `init_boot` image. */
    fun checkKsuInitBoot(file: File): Pair<Boolean, String>? {
        val patcher = nativePatcher
        if (!patcher.canExecute() || !file.isFile) return null
        return runCatching {
            val proc = ProcessBuilder(patcher.absolutePath, "ksu-check", file.absolutePath)
                .redirectErrorStream(true)
                .start()
            runCatching { proc.outputStream.close() }
            val outBuf = StringBuilder()
            val reader = Thread {
                runCatching {
                    proc.inputStream.bufferedReader(Charsets.UTF_8).use { r -> outBuf.append(r.readText()) }
                }
            }.apply { isDaemon = true; start() }
            val finished = proc.waitFor(20L, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                runCatching { proc.waitFor(1L, TimeUnit.SECONDS) }
                reader.join(500)
                return@runCatching null
            }
            reader.join(500)
            if (proc.exitValue() != 0) return@runCatching null
            val out = outBuf.toString()
            val line = out.lines().lastOrNull { it.trim().startsWith("{") && it.trim().endsWith("}") }
                ?: return@runCatching null
            val json = JSONObject(line.trim())
            val patched = json.optBoolean("foreign_patched", false) ||
                json.optBoolean("ksu_patched", false) ||
                json.optBoolean("magisk_patched", false)
            patched to json.optString("stock_sha1", "")
        }.getOrNull()
    }

    /** Runs `libpatch_engine.so ksu-restore <in> --out <out> --force-overwrite`. */
    fun restoreKsuInitBoot(inputFile: File, outFile: File): Boolean {
        val patcher = nativePatcher
        if (!patcher.canExecute() || !inputFile.isFile) return false
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()
        return runCatching {
            val proc = ProcessBuilder(
                patcher.absolutePath,
                "ksu-restore",
                inputFile.absolutePath,
                "--out", outFile.absolutePath,
                "--force-overwrite",
            ).redirectErrorStream(true).start()
            runCatching { proc.outputStream.close() }
            val reader = Thread {
                runCatching { proc.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() } }
            }.apply { isDaemon = true; start() }
            val finished = proc.waitFor(30L, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                runCatching { proc.waitFor(1L, TimeUnit.SECONDS) }
                reader.join(500)
                return@runCatching false
            }
            reader.join(500)
            proc.exitValue() == 0 && outFile.isFile && outFile.length() > 4096L
        }.getOrDefault(false)
    }

    /** Runs `libpatch_engine.so unpatch <in> --out <out> --force-overwrite`. */
    fun unpatchBootImage(inputFile: File, outFile: File): Triple<Boolean, String?, String?> {
        val patcher = nativePatcher
        if (!patcher.canExecute() || !inputFile.isFile) {
            return Triple(false, null, "当前 APK 缺少镜像修补引擎或输入镜像不存在")
        }
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()
        return runCatching {
            val proc = ProcessBuilder(
                patcher.absolutePath,
                "unpatch",
                inputFile.absolutePath,
                "--out", outFile.absolutePath,
                "--force-overwrite",
            ).redirectErrorStream(true).start()
            runCatching { proc.outputStream.close() }
            val outBuf = StringBuilder()
            val reader = Thread {
                runCatching { proc.inputStream.bufferedReader(Charsets.UTF_8).use { r -> outBuf.append(r.readText()) } }
            }.apply { isDaemon = true; start() }
            val finished = proc.waitFor(120L, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                runCatching { proc.waitFor(1L, TimeUnit.SECONDS) }
                reader.join(500)
                return@runCatching Triple(false, null, "patch-engine unpatch 执行超时")
            }
            reader.join(1500)
            val out = outBuf.toString().trim()
            if (proc.exitValue() == 0 && outFile.isFile && outFile.length() > 4096L) {
                val last = out.lines().lastOrNull { it.isNotBlank() } ?: "unpatch ok"
                Triple(true, last, null)
            } else {
                Triple(false, out, "镜像还原引擎返回错误码 ${proc.exitValue()}")
            }
        }.getOrElse { Triple(false, null, it.message ?: "unpatch 执行失败") }
    }

    /** Deletes stale patch job working directories left over from earlier sessions. */
    private fun pruneStaleWorkDirs(patchRoot: File, keep: File? = null) {
        runCatching {
            patchRoot.listFiles()?.forEach { entry ->
                if (entry.isDirectory && entry != keep &&
                    (entry.name.startsWith("job-") || entry.name.startsWith("direct-"))
                ) {
                    runCatching { entry.deleteRecursively() }
                }
            }
        }
    }

    /** Zero-overwrites a temporary secret file before deleting it. */
    private fun scrubAndDelete(file: File) {
        runCatching {
            if (file.isFile) {
                val len = file.length().toInt()
                if (len > 0) file.writeBytes(ByteArray(len))
            }
        }
        runCatching { if (file.exists()) file.delete() }
    }

    fun buildCliCommand(
        metadata: BootImageMetadata,
        secretsName: String?,
        entryId: Int,
    ): String {
        val secArg = secretsName?.let { " --secrets $it" } ?: ""
        return "patch-engine patch ${metadata.displayName} --out patched_${metadata.displayName}" +
            " --stub-dir stub --entry-id $entryId$secArg"
    }

    private fun formatMiB(bytes: Long): String =
        String.format(java.util.Locale.US, "%.1f", bytes / (1024.0 * 1024.0))

    private fun formatSuccessSummary(outFile: File, sha256: String): String =
        "修补完成：${outFile.name} (${formatMiB(outFile.length())} MiB · SHA-256 ${sha256.take(16)}…)"

    /** Compute hex SHA-256 of a file. */
    private fun sha256Of(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(1 shl 16)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    suspend fun exportGeneratedKeyFile(source: File, targetUri: Uri) = withContext(Dispatchers.IO) {
        context.contentResolver.openOutputStream(targetUri)?.use { out ->
            source.inputStream().use { input -> input.copyTo(out) }
        } ?: error("无法写入目标路径")
    }

    suspend fun exportPatchedFile(artifact: PatchArtifact, targetUri: Uri) = withContext(Dispatchers.IO) {
        val source = artifact.file
        val srcDigest = sha256Of(source)
        if (srcDigest != artifact.sha256 || source.length() != artifact.lengthBytes) {
            error("产物已变化（作业 " + artifact.sha256 + "，当前 " + srcDigest + "），拒绝导出")
        }
        val digest = MessageDigest.getInstance("SHA-256")
        var written = 0L
        context.contentResolver.openOutputStream(targetUri)?.use { out ->
            source.inputStream().use { input ->
                val buf = ByteArray(1 shl 16)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    digest.update(buf, 0, n)
                    out.write(buf, 0, n)
                    written += n
                }
            }
        } ?: error("无法写入目标路径")
        val copied = digest.digest().joinToString("") { "%02x".format(it) }
        if (copied != srcDigest || written != artifact.lengthBytes) {
            error("导出后校验失败（写入 " + written + " 字节，摘要 " + copied + "），请重新导出")
        }
    }

    suspend fun exportInspection(metadata: BootImageMetadata, targetUri: Uri) = withContext(Dispatchers.IO) {
        val json = JSONObject()
            .put("schema_version", 1)
            .put("name", metadata.displayName)
            .put("bytes", metadata.sizeBytes)
            .put("sha256", metadata.sha256)
            .put("header_version", metadata.headerVersion ?: JSONObject.NULL)
            .put("kernel_bytes", metadata.kernelSizeBytes)
            .put("ramdisk_bytes", metadata.ramdiskSizeBytes)
            .put("boot_signature_bytes", metadata.signatureSizeBytes)
            .put("header_issue", metadata.issue ?: JSONObject.NULL)
        context.contentResolver.openOutputStream(targetUri)?.bufferedWriter(Charsets.UTF_8)?.use { out ->
            out.write(json.toString(2))
            out.newLine()
        } ?: error("无法写入镜像检查报告")
    }

    /** Extract a bundled payload asset into the cache directory; reuse if already present and non-empty. */
    private fun copyAsset(assetPath: String, target: File) {
        if (target.isFile && target.length() > 0L) return
        context.assets.open(assetPath).use { input ->
            target.outputStream().use { out -> input.copyTo(out) }
        }
    }

    private fun queryDisplayName(uri: Uri): String? {
        return runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                ?.use { cursor ->
                    if (cursor.moveToFirst()) cursor.getString(0) else null
                }
        }.getOrNull()
    }
}
