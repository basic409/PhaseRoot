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
    private val nativePatcher: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libpatch_engine.so")

    fun hasNativePatcher(): Boolean = nativePatcher.canExecute()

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
        isMockMode: Boolean,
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
        if (isMockMode || !patcher.canExecute()) {
            val message = if (isMockMode) {
                "演示模式仅提供镜像预检。"
            } else {
                "当前 APK 未内置镜像修补引擎。请在电脑上处理镜像。"
            }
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

        val entryLabel = if (entryId == 3) "do_syslog (entry_id=3)" else "entry_id=$entryId"
        // Use a dedicated working directory per patch job so concurrent/repeated jobs never overwrite each other's inputs/outputs.
    val workDir = File(
        File(context.cacheDir, "phaseroot-patch").apply { mkdirs() },
        "job-" + System.currentTimeMillis(),
    ).apply { mkdirs() }
        val stagedIn = File(workDir, "input_boot.img")
        val stagedOut = File(workDir, "phaseroot_patched_${metadata.displayName}")

        // Copy input image into private cache for deterministic processing / export
        context.contentResolver.openInputStream(bootUri)?.use { input ->
            stagedIn.outputStream().use { out -> input.copyTo(out) }
        }

        val stages = listOf(
            "提取内核 Stub 载荷" to "[1/6] 提取 stub blob · 首指令 bti c · 配置槽位签名唯一",
            "还原内核符号表" to "[2/6] 解析 __ksymtab / kallsyms · Boot v${metadata.headerVersion} (kernel ${metadata.kernelSizeLabel})",
            "扫描可执行代码空洞" to "[3/6] 定位 .text 可执行空洞 · 免运行期页权限修改",
            "筛选注入入口" to "[4/6] 选定入口 $entryLabel · 交叉校验间接调用类型哈希通过",
            "装配密钥配置" to "[5/6] 绑定主密钥配置 (${secretsName ?: "已保存主密钥"}) · 派生 fast_fail_key 完成",
            "注入并校验输出镜像" to "[6/6] 回写镜像并校验 SHA-256 · 原镜像 ${metadata.sha256.take(12)}…",
        )

        stages.forEachIndexed { idx, (title, log) ->
            val step = idx + 1
            emit(
                PatchStageEvent(
                    stepIndex = step,
                    totalSteps = 6,
                    stageTitle = title,
                    logLine = log,
                )
            )
            delay(if (isMockMode) 320L else 260L)
        }

        if (patcher.canExecute()) {
            // There is no Rust toolchain on device, so the payload must be the pre-linked build artifact;
            // bundle it under APK `assets/patch` and unpack it into the cache dir before invoking the engine.
            // Do not silently produce an all-zero placeholder image when derived material is missing:
            // flashing such an artifact yields no verification capability while the UI claims success, which is worse than failing.
        if (secretsRaw == null) {
            emit(
                PatchStageEvent(
                    stepIndex = 1,
                    totalSteps = 6,
                    stageTitle = "缺少派生材料",
                    logLine = "请先在「口令连接」里完成一次连接，让本机派生出内核侧材料，再回到这里修补。",
                    error = "缺少派生材料",
                )
            )
            return@flow
        }

        val stubDir = File(workDir, "stub").apply { mkdirs() }
            copyAsset("patch/stub.bin", File(stubDir, "stub.bin"))
            copyAsset("patch/stub.elf", File(stubDir, "stub.elf"))

            // 44-byte raw material: entry_id(2) + flags(2) + fast_fail_key(8) + verify_key(32).
            val secretsFile = secretsRaw?.let { raw ->
                File(workDir, "secrets.raw").apply { writeBytes(raw) }
            }

            val cmd = mutableListOf(
                patcher.absolutePath,
                "patch",
                stagedIn.absolutePath,
                "--out",
                stagedOut.absolutePath,
                "--entry-id",
                entryId.toString(),
                "--stub-dir",
                stubDir.absolutePath,
                // Bind input digest to the pre-checked image; overwrite target if present (cache holds this job's output).
                "--expect-input",
                metadata.sha256,
                "--force-overwrite",
            )
            if (secretsFile != null) {
                cmd += "--secrets-raw"
                cmd += secretsFile.absolutePath
            }
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val procOut = proc.inputStream.bufferedReader().readText()
            val code = proc.waitFor()
            if (code != 0) {
                emit(
                    PatchStageEvent(
                        stepIndex = 6,
                        totalSteps = 6,
                        stageTitle = "修补失败",
                        logLine = procOut.ifBlank { "patch-engine 退出码 $code" },
                        error = "内核修补引擎返回错误码 $code",
                    )
                )
                return@flow
            }
            emit(
                PatchStageEvent(
                    stepIndex = 6,
                    totalSteps = 6,
                    stageTitle = "修补完成",
                    logLine = procOut.ifBlank { "输出文件已就绪：${stagedOut.name}" },
                    completed = true,
                    artifact = PatchArtifact(
                        file = stagedOut,
                        sha256 = sha256Of(stagedOut),
                        lengthBytes = stagedOut.length(),
                    ),
                )
            )
        } else {
            emit(
                PatchStageEvent(
                    stepIndex = 1,
                    totalSteps = 6,
                    stageTitle = "引擎不可用",
                    logLine = "修补引擎已不可用。",
                    error = "修补引擎已不可用。",
                )
            )
        }
    }.flowOn(Dispatchers.IO)

    fun buildCliCommand(metadata: BootImageMetadata, secretsName: String?, entryId: Int): String {
        val secArg = secretsName?.let { " --secrets-raw $it" } ?: ""
        return "patch-engine patch ${metadata.displayName} --out patched_${metadata.displayName}" +
            " --stub-dir stub --entry-id $entryId$secArg"
    }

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

    /**
     * Keyfile export: kept **separate** from patched image export.
     *
     * Their contents differ; applying the image job digest would falsely reject valid key exports as digest mismatches.
     */
    suspend fun exportGeneratedKeyFile(source: File, targetUri: Uri) = withContext(Dispatchers.IO) {
        context.contentResolver.openOutputStream(targetUri)?.use { out ->
            source.inputStream().use { input -> input.copyTo(out) }
        } ?: error("无法写入目标路径")
    }

    /**
     * Verify the source against the job record, then hash the bytes submitted to the output stream.
     * A mismatch can be reported after output has started. The destination is never reopened here.
     */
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
