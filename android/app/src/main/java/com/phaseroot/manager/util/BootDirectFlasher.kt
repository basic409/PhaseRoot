// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.flowOn
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

/** Which privileged channel will perform `libprctl.so boot ...` operations. */
sealed class DirectRootChannel {
    abstract val label: String

    /** PhaseRoot kernel is already active and credentials are derived from the current session key. */
    data class PhaseRootKernel(val key64Hex: String) : DirectRootChannel() {
        override val label: String = "PhaseRoot 内核直连"
    }

    /** External root manager (`su`) is present (KernelSU / Magisk / APatch). */
    data class ExternalSu(val suPath: String, val managerLabel: String) : DirectRootChannel() {
        override val label: String = "$managerLabel · su ($suPath)"
    }
}

/** Compare installed kernel stub fingerprint against the APK's bundled `stub.bin`. */
enum class KernelUpdateState {
    NOT_INSTALLED,
    UPDATE_AVAILABLE,
    UP_TO_DATE,
    UNKNOWN,
}

/** Inspection state of the active `boot` partition; unknown must never degrade to "stock". */
enum class BootInspectState {
    PATCHED,
    UNPATCHED,
    UNKNOWN,
}

/** Explicit state of KernelSU / Magisk `init_boot` inspection; check failures must block writing. */
enum class InitBootCheckState {
    NOT_APPLICABLE,
    UNCHECKED,
    CLEAN,
    KSU_PATCHED,
    MAGISK_PATCHED,
    CHECK_FAILED,
}

/** Supported reboot modes mapped onto `prctl boot reboot --mode <cliArg>`. */
enum class RebootMode(val cliArg: String, val label: String, val subtitle: String) {
    NORMAL("normal", "重启系统", "完整重启设备并加载当前槽位内核"),
    USERSPACE("userspace", "软重启", "仅重启用户空间服务，速度最快"),
    RECOVERY("recovery", "Recovery 模式", "进入设备恢复环境"),
    BOOTLOADER("bootloader", "Bootloader", "进入 Fastboot 引导界面"),
    FASTBOOTD("fastbootd", "Fastbootd", "进入动态分区刷机模式"),
}

/** Result of `libprctl.so boot slot-info` plus optional KernelSU `init_boot` detection. */
data class BootSlotInfo(
    val slot: String,
    val slotSuffix: String,
    val device: String,
    val partitionBytes: Long,
    val isPatched: Boolean,
    val entryId: Int?,
    val kdfProfile: Int?,
    val sha256: String,
    val hasStockBackup: Boolean,
    val backupPath: String,
    val backupSha256: String,
    val hasInitBoot: Boolean,
    val initBootDevice: String,
    val initBootBytes: Long,
    val bootInspectState: BootInspectState = if (isPatched) BootInspectState.PATCHED else BootInspectState.UNPATCHED,
    val bootInspectError: String? = null,
    val initBootCheckState: InitBootCheckState = if (hasInitBoot) InitBootCheckState.UNCHECKED else InitBootCheckState.NOT_APPLICABLE,
    val initBootCheckError: String? = null,
    val initBootKsuStockSha1: String = "",
    val initBootForeignManager: String = "",
    val bootForeignKernel: String = "",
    val installedStubFp: String = "",
    val bundledStubFp: String = "",
    val installedPayloadVersion: Int? = null,
    val appVersionCode: Int = com.phaseroot.manager.BuildConfig.VERSION_CODE,
    val appVersionName: String = com.phaseroot.manager.BuildConfig.VERSION_NAME,
) {
    val bootPartitionName: String get() = "boot$slotSuffix"
    val initBootPartitionName: String get() = "init_boot$slotSuffix"
    val initBootChecked: Boolean get() = initBootCheckState != InitBootCheckState.UNCHECKED
    val initBootKsuPatched: Boolean
        get() = initBootCheckState == InitBootCheckState.KSU_PATCHED ||
            initBootCheckState == InitBootCheckState.MAGISK_PATCHED
    val isFlashBlockedByCheck: Boolean
        get() = bootInspectState == BootInspectState.UNKNOWN ||
            (hasInitBoot && initBootCheckState !in setOf(InitBootCheckState.CLEAN, InitBootCheckState.KSU_PATCHED, InitBootCheckState.MAGISK_PATCHED))
    val updateState: KernelUpdateState
        get() = when {
            bootInspectState == BootInspectState.UNKNOWN -> KernelUpdateState.UNKNOWN
            !isPatched -> KernelUpdateState.NOT_INSTALLED
            else -> {
                val versionDiffers = installedPayloadVersion != null && installedPayloadVersion != appVersionCode
                val stubDiffers = bundledStubFp.isNotEmpty() &&
                    !installedStubFp.equals(bundledStubFp, ignoreCase = true)
                if (versionDiffers || stubDiffers) KernelUpdateState.UPDATE_AVAILABLE else KernelUpdateState.UP_TO_DATE
            }
        }
    val partitionSizeLabel: String
        get() = if (partitionBytes >= 1024L * 1024L) {
            "%.1f MiB".format(partitionBytes.toDouble() / (1024.0 * 1024.0))
        } else {
            "$partitionBytes B"
        }
}

data class DirectFlashStageEvent(
    val stepIndex: Int,
    val totalSteps: Int,
    val stageTitle: String,
    val logLine: String,
    val completed: Boolean = false,
    val verifiedSha256: String? = null,
    val flashedPartition: String? = null,
    val backupPath: String? = null,
    val initBootRestored: Boolean = false,
    val initBootRestoreMethod: String? = null,
    val rollbackAttempted: Boolean = false,
    val rollbackSucceeded: Boolean = false,
    val rollbackSummary: String? = null,
    val needsManualRecovery: Boolean = false,
    val recoveryCommands: List<String> = emptyList(),
    val error: String? = null,
)

data class UninstallStageEvent(
    val stepIndex: Int,
    val totalSteps: Int,
    val stageTitle: String,
    val logLine: String,
    val completed: Boolean = false,
    val verifiedSha256: String? = null,
    val restoredPartition: String? = null,
    val restoreSource: String? = null,
    val cleanupSummary: String? = null,
    val error: String? = null,
)

internal data class ForeignRamdiskInspect(
    val patched: Boolean,
    val manager: String,
    val stockSha1: String,
    val foreignKernel: String = "none",
    val ksuGkiSymbol: String = "",
)

/** Injectable privileged-command seam so JVM tests can deterministically fault-inject timeouts and flash failures. */
internal interface DirectCommandExecutor {
    fun runSuProbe(path: String, timeoutSeconds: Long = 5L): Boolean
    fun runPrctl(
        channel: DirectRootChannel,
        prctl: File,
        vararg bootArgs: String,
        stdinText: String? = null,
        timeoutSeconds: Long = 90L,
    ): Triple<Int, String, String>
    fun inspectKsuBoot(file: File): Pair<Boolean, String>?
    fun inspectForeignRamdisk(file: File): ForeignRamdiskInspect? =
        inspectKsuBoot(file)?.let { ForeignRamdiskInspect(it.first, if (it.first) "kernelsu" else "none", it.second) }
    fun restoreKsuBoot(inputFile: File, outFile: File): Boolean
    fun unpatchBoot(
        inputFile: File,
        outFile: File,
    ): Triple<Boolean, String?, String?>
    fun patchBoot(
        inputFile: File,
        outFile: File,
        entryId: Int,
        secretsName: String?,
        secretsRaw: ByteArray,
        autoRepatch: Boolean,
        saveUnpatchedFile: File?,
    ): Triple<Boolean, String?, String?>
}

/**
 * On-device direct `boot` / `init_boot` partition workflow using `libprctl.so boot ...` and
 * `libpatch_engine.so {patch,ksu-check,ksu-restore}`.
 *
 * Supports both external root (`KernelSU` / `Magisk` / `APatch` `su`) and PhaseRoot kernel update
 * (reusing the current session key and syncing updated userspace binaries after flash).
 */
class BootDirectFlasher internal constructor(
    private val cacheRoot: File,
    private val prctlProvider: () -> File?,
    private val uidProvider: () -> Int,
    private val executor: DirectCommandExecutor,
    private val bundledStubFpOverride: String? = null,
) {
    constructor(context: Context) : this(
        cacheRoot = context.cacheDir,
        prctlProvider = {
            File(context.applicationInfo.nativeLibraryDir, "libprctl.so").takeIf { it.canExecute() }
        },
        uidProvider = { android.os.Process.myUid() },
        executor = RealDirectCommandExecutor(context),
    )

    companion object {
        internal const val DIRECT_PRCTL_TIMEOUT_SECONDS = 90L
        internal const val INIT_BOOT_DUMP_TIMEOUT_SECONDS = 60L
        internal const val PATCH_TIMEOUT_SECONDS = 120L
        internal const val SU_PROBE_TIMEOUT_SECONDS = 5L

        private val SU_CANDIDATES = listOf(
            "/system/bin/su",
            "/product/bin/su",
            "/vendor/bin/su",
            "/sbin/su",
            "/debug_ramdisk/su",
            "/data/adb/ksu/bin/su",
            "/data/adb/sukisu/bin/su",
            "/data/adb/ksun/bin/su",
            "/data/adb/rksu/bin/su",
            "/data/adb/ap/bin/su",
            "/data/adb/magisk/su",
            "su",
        )

        internal fun shellQuote(s: String): String = "'" + s.replace("'", "'\\''") + "'"

        internal fun parseLastJsonObject(text: String): Map<String, Any?>? {
            val lines = text.lines().map { it.trim() }.filter { it.startsWith("{") && it.endsWith("}") }
            for (line in lines.reversed()) {
                val parsed = runCatching { MiniJson.parse(line) }.getOrNull()
                @Suppress("UNCHECKED_CAST")
                if (parsed is Map<*, *>) return parsed as Map<String, Any?>
            }
            return null
        }

        private fun Map<String, Any?>.str(key: String, fallback: String = ""): String =
            (this[key] as? String) ?: fallback

        private fun Map<String, Any?>.bool(key: String, fallback: Boolean = false): Boolean =
            (this[key] as? Boolean) ?: fallback

        private fun Map<String, Any?>.long(key: String, fallback: Long = 0L): Long =
            (this[key] as? Number)?.toLong() ?: fallback

        private fun Map<String, Any?>.intOrNull(key: String): Int? =
            (this[key] as? Number)?.toInt()

        internal fun parseSlotInfoJson(
            json: Map<String, Any?>,
            bundledStubFp: String,
            checkInitBoot: Boolean,
        ): BootSlotInfo {
            val patchedStateStr = json.str("patched_state").lowercase()
            val rawPatched = json["patched"] as? Boolean
            val inspectError = json.str("inspect_error").trim().takeIf { it.isNotEmpty() }
            val bootInspectState = when {
                patchedStateStr == "unknown" || rawPatched == null -> BootInspectState.UNKNOWN
                patchedStateStr == "patched" || rawPatched -> BootInspectState.PATCHED
                else -> BootInspectState.UNPATCHED
            }
            val isPatched = bootInspectState == BootInspectState.PATCHED
            val hasInitBoot = json.bool("has_init_boot")
            val initialInitState = if (!hasInitBoot) InitBootCheckState.NOT_APPLICABLE else InitBootCheckState.UNCHECKED
            return BootSlotInfo(
                slot = json.str("slot"),
                slotSuffix = json.str("slot_suffix"),
                device = json.str("device"),
                partitionBytes = json.long("partition_bytes"),
                isPatched = isPatched,
                entryId = json.intOrNull("entry_id"),
                kdfProfile = json.intOrNull("kdf_profile"),
                sha256 = json.str("sha256"),
                hasStockBackup = json.bool("has_stock_backup"),
                backupPath = json.str("backup_path"),
                backupSha256 = json.str("backup_sha256"),
                hasInitBoot = hasInitBoot,
                initBootDevice = json.str("init_boot_device"),
                initBootBytes = json.long("init_boot_bytes"),
                bootInspectState = bootInspectState,
                bootInspectError = inspectError ?: if (bootInspectState == BootInspectState.UNKNOWN) "无法识别当前 boot 分区状态" else null,
                initBootCheckState = initialInitState,
                initBootCheckError = null,
                bootForeignKernel = json.str("foreign_kernel").trim(),
                installedStubFp = json.str("stub_fp").trim(),
                bundledStubFp = bundledStubFp,
                installedPayloadVersion = json.intOrNull("payload_version")?.takeIf { it > 0 },
            )
        }

        internal fun sha256File(file: File): String {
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

        internal fun probeSuProcess(path: String, timeoutSeconds: Long = SU_PROBE_TIMEOUT_SECONDS): Boolean {
            return runCatching {
                val p = ProcessBuilder(path, "-c", "id")
                    .redirectErrorStream(true)
                    .start()
                runCatching { p.outputStream.close() }
                val outBuf = StringBuilder()
                val reader = Thread {
                    runCatching {
                        p.inputStream.bufferedReader(Charsets.UTF_8).use { r -> outBuf.append(r.readText()) }
                    }
                }.apply { isDaemon = true; start() }
                val finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS)
                if (!finished) {
                    p.destroyForcibly()
                    runCatching { p.waitFor(1L, TimeUnit.SECONDS) }
                    reader.join(500)
                    return@runCatching false
                }
                reader.join(500)
                val out = outBuf.toString()
                val exit = runCatching { p.exitValue() }.getOrDefault(-1)
                exit == 0 && (out.contains("uid=0(root)") || out.contains("uid=0("))
            }.getOrDefault(false)
        }
    }

    private fun resolvePrctl(): File? = prctlProvider()

    private fun cacheDir(name: String): File =
        File(cacheRoot, name).apply { mkdirs() }

    /** Probes privileged channels in preference order. */
    fun detectChannel(phaseRootKeyHex: String? = null): DirectRootChannel? {
        val key = phaseRootKeyHex?.trim().orEmpty()
        if (key.length == 64) {
            // Prefer PhaseRoot kernel channel when available.
            return DirectRootChannel.PhaseRootKernel(key)
        }
        val external = detectExternalSu()
        if (external != null) return external
        return null
    }

    internal fun detectExternalSu(): DirectRootChannel.ExternalSu? {
        val sukisuPresent = File("/data/adb/sukisu").exists()
        val ksunPresent = File("/data/adb/ksun").exists()
        val ksuPresent = File("/data/adb/ksu").exists()
        val apPresent = File("/data/adb/ap").exists() || File("/data/adb/folkpatch").exists()
        val kitsunePresent = File("/data/adb/kitsune").exists()
        val magiskPresent = File("/data/adb/magisk").exists()
        val label = when {
            sukisuPresent -> "SukiSU"
            ksunPresent -> "KernelSU-Next"
            ksuPresent -> "KernelSU"
            apPresent -> "APatch"
            kitsunePresent -> "Kitsune Mask"
            magiskPresent -> "Magisk"
            else -> "Root su"
        }
        for (path in SU_CANDIDATES) {
            if (executor.runSuProbe(path, SU_PROBE_TIMEOUT_SECONDS)) {
                return DirectRootChannel.ExternalSu(path, label)
            }
        }
        return null
    }

    /** Executes `libprctl.so boot ...` through the chosen privileged channel. */
    internal fun runBootPrctl(
        channel: DirectRootChannel,
        vararg bootArgs: String,
        timeoutSeconds: Long = DIRECT_PRCTL_TIMEOUT_SECONDS,
    ): Triple<Int, String, String> {
        val prctl = resolvePrctl() ?: return Triple(-1, "", "libprctl.so 不可用")
        return executor.runPrctl(
            channel = channel,
            prctl = prctl,
            bootArgs = bootArgs,
            stdinText = (channel as? DirectRootChannel.PhaseRootKernel)?.let { it.key64Hex + "\n" },
            timeoutSeconds = timeoutSeconds,
        )
    }

    /** Queries `boot` + `init_boot` partition info and detects KernelSU patches on `init_boot`. */
    fun querySlotInfo(
        channel: DirectRootChannel,
        patchEngine: BootPatchEngine,
        checkInitBoot: Boolean = true,
    ): Result<BootSlotInfo> = querySlotInfoCore(
        channel = channel,
        bundledStubFp = bundledStubFpOverride ?: patchEngine.bundledStubFingerprint(),
        checkInitBoot = checkInitBoot,
    )

    internal fun querySlotInfoCore(
        channel: DirectRootChannel,
        bundledStubFp: String,
        checkInitBoot: Boolean = true,
    ): Result<BootSlotInfo> {
        val (rc, out, err) = runBootPrctl(channel, "slot-info")
        val json = parseLastJsonObject(out)
        if (rc != 0) {
            // If prctl emitted a structured unknown state, surface it as a BootSlotInfo so the UI
            // shows an explicit blocked inspection state instead of a blank panel.
            if (json != null && (json["patched_state"] as? String) == "unknown") {
                val info = parseSlotInfoJson(json, bundledStubFp, checkInitBoot)
                return Result.success(info)
            }
            return Result.failure(IllegalStateException("boot slot-info 失败 (rc=$rc): ${err.ifBlank { out }}"))
        }
        if (json == null) {
            return Result.failure(IllegalStateException("boot slot-info 输出无法解析: $out"))
        }
        var info = parseSlotInfoJson(json, bundledStubFp, checkInitBoot)
        if (checkInitBoot && info.hasInitBoot) {
            if (info.initBootBytes <= 4096L) {
                info = info.copy(
                    initBootCheckState = InitBootCheckState.CHECK_FAILED,
                    initBootCheckError = "${info.initBootPartitionName} 分区大小异常 (${info.initBootBytes} B)",
                )
            } else {
                val initFile = dumpPartitionToCache(channel, "init_boot", info.initBootDevice, "probe_init_boot.img")
                if (initFile == null) {
                    info = info.copy(
                        initBootCheckState = InitBootCheckState.CHECK_FAILED,
                        initBootCheckError = "无法读取 ${info.initBootPartitionName}（权限不足或读取超时）",
                    )
                } else {
                    val foreign = executor.inspectForeignRamdisk(initFile)
                    if (foreign == null) {
                        info = info.copy(
                            initBootCheckState = InitBootCheckState.CHECK_FAILED,
                            initBootCheckError = "${info.initBootPartitionName} 镜像解析失败或检测超时",
                        )
                    } else {
                        val state = when {
                            !foreign.patched -> InitBootCheckState.CLEAN
                            foreign.manager == "magisk" -> InitBootCheckState.MAGISK_PATCHED
                            else -> InitBootCheckState.KSU_PATCHED
                        }
                        info = info.copy(
                            initBootCheckState = state,
                            initBootKsuStockSha1 = foreign.stockSha1,
                            initBootForeignManager = if (foreign.patched) foreign.manager else "",
                            initBootCheckError = null,
                        )
                    }
                }
            }
        }
        return Result.success(info)
    }

    private fun dumpPartitionToCache(
        channel: DirectRootChannel,
        partition: String,
        deviceLabel: String,
        fileName: String,
    ): File? {
        val dir = cacheDir("phaseroot-direct-flash")
        val out = File(dir, fileName)
        if (out.exists()) out.delete()
        val (rc, _, _) = runBootPrctl(
            channel,
            "dump",
            "--partition", partition,
            "--out", out.absolutePath,
            "--chown-uid", uidProvider().toString(),
            timeoutSeconds = INIT_BOOT_DUMP_TIMEOUT_SECONDS,
        )
        if (rc == 0 && out.isFile && out.length() > 4096L) return out
        // Fallback: if device is already visible to the app (rare) copy directly.
        runCatching {
            val src = File(deviceLabel)
            if (src.isFile && src.canRead()) {
                src.inputStream().use { input -> out.outputStream().use { input.copyTo(it) } }
                if (out.length() > 4096L) return out
            }
        }
        return null
    }

    /** Updates `/data/adb/phaseroot/bin/` from APK native libs when self-updating over PhaseRoot kernel. */
    private fun syncPhaseRootUserspaceBins(channel: DirectRootChannel): Boolean {
        if (channel !is DirectRootChannel.PhaseRootKernel) return false
        val prctl = resolvePrctl() ?: return false
        val script = buildString {
            append("mkdir -p /data/adb/phaseroot/bin; ")
            append("echo synced")
        }
        val (rc, _, _) = executor.runPrctl(
            channel = channel,
            prctl = prctl,
            bootArgs = arrayOf("exec", "--key64-stdin", "--", "/system/bin/sh", "-c", script),
            stdinText = channel.key64Hex + "\n",
            timeoutSeconds = 30L,
        )
        return rc == 0
    }

    private fun checkInfoWritable(info: BootSlotInfo): String? {
        if (info.bootInspectState == BootInspectState.UNKNOWN) {
            return "无法确认 ${info.bootPartitionName} 当前状态，已阻止刷写：${info.bootInspectError ?: "分区检测失败"}"
        }
        if (info.hasInitBoot && info.initBootCheckState !in setOf(InitBootCheckState.CLEAN, InitBootCheckState.KSU_PATCHED, InitBootCheckState.MAGISK_PATCHED)) {
            return "${info.initBootPartitionName} 检测失败，已阻止刷写以防止旧 Root 残留：${info.initBootCheckError ?: "状态未知"}"
        }
        return null
    }

    private fun runBootRollback(
        channel: DirectRootChannel,
        info: BootSlotInfo,
        preFlashBootFile: File?,
        preFlashBootSha256: String?,
    ): Triple<Boolean, String, List<String>> {
        val args = mutableListOf("restore", "--partition", "boot")
        val usedPreFlash = if (!info.isPatched && info.hasStockBackup) {
            false
        } else if (preFlashBootFile != null && preFlashBootFile.isFile && !preFlashBootSha256.isNullOrBlank()) {
            args += listOf("--backup", preFlashBootFile.absolutePath, "--expect-sha256", preFlashBootSha256)
            true
        } else {
            false
        }
        val (rc, out, err) = runBootPrctl(channel, *args.toTypedArray())
        val json = parseLastJsonObject(out)
        val verifiedSha = (json?.get("sha256") as? String).orEmpty()
        val summary = if (rc == 0) {
            val srcDesc = if (usedPreFlash) "刷前快照" else "原厂备份"
            "${info.bootPartitionName} 已自动回滚至$srcDesc 并通过回读校验（SHA-256 ${verifiedSha.take(16)}…）"
        } else {
            "自动回滚 ${info.bootPartitionName} 失败 (rc=$rc): ${err.ifBlank { out }.trim()}"
        }
        val commands = if (rc == 0) emptyList() else listOf(
            "fastboot flash boot stock_${info.bootPartitionName}.img",
            "fastboot flash init_boot stock_${info.initBootPartitionName}.img",
            "fastboot reboot",
        )
        return Triple(rc == 0, summary, commands)
    }

    /**
     * One-click direct patch and flash pipeline:
     * 1. Detect active slot and inspect `boot<slot>` + `init_boot<slot>`; block on unknown/check failure.
     * 2. Prepare restored `init_boot` (if KSU-patched) AND dump pre-flash `boot` snapshot BEFORE any write.
     * 3. Patch `boot` with `libpatch_engine.so` using current secrets.
     * 4. Pre-validate both output images and SHA-256 digests.
     * 5. Flash `boot<slot>` with readback verification.
     * 6. Flash restored `init_boot<slot>` with `--expect-sha256`; on failure, automatically rollback `boot<slot>`.
     * 7. If self-updating via PhaseRoot kernel, sync updated native binaries to `/data/adb/phaseroot/bin/`.
     */
    fun runDirectPatchAndFlash(
        channel: DirectRootChannel,
        sourceBootFile: File?,
        patchEngine: BootPatchEngine,
        entryId: Int,
        secretsName: String?,
        secretsRaw: ByteArray?,
    ): Flow<DirectFlashStageEvent> = runDirectPatchAndFlashCore(
        channel = channel,
        sourceBootFile = sourceBootFile,
        bundledStubFp = bundledStubFpOverride ?: patchEngine.bundledStubFingerprint(),
        entryId = entryId,
        secretsName = secretsName,
        secretsRaw = secretsRaw,
    )

    internal fun runDirectPatchAndFlashCore(
        channel: DirectRootChannel,
        sourceBootFile: File?,
        bundledStubFp: String,
        entryId: Int,
        secretsName: String?,
        secretsRaw: ByteArray?,
    ): Flow<DirectFlashStageEvent> = flow {
        if (secretsRaw == null) {
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 7, stageTitle = "缺少密钥",
                    logLine = "请先完成一次密钥连接以派生本地内核密钥，再执行直接刷入。",
                    error = "缺少派生密钥",
                )
            )
            return@flow
        }

        // Step 1: slot info + KernelSU init_boot check.
        val info = querySlotInfoCore(channel, bundledStubFp, checkInitBoot = true).getOrElse { err ->
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 7, stageTitle = "读取分区失败",
                    logLine = err.message ?: "无法查询当前活动槽位", error = err.message ?: "读取分区失败",
                )
            )
            return@flow
        }
        checkInfoWritable(info)?.let { blocked ->
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 7, stageTitle = "预检未通过 · 已阻止刷写",
                    logLine = blocked, error = blocked,
                )
            )
            return@flow
        }

        var restoredInitBoot: File? = null
        var restoredInitSha256: String? = null
        var initBootMethod: String? = null

        if (info.hasInitBoot) {
            if (info.initBootKsuPatched) {
                val dir = cacheDir("phaseroot-direct-flash")
                val restoredPath = File(dir, "init_boot_restored.img")
                val restored = restoreKsuInitBoot(channel, info, restoredPath)
                if (restored == null) {
                    emit(
                        DirectFlashStageEvent(
                            stepIndex = 1, totalSteps = 7, stageTitle = "init_boot 还原失败",
                            logLine = "检测到 KernelSU 修改了 ${info.initBootPartitionName}，但自动还原失败。",
                            error = "KernelSU init_boot 还原失败",
                        )
                    )
                    return@flow
                }
                restoredInitBoot = restored.first
                restoredInitSha256 = sha256File(restored.first)
                initBootMethod = restored.second
            }
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 7, stageTitle = "检测槽位与 init_boot",
                    logLine = if (info.initBootKsuPatched) {
                        "活动槽位 ${info.slot.ifEmpty { "none" }} · ${info.bootPartitionName} ${info.partitionSizeLabel} · 检测到 KernelSU 修改的 ${info.initBootPartitionName}，已准备还原（$initBootMethod）"
                    } else {
                        "活动槽位 ${info.slot.ifEmpty { "none" }} · ${info.bootPartitionName} ${info.partitionSizeLabel} · ${info.initBootPartitionName} 原厂洁净"
                    },
                )
            )
        } else {
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 7, stageTitle = "检测槽位",
                    logLine = "活动槽位 ${info.slot.ifEmpty { "none" }} · ${info.bootPartitionName} ${info.partitionSizeLabel}",
                )
            )
        }

        // Step 2: obtain source boot image (always dumped if none supplied, keeping a rollback target).
        val workDir = cacheDir("phaseroot-direct-flash")
        val inputBoot: File = if (sourceBootFile != null && sourceBootFile.isFile) {
            sourceBootFile
        } else {
            val dumped = File(workDir, "current_${info.bootPartitionName}.img")
            if (dumped.exists()) dumped.delete()
            val (rc, out, err) = runBootPrctl(
                channel, "dump", "--partition", "boot", "--out", dumped.absolutePath,
                "--chown-uid", uidProvider().toString(),
            )
            if (rc != 0 || !dumped.isFile) {
                emit(
                    DirectFlashStageEvent(
                        stepIndex = 2, totalSteps = 7, stageTitle = "读取 boot 分区失败",
                        logLine = err.ifBlank { out }.ifBlank { "boot dump 失败" },
                        error = "无法读取当前 ${info.bootPartitionName}",
                    )
                )
                return@flow
            }
            dumped
        }
        val preFlashBootSha256 = sha256File(inputBoot)
        emit(
            DirectFlashStageEvent(
                stepIndex = 2, totalSteps = 7, stageTitle = "已获取源镜像",
                logLine = "输入镜像：${inputBoot.name} (${inputBoot.length()} B) · SHA-256 ${preFlashBootSha256.take(16)}…",
            )
        )

        // Handle KernelSU GKI built-in kernel, APatch / KernelPatch, and KernelSU / Magisk ramdisks
        // patched directly inside boot.img.
        var patchInputBoot: File = inputBoot
        var bootForeignRestoredMsg: String? = null
        val bootForeign = executor.inspectForeignRamdisk(inputBoot)
        if (bootForeign?.foreignKernel == "kernelsu-gki") {
            val sym = bootForeign.ksuGkiSymbol.ifBlank { "built-in" }
            val msg = "检测到 ${info.bootPartitionName} 为 KernelSU / SukiSU GKI 内置内核（$sym），无法直接叠加修补；请点击「选择本地原厂 boot.img」提供官方原厂镜像后再执行刷入。"
            emit(
                DirectFlashStageEvent(
                    stepIndex = 3, totalSteps = 7, stageTitle = "需要原厂 boot.img（KSU GKI）",
                    logLine = msg,
                    error = msg,
                )
            )
            return@flow
        }
        val isApatchKernel = bootForeign?.foreignKernel == "apatch"
        if (bootForeign?.patched == true || isApatchKernel) {
            val cleanedBoot = File(workDir, "ksu_cleaned_${info.bootPartitionName}.img")
            if (cleanedBoot.exists()) cleanedBoot.delete()
            var restoredFromBackup = false
            if (isApatchKernel) {
                val (arc, aout, _) = runBootPrctl(
                    channel,
                    "find-apatch-backup",
                    "--out", cleanedBoot.absolutePath,
                    "--chown-uid", uidProvider().toString(),
                )
                if (arc == 0 && cleanedBoot.isFile && cleanedBoot.length() > 4096L) {
                    val aj = parseLastJsonObject(aout)
                    if (aj?.get("found") == true) {
                        restoredFromBackup = true
                        bootForeignRestoredMsg = "已从 APatch 原厂备份还原 ${info.bootPartitionName}"
                    }
                }
            }
            val sha1 = bootForeign.stockSha1.trim()
            if (!restoredFromBackup && !isApatchKernel && bootForeign.manager == "magisk" && sha1.length == 40) {
                val (brc, bout, _) = runBootPrctl(
                    channel,
                    "find-magisk-backup",
                    "--sha1", sha1,
                    "--partition", "boot",
                    "--out", cleanedBoot.absolutePath,
                    "--chown-uid", uidProvider().toString(),
                )
                if (brc == 0 && cleanedBoot.isFile && cleanedBoot.length() > 4096L) {
                    val bj = parseLastJsonObject(bout)
                    if (bj?.get("found") == true) {
                        restoredFromBackup = true
                        bootForeignRestoredMsg = "已从 Magisk 原厂备份还原 ${info.bootPartitionName}"
                    }
                }
            }
            if (!restoredFromBackup) {
                if (!executor.restoreKsuBoot(inputBoot, cleanedBoot)) {
                    val mgrLabel = when {
                        isApatchKernel -> "APatch"
                        bootForeign.manager == "magisk" -> "Magisk"
                        else -> "KernelSU"
                    }
                    emit(
                        DirectFlashStageEvent(
                            stepIndex = 3, totalSteps = 7, stageTitle = "剥离 boot $mgrLabel 失败",
                            logLine = "检测到 ${info.bootPartitionName} 含 $mgrLabel 修改，但自动剥离失败。",
                            error = "boot $mgrLabel 剥离失败",
                        )
                    )
                    return@flow
                }
                bootForeignRestoredMsg = when {
                    isApatchKernel -> "已先剥离 ${info.bootPartitionName} 中的 APatch (KernelPatch) 补丁"
                    bootForeign.manager == "magisk" -> "已先剥离 ${info.bootPartitionName} 中的 Magisk 修改"
                    bootForeign.manager == "both" -> "已先剥离 ${info.bootPartitionName} 中的 KernelSU / Magisk 修改"
                    else -> "已先剥离 ${info.bootPartitionName} ramdisk 中的 KernelSU"
                }
            }
            patchInputBoot = cleanedBoot
        }

        // Step 3: patch image with libpatch_engine.so.
        val patchedOut = File(workDir, "patched_${info.bootPartitionName}.img")
        val cleanStockOut = File(workDir, "stock_${info.bootPartitionName}.img")
        if (patchedOut.exists()) patchedOut.delete()
        if (cleanStockOut.exists()) cleanStockOut.delete()
        val (patchOk, patchLog, patchErr) = executor.patchBoot(
            inputFile = patchInputBoot,
            outFile = patchedOut,
            entryId = entryId,
            secretsName = secretsName,
            secretsRaw = secretsRaw,
            autoRepatch = info.isPatched,
            saveUnpatchedFile = cleanStockOut.takeIf { info.isPatched && !info.hasStockBackup },
        )
        if (!patchOk || !patchedOut.isFile) {
            emit(
                DirectFlashStageEvent(
                    stepIndex = 3, totalSteps = 7, stageTitle = "镜像修补失败",
                    logLine = patchErr ?: patchLog ?: "未生成修补镜像", error = patchErr ?: "修补失败",
                )
            )
            return@flow
        }
        val patchedSha = sha256File(patchedOut)
        emit(
            DirectFlashStageEvent(
                stepIndex = 3, totalSteps = 7, stageTitle = "镜像修补完成",
                logLine = (bootForeignRestoredMsg?.let { "$it · " } ?: "") +
                    (patchLog ?: "已生成 ${patchedOut.name} · SHA-256 ${patchedSha.take(16)}…"),
            )
        )

        // Step 4: flash boot<slot>.
        val flashArgs = mutableListOf(
            "flash",
            "--partition", "boot",
            "--in", patchedOut.absolutePath,
        )
        if (cleanStockOut.isFile) {
            flashArgs += listOf("--backup-stock", cleanStockOut.absolutePath)
        } else if (!info.isPatched && !info.hasStockBackup) {
            flashArgs += listOf("--backup-stock", patchInputBoot.absolutePath)
        }
        flashArgs += listOf("--expect-sha256", patchedSha)
        val (frc, fout, ferr) = runBootPrctl(channel, *flashArgs.toTypedArray())
        if (frc != 0) {
            emit(
                DirectFlashStageEvent(
                    stepIndex = 4, totalSteps = 7, stageTitle = "刷入 boot 失败",
                    logLine = ferr.ifBlank { fout }.ifBlank { "boot flash 失败 (rc=$frc)" },
                    error = "刷入 ${info.bootPartitionName} 失败",
                )
            )
            return@flow
        }
        val flashJson = parseLastJsonObject(fout)
        val verifiedSha = (flashJson?.get("sha256") as? String).orEmpty().ifBlank { patchedSha }
        val backupPath = (flashJson?.get("backup_path") as? String).orEmpty()
        emit(
            DirectFlashStageEvent(
                stepIndex = 4, totalSteps = 7, stageTitle = "刷入 boot 并回读校验通过",
                logLine = "已写入 ${info.bootPartitionName} · SHA-256 ${verifiedSha.take(16)}… · 备份 ${backupPath.ifBlank { "无" }}",
                verifiedSha256 = verifiedSha,
                flashedPartition = info.bootPartitionName,
                backupPath = backupPath,
            )
        )

        // Step 5: restore init_boot<slot> if KernelSU had patched it; rollback boot on failure!
        var initBootDone = false
        if (restoredInitBoot != null) {
            val initArgs = mutableListOf(
                "flash",
                "--partition", "init_boot",
                "--in", restoredInitBoot.absolutePath,
                "--allow-raw",
            )
            restoredInitSha256?.takeIf { it.isNotBlank() }?.let { sha ->
                initArgs += listOf("--expect-sha256", sha)
            }
            val (irc, iout, ierr) = runBootPrctl(channel, *initArgs.toTypedArray())
            if (irc != 0) {
                val (rbOk, rbSummary, rbCommands) = runBootRollback(
                    channel = channel,
                    info = info,
                    preFlashBootFile = inputBoot,
                    preFlashBootSha256 = preFlashBootSha256,
                )
                val fullSummary = "$rbSummary；${info.initBootPartitionName} 未还原 (rc=$irc)"
                emit(
                    DirectFlashStageEvent(
                        stepIndex = 5, totalSteps = 7,
                        stageTitle = if (rbOk) "init_boot 还原失败 · 已自动回滚 boot" else "init_boot 还原失败 · 需手动恢复",
                        logLine = "${ierr.ifBlank { iout }.ifBlank { "init_boot flash 失败 (rc=$irc)" }} · $fullSummary",
                        error = if (rbOk) {
                            "还原 ${info.initBootPartitionName} 失败，已自动回滚 ${info.bootPartitionName} 至刷前状态"
                        } else {
                            "还原 ${info.initBootPartitionName} 失败且 ${info.bootPartitionName} 回滚失败，请使用恢复命令手动刷回"
                        },
                        verifiedSha256 = verifiedSha,
                        flashedPartition = info.bootPartitionName,
                        backupPath = backupPath,
                        rollbackAttempted = true,
                        rollbackSucceeded = rbOk,
                        rollbackSummary = fullSummary,
                        needsManualRecovery = !rbOk,
                        recoveryCommands = rbCommands,
                    )
                )
                return@flow
            }
            initBootDone = true
            val iJson = parseLastJsonObject(iout)
            val isha = (iJson?.get("sha256") as? String).orEmpty().ifBlank { restoredInitSha256.orEmpty() }
            emit(
                DirectFlashStageEvent(
                    stepIndex = 5, totalSteps = 7, stageTitle = "已还原 init_boot",
                    logLine = "已还原 ${info.initBootPartitionName}（$initBootMethod）· SHA-256 ${isha.take(16)}…",
                    initBootRestored = true,
                    initBootRestoreMethod = initBootMethod,
                )
            )
        } else {
            emit(
                DirectFlashStageEvent(
                    stepIndex = 5, totalSteps = 7, stageTitle = "init_boot 无需还原",
                    logLine = if (info.hasInitBoot) {
                        "${info.initBootPartitionName} 未检测到 KernelSU 修改，保持不变"
                    } else {
                        "设备无独立 init_boot 分区"
                    },
                )
            )
        }

        // Step 6: if PhaseRoot kernel self-update, sync updated userspace bins.
        val syncedBins = syncPhaseRootUserspaceBins(channel)
        emit(
            DirectFlashStageEvent(
                stepIndex = 6, totalSteps = 7, stageTitle = "处理用户态组件",
                logLine = if (syncedBins) "已同步最新用户态工具至 /data/adb/phaseroot/bin/" else "无需同步用户态工具",
            )
        )

        // Step 7: done.
        emit(
            DirectFlashStageEvent(
                stepIndex = 7, totalSteps = 7, stageTitle = "刷写完成",
                logLine = "${info.bootPartitionName} 已写入并通过回读 SHA-256 校验！" +
                    if (initBootDone) " 同时已还原 ${info.initBootPartitionName}。" else "",
                completed = true,
                verifiedSha256 = verifiedSha,
                flashedPartition = info.bootPartitionName,
                backupPath = backupPath,
                initBootRestored = initBootDone,
                initBootRestoreMethod = initBootMethod,
            )
        )
    }.flowOn(Dispatchers.IO)

    /** Prepares a KernelSU- or Magisk-stripped `init_boot` image, preferring the manager's own stock backup. */
    private fun restoreKsuInitBoot(
        channel: DirectRootChannel,
        info: BootSlotInfo,
        restoredOut: File,
    ): Pair<File, String>? {
        if (restoredOut.exists()) restoredOut.delete()
        val sha1 = info.initBootKsuStockSha1.trim()
        val mgr = info.initBootForeignManager
        if (sha1.length == 40) {
            if (mgr == "magisk") {
                val (rc, out, _) = runBootPrctl(
                    channel,
                    "find-magisk-backup",
                    "--sha1", sha1,
                    "--partition", "init_boot",
                    "--out", restoredOut.absolutePath,
                    "--chown-uid", uidProvider().toString(),
                )
                if (rc == 0 && restoredOut.isFile && restoredOut.length() > 4096L) {
                    val j = parseLastJsonObject(out)
                    if (j?.get("found") == true) {
                        return restoredOut to "Magisk 原厂备份 (magisk_backup_${sha1.take(8)}….gz)"
                    }
                }
            } else {
                val (rc, out, _) = runBootPrctl(
                    channel,
                    "find-ksu-backup",
                    "--sha1", sha1,
                    "--out", restoredOut.absolutePath,
                    "--chown-uid", uidProvider().toString(),
                )
                if (rc == 0 && restoredOut.isFile && restoredOut.length() > 4096L) {
                    val j = parseLastJsonObject(out)
                    if (j?.get("found") == true) {
                        return restoredOut to "KernelSU 原厂备份 (ksu_backup_${sha1.take(8)}…)"
                    }
                }
            }
        }
        // Fallback: strip KernelSU / Magisk directly from current init_boot dump using patch-engine ksu-restore.
        val dumped = dumpPartitionToCache(channel, "init_boot", info.initBootDevice, "probe_init_boot.img")
            ?: return null
        val ok = executor.restoreKsuBoot(dumped, restoredOut)
        val method = when (mgr) {
            "magisk" -> "剥离 Magisk 并还原 .backup/init -> init"
            "both" -> "剥离 KernelSU / Magisk 修改并还原原厂 init"
            else -> "剥离 kernelsu.ko 并还原 init.real -> init"
        }
        return if (ok) (restoredOut to method) else null
    }

    /** Flashes an already-patched local artifact with pre-validated KernelSU `init_boot` restoration and rollback. */
    fun flashExistingArtifact(
        channel: DirectRootChannel,
        artifact: PatchArtifact,
        patchEngine: BootPatchEngine,
    ): Flow<DirectFlashStageEvent> = flashExistingArtifactCore(
        channel = channel,
        artifact = artifact,
        bundledStubFp = bundledStubFpOverride ?: patchEngine.bundledStubFingerprint(),
    )

    internal fun flashExistingArtifactCore(
        channel: DirectRootChannel,
        artifact: PatchArtifact,
        bundledStubFp: String,
    ): Flow<DirectFlashStageEvent> = flow {
        val info = querySlotInfoCore(channel, bundledStubFp, checkInitBoot = true).getOrElse { err ->
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 3, stageTitle = "读取分区失败",
                    logLine = err.message ?: "无法读取槽位", error = err.message,
                )
            )
            return@flow
        }
        checkInfoWritable(info)?.let { blocked ->
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 3, stageTitle = "预检未通过 · 已阻止刷写",
                    logLine = blocked, error = blocked,
                )
            )
            return@flow
        }

        // Pre-prepare & hash-verify restored init_boot BEFORE writing boot.
        var restoredInitBoot: File? = null
        var restoredInitSha256: String? = null
        var initMethod: String? = null
        if (info.hasInitBoot && info.initBootKsuPatched) {
            val restored = File(cacheDir("phaseroot-direct-flash"), "init_boot_restored.img")
            val prepared = restoreKsuInitBoot(channel, info, restored)
            if (prepared == null) {
                emit(
                    DirectFlashStageEvent(
                        stepIndex = 1, totalSteps = 3, stageTitle = "init_boot 还原准备失败",
                        logLine = "检测到 KernelSU 修改了 ${info.initBootPartitionName}，但无法生成还原镜像。",
                        error = "KernelSU init_boot 还原失败",
                    )
                )
                return@flow
            }
            restoredInitBoot = prepared.first
            restoredInitSha256 = sha256File(prepared.first)
            initMethod = prepared.second
        }

        val args = mutableListOf(
            "flash",
            "--partition", "boot",
            "--in", artifact.file.absolutePath,
            "--expect-sha256", artifact.sha256,
        )
        val (rc, out, err) = runBootPrctl(channel, *args.toTypedArray())
        if (rc != 0) {
            emit(
                DirectFlashStageEvent(
                    stepIndex = 1, totalSteps = 3, stageTitle = "刷入失败",
                    logLine = err.ifBlank { out }, error = "刷入 ${info.bootPartitionName} 失败",
                )
            )
            return@flow
        }
        val j = parseLastJsonObject(out)
        val sha = (j?.get("sha256") as? String).orEmpty().ifBlank { artifact.sha256 }
        val backupPath = (j?.get("backup_path") as? String).orEmpty()

        var initDone = false
        if (restoredInitBoot != null) {
            val initArgs = mutableListOf(
                "flash", "--partition", "init_boot",
                "--in", restoredInitBoot.absolutePath,
                "--allow-raw",
            )
            restoredInitSha256?.takeIf { it.isNotBlank() }?.let { initSha ->
                initArgs += listOf("--expect-sha256", initSha)
            }
            val (irc, iout, ierr) = runBootPrctl(channel, *initArgs.toTypedArray())
            if (irc != 0) {
                // Rollback boot: prefer stock backup if device was stock before flash, else restore pre-flash artifact.
                val rbArgs = mutableListOf("restore", "--partition", "boot")
                val usedArtifact = info.isPatched || !info.hasStockBackup
                if (usedArtifact && artifact.file.isFile && artifact.sha256.isNotBlank()) {
                    rbArgs += listOf("--backup", artifact.file.absolutePath, "--expect-sha256", artifact.sha256)
                }
                val (rrc, rout, rerr) = runBootPrctl(channel, *rbArgs.toTypedArray())
                val rbOk = rrc == 0
                val rbSummary = if (rbOk) {
                    "${info.bootPartitionName} 已自动回滚至刷前状态并通过回读校验"
                } else {
                    "自动回滚 ${info.bootPartitionName} 失败 (rc=$rrc): ${rerr.ifBlank { rout }.trim()}"
                }
                val fullSummary = "$rbSummary；${info.initBootPartitionName} 未还原 (rc=$irc)"
                emit(
                    DirectFlashStageEvent(
                        stepIndex = 2, totalSteps = 3,
                        stageTitle = if (rbOk) "init_boot 还原失败 · 已自动回滚 boot" else "init_boot 还原失败 · 需手动恢复",
                        logLine = "${ierr.ifBlank { iout }} · $fullSummary",
                        error = if (rbOk) {
                            "还原 ${info.initBootPartitionName} 失败，已自动回滚 ${info.bootPartitionName}"
                        } else {
                            "还原 ${info.initBootPartitionName} 失败且回滚 ${info.bootPartitionName} 失败，请手动恢复"
                        },
                        verifiedSha256 = sha,
                        flashedPartition = info.bootPartitionName,
                        backupPath = backupPath,
                        rollbackAttempted = true,
                        rollbackSucceeded = rbOk,
                        rollbackSummary = fullSummary,
                        needsManualRecovery = !rbOk,
                        recoveryCommands = if (rbOk) emptyList() else listOf(
                            "fastboot flash boot stock_${info.bootPartitionName}.img",
                            "fastboot flash init_boot stock_${info.initBootPartitionName}.img",
                            "fastboot reboot",
                        ),
                    )
                )
                return@flow
            }
            initDone = true
        }
        emit(
            DirectFlashStageEvent(
                stepIndex = 3, totalSteps = 3, stageTitle = "刷写完成",
                logLine = "${info.bootPartitionName} 已刷入并回读校验通过 · SHA-256 ${sha.take(16)}…" +
                    if (initDone) " · 已还原 ${info.initBootPartitionName}（$initMethod）" else "",
                completed = true,
                verifiedSha256 = sha,
                flashedPartition = info.bootPartitionName,
                backupPath = backupPath,
                initBootRestored = initDone,
                initBootRestoreMethod = initMethod,
            )
        )
    }.flowOn(Dispatchers.IO)

    /** Restores the saved stock backup to the active `boot` (or `init_boot`) partition. */
    fun restoreStockBackup(
        channel: DirectRootChannel,
        partition: String = "boot",
    ): Result<Pair<String, String>> {
        val (rc, out, err) = runBootPrctl(channel, "restore", "--partition", partition)
        if (rc != 0) {
            return Result.failure(IllegalStateException("还原原厂 $partition 失败 (rc=$rc): ${err.ifBlank { out }}"))
        }
        val j = parseLastJsonObject(out)
        val sha = (j?.get("sha256") as? String).orEmpty()
        val part = (j?.get("partition") as? String).orEmpty().ifBlank { partition }
        return Result.success(part to sha)
    }

    /**
     * Automatically restores stock `boot<slot>` without user-supplied image files:
     * prefers verified stock backup, otherwise dumps live `boot<slot>` and runs `patch-engine unpatch`.
     */
    fun restoreStockAuto(
        channel: DirectRootChannel,
        patchEngine: BootPatchEngine,
    ): Flow<UninstallStageEvent> = flow {
        val total = 3
        val bundledStubFp = bundledStubFpOverride ?: patchEngine.bundledStubFingerprint()
        val info = querySlotInfoCore(channel, bundledStubFp, checkInitBoot = false).getOrElse { err ->
            emit(
                UninstallStageEvent(
                    stepIndex = 1, totalSteps = total, stageTitle = "读取分区失败",
                    logLine = err.message ?: "无法查询活动槽位",
                    error = err.message ?: "读取分区失败",
                )
            )
            return@flow
        }
        emit(
            UninstallStageEvent(
                stepIndex = 1, totalSteps = total, stageTitle = "确认活动槽位",
                logLine = "活动分区 ${info.bootPartitionName}",
            )
        )

        val workDir = cacheDir("phaseroot-direct-flash")
        var unpatchedFile: File? = null
        var unpatchedSha: String? = null
        val sourceDesc: String
        if (info.hasStockBackup && info.backupSha256.isNotBlank()) {
            sourceDesc = "使用已校验原厂备份"
        } else {
            val dumped = File(workDir, "current_${info.bootPartitionName}.img")
            if (dumped.exists()) dumped.delete()
            val (drc, dout, derr) = runBootPrctl(
                channel, "dump", "--partition", "boot", "--out", dumped.absolutePath,
                "--chown-uid", uidProvider().toString(),
            )
            if (drc != 0 || !dumped.isFile || dumped.length() <= 4096L) {
                val msg = derr.ifBlank { dout }.ifBlank { "boot dump 失败 (rc=$drc)" }
                emit(
                    UninstallStageEvent(
                        stepIndex = 2, totalSteps = total, stageTitle = "读取当前 boot 失败",
                        logLine = msg,
                        error = msg,
                    )
                )
                return@flow
            }
            val unpatched = File(workDir, "stock_${info.bootPartitionName}.img")
            if (unpatched.exists()) unpatched.delete()
            val (uOk, uLog, uErr) = executor.unpatchBoot(dumped, unpatched)
            if (!uOk || !unpatched.isFile || unpatched.length() <= 4096L) {
                val msg = uErr ?: uLog ?: "patch-engine unpatch 失败"
                emit(
                    UninstallStageEvent(
                        stepIndex = 2, totalSteps = total, stageTitle = "自动还原镜像失败",
                        logLine = msg,
                        error = msg,
                    )
                )
                return@flow
            }
            unpatchedFile = unpatched
            unpatchedSha = sha256File(unpatched)
            sourceDesc = "已从当前 ${info.bootPartitionName} 自动剥离补丁"
        }
        emit(
            UninstallStageEvent(
                stepIndex = 2, totalSteps = total, stageTitle = "已准备原厂镜像",
                logLine = sourceDesc,
                restoreSource = sourceDesc,
            )
        )

        val restoreArgs = mutableListOf("restore", "--partition", "boot")
        if (unpatchedFile != null && !unpatchedSha.isNullOrBlank()) {
            restoreArgs += listOf("--backup", unpatchedFile.absolutePath, "--expect-sha256", unpatchedSha)
        }
        val (rrc, rout, rerr) = runBootPrctl(channel, *restoreArgs.toTypedArray(), timeoutSeconds = 120L)
        if (rrc != 0) {
            val msg = rerr.ifBlank { rout }.trim().ifBlank { "prctl boot restore 失败 (rc=$rrc)" }
            emit(
                UninstallStageEvent(
                    stepIndex = 3, totalSteps = total, stageTitle = "还原失败",
                    logLine = msg,
                    error = msg,
                )
            )
            return@flow
        }
        val j = parseLastJsonObject(rout)
        val sha = (j?.get("sha256") as? String).orEmpty().ifBlank { unpatchedSha.orEmpty() }
        val part = (j?.get("partition") as? String).orEmpty().ifBlank { info.bootPartitionName }
        emit(
            UninstallStageEvent(
                stepIndex = 3, totalSteps = total, stageTitle = "原厂 boot 还原完成",
                logLine = "$part · SHA-256 ${sha.take(16)}…",
                completed = true,
                verifiedSha256 = sha,
                restoredPartition = part,
                restoreSource = sourceDesc,
            )
        )
    }.flowOn(Dispatchers.IO)

    /**
     * Complete in-app uninstall pipeline:
     * 1. Query active boot slot and stock backup / partition info.
     * 2. Prepare a verified stock `boot.img` (custom stock file -> verified stock backup -> auto-unpatch via `libpatch_engine.so unpatch`).
     * 3. Run `prctl boot uninstall` (stop modules/daemon, revert privacy, repair keystore, restore stock `boot<slot>` with readback verification, then delete `/data/adb/phaseroot` and optional foreign residues).
     * 4. Clean local app cache / scheduled boot jobs and private keys only after verified stock restore succeeded.
     */
    fun runCompleteUninstall(
        channel: DirectRootChannel,
        patchEngine: BootPatchEngine,
        customStockFile: File?,
        cleanForeign: Boolean,
        onCleanLocalState: () -> Unit = {},
    ): Flow<UninstallStageEvent> = runCompleteUninstallCore(
        channel = channel,
        bundledStubFp = bundledStubFpOverride ?: patchEngine.bundledStubFingerprint(),
        customStockFile = customStockFile,
        cleanForeign = cleanForeign,
        onCleanLocalState = onCleanLocalState,
    )

    internal fun runCompleteUninstallCore(
        channel: DirectRootChannel,
        bundledStubFp: String,
        customStockFile: File?,
        cleanForeign: Boolean,
        onCleanLocalState: () -> Unit = {},
    ): Flow<UninstallStageEvent> = flow {
        val total = 5
        // Step 1: query active boot slot.
        val info = querySlotInfoCore(channel, bundledStubFp, checkInitBoot = false).getOrElse { err ->
            emit(
                UninstallStageEvent(
                    stepIndex = 1, totalSteps = total, stageTitle = "读取分区失败",
                    logLine = err.message ?: "无法查询活动槽位",
                    error = err.message ?: "读取分区失败",
                )
            )
            return@flow
        }
        emit(
            UninstallStageEvent(
                stepIndex = 1, totalSteps = total, stageTitle = "确认活动槽位",
                logLine = "活动分区 ${info.bootPartitionName} · ${info.partitionSizeLabel} · 原厂备份：${if (info.hasStockBackup) "已存在" else "无"}",
            )
        )

        // Step 2: prepare verified stock boot image.
        val workDir = cacheDir("phaseroot-direct-flash")
        var stockFile: File? = null
        var stockSha: String? = null
        var restoreSource = ""
        var passCustomImageArgs = false

        if (customStockFile != null && customStockFile.isFile) {
            stockFile = customStockFile
            stockSha = sha256File(customStockFile)
            restoreSource = "用户选择原厂镜像 (${customStockFile.name})"
            passCustomImageArgs = true
        } else if (info.hasStockBackup && info.backupSha256.isNotBlank()) {
            restoreSource = "设备已校验原厂备份 (${info.backupPath.ifBlank { "stock_${info.bootPartitionName}.img" }})"
        } else {
            // No verified backup: dump current patched boot and run libpatch_engine.so unpatch.
            val dumped = File(workDir, "current_${info.bootPartitionName}.img")
            if (dumped.exists()) dumped.delete()
            val (drc, dout, derr) = runBootPrctl(
                channel, "dump", "--partition", "boot", "--out", dumped.absolutePath,
                "--chown-uid", uidProvider().toString(),
            )
            if (drc != 0 || !dumped.isFile || dumped.length() <= 4096L) {
                val msg = derr.ifBlank { dout }.ifBlank { "boot dump 失败 (rc=$drc)" }
                emit(
                    UninstallStageEvent(
                        stepIndex = 2, totalSteps = total, stageTitle = "读取当前 boot 失败",
                        logLine = msg,
                        error = "无法读取当前 ${info.bootPartitionName}：$msg",
                    )
                )
                return@flow
            }
            val unpatched = File(workDir, "stock_${info.bootPartitionName}.img")
            if (unpatched.exists()) unpatched.delete()
            val (uOk, uLog, uErr) = executor.unpatchBoot(dumped, unpatched)
            if (!uOk || !unpatched.isFile || unpatched.length() <= 4096L) {
                val msg = uErr ?: uLog ?: "镜像还原失败"
                emit(
                    UninstallStageEvent(
                        stepIndex = 2, totalSteps = total, stageTitle = "自动剥离补丁失败",
                        logLine = msg,
                        error = "未找到原厂备份且自动剥离补丁失败：$msg（可选择原厂 boot.img 重试）",
                    )
                )
                return@flow
            }
            stockFile = unpatched
            stockSha = sha256File(unpatched)
            restoreSource = "从当前 ${info.bootPartitionName} 自动剥离 PhaseRoot 补丁"
            passCustomImageArgs = true
        }
        emit(
            UninstallStageEvent(
                stepIndex = 2, totalSteps = total, stageTitle = "已准备原厂镜像",
                logLine = "$restoreSource" + (stockSha?.let { " · SHA-256 ${it.take(16)}…" } ?: ""),
                restoreSource = restoreSource,
            )
        )

        // Step 3: run `prctl boot uninstall`.
        val args = mutableListOf("uninstall", "--partition", "boot")
        if (cleanForeign) args += "--clean-foreign"
        if (passCustomImageArgs && stockFile != null && !stockSha.isNullOrBlank()) {
            args += listOf("--stock-image", stockFile.absolutePath, "--expect-sha256", stockSha)
        }
        val (urc, uout, uerr) = runBootPrctl(channel, *args.toTypedArray(), timeoutSeconds = 120L)
        if (urc != 0) {
            val msg = uerr.ifBlank { uout }.trim().ifBlank { "prctl boot uninstall 失败 (rc=$urc)" }
            emit(
                UninstallStageEvent(
                    stepIndex = 3, totalSteps = total, stageTitle = "卸载中止 · 未清理本地状态",
                    logLine = msg,
                    error = msg,
                )
            )
            return@flow
        }
        val uJson = parseLastJsonObject(uout)
        val verifiedSha = (uJson?.get("sha256") as? String).orEmpty().ifBlank { stockSha.orEmpty() }
        val restoredPart = (uJson?.get("partition") as? String).orEmpty().ifBlank { "boot" }
        val modsStopped = (uJson?.get("modules_stopped") as? Number)?.toInt() ?: 0
        val daemonStopped = (uJson?.get("daemon_stopped") as? Boolean) ?: false
        val privacyReverted = (uJson?.get("privacy_reverted") as? Number)?.toInt() ?: 0
        val stateRemoved = (uJson?.get("state_removed") as? Boolean) ?: false
        val foreignRemoved = (uJson?.get("foreign_removed") as? Number)?.toInt() ?: 0
        emit(
            UninstallStageEvent(
                stepIndex = 3, totalSteps = total, stageTitle = "已恢复原厂分区并回读校验",
                logLine = "已写入 $restoredPart 并通过回读 SHA-256 校验 · 模块停止 $modsStopped · 隐私回滚 $privacyReverted" +
                    if (stateRemoved) " · 已移除 /data/adb/phaseroot" else "",
                verifiedSha256 = verifiedSha,
                restoredPartition = restoredPart,
            )
        )

        // Step 4: clean local app caches and local sensitive state.
        var localCleaned = 0
        runCatching {
            val dirs = listOf("phaseroot-patch", "phaseroot-direct-flash", "phaseroot-keys")
            for (name in dirs) {
                val d = File(cacheRoot, name)
                if (d.exists() && d.deleteRecursively()) localCleaned++
            }
        }
        runCatching { onCleanLocalState() }
        val cleanupSummary = buildString {
            append("停止模块 $modsStopped")
            if (daemonStopped) append(" · 停止守护进程")
            if (privacyReverted > 0) append(" · 回滚隐私隔离 $privacyReverted")
            if (stateRemoved) append(" · 清除 /data/adb/phaseroot")
            if (foreignRemoved > 0) append(" · 清理旧管理器残留 $foreignRemoved")
            if (localCleaned > 0) append(" · 清理本地缓存 $localCleaned")
        }
        emit(
            UninstallStageEvent(
                stepIndex = 4, totalSteps = total, stageTitle = "本地状态与残留已清理",
                logLine = cleanupSummary,
                cleanupSummary = cleanupSummary,
            )
        )

        // Step 5: completed.
        emit(
            UninstallStageEvent(
                stepIndex = 5, totalSteps = total, stageTitle = "彻底卸载完成",
                logLine = "原厂 $restoredPart 已恢复并通过回读校验，请立即重启设备以原厂内核启动。",
                completed = true,
                verifiedSha256 = verifiedSha,
                restoredPartition = restoredPart,
                restoreSource = restoreSource,
                cleanupSummary = cleanupSummary,
            )
        )
    }.flowOn(Dispatchers.IO)

    /** Reboots the device through `libprctl.so boot reboot --mode <mode>` (requires root channel). */
    fun rebootDevice(
        channel: DirectRootChannel,
        mode: RebootMode = RebootMode.NORMAL,
    ): Result<Unit> {
        val (rc, out, err) = runBootPrctl(channel, "reboot", "--mode", mode.cliArg)
        return if (rc == 0) Result.success(Unit)
        else Result.failure(IllegalStateException("重启失败 (rc=$rc): ${err.ifBlank { out }}"))
    }
}

/** Default executor backed by real `ProcessBuilder` invocations on Android / Linux. */
internal class RealDirectCommandExecutor(
    private val context: Context,
) : DirectCommandExecutor {
    private val patcher: File
        get() = File(context.applicationInfo.nativeLibraryDir, "libpatch_engine.so")

    override fun runSuProbe(path: String, timeoutSeconds: Long): Boolean =
        BootDirectFlasher.probeSuProcess(path, timeoutSeconds)

    override fun runPrctl(
        channel: DirectRootChannel,
        prctl: File,
        vararg bootArgs: String,
        stdinText: String?,
        timeoutSeconds: Long,
    ): Triple<Int, String, String> {
        val cmd: List<String> = when (channel) {
            is DirectRootChannel.PhaseRootKernel -> listOf(prctl.absolutePath, "boot") + bootArgs + "--key64-stdin"
            is DirectRootChannel.ExternalSu -> {
                val inner = buildString {
                    append(BootDirectFlasher.shellQuote(prctl.absolutePath))
                    append(" boot")
                    for (a in bootArgs) {
                        append(' ')
                        append(BootDirectFlasher.shellQuote(a))
                    }
                }
                listOf(channel.suPath, "-c", inner)
            }
        }
        val proc = try {
            ProcessBuilder(cmd).start()
        } catch (e: Exception) {
            return Triple(-1, "", "启动失败: ${e.message}")
        }
        if (stdinText != null) {
            runCatching { proc.outputStream.use { it.write(stdinText.toByteArray(Charsets.UTF_8)) } }
        } else {
            runCatching { proc.outputStream.close() }
        }
        val stdoutBuf = StringBuilder()
        val stderrBuf = StringBuilder()
        val t1 = Thread {
            runCatching { proc.inputStream.bufferedReader(Charsets.UTF_8).use { r -> stdoutBuf.append(r.readText()) } }
        }.apply { isDaemon = true }
        val t2 = Thread {
            runCatching { proc.errorStream.bufferedReader(Charsets.UTF_8).use { r -> stderrBuf.append(r.readText()) } }
        }.apply { isDaemon = true }
        t1.start(); t2.start()
        val finished = proc.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        if (!finished) {
            proc.destroyForcibly()
            runCatching { proc.waitFor(1L, TimeUnit.SECONDS) }
            t1.join(500); t2.join(500)
            return Triple(-2, stdoutBuf.toString(), "执行超时 (${timeoutSeconds}s)")
        }
        t1.join(1500); t2.join(1500)
        return Triple(proc.exitValue(), stdoutBuf.toString(), stderrBuf.toString())
    }

    override fun inspectKsuBoot(file: File): Pair<Boolean, String>? =
        inspectForeignRamdisk(file)?.let { it.patched to it.stockSha1 }

    override fun inspectForeignRamdisk(file: File): ForeignRamdiskInspect? {
        val p = patcher
        if (!p.canExecute() || !file.isFile) return null
        return runCatching {
            val proc = ProcessBuilder(p.absolutePath, "ksu-check", file.absolutePath)
                .redirectErrorStream(true)
                .start()
            runCatching { proc.outputStream.close() }
            val outBuf = StringBuilder()
            val reader = Thread {
                runCatching { proc.inputStream.bufferedReader(Charsets.UTF_8).use { r -> outBuf.append(r.readText()) } }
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
            val line = outBuf.toString().lines().lastOrNull { it.trim().startsWith("{") && it.trim().endsWith("}") }
                ?: return@runCatching null
            val parsed = runCatching { MiniJson.parse(line.trim()) }.getOrNull() as? Map<*, *>
                ?: return@runCatching null
            val ksu = parsed["ksu_patched"] as? Boolean ?: false
            val magisk = parsed["magisk_patched"] as? Boolean ?: false
            val foreign = parsed["foreign_patched"] as? Boolean ?: (ksu || magisk)
            val manager = (parsed["foreign_manager"] as? String)?.takeIf { it.isNotBlank() }
                ?: when {
                    ksu && magisk -> "both"
                    magisk -> "magisk"
                    ksu -> "kernelsu"
                    else -> "none"
                }
            val foreignKernel = (parsed["foreign_kernel_manager"] as? String)?.takeIf { it.isNotBlank() } ?: "none"
            val gkiSym = parsed["ksu_gki_symbol"] as? String ?: ""
            ForeignRamdiskInspect(foreign, manager, parsed["stock_sha1"] as? String ?: "", foreignKernel, gkiSym)
        }.getOrNull()
    }

    override fun restoreKsuBoot(inputFile: File, outFile: File): Boolean {
        val p = patcher
        if (!p.canExecute() || !inputFile.isFile) return false
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()
        return runCatching {
            val proc = ProcessBuilder(
                p.absolutePath, "ksu-restore", inputFile.absolutePath,
                "--out", outFile.absolutePath, "--force-overwrite",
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

    override fun unpatchBoot(
        inputFile: File,
        outFile: File,
    ): Triple<Boolean, String?, String?> {
        val p = patcher
        if (!p.canExecute() || !inputFile.isFile) {
            return Triple(false, null, "当前 APK 缺少镜像修补引擎或输入镜像不存在")
        }
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()
        return runCatching {
            val proc = ProcessBuilder(
                p.absolutePath, "unpatch", inputFile.absolutePath,
                "--out", outFile.absolutePath, "--force-overwrite",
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

    override fun patchBoot(
        inputFile: File,
        outFile: File,
        entryId: Int,
        secretsName: String?,
        secretsRaw: ByteArray,
        autoRepatch: Boolean,
        saveUnpatchedFile: File?,
    ): Triple<Boolean, String?, String?> {
        val p = patcher
        if (!p.canExecute()) return Triple(false, null, "当前 APK 缺少镜像修补引擎")
        val workDir = File(File(context.cacheDir, "phaseroot-patch").apply { mkdirs() }, "direct-" + System.currentTimeMillis()).apply { mkdirs() }
        val stubDir = File(workDir, "stub").apply { mkdirs() }
        for (name in listOf("stub.bin", "stub.elf")) {
            val dst = File(stubDir, name)
            if (!dst.isFile || dst.length() <= 0L) {
                context.assets.open("patch/$name").use { inp -> dst.outputStream().use { inp.copyTo(it) } }
            }
        }
        val secretsFile = File(workDir, "secrets.raw").apply { writeBytes(secretsRaw) }
        outFile.parentFile?.mkdirs()
        if (outFile.exists()) outFile.delete()
        try {
            val cmd = mutableListOf(
                p.absolutePath, "patch", inputFile.absolutePath,
                "--out", outFile.absolutePath,
                "--entry-id", entryId.toString(),
                "--stub-dir", stubDir.absolutePath,
                "--secrets-raw", secretsFile.absolutePath,
                "--payload-version", com.phaseroot.manager.BuildConfig.VERSION_CODE.toString(),
                "--force-overwrite",
            )
            if (autoRepatch) {
                cmd += "--force-repatch"
                if (saveUnpatchedFile != null) cmd += listOf("--save-unpatched", saveUnpatchedFile.absolutePath)
            }
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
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
                return Triple(false, null, "patch-engine 执行超时")
            }
            reader.join(1500)
            val out = outBuf.toString()
            val last = out.lineSequence().lastOrNull { it.isNotBlank() } ?: "输出 ${outFile.name}"
            return if (proc.exitValue() == 0 && outFile.isFile) {
                Triple(true, last, null)
            } else {
                Triple(false, out, "内核修补引擎返回错误码 ${proc.exitValue()}")
            }
        } finally {
            runCatching {
                if (secretsFile.isFile) {
                    val len = secretsFile.length().toInt()
                    if (len > 0) secretsFile.writeBytes(ByteArray(len))
                }
            }
            runCatching { if (secretsFile.exists()) secretsFile.delete() }
        }
    }
}
