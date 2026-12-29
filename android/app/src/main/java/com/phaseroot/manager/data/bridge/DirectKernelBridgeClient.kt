// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import android.os.Process
import android.util.Log
import com.phaseroot.manager.data.model.BootStageResult
import com.phaseroot.manager.data.model.CapabilityCatalog
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.ExecResult
import com.phaseroot.manager.data.model.KernelStatus
import com.phaseroot.manager.data.model.L0Module
import com.phaseroot.manager.data.model.MigrationCleanResult
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.data.model.ModuleLogsResult
import com.phaseroot.manager.data.model.ModuleRunResult
import com.phaseroot.manager.data.model.PolicyChangeResult
import com.phaseroot.manager.data.model.PolicyRule
import com.phaseroot.manager.data.model.ReconcileResult
import com.phaseroot.manager.data.model.SelfTestResult
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

internal fun readSelinuxMode(readEnforce: () -> String): String {
    val value = try {
        readEnforce().trim()
    } catch (_: IOException) {
        return "Unknown"
    } catch (_: SecurityException) {
        return "Unknown"
    }
    return when (value) {
        "1" -> "Enforcing"
        "0" -> "Permissive"
        else -> "Unknown"
    }
}

/**
 * CLI 主体账本 `subject.txn` 的只读视图（`table=1` = 允许表）。
 *
 * - [Missing]：文件不存在，属于干净的默认状态（CLI 当前没有未决主体事务），视为已核实；
 * - [Ok]：文件可读且格式合法，视为已核实（其中列出的未决 UID 仍会单独阻塞对应允许）；
 * - [Corrupt]：stat/read/解析失败，按「无法核实」处理，阻止下发允许并保留撤销意图。
 */
internal sealed class SubjectLedger {
    data object Missing : SubjectLedger()
    data class Ok(val allowUids: Set<Int>, val pendingCount: Int) : SubjectLedger()
    data class Corrupt(val reason: String) : SubjectLedger()
}

internal fun isSubjectLedgerVerified(ledger: SubjectLedger): Boolean =
    ledger !is SubjectLedger.Corrupt

internal fun mapRuntimeAllowReplayState(member: Boolean?, fallback: String?): String? = when (member) {
    true -> "applied"
    false -> "unconfirmed"
    null -> fallback
}

/**
 * 策略 CLI 的启动边界三态（审查：不能把「没启动」和「启动过但读不出结果」混成同一个 null）。
 *
 * - [NotStarted]：子进程根本没有创建（二进制缺失、密钥不可用、exec 失败）；
 * - [Completed]：进程跑完并拿到退出码与输出；
 * - [Unknown]：进程已经创建，但退出码或输出读不出来（写密钥/读输出/等待退出失败、超时、中断）。
 */
private sealed class PolicyCliOutcome {
    /** 子进程未创建：唯一允许调用方回退到直写兼容路径的状态。 */
    class NotStarted(val reason: String) : PolicyCliOutcome()

    /** 进程已跑完并拿到退出码与输出。 */
    class Completed(val rc: Int, val stdout: String, val stderr: String) : PolicyCliOutcome()

    /** 进程已创建、结果读不出来：可能已经提交，只允许在原事务上继续确认。 */
    class Unknown(val reason: String, val cause: Throwable?) : PolicyCliOutcome()
}

/**
 * Zero-port, zero-daemon direct kernel client.
 * Derives `(entry_id, fast_fail_key, verify_key)` from the user's Private Key via `PhaseRoot-PK-v1`
 * + HKDF-SHA256, then performs the 2-phase HMAC handshake + `PHASE_DISPATCH = 2` directly
 * from a dedicated worker thread (matching PhaseRoot's thread-bound `(start_time, uid)` contract).
 */
class DirectKernelBridgeClient(
    private val tokenStore: TokenStore,
    private val storageDir: File = File("/data/adb/phaseroot"),
    private val suBinaryPath: String? = null,
    private val prctlBinaryPath: String? = null,
    /** Used for PackageManager identity verification; when omitted, replays always remain rejected. */
    private val appContext: android.content.Context? = null,
) : PhaseRootBridge {

    /** Passphrase wrapping: encrypts the passphrase via Keystore and persists it so the daemon starts without prompts after reboot. */
    private val vault: com.phaseroot.manager.data.security.PassphraseVault? = appContext?.let { ctx ->
        com.phaseroot.manager.data.security.PassphraseVault(
            File(ctx.filesDir, "vault.bin"),
            com.phaseroot.manager.data.security.KeystoreCipher(),
        )
    }

    private val kernelDispatcher = Executors.newSingleThreadExecutor { r ->
        Thread(r, "phaseroot-kernel").apply { isDaemon = true }
    }.asCoroutineDispatcher()

    private val prctlDispatcher = Executors.newFixedThreadPool(2) { r ->
        Thread(r, "phaseroot-prctl").apply { isDaemon = true }
    }.asCoroutineDispatcher()

    @Volatile
    private var cachedBootBSha: String? = null

    @Volatile
    private var cachedInitBootBSha: String? = null

    @Volatile
    private var cachedSlotSuffix: String? = null

    @Volatile
    private var bootHooksSynced = false

    private fun logWarn(tag: String, msg: String) {
        if (com.phaseroot.manager.BuildConfig.DEBUG) Log.w(tag, msg)
    }

    private fun logInfo(tag: String, msg: String) {
        if (com.phaseroot.manager.BuildConfig.DEBUG) Log.i(tag, msg)
    }

    private fun logDebug(tag: String, msg: String) {
        if (com.phaseroot.manager.BuildConfig.DEBUG) Log.d(tag, msg)
    }

    private fun logVerbose(tag: String, msg: String) {
        if (com.phaseroot.manager.BuildConfig.DEBUG) Log.v(tag, msg)
    }

    private fun logError(tag: String, msg: String) {
        if (com.phaseroot.manager.BuildConfig.DEBUG) Log.e(tag, msg)
    }

    /** Clears cached partition hashes so the next status() reads fresh data after a flash/restore. */
    fun invalidatePartitionHashCache() {
        cachedBootBSha = null
        cachedInitBootBSha = null
        cachedSlotSuffix = null
    }

    /**
     * Detects the currently active A/B boot slot suffix (`"_a"`, `"_b"`, or `""`).
     *
     * Reads `ro.boot.slot_suffix` via SystemProperties and falls back to `/proc/cmdline`.
     * Returns `""` when the device is not A/B or lacks the dynamic boot partition node.
     */
    private fun detectActiveSlotSuffix(): String {
        var slot = ""
        runCatching {
            val clazz = Class.forName("android.os.SystemProperties")
            val get = clazz.getMethod("get", String::class.java, String::class.java)
            val v = (get.invoke(null, "ro.boot.slot_suffix", "") as? String)?.trim().orEmpty()
            if (v == "_a" || v == "_b" || v.isEmpty()) slot = v
        }
        if (slot.isEmpty()) {
            runCatching {
                val cmdline = File("/proc/cmdline").takeIf { it.canRead() }?.readText().orEmpty()
                val tok = cmdline.split(Regex("\\s+")).firstOrNull { it.startsWith("androidboot.slot_suffix=") }
                val v = tok?.substringAfter("=", "")?.trim().orEmpty()
                if (v == "_a" || v == "_b") slot = v
            }
        }
        if (slot.isNotEmpty() && !File("/dev/block/by-name/boot$slot").exists() &&
            !File("/dev/block/bootdevice/by-name/boot$slot").exists()
        ) {
            if (File("/dev/block/by-name/boot").exists() ||
                File("/dev/block/bootdevice/by-name/boot").exists()
            ) return ""
        }
        return slot
    }

    private fun resolvePartitionPath(base: String, slot: String): String {
        val candidates = buildList {
            if (slot.isNotEmpty()) {
                add("/dev/block/by-name/$base$slot")
                add("/dev/block/bootdevice/by-name/$base$slot")
            }
            add("/dev/block/by-name/$base")
            add("/dev/block/bootdevice/by-name/$base")
        }
        return candidates.firstOrNull { File(it).exists() }
            ?: if (slot.isNotEmpty()) "/dev/block/by-name/$base$slot" else "/dev/block/by-name/$base"
    }


    @Volatile
    private var syncedPolicyKey: Long = 0L

    @Volatile
    private var resolvedSysNr: Pair<Long, Long>? = null

    init {
        // Warm up crypto providers and JNI library on normal unprivileged context
        // so first elevated window never initializes providers/fds under u:r:kernel:s0.
        runCatching {
            MessageDigest.getInstance("SHA-256")
            Mac.getInstance("HmacSHA256")
            NativeKernelBridge.nativeSyscall6(174L, 0, 0, 0, 0, 0, 0)
        }
    }

    private data class KernelSecrets(
        val entryId: Int,
        val sysNr: Long,
        val fastFailKey: Long,
        val verifyKey: ByteArray,
    )

    private fun deriveKernelSecrets(): KernelSecrets {
        val keyHex = tokenStore.getDerivedKey64Hex().trim()
        if (keyHex.length != 64) throw IllegalStateException("请先在连接配置中输入私钥")
        val key64 = ByteArray(32) { i ->
            keyHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
        val prk = hmacSha256("PhaseRoot:KernelSecrets:v1".toByteArray(Charsets.UTF_8), key64)
        val ffBytes = hkdfExpand(prk, "fast_fail_key".toByteArray(Charsets.UTF_8), 8)
        var fastFailKey = ByteBuffer.wrap(ffBytes).order(ByteOrder.LITTLE_ENDIAN).long
        if (fastFailKey == 0L) fastFailKey = 1L
        val verifyKey = hkdfExpand(prk, "verify_key".toByteArray(Charsets.UTF_8), 32)
        val eidBytes = hkdfExpand(prk, "entry_id".toByteArray(Charsets.UTF_8), 2)
        val rawIdx = ((eidBytes[0].toInt() and 0xFF) or ((eidBytes[1].toInt() and 0xFF) shl 8))
        val entryId = 10 + (rawIdx % 4)
        val sysNr = when (entryId) {
            10 -> 232L // mincore
            11 -> 227L // msync
            12 -> 90L  // capget
            13 -> 141L // getpriority
            else -> 227L
        }
        return KernelSecrets(entryId, sysNr, fastFailKey, verifyKey)
    }

    /**
     * For image patching: flattens kernel-side material into a 44-byte raw layout.
     *
     * Layout: `entry_id`(u16 LE) || `flags`(u16 LE) || `fast_fail_key`(u64 LE) || `verify_key`(32 B).
     * Config-block magic, CRC, and sealing rules remain owned by the single host-side implementation;
     * this method only hands over derived values so Android never duplicates the ABI and drifts from host.
     */
    fun kernelSecretsRaw(flags: Int = 1): ByteArray {
        val s = deriveKernelSecrets()
        val out = java.nio.ByteBuffer.allocate(44).order(java.nio.ByteOrder.LITTLE_ENDIAN)
        out.putShort(s.entryId.toShort())
        out.putShort(flags.toShort())
        out.putLong(s.fastFailKey)
        out.put(s.verifyKey)
        return out.array()
    }

    private inline fun <T> withElevatedKernel(
        block: (secrets: KernelSecrets, fd: Long, sid: Long) -> T,
    ): BridgeResult<T> {
        return try {
            val secrets = deriveKernelSecrets()
            val uid = NativeKernelBridge.nativeSyscall6(174L /* SYS_GETUID */, 0L, 0L, 0L, 0L, 0L, 0L).toInt()
            val candidates = buildList {
                val cached = resolvedSysNr?.takeIf { it.first == secrets.fastFailKey }?.second
                if (cached != null) add(cached)
                if (secrets.sysNr !in this) add(secrets.sysNr)
                for (nr in listOf(232L, 227L, 90L, 141L)) {
                    if (nr !in this) add(nr)
                }
            }
            var workingSysNr = secrets.sysNr
            var challenge = -1L
            for (nr in candidates) {
                val ch = NativeKernelBridge.nativeSyscall6(
                    nr,
                    secrets.fastFailKey,
                    0L,
                    0L,
                    0L,
                    0L,
                    0L,
                )
                if (ch > 0L) {
                    workingSysNr = nr
                    challenge = ch
                    break
                }
                challenge = ch
            }
            if (challenge <= 0L) {
                return BridgeResult.Error("EPERM", "内核握手阶段 1 失败 ($challenge)，请检查私钥与镜像是否匹配")
            }
            resolvedSysNr = secrets.fastFailKey to workingSysNr
            val effectiveSecrets = secrets.copy(sysNr = workingSysNr)
            val msg = ByteBuffer.allocate(21 + 8 + 4).order(ByteOrder.LITTLE_ENDIAN)
            msg.put("phaseroot/response/v1".toByteArray(Charsets.UTF_8))
            msg.putLong(challenge)
            msg.putInt(uid)
            val tag = hmacSha256(effectiveSecrets.verifyKey, msg.array())
            val tagBuf = ByteBuffer.wrap(tag).order(ByteOrder.LITTLE_ENDIAN)
            val fd = NativeKernelBridge.nativeSyscall6(
                effectiveSecrets.sysNr,
                effectiveSecrets.fastFailKey,
                1L,
                tagBuf.long,
                tagBuf.long,
                tagBuf.long,
                tagBuf.long,
            )
            if (fd < 0L) {
                return BridgeResult.Error("EPERM", "内核握手阶段 2 被拒绝 ($fd)")
            }
            try {
                val sid = NativeKernelBridge.nativeSyscall6(29L /* SYS_IOCTL */, fd, 0x4B01L, 0L, 0L, 0L, 0L)
                if (sid < 1L) {
                    return BridgeResult.Error("EPERM", "GrantSession 失败 ($sid)")
                }
                val rcElev = NativeKernelBridge.nativeSyscall6(
                    effectiveSecrets.sysNr,
                    effectiveSecrets.fastFailKey,
                    2L,
                    sid,
                    0x4B02L,
                    0L,
                    0L,
                )
                if (rcElev != 0L) {
                    return BridgeResult.Error("EPERM", "内核提权失败 ($rcElev)")
                }
                try {
                    BridgeResult.Success(block(effectiveSecrets, fd, sid))
                } finally {
                    NativeKernelBridge.nativeSyscall6(
                        effectiveSecrets.sysNr,
                        effectiveSecrets.fastFailKey,
                        2L,
                        sid,
                        0x4B02L,
                        1L,
                        0L,
                    )
                }
            } finally {
                NativeKernelBridge.nativeSyscall6(57L /* SYS_CLOSE */, fd, 0L, 0L, 0L, 0L, 0L)
            }
        } catch (e: Throwable) {
            BridgeResult.Error("EIO", e.message ?: "直连内核异常")
        }
    }

    private fun hasLegacySuOverlay(): Boolean = runCatching {
        File("/proc/self/mountinfo").readLines().any { line ->
            val parts = line.split(' ').filter { it.isNotEmpty() }
            val mp = parts.getOrNull(4)
            mp == "/product/bin" || mp == "/dev/.pr_su_stage"
        }
    }.getOrDefault(false)

    /** Entry binary preparation result: must distinguish confirmed vs. failed, exposing failure reason. */
    private data class EntryPrep(val ok: Boolean, val error: String?)

    /**
     * Prepare the entry binary and verify every item.
     *
     * Do not cache "last success": the entry file lives in a shared directory and may be recreated or replaced;
     * re-run every time and read the installer's machine-readable status (`ENTRY_STATE=`).
     * Only `confirmed` counts as ready; non-zero exit, missing status, or `failed` is treated as not ready.
     */
    private fun ensureSuInstalledElevated(secrets: KernelSecrets): EntryPrep {
        val bin = suBinaryPath ?: return EntryPrep(false, "未内置入口程序")
        if (!File(bin).canExecute()) return EntryPrep(false, "入口程序不可执行：$bin")
        return runCatching {
            val outcome = launchPrctlWithKey(
                "entry",
                "install",
                "--src",
                bin,
                "--state",
                storageDir.absolutePath,
            )
            val (rc, stdout, stderr) = when (outcome) {
                is PolicyCliOutcome.Completed -> Triple(outcome.rc, outcome.stdout, outcome.stderr)
                is PolicyCliOutcome.NotStarted -> return EntryPrep(false, "入口安装未启动：${outcome.reason}")
                is PolicyCliOutcome.Unknown -> return EntryPrep(false, "入口安装结果未知：${outcome.reason}")
            }
            val combined = stdout + "\n" + stderr
            val state = Regex("ENTRY_STATE=(\\w+)").find(combined)?.groupValues?.get(1)
            val reason = Regex("reason=(.*)").find(combined)?.groupValues?.get(1)?.trim()
            when {
                rc == 0 && state == "confirmed" -> EntryPrep(true, null)
                state == "failed" ->
                    EntryPrep(false, "入口安装失败：" + (reason ?: combined.trim().take(200)))
                rc != 0 -> EntryPrep(false, "入口安装退出码 $rc：" + combined.trim().take(200))
                else -> EntryPrep(false, "入口状态未确认：" + combined.trim().take(200))
            }
        }.getOrElse { EntryPrep(false, "入口安装异常：" + it.message) }
    }

    /** Replay report: distinguishes applied / rejected / kernel failed / reconciled revoke / revoke failed / ledger state. */
    private data class SyncReport(
        val applied: Int,
        val rejected: Int,
        val failed: Int,
        val revoked: Int,
        val revokeFailed: Int,
        val ledgerState: String,
        val ledgerSaved: Boolean,
        val aborted: Boolean,
        val states: Map<Int, String>,
        val reasons: Map<Int, String>,
        /** 本轮仍然未闭合（保留）的撤销意图数量。 */
        val openIntents: Int = 0,
        /** 本轮按事务闭合（回执已落盘并清理）的意图数量。 */
        val closedIntents: Int = 0,
    )

    /**
     * Push persisted rules back to the kernel allowlist and reconcile against the ledger.
     *
     * Every `allowed` rule must pass capability enforcement check (full capability set only) and
     * identity verification (recorded user / package name / current UID / full certificate set /
     * no rotation / non-shared UID). Any failure keeps it denied and increments `rejected`.
     *
     * UIDs present in the ledger (previously written to kernel) that do not pass verification this round
     * are explicitly revoked; revoke failures are counted separately and kept in the ledger.
     * If the ledger is corrupt, abort completely without touching runtime state.
     *
     * 撤销意图的收敛顺序（审查 P0-2：不允许「第一次撤销、第二次又允许」）：
     * 1. 保留撤销意图 (txn, subject)：journal / pending 里的未决主体先补一条本侧事务行；
     * 2. 确认同一事务的持久决定为拒绝：policy.json 里该 UID 不再有任何 allowed=true 规则；
     * 3. 确认运行期拒绝（QuerySubject 读回允许表）并持久化终态回执 (txn, generation)；
     * 4. 只有以上三者同时成立，才按 txn 清理这一条已完成意图。
     * 任一步不成立就保留意图、保留 pending/journal，本轮绝不下发允许；旧规则 allowed=true 时
     * 撤销意图因此持续占优，第二次对账看到的不再是「干净账本 + 原允许规则」。
     */
    private fun syncSavedPoliciesElevated(
        secrets: KernelSecrets,
        sid: Long,
        rules: List<PolicyRule>,
    ): SyncReport {
        val ledger = readLedger()
        if (ledger is LedgerState.Corrupt) {
            logWarn("PhaseRootPolicy", "ledger corrupt: ${ledger.reason}; aborting reconcile")
            return SyncReport(0, 0, 0, 0, 0, "corrupt", false, true, emptyMap(), emptyMap())
        }
        val ledgerUids = ledger.uids()
        // Pending records must take effect before replay: runtime state for these UIDs is unknown,
        // so allow rules must not be re-applied this round; only re-verify (revoke if not in verified set).
        val pendingState = readPending()
        if (pendingState is PendingState.Corrupt) {
            // Unreadable pending file must not be treated as empty: otherwise failed grants would be re-applied.
            logWarn("PhaseRootPolicy", "pending corrupt: ${pendingState.reason}; aborting reconcile")
            return SyncReport(0, 0, 0, 0, 0, ledger.label(), false, true, emptyMap(), emptyMap())
        }
        val pendingFirst = pendingState.uids()
        // Unconverged transactions also block re-granting: otherwise a reboot after interruption would re-allow a revoke intent.
        val journal = journalRead()
        if (journal is Journal.Corrupt) {
            logWarn("PhaseRootPolicy", "journal corrupt: ${journal.reason}; aborting reconcile")
            return SyncReport(0, 0, 0, 0, 0, ledger.label(), false, true, emptyMap(), emptyMap())
        }
        val journalEntries = (journal as? Journal.Valid)?.entries ?: emptyList()
        val txnPending = journalEntries.map { it.uid }.toSet()
        // CLI 主体账本（subject.txn）里 table=1 的未决主体：允许表决定还没闭合，本侧必须持续占优。
        // 仅在账本损坏/不可读（SubjectLedger.Corrupt）时按「无法核实」处理；文件缺失（Missing）为干净状态。
        val subjectLedger = readSubjectLedger()
        val subjectVerified = isSubjectLedgerVerified(subjectLedger)
        val subjectAllowUids = (subjectLedger as? SubjectLedger.Ok)?.allowUids ?: emptySet()
        // 本轮持久代次：终态回执按 (txn, generation) 记录；代次写不出来就无法落回执，也就不能清理意图。
        val generation = bumpGeneration()
        val generationOk = generation >= 0L
        var applied = 0
        var rejected = 0
        var failed = 0
        var revoked = 0
        var revokeFailed = 0
        val keep = mutableSetOf<Int>()
        val states = mutableMapOf<Int, String>()
        val reasons = mutableMapOf<Int, String>()
        for (r in rules) {
            if (!r.allowed || r.uid <= 0) {
                // Revocation needs no identity check: just ensure the kernel does not authorize this UID.
                val rc = NativeKernelBridge.nativeSyscall6(
                    secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L,
                    r.uid.toLong() and 0xFFFF_FFFFL, 0L,
                )
                if (rc == 0L) {
                    applied += 1
                    states[r.uid] = "revoked"
                } else {
                    failed += 1
                    keep += r.uid
                    states[r.uid] = "failed"
                    reasons[r.uid] = "runtime_revoke_failed:$rc"
                }
                continue
            }
            // Capability mask must be enforced at runtime: restricted sets are not enforced yet,
            // so reject them on replay to prevent silently widening legacy restricted rules to full caps.
            if (!CapabilityCatalog.isEnforced(r.capsMask)) {
                rejected += 1
                states[r.uid] = "rejected"
                reasons[r.uid] = "caps_not_enforced"
                continue
            }
            // 主体账本无法核实：整轮禁止下发允许（审查 P0-2：无法核实时让撤销意图持续占优）。
            if (!subjectVerified) {
                rejected += 1
                states[r.uid] = "rejected"
                reasons[r.uid] = "subject_ledger_unverified"
                continue
            }
            // Pending records take precedence: do not re-apply allow rules for UIDs with unknown runtime state.
            if (pendingFirst.contains(r.uid) || txnPending.contains(r.uid)) {
                rejected += 1
                states[r.uid] = "pending_revoke"
                reasons[r.uid] = "pending_revoke"
                continue
            }
            // CLI 主体账本里还有该 UID 的未决允许事务：同样不得重新下发。
            if (subjectAllowUids.contains(r.uid)) {
                rejected += 1
                states[r.uid] = "pending_revoke"
                reasons[r.uid] = "subject_intent_pending"
                continue
            }
            val reason = identityRejection(r)
            if (reason != null) {
                rejected += 1
                states[r.uid] = "rejected"
                reasons[r.uid] = reason
                logWarn("PhaseRootPolicy", "replay rejected for ${r.packageName}: $reason")
                continue
            }
            val arg = (1L shl 32) or (r.uid.toLong() and 0xFFFF_FFFFL)
            val rc = NativeKernelBridge.nativeSyscall6(
                secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L, arg, 0L,
            )
            if (rc == 0L) {
                applied += 1
                keep += r.uid
                states[r.uid] = "applied"
            } else {
                failed += 1
                states[r.uid] = "failed"
                reasons[r.uid] = "runtime_apply_failed:$rc"
            }
        }
        // ---- 撤销意图：保留 (txn, subject) → 确认持久拒绝 → 确认运行期拒绝并落终态回执 → 按 txn 清理 ----
        val intents = journalEntries.toMutableList()
        // pending 里没有对应事务行的主体先补一条本侧意图：否则进程退出后这个 UID 只剩一条可被粗粒度
        // 清理的 UID 记录，第二次对账就看不到它了（审查 P0-2 / P1-1）。
        val orphanPending = pendingFirst.filter { uid -> journalEntries.none { it.uid == uid } }
        if (orphanPending.isNotEmpty()) {
            val intentTxn = newManagerTxn()
            for (uid in orphanPending) {
                val pkg = rules.firstOrNull { it.uid == uid }?.packageName ?: ""
                if (journalUpsertTxn(intentTxn, uid, pkg, false, "runtime-pending")) {
                    intents += JournalEntry(
                        uid, pkg, false, "runtime-pending", System.currentTimeMillis(), intentTxn,
                    )
                } else {
                    keep += uid
                    states[uid] = "unconfirmed"
                    reasons[uid] = "intent_persist_failed"
                }
            }
        }
        val closedIntents = mutableListOf<Pair<String?, Int>>()
        val settledUids = mutableSetOf<Int>()
        for (entry in intents) {
            val uid = entry.uid
            if (settledUids.contains(uid)) continue
            if (keep.contains(uid)) {
                // 本轮该 UID 的运行期状态已按允许下发：撤销意图不能在此刻被当成已完成。
                states[uid] = "unconfirmed"
                reasons[uid] = "intent_runtime_allowed"
                continue
            }
            // 1. 运行期撤销（幂等：每轮都会重试，直到持久层与回执都闭合）。
            val rc = NativeKernelBridge.nativeSyscall6(
                secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L,
                uid.toLong() and 0xFFFF_FFFFL, 0L,
            )
            if (rc != 0L) {
                revokeFailed += 1
                keep += uid
                states[uid] = "failed"
                reasons[uid] = "intent_revoke_failed:" + rc
                logWarn("PhaseRootPolicy", "intent revoke failed for uid " + uid + " (rc=" + rc + ")")
                continue
            }
            revoked += 1
            // 2. 运行期读回：写返回码只说明内核接受了调用，读回才说明允许表真的不含该 UID。
            val member = runtimeAllowMember(secrets, sid, uid)
            // Unknown is not "revoked": a failed readback cannot confirm anything, so the intent is
            // kept and the outcome stays unconfirmed rather than being reported as closed.
            if (member != false) {
                revokeFailed += 1
                keep += uid
                states[uid] = "failed"
                reasons[uid] =
                    if (member == null) "runtime_readback_unknown" else "runtime_readback_still_allowed"
                logWarn(
                    "PhaseRootPolicy",
                    "uid " + uid + " runtime readback " + (if (member == null) "unknown" else "still allowed") + " after revoke",
                )
                continue
            }
            // 3. 持久决定：同一事务的拒绝必须已经成立（该 UID 不再有任何 allowed=true 规则）。
            when (persistentDenial(uid)) {
                true -> Unit
                false -> {
                    keep += uid
                    states[uid] = "unconfirmed"
                    reasons[uid] = "durable_allow_remains"
                    logWarn(
                        "PhaseRootPolicy",
                        "撤销意图持续占优，持久拒绝未确立（uid=" + uid + "）：保留意图与 pending，本轮不下发允许",
                    )
                    continue
                }
                null -> {
                    keep += uid
                    states[uid] = "unconfirmed"
                    reasons[uid] = "durable_denial_unreadable"
                    continue
                }
            }
            // 4. 主体账本：无法核实或仍有该 UID 的未决允许事务时，撤销意图继续占优。
            if (!subjectVerified) {
                keep += uid
                states[uid] = "unconfirmed"
                reasons[uid] = "subject_ledger_unverified"
                continue
            }
            if (subjectAllowUids.contains(uid)) {
                keep += uid
                states[uid] = "unconfirmed"
                reasons[uid] = "subject_intent_pending"
                continue
            }
            // 5. 代次 + 终态回执：回执写不进去就不算闭合。
            if (!generationOk) {
                keep += uid
                states[uid] = "unconfirmed"
                reasons[uid] = "generation_unavailable"
                continue
            }
            val receipt = RevokeReceipt(
                txn = entry.txn ?: legacyIntentTxn(entry),
                uid = uid,
                generation = generation,
                durable = "denied",
                runtime = if (member == false) "denied" else "write_only",
                subject = "closed",
                at = System.currentTimeMillis(),
                pkg = entry.pkg,
            )
            if (!receiptAppend(receipt)) {
                keep += uid
                states[uid] = "unconfirmed"
                reasons[uid] = "receipt_write_failed"
                continue
            }
            settledUids += uid
            closedIntents += entry.txn to uid
            states[uid] = "revoked"
            reasons[uid] = "intent_confirmed"
        }
        // Reconcile: UIDs present in the ledger that did not pass verification this round must be explicitly revoked.
        for (uid in ledgerUids) {
            if (keep.contains(uid) || settledUids.contains(uid)) continue
            val rc = NativeKernelBridge.nativeSyscall6(
                secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L,
                uid.toLong() and 0xFFFF_FFFFL, 0L,
            )
            if (rc == 0L) {
                revoked += 1
                states[uid] = "revoked"
                reasons[uid] = "revoked_stale"
            } else {
                revokeFailed += 1
                keep += uid
                states[uid] = "failed"
                reasons[uid] = "reconcile_revoke_failed:" + rc
                logWarn("PhaseRootPolicy", "reconcile revoke failed for uid " + uid + " (rc=" + rc + ")")
            }
        }
        val ledgerSaved = saveLedger(keep.toList())
        // Clean up pending records per entry: remove only confirmed revocations, keeping unresolved ones for retry.
        val unresolved = pendingFirst.filter { keep.contains(it) }
        val pendingSaved = when (pendingState) {
            is PendingState.Ok -> {
                if (unresolved == pendingState.uids()) true else writePending(unresolved)
            }
            else -> unresolved.isEmpty() || writePending(unresolved)
        }
        // 按 txn 清理已完成意图：只有「持久拒绝 + 运行期拒绝 + 终态回执」都成立的条目才清，
        // 且只清这一个事务行（按 UID 清理会连带删掉该 UID 其它未闭合事务，审查 P1-1）。
        var intentClearFailed = 0
        if (ledgerSaved && pendingSaved) {
            for ((closedTxn, closedUid) in closedIntents) {
                if (!journalClearTxn(closedTxn, closedUid)) {
                    intentClearFailed += 1
                    states[closedUid] = "unconfirmed"
                    reasons[closedUid] = "intent_clear_failed"
                } else {
                    reasons[closedUid] = "intent_closed"
                }
            }
        } else {
            for ((_, closedUid) in closedIntents) {
                states[closedUid] = "unconfirmed"
                reasons[closedUid] = "intent_waiting_ledger"
            }
        }
        val openIntents = intents.size - closedIntents.size
        if (openIntents > 0) {
            logWarn(
                "PhaseRootPolicy",
                "reconcile kept " + openIntents + " unconverged revoke intent(s); no allow re-granted for them",
            )
        }
        syncedPolicyKey = secrets.fastFailKey
        return SyncReport(
            applied, rejected, failed, revoked, revokeFailed + intentClearFailed,
            ledger.label(), ledgerSaved && pendingSaved, false, states, reasons,
            openIntents, closedIntents.size,
        )
    }

    override suspend fun status(): BridgeResult<KernelStatus> = withContext(kernelDispatcher) {
        withElevatedKernel { secrets, _, sid ->
            // Both policy file and module root live under root 0700 `/data/adb`, where SELinux denies app domains
            // from searching `adb_data_file`: must read/write inside the elevated window. Unprivileged `loadRulesRaw()`
            // returns an empty list, keeping home count at 0 and breaking post-boot policy replay.
            // Read-only: status queries never mutate the runtime allowlist or prepare the entry binary.
            // Reconciliation and entry prep happen only on explicit `reconcilePolicies()`,
            // preventing "open page / refresh list" from overwriting observable failure state.
            val rules = loadRulesRaw()
            val rulesCount = rules.size
            val modsCount = listModulesRaw().size
            // Authorization daemon status: ready only when socket exists and process is alive.
            val (daemonReady, daemonPid) = runCatching {
                val out = runPrctlWithKey("daemon", "status")
                if (out.first != 0) false to null else {
                    val ready = out.second.contains("\"present\":true") &&
                        !out.second.contains("\"pid\":null")
                    val pid = Regex("\"pid\":(\\d+)")
                        .find(out.second)?.groupValues?.get(1)?.toIntOrNull()
                    ready to pid
                }
            }.getOrDefault(false to null)
            val enforce = readSelinuxMode { File("/sys/fs/selinux/enforce").readText() }
            val ksu = runCatching {
                File("/proc/modules").readText().contains("kernelsu")
            }.getOrDefault(false)
            val slot = detectActiveSlotSuffix()
            if (cachedSlotSuffix != slot) {
                cachedBootBSha = null
                cachedInitBootBSha = null
                cachedSlotSuffix = slot
            }
            val bootPath = resolvePartitionPath("boot", slot)
            val initBootPath = resolvePartitionPath("init_boot", slot)
            val bootB = cachedBootBSha ?: sha256File(bootPath).also {
                if (it.isNotEmpty()) cachedBootBSha = it
            }
            val initBootB = cachedInitBootBSha ?: sha256File(initBootPath).also {
                if (it.isNotEmpty()) cachedInitBootBSha = it
            }
            KernelStatus(
                apiVersion = 1,
                kernelActive = true,
                selinuxMode = enforce,
                kernelsuActive = ksu,
                entryId = secrets.entryId,
                bootBSha256 = bootB,
                initBootBSha256 = initBootB,
                policyCount = rulesCount,
                moduleCount = modsCount,
                daemonReady = daemonReady,
                daemonPid = daemonPid,
                slotSuffix = slot,
            )
        }
    }

    override suspend fun selfTest(): BridgeResult<SelfTestResult> = withContext(kernelDispatcher) {
        val uidBefore = NativeKernelBridge.nativeSyscall6(174L /* SYS_GETUID */, 0, 0, 0, 0, 0, 0).toInt()
        val ctxBefore = readAttrCurrent()
        var uidElev = -1
        var ctxElev = ""
        var capEff = ""
        val res = withElevatedKernel { _, _, _ ->
            uidElev = NativeKernelBridge.nativeSyscall6(174L, 0, 0, 0, 0, 0, 0).toInt()
            ctxElev = readThreadAttrCurrent()
            capEff = readThreadCapEff()
        }
        when (res) {
            is BridgeResult.Error -> res
            is BridgeResult.Success -> {
                val uidRev = NativeKernelBridge.nativeSyscall6(174L, 0, 0, 0, 0, 0, 0).toInt()
                val ctxRev = readAttrCurrent()
                BridgeResult.Success(
                    SelfTestResult(
                        uidBefore = uidBefore,
                        ctxBefore = ctxBefore,
                        uidElevated = uidElev,
                        ctxElevated = ctxElev,
                        capEff = capEff,
                        uidReverted = uidRev,
                        ctxReverted = ctxRev,
                    ),
                )
            }
        }
    }

    override suspend fun policyList(): BridgeResult<List<PolicyRule>> = withContext(kernelDispatcher) {
        // Read-only: returns persisted **intent** annotated with live kernel membership (0x4B0C)
        // without triggering replay or mutating runtime state.
        withElevatedKernel { secrets, _, sid ->
            loadRulesRaw().map { rule ->
                if (rule.allowed && rule.uid > 0) {
                    val member = runtimeAllowMember(secrets, sid, rule.uid)
                    rule.copy(replayState = mapRuntimeAllowReplayState(member, rule.replayState))
                } else {
                    rule
                }
            }
        }
    }

    /**
     * Explicit reconciliation: replays persisted rules, revokes stale entries, and prepares the entry binary.
     * The UI must display results itemized by applied / rejected / failed / ledger state.
     */
    override suspend fun reconcilePolicies(): BridgeResult<ReconcileResult> =
        withContext(kernelDispatcher) {
            withElevatedKernel { secrets, _, sid ->
                val rules = loadRulesRaw()
                val sync = syncSavedPoliciesElevated(secrets, sid, rules)
                val entry = if (sync.aborted) {
                    EntryPrep(false, "账本损坏，已中止对账")
                } else {
                    runCatching { syncBootHooksIfNeeded() }
                    ensureSuInstalledElevated(secrets)
                }
                ReconcileResult(
                    applied = sync.applied,
                    rejected = sync.rejected,
                    failed = sync.failed,
                    revoked = sync.revoked,
                    revokeFailed = sync.revokeFailed,
                    ledgerState = sync.ledgerState,
                    ledgerSaved = sync.ledgerSaved,
                    aborted = sync.aborted,
                    states = sync.states,
                    reasons = sync.reasons,
                    entryPrepared = entry.ok,
                    entryError = entry.error,
                ).also {
                    if (!entry.ok) {
                        logWarn("PhaseRootPolicy", "entry not prepared: ${entry.error}")
                    }
                }
            }
        }

    override suspend fun policySet(
        uid: Int,
        packageName: String,
        allowed: Boolean,
        capsMask: Long,
    ): BridgeResult<PolicyChangeResult> = withContext(kernelDispatcher) {
        if (allowed && !CapabilityCatalog.isEnforced(capsMask)) {
            return@withContext BridgeResult.Error(
                "EINVAL",
                "能力集掩码无效（不能为空且不可超出合法位范围）",
            )
        }
        withElevatedKernel { secrets, _, sid ->
            val ledger = readLedger()
            if (ledger is LedgerState.Corrupt) {
                throw IllegalStateException("账本损坏（${ledger.reason}），请先修复后再变更策略")
            }
            // 本次变更的事务号（CLI 没有 --txn 参数）：启动前生成并持久化，之后按它清理与落回执。
            val txn = newManagerTxn()
            // 首选路径：交给 prctl 的 `policy` 子命令（守护 ADMIN 通道）执行本次变更。
            // CLI 内部自行完成身份核验（因此不必传 `--sig-certs`：调用方声明不能作为信任来源）、
            // 持久化回读校验、运行期下发与自身 pending 清理；返回 null 只表示 CLI 子进程根本没有创建，
            // 此时才落回下方「直写内核」兼容路径，保证旧设备/旧 CLI 的行为不变。子进程一旦创建，
            // 它就是这次变更的写入者：结果未知（读不出退出码/输出）会记录拒绝意图并抛错，不再回退。
            policySetViaCli(secrets, sid, uid, packageName, allowed, capsMask, txn)?.let { return@withElevatedKernel it }
            // ---- 兼容路径（直写内核）：仅在 CLI 不可用或未确认时使用，保留以免旧环境完全失去变更能力 ----
            // Perform **side-effect-free** identity verification first: if lookup fails, do not record any intent,
            // otherwise a half-baked transaction with only an unfulfillable intent would remain (audit P1-2).
            val identity = if (allowed) {
                val cur = currentIdentity(packageName, existingUserId(uid, packageName))
                    ?: throw IllegalStateException("无法确认应用身份：$packageName")
                if (cur.uid != uid) {
                    throw IllegalStateException(
                        "UID 不一致：$packageName 当前为 ${cur.uid}，请求授权 $uid",
                    )
                }
                if (cur.sharedUid) {
                    throw IllegalStateException(
                        "$packageName 与其它应用共享 UID，授权粒度无法约束到单个应用",
                    )
                }
                if (cur.rotated) {
                    throw IllegalStateException("$packageName 发生过签名轮换，请重新安装后授权")
                }
                cur
            } else {
                null
            }
            // Write transaction intent only after identity is confirmed: if interrupted later, the journal shows it stopped at intent.
            if (!journalUpsertTxn(txn, uid, packageName, allowed, "intent")) {
                throw IllegalStateException(
                    "无法写入变更事务记录（txn=" + txn + "，存储不可用或读回不一致）；已停止本次变更",
                )
            }
            val before = loadRulesRaw()
            val rules = before.toMutableList()
            val existing = rules.firstOrNull { it.uid == uid && it.packageName == packageName }
            val rule = PolicyRule(
                uid = uid,
                packageName = packageName,
                allowed = allowed,
                capsMask = capsMask,
                updatedAt = System.currentTimeMillis() / 1000L,
                userId = existing?.userId ?: currentUserId(),
                sigToken = identity?.sigToken ?: existing?.sigToken,
                sigCerts = identity?.sigCerts ?: existing?.sigCerts,
            )
            // Runtime decides strictly by UID: never leave two active entries for the same UID,
            // otherwise the daemon rejects the entire snapshot (one duplicate breaks other apps). Overwrite by UID here.
            rules.removeAll { it.uid == uid }
            rules.add(rule)
            // Snapshot contract: matches the daemon (unique UID, non-zero UID, non-empty package, known kind).
            // Refuse to commit on validation failure so we never write rules that the runtime cannot load.
            validateSnapshot(rules)?.let { reason ->
                throw IllegalStateException("策略快照不合规：$reason（未提交）")
            }
            // Commit to persistence and read-back verify first; update runtime only after confirmed persistence.
            if (!commitRules(rules)) {
                throw IllegalStateException("策略提交失败（已保存但校验不一致），未更新运行期")
            }
            publishAllowTableElevated(rules)
            val arg = (if (allowed) 1L shl 32 else 0L) or (uid.toLong() and 0xFFFF_FFFFL)
            val rc = NativeKernelBridge.nativeSyscall6(
                secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L, arg, 0L,
            )
            var runtimeApplied = rc == 0L
            var pendingRevoke = false
            if (rc != 0L) {
                if (allowed) {
                    val restored = restoreRules(before)
                    throw IllegalStateException(
                        if (restored) {
                            "运行期授权失败 ($rc)，策略已回滚"
                        } else {
                            "运行期授权失败 ($rc)，且策略回滚失败——请立即重新授权以恢复一致"
                        },
                    )
                } else {
                    // Revocation direction: preserve denial intent; UID stays in the ledger for the next reconcile to retry.
                    pendingRevoke = true
                }
            }
            val uids = ledger.uids().toMutableSet()
            if (allowed || pendingRevoke) uids += uid else uids -= uid
            val ledgerOk = saveLedger(uids.toList())
            if (!ledgerOk) {
                if (allowed && runtimeApplied) {
                    // Ledger write failed: must revoke the just-granted runtime authorization; check compensation result.
                    val crc = NativeKernelBridge.nativeSyscall6(
                        secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L,
                        uid.toLong() and 0xFFFF_FFFFL, 0L,
                    )
                    runtimeApplied = false
                    if (crc != 0L) {
                        // Compensation failed: runtime state is unknown, must record a pending entry.
                        val pendingOk = addPending(uid)
                        throw IllegalStateException(
                            "账本写入失败，且补偿撤销失败 (rc=$crc)；运行期状态未知" +
                                (if (pendingOk) "，已登记待处理记录" else "，待处理记录写入也失败") +
                                "——请重新同步并重新授权",
                        )
                    }
                    // After successful compensation, also roll back persistence so the next reconcile doesn't re-apply allow.
                    val rolledBack = restoreRules(before)
                    throw IllegalStateException(
                        if (rolledBack) {
                            "账本写入失败，已撤销运行期授权并回滚策略"
                        } else {
                            "账本写入失败，已撤销运行期授权但策略回滚失败——请重新授权"
                        },
                    )
                }
                // Report pending registration result truthfully: never claim "recorded" if writing failed.
                val pendingOk = addPending(uid)
                throw IllegalStateException(
                    if (pendingOk) {
                        "账本写入失败；变更已生效但账本未更新，已登记待处理记录"
                    } else {
                        "账本写入失败；变更已生效但账本未更新，且待处理记录写入失败（原件已保留）——请人工核对"
                    },
                )
            }
            // Clear the journal entry only after convergence; on clear failure, retain recovery state and report truthfully.
            // 撤销方向还要求「持久拒绝已确立」：否则保留事务记录，下一次对账才会继续占优而不是重新下发。
            val denialEstablished = if (allowed) true else (persistentDenial(uid) ?: false)
            val settled = !pendingRevoke && runtimeApplied && denialEstablished
            val journalCleared = if (settled) journalClearTxn(txn, uid) else false
            val entry = if (allowed) ensureSuInstalledElevated(secrets) else EntryPrep(true, null)
            syncedPolicyKey = secrets.fastFailKey
            val state = when {
                pendingRevoke -> "pending_revoke"
                !journalCleared -> "unconfirmed"
                allowed && runtimeApplied -> "applied"
                else -> "revoked"
            }
            PolicyChangeResult(
                rule = rule.copy(replayState = state),
                backend = "kernel",
                saved = true,
                runtimeApplied = runtimeApplied,
                entryPrepared = entry.ok,
                entryError = entry.error,
                ledgerOk = ledgerOk,
                pendingRevoke = pendingRevoke,
                policyCommitted = true,
                runtimeState = when {
                    pendingRevoke -> "unconfirmed"
                    !allowed && runtimeApplied -> "confirmed"
                    allowed && runtimeApplied -> "confirmed"
                    else -> "unconfirmed"
                },
                pendingSaved = !pendingRevoke,
                journalCleared = journalCleared,
                message = when {
                    pendingRevoke -> "拒绝已保存，运行期撤销待确认（下次同步会继续撤销）"
                    !denialEstablished -> "运行期撤销已确认，但持久层仍有同 UID 生效规则；事务记录已保留，下次对账继续确认"
                    !journalCleared -> "变更已生效，但事务记录清除失败，下次对账会再次确认"
                    allowed && !entry.ok -> "策略已保存并生效，但入口程序未就绪：${entry.error}"
                    allowed -> "已保存并生效"
                    else -> "已保存并撤销"
                },
            )
        }
    }

    override suspend fun policyRemove(uid: Int, packageName: String): BridgeResult<PolicyChangeResult> =
        withContext(kernelDispatcher) {
            withElevatedKernel { secrets, _, sid ->
                val ledger = readLedger()
                if (ledger is LedgerState.Corrupt) {
                    throw IllegalStateException("账本损坏（${ledger.reason}），请先修复后再变更策略")
                }
                // 本次变更的事务号（CLI 没有 --txn 参数）：启动前生成并持久化，之后按它清理与落回执。
                val txn = newManagerTxn()
                // 首选路径：交给 prctl 的 `policy revoke`（守护 ADMIN 通道）。CLI 会写入 allowed=false 的持久规则
                // 并下发运行期撤销，因此「删除」在持久层的最终形态是显式拒绝（与运行期按 UID 拒绝一致）。
                // 只有 CLI 子进程根本没有创建（返回 null）才落回下方直写兼容路径；CLI 运行过而结果未知时，
                // 它会记录拒绝意图并抛出异常，这里不会替它重做一次。
                policyRemoveViaCli(secrets, sid, uid, packageName, txn)?.let { return@withElevatedKernel it }
                // ---- 兼容路径（直写内核）：仅在 CLI 不可用或未确认时使用 ----
                // Removal follows the same transaction contract as set: write intent first, clear only after full convergence.
                if (!journalUpsertTxn(txn, uid, packageName, false, "remove-intent")) {
                    throw IllegalStateException(
                        "无法写入变更事务记录（txn=" + txn + "，读回不一致）；已停止本次删除",
                    )
                }
                val before = loadRulesRaw()
                val rules = before.toMutableList()
                val removed = rules.removeAll { it.uid == uid && it.packageName == packageName }
                if (!removed) {
                    // 目标持久条目不存在时，若同 UID 还有其它生效规则，删除没有闭合：
                    // 下一次对账会把它重新下发。保留事务记录并如实返回未确认。
                    val otherAllowed = rules.any { it.uid == uid && it.allowed }
                    if (otherAllowed) {
                        throw IllegalStateException(
                            "未匹配到目标规则，且同 UID 仍有其它生效规则（uid=" + uid + "）；持久拒绝未确立",
                        )
                    }
                }
                if (removed && !commitRules(rules)) {
                    throw IllegalStateException("策略提交失败（已保存但校验不一致），未撤销运行期；事务记录保留")
                }
                if (removed) publishAllowTableElevated(rules)
                // Durable side must actually be gone: another rule for the same UID that is still
                // allowed would be re-applied by the next reconcile, so the removal is not closed.
                val stillAllowed = rules.any { it.uid == uid && it.allowed }
                if (stillAllowed) {
                    throw IllegalStateException(
                        "同一 UID 仍有其它生效规则（uid=$uid）；持久拒绝未确立，事务记录保留",
                    )
                }
                val rc = NativeKernelBridge.nativeSyscall6(
                    secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B08L,
                    uid.toLong() and 0xFFFF_FFFFL, 0L,
                )
                val runtimeDenied = rc == 0L
                val uids = ledger.uids().toMutableSet()
                if (runtimeDenied) uids -= uid else uids += uid
                val ledgerOk = saveLedger(uids.toList())
                val pendingSaved = if (runtimeDenied) true else addPending(uid)
                if (!ledgerOk) {
                    throw IllegalStateException(
                        buildString {
                            append("账本写入失败；")
                            append(if (runtimeDenied) "运行期撤销已确认" else "运行期撤销待确认")
                            append("；")
                            append(if (pendingSaved) "拒绝意图已保存" else "拒绝意图待核对（待处理记录写入失败，原件已保留）")
                            append("；事务记录保留，下次对账继续恢复")
                        },
                    )
                }
                // 清事务记录的前提（三者缺一不可）：持久拒绝已确立（磁盘上同 UID 没有任何生效规则）
                // + 运行期撤销成功 + 待处理记录已落盘。任一不满足都保留 journal 并如实返回未确认，
                // 避免把「未闭合」的删除当成已完成（否则下次对账会按残留规则重新下发授权）。
                val denialEstablished = runCatching {
                    loadRulesRaw().none { it.uid == uid && it.allowed }
                }.getOrDefault(false)
                val cleared = denialEstablished && runtimeDenied && pendingSaved && journalClearTxn(txn, uid)
                syncedPolicyKey = secrets.fastFailKey
                val rule = PolicyRule(
                    uid = uid,
                    packageName = packageName,
                    allowed = false,
                    capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
                    updatedAt = System.currentTimeMillis() / 1000L,
                    replayState = when {
                        !runtimeDenied -> "pending_revoke"
                        !cleared -> "unconfirmed"
                        else -> "revoked"
                    },
                )
                PolicyChangeResult(
                    rule = rule,
                    backend = "kernel",
                    saved = true,
                    runtimeApplied = runtimeDenied,
                    entryPrepared = true,
                    entryError = null,
                    ledgerOk = ledgerOk,
                    pendingRevoke = !runtimeDenied,
                    // Removal semantics mean "denial target satisfied": true even if no rule existed previously.
                    policyCommitted = true,
                    runtimeState = if (runtimeDenied && denialEstablished) "confirmed" else "unconfirmed",
                    pendingSaved = pendingSaved,
                    journalCleared = cleared,
                    message = when {
                        !denialEstablished -> "持久拒绝未确立（持久层仍有同 UID 生效规则），事务记录保留，下次对账继续确认"
                        runtimeDenied && cleared -> "已保存并撤销"
                        runtimeDenied -> "拒绝意图已保存，事务记录清除失败，下次对账会再次确认"
                        else -> "拒绝意图已保存，运行期撤销待确认（下次同步会继续撤销）"
                    },
                )
            }
        }

    /**
     * 通过守护 ADMIN 通道（`prctl policy allow|deny`）执行一次授权/拒绝。
     *
     * 返回 `null` **只**表示 CLI 子进程根本没有创建（二进制缺失/密钥不可用/exec 失败），
     * 调用方才落回直写兼容路径；CLI 一旦启动过，它就是这次变更的写入者——结果未知会记录拒绝意图
     * 并抛错，绝不改走直写。
     *
     * 事务号由管理器侧生成并在启动 CLI **之前**落盘：CLI 的 `policy` 子命令没有 `--txn` 参数（不改 CLI），
     * 因此本侧用自己的 txn 关联这次变更的确认、终态回执与清理（审查 P1-1）。
     * 返回结果表示 CLI 已确认：持久层写后回读一致、运行期读回一致、终态回执已落盘、本事务行已清理。
     */
    private fun policySetViaCli(
        secrets: KernelSecrets,
        sid: Long,
        uid: Int,
        packageName: String,
        allowed: Boolean,
        capsMask: Long,
        txn: String,
    ): PolicyChangeResult? {
        val existing = runCatching {
            loadRulesRaw().firstOrNull { it.uid == uid && it.packageName == packageName }
        }.getOrNull()
        val userId = existing?.userId ?: currentUserId()
        val systemKind = existing?.kind == "system"
        // 启动 CLI 之前先把意图按事务号落盘：CLI 一旦跑起来而结果读不出来，这条记录就是唯一的持久证据。
        if (!journalUpsertTxn(txn, uid, packageName, allowed, "intent")) {
            throw IllegalStateException(
                "无法写入变更事务记录（txn=" + txn + "，存储不可用或读回不一致）；已停止本次变更",
            )
        }
        val res = when (
            val outcome = runPolicyCli(
                if (allowed) "allow" else "deny", uid, packageName, capsMask, userId, systemKind, txn,
            )
        ) {
            // 只有「子进程根本没有创建」才允许回退直写兼容路径（旧环境/旧 CLI）。
            is PolicyCliOutcome.NotStarted -> {
                // 子进程没有创建：本侧刚写的意图也撤回，不留下没有写入者的事务行。
                journalClearTxn(txn, uid)
                logWarn("PhaseRootPolicy", "policy CLI 未启动（" + outcome.reason + "）：回退直写兼容路径")
                return null
            }
            // 进程已创建但结果读不出来：先按同一 txn 查询守护/回执；仍未知才保留 pending 并报错。
            is PolicyCliOutcome.Unknown -> {
                val queried = queryPolicyTxn(txn)
                val pendingSaved = addPending(uid)
                val qNote = when (queried) {
                    true -> "（守护已确认提交 txn=$txn）"
                    false -> "（守护未确认 txn=$txn）"
                    null -> ""
                }
                throw IllegalStateException(
                    buildString {
                        append("CLI 已启动但结果未知（")
                        append(outcome.reason)
                        append("）")
                        append(qNote)
                        append("；本次变更的写入者是 CLI，管理器不再直写策略，只查询原事务 txn=")
                        append(txn)
                        append(
                            if (pendingSaved) "（拒绝意图与事务记录已保留，下次对账继续确认）"
                            else "（待处理记录写入失败——请人工核对）",
                        )
                    },
                )
            }
            is PolicyCliOutcome.Completed -> Triple(outcome.rc, outcome.stdout, outcome.stderr)
        }
        // The CLI ran but did not report success: the durable outcome is unknown. Falling back to a
        // second direct write could duplicate or override a change that already happened, so the
        // caller gets an explicit "unconfirmed" error and no write of any kind.
        // Exception: if the CLI failed during the pre-mutation identity probe (e.g. HyperOS `cmd package`
        // unavailable under elevation) and disk policy is unchanged, clear our intent and fall back to
        // the Manager's PackageManager-verified direct-write path.
        if (res.first != 0) {
            val errText = (res.third.trim() + " " + res.second.trim()).lowercase()
            val probeFailure = listOf(
                "probe_failed",
                "can't find service",
                "cmd package",
                "/system/bin/cmd",
                "/system/bin/pm",
                "pm list",
                "signatures line not found",
                "exited with",
                "identity",
            ).any { errText.contains(it) }
            if (probeFailure) {
                val after = runCatching { loadRulesRaw().firstOrNull { it.uid == uid } }.getOrNull()
                if (after == existing) {
                    journalClearTxn(txn, uid)
                    logWarn(
                        "PhaseRootPolicy",
                        "policy CLI identity probe failed before mutation (rc=${res.first}): ${res.third.trim().take(200)}; falling back to direct-write",
                    )
                    return null
                }
            }
            throw IllegalStateException(
                "CLI 未确认成功（rc=" + res.first + "，txn=" + txn + "）：" + res.third.trim().take(200) +
                    "；结果未知，本次不写策略，请先核验再重试",
            )
        }
        // CLI 已在写后回读校验；这里仍以磁盘为准再确认一次，取不到或方向不一致都按未确认处理。
        val persisted = runCatching {
            loadRulesRaw().firstOrNull { it.uid == uid && it.packageName == packageName }
        }.getOrNull() ?: throw IllegalStateException(
            "CLI 返回成功但无法回读策略；结果未知，本次不再写入（事务记录 txn=" + txn + " 保留）",
        )
        if (persisted.allowed != allowed || (allowed && persisted.capsMask != capsMask)) {
            throw IllegalStateException(
                "CLI 返回成功但持久层策略不一致（allowed=${persisted.allowed}, caps=${persisted.capsMask}）；结果未知，本次不再写入",
            )
        }
        // 撤销方向的两项确认必须在更新账本之前完成：撤销没生效时账本不能把这个 UID 当成已撤销。
        var runtimeText = "confirmed"
        if (!allowed) {
            val member = runtimeAllowMember(secrets, sid, uid)
            // A failed readback is unknown, not revoked: keep the intent and refuse to claim success.
            if (member != false) {
                val pendingOk = addPending(uid)
                throw IllegalStateException(
                    buildString {
                        append(
                            if (member == null) "CLI revoke 返回成功，但内核允许表读回失败（状态未知），无法确认撤销已生效 uid="
                            else "CLI revoke 返回成功，但内核允许表读回仍包含 uid=",
                        )
                        append(uid)
                        append("；撤销未生效，事务记录（txn=")
                        append(txn)
                        append("）已保留")
                        append(if (pendingOk) "，拒绝意图已记录" else "，待处理记录写入失败")
                    },
                )
            }
            runtimeText = if (member == false) "denied" else "write_only"
            if (persistentDenial(uid) != true) {
                val pendingOk = addPending(uid)
                throw IllegalStateException(
                    buildString {
                        append("CLI 返回成功但持久层仍存在同 UID 生效规则：持久拒绝未确立（txn=")
                        append(txn)
                        append("）；事务记录已保留，下次对账继续确认")
                        append(if (pendingOk) "" else "（待处理记录写入失败）")
                    },
                )
            }
        }
        val uids = readLedger().uids().toMutableSet()
        if (allowed) uids += uid else uids -= uid
        val ledgerOk = saveLedger(uids.toList())
        if (!ledgerOk) {
            if (allowed) {
                // 账本未落地：必须撤销刚下发的运行期授权，避免运行期与账本分离。
                val crc = runPolicyCli(
                    "revoke", uid, packageName, capsMask, userId, persisted.kind == "system",
                )
                // 补偿撤销只有「进程跑完且退出 0」才算成功；未启动或结果未知都按失败处理并登记拒绝意图。
                val compensated = crc is PolicyCliOutcome.Completed && crc.rc == 0
                val pendingOk = if (compensated) true else addPending(uid)
                throw IllegalStateException(
                    buildString {
                        append("账本写入失败")
                        append(if (compensated) "，已通过 CLI 撤销运行期授权" else "，且 CLI 补偿撤销失败")
                        append("；")
                        append(if (pendingOk) "拒绝意图已记录" else "待处理记录写入失败")
                        append("——请重新同步并重新授权")
                    },
                )
            }
            val pendingOk = addPending(uid)
            throw IllegalStateException(
                buildString {
                    append("账本写入失败；运行期撤销已由 CLI 确认")
                    append("；")
                    append(if (pendingOk) "拒绝意图已记录" else "待处理记录写入失败（原件已保留）")
                    append("——请人工核对")
                },
            )
        }
        // 持久层与运行期都已确认，事务记录可以清除；清除失败要如实返回未确认。
        // 撤销方向还要求终态回执 (txn, generation) 先落盘：回执写不进去就保留意图，下一轮继续确认。
        val journalCleared = if (allowed) {
            journalClearTxn(txn, uid)
        } else {
            val generation = bumpGeneration()
            val receiptOk = generation >= 0L && receiptAppend(
                RevokeReceipt(
                    txn = txn,
                    uid = uid,
                    generation = generation,
                    durable = "denied",
                    runtime = runtimeText,
                    subject = "closed",
                    at = System.currentTimeMillis(),
                    pkg = packageName,
                ),
            )
            receiptOk && journalClearTxn(txn, uid)
        }
        val entry = if (allowed) ensureSuInstalledElevated(secrets) else EntryPrep(true, null)
        syncedPolicyKey = secrets.fastFailKey
        val state = when {
            !journalCleared -> "unconfirmed"
            allowed -> "applied"
            else -> "revoked"
        }
        return PolicyChangeResult(
            rule = persisted.copy(replayState = state),
            backend = "kernel",
            saved = true,
            runtimeApplied = true,
            entryPrepared = entry.ok,
            entryError = entry.error,
            ledgerOk = true,
            pendingRevoke = false,
            policyCommitted = true,
            runtimeState = if (journalCleared) "confirmed" else "unconfirmed",
            pendingSaved = true,
            journalCleared = journalCleared,
            message = when {
                !journalCleared -> "变更已生效（txn=" + txn + "），但事务记录清除失败，下次对账会再次确认"
                allowed && !entry.ok -> "策略已保存并生效（ADMIN 通道），但入口程序未就绪：" + entry.error
                allowed -> "已保存并生效（ADMIN 通道）"
                else -> "已保存并撤销（ADMIN 通道，运行期读回=" + runtimeText + "）"
            },
        )
    }

    /**
     * 通过守护 ADMIN 通道（`prctl policy revoke`）删除一条规则。
     *
     * CLI 写入的是 `allowed=false` 的持久规则（不是删掉条目），因此「删除」的最终形态是显式拒绝，
     * 与运行期按 UID 拒绝一致。
     *
     * 返回 `null` **只**表示 CLI 子进程根本没有创建（二进制缺失/密钥不可用/exec 失败），
     * 调用方才落回直写兼容路径。
     * CLI 一旦运行过，它就已经是这一次变更的写入者：进程已创建但退出码/输出读不出来属于「结果未知」，
     * 非零退出或持久回读不确定同样属于「结果未知」，都必须在原写入者上继续确认，
     * 绝不切换到第二个写入者把同一次撤销再做一遍。
     * 事务号由管理器侧生成并在启动前落盘，清理只按这个 txn 进行（审查 P1-1）。
     */
    private fun policyRemoveViaCli(
        secrets: KernelSecrets,
        sid: Long,
        uid: Int,
        packageName: String,
        txn: String,
    ): PolicyChangeResult? {
        val existing = runCatching {
            loadRulesRaw().firstOrNull { it.uid == uid && it.packageName == packageName }
        }.getOrNull()
        val userId = existing?.userId ?: currentUserId()
        val capsMask = existing?.capsMask ?: CapabilityCatalog.PRESET_FULL_ROOT
        // 启动 CLI 之前先把删除意图按事务号落盘：CLI 没有 --txn 参数，本侧用它关联清理与回执。
        if (!journalUpsertTxn(txn, uid, packageName, false, "remove-intent")) {
            throw IllegalStateException(
                "无法写入删除事务记录（txn=" + txn + "，存储不可用或读回不一致）；已停止本次删除",
            )
        }
        val res = when (
            val outcome = runPolicyCli(
                "revoke", uid, packageName, capsMask, userId, existing?.kind == "system",
            )
        ) {
            // 只有「子进程根本没有创建」才允许回退直写兼容路径（旧环境/旧 CLI）。
            is PolicyCliOutcome.NotStarted -> {
                // 子进程没有创建：本侧刚写的意图也撤回，不留下没有写入者的事务行。
                journalClearTxn(txn, uid)
                logWarn("PhaseRootPolicy", "policy CLI 未启动（" + outcome.reason + "）：回退直写兼容路径")
                return null
            }
            // 进程已创建但结果读不出来：CLI 可能已经提交，绝不再直写同一次撤销。
            is PolicyCliOutcome.Unknown -> {
                val pendingSaved = addPending(uid)
                throw IllegalStateException(
                    buildString {
                        append("CLI 已启动但结果未知（")
                        append(outcome.reason)
                        append("）；本次变更的写入者是 CLI，管理器不再直写策略，只查询原事务 txn=")
                        append(txn)
                        append(
                            if (pendingSaved) "（拒绝意图与事务记录已保留，下次对账继续确认）"
                            else "（待处理记录写入失败——请人工核对）",
                        )
                    },
                )
            }
            is PolicyCliOutcome.Completed -> outcome
        }
        // CLI 已经运行过：它写下了持久规则并尝试下发运行期撤销。失败意味着「结果未知」，不是
        // 「没人做过」。此时回退直写等于第二个写入者对同一次撤销重做一遍，正是审查点出的路径。
        if (res.rc != 0) {
            val pendingSaved = addPending(uid)
            throw IllegalStateException(
                buildString {
                    append("CLI 未确认成功（rc=")
                    append(res.rc)
                    append("，txn=")
                    append(txn)
                    append("）：")
                    append(res.stderr.trim().take(200))
                    append("；本次变更的写入者是 CLI，管理器不再直写策略。")
                    append(
                        if (pendingSaved) "拒绝意图与事务记录已保留，下次对账继续确认"
                        else "待处理记录写入失败——请人工核对",
                    )
                },
            )
        }
        // 持久拒绝是否已确立：以磁盘为准，同 UID 不允许再存在任何生效规则。
        val rules = runCatching { loadRulesRaw() }.getOrNull()
            ?: run {
                val pendingSaved = addPending(uid)
                throw IllegalStateException(
                    "CLI 返回成功但无法回读策略；结果未知，管理器不再直写策略（txn=" + txn + "）" +
                        if (pendingSaved) "（拒绝意图已记录，下次对账继续确认）" else "（待处理记录写入失败）",
                )
            }
        val denialEstablished = rules.none { it.uid == uid && it.allowed }
        if (!denialEstablished) {
            val pendingSaved = addPending(uid)
            throw IllegalStateException(
                "CLI revoke 返回成功但同 UID 仍存在生效规则：持久拒绝未确立（txn=" + txn + "）；" +
                    if (pendingSaved) "拒绝意图与事务记录已保留，管理器不再直写策略"
                    else "待处理记录写入失败——请人工核对",
            )
        }
        // 运行期读回：写返回码只说明内核接受了调用，允许表读回才说明撤销真的生效。
        val member = runtimeAllowMember(secrets, sid, uid)
        // Unknown readback is not a revocation: keep the intent and stay unconfirmed.
        if (member != false) {
            val pendingOk = addPending(uid)
            throw IllegalStateException(
                buildString {
                    append(
                        if (member == null) "CLI revoke 返回成功，但内核允许表读回失败（状态未知），无法确认撤销已生效 uid="
                        else "CLI revoke 返回成功，但内核允许表读回仍包含 uid=",
                    )
                    append(uid)
                    append("；撤销未生效，事务记录（txn=")
                    append(txn)
                    append("）已保留")
                    append(if (pendingOk) "，拒绝意图已记录" else "，待处理记录写入失败")
                },
            )
        }
        val runtimeText = if (member == false) "denied" else "write_only"
        val uids = readLedger().uids().toMutableSet()
        uids -= uid
        val ledgerOk = saveLedger(uids.toList())
        // 清掉历史待处理记录中属于本 UID 的条目；写失败要如实返回未确认（绝不静默）。
        val pendingSaved = when (val p = readPending()) {
            is PendingState.Corrupt -> false
            is PendingState.Missing -> true
            is PendingState.Ok ->
                if (p.uids().contains(uid)) writePending(p.uids().filter { it != uid }) else true
        }
        if (!ledgerOk) {
            throw IllegalStateException(
                buildString {
                    append("账本写入失败；运行期撤销已由 CLI 确认")
                    append("；")
                    append(if (pendingSaved) "拒绝意图已保存" else "待处理记录写入失败（原件已保留）")
                    append("；事务记录保留，下次对账继续恢复")
                },
            )
        }
        // 只有「持久拒绝已确立」+「运行期读回不是允许」+「待处理记录已落盘」+「终态回执已落盘」
        // 才按事务清理；否则保留意图并如实返回未确认（审查 P0-2）。
        val generation = bumpGeneration()
        val receiptOk = generation >= 0L && receiptAppend(
            RevokeReceipt(
                txn = txn,
                uid = uid,
                generation = generation,
                durable = "denied",
                runtime = runtimeText,
                subject = "closed",
                at = System.currentTimeMillis(),
                pkg = packageName,
            ),
        )
        val cleared = receiptOk && denialEstablished && pendingSaved && journalClearTxn(txn, uid)
        syncedPolicyKey = secrets.fastFailKey
        val persisted = rules.firstOrNull { it.uid == uid && it.packageName == packageName }
        val rule = PolicyRule(
            uid = uid,
            packageName = packageName,
            allowed = false,
            capsMask = persisted?.capsMask ?: capsMask,
            updatedAt = persisted?.updatedAt ?: (System.currentTimeMillis() / 1000L),
            userId = persisted?.userId ?: userId,
            sigToken = persisted?.sigToken,
            sigCerts = persisted?.sigCerts,
            kind = persisted?.kind ?: "app",
            replayState = when {
                !cleared -> "unconfirmed"
                else -> "revoked"
            },
        )
        return PolicyChangeResult(
            rule = rule,
            backend = "kernel",
            saved = true,
            runtimeApplied = true,
            entryPrepared = true,
            entryError = null,
            ledgerOk = true,
            pendingRevoke = false,
            policyCommitted = true,
            runtimeState = if (cleared) "confirmed" else "unconfirmed",
            pendingSaved = pendingSaved,
            journalCleared = cleared,
            message = when {
                !pendingSaved -> "运行期撤销已确认，但待处理记录未落盘；事务记录保留，下次对账会再次确认"
                !receiptOk -> "运行期撤销已确认，但终态回执未落盘；事务记录（txn=" + txn + "）保留，下次对账会再次确认"
                cleared -> "已保存并撤销（ADMIN 通道，运行期读回=" + runtimeText + "）"
                else -> "拒绝意图已保存，事务记录清除失败，下次对账会再次确认"
            },
        )
    }

    /** User ID recorded in the rule; falls back to current user if absent. */
    private fun existingUserId(uid: Int, packageName: String): Int =
        loadRulesRaw().firstOrNull { it.uid == uid && it.packageName == packageName }?.userId
            ?: currentUserId()

    override suspend fun exec(uid: Int, packageName: String, command: String): BridgeResult<ExecResult> =
        BridgeResult.Error("ENOTSUP", "Manager 无法代所选应用验证其实际执行身份")

    /**
     * Module list: **prefer authoritative CLI output** and fall back to local inference only when CLI is unavailable.
     *
     * CLI output includes capability-table verdicts (`unavailable` / `needs_verification`),
     * keeping list, preview, and toggle consistent with runtime enforcement.
     */
    override suspend fun modList(): BridgeResult<List<L0Module>> = withContext(kernelDispatcher) {
        val fromCli = runCatching {
            runPrctlModWithKey64("list", "--dir", modulesDir().absolutePath)
        }.getOrNull()
        if (fromCli != null && fromCli.first == 0) {
            val parsed = runCatching { parseModuleListJson(fromCli.second) }.getOrNull()
            if (!parsed.isNullOrEmpty() || fromCli.second.trim() == "[]") {
                return@withContext BridgeResult.Success(parsed ?: emptyList())
            }
        }
        withElevatedKernel { _, _, _ ->
            listModulesRaw()
        }
    }

    /** Parse the JSON array from `prctl mod list` (source of authoritative compatibility verdicts). */
    private fun parseModuleListJson(raw: String): List<L0Module> {
        val arr = JSONArray(raw.trim())
        val out = mutableListOf<L0Module>()
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            val caps = o.optLong("caps", 0x200002L)
            val sectx = o.opt("secontext") as? String
            val pidNum = if (o.has("pid") && !o.isNull("pid")) o.optInt("pid") else null
            out += L0Module(
                id = o.optString("id", ""),
                name = o.optString("name", ""),
                version = o.optString("version", ""),
                versionCode = if (o.has("version_code") && !o.isNull("version_code")) o.optLong("version_code") else null,
                updateJson = if (o.has("update_json") && !o.isNull("update_json")) o.optString("update_json").takeIf { it.isNotBlank() } else null,
                author = o.optString("author", ""),
                description = o.optString("description", ""),
                caps = caps,
                capsHex = o.optString("caps_hex", "0x" + caps.toString(16)),
                entry = o.optString("entry", "run.sh"),
                enabled = o.optBoolean("enabled", false),
                mode = o.optString("mode", "oneshot"),
                autostart = o.optBoolean("autostart", true),
                secontext = sectx,
                trustedAvc = o.optBoolean("trusted_avc", false),
                running = o.optBoolean("running", false),
                pid = pidNum,
                type = o.optString("type", "l0"),
                requires = o.optJSONArray("requires")?.let { a ->
                    List(a.length()) { a.getString(it) }
                }.orEmpty(),
                unsupportedRequirement = o.opt("unsupported_requirement") as? String,
                needsVerification = o.optBoolean("needs_verification", false),
                hasWebroot = o.optBoolean("has_webroot", false),
            )
        }
        return out.sortedBy { it.id }
    }

    override suspend fun modToggle(id: String, enabled: Boolean): BridgeResult<Boolean> =
        withContext(kernelDispatcher) {
            withElevatedKernel { _, _, _ ->
                // Re-verify against the **authoritative CLI verdict** before enabling, matching list/preview/runtime.
                // Distinguish three cases: query failed (may fall back to local), query succeeded with empty list,
                // or query succeeded without the target — the last two mean CLI excluded the module, so reject directly.
                val cliRaw = runCatching {
                    runPrctlModWithKey64("list", "--dir", modulesDir().absolutePath)
                }.getOrNull()
                val cliList = cliRaw?.takeIf { it.first == 0 }
                    ?.let { runCatching { parseModuleListJson(it.second) }.getOrNull() }
                val module = when {
                    cliList != null -> cliList.firstOrNull { it.id == id }
                        ?: error("模块 '$id' 未出现在命令行权威列表中（清单可能无效），拒绝启用")
                    else -> listModulesRaw().firstOrNull { it.id == id }
                        ?: error("module '$id' not found")
                }
                if (enabled) module.unsupportedRequirement?.let {
                    error("unsupported requirement: $it")
                }
                val path = findModuleDir(id) ?: error("module '$id' not found")
                val flag = File(path, "disable").toPath()
                if (enabled) Files.deleteIfExists(flag)
                else if (!Files.exists(flag, NOFOLLOW_LINKS)) Files.createFile(flag)
                enabled
            }
        }

    /**
     * Runs prctl with plain arguments, for the commands that need no key material (migration scan).
     *
     * Streams are drained sequentially before [Process.waitFor]: prctl writes little here, and reading
     * both pipes after the wait is what deadlocks on a chatty child.
     */
    private fun runPrctlPlain(vararg prctlArgs: String): Triple<Int, String, String>? {
        val bin = resolvePrctlBinary() ?: return null
        return when (val outcome = launchPrctl(listOf(bin) + prctlArgs.toList(), null, PRCTL_EXIT_TIMEOUT_SECONDS)) {
            is PolicyCliOutcome.Completed -> Triple(outcome.rc, outcome.stdout, outcome.stderr)
            is PolicyCliOutcome.NotStarted -> null
            is PolicyCliOutcome.Unknown -> Triple(-1, "", outcome.reason)
        }
    }

    override suspend fun scanMigration(): BridgeResult<MigrationReport> =
        withContext(kernelDispatcher) {
            val (rc, stdout, stderr) = runPrctlWithKey("migrate", "scan")
                ?: return@withContext BridgeResult.Error("ENOENT", "未找到 prctl 可执行文件")
            val line = stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("detections") }
            if (rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    stderr.ifBlank { "迁移扫描未返回结构化结论 (rc=$rc)" },
                )
            }
            runCatching { MigrationReport.parse(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "迁移扫描结果无法解析") },
            )
        }

    override suspend fun cleanMigration(): BridgeResult<MigrationCleanResult> =
        withContext(kernelDispatcher) {
            val (rc, stdout, stderr) = runPrctlWithKey("migrate", "clean", "--yes")
                ?: return@withContext BridgeResult.Error("ENOENT", "未找到 prctl 可执行文件")
            val line = stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("removed") }
            if (rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    stderr.ifBlank { "迁移清理失败 (rc=$rc)" },
                )
            }
            runCatching { MigrationCleanResult.parse(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "迁移清理结果无法解析") },
            )
        }

    override suspend fun keepMigration(): BridgeResult<Boolean> =
        withContext(kernelDispatcher) {
            val (rc, _, stderr) = runPrctlWithKey("migrate", "keep")
                ?: return@withContext BridgeResult.Error("ENOENT", "未找到 prctl 可执行文件")
            if (rc != 0) {
                BridgeResult.Error("EIO", stderr.ifBlank { "记录迁移选择失败 (rc=$rc)" })
            } else {
                BridgeResult.Success(true)
            }
        }

    override suspend fun sveStatus(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        withContext(prctlDispatcher) {
            val completed = when (val outcome = launchPrctlWithKey("sve", "list", "--state", storageDir.absolutePath)) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("\"enabled\"") }
            if (completed.rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    completed.stderr.ifBlank { "SVE 状态返回异常 (rc=${completed.rc})" },
                )
            }
            runCatching { parseSveStatus(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "SVE 状态解析失败") },
            )
        }

    override suspend fun sveSetEnabled(enabled: Boolean): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        withContext(prctlDispatcher) {
            val args = mutableListOf("sve", if (enabled) "enable" else "disable", "--state", storageDir.absolutePath)
            if (enabled) {
                val sveBin = File(File(appContext?.applicationInfo?.nativeLibraryDir ?: ""), "libpr_sve.so")
                if (sveBin.isFile) {
                    args += listOf("--bin", sveBin.absolutePath)
                }
            }
            val completed = when (val outcome = launchPrctlWithKey(*args.toTypedArray())) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("\"enabled\"") }
            if (completed.rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    completed.stderr.ifBlank { "SVE 开关操作失败 (rc=${completed.rc})" },
                )
            }
            runCatching { parseSveStatus(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "SVE 结果解析失败") },
            )
        }

    override suspend fun sveSetUid(uid: Int, enabled: Boolean): BridgeResult<com.phaseroot.manager.data.model.SveUidResult> =
        withContext(prctlDispatcher) {
            val cmd = if (enabled) "feed" else "clean"
            val completed = when (
                val outcome = launchPrctlWithKey("sve", cmd, "--uid", uid.toString(), "--state", storageDir.absolutePath)
            ) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("\"view\"") }
            if (completed.rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    completed.stderr.ifBlank { "SVE 主体配置失败 (rc=${completed.rc})" },
                )
            }
            runCatching {
                val obj = JSONObject(line)
                com.phaseroot.manager.data.model.SveUidResult(
                    uid = obj.optInt("uid", uid),
                    view = obj.optBoolean("view", enabled),
                    disk = obj.optString("disk", ""),
                    runtime = obj.optString("runtime", ""),
                )
            }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "SVE 主体结果解析失败") },
            )
        }

    override suspend fun sveUpdateConfig(
        appopsConfinement: Boolean?,
        observationSettings: Boolean?,
        decoySu: Boolean?,
        kgslIsolation: Boolean?,
        pidClockIsolation: Boolean?,
        oemBinderGuard: Boolean?,
    ): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        withContext(prctlDispatcher) {
            val args = mutableListOf("sve", "config", "set", "--state", storageDir.absolutePath)
            if (appopsConfinement != null) {
                args += listOf("--appops-confinement", if (appopsConfinement) "on" else "off")
            }
            if (observationSettings != null) {
                args += listOf("--observation-settings", if (observationSettings) "on" else "off")
            }
            if (kgslIsolation != null) {
                args += listOf("--kgsl-isolation", if (kgslIsolation) "on" else "off")
            }
            if (pidClockIsolation != null) {
                args += listOf("--pid-clock-isolation", if (pidClockIsolation) "on" else "off")
            }
            if (oemBinderGuard != null) {
                args += listOf("--oem-binder-guard", if (oemBinderGuard) "on" else "off")
            }
            if (decoySu != null) {
                args += listOf("--decoy-su", if (decoySu) "on" else "off")
                if (decoySu) {
                    val sveBin = File(File(appContext?.applicationInfo?.nativeLibraryDir ?: ""), "libpr_sve.so")
                    if (sveBin.isFile) {
                        args += listOf("--bin", sveBin.absolutePath)
                    }
                }
            }
            val completed = when (val outcome = launchPrctlWithKey(*args.toTypedArray())) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("\"enabled\"") }
            if (completed.rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    completed.stderr.ifBlank { "SVE 策略更新失败 (rc=${completed.rc})" },
                )
            }
            runCatching { parseSveStatus(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "SVE 策略结果解析失败") },
            )
        }

    override suspend fun svePruneArtifacts(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        withContext(prctlDispatcher) {
            val completed = when (val outcome = launchPrctlWithKey("sve", "prune", "--state", storageDir.absolutePath)) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("\"enabled\"") }
            if (completed.rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    completed.stderr.ifBlank { "SVE 残留清理失败 (rc=${completed.rc})" },
                )
            }
            runCatching { parseSveStatus(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "SVE 清理结果解析失败") },
            )
        }

    override suspend fun sveReconcileAll(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        withContext(prctlDispatcher) {
            val completed = when (val outcome = launchPrctlWithKey("sve", "reconcile", "--state", storageDir.absolutePath)) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("{") && it.contains("\"enabled\"") }
            if (completed.rc != 0 || line == null) {
                return@withContext BridgeResult.Error(
                    "EIO",
                    completed.stderr.ifBlank { "SVE 状态对齐失败 (rc=${completed.rc})" },
                )
            }
            runCatching { parseSveStatus(JSONObject(line)) }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "SVE 对齐结果解析失败") },
            )
        }

    private fun parseSveStatus(obj: JSONObject): com.phaseroot.manager.data.model.SveStatus {
        fun intList(key: String): List<Int> {
            val arr = obj.optJSONArray(key) ?: return emptyList()
            return buildList {
                for (i in 0 until arr.length()) add(arr.optInt(i))
            }
        }
        return com.phaseroot.manager.data.model.SveStatus(
            enabled = obj.optBoolean("enabled", false),
            installed = obj.optBoolean("installed", false),
            entryReady = obj.optBoolean("entry_ready", false),
            viewReady = obj.optBoolean("view_ready", false),
            mode = obj.optString("mode", "privacy_confine"),
            appopsConfinement = obj.optBoolean("appops_confinement", true),
            observationSettings = obj.optBoolean("observation_settings", true),
            decoySu = obj.optBoolean("decoy_su", false),
            kgslIsolation = obj.optBoolean("kgsl_isolation", true),
            pidClockIsolation = obj.optBoolean("pid_clock_isolation", true),
            oemBinderGuard = obj.optBoolean("oem_binder_guard", false),
            hiddenPidCount = obj.optInt("hidden_pid_count", 0),
            tableCapacity = obj.optInt("table_capacity", 16),
            staleArtifacts = obj.optInt("stale_artifacts", 0),
            uids = intList("uids"),
            runtimeUids = intList("runtime_uids"),
        )
    }

    private fun parseBootPropStatusJson(
        stdout: String,
    ): com.phaseroot.manager.data.model.BootPropStatus? {
        val line = stdout.lineSequence().map { it.trim() }
            .lastOrNull { it.startsWith("{") && it.contains("\"hardened\"") }
            ?: return null
        return runCatching {
            val o = JSONObject(line)
            com.phaseroot.manager.data.model.BootPropStatus(
                persisted = o.optBoolean("persisted", false),
                hardened = o.optBoolean("hardened", false),
                flashLocked = o.optString("flash_locked", ""),
                verifiedBootState = o.optString("verifiedbootstate", ""),
                vbmetaState = o.optString("vbmeta_state", ""),
                verityMode = o.optString("veritymode", ""),
            )
        }.getOrNull()
    }

    override suspend fun propStatus(): BridgeResult<com.phaseroot.manager.data.model.BootPropStatus> =
        withContext(prctlDispatcher) {
            val completed = when (val outcome = launchPrctlWithKey("prop", "status", "--state", storageDir.absolutePath)) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            if (completed.rc != 0) {
                return@withContext BridgeResult.Error("EIO", completed.stderr.ifBlank { "属性状态查询失败 (rc=${completed.rc})" })
            }
            parseBootPropStatusJson(completed.stdout)?.let {
                BridgeResult.Success(it)
            } ?: BridgeResult.Error("EPARSE", "属性状态解析失败")
        }

    override suspend fun propHarden(enable: Boolean): BridgeResult<com.phaseroot.manager.data.model.BootPropStatus> =
        withContext(prctlDispatcher) {
            val args = if (enable) {
                arrayOf("prop", "harden", "--persist", "--state", storageDir.absolutePath)
            } else {
                arrayOf("prop", "disable", "--state", storageDir.absolutePath)
            }
            val completed = when (val outcome = launchPrctlWithKey(*args)) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            if (completed.rc != 0) {
                return@withContext BridgeResult.Error("EIO", completed.stderr.ifBlank { "属性隐匿操作失败 (rc=${completed.rc})" })
            }
            parseBootPropStatusJson(completed.stdout)?.let { BridgeResult.Success(it) } ?: propStatus()
        }

    override suspend fun propApplyPersisted(): BridgeResult<com.phaseroot.manager.data.model.BootPropStatus> =
        withContext(prctlDispatcher) {
            val completed = when (
                val outcome = launchPrctlWithKey("prop", "apply", "--state", storageDir.absolutePath)
            ) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            if (completed.rc != 0) {
                return@withContext BridgeResult.Error("EIO", completed.stderr.ifBlank { "属性持久化对齐失败 (rc=${completed.rc})" })
            }
            parseBootPropStatusJson(completed.stdout)?.let { BridgeResult.Success(it) } ?: propStatus()
        }

    override suspend fun listInstalledAppsElevated(
        userId: Int,
    ): BridgeResult<List<com.phaseroot.manager.util.InstalledAppInfo>> =
        withContext(prctlDispatcher) {
            val completed = when (
                val outcome = launchPrctlWithKey("apps", "list", "--user", userId.toString())
            ) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            if (completed.rc != 0) {
                return@withContext BridgeResult.Error("EIO", completed.stderr.ifBlank { "应用列表查询失败 (rc=${completed.rc})" })
            }
            val line = completed.stdout.lineSequence().map { it.trim() }
                .lastOrNull { it.startsWith("[") }
                ?: return@withContext BridgeResult.Error("EPARSE", "应用列表输出为空")
            runCatching {
                val arr = JSONArray(line)
                val list = ArrayList<com.phaseroot.manager.util.InstalledAppInfo>(arr.length())
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val pkg = o.optString("package", "")
                    if (pkg.isBlank()) continue
                    val uid = o.optInt("uid", -1)
                    if (uid < 0) continue
                    list.add(
                        com.phaseroot.manager.util.InstalledAppInfo(
                            uid = uid,
                            packageName = pkg,
                            label = pkg,
                            isSystemApp = o.optBoolean("system", uid < 10_000),
                        ),
                    )
                }
                list
            }.fold(
                onSuccess = { BridgeResult.Success(it) },
                onFailure = { BridgeResult.Error("EPARSE", it.message ?: "应用列表解析失败") },
            )
        }

    private fun shSingleQuote(value: String): String =
        "'" + value.replace("'", "'\"'\"'") + "'"

    override suspend fun stageModuleWebroot(moduleId: String, destDir: File): BridgeResult<File> =
        withContext(prctlDispatcher) {
            if (!MODULE_ID.matches(moduleId)) {
                return@withContext BridgeResult.Error("EINVAL", "无效模块 ID：$moduleId")
            }
            if (!destDir.isAbsolute) {
                return@withContext BridgeResult.Error("EINVAL", "目标目录必须为绝对路径")
            }
            val cacheCanon = appContext?.cacheDir?.canonicalFile
            val canonParent = runCatching { destDir.parentFile?.canonicalFile }.getOrNull()
            if (cacheCanon != null) {
                val parentPath = canonParent?.path
                val cachePath = cacheCanon.path
                if (parentPath == null || (parentPath != cachePath && !parentPath.startsWith("$cachePath/"))) {
                    return@withContext BridgeResult.Error("EINVAL", "目标目录必须在应用缓存目录内")
                }
            }
            val targetDir = if (canonParent != null) File(canonParent, destDir.name) else destDir
            val targetPath = targetDir.absolutePath
            if (runCatching {
                    android.system.Os.lstat(targetPath).st_mode.let {
                        (it and android.system.OsConstants.S_IFMT) == android.system.OsConstants.S_IFLNK
                    }
                }.getOrDefault(false)
            ) {
                return@withContext BridgeResult.Error("EINVAL", "目标路径不能为符号链接")
            }
            val uid = android.os.Process.myUid()
            val completed = when (
                val outcome = launchPrctlWithKey(
                    "mod",
                    "stage-webroot",
                    moduleId,
                    targetPath,
                    "--uid",
                    uid.toString(),
                    "--dir",
                    modulesDir().absolutePath,
                )
            ) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            if (completed.rc != 0 || !File(targetDir, "index.html").isFile) {
                return@withContext BridgeResult.Error("EIO", completed.stderr.ifBlank { "无法加载模块 WebUI (rc=${completed.rc})" })
            }
            BridgeResult.Success(targetDir)
        }

    override suspend fun execModuleShell(moduleId: String, command: String): BridgeResult<ExecResult> =
        withContext(prctlDispatcher) {
            if (!MODULE_ID.matches(moduleId)) {
                return@withContext BridgeResult.Error("EINVAL", "无效模块 ID：$moduleId")
            }
            val modDir = File(modulesDir(), moduleId).absolutePath
            // The module's own bin/ goes first on PATH: a ported module ships compatibility shims
            // there (e.g. resetprop -> prctl prop set), and a WebUI command shell otherwise only
            // sees the Manager's PATH and misses them. The dir is root-owned inside the module, and
            // every command here already runs as root.
            val envPrefix =
                "export MODDIR=${shSingleQuote(modDir)} PHASEROOT_MODULE_DIR=${shSingleQuote(modDir)} " +
                    "PHASEROOT_STATE_DIR=${shSingleQuote(storageDir.absolutePath)} PATH=${shSingleQuote("$modDir/bin")}:\$PATH; "
            val completed = when (
                val outcome = launchPrctlWithKey("exec", "--", "/system/bin/sh", "-c", envPrefix + command)
            ) {
                is PolicyCliOutcome.Completed -> outcome
                is PolicyCliOutcome.NotStarted -> return@withContext BridgeResult.Error("ENOTSTARTED", outcome.reason)
                is PolicyCliOutcome.Unknown -> return@withContext BridgeResult.Error("EIO", outcome.reason)
            }
            BridgeResult.Success(ExecResult(completed.rc, completed.stdout, completed.stderr))
        }

    private fun resolvePrctlBinary(): String? {
        val bundled = prctlBinaryPath
        if (bundled != null && File(bundled).canExecute()) return bundled
        val persisted = "/data/adb/phaseroot/bin/prctl"
        if (File(persisted).canExecute()) return persisted
        return null
    }

    /**
     * Start the authorization daemon.
     *
     * The passphrase is piped over stdin (line 1: derived key64 for elevation, line 2: passphrase),
     * never written to disk and never placed in argv.
     */
    suspend fun startDaemon(passphrase: String): BridgeResult<Boolean> = withContext(kernelDispatcher) {
        if (passphrase.isEmpty()) {
            return@withContext BridgeResult.Error("EBADPASS", "密钥不能为空")
        }
        val ctx = appContext
            ?: return@withContext BridgeResult.Error("ENOCONTEXT", "缺少应用上下文，无法准备密钥文件")
        val saltPath = "/data/adb/phaseroot/keys/salt.bin"
        val secretsPath = "/data/adb/phaseroot/secrets"
        val sealedPassPath = "/data/adb/phaseroot/pass.sealed"
        val stagedDaemonPath = "/data/adb/phaseroot/bin/pr-daemon"
        val socketPath = "/data/adb/phaseroot/run/core.sock"
        // Clean up any legacy plaintext passphrase temp files left by older builds.
        for (legacy in listOf("pass.tmp", "pass.config.tmp", "pass.seal.tmp")) {
            runCatching { File(ctx.noBackupFilesDir, legacy).delete() }
        }
        try {
            // Initialize salt if missing (over the same elevated channel).
            val initRes = runPrctlWithKey("key", "init", "--salt-out", saltPath, "--if-missing")
            if (initRes.first != 0) {
                return@withContext BridgeResult.Error(
                    "EDAEMON",
                    initRes.third.ifBlank { "初始化盐值失败 (rc=${initRes.first})" },
                )
            }
            // Stage bundled libpr_daemon.so into /data/adb/phaseroot/bin/pr-daemon (0755) if missing or size differs,
            // so APK updates never unlink the running daemon's binary.
            val bundledDaemonBin = File(File(ctx.applicationInfo.nativeLibraryDir), "libpr_daemon.so")
            val effectiveDaemonBin: String? = if (bundledDaemonBin.isFile) {
                val expectedSize = bundledDaemonBin.length()
                val srcEsc = bundledDaemonBin.absolutePath.replace("'", "'\\''")
                val stageCmd =
                    "if [ ! -x '$stagedDaemonPath' ] || " +
                        "[ \"\$(stat -c %s '$stagedDaemonPath' 2>/dev/null || wc -c < '$stagedDaemonPath' 2>/dev/null)\" != '$expectedSize' ]; then " +
                        "mkdir -p /data/adb/phaseroot/bin && " +
                        "cp -f '$srcEsc' '${stagedDaemonPath}.tmp' && " +
                        "chmod 0755 '${stagedDaemonPath}.tmp' && " +
                        "mv -f '${stagedDaemonPath}.tmp' '$stagedDaemonPath'; " +
                    "fi"
                val stageRes = runCatching {
                    runPrctlWithKey("exec", "--", "/system/bin/sh", "-c", stageCmd)
                }.getOrNull()
                if (stageRes != null && stageRes.first == 0) {
                    stagedDaemonPath
                } else {
                    logWarn("PhaseRootVault", "stage pr-daemon failed (rc=${stageRes?.first}): ${stageRes?.third}")
                    bundledDaemonBin.absolutePath
                }
            } else {
                null
            }
            // Ensure /data/adb/phaseroot/secrets exists so ADMIN channel is always enabled on daemon start.
            var secretsReady = runCatching {
                runPrctlWithKey("exec", "--", "/system/bin/sh", "-c", "[ -f '$secretsPath' ]").first == 0
            }.getOrDefault(false)
            if (!secretsReady) {
                val cfgRes = runPrctlWithKeyAndStdin(
                    passphrase,
                    "key", "config",
                    "--in-stdin",
                    "--out", secretsPath,
                )
                secretsReady = cfgRes.first == 0
                if (!secretsReady) {
                    logWarn("PhaseRootVault", "key config failed (rc=${cfgRes.first}): ${cfgRes.third}")
                }
            }
            // Ensure /data/adb/phaseroot/pass.sealed exists so boot.sh can auto-start the daemon after reboot.
            val sealedExists = runCatching {
                runPrctlWithKey("exec", "--", "/system/bin/sh", "-c", "[ -f '$sealedPassPath' ]").first == 0
            }.getOrDefault(false)
            if (!sealedExists && secretsReady) {
                val sealRes = runPrctlWithKeyAndStdin(
                    passphrase,
                    "daemon", "seal",
                    "--pass-stdin",
                    "--out", sealedPassPath,
                )
                if (sealRes.first != 0) {
                    logWarn("PhaseRootVault", "daemon seal failed (rc=${sealRes.first}): ${sealRes.third}")
                }
            }
            val daemonArgs = mutableListOf(
                "daemon", "start",
                "--salt", saltPath,
                "--pass-stdin",
                "--socket", socketPath,
            )
            if (effectiveDaemonBin != null) {
                daemonArgs += listOf("--daemon-bin", effectiveDaemonBin)
            }
            val res = runPrctlWithKeyAndStdin(passphrase, *daemonArgs.toTypedArray())
            val ok = res.first == 0 && res.second.contains("\"socket_up\":true")
            // The seal result is independent of daemon startup and is currently ignored here.
            if (ok) vault?.seal(passphrase)
            if (ok) {
                runCatching { syncBootHooksIfNeeded(force = true) }
            }
            if (ok) BridgeResult.Success(true) else {
                BridgeResult.Error("EDAEMON", res.third.ifBlank { res.second.ifBlank { "启动失败" } })
            }
        } catch (e: Exception) {
            BridgeResult.Error("EDAEMON", e.message ?: "启动失败")
        }
    }
    /**
     * 幂等同步 `/data/adb/phaseroot/bin/prctl` 与 `boot.sh`（以及 hook 脚本内容）。
     * `prctl boot install-hooks` 会按字节比对原子替换 `bin/prctl`，并在 `boot.sh` 内容变化时原子更新。
     */
    private fun syncBootHooksIfNeeded(force: Boolean = false) {
        if (!force && bootHooksSynced) return
        val res = runPrctlWithKey(
            "boot", "install-hooks",
            "--state", storageDir.absolutePath,
            "--policy", policyFile().absolutePath,
            "--dir", modulesDir().absolutePath,
        )
        if (res.first == 0) {
            bootHooksSynced = true
        } else {
            logWarn(
                "PhaseRootHooks",
                "boot install-hooks failed (rc=${res.first}): ${res.third.ifBlank { res.second }}",
            )
        }
    }

    /**
     * Start from the local Keystore vault only.
     *
     * The daemon-side plaintext fallback file was removed (review A02): a passphrase cannot be
     * persisted in the clear, and its clear/upgrade/rollback lifecycle cannot be closed. Unattended
     * startup has to wait for the service-identity key design.
     */
    suspend fun startDaemonFromVault(): Boolean {
        val saved = vault?.open() ?: return false
        return startDaemon(saved) is BridgeResult.Success
    }

    /** Delete only the Manager's encrypted passphrase file. */
    fun clearStoredPassphrase(): Boolean = vault?.clear() ?: false

    /** Whether a sealed passphrase is stored. */
    fun hasStoredPassphrase(): Boolean = vault?.hasSecret() ?: false

    private fun runPrctlModWithKey64(vararg modArgs: String): Triple<Int, String, String>? {
        val bin = resolvePrctlBinary() ?: return null
        val minimumVersion = when (modArgs.firstOrNull()) {
            "remove" -> 4
            "install" -> 3
            "run" -> 2
            else -> null
        }
        if (minimumVersion != null) {
            val probe = launchPrctl(listOf(bin, "mod", "runtime-version"), null, 10L)
            val version = (probe as? PolicyCliOutcome.Completed)?.takeIf { it.rc == 0 }
                ?.stdout?.trim()?.toIntOrNull()
            check(version != null && version >= minimumVersion) {
                "prctl 版本过旧，请更新模块运行时"
            }
        }
        val keyHex = tokenStore.getDerivedKey64Hex().trim()
        if (keyHex.length != 64) return null
        val cmd = mutableListOf(bin, "mod")
        cmd.addAll(modArgs)
        cmd.add("--key64-stdin")
        return when (val outcome = launchPrctl(cmd, keyHex + "\n", PRCTL_EXIT_TIMEOUT_SECONDS)) {
            is PolicyCliOutcome.Completed -> Triple(outcome.rc, outcome.stdout, outcome.stderr)
            is PolicyCliOutcome.NotStarted -> null
            is PolicyCliOutcome.Unknown -> Triple(-1, "", outcome.reason)
        }
    }

    // Generic prctl invocation (non-`mod` subcommands); key is also passed via stdin.
    // 三态在启动边界产生，这里折回旧签名：未启动沿用 `(-1, "", reason)`，结果未知抛 IOException。
    private fun runPrctlWithKey(vararg prctlArgs: String): Triple<Int, String, String> =
        when (val outcome = launchPrctlWithKey(*prctlArgs)) {
            is PolicyCliOutcome.Completed -> Triple(outcome.rc, outcome.stdout, outcome.stderr)
            is PolicyCliOutcome.NotStarted -> Triple(-1, "", outcome.reason)
            is PolicyCliOutcome.Unknown -> throw IOException(outcome.reason, outcome.cause)
        }

    private fun runPrctlWithKeyAndStdin(extraStdinLine: String, vararg prctlArgs: String): Triple<Int, String, String> =
        when (val outcome = launchPrctlWithKeyAndStdin(extraStdinLine, *prctlArgs)) {
            is PolicyCliOutcome.Completed -> Triple(outcome.rc, outcome.stdout, outcome.stderr)
            is PolicyCliOutcome.NotStarted -> Triple(-1, "", outcome.reason)
            is PolicyCliOutcome.Unknown -> throw IOException(outcome.reason, outcome.cause)
        }

    /**
     * 启动 `prctl` 并带上派生密钥与额外 stdin 行（line 1: key64, line 2: extraStdinLine）。
     * 凭据不落盘、不进 argv，由 `prctl` 提升后顺序读取同一 stdin 流。
     */
    private fun launchPrctlWithKeyAndStdin(
        extraStdinLine: String,
        vararg prctlArgs: String,
    ): PolicyCliOutcome {
        val bin = resolvePrctlBinary() ?: return PolicyCliOutcome.NotStarted("prctl 不可用")
        val keyHex = tokenStore.getDerivedKey64Hex().trim()
        if (keyHex.length != 64) return PolicyCliOutcome.NotStarted("密钥不可用")
        val cmd = mutableListOf(bin)
        cmd.addAll(prctlArgs)
        val dd = cmd.indexOf("--")
        if (dd >= 0) {
            cmd.add(dd, "--key64-stdin")
        } else {
            cmd.add("--key64-stdin")
        }
        return launchPrctl(cmd, "$keyHex\n$extraStdinLine\n", PRCTL_EXIT_TIMEOUT_SECONDS)
    }

    /**
     * 启动 `prctl` 并带上派生密钥，返回启动边界的三态结果。
     *
     * 只有 `ProcessBuilder.start()` 失败才代表「没有创建子进程」；越过这一行之后的任何失败都只说明
     * 「结果读不出来」，不能当成「没有执行」——把两者混成 `null` 正是审查点出的旧回退路径。
     *
     * 读取方式（审查 P1-1）：stdout / stderr 由两条线程并行读取，stdin 写入也独立成线程，
     * 三者与 `waitFor` 共享同一个截止时间；每条流有上限，超出部分继续排空但丢弃，
     * 因此子进程写满管道不会把自己卡死，调用方也不会无期限地等在某一条流上。
     */
    private fun launchPrctlWithKey(vararg prctlArgs: String): PolicyCliOutcome {
        val bin = resolvePrctlBinary() ?: return PolicyCliOutcome.NotStarted("prctl 不可用")
        val keyHex = tokenStore.getDerivedKey64Hex().trim()
        if (keyHex.length != 64) return PolicyCliOutcome.NotStarted("密钥不可用")
        val cmd = mutableListOf(bin)
        cmd.addAll(prctlArgs)
        val dd = cmd.indexOf("--")
        if (dd >= 0) {
            cmd.add(dd, "--key64-stdin")
        } else {
            cmd.add("--key64-stdin")
        }
        return launchPrctl(cmd, keyHex + "\n", PRCTL_EXIT_TIMEOUT_SECONDS)
    }

    private fun launchPrctl(
        cmd: List<String>,
        stdinPayload: String?,
        timeoutSeconds: Long,
    ): PolicyCliOutcome {
        // 启动边界：start() 要么返回已创建的进程，要么抛出异常（此时没有任何子进程）。
        val proc = try {
            ProcessBuilder(cmd).start()
        } catch (error: Exception) {
            return PolicyCliOutcome.NotStarted(
                "无法创建 prctl 子进程：" + (error.message ?: error.javaClass.simpleName),
            )
        }
        // 越过上一行：进程已经存在，之后任何失败都只能算「结果未知」。
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds)
        val outSink = BoundedSink(PRCTL_STREAM_LIMIT_BYTES)
        val errSink = BoundedSink(PRCTL_STREAM_LIMIT_BYTES)
        val outPump = startStreamPump("phaseroot-prctl-stdout", proc.inputStream, outSink)
        val errPump = startStreamPump("phaseroot-prctl-stderr", proc.errorStream, errSink)
        val stdinPump = stdinPayload?.let { startStdinPump(proc.outputStream, it) }
        return try {
            val remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime()).coerceAtLeast(1L)
            if (!proc.waitFor(remainingMs, TimeUnit.MILLISECONDS)) {
                proc.destroyForcibly()
                outPump.join(PRCTL_DRAIN_GRACE_MS)
                errPump.join(PRCTL_DRAIN_GRACE_MS)
                stdinPump?.join(PRCTL_DRAIN_GRACE_MS)
                val note = if (outSink.truncated || errSink.truncated) {
                    "（输出超过 " + PRCTL_STREAM_LIMIT_BYTES + " 字节，已截断）"
                } else {
                    ""
                }
                PolicyCliOutcome.Unknown(
                    "等待退出超时（" + timeoutSeconds + "s），进程可能已提交" + note,
                    null,
                )
            } else {
                // 进程已退出：两条流会在写完 EOF 后结束，收尾仍受同一个截止时间约束。
                outPump.join(remainingAfter(deadline))
                errPump.join(remainingAfter(deadline))
                stdinPump?.join(PRCTL_DRAIN_GRACE_MS)
                if (outPump.isAlive || errPump.isAlive) {
                    proc.destroyForcibly()
                    PolicyCliOutcome.Unknown("输出流未在截止时间内结束，结果未知", null)
                } else {
                    PolicyCliOutcome.Completed(proc.exitValue(), outSink.text(), errSink.text())
                }
            }
        } catch (error: InterruptedException) {
            Thread.currentThread().interrupt()
            proc.destroyForcibly()
            PolicyCliOutcome.Unknown("等待进程退出时被中断", error)
        } catch (error: Exception) {
            proc.destroyForcibly()
            PolicyCliOutcome.Unknown(
                "读取输出失败：" + (error.message ?: error.javaClass.simpleName),
                error,
            )
        } finally {
            proc.destroyForcibly()
        }
    }

    /** 有界输出缓冲：只保留前 limit 字节，超出部分继续排空但丢弃（避免子进程被写满的管道卡死）。 */
    private class BoundedSink(private val limit: Int) {
        private val buf = java.io.ByteArrayOutputStream()
        var truncated = false
            private set

        @Synchronized
        fun append(bytes: ByteArray, length: Int) {
            if (length <= 0) return
            val room = limit - buf.size()
            if (room > 0) buf.write(bytes, 0, minOf(room, length))
            if (length > room) truncated = true
        }

        @Synchronized
        fun text(): String = String(buf.toByteArray(), Charsets.UTF_8)
    }

    /** 并行读取一条输出流直到 EOF；流被关闭/进程被杀时保留已读内容。 */
    private fun startStreamPump(name: String, stream: java.io.InputStream, sink: BoundedSink): Thread {
        val pump = Thread({
            val chunk = ByteArray(8192)
            try {
                stream.use { input ->
                    while (true) {
                        val n = input.read(chunk)
                        if (n < 0) break
                        sink.append(chunk, n)
                    }
                }
            } catch (_: IOException) {
                // 子进程提前退出或流被关闭：已读到的内容保留，结果由退出码与读回判定。
            }
        }, name)
        pump.isDaemon = true
        pump.start()
        return pump
    }

    /** 并行写入 stdin：子进程提前关闭管道时不能让调用方卡在这里。 */
    private fun startStdinPump(stream: java.io.OutputStream, payload: String): Thread {
        val pump = Thread({
            try {
                stream.use {
                    it.write(payload.toByteArray(Charsets.UTF_8))
                    it.flush()
                }
            } catch (_: IOException) {
                // 子进程已关闭 stdin：结果由退出码与读回判定。
            }
        }, "phaseroot-prctl-stdin")
        pump.isDaemon = true
        pump.start()
        return pump
    }

    /** 距离截止时间还剩多少毫秒（至少 1ms：Thread.join(0) 会无限等待）。 */
    private fun remainingAfter(deadlineNanos: Long): Long =
        TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()).coerceAtLeast(1L)

    /**
     * 通过 CLI 的 `policy` 子命令执行一次策略变更（走守护 ADMIN 通道）。
     *
     * `action` 取 `allow` / `deny` / `revoke`。**不传 `--sig-certs`**：CLI 会自行通过包管理器
     * 核验身份，调用方声明不能作为信任来源（CLI 会拒绝与包管理器不一致的声明）。
     *
     * 返回三态而不是可空 Triple：只有 [PolicyCliOutcome.NotStarted]（子进程根本没创建）允许调用方
     * 回退直写兼容路径；[PolicyCliOutcome.Completed] 按退出码与输出处理；[PolicyCliOutcome.Unknown]
     * 表示 CLI 可能已经提交，只允许在原事务上继续确认。
     */
    private fun queryPolicyTxn(txn: String): Boolean? {
        val outcome = launchPrctlWithKey("policy", "query", "--txn", txn)
        val completed = outcome as? PolicyCliOutcome.Completed ?: return null
        if (completed.rc != 0) return null
        val line = completed.stdout.lineSequence().map { it.trim() }
            .lastOrNull { it.startsWith("{") && it.contains("\"found\"") } ?: return null
        return runCatching { JSONObject(line).optBoolean("found", false) }.getOrNull()
    }

    private fun runPolicyCli(
        action: String,
        uid: Int,
        packageName: String,
        capsMask: Long,
        userId: Int,
        systemKind: Boolean,
        txn: String? = null,
    ): PolicyCliOutcome {
        val args = mutableListOf(
            "policy", action,
            "--uid", uid.toString(),
            "--pkg", packageName,
            "--user", userId.toString(),
        )
        if (!txn.isNullOrBlank()) args += listOf("--txn", txn)
        if (capsMask > 0L) args += listOf("--caps", "0x" + java.lang.Long.toHexString(capsMask))
        // 平台主体需显式声明，否则 CLI 会按普通应用要求签名绑定。
        if (systemKind) args += "--system"
        // 启动边界的三态原样上抛：这里不再把异常压成 null。
        return launchPrctlWithKey(*args.toTypedArray())
    }

    suspend fun installModule(source: File): BridgeResult<String> = withContext(kernelDispatcher) {
        try {
            val result = runPrctlModWithKey64("install", source.absolutePath, "--dir", modulesDir().absolutePath, "--l0-only", "--replace")
                ?: return@withContext BridgeResult.Error("ENOTCONN", "安装模块需要配置私钥及模块运行时")
            val (rc, stdout, stderr) = result
            if (rc == 0) BridgeResult.Success(JSONObject(stdout).getString("id"))
            else BridgeResult.Error("EINSTALL", stderr.trim().ifEmpty { "模块安装失败 ($rc)" })
        } catch (error: IOException) {
            BridgeResult.Error("EIO", error.message ?: "无法启动模块安装程序")
        } catch (error: IllegalStateException) {
            BridgeResult.Error("EINSTALL", error.message ?: "模块安装失败")
        } catch (error: org.json.JSONException) {
            BridgeResult.Error("EPROTO", "无法读取模块安装结果")
        }
    }

    suspend fun removeModule(id: String): BridgeResult<Unit> = withContext(kernelDispatcher) {
        val module = when (val list = withElevatedKernel { _, _, _ -> listModulesRaw() }) {
            is BridgeResult.Success -> list.data.firstOrNull { it.id == id }
            is BridgeResult.Error -> return@withContext list
        } ?: return@withContext BridgeResult.Error("ENOENT", "未找到所选模块")
        if (module.running) {
            return@withContext BridgeResult.Error("EBUSY", "请先停止模块")
        }
        try {
            val result = runPrctlModWithKey64("remove", id, "--dir", modulesDir().absolutePath)
                ?: return@withContext BridgeResult.Error("ENOTCONN", "卸载模块需要模块运行时及已配置的凭据")
            val (rc, stdout, stderr) = result
            if (rc != 0) {
                return@withContext BridgeResult.Error("EUNINSTALL", stderr.trim().ifEmpty { "卸载失败 ($rc)" })
            }
            val response = JSONObject(stdout)
            if (response.getString("id") == id && response.getBoolean("removed")) {
                BridgeResult.Success(Unit)
            } else {
                BridgeResult.Error("EPROTO", "卸载结果与所选模块不一致")
            }
        } catch (error: IOException) {
            BridgeResult.Error("EIO", error.message ?: "启动卸载程序失败")
        } catch (error: IllegalStateException) {
            BridgeResult.Error("EUNINSTALL", error.message ?: "卸载失败")
        } catch (_: org.json.JSONException) {
            BridgeResult.Error("EPROTO", "读取卸载结果失败")
        }
    }

    override suspend fun modRun(id: String): BridgeResult<ModuleRunResult> =
        withContext(kernelDispatcher) {
            val meta = when (val list = withElevatedKernel { _, _, _ -> listModulesRaw() }) {
                is BridgeResult.Success -> list.data.firstOrNull { it.id == id }
                is BridgeResult.Error -> return@withContext list
            } ?: return@withContext BridgeResult.Error("ENOENT", "module '$id' not found")
            meta.unsupportedRequirement?.let {
                return@withContext BridgeResult.Error("ENOTSUP", "unsupported requirement: $it")
            }
            if (!meta.enabled) {
                return@withContext BridgeResult.Error("EPERM", "module '$id' is disabled")
            }
            runCatching {
                val result = runPrctlModWithKey64("run", id, "--dir", modulesDir().absolutePath, "--json")
                    ?: return@withContext BridgeResult.Error("ENOENT", "未找到 prctl 可执行文件")
                val (rc, stdout, stderr) = result
                if (rc != 0) {
                    BridgeResult.Error("EIO", stderr.ifBlank { "模块运行失败 ($rc)" })
                } else {
                    val jsonLine = stdout.lineSequence().map { it.trim() }.lastOrNull { it.startsWith("{") } ?: stdout.trim()
                    val response = JSONObject(jsonLine)
                    val exitCode = if (response.has("exit_code")) {
                        response.getInt("exit_code")
                    } else {
                        response.optInt("pid", 0)
                    }
                    BridgeResult.Success(ModuleRunResult(
                        id,
                        exitCode,
                        response.optString("stdout", ""),
                        response.optString("stderr", ""),
                    ))
                }
            }.getOrElse { BridgeResult.Error("EIO", it.message ?: "模块执行异常") }
        }

    /**
     * Run a boot stage. Uses the same credential path as [modRun] (`--key64-stdin`),
     * letting prctl execute module entrypoints for the stage after elevation.
     */
    override suspend fun bootStage(stage: String): BridgeResult<BootStageResult> =
        withContext(kernelDispatcher) {
            if (stage !in setOf("post-fs-data", "service", "boot-completed")) {
                return@withContext BridgeResult.Error("EINVAL", "未知的开机阶段: $stage")
            }
            runCatching {
                val result = runPrctlModWithKey64(
                    "boot-stage", stage, "--dir", modulesDir().absolutePath,
                ) ?: return@withContext BridgeResult.Error("ENOENT", "未找到 prctl 可执行文件")
                val (rc, stdout, stderr) = result
                // Summary line is structured JSON: {"stage":..,"policy":{..},"modules":{..},"status":..}.
                // prctl still prints this line on non-zero exit codes; parse it anyway so partial failure
                // isn't misclassified as "did not run".
                val summary = stdout.lineSequence().map { it.trim() }
                    .filter { it.startsWith("{") && it.contains("\"status\"") }
                    .lastOrNull()
                    ?.let { runCatching { JSONObject(it) }.getOrNull() }
                if (summary == null) {
                    return@withContext BridgeResult.Error(
                        "EIO",
                        stderr.ifBlank { "开机阶段 $stage 未返回结构化结论 (rc=$rc)" },
                    )
                }
                val policy = summary.optJSONObject("policy")
                val modules = summary.optJSONObject("modules")
                val reportedStage = summary.optString("stage", "")
                val parsed = BootStageResult(
                    stage = reportedStage.ifBlank { stage },
                    status = summary.optString("status", "failed"),
                    exitOk = rc == 0,
                    stageMatches = reportedStage == stage,
                    modulesRead = summary.optString("modules_read", "unknown"),
                    inputState = policy?.optString("input", "unknown") ?: "unknown",
                    policyReadOk = policy?.optString("read", "failed") == "ok",
                    policyTotal = policy?.optInt("total", 0) ?: 0,
                    policyApplied = policy?.optInt("applied", 0) ?: 0,
                    policyRejected = policy?.optInt("rejected", 0) ?: 0,
                    policyFailed = policy?.optInt("failed", 0) ?: 0,
                    modulesTotal = modules?.optInt("total", 0) ?: 0,
                    modulesOk = modules?.optInt("ok", 0) ?: 0,
                    modulesFailed = modules?.optInt("failed", 0) ?: 0,
                    policyAborted = policy?.optBoolean("aborted", false) ?: false,
                    policyLedger = policy?.optString("ledger", "ok") ?: "ok",
                    policyLedgerSaved = policy?.optBoolean("shadow_saved", false) ?: false,
                    policyRevoked = policy?.optInt("revoked", 0) ?: 0,
                    policyRevokeFailed = policy?.optInt("revoke_failed", 0) ?: 0,
                )
                logInfo(
                    "PhaseRootBoot",
                    "boot-stage $stage status=${parsed.status} " +
                        "policy(applied=${parsed.policyApplied} rejected=${parsed.policyRejected} " +
                        "failed=${parsed.policyFailed} revoked=${parsed.policyRevoked} " +
                        "revokeFailed=${parsed.policyRevokeFailed} aborted=${parsed.policyAborted} " +
                        "ledger=${parsed.policyLedger} ledgerSaved=${parsed.policyLedgerSaved}) " +
                        "modules(ok=${parsed.modulesOk} failed=${parsed.modulesFailed})",
                )
                BridgeResult.Success(parsed)
            }.getOrElse { BridgeResult.Error("EIO", it.message ?: "开机阶段执行异常") }
        }

    override suspend fun modStop(id: String): BridgeResult<Boolean> =
        withContext(kernelDispatcher) {
            val modDir = withElevatedKernel { _, _, _ -> findModuleDir(id) }
            val dirPath = when (modDir) {
                is BridgeResult.Success -> modDir.data ?: return@withContext BridgeResult.Error("ENOENT", "module '$id' not found")
                is BridgeResult.Error -> return@withContext modDir
            }
            val cliStop = runCatching {
                runPrctlModWithKey64("stop", id, "--dir", File(dirPath).parent ?: modulesDir().absolutePath)
            }.getOrNull()
            if (cliStop != null) {
                return@withContext if (cliStop.first == 0) {
                    val jsonLine = cliStop.second.lineSequence().map { it.trim() }.lastOrNull { it.startsWith("{") } ?: cliStop.second.trim()
                    val stopped = runCatching { JSONObject(jsonLine).optBoolean("stopped", false) }
                        .getOrDefault(cliStop.second.contains("\"stopped\":true"))
                    BridgeResult.Success(stopped)
                } else {
                    BridgeResult.Error("EIO", cliStop.third.ifBlank { "停止守护模块失败 (${cliStop.first})" })
                }
            }
            withElevatedKernel { _, _, _ ->
                val runDir = File(dirPath, "run")
                val pid = File(runDir, "pid").takeIf { it.exists() }?.readText()?.trim()?.toIntOrNull()
                    ?: return@withElevatedKernel false
                val expectedStartTime = File(runDir, "starttime").takeIf { it.exists() }?.readText()?.trim()?.takeIf { it.isNotEmpty() }
                if (!isModuleProcess(pid, dirPath, expectedStartTime)) {
                    File(runDir, "pid").delete()
                    File(runDir, "starttime").delete()
                    return@withElevatedKernel false
                }
                val rc = NativeKernelBridge.nativeSyscall6(129L /* SYS_KILL */, pid.toLong(), 15L, 0L, 0L, 0L, 0L)
                if (rc == 0L) {
                    repeat(20) {
                        if (!isModuleProcess(pid, dirPath, expectedStartTime)) {
                            return@repeat
                        }
                        Thread.sleep(50L)
                    }
                    if (isModuleProcess(pid, dirPath, expectedStartTime)) {
                        NativeKernelBridge.nativeSyscall6(129L, pid.toLong(), 9L, 0L, 0L, 0L, 0L)
                    }
                }
                File(runDir, "pid").delete()
                File(runDir, "starttime").delete()
                rc == 0L
            }
        }

    override suspend fun modLogs(id: String): BridgeResult<ModuleLogsResult> =
        withContext(kernelDispatcher) {
            withElevatedKernel { _, _, _ ->
                val dirPath = findModuleDir(id) ?: error("module '$id' not found")
                val runDir = File(dirPath, "run")
                fun readTail(f: File): String {
                    if (!f.isFile) return ""
                    val raw = runCatching { f.readText() }.getOrDefault("")
                    return if (raw.length <= 32768) raw else raw.takeLast(32768)
                }
                ModuleLogsResult(
                    moduleId = id,
                    stdout = readTail(File(runDir, "stdout.log")),
                    stderr = readTail(File(runDir, "stderr.log")),
                )
            }
        }

    override suspend fun revokeAll(): BridgeResult<Unit> = withContext(kernelDispatcher) {
        withElevatedKernel { secrets, _, sid ->
            NativeKernelBridge.nativeSyscall6(secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B06L, 0L, 0L)
            Unit
        }
    }

    private fun policyFile(): File = File(storageDir, "policy.json")

    private fun modulesDir(): File = File(storageDir, "modules")

    private fun loadRulesRaw(): MutableList<PolicyRule> {
        val file = policyFile()
        // Use file attributes to distinguish "missing" from "exists but inaccessible"; `exists()` returns false when uncertain.
        val present = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        }
        if (!present) return mutableListOf()
        val raw = file.readText().trim()
        // Treat an empty or truncated file as corrupted: interpreting it as an empty set would cause reconciliation to revoke all existing grants.
        if (raw.isEmpty()) throw IllegalStateException("策略文件为空（视为损坏）")
        if (raw == "[]") return mutableListOf()
        val arr = JSONArray(raw)
        val out = mutableListOf<PolicyRule>()
        for (i in 0 until arr.length()) {
            val obj = arr.getJSONObject(i)
            out.add(
                PolicyRule(
                    uid = obj.getInt("uid"),
                    packageName = obj.getString("package"),
                    allowed = obj.optBoolean("allowed", false),
                    capsMask = obj.optLong("caps_mask", FULL_CAPS_MASK),
                    updatedAt = obj.optLong("updated_at", 0L),
                    userId = obj.optInt("user_id", 0),
                    sigToken = obj.optString("sig_token", "").takeIf { it.isNotEmpty() },
                    // Backward-compatible with legacy rules recording only a single certificate digest; verification compares the full set.
                    sigCerts = obj.optString("sig_certs", "").takeIf { it.isNotEmpty() }
                        ?: obj.optString("sig_sha256", "").takeIf { it.isNotEmpty() },
                    kind = obj.optString("kind", "app"),
                ),
            )
        }
        return out
    }

    /**
     * 新建文件并收紧到属主可读写（**先创建、后写入**）。
     *
     * 顺序要求：createNewFile → setReadable/setWritable → 写入内容。若先写入再收紧权限，
     * 明文内容在窗口期内对同组/其他进程可读。任一步失败返回 false，调用方必须中止提交。
     */
    private fun createOwnerOnly(file: File): Boolean {
        // 删除残留临时文件：复用旧 inode 可能继承更宽的权限位。
        if (file.exists() && !file.delete()) return false
        if (!file.createNewFile()) return false
        return restrictToOwner(file)
    }

    /** 收紧为属主可读写；每一步都检查返回值（失败返回 false，绝不静默）。 */
    private fun restrictToOwner(file: File): Boolean {
        // 先清 group/other，再给属主：反过来会留下「其他人可读」的短暂窗口。
        if (!file.setReadable(false, false)) return false
        if (!file.setWritable(false, false)) return false
        if (!file.setReadable(true, true)) return false
        if (!file.setWritable(true, true)) return false
        return true
    }

    /**
     * Atomic persistence: write to a temporary file first and then rename, preventing an
     * interruption from leaving truncated JSON behind (which would parse as empty rules and
     * silently wipe all grants).
     */
    /** Atomically persists rules; if replacement fails, preserves the old file and returns false (never deletes or overwrites via copy). */
    private fun saveRulesRaw(rules: List<PolicyRule>): Boolean {
        val file = policyFile()
        file.parentFile?.mkdirs()
        val arr = JSONArray()
        for (r in rules) {
            val obj = JSONObject()
            obj.put("uid", r.uid)
            obj.put("package", r.packageName)
            obj.put("allowed", r.allowed)
            obj.put("caps_mask", r.capsMask)
            obj.put("updated_at", r.updatedAt)
            obj.put("user_id", r.userId)
            r.sigToken?.let { obj.put("sig_token", it) }
            r.sigCerts?.let { obj.put("sig_certs", it) }
            if (r.kind != "app") {
                obj.put("kind", r.kind)
            }
            arr.put(obj)
        }
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        // 先 createNewFile + 收紧权限，再写入：反过来（先写后 chmod）会留下明文策略对同组/其他进程可读的窗口。
        // 每一步都检查返回值，任一步失败立即返回 false（调用方据此中止提交），绝不静默继续。
        if (!createOwnerOnly(tmp)) {
            logWarn("PhaseRootPolicy", "临时策略文件无法创建/收紧权限：${tmp.absolutePath}；放弃本次提交（原件保留）")
            return false
        }
        val written = try {
            tmp.writeText(arr.toString(2))
            true
        } catch (e: IOException) {
            logWarn("PhaseRootPolicy", "临时策略文件写入失败：" + e.message)
            false
        }
        if (!written) return false
        return try {
            java.nio.file.Files.move(
                tmp.toPath(),
                file.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
            // 目标文件同样收紧到属主可读写；收紧失败必须让提交失败可见，不能只记日志后当成成功。
            if (!restrictToOwner(file)) {
                logWarn("PhaseRootPolicy", "策略文件权限收紧失败：${file.absolutePath}")
                return false
            }
            true
        } catch (e: Exception) {
            // Preserve both the old file and temp file so the caller reports the failure; never delete the old file and copy over it.
            logWarn("PhaseRootPolicy", "policy replace failed: " + e.message)
            false
        }
    }

    /** Local rule checks, before serialization. The daemon validates its own wire format. */
    private fun validateSnapshot(rules: List<PolicyRule>): String? {
        val seen = HashSet<Int>()
        for (r in rules) {
            if (r.uid == 0) return "uid 0 不能作为授权主体"
            if (r.packageName.isBlank()) return "uid " + r.uid + " 缺少包名"
            if (r.kind != "app" && r.kind != "system") return "uid " + r.uid + " 的主体类别未知：" + r.kind
            if (!seen.add(r.uid)) return "同一 UID " + r.uid + " 存在多条规则"
        }
        return null
    }

    /** Commits and reads back to verify: succeeds only when the read-back matches the expected rules. */
    private fun commitRules(rules: List<PolicyRule>): Boolean {
        validateSnapshot(rules)?.let { reason ->
            logWarn("PhaseRootPolicy", "snapshot rejected: " + reason)
            return false
        }
        if (!saveRulesRaw(rules)) return false
        return runCatching {
            loadRulesRaw().toList() == rules.map { it.copy(replayState = null) }
        }.getOrDefault(false)
    }

    /**
     * Publishes `/data/adb/phaseroot/allow.uids` in the format the kernel boot replay expects
     * (`#pr-table v1 gen=<N>` followed by sorted unique allowed UIDs), so direct-write grants
     * survive a reboot.
     */
    private fun publishAllowTableElevated(rules: List<PolicyRule>) {
        runCatching {
            val genText = File(storageDir, "subject.gen").takeIf { it.isFile }?.readText().orEmpty()
            val gen = Regex("GEN=(\\d+)").find(genText)?.groupValues?.get(1)?.toLongOrNull() ?: 0L
            val uids = rules.asSequence()
                .filter { it.allowed && it.uid > 0 }
                .map { it.uid }
                .distinct()
                .sorted()
                .toList()
            val body = buildString {
                append("#pr-table v1 gen=$gen\n")
                for (u in uids) {
                    append(u).append('\n')
                }
            }
            val target = File(storageDir, "allow.uids")
            target.parentFile?.mkdirs()
            val tmp = File(target.parentFile, ".${target.name}.tmp")
            if (!createOwnerOnly(tmp)) {
                logWarn("PhaseRootPolicy", "allow.uids temp create failed: ${tmp.absolutePath}")
                return@runCatching
            }
            tmp.writeText(body)
            java.nio.file.Files.move(
                tmp.toPath(),
                target.toPath(),
                java.nio.file.StandardCopyOption.ATOMIC_MOVE,
                java.nio.file.StandardCopyOption.REPLACE_EXISTING,
            )
            restrictToOwner(target)
        }.onFailure {
            logWarn("PhaseRootPolicy", "publishAllowTableElevated failed: ${it.message}")
        }
    }

    /** Rolls back and reads back to verify; returns the actual restore outcome (caller must report truthfully). */
    private fun restoreRules(before: List<PolicyRule>): Boolean = commitRules(before)

    private fun shadowFile(): File = File(storageDir, "runtime-shadow")

    /** Pending runtime record: UIDs whose runtime state is unknown and must be re-checked on the next reconciliation. */
    private fun pendingFile(): File = File(storageDir, "pending-runtime")

    /**
     * Mutation transaction journal: records the intent **before** modifying persisted policy,
     * and clears it once converged.
     *
     * Answers "which step the last mutation stopped at", complementing the pending-runtime record
     * (which answers whether runtime needs a retry): while an entry exists, reconciliation will
     * not re-grant the UID and the UI truthfully reflects the incomplete state.
     */
    private fun txnFile(): File = File(storageDir, "policy-journal")

    /**
     * Persisted entry for a single mutation (multiple entries may coexist).
     *
     * 该文件与 CLI（`prctl policy ...`）**共用**：Manager 写的是五字段旧格式（`txn` 为 null），
     * CLI 写的是六字段格式（末尾带事务号）。两种都必须能读，否则 CLI 写过的日志会被判成损坏、
     * 直接让整轮对账中止。
     */
    private data class JournalEntry(
        val uid: Int,
        val pkg: String,
        val desired: Boolean,
        val stage: String,
        val at: Long,
        /** 事务号：只有 CLI 会写；null 表示 Manager 自己的旧格式记录。 */
        val txn: String? = null,
    )

    /** 与 CLI 一致的事务号约束：非空、不超过 64 字节、不含分隔符。 */
    private fun validJournalTxn(txn: String): Boolean =
        txn.isNotEmpty() && txn.length <= 64 &&
            txn.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' || it == '_' || it == '.' }

    /** Tri-state transaction journal: only a confirmed absence is Missing. */
    private sealed class Journal {
        object Missing : Journal()
        data class Valid(val entries: List<JournalEntry>) : Journal()
        data class Corrupt(val reason: String) : Journal()

        fun uids(): Set<Int> = (this as? Valid)?.entries?.map { it.uid }?.toSet() ?: emptySet()
        fun label(): String = when (this) {
            Missing -> "missing"
            is Valid -> "valid"
            is Corrupt -> "corrupt"
        }
    }

    private fun journalRead(): Journal {
        val file = txnFile()
        val exists = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        } catch (e: Exception) {
            return Journal.Corrupt("stat failed: " + e.message)
        }
        if (!exists) return Journal.Missing
        val text = runCatching { file.readText() }.getOrElse {
            return Journal.Corrupt("read failed: " + it.message)
        }
        val entries = mutableListOf<JournalEntry>()
        for (line in text.lines()) {
            val t = line.trim()
            if (t.isEmpty()) continue
            // 五字段 = Manager 旧格式，六字段 = CLI 格式（末尾事务号）；其余一律视为损坏。
            val parts = t.split("|")
            if (parts.size != 5 && parts.size != 6) return Journal.Corrupt("bad entry")
            val uid = parts[0].toIntOrNull() ?: return Journal.Corrupt("bad uid")
            if (uid < 1_000) return Journal.Corrupt("bad uid range")
            val desired = when (parts[2]) {
                "1" -> true
                "0" -> false
                else -> return Journal.Corrupt("bad desired")
            }
            val stage = parts[3]
            if (stage !in setOf("intent", "remove-intent", "runtime-pending", "recovered")) {
                return Journal.Corrupt("bad stage")
            }
            val at = parts[4].toLongOrNull() ?: return Journal.Corrupt("bad time")
            val txn = if (parts.size == 6) {
                val raw = parts[5].trim()
                if (!validJournalTxn(raw)) return Journal.Corrupt("bad txn")
                raw
            } else {
                null
            }
            // 重复判定按 (uid, txn)：同一 UID 在**不同**事务下各留一条是合法的（Manager 与 CLI 各写各的）。
            if (entries.any { it.uid == uid && it.txn == txn }) return Journal.Corrupt("duplicate uid")
            entries += JournalEntry(uid, parts[1], desired, stage, at, txn)
        }
        return Journal.Valid(entries)
    }

    /** Atomic write + fsync + read-back comparison; returns false on failure (caller must halt the mutation). */
    private fun journalWrite(entries: List<JournalEntry>): Boolean = runCatching {
        val file = txnFile()
        file.parentFile?.mkdirs()
        val body = entries.joinToString("\n") {
            val fields = mutableListOf(
                it.uid.toString(),
                it.pkg.replace("|", ""),
                if (it.desired) "1" else "0",
                it.stage,
                it.at.toString(),
            )
            // 只在自己带事务号时才写第六字段；Manager 的记录保持旧格式（CLI 仍能读）。
            it.txn?.let { txn -> fields.add(txn) }
            fields.joinToString("|")
        }
        val tmp = File(file.parentFile, "." + file.name + ".tmp")
        java.io.FileOutputStream(tmp).use { out ->
            out.write(body.toByteArray())
            out.flush()
            out.fd.sync()
        }
        java.nio.file.Files.move(
            tmp.toPath(),
            file.toPath(),
            java.nio.file.StandardCopyOption.ATOMIC_MOVE,
            java.nio.file.StandardCopyOption.REPLACE_EXISTING,
        )
        // Read-back verification: treat as committed only if contents match verbatim.
        file.readText() == body
    }.getOrDefault(false)

    /**
     * 记录一次变更意图，并带上本侧事务号（第六字段）。
     *
     * 只顶替「同一 UID 且同一事务」以及旧格式（无事务号）的同一 UID 行；其它事务行（CLI 写的）原样保留。
     * 按 UID 顶替会删掉另一个写入者尚未闭合的事务记录（审查 P1-1）。
     */
    private fun journalUpsertTxn(
        txn: String,
        uid: Int,
        pkg: String,
        desired: Boolean,
        stage: String,
    ): Boolean {
        if (!validJournalTxn(txn)) return false
        val current = when (val j = journalRead()) {
            is Journal.Corrupt -> return false
            is Journal.Missing -> emptyList()
            is Journal.Valid -> j.entries.filter { it.uid != uid || (it.txn != null && it.txn != txn) }
        }
        val entry = JournalEntry(uid, pkg, desired, stage, System.currentTimeMillis(), txn)
        return journalWrite(current + entry)
    }

    /**
     * 按事务清理一条**已完成**意图。
     *
     * `txn == null` 表示旧格式（五字段）行：只清该 UID 的无事务号行。绝不按 UID 粗粒度删除，
     * 否则会连带删掉同一 UID 上另一个写入者尚未闭合的事务（审查 P1-1）。
     */
    private fun journalClearTxn(txn: String?, uid: Int): Boolean {
        val current = when (val j = journalRead()) {
            is Journal.Corrupt -> return false
            is Journal.Missing -> return true
            is Journal.Valid -> j.entries
        }
        val kept = current.filterNot { it.uid == uid && it.txn == txn }
        if (kept.size == current.size) return true
        return if (kept.isEmpty()) runCatching {
            val f = txnFile()
            f.delete() || !f.exists()
        }.getOrDefault(false) else journalWrite(kept)
    }

    /** 旧格式（五字段）事务行的稳定标识：只用于回执归档，不参与清理匹配。 */
    private fun legacyIntentTxn(entry: JournalEntry): String =
        "legacy-" + entry.uid + "-" + entry.at

    /** 管理器侧事务号：CLI 的 `policy` 子命令没有 `--txn` 参数，由本侧生成并持久化关联。 */
    private fun newManagerTxn(): String =
        "m" + java.util.UUID.randomUUID().toString().replace("-", "").take(15)

    /** 持久代次文件：每轮收敛/每次变更推进一次，终态回执按 (txn, generation) 记录。 */
    private fun genFile(): File = File(storageDir, "policy-gen")

    /** 读持久代次；文件缺失视为 0，读不出来返回 null（无法核实）。 */
    private fun readGeneration(): Long? {
        val file = genFile()
        val present = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        } catch (e: Exception) {
            return null
        }
        if (!present) return 0L
        val text = runCatching { file.readText() }.getOrNull() ?: return null
        val value = text.trim().removePrefix("GEN=").toLongOrNull() ?: return null
        return if (value < 0L) null else value
    }

    /** 推进持久代次并读回；返回 -1 表示代次不可用（此时不得清理任何意图）。 */
    private fun bumpGeneration(): Long {
        val current = readGeneration() ?: return -1L
        val next = current + 1
        return if (atomicWriteOwnerOnly(genFile(), "GEN=" + next + "\n")) next else -1L
    }

    /** 原子写 + fsync + 读回比对；三步都成功才算落盘（失败保留原件，绝不静默）。 */
    private fun atomicWriteOwnerOnly(file: File, body: String): Boolean = runCatching {
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, "." + file.name + ".tmp")
        if (tmp.exists() && !tmp.delete()) return@runCatching false
        java.io.FileOutputStream(tmp).use { out ->
            out.write(body.toByteArray())
            out.flush()
            out.fd.sync()
        }
        if (!restrictToOwner(tmp)) return@runCatching false
        java.nio.file.Files.move(
            tmp.toPath(),
            file.toPath(),
            java.nio.file.StandardCopyOption.ATOMIC_MOVE,
            java.nio.file.StandardCopyOption.REPLACE_EXISTING,
        )
        restrictToOwner(file) && file.readText() == body
    }.getOrDefault(false)

    /**
     * 终态回执：一次撤销意图闭合的证据。
     *
     * `durable=denied` 表示同一事务的持久决定已经是拒绝；`runtime=denied` 表示内核允许表读回不含该 UID
     * （`write_only` 表示旧内核不支持读回，只能证明写调用被接受）；`subject=closed` 表示 CLI 主体账本
     * 里该 UID 已无未决允许事务。
     */
    private data class RevokeReceipt(
        val txn: String,
        val uid: Int,
        val generation: Long,
        val durable: String,
        val runtime: String,
        val subject: String,
        val at: Long,
        val pkg: String,
    ) {
        fun line(): String = listOf(
            txn,
            uid.toString(),
            generation.toString(),
            durable,
            runtime,
            subject,
            at.toString(),
            pkg.replace("|", ""),
        ).joinToString("|")
    }

    private fun receiptsFile(): File = File(storageDir, "policy-receipts")

    /** Tri-state receipt log: unreadable != confirmed empty. */
    private sealed class ReceiptLog {
        object Missing : ReceiptLog()
        data class Ok(val items: List<RevokeReceipt>) : ReceiptLog()
        data class Corrupt(val reason: String) : ReceiptLog()
    }

    private fun receiptRead(): ReceiptLog {
        val file = receiptsFile()
        val present = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        } catch (e: Exception) {
            return ReceiptLog.Corrupt("stat failed: " + e.message)
        }
        if (!present) return ReceiptLog.Missing
        val text = runCatching { file.readText() }.getOrElse {
            return ReceiptLog.Corrupt("read failed: " + it.message)
        }
        val out = mutableListOf<RevokeReceipt>()
        for (line in text.lines()) {
            val t = line.trim()
            if (t.isEmpty()) continue
            val f = t.split("|")
            if (f.size != 8) return ReceiptLog.Corrupt("bad receipt entry")
            val uid = f[1].toIntOrNull() ?: return ReceiptLog.Corrupt("bad receipt uid")
            val gen = f[2].toLongOrNull() ?: return ReceiptLog.Corrupt("bad receipt gen")
            val at = f[6].toLongOrNull() ?: return ReceiptLog.Corrupt("bad receipt time")
            out += RevokeReceipt(f[0], uid, gen, f[3], f[4], f[5], at, f[7])
        }
        return ReceiptLog.Ok(out)
    }

    /** 追加终态回执（同一 (txn, uid) 幂等覆盖）；写不进去就必须保留意图，不能当成已闭合。 */
    private fun receiptAppend(receipt: RevokeReceipt): Boolean {
        val current = when (val r = receiptRead()) {
            is ReceiptLog.Corrupt -> return false
            is ReceiptLog.Missing -> emptyList()
            is ReceiptLog.Ok -> r.items
        }
        val merged = (current.filterNot { it.uid == receipt.uid && it.txn == receipt.txn } + receipt)
            .takeLast(RECEIPT_KEEP)
        val body = if (merged.isEmpty()) "" else merged.joinToString("\n") { it.line() } + "\n"
        return atomicWriteOwnerOnly(receiptsFile(), body)
    }

    private fun readSubjectLedger(): SubjectLedger {
        val file = File(storageDir, "subject.txn")
        val present = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        } catch (e: Exception) {
            return SubjectLedger.Corrupt("stat failed: " + e.message)
        }
        if (!present) return SubjectLedger.Missing
        val content = runCatching { file.readLines() }.getOrElse {
            return SubjectLedger.Corrupt("read failed: " + it.message)
        }
        val allow = mutableSetOf<Int>()
        var pending = 0
        for (line in content) {
            val t = line.trim()
            if (t.isEmpty()) continue
            var table: Int? = null
            var subjectUid: Int? = null
            for (field in t.split(' ', '\t').filter { it.isNotEmpty() }) {
                val eq = field.indexOf('=')
                if (eq <= 0) return SubjectLedger.Corrupt("bad field '" + field + "'")
                when (field.substring(0, eq)) {
                    "table" -> table = field.substring(eq + 1).toIntOrNull()
                        ?: return SubjectLedger.Corrupt("bad table")
                    "uid" -> subjectUid = field.substring(eq + 1).toIntOrNull()
                        ?: return SubjectLedger.Corrupt("bad uid")
                }
            }
            val tableId = table ?: return SubjectLedger.Corrupt("missing table")
            val uid = subjectUid ?: return SubjectLedger.Corrupt("missing uid")
            pending += 1
            if (tableId == 1 && uid > 0) allow += uid
        }
        return SubjectLedger.Ok(allow, pending)
    }

    /**
     * 持久决定是否为拒绝：`true` = 该 UID 已无 `allowed=true` 规则，`false` = 仍有，
     * `null` = 无法核实（文件损坏/读不出来）。只有 `true` 才算「持久拒绝已确立」。
     */
    private fun persistentDenial(uid: Int): Boolean? = runCatching {
        loadRulesRaw().none { it.uid == uid && it.allowed }
    }.getOrNull()

    /**
     * 读回内核允许表成员关系（`QuerySubject`, table=1）：`true` 仍在表内，`false` 已不在，
     * `null` 表示旧内核不支持读回或读回失败——此时只能证明写调用被接受。
     */
    private fun runtimeAllowMember(secrets: KernelSecrets, sid: Long, uid: Int): Boolean? {
        val arg = (1L shl 32) or (uid.toLong() and 0xFFFF_FFFFL)
        val rc = NativeKernelBridge.nativeSyscall6(
            secrets.sysNr, secrets.fastFailKey, 2L, sid, 0x4B0CL, arg, 0L,
        )
        return when (rc) {
            1L -> true
            0L -> false
            else -> null
        }
    }

    /** Tri-state pending record: unreadable != confirmed empty. Reconciliation must abort when corrupt. */
    private sealed class PendingState {
        object Missing : PendingState()
        data class Ok(val uids: List<Int>) : PendingState()
        data class Corrupt(val reason: String) : PendingState()

        fun uids(): List<Int> = (this as? Ok)?.uids ?: emptyList()
        fun label(): String = when (this) {
            Missing -> "missing"
            is Ok -> "ok"
            is Corrupt -> "corrupt"
        }
    }

    private fun readPending(): PendingState {
        val file = pendingFile()
        val present = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        } catch (e: Exception) {
            return PendingState.Corrupt("stat failed: " + e.message)
        }
        if (!present) return PendingState.Missing
        val lines = runCatching { file.readLines() }.getOrElse {
            return PendingState.Corrupt("read failed: " + it.message)
        }
        val out = mutableListOf<Int>()
        for (line in lines) {
            val t = line.trim()
            if (t.isEmpty()) continue
            val v = t.toIntOrNull()
            if (v == null || v <= 0) return PendingState.Corrupt("invalid entry '" + t + "'")
            out += v
        }
        return PendingState.Ok(out.distinct().sorted())
    }

    private fun writePending(uids: List<Int>): Boolean = runCatching {
        val file = pendingFile()
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        tmp.writeText(uids.filter { it > 0 }.distinct().sorted().joinToString("\n"))
        java.nio.file.Files.move(
            tmp.toPath(),
            file.toPath(),
            java.nio.file.StandardCopyOption.ATOMIC_MOVE,
            java.nio.file.StandardCopyOption.REPLACE_EXISTING,
        )
        true
    }.getOrDefault(false)

    private fun addPending(uid: Int): Boolean {
        val current = readPending()
        if (current is PendingState.Corrupt) {
            // Do **not** overwrite when corrupt: preserve the original file to avoid losing unresolved revocation intents.
            logWarn("PhaseRootPolicy", "pending corrupt (" + current.reason + "); left untouched")
            return false
        }
        return writePending((current.uids() + uid).distinct())
    }
    /** Tri-state ledger: unreadable != confirmed empty. Reconciliation must abort when corrupt to avoid missing pending revocations. */
    private sealed class LedgerState {
        object Missing : LedgerState()
        data class Ok(val uids: List<Int>) : LedgerState()
        data class Corrupt(val reason: String) : LedgerState()

        fun uids(): List<Int> = (this as? Ok)?.uids ?: emptyList()
        fun label(): String = when (this) {
            Missing -> "missing"
            is Ok -> "ok"
            is Corrupt -> "corrupt"
        }
    }

    private fun readLedger(): LedgerState {
        val file = shadowFile()
        // Use attribute lookup to distinguish "missing" from "exists but inaccessible"; `exists()` returns false when uncertain.
        val present = try {
            java.nio.file.Files.readAttributes(
                file.toPath(),
                java.nio.file.attribute.BasicFileAttributes::class.java,
            )
            true
        } catch (e: java.nio.file.NoSuchFileException) {
            false
        } catch (e: Exception) {
            return LedgerState.Corrupt("stat failed: " + e.message)
        }
        if (!present) return LedgerState.Missing
        val lines = runCatching { file.readLines() }.getOrElse {
            return LedgerState.Corrupt("read failed: ${it.message}")
        }
        val out = mutableListOf<Int>()
        for (line in lines) {
            val t = line.trim()
            if (t.isEmpty()) continue
            val v = t.toIntOrNull()
            if (v == null || v <= 0) return LedgerState.Corrupt("invalid entry '$t'")
            out += v
        }
        return LedgerState.Ok(out.distinct().sorted())
    }

    /** Atomically writes the ledger; returns whether it succeeded (failures must be reported so the next reconciliation does not miss stale entries). */
    private fun saveLedger(uids: List<Int>): Boolean = runCatching {
        val file = shadowFile()
        file.parentFile?.mkdirs()
        val tmp = File(file.parentFile, ".${file.name}.tmp")
        tmp.writeText(uids.filter { it > 0 }.distinct().sorted().joinToString("\n"))
        tmp.setReadable(false, false)
        tmp.setReadable(true, true)
        // Atomic replacement; preserve the old ledger on failure (never delete the old file and copy over it).
        java.nio.file.Files.move(
            tmp.toPath(),
            file.toPath(),
            java.nio.file.StandardCopyOption.ATOMIC_MOVE,
            java.nio.file.StandardCopyOption.REPLACE_EXISTING,
        )
        true
    }.getOrDefault(false)

    /**
     * Current on-system identity of a package: installation state, current UID, full certificate
     * set, signature token, whether key rotation occurred, and whether the UID is shared.
     *
     * `sigToken` shares the same source as `signatures:[...]` in `cmd package dump` (sorted,
     * comma-joined certificate hashCodes); `sigCerts` is the sorted, comma-joined SHA-256 of all
     * current certificates, verified identically on both CLI and App sides.
     */
    private data class CurrentIdentity(
        val uid: Int,
        val sigCerts: String,
        val sigToken: String,
        val rotated: Boolean,
        val sharedUid: Boolean,
    )

    /** Current Android user ID: the upper segment of the UID. */
    private fun currentUserId(): Int = android.os.Process.myUid() / 100000

    /**
     * Queries the application identity under the user specified by the rule.
     *
     * Any lookup failure (missing package, user mismatch, shared-UID lookup failure) returns null
     * so callers keep it denied as "unverifiable identity" — never defaulting to "not shared".
     */
    private fun currentIdentity(packageName: String, userId: Int): CurrentIdentity? {
        val base = appContext ?: return null
        return runCatching {
            // Only the current user's app identity can be verified; a rule recorded for a different user is treated as unverifiable.
            if (userId != currentUserId()) return@runCatching null
            val pm = base.packageManager
            val uid = pm.getPackageUid(packageName, 0)
            val info = pm.getPackageInfo(
                packageName,
                android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES,
            )
            val signing = info.signingInfo
            // minSdk 31: signingInfo is always present. The legacy info.signatures fallback only
            // mattered below API 28, which this app does not support.
            val certs: List<android.content.pm.Signature> =
                signing?.apkContentsSigners?.toList() ?: emptyList()
            if (certs.isEmpty()) return@runCatching null
            val digests = certs.map {
                MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
                    .joinToString("") { b -> "%02x".format(b) }
            }.sorted()
            val token = certs.map { Integer.toHexString(it.hashCode()) }.sorted().joinToString(",")
            val history = signing?.signingCertificateHistory?.size ?: 1
            // Treat a failed shared-UID lookup as unverifiable (return null); never default to "not shared".
            val sharing = pm.getPackagesForUid(uid) ?: return@runCatching null
            CurrentIdentity(uid, digests.joinToString(","), token, history > 1, sharing.size > 1)
        }.getOrNull()
    }

    /**
     * Pre-replay identity verification. Returns null on pass; otherwise returns the rejection reason.
     *
     * Any uncertainty stays denied: missing package, UID change, shared UID, unrecorded signature,
     * changed certificate set, key rotation, lookup failure, or user mismatch.
     */
    private fun identityRejection(rule: PolicyRule): String? {
        val cur = currentIdentity(rule.packageName, rule.userId) ?: return "identity_unavailable"
        if (cur.uid != rule.uid) return "uid_mismatch"
        // Platform rules still need a successful currentIdentity lookup and a matching UID.
        // This branch skips the remaining app certificate and shared-UID comparisons.
        if (rule.kind == "system") return null
        if (cur.sharedUid) return "shared_uid"
        val recorded = rule.sigCerts ?: return "signature_unrecorded"
        if (cur.rotated) return "signature_rotated"
        if (cur.sigCerts != recorded) return "signature_changed"
        if (rule.sigToken != null && rule.sigToken != cur.sigToken) return "signature_changed"
        return null
    }

    private fun findModuleDir(id: String): String? {
        if (!MODULE_ID.matches(id)) return null
        val cand = File(modulesDir(), id)
        return cand.absolutePath.takeIf {
            isManagedModuleDirectory(cand) && id == readModuleIdentity(cand)
        }
    }

    private fun isManagedModuleDirectory(dir: File): Boolean =
        MODULE_ID.matches(dir.name) && Files.isDirectory(dir.toPath(), NOFOLLOW_LINKS) &&
            Files.isRegularFile(File(dir, "module.prop").toPath(), NOFOLLOW_LINKS) &&
            !Files.exists(File(dir, "remove").toPath(), NOFOLLOW_LINKS) &&
            !Files.exists(File(dir, ".pr-installing").toPath(), NOFOLLOW_LINKS) &&
            !Files.exists(File(dir, ".pr-removing").toPath(), NOFOLLOW_LINKS)

    private fun readModuleIdentity(dir: File): String? {
        val prop = File(dir, "module.prop")
        if (prop.length() > 65536) return null
        return runCatching {
            prop.readLines().mapNotNull { line ->
                line.trimStart('\uFEFF').split('=', limit = 2).takeIf {
                    it.size == 2 && it[0].trim() == "id" && it[1].isNotBlank()
                }?.get(1)?.trim()
            }.lastOrNull() ?: dir.name
        }.getOrNull()
    }

    private fun readProcStartTime(pid: Int): Pair<Char, String>? = runCatching {
        val raw = File("/proc/$pid/stat").readText()
        val rp = raw.lastIndexOf(')')
        if (rp < 0 || rp + 2 >= raw.length) return@runCatching null
        val fields = raw.substring(rp + 2).trim().split(' ').filter { it.isNotEmpty() }
        val state = fields.firstOrNull()?.firstOrNull() ?: return@runCatching null
        val startTime = fields.getOrNull(19) ?: return@runCatching null
        state to startTime
    }.getOrNull()

    private fun isModuleProcess(pid: Int, dirPath: String, expectedStartTime: String?): Boolean {
        if (expectedStartTime != null) {
            return isProcAlive(pid, expectedStartTime)
        }
        val (state, _) = readProcStartTime(pid) ?: return false
        if (state == 'Z' || state == 'X') return false
        val cmd = runCatching { File("/proc/$pid/cmdline").readText() }.getOrDefault("")
        if (cmd.contains(dirPath)) return true
        val exe = runCatching {
            java.nio.file.Files.readSymbolicLink(java.nio.file.Paths.get("/proc/$pid/exe")).toString()
        }.getOrDefault("")
        return exe.contains(dirPath)
    }

    private fun isProcAlive(pid: Int, expectedStartTime: String?): Boolean {
        val (state, liveStart) = readProcStartTime(pid) ?: return false
        if (state == 'Z' || state == 'X') return false
        return expectedStartTime == null || expectedStartTime == liveStart
    }

    private fun readModuleRuntime(dir: File): Pair<Boolean, Int?> {
        val runDir = File(dir, "run")
        val pidFile = File(runDir, "pid")
        if (!pidFile.isFile) return false to null
        val pid = pidFile.readText().trim().toIntOrNull() ?: return false to null
        val expectedSt = File(runDir, "starttime").takeIf { it.isFile }?.readText()?.trim()
        return if (isProcAlive(pid, expectedSt)) (true to pid) else (false to null)
    }

    private fun listModulesRaw(): List<L0Module> {
        val seen = HashSet<String>()
        val out = mutableListOf<L0Module>()
        for (base in listOf(modulesDir())) {
            if (!base.isDirectory) continue
            val dirs = base.listFiles { f -> f.isDirectory } ?: continue
            for (dir in dirs) {
                if (!isManagedModuleDirectory(dir)) continue
                val propFile = File(dir, "module.prop")
                if (propFile.length() > 65536) continue
                val lines = runCatching { propFile.readLines() }.getOrNull() ?: continue
                var id = dir.name
                var name = dir.name
                var version = "1.0.0"
                var versionCode: Long? = null
                var updateJson: String? = null
                var author = "unknown"
                var description = ""
                var caps = 0x200002L
                var explicitEntry: String? = null
                var mode = "oneshot"
                var autostart = true
                var secontext: String? = null
                var trustedAvc = false
                var type = "l0"
                val requires = linkedSetOf<String>()
                for (line in lines) {
                    val trimmed = line.trimStart('\uFEFF').trim()
                    if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
                    val eq = trimmed.indexOf('=')
                    if (eq <= 0) continue
                    val k = trimmed.substring(0, eq).trim()
                    val v = trimmed.substring(eq + 1).trim()
                    when (k) {
                        "id" -> if (v.isNotEmpty()) id = v
                        "name" -> if (v.isNotEmpty()) name = v
                        "version" -> if (v.isNotEmpty()) version = v
                        "versionCode" -> versionCode = v.toLongOrNull()
                        "updateJson" -> updateJson = v.takeIf {
                            it.length <= 512 && (it.startsWith("https://") || it.startsWith("http://"))
                        }
                        "author" -> author = v
                        "description" -> description = v
                        "caps" -> caps = parseCaps(v)
                        "entry" -> if (v.isNotEmpty()) explicitEntry = v
                        "mode" -> if (v.equals("daemon", ignoreCase = true)) mode = "daemon"
                        "autostart" -> autostart = v.lowercase() in setOf("1", "true", "yes", "on")
                        "secontext" -> if (v.isNotEmpty()) secontext = v
                        "trusted_avc" -> trustedAvc = v.lowercase() in setOf("1", "true", "yes", "on")
                        "type" -> type = v
                        "requires" -> requires.addAll(v.split(',').map { it.trim() }.filter { it.isNotEmpty() })
                    }
                }
                if (id != dir.name || type !in setOf("l0", "l1") || !KNOWN_REQUIREMENTS.containsAll(requires)) continue
                if (!seen.add(id)) continue
                // Aligned with the CLI capability table: only capabilities **not yet provided** are unsupported.
                // `selinux-domain` is already provided by the host (verified across three domains on device), so modules
                // declaring it are no longer marked unsupported; usability is gated by pre-run selftest and the UI marks it as "needs verification".
                val unsupported = requires.firstOrNull { !PROVIDED_CAPABILITIES.contains(it) }
                    ?: when {
                        type == "l1" -> "native-inject"
                        listOf("zygisk", "customize.sh").any {
                            Files.exists(File(dir, it).toPath(), NOFOLLOW_LINKS)
                        } -> "native-inject"
                        else -> null
                    }
                val needsVerification = secontext != null ||
                    requires.contains("selinux-domain") ||
                    Files.exists(File(dir, "sepolicy.rule").toPath(), NOFOLLOW_LINKS)
                val entry = explicitEntry ?: detectModuleEntry(dir)
                val enabled = unsupported == null && !Files.exists(File(dir, "disable").toPath(), NOFOLLOW_LINKS)
                val (running, pid) = readModuleRuntime(dir)
                out.add(
                    L0Module(
                        id = id,
                        name = name,
                        version = version,
                        versionCode = versionCode,
                        updateJson = updateJson,
                        author = author,
                        description = description,
                        caps = caps,
                        capsHex = "0x${caps.toString(16)}",
                        entry = entry,
                        enabled = enabled,
                        mode = mode,
                        autostart = autostart,
                        secontext = secontext,
                        trustedAvc = trustedAvc,
                        running = running,
                        pid = pid,
                        type = type,
                        requires = requires.toList(),
                        unsupportedRequirement = unsupported,
                        needsVerification = needsVerification,
                        hasWebroot = File(dir, "webroot/index.html").isFile,
                    ),
                )
            }
        }
        return out.sortedBy { it.id }
    }

    private fun detectModuleEntry(dir: File): String {
        for (cand in listOf("service.sh", "post-fs-data.sh", "run.sh")) {
            if (File(dir, cand).exists()) return cand
        }
        return "run.sh"
    }

    private fun parseCaps(raw: String): Long {
        val s = raw.trim()
        return if (s.startsWith("0x", ignoreCase = true)) {
            s.substring(2).toLongOrNull(16) ?: 0x200002L
        } else {
            s.toLongOrNull() ?: 0x200002L
        }
    }

    private fun sha256File(path: String): String = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(65536)
        FileInputStream(path).use { fis ->
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                digest.update(buf, 0, n)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrDefault("")

    private fun readAttrCurrent(): String = runCatching {
        File("/proc/self/attr/current").readText().trimEnd('\u0000').trim()
    }.getOrDefault("")

    private fun readThreadAttrCurrent(): String = runCatching {
        File("/proc/${Process.myTid()}/attr/current").readText().trimEnd('\u0000').trim()
    }.getOrElse { readAttrCurrent() }

    private fun readThreadCapEff(): String = runCatching {
        File("/proc/${Process.myTid()}/status").readLines()
            .firstOrNull { it.startsWith("CapEff:") }
            ?.substringAfter("CapEff:")
            ?.trim()
            ?: ""
    }.getOrDefault("")

    private fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun hkdfExpand(prk: ByteArray, info: ByteArray, len: Int): ByteArray {
        val out = ByteArray(len)
        var prev = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < len) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            val take = minOf(len - offset, prev.size)
            System.arraycopy(prev, 0, out, offset, take)
            offset += take
            counter++
        }
        return out
    }

    companion object {
        private val MODULE_ID = Regex("[A-Za-z][A-Za-z0-9_.-]{0,63}")
        private val KNOWN_REQUIREMENTS = setOf("native-inject", "selinux-domain", "zygote-stage")
        /** Aligned with the CLI capability table: capabilities already provided by the host. */
        private val PROVIDED_CAPABILITIES = setOf("selinux-domain")
        private const val FULL_CAPS_MASK = 0x1ffffffffffL
        /** 等待 prctl 退出的上限：超时只说明结果未知，不能当成「没有执行」。 */
        private const val PRCTL_EXIT_TIMEOUT_SECONDS = 30L
        /** 单条输出流保留的字节上限：超出部分继续排空但丢弃，避免子进程被写满的管道卡死。 */
        private const val PRCTL_STREAM_LIMIT_BYTES = 256 * 1024
        /** 进程退出/超时后等待读流收尾的宽限时间。 */
        private const val PRCTL_DRAIN_GRACE_MS = 500L
        /** 保留的终态回执条数。 */
        private const val RECEIPT_KEEP = 64
    }
}
