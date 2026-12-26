// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.model

import androidx.compose.runtime.Immutable

sealed class BridgeResult<out T> {
    data class Success<T>(val data: T) : BridgeResult<T>()
    data class Error(
        val code: String,
        val message: String,
    ) : BridgeResult<Nothing>()

    fun isSuccess(): Boolean = this is Success
}

@Immutable
data class KernelStatus(
    val apiVersion: Int,
    val kernelActive: Boolean,
    val selinuxMode: String,
    val kernelsuActive: Boolean,
    val entryId: Int,
    val bootBSha256: String,
    val initBootBSha256: String,
    val policyCount: Int,
    val moduleCount: Int,
    /** Whether the authorization daemon is ready (socket exists and process is alive). */
    val daemonReady: Boolean = false,
    /** Daemon PID; null if not running. */
    val daemonPid: Int? = null,
    /** Active A/B slot suffix (e.g. "_a", "_b", or "" for non-A/B devices). */
    val slotSuffix: String = "",
) {
    val bootPartitionName: String
        get() = "boot$slotSuffix"

    val initBootPartitionName: String
        get() = "init_boot$slotSuffix"

    val entryLabel: String
        get() = when (entryId) {
            3 -> "3 (syslog)"
            10 -> "10 (mincore / 直连)"
            11 -> "11 (msync / 直连)"
            12 -> "12 (capget / 直连)"
            13 -> "13 (getpriority / 直连)"
            else -> "$entryId"
        }
}

data class SelfTestResult(
    val uidBefore: Int,
    val ctxBefore: String,
    val uidElevated: Int,
    val ctxElevated: String,
    val capEff: String,
    val uidReverted: Int,
    val ctxReverted: String,
) {
    val passed: Boolean
        get() = uidElevated == 0 && uidBefore == uidReverted && ctxBefore == ctxReverted
}

@Immutable
data class PolicyRule(
    val uid: Int,
    val packageName: String,
    val allowed: Boolean,
    val capsMask: Long,
    val updatedAt: Long,
    /** Android user ID for this grant; the same package has different UIDs across users. */
    val userId: Int = 0,
    /** Signature token at grant time (certificate hashCode list), used as auxiliary verification. */
    val sigToken: String? = null,
    /** **Full signing certificate set** at grant time: sorted comma-separated SHA-256 of each certificate. */
    val sigCerts: String? = null,
    /** Subject kind: `app` (ordinary app, requires signature binding) or `system` (registered platform subject). */
    val kind: String = "app",
    /** Most recent replay state: `applied` / `rejected` / `failed` / `revoked`; null if not replayed. */
    val replayState: String? = null,
) {
    val capsHex: String
        get() = "0x${capsMask.toString(16)}"
}

/**
 * Structured result of a single boot stage.
 *
 * `status` values: `ok` (all succeeded) / `empty` (no tasks) / `partial` (partially failed) / `failed` (execution failed).
 * Callers may mark this boot as complete only when the corresponding part succeeded completely.
 */
data class BootStageResult(
    val stage: String,
    val status: String,
    val policyReadOk: Boolean,
    val policyTotal: Int,
    val policyApplied: Int,
    val policyRejected: Int,
    val policyFailed: Int,
    val modulesTotal: Int,
    val modulesOk: Int,
    val modulesFailed: Int,
    /** Policy reconciliation was aborted (e.g., corrupt ledger): runtime was left untouched. */
    val policyAborted: Boolean = false,
    /** Ledger state: `ok` / `missing` / `corrupt`. */
    val policyLedger: String = "ok",
    /** Whether the ledger was persisted successfully. */
    val policyLedgerSaved: Boolean = true,
    val policyRevoked: Int = 0,
    val policyRevokeFailed: Int = 0,
    /** Whether the process exit code was 0: receiving JSON does not imply stage success. */
    val exitOk: Boolean = false,
    /** Input state for the module stage: `ok` / `unknown`. */
    val modulesRead: String = "unknown",
    /** Policy input state: `known_good` / `known_empty` / `recovering` / `unknown`. */
    val inputState: String = "unknown",
    /** Whether the stage reported in the response matches the requested stage. */
    val stageMatches: Boolean = false,
) {
    /**
     * Whether policy replay completely succeeded: persisted store read, not aborted, ledger saved,
     * no rejected identities/caps, no kernel write failures, and no revoke failures.
     */
    val policyComplete: Boolean
        get() = policyReadOk && !policyAborted && policyLedgerSaved &&
            inputState != "unknown" && inputState != "recovering" &&
            policyRejected == 0 && policyFailed == 0 && policyRevokeFailed == 0

    /** Whether the module stage completely succeeded: unknown input never counts as complete (even with 0 count). */
    val modulesComplete: Boolean
        get() = modulesRead == "ok" && modulesFailed == 0

    /**
     * Whether the overall stage may be marked complete: structured verdict, non-zero exit, and unknown input
     * never count as complete. "Received a response" must remain distinct from "stage completed".
     */
    val fullyOk: Boolean
        get() = exitOk && stageMatches && (status == "ok" || status == "empty") &&
            modulesRead == "ok" && inputState != "unknown" && inputState != "recovering"
}

/**
 * **Itemized result** of a policy change: the UI must distinguish "saved", "active", "entry not ready",
 * and "demo mode", rather than equating a policy write with app usability.
 */
data class PolicyChangeResult(
    val rule: PolicyRule,
    /** Backend: `kernel` (direct kernel) or `demo` (demo mode). */
    val backend: String,
    /** Committed to persistence and read-back verified. */
    val saved: Boolean,
    /** Runtime allowlist updated. */
    val runtimeApplied: Boolean,
    /** Entry binary prepared (required only on grant). */
    val entryPrepared: Boolean,
    val entryError: String?,
    /** Ledger (runtime shadow) persisted successfully. */
    val ledgerOk: Boolean,
    /** Denial saved, but runtime revocation is pending confirmation (will retry on next replay). */
    val pendingRevoke: Boolean,
    val policyCommitted: Boolean,
    val runtimeState: String,
    val pendingSaved: Boolean,
    val journalCleared: Boolean,
    val message: String,
)

/** Result of an explicit reconciliation (replay + revoke stale entries). */
data class ReconcileResult(
    val applied: Int,
    val rejected: Int,
    val failed: Int,
    val revoked: Int,
    val revokeFailed: Int,
    /** Ledger state: `ok` / `missing` / `corrupt`; when corrupt, no runtime changes are made. */
    val ledgerState: String,
    val ledgerSaved: Boolean,
    val aborted: Boolean,
    val states: Map<Int, String>,
    val reasons: Map<Int, String>,
    /** Whether the entry binary is confirmed ready. */
    val entryPrepared: Boolean = true,
    val entryError: String? = null,
) {
    /**
     * Whether reconciliation completely succeeded: not aborted, ledger persisted, no rejections/failures/revoke-failures,
     * **and entry binary confirmed ready** — never write the completion marker when entry is not ready.
     */
    val complete: Boolean
        get() = !aborted && ledgerSaved && entryPrepared &&
            rejected == 0 && failed == 0 && revokeFailed == 0
}

data class ExecResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
)

@Immutable
data class L0Module(
    val id: String,
    val name: String,
    val version: String,
    val versionCode: Long? = null,
    val updateJson: String? = null,
    val author: String,
    val description: String,
    val caps: Long,
    val capsHex: String,
    val entry: String,
    val enabled: Boolean,
    val mode: String = "oneshot",
    val autostart: Boolean = true,
    val secontext: String? = null,
    val trustedAvc: Boolean = false,
    val running: Boolean = false,
    val pid: Int? = null,
    val type: String = "l0",
    val requires: List<String> = emptyList(),
    val unsupportedRequirement: String? = null,
    /** Host provides this capability, but pre-run verification is still required on this device (e.g., domain transition). */
    val needsVerification: Boolean = false,
    val hasWebroot: Boolean = false,
) {
    val isDaemon: Boolean
        get() = mode.equals("daemon", ignoreCase = true)
}

@Immutable
data class BootPropStatus(
    val persisted: Boolean = false,
    val hardened: Boolean = false,
    val flashLocked: String = "",
    val verifiedBootState: String = "",
    val vbmetaState: String = "",
    val verityMode: String = "",
)

data class ModuleRunResult(
    val moduleId: String,
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
)

data class ModuleLogsResult(
    val moduleId: String,
    val stdout: String,
    val stderr: String,
)

data class LinuxCapability(
    val bit: Int,
    val constantName: String,
    val mask: Long,
    val description: String,
)

object CapabilityCatalog {
    const val PRESET_MINIMAL_FILE_MOUNT: Long = 0x200002L // 2097154: CAP_DAC_OVERRIDE | CAP_SYS_ADMIN
    const val PRESET_NETWORK_DEBUG: Long = 0x81000L       // 528384: CAP_NET_ADMIN | CAP_SYS_PTRACE
    const val PRESET_FULL_ROOT: Long = 0x1ffffffffffL   // 2199023255551: CAP_FULL_SET

    val commonCapabilities: List<LinuxCapability> = listOf(
        LinuxCapability(
            bit = 1,
            constantName = "CAP_DAC_OVERRIDE",
            mask = 0x2L,
            description = "绕过文件读写执行 DAC 权限检查",
        ),
        LinuxCapability(
            bit = 6,
            constantName = "CAP_SETGID",
            mask = 0x40L,
            description = "修改进程 GID",
        ),
        LinuxCapability(
            bit = 7,
            constantName = "CAP_SETUID",
            mask = 0x80L,
            description = "修改进程 UID",
        ),
        LinuxCapability(
            bit = 12,
            constantName = "CAP_NET_ADMIN",
            mask = 0x1000L,
            description = "网络接口与路由配置",
        ),
        LinuxCapability(
            bit = 19,
            constantName = "CAP_SYS_PTRACE",
            mask = 0x80000L,
            description = "进程调试与 /proc 内存访问",
        ),
        LinuxCapability(
            bit = 21,
            constantName = "CAP_SYS_ADMIN",
            mask = 0x200000L,
            description = "挂载、命名空间等系统管理权限",
        ),
    )

    /**
     * Restricted capability sets are enforced at runtime by `pr-su` (`PR_CAPBSET_DROP` + `capset`)
     * before `exec`.
     */
    const val RESTRICTED_PRESETS_ENABLED: Boolean = true

    fun isEnforced(mask: Long): Boolean = mask != 0L && (mask and PRESET_FULL_ROOT.inv()) == 0L

    fun presetLabel(mask: Long): String = when (mask) {
        PRESET_FULL_ROOT -> "完整 Root"
        PRESET_MINIMAL_FILE_MOUNT -> "最小文件+挂载"
        PRESET_NETWORK_DEBUG -> "网络+调试"
        else -> "自定义"
    }
}

enum class ThemeMode {
    SYSTEM,
    DARK,
    LIGHT,
}

@Immutable
data class SveStatus(
    val enabled: Boolean = false,
    val installed: Boolean = false,
    val entryReady: Boolean = false,
    val viewReady: Boolean = false,
    val mode: String = "privacy_confine",
    val appopsConfinement: Boolean = true,
    val observationSettings: Boolean = true,
    val decoySu: Boolean = false,
    val kgslIsolation: Boolean = true,
    val pidClockIsolation: Boolean = true,
    val oemBinderGuard: Boolean = false,
    val hiddenPidCount: Int = 0,
    val tableCapacity: Int = 16,
    val staleArtifacts: Int = 0,
    val uids: List<Int> = emptyList(),
    val runtimeUids: List<Int> = emptyList(),
)

data class SveUidResult(
    val uid: Int,
    val view: Boolean,
    val disk: String,
    val runtime: String,
)

@Immutable
data class BridgeConfig(
    val host: String = "127.0.0.1",
    val port: Int = 18421,
    val hasToken: Boolean = false,
    val tokenMaskedPreview: String = "",
)

@Immutable
data class AppPreferences(
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val dynamicColor: Boolean = false,
    val reducedMotion: Boolean = false,
    val githubMirrorEnabled: Boolean = false,
)
