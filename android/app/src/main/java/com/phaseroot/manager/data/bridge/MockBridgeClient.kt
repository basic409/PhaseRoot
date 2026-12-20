// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import android.content.Context
import com.phaseroot.manager.data.model.BootStageResult
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.CapabilityCatalog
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Offline stateful Mock client backed by bundled `assets/mock_responses.json`.
 * Allows full interactive UI & motion verification without a physical rooted device.
 */
class MockBridgeClient(
    private val context: Context,
) : PhaseRootBridge {

    private val mutex = Mutex()
    private var initialized = false
    private lateinit var rootJson: JSONObject
    private val rules = mutableListOf<PolicyRule>()
    private val modules = mutableListOf<L0Module>()

    private suspend fun ensureLoaded() {
        if (initialized) return
        withContext(Dispatchers.IO) {
            val raw = context.assets.open("mock_responses.json")
                .bufferedReader(Charsets.UTF_8)
                .use { it.readText() }
            rootJson = JSONObject(raw)

            rules.clear()
            val rulesArr = rootJson.getJSONObject("policy_list").getJSONArray("rules")
            for (i in 0 until rulesArr.length()) {
                val obj = rulesArr.getJSONObject(i)
                rules.add(
                    PolicyRule(
                        uid = obj.getInt("uid"),
                        packageName = obj.getString("package"),
                        allowed = obj.getBoolean("allowed"),
                        capsMask = obj.getLong("caps_mask"),
                        updatedAt = obj.getLong("updated_at"),
                    )
                )
            }

            modules.clear()
            val modArr = rootJson.getJSONObject("mod_list").getJSONArray("modules")
            for (i in 0 until modArr.length()) {
                val obj = modArr.getJSONObject(i)
                val sectx = if (obj.has("secontext") && !obj.isNull("secontext")) obj.optString("secontext") else null
                val pidNum = if (obj.has("pid") && !obj.isNull("pid")) obj.optInt("pid") else null
                modules.add(
                    L0Module(
                        id = obj.getString("id"),
                        name = obj.getString("name"),
                        version = obj.getString("version"),
                        author = obj.getString("author"),
                        description = obj.getString("description"),
                        caps = obj.getLong("caps"),
                        capsHex = obj.getString("caps_hex"),
                        entry = obj.getString("entry"),
                        enabled = obj.getBoolean("enabled"),
                        mode = obj.optString("mode", "oneshot"),
                        autostart = obj.optBoolean("autostart", true),
                        secontext = sectx,
                        trustedAvc = obj.optBoolean("trusted_avc", false),
                        running = obj.optBoolean("running", false),
                        pid = pidNum,
                    )
                )
            }
            initialized = true
        }
    }

    override suspend fun status(): BridgeResult<KernelStatus> = mutex.withLock {
        ensureLoaded()
        delay(220L)
        val obj = rootJson.getJSONObject("status")
        BridgeResult.Success(
            KernelStatus(
                apiVersion = obj.optInt("api_version", 1),
                kernelActive = obj.optBoolean("kernel_active", true),
                selinuxMode = obj.optString("selinux_mode", "Enforcing"),
                kernelsuActive = obj.optBoolean("kernelsu_active", false),
                entryId = obj.optInt("entry_id", 3),
                bootBSha256 = obj.optString("boot_b_sha256", ""),
                initBootBSha256 = obj.optString("init_boot_b_sha256", ""),
                policyCount = rules.count { it.allowed },
                moduleCount = modules.size,
            daemonReady = false,
            daemonPid = null,
            )
        )
    }

    override suspend fun selfTest(): BridgeResult<SelfTestResult> = mutex.withLock {
        ensureLoaded()
        delay(360L)
        val obj = rootJson.getJSONObject("self_test")
        BridgeResult.Success(
            SelfTestResult(
                uidBefore = obj.getInt("uid_before"),
                ctxBefore = obj.getString("ctx_before"),
                uidElevated = obj.getInt("uid_elevated"),
                ctxElevated = obj.getString("ctx_elevated"),
                capEff = obj.getString("cap_eff"),
                uidReverted = obj.getInt("uid_reverted"),
                ctxReverted = obj.getString("ctx_reverted"),
            )
        )
    }

    override suspend fun policyList(): BridgeResult<List<PolicyRule>> = mutex.withLock {
        ensureLoaded()
        delay(200L)
        BridgeResult.Success(rules.toList())
    }

    override suspend fun policySet(
        uid: Int,
        packageName: String,
        allowed: Boolean,
        capsMask: Long,
    ): BridgeResult<PolicyChangeResult> = mutex.withLock {
        ensureLoaded()
        delay(160L)
        val updated = PolicyRule(
            uid = uid,
            packageName = packageName,
            allowed = allowed,
            capsMask = capsMask,
            updatedAt = System.currentTimeMillis() / 1000L,
        )
        val idx = rules.indexOfFirst { it.uid == uid && it.packageName == packageName }
        if (idx >= 0) {
            rules[idx] = updated
        } else {
            rules.add(updated)
        }
        // Demo mode: explicitly mark device disconnected so the UI never displays "active".
        BridgeResult.Success(
            PolicyChangeResult(
                rule = updated,
                backend = "demo",
                saved = true,
                runtimeApplied = false,
                entryPrepared = false,
                entryError = "演示模式未连接设备",
                ledgerOk = false,
                pendingRevoke = false,
                policyCommitted = true,
                runtimeState = "confirmed",
                pendingSaved = true,
                journalCleared = true,
                message = "演示模式：仅保存演示数据，未在设备上生效",
            ),
        )
    }

    override suspend fun policyRemove(uid: Int, packageName: String): BridgeResult<PolicyChangeResult> =
        mutex.withLock {
            ensureLoaded()
            delay(150L)
            rules.removeAll { it.uid == uid && it.packageName == packageName }
            BridgeResult.Success(
                PolicyChangeResult(
                    rule = PolicyRule(
                        uid = uid,
                        packageName = packageName,
                        allowed = false,
                        capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
                        updatedAt = System.currentTimeMillis() / 1000L,
                    ),
                    backend = "demo",
                    saved = true,
                    runtimeApplied = false,
                    entryPrepared = false,
                    entryError = "演示模式未连接设备",
                    ledgerOk = false,
                    pendingRevoke = false,
                    policyCommitted = true,
                    runtimeState = "confirmed",
                    pendingSaved = true,
                    journalCleared = true,
                    message = "演示模式：仅更新演示数据",
                ),
            )
        }

    override suspend fun reconcilePolicies(): BridgeResult<ReconcileResult> = mutex.withLock {
        ensureLoaded()
        delay(120L)
        BridgeResult.Success(
            ReconcileResult(
                applied = 0,
                rejected = 0,
                failed = 0,
                revoked = 0,
                revokeFailed = 0,
                ledgerState = "missing",
                ledgerSaved = false,
                aborted = false,
                states = emptyMap(),
                reasons = emptyMap(),
            ),
        )
    }

    override suspend fun exec(
        uid: Int,
        packageName: String,
        command: String,
    ): BridgeResult<ExecResult> = mutex.withLock {
        ensureLoaded()
        delay(280L)
        val existing = rules.firstOrNull { it.uid == uid && it.packageName == packageName }
        if (existing == null || !existing.allowed) {
            val denied = rootJson.getJSONObject("exec_denied")
            return@withLock BridgeResult.Error(
                code = denied.optString("code", "EPERM"),
                message = TcpBridgeClient.formatBridgeError(
                    denied.optString("code", "EPERM"),
                    denied.optString("error", "app not authorized in policy.json"),
                ),
            )
        }
        val okObj = rootJson.getJSONObject("exec_allowed")
        val capHex = existing.capsMask.toString(16).padStart(16, '0')
        val stdout = if (command.trim() == "id") {
            "${okObj.getString("stdout")}CapEff:\t$capHex\n"
        } else {
            "cmd=$command\n${okObj.getString("stdout")}"
        }
        BridgeResult.Success(
            ExecResult(
                exitCode = okObj.optInt("exit_code", 0),
                stdout = stdout,
                stderr = okObj.optString("stderr", ""),
            )
        )
    }

    override suspend fun modList(): BridgeResult<List<L0Module>> = mutex.withLock {
        ensureLoaded()
        delay(210L)
        BridgeResult.Success(modules.toList())
    }

    override suspend fun modToggle(id: String, enabled: Boolean): BridgeResult<Boolean> =
        mutex.withLock {
            ensureLoaded()
            delay(160L)
            val idx = modules.indexOfFirst { it.id == id }
            if (idx < 0) {
                return@withLock BridgeResult.Error(
                    code = "ENOENT",
                    message = TcpBridgeClient.formatBridgeError("ENOENT", "module $id not found"),
                )
            }
            modules[idx] = modules[idx].copy(enabled = enabled)
            BridgeResult.Success(enabled)
        }

    override suspend fun modRun(id: String): BridgeResult<ModuleRunResult> = mutex.withLock {
        ensureLoaded()
        delay(340L)
        val idx = modules.indexOfFirst { it.id == id }
        if (idx < 0) {
            return@withLock BridgeResult.Error(
                code = "ENOENT",
                message = TcpBridgeClient.formatBridgeError("ENOENT", "module $id not found"),
            )
        }
        val mod = modules[idx]
        if (!mod.enabled) {
            return@withLock BridgeResult.Error(
                code = "EPERM",
                message = "模块 ${mod.name} 当前已禁用，请先启用后再运行",
            )
        }
        if (mod.isDaemon) {
            modules[idx] = mod.copy(running = true, pid = mod.pid ?: 4210 + idx)
            return@withLock BridgeResult.Success(
                ModuleRunResult(
                    moduleId = id,
                    exitCode = 0,
                    stdout = "DAEMON_STARTED pid=${modules[idx].pid}\n",
                    stderr = "",
                )
            )
        }
        val runObj = rootJson.getJSONObject("mod_run")
        val stdout = if (id == "demo_l0_probe") {
            runObj.getString("stdout")
        } else {
            val capPad = mod.caps.toString(16).padStart(16, '0')
            "module=${mod.id} (${mod.entry})\nuid=0(root)\nu:r:kernel:s0\nCapEff:\t$capPad\n"
        }
        BridgeResult.Success(
            ModuleRunResult(
                moduleId = id,
                exitCode = runObj.optInt("exit_code", 0),
                stdout = stdout,
                stderr = runObj.optString("stderr", ""),
            )
        )
    }

    override suspend fun bootStage(stage: String): BridgeResult<BootStageResult> = mutex.withLock {
        if (stage !in setOf("post-fs-data", "service", "boot-completed")) {
            return@withLock BridgeResult.Error("EINVAL", "未知的开机阶段: $stage")
        }
        BridgeResult.Success(
            BootStageResult(
                stage = stage,
                status = "empty",
                policyReadOk = true,
                policyTotal = 0,
                policyApplied = 0,
                policyRejected = 0,
                policyFailed = 0,
                modulesTotal = 0,
                modulesOk = 0,
                modulesFailed = 0,
            ),
        )
    }

    override suspend fun scanMigration(): BridgeResult<MigrationReport> =
        BridgeResult.Success(MigrationReport(root = "/data/adb", selfPresent = true, askedBefore = true, detections = emptyList()))

    override suspend fun cleanMigration(): BridgeResult<MigrationCleanResult> =
        BridgeResult.Success(MigrationCleanResult(removed = emptyList(), refused = emptyList(), failed = emptyList()))

    override suspend fun keepMigration(): BridgeResult<Boolean> = BridgeResult.Success(true)

    private var mockSveEnabled = false
    private val mockSveUids = mutableSetOf<Int>()

    override suspend fun sveStatus(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> = mutex.withLock {
        BridgeResult.Success(
            com.phaseroot.manager.data.model.SveStatus(
                enabled = mockSveEnabled,
                installed = mockSveEnabled,
                entryReady = mockSveEnabled,
                viewReady = mockSveEnabled,
                uids = mockSveUids.sorted(),
                runtimeUids = if (mockSveEnabled) mockSveUids.sorted() else emptyList(),
            ),
        )
    }

    override suspend fun sveSetEnabled(enabled: Boolean): BridgeResult<com.phaseroot.manager.data.model.SveStatus> = mutex.withLock {
        mockSveEnabled = enabled
        sveStatus()
    }

    override suspend fun sveSetUid(uid: Int, enabled: Boolean): BridgeResult<com.phaseroot.manager.data.model.SveUidResult> = mutex.withLock {
        if (!mockSveEnabled && enabled) {
            return@withLock BridgeResult.Error("EDISABLED", "请先在「设置」中开启 SVE 总开关")
        }
        if (enabled) mockSveUids.add(uid) else mockSveUids.remove(uid)
        BridgeResult.Success(com.phaseroot.manager.data.model.SveUidResult(uid, enabled, "committed", "confirmed"))
    }

    override suspend fun modStop(id: String): BridgeResult<Boolean> = mutex.withLock {
        ensureLoaded()
        delay(180L)
        val idx = modules.indexOfFirst { it.id == id }
        if (idx < 0) {
            return@withLock BridgeResult.Error("ENOENT", "module $id not found")
        }
        val wasRunning = modules[idx].running
        modules[idx] = modules[idx].copy(running = false, pid = null)
        BridgeResult.Success(wasRunning)
    }

    override suspend fun modLogs(id: String): BridgeResult<ModuleLogsResult> = mutex.withLock {
        ensureLoaded()
        delay(120L)
        val mod = modules.firstOrNull { it.id == id }
            ?: return@withLock BridgeResult.Error("ENOENT", "module $id not found")
        BridgeResult.Success(
            ModuleLogsResult(
                moduleId = id,
                stdout = "[mock] ${mod.id} mode=${mod.mode} running=${mod.running}\n",
                stderr = "",
            )
        )
    }

    override suspend fun revokeAll(): BridgeResult<Unit> = mutex.withLock {
        ensureLoaded()
        delay(220L)
        BridgeResult.Success(Unit)
    }

    fun seedMockApps(): List<PolicyRule> = rules.toList().ifEmpty {
        listOf(
            PolicyRule(10234, "com.example.roottool", true, CapabilityCatalog.PRESET_FULL_ROOT, 1733470000L),
            PolicyRule(10288, "com.example.netdiag", false, 0x1000L, 1733470050L),
        )
    }
}
