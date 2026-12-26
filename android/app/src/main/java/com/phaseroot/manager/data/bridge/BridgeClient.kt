// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.bridge

import com.phaseroot.manager.data.model.BootStageResult
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.CapabilityCatalog
import com.phaseroot.manager.data.model.ExecResult
import com.phaseroot.manager.data.model.KernelStatus
import com.phaseroot.manager.data.model.L0Module
import com.phaseroot.manager.data.model.ModuleLogsResult
import com.phaseroot.manager.data.model.ModuleRunResult
import com.phaseroot.manager.data.model.MigrationCleanResult
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.data.model.PolicyChangeResult
import com.phaseroot.manager.data.model.PolicyRule
import com.phaseroot.manager.data.model.ReconcileResult
import com.phaseroot.manager.data.model.SelfTestResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

interface PhaseRootBridge {
    suspend fun status(): BridgeResult<KernelStatus>
    suspend fun selfTest(): BridgeResult<SelfTestResult>
    suspend fun policyList(): BridgeResult<List<PolicyRule>>
    suspend fun policySet(
        uid: Int,
        packageName: String,
        allowed: Boolean,
        capsMask: Long = CapabilityCatalog.PRESET_FULL_ROOT,
    ): BridgeResult<PolicyChangeResult>

    suspend fun policyRemove(uid: Int, packageName: String): BridgeResult<PolicyChangeResult>

    /**
     * Explicit reconciliation: replays persisted rules back into runtime and revokes stale entries.
     * Separated from read-only [policyList] so refreshing the list never mutates pending runtime state.
     */
    suspend fun reconcilePolicies(): BridgeResult<ReconcileResult>
    suspend fun exec(uid: Int, packageName: String, command: String): BridgeResult<ExecResult>
    suspend fun modList(): BridgeResult<List<L0Module>>
    suspend fun modToggle(id: String, enabled: Boolean): BridgeResult<Boolean>
    suspend fun modRun(id: String): BridgeResult<ModuleRunResult>
    suspend fun modStop(id: String): BridgeResult<Boolean>
    suspend fun modLogs(id: String): BridgeResult<ModuleLogsResult>
    suspend fun revokeAll(): BridgeResult<Unit>

    /**
     * Run a boot stage (`post-fs-data` / `service` / `boot-completed`).
     *
     * PhaseRoot's own boot trigger entry: the entry syscall is `msync(227)`, which is outside bionic's
     * app seccomp denylist (`reboot`/`syslog`/`acct`/`kexec_load`), so the app process can complete
     * the handshake and drive module stages directly without relying on any KernelSU hook directories.
     */
    suspend fun bootStage(stage: String): BridgeResult<BootStageResult>

    /**
     * What a previous root manager left under /data/adb. Read-only: the manager shows the list and
     * asks before anything is removed.
     */
    suspend fun scanMigration(): BridgeResult<MigrationReport> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持迁移扫描")

    /** Removes exactly the trees [scanMigration] reported. Only called after the operator confirmed. */
    suspend fun cleanMigration(): BridgeResult<MigrationCleanResult> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持迁移清理")

    /** Records that the operator chose to keep the previous manager's files, so the question is not repeated. */
    suspend fun keepMigration(): BridgeResult<Boolean> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持迁移记录")

    suspend fun sveStatus(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 SVE 状态查询")

    suspend fun sveSetEnabled(enabled: Boolean): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 SVE 开关")

    suspend fun propStatus(): BridgeResult<com.phaseroot.manager.data.model.BootPropStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持属性状态查询")

    suspend fun propHarden(enable: Boolean): BridgeResult<com.phaseroot.manager.data.model.BootPropStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持属性隐匿")

    suspend fun propApplyPersisted(): BridgeResult<com.phaseroot.manager.data.model.BootPropStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持属性持久化对齐")

    suspend fun listInstalledAppsElevated(userId: Int): BridgeResult<List<com.phaseroot.manager.util.InstalledAppInfo>> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持提权应用列表查询")

    suspend fun stageModuleWebroot(moduleId: String, destDir: java.io.File): BridgeResult<java.io.File> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 WebUI")

    suspend fun execModuleShell(moduleId: String, command: String): BridgeResult<ExecResult> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 WebUI 命令执行")

    suspend fun sveSetUid(uid: Int, enabled: Boolean): BridgeResult<com.phaseroot.manager.data.model.SveUidResult> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 SVE 主体配置")

    suspend fun sveUpdateConfig(
        appopsConfinement: Boolean? = null,
        observationSettings: Boolean? = null,
        decoySu: Boolean? = null,
        kgslIsolation: Boolean? = null,
        pidClockIsolation: Boolean? = null,
        oemBinderGuard: Boolean? = null,
    ): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 SVE 策略配置")

    suspend fun svePruneArtifacts(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 SVE 残留清理")

    suspend fun sveReconcileAll(): BridgeResult<com.phaseroot.manager.data.model.SveStatus> =
        BridgeResult.Error("EUNSUPPORTED", "当前连接不支持 SVE 状态对齐")
}

/**
 * 1:1 implementation of the PhaseRoot local daemon protocol over loopback JSON-Lines TCP
 * with HMAC-SHA256 signing. Guarantees exact byte-for-byte identity between signed `params_raw`
 * and transmitted `"params"`.
 */
class TcpBridgeClient(
    private val tokenStore: TokenStore,
) : PhaseRootBridge {


    override suspend fun status(): BridgeResult<KernelStatus> =
        request("status", "{}") { json ->
            KernelStatus(
                apiVersion = json.optInt("api_version", 1),
                kernelActive = json.optBoolean("kernel_active", false),
                selinuxMode = json.optString("selinux_mode", "Unknown"),
                kernelsuActive = json.optBoolean("kernelsu_active", false),
                entryId = json.optInt("entry_id", 0),
                bootBSha256 = json.optString("boot_sha256", "").ifEmpty { json.optString("boot_b_sha256", "") },
                initBootBSha256 = json.optString("init_boot_sha256", "").ifEmpty { json.optString("init_boot_b_sha256", "") },
                policyCount = json.optInt("policy_count", 0),
                moduleCount = json.optInt("module_count", 0),
            daemonReady = false,
            daemonPid = null,
                slotSuffix = json.optString("slot_suffix", ""),
            )
        }

    override suspend fun selfTest(): BridgeResult<SelfTestResult> =
        request("self_test", "{}") { json ->
            SelfTestResult(
                uidBefore = json.optInt("uid_before", -1),
                ctxBefore = json.optString("ctx_before", ""),
                uidElevated = json.optInt("uid_elevated", -1),
                ctxElevated = json.optString("ctx_elevated", ""),
                capEff = json.optString("cap_eff", ""),
                uidReverted = json.optInt("uid_reverted", -1),
                ctxReverted = json.optString("ctx_reverted", ""),
            )
        }

    override suspend fun policyList(): BridgeResult<List<PolicyRule>> =
        request("policy_list", "{}") { json ->
            val arr = json.optJSONArray("rules")
            buildList {
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        add(parsePolicyRule(arr.getJSONObject(i)))
                    }
                }
            }
        }

    override suspend fun policySet(
        uid: Int,
        packageName: String,
        allowed: Boolean,
        capsMask: Long,
    ): BridgeResult<PolicyChangeResult> {
        val paramsRaw =
            """{"uid":$uid,"package":${jsonQuote(packageName)},"allowed":$allowed,"caps_mask":$capsMask}"""
        return request("policy_set", paramsRaw) { json ->
            val rule = parsePolicyRule(json.getJSONObject("rule"))
            // The bridge channel does not report entry preparation status: present as unconfirmed to avoid falsely showing "active" in UI.
            PolicyChangeResult(
                rule = rule.copy(replayState = if (allowed) "applied" else "revoked"),
                backend = "bridge",
                saved = true,
                runtimeApplied = true,
                entryPrepared = false,
                entryError = "桥接通道未回报入口准备结果",
                ledgerOk = true,
                pendingRevoke = false,
                policyCommitted = true,
                runtimeState = "confirmed",
                pendingSaved = true,
                journalCleared = true,
                message = if (allowed) {
                    "策略已保存并生效；入口程序状态未确认"
                } else {
                    "已保存并撤销"
                },
            )
        }
    }

    override suspend fun policyRemove(uid: Int, packageName: String): BridgeResult<PolicyChangeResult> {
        val paramsRaw = """{"uid":$uid,"package":${jsonQuote(packageName)}}"""
        return request("policy_remove", paramsRaw) { json ->
            val removed = json.optBoolean("removed", true)
            PolicyChangeResult(
                rule = PolicyRule(
                    uid = uid,
                    packageName = packageName,
                    allowed = false,
                    capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
                    updatedAt = 0L,
                    replayState = "revoked",
                ),
                backend = "bridge",
                saved = true,
                runtimeApplied = true,
                entryPrepared = true,
                entryError = null,
                ledgerOk = true,
                pendingRevoke = false,
                policyCommitted = true,
                runtimeState = "confirmed",
                pendingSaved = true,
                journalCleared = true,
                message = if (removed) "已保存并撤销" else "规则不存在",
            )
        }
    }

    override suspend fun reconcilePolicies(): BridgeResult<ReconcileResult> =
        BridgeResult.Error("ENOTSUP", "loopback 桥接不提供对账，请使用直连内核通道")

    override suspend fun exec(
        uid: Int,
        packageName: String,
        command: String,
    ): BridgeResult<ExecResult> {
        val paramsRaw =
            """{"uid":$uid,"package":${jsonQuote(packageName)},"command":${jsonQuote(command)}}"""
        return request("exec", paramsRaw) { json ->
            ExecResult(
                exitCode = json.optInt("exit_code", -1),
                stdout = json.optString("stdout", ""),
                stderr = json.optString("stderr", ""),
            )
        }
    }

    override suspend fun modList(): BridgeResult<List<L0Module>> =
        request("mod_list", "{}") { json ->
            val arr = json.optJSONArray("modules")
            buildList {
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val obj = arr.getJSONObject(i)
                        val caps = obj.optLong("caps", 0L)
                        val sectxRaw = obj.opt("secontext")
                        val sectx = if (sectxRaw is String && sectxRaw.isNotEmpty()) sectxRaw else null
                        val pidNum = if (obj.has("pid") && !obj.isNull("pid")) obj.optInt("pid") else null
                        add(
                            L0Module(
                                id = obj.optString("id", ""),
                                name = obj.optString("name", ""),
                                version = obj.optString("version", ""),
                                author = obj.optString("author", ""),
                                description = obj.optString("description", ""),
                                caps = caps,
                                capsHex = obj.optString("caps_hex", "0x${caps.toString(16)}"),
                                entry = obj.optString("entry", "run.sh"),
                                enabled = obj.optBoolean("enabled", false),
                                mode = obj.optString("mode", "oneshot"),
                                autostart = obj.optBoolean("autostart", true),
                                secontext = sectx,
                                trustedAvc = obj.optBoolean("trusted_avc", false),
                                running = obj.optBoolean("running", false),
                                pid = pidNum,
                                type = obj.optString("type", "l0"),
                                requires = obj.optJSONArray("requires")?.let { req ->
                                    List(req.length()) { req.getString(it) }
                                }.orEmpty(),
                                unsupportedRequirement = obj.opt("unsupported_requirement") as? String,
                            )
                        )
                    }
                }
            }
        }

    override suspend fun modToggle(id: String, enabled: Boolean): BridgeResult<Boolean> {
        val paramsRaw = """{"id":${jsonQuote(id)},"enabled":$enabled}"""
        return request("mod_toggle", paramsRaw) { json ->
            json.optBoolean("enabled", enabled)
        }
    }

    override suspend fun modRun(id: String): BridgeResult<ModuleRunResult> {
        val paramsRaw = """{"id":${jsonQuote(id)}}"""
        return request("mod_run", paramsRaw) { json ->
            ModuleRunResult(
                moduleId = json.optString("module_id", id),
                exitCode = json.optInt("exit_code", -1),
                stdout = json.optString("stdout", ""),
                stderr = json.optString("stderr", ""),
            )
        }
    }

    override suspend fun modStop(id: String): BridgeResult<Boolean> {
        val paramsRaw = """{"id":${jsonQuote(id)}}"""
        return request("mod_stop", paramsRaw) { json ->
            json.optBoolean("stopped", true)
        }
    }

    override suspend fun modLogs(id: String): BridgeResult<ModuleLogsResult> {
        val paramsRaw = """{"id":${jsonQuote(id)}}"""
        return request("mod_logs", paramsRaw) { json ->
            ModuleLogsResult(
                moduleId = json.optString("module_id", id),
                stdout = json.optString("stdout", ""),
                stderr = json.optString("stderr", ""),
            )
        }
    }

    override suspend fun revokeAll(): BridgeResult<Unit> =
        request("revoke_all", "{}") { Unit }

    override suspend fun bootStage(stage: String): BridgeResult<BootStageResult> =
        BridgeResult.Error("ENOTSUP", "loopback daemon 协议不提供 boot_stage，请使用直连内核通道")

    private suspend fun <T> request(
        cmd: String,
        paramsRaw: String,
        parser: (JSONObject) -> T,
    ): BridgeResult<T> = withContext(Dispatchers.IO) {
        val tokenBytes = tokenStore.getTokenBytes()
            ?: return@withContext BridgeResult.Error(
                code = "EACCES",
                message = "尚未配置访问密钥，请点击顶部状态卡片输入密钥",
            )
        val cfg = tokenStore.bridgeConfig.value
        val id = UUID.randomUUID().toString()
        val ts = System.currentTimeMillis() / 1000L

        return@withContext try {
            val rawLine = sendBridgeRequest(
                host = cfg.host,
                port = cfg.port,
                tokenBytes = tokenBytes,
                id = id,
                ts = ts,
                cmd = cmd,
                paramsRaw = paramsRaw,
            )
            val json = JSONObject(rawLine)
            if (json.optBoolean("ok", false)) {
                BridgeResult.Success(parser(json))
            } else {
                val code = json.optString("code", "EIO")
                val err = json.optString("error", "未知内核响应错误")
                BridgeResult.Error(code = code, message = formatBridgeError(code, err))
            }
        } catch (e: Exception) {
            BridgeResult.Error(
                code = "ECONN",
                message = "内核守护进程未响应，请确认设备已启动核心服务或先修补镜像",
            )
        }
    }

    private fun parsePolicyRule(obj: JSONObject): PolicyRule = PolicyRule(
        uid = obj.optInt("uid", 0),
        packageName = obj.optString("package", ""),
        allowed = obj.optBoolean("allowed", false),
        capsMask = obj.optLong("caps_mask", CapabilityCatalog.PRESET_FULL_ROOT),
        updatedAt = obj.optLong("updated_at", 0L),
    )

    companion object {
        private const val CONNECT_TIMEOUT_MS = 3000
        private const val READ_TIMEOUT_MS = 10000

        fun hmacSha256Hex(tokenBytes: ByteArray, message: String): String {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(tokenBytes, "HmacSHA256"))
            return mac.doFinal(message.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
        }

        fun sendBridgeRequest(
            host: String,
            port: Int,
            tokenBytes: ByteArray,
            id: String,
            ts: Long,
            cmd: String,
            paramsRaw: String = "{}",
        ): String {
            val sig = hmacSha256Hex(tokenBytes, "$id:$ts:$cmd:$paramsRaw")
            val line =
                """{"id":${jsonQuote(id)},"ts":$ts,"cmd":${jsonQuote(cmd)},"params":$paramsRaw,"sig":"$sig"}"""
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
                sock.soTimeout = READ_TIMEOUT_MS
                val writer = OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8)
                val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                writer.write(line)
                writer.write("\n")
                writer.flush()
                return reader.readLine() ?: error("empty response")
            }
        }

        fun jsonQuote(value: String): String = JSONObject.quote(value)

        fun formatBridgeError(code: String, rawError: String): String = when (code) {
            "EACCES" -> "访问密钥校验失败，请检查密钥是否填写正确"
            "EPERM" -> "未授权或内核尚未激活（$rawError）"
            "EINVAL" -> "参数格式异常（$rawError）"
            "ENOENT" -> "目标模块不存在，请刷新列表"
            "ENOSYS" -> "核心服务版本不匹配（$rawError）"
            "EIO" -> "执行失败：$rawError"
            else -> "$code: $rawError"
        }
    }
}
