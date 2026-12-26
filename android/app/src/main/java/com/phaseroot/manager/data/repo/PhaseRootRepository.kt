// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.data.repo

import com.phaseroot.manager.data.bridge.DerivedKeyPair
import com.phaseroot.manager.data.bridge.DirectKernelBridgeClient
import com.phaseroot.manager.data.bridge.PhaseRootBridge
import com.phaseroot.manager.data.bridge.TokenStore
import com.phaseroot.manager.data.model.AppPreferences
import com.phaseroot.manager.data.model.BootStageResult
import com.phaseroot.manager.data.model.BridgeConfig
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.CapabilityCatalog
import com.phaseroot.manager.data.model.ExecResult
import com.phaseroot.manager.data.model.KernelStatus
import com.phaseroot.manager.data.model.L0Module
import com.phaseroot.manager.data.model.ModuleLogsResult
import com.phaseroot.manager.data.model.ModuleRunResult
import com.phaseroot.manager.data.model.PolicyChangeResult
import com.phaseroot.manager.data.model.PolicyRule
import com.phaseroot.manager.data.model.ReconcileResult
import com.phaseroot.manager.data.model.SelfTestResult
import com.phaseroot.manager.data.model.SveStatus
import com.phaseroot.manager.data.model.SveUidResult
import com.phaseroot.manager.data.model.ThemeMode
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

data class PackageChangeEvent(
    val action: String,
    val packageName: String,
    val uid: Int,
    val isRemoved: Boolean,
    val settled: Boolean = false,
    val timestampMs: Long = System.currentTimeMillis(),
)

/**
 * Single source of truth delegating to the live local daemon client.
 */
class PhaseRootRepository(
    private val tokenStore: TokenStore,
    private val directClient: DirectKernelBridgeClient,
) {
    val bridgeConfig: StateFlow<BridgeConfig> = tokenStore.bridgeConfig
    val appPreferences: StateFlow<AppPreferences> = tokenStore.appPreferences
    private val _sveStatus = MutableStateFlow(SveStatus())
    val sveStatus: StateFlow<SveStatus> = _sveStatus.asStateFlow()
    private val _packageChanges = MutableSharedFlow<PackageChangeEvent>(extraBufferCapacity = 32)
    val packageChanges: SharedFlow<PackageChangeEvent> = _packageChanges.asSharedFlow()
    private val _policyChangeVersion = MutableStateFlow(0L)
    val policyChangeVersion: StateFlow<Long> = _policyChangeVersion.asStateFlow()

    fun notifyPackageChanged(event: PackageChangeEvent) {
        _packageChanges.tryEmit(event)
    }

    private fun activeBridge(): PhaseRootBridge = directClient

    fun getRawPrivateKey(): String = tokenStore.getRawPrivateKey()

    /** Kernel-side material for image patching; returns null if no private key is configured or derivation fails. */
    fun kernelSecretsRaw(): ByteArray? = runCatching { directClient.kernelSecretsRaw() }.getOrNull()

    fun getDerivedKey64Hex(): String = tokenStore.getDerivedKey64Hex()

    fun clearPrivateKey() = tokenStore.clearPrivateKey()

    suspend fun savePrivateKey(rawPrivateKey: String): DerivedKeyPair =
        withContext(Dispatchers.Default) {
            tokenStore.savePrivateKey(rawPrivateKey)
        }

    fun invalidatePartitionHashCache() = directClient.invalidatePartitionHashCache()

    fun setThemeMode(mode: ThemeMode) = tokenStore.setThemeMode(mode)

    fun setReducedMotion(enabled: Boolean) = tokenStore.setReducedMotion(enabled)

    fun setGithubMirrorEnabled(enabled: Boolean) = tokenStore.setGithubMirrorEnabled(enabled)

    suspend fun getStatus(): BridgeResult<KernelStatus> = activeBridge().status()

    /** Start the authorization daemon (passphrase is only used to derive the key and discarded immediately). */
    suspend fun startDaemonFromVault(): Boolean =
        (activeBridge() as? DirectKernelBridgeClient)?.startDaemonFromVault() ?: false

    fun hasStoredPassphrase(): Boolean =
        (activeBridge() as? DirectKernelBridgeClient)?.hasStoredPassphrase() ?: false

    fun clearStoredPassphrase(): Boolean =
        (activeBridge() as? DirectKernelBridgeClient)?.clearStoredPassphrase() ?: false

    suspend fun startDaemon(passphrase: String): BridgeResult<Boolean> =
        (activeBridge() as? DirectKernelBridgeClient)?.startDaemon(passphrase)
            ?: BridgeResult.Error("ENOTSUP", "当前后端不支持启动授权服务")

    suspend fun runSelfTest(): BridgeResult<SelfTestResult> = activeBridge().selfTest()

    suspend fun getPolicyList(): BridgeResult<List<PolicyRule>> = activeBridge().policyList()

    suspend fun setPolicy(
        uid: Int,
        packageName: String,
        allowed: Boolean,
        capsMask: Long = CapabilityCatalog.PRESET_FULL_ROOT,
    ): BridgeResult<PolicyChangeResult> = activeBridge().policySet(uid, packageName, allowed, capsMask).also { res ->
        if (res is BridgeResult.Success) _policyChangeVersion.value += 1L
    }

    suspend fun removePolicy(uid: Int, packageName: String): BridgeResult<PolicyChangeResult> =
        activeBridge().policyRemove(uid, packageName).also { res ->
            if (res is BridgeResult.Success) _policyChangeVersion.value += 1L
        }

    /** Explicit reconciliation (replay + revoke stale entries); kept separate from read-only listing. */
    suspend fun reconcilePolicies(): BridgeResult<ReconcileResult> = activeBridge().reconcilePolicies().also { res ->
        if (res is BridgeResult.Success) _policyChangeVersion.value += 1L
    }

    /** Read-only migration scan: what a previous root manager left under /data/adb. */
    suspend fun scanMigration() = activeBridge().scanMigration()

    /** Deletes exactly what the scan reported. Only called after the operator confirmed. */
    suspend fun cleanMigration() = activeBridge().cleanMigration()

    /** Records the operator's choice to keep the previous manager's files. */
    suspend fun keepMigration() = activeBridge().keepMigration()

    suspend fun getSveStatus(): BridgeResult<SveStatus> = activeBridge().sveStatus().also { res ->
        if (res is BridgeResult.Success) _sveStatus.value = res.data
    }

    suspend fun setSveEnabled(enabled: Boolean): BridgeResult<SveStatus> = activeBridge().sveSetEnabled(enabled).also { res ->
        if (res is BridgeResult.Success) _sveStatus.value = res.data
    }

    suspend fun setSveUid(uid: Int, enabled: Boolean): BridgeResult<SveUidResult> = activeBridge().sveSetUid(uid, enabled).also { res ->
        if (res is BridgeResult.Success) {
            val cur = _sveStatus.value
            val nextUids = if (res.data.view) (cur.uids + res.data.uid).distinct().sorted() else cur.uids.filter { it != res.data.uid }
            val nextRuntime = when {
                res.data.runtime != "confirmed" -> cur.runtimeUids
                res.data.view -> (cur.runtimeUids + res.data.uid).distinct().sorted()
                else -> cur.runtimeUids.filter { it != res.data.uid }
            }
            _sveStatus.value = cur.copy(uids = nextUids, runtimeUids = nextRuntime)
        }
    }

    suspend fun updateSveConfig(
        appopsConfinement: Boolean? = null,
        observationSettings: Boolean? = null,
        decoySu: Boolean? = null,
        kgslIsolation: Boolean? = null,
        pidClockIsolation: Boolean? = null,
        oemBinderGuard: Boolean? = null,
    ): BridgeResult<SveStatus> = activeBridge().sveUpdateConfig(
        appopsConfinement = appopsConfinement,
        observationSettings = observationSettings,
        decoySu = decoySu,
        kgslIsolation = kgslIsolation,
        pidClockIsolation = pidClockIsolation,
        oemBinderGuard = oemBinderGuard,
    ).also { res ->
        if (res is BridgeResult.Success) _sveStatus.value = res.data
    }

    suspend fun pruneSveArtifacts(): BridgeResult<SveStatus> = activeBridge().svePruneArtifacts().also { res ->
        if (res is BridgeResult.Success) _sveStatus.value = res.data
    }

    suspend fun reconcileSveAll(): BridgeResult<SveStatus> = activeBridge().sveReconcileAll().also { res ->
        if (res is BridgeResult.Success) _sveStatus.value = res.data
    }

    suspend fun getBootPropStatus() = activeBridge().propStatus()

    suspend fun setBootPropHardened(enable: Boolean) = activeBridge().propHarden(enable)

    suspend fun propApplyPersisted() = activeBridge().propApplyPersisted()

    suspend fun listInstalledAppsElevated(userId: Int) = activeBridge().listInstalledAppsElevated(userId)

    suspend fun stageModuleWebroot(moduleId: String, destDir: File) =
        activeBridge().stageModuleWebroot(moduleId, destDir)

    suspend fun execModuleShell(moduleId: String, command: String) =
        activeBridge().execModuleShell(moduleId, command)

    suspend fun execAsApp(
        uid: Int,
        packageName: String,
        command: String,
    ): BridgeResult<ExecResult> = activeBridge().exec(uid, packageName, command)

    suspend fun getModuleList(): BridgeResult<List<L0Module>> = activeBridge().modList()

    suspend fun installModule(source: File): BridgeResult<String> = directClient.installModule(source)

    suspend fun removeModule(id: String): BridgeResult<Unit> = directClient.removeModule(id)

    suspend fun toggleModule(id: String, enabled: Boolean): BridgeResult<Boolean> =
        activeBridge().modToggle(id, enabled)

    suspend fun runModule(id: String): BridgeResult<ModuleRunResult> = activeBridge().modRun(id)

    suspend fun stopModule(id: String): BridgeResult<Boolean> = activeBridge().modStop(id)

    suspend fun getModuleLogs(id: String): BridgeResult<ModuleLogsResult> = activeBridge().modLogs(id)

    suspend fun revokeAllSessions(): BridgeResult<Unit> = activeBridge().revokeAll()

    suspend fun runBootStage(stage: String): BridgeResult<BootStageResult> = activeBridge().bootStage(stage)
}
