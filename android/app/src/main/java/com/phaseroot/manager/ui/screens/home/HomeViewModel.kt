// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phaseroot.manager.BootStageJobService
import com.phaseroot.manager.data.bridge.KeyDerivation
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.KernelStatus
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.data.model.SelfTestResult
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.util.BootDirectFlasher
import com.phaseroot.manager.util.BootImageMetadata
import com.phaseroot.manager.util.BootPatchEngine
import com.phaseroot.manager.util.BootSlotInfo
import com.phaseroot.manager.util.DirectRootChannel
import com.phaseroot.manager.util.AppUpdateDownloadState
import com.phaseroot.manager.util.AppUpdateInfo
import com.phaseroot.manager.util.AppUpdateManager
import com.phaseroot.manager.util.GitHubUpdateChecker
import com.phaseroot.manager.util.RebootMode
import com.phaseroot.manager.util.UpdateCheckResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

@Immutable
data class DeviceTelemetry(
    val model: String,
    val brand: String,
    val androidVersion: String,
    val kernelVersion: String,
    val abi: String,
    val securityPatch: String,
) {
    companion object {
        fun collectQuick(): DeviceTelemetry = DeviceTelemetry(
            model = Build.MODEL.ifBlank { Build.DEVICE },
            brand = Build.MANUFACTURER.replaceFirstChar { it.uppercase() },
            androidVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            kernelVersion = System.getProperty("os.version") ?: "Unknown",
            abi = Build.SUPPORTED_ABIS.firstOrNull() ?: "arm64-v8a",
            securityPatch = Build.VERSION.SECURITY_PATCH.ifBlank { "—" },
        )

        fun collect(): DeviceTelemetry {
            val kernelRelease = runCatching {
                File("/proc/version").takeIf { it.canRead() }
                    ?.readText()
                    ?.split(" ")
                    ?.getOrNull(2)
            }.getOrNull() ?: System.getProperty("os.version") ?: "Unknown"

            return collectQuick().copy(kernelVersion = kernelRelease)
        }
    }
}

@Immutable
data class HomeUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val status: KernelStatus? = null,
    val enabledModuleCount: Int? = null,
    val errorCode: String? = null,
    val errorMessage: String? = null,
    val isRunningSelfTest: Boolean = false,
    val selfTestResult: SelfTestResult? = null,
    val selfTestError: String? = null,
    val showPartitionHashes: Boolean = false,
    val deviceTelemetry: DeviceTelemetry = DeviceTelemetry.collectQuick(),
    // Setup & Patch Sheet state
    val showSetupSheet: Boolean = false,
    val setupInitialTabIndex: Int = 0,
    val rawKeyInput: String = "",
    val keyValidationError: String? = null,
    val isConnecting: Boolean = false,
    val connectFeedback: String? = null,
    val connectFeedbackOk: Boolean? = null,
    // Boot image patch + keyfile state
    val hasNativePatcher: Boolean = false,
    val patchBootUri: Uri? = null,
    val patchBootMeta: BootImageMetadata? = null,
    val patchKeyFileName: String? = null,
    val patchKeyFileFingerprint: String? = null,
    val patchGeneratedKeyFile: File? = null,
    val isPatching: Boolean = false,
    val patchStep: Int = 0,
    val patchStageTitle: String = "",
    val patchLogs: List<String> = emptyList(),
    val patchCompleted: Boolean = false,
    val patchError: String? = null,
    /** Immutable artifact for this job (file + digest + length): used as a pair on export. */
    val patchArtifact: com.phaseroot.manager.util.PatchArtifact? = null,
    val patchCliCommand: String? = null,
    /** Kernel-side material can already be derived from the current connection: patching works without picking a separate key file. */
    val patchSecretsReady: Boolean = false,
    val snackbarMessage: String? = null,
    /** Set on the first successful connection when an earlier root manager left files behind. */
    val migration: MigrationReport? = null,
    val isCleaningMigration: Boolean = false,
    // Direct boot flash + KernelSU init_boot detection state
    val showDirectFlashSheet: Boolean = false,
    val isProbingBootSlot: Boolean = false,
    val directRootChannelLabel: String? = null,
    val directRootAvailable: Boolean = false,
    val bootSlotInfo: BootSlotInfo? = null,
    val isDirectFlashing: Boolean = false,
    val directFlashDone: Boolean = false,
    val directFlashStep: Int = 0,
    val directFlashTotalSteps: Int = 5,
    val directFlashStageTitle: String = "",
    val directFlashError: String? = null,
    val directFlashVerifiedSha256: String? = null,
    val directFlashFlashedPartition: String? = null,
    val directFlashBackupPath: String? = null,
    val directFlashInitBootRestored: Boolean = false,
    val directFlashInitBootMethod: String? = null,
    val directFlashLogs: List<String> = emptyList(),
    val directFlashRollbackAttempted: Boolean = false,
    val directFlashRollbackSucceeded: Boolean = false,
    val directFlashRollbackSummary: String? = null,
    val directFlashNeedsManualRecovery: Boolean = false,
    val directFlashRecoveryCommands: List<String> = emptyList(),
    val confirmRebootPending: Boolean = false,
    val confirmRestorePending: Boolean = false,
    val restoringStockBoot: Boolean = false,
    // Complete uninstall state
    val openUninstallPanelOnSheet: Boolean = false,
    val isUninstalling: Boolean = false,
    val uninstallDone: Boolean = false,
    val uninstallStep: Int = 0,
    val uninstallTotalSteps: Int = 5,
    val uninstallStageTitle: String = "",
    val uninstallError: String? = null,
    val uninstallVerifiedSha256: String? = null,
    val uninstallRestoredPartition: String? = null,
    val uninstallRestoreSource: String? = null,
    val uninstallCleanupSummary: String? = null,
    val uninstallLogs: List<String> = emptyList(),
    val uninstallCleanForeign: Boolean = true,
    val uninstallCustomStockName: String? = null,
    // Power & reboot sheet state
    val showPowerSheet: Boolean = false,
    val powerSheetPostFlash: Boolean = false,
    val selectedRebootMode: RebootMode = RebootMode.NORMAL,
    val isRebooting: Boolean = false,
    // GitHub release update check
    val appUpdateInfo: AppUpdateInfo? = null,
    val appUpdateDismissed: Boolean = false,
    val appUpdateNotesExpanded: Boolean = false,
    val appUpdateDownload: AppUpdateDownloadState = AppUpdateDownloadState(),
    val showAppUpdateSheet: Boolean = false,
    val githubMirrorEnabled: Boolean = false,
)

class HomeViewModel(
    private val repository: PhaseRootRepository,
    private val patchEngine: BootPatchEngine,
    private val appContext: Context,
    private val appUpdateManager: AppUpdateManager? = null,
    private val directFlasher: BootDirectFlasher = BootDirectFlasher(appContext),
) : ViewModel() {

    private var migrationChecked = false
    private var entryReconciledOnce = false
    private var lastDaemonAutoStartMs = 0L
    private var lastSilentDirectProbeMs = 0L
    @Volatile
    private var activeDirectChannel: DirectRootChannel? = null
    private var uninstallCustomStockFile: File? = null

    private companion object {
        const val DAEMON_AUTO_START_COOLDOWN_MS = 5_000L
        const val DIRECT_PROBE_COOLDOWN_MS = 5_000L
    }

    private val _uiState = MutableStateFlow(
        HomeUiState(
            rawKeyInput = repository.getRawPrivateKey(),
            hasNativePatcher = patchEngine.hasNativePatcher(),
        )
    )
    val uiState: StateFlow<HomeUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            val telemetry = withContext(Dispatchers.IO) { DeviceTelemetry.collect() }
            _uiState.update { it.copy(deviceTelemetry = telemetry) }
        }
        viewModelScope.launch {
            repository.appPreferences.collect { prefs ->
                _uiState.update { it.copy(githubMirrorEnabled = prefs.githubMirrorEnabled) }
            }
        }
        viewModelScope.launch {
            val useMirror = repository.appPreferences.value.githubMirrorEnabled
            val result = withContext(Dispatchers.IO) {
                runCatching { GitHubUpdateChecker.checkLatestRelease(useMirror = useMirror) }.getOrNull()
            }
            if (result is UpdateCheckResult.Success && result.info.hasUpdate) {
                appUpdateManager?.publishUpdateInfo(result.info)
                _uiState.update { it.copy(appUpdateInfo = result.info) }
            }
        }
        viewModelScope.launch {
            appUpdateManager?.latestUpdate?.collect { info ->
                if (info != null) {
                    _uiState.update { it.copy(appUpdateInfo = info) }
                }
            }
        }
        viewModelScope.launch {
            appUpdateManager?.downloadState?.collect { dl ->
                _uiState.update { it.copy(appUpdateDownload = dl) }
            }
        }
        viewModelScope.launch {
            repository.bridgeConfig.collectLatest { config ->
                if (!_uiState.value.isConnecting) {
                    refresh()
                }
            }
        }
        viewModelScope.launch {
            var first = true
            repository.policyChangeVersion.collect {
                if (first) {
                    first = false
                } else if (_uiState.value.status != null && !_uiState.value.isConnecting) {
                    (repository.getStatus() as? BridgeResult.Success)?.let { res ->
                        _uiState.update { it.copy(status = res.data) }
                    }
                }
            }
        }
    }

    fun refresh() {
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isLoading = it.status == null && it.errorMessage == null,
                    isRefreshing = true,
                    errorCode = null,
                    errorMessage = null,
                )
            }
            try {
                when (val res = repository.getStatus()) {
                    is BridgeResult.Success -> {
                        var status = res.data
                        val nowMs = System.currentTimeMillis()
                        if (!status.daemonReady &&
                            nowMs - lastDaemonAutoStartMs >= DAEMON_AUTO_START_COOLDOWN_MS
                        ) {
                            lastDaemonAutoStartMs = nowMs
                            val started = if (repository.hasStoredPassphrase()) {
                                repository.startDaemonFromVault()
                            } else {
                                val savedRaw = repository.getRawPrivateKey().trim()
                                savedRaw.isNotEmpty() && repository.startDaemon(savedRaw) is BridgeResult.Success
                            }
                            if (started) {
                                (repository.getStatus() as? BridgeResult.Success)?.let { status = it.data }
                            }
                        }
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                isRefreshing = false,
                                status = status,
                                errorCode = null,
                                errorMessage = null,
                            )
                        }
                        viewModelScope.launch {
                            val modCount = when (val mods = repository.getModuleList()) {
                                is BridgeResult.Success -> mods.data.count { it.enabled }
                                is BridgeResult.Error -> null
                            }
                            if (modCount != null) {
                                _uiState.update { it.copy(enabledModuleCount = modCount) }
                            }
                        }
                        checkMigrationOnce()
                        if (status.daemonReady && !entryReconciledOnce) {
                            entryReconciledOnce = true
                            viewModelScope.launch {
                                runCatching { repository.reconcilePolicies() }
                                runCatching {
                                    val st = (repository.getBootPropStatus() as? BridgeResult.Success)?.data
                                    if (st != null && st.persisted && !st.hardened) {
                                        repository.propApplyPersisted()
                                    }
                                }
                            }
                        }
                        val now = System.currentTimeMillis()
                        if (!_uiState.value.showSetupSheet &&
                            !_uiState.value.showDirectFlashSheet &&
                            !_uiState.value.isProbingBootSlot &&
                            !_uiState.value.isDirectFlashing &&
                            now - lastSilentDirectProbeMs >= DIRECT_PROBE_COOLDOWN_MS
                        ) {
                            lastSilentDirectProbeMs = now
                            probeDirectFlashState(checkInitBoot = false)
                        }
                    }
                    is BridgeResult.Error -> {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                isRefreshing = false,
                                status = null,
                                enabledModuleCount = null,
                                errorCode = res.code,
                                errorMessage = res.message,
                            )
                        }
                        // Silent probe so KSU/root-migrated devices surface the direct migration path
                        // on Home without requiring the user to enter a passphrase first.
                        val now = System.currentTimeMillis()
                        if (!_uiState.value.showSetupSheet &&
                            !_uiState.value.showDirectFlashSheet &&
                            !_uiState.value.isProbingBootSlot &&
                            !_uiState.value.isDirectFlashing &&
                            now - lastSilentDirectProbeMs >= DIRECT_PROBE_COOLDOWN_MS
                        ) {
                            lastSilentDirectProbeMs = now
                            probeDirectFlashState(checkInitBoot = false)
                        }
                    }
                }
            } finally {
                _uiState.update { it.copy(isLoading = false, isRefreshing = false) }
            }
        }
    }

    /**
     * Asks once per launch, and only after the connection succeeded: before that we cannot read
     * /data/adb, so a scan would only produce an error the user cannot act on.
     */
    private fun checkMigrationOnce() {
        if (migrationChecked) return
        viewModelScope.launch {
            when (val res = repository.scanMigration()) {
                is BridgeResult.Success -> {
                    migrationChecked = true
                    val report = res.data
                    if (!report.askedBefore && report.detections.isNotEmpty()) {
                        _uiState.update { it.copy(migration = report) }
                    }
                }
                is BridgeResult.Error -> Unit
            }
        }
    }

    fun cleanMigration() {
        if (_uiState.value.isCleaningMigration) return
        _uiState.update { it.copy(isCleaningMigration = true) }
        viewModelScope.launch {
            when (val res = repository.cleanMigration()) {
                is BridgeResult.Success -> {
                    val removed = res.data.removed.size
                    val failed = res.data.failed.size
                    val refused = res.data.refused.size
                    if (res.data.isComplete) {
                        _uiState.update {
                            it.copy(
                                isCleaningMigration = false,
                                migration = null,
                                snackbarMessage = "已清理 $removed 项旧管理器残留",
                            )
                        }
                    } else {
                        val refreshed = (repository.scanMigration() as? BridgeResult.Success)?.data
                            ?.takeIf { it.detections.isNotEmpty() }
                            ?: _uiState.value.migration
                        _uiState.update {
                            it.copy(
                                isCleaningMigration = false,
                                migration = refreshed,
                                snackbarMessage = "部分清理：已移除 " + removed + " 项，失败 " + failed + " 项，拒绝 " + refused + " 项，可重试",
                            )
                        }
                    }
                }
                is BridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            isCleaningMigration = false,
                            snackbarMessage = res.message.ifBlank { "清理失败" },
                        )
                    }
                }
            }
        }
    }

    fun keepMigration() {
        _uiState.update { it.copy(migration = null) }
        viewModelScope.launch { repository.keepMigration() }
    }

    fun togglePartitionHashes() {
        _uiState.update { it.copy(showPartitionHashes = !it.showPartitionHashes) }
    }

    fun openSetupSheet(initialTabIndex: Int = 0) {
        val tab = initialTabIndex.coerceIn(0, 1)
        val cur = _uiState.value
        _uiState.update {
            it.copy(
                showSetupSheet = true,
                setupInitialTabIndex = tab,
                connectFeedback = null,
                connectFeedbackOk = null,
                directFlashDone = false,
                directFlashVerifiedSha256 = null,
                directFlashBackupPath = null,
                directFlashLogs = emptyList(),
                confirmRebootPending = false,
                confirmRestorePending = false,
            )
        }
        if (!cur.patchSecretsReady) {
            viewModelScope.launch {
                val ready = withContext(Dispatchers.IO) { repository.kernelSecretsRaw() != null }
                if (ready) _uiState.update { it.copy(patchSecretsReady = true) }
            }
        }
        if (tab == 1 && (cur.bootSlotInfo == null || !cur.bootSlotInfo.initBootChecked)) {
            probeDirectFlashState(checkInitBoot = true, delayMs = 260L)
        }
    }

    /** Probes privileged root channel (`PhaseRootKernel` or external `su`), active boot slot, and KernelSU init_boot. */
    fun probeDirectFlashState(checkInitBoot: Boolean = true, delayMs: Long = 0L) {
        if (_uiState.value.isProbingBootSlot || _uiState.value.isDirectFlashing) return
        viewModelScope.launch {
            if (delayMs > 0L) delay(delayMs)
            if (_uiState.value.isProbingBootSlot || _uiState.value.isDirectFlashing) return@launch
            _uiState.update { it.copy(isProbingBootSlot = true) }
            try {
                val (channel, slotInfo, secretsReady) = withContext(Dispatchers.IO) {
                    val keyHex = repository.getDerivedKey64Hex()
                    val phaseRootActive = _uiState.value.status?.kernelActive == true ||
                        (repository.getStatus() as? BridgeResult.Success)?.data?.kernelActive == true
                    val ch = when {
                        phaseRootActive && keyHex.length == 64 -> DirectRootChannel.PhaseRootKernel(keyHex)
                        else -> directFlasher.detectChannel(null)
                    }
                    val info = ch?.let {
                        directFlasher.querySlotInfo(it, patchEngine, checkInitBoot = checkInitBoot).getOrNull()
                    }
                    val ready = _uiState.value.patchSecretsReady || repository.kernelSecretsRaw() != null
                    Triple(ch, info, ready)
                }
                activeDirectChannel = channel
                _uiState.update {
                    it.copy(
                        isProbingBootSlot = false,
                        directRootAvailable = channel != null,
                        directRootChannelLabel = channel?.label,
                        bootSlotInfo = slotInfo,
                        patchSecretsReady = it.patchSecretsReady || secretsReady,
                    )
                }
            } finally {
                _uiState.update { it.copy(isProbingBootSlot = false) }
            }
        }
    }

    fun openDirectFlashSheet() {
        val cur = _uiState.value
        _uiState.update {
            it.copy(
                showDirectFlashSheet = true,
                showSetupSheet = false,
                showPowerSheet = false,
                openUninstallPanelOnSheet = false,
                directFlashDone = false,
                directFlashError = null,
                directFlashStep = 0,
                directFlashStageTitle = "",
                directFlashVerifiedSha256 = null,
                directFlashBackupPath = null,
                directFlashLogs = emptyList(),
                directFlashRollbackAttempted = false,
                directFlashRollbackSucceeded = false,
                directFlashRollbackSummary = null,
                directFlashNeedsManualRecovery = false,
                directFlashRecoveryCommands = emptyList(),
                confirmRebootPending = false,
                confirmRestorePending = false,
            )
        }
        if (cur.bootSlotInfo == null || !cur.bootSlotInfo.initBootChecked || !cur.patchSecretsReady) {
            probeDirectFlashState(checkInitBoot = true, delayMs = 260L)
        }
    }

    fun dismissDirectFlashSheet() {
        _uiState.update { it.copy(showDirectFlashSheet = false) }
    }

    fun openPowerSheet(postFlash: Boolean = false) {
        _uiState.update {
            it.copy(
                showPowerSheet = true,
                powerSheetPostFlash = postFlash,
                confirmRebootPending = false,
                selectedRebootMode = RebootMode.NORMAL,
            )
        }
        if (activeDirectChannel == null) {
            probeDirectFlashState(checkInitBoot = false, delayMs = 220L)
        }
    }

    fun openPowerSheetFromFlash() {
        _uiState.update {
            it.copy(
                showDirectFlashSheet = false,
                showPowerSheet = true,
                powerSheetPostFlash = true,
                confirmRebootPending = false,
                selectedRebootMode = RebootMode.NORMAL,
            )
        }
        if (activeDirectChannel == null) {
            probeDirectFlashState(checkInitBoot = false, delayMs = 220L)
        }
    }

    fun dismissPowerSheet() {
        _uiState.update { it.copy(showPowerSheet = false, confirmRebootPending = false) }
    }

    fun selectRebootMode(mode: RebootMode) {
        _uiState.update { it.copy(selectedRebootMode = mode, confirmRebootPending = false) }
    }

    fun switchPowerToConnect() {
        _uiState.update {
            it.copy(
                showPowerSheet = false,
                showSetupSheet = true,
                setupInitialTabIndex = 0,
                confirmRebootPending = false,
                connectFeedback = null,
                connectFeedbackOk = null,
            )
        }
    }

    fun switchDirectFlashToConnect() {
        _uiState.update {
            it.copy(
                showDirectFlashSheet = false,
                showSetupSheet = true,
                setupInitialTabIndex = 0,
                connectFeedback = null,
                connectFeedbackOk = null,
            )
        }
    }

    /**
     * Saves the passphrase as the user's private key (deriving kernel secrets) and immediately
     * starts the one-click direct patch & flash in a single step — no separate setup sheet required.
     */
    fun savePassphraseAndStartDirectFlash(rawPassphrase: String) {
        val cleaned = KeyDerivation.normalizePrivateKey(rawPassphrase)
        if (cleaned.isEmpty()) {
            _uiState.update { it.copy(snackbarMessage = "密钥不能为空") }
            return
        }
        if (_uiState.value.isDirectFlashing) return
        viewModelScope.launch {
            val pair = repository.savePrivateKey(cleaned)
            _uiState.update {
                it.copy(
                    rawKeyInput = pair.rawPrivateKey,
                    patchSecretsReady = true,
                )
            }
            // Ensure the channel is ready before launching.
            if (activeDirectChannel == null) {
                probeDirectFlashState(checkInitBoot = true, delayMs = 120L)
                delay(450L)
            }
            startDirectPatchAndFlash()
        }
    }

    /**
     * One-click direct patch & flash:
     * Reads `boot<slot>`, auto-restores KernelSU `init_boot<slot>` if patched, patches with current
     * secrets, flashes `boot<slot>`, verifies readback SHA-256, and restores `init_boot<slot>` if needed.
     */
    fun startDirectPatchAndFlash(sourceBootFile: File? = null) {
        val state = _uiState.value
        if (state.isDirectFlashing) return
        val channel = activeDirectChannel
        if (channel == null) {
            _uiState.update { it.copy(snackbarMessage = "未检测到可用的刷入通道，请先完成连接或授予 Root 权限") }
            return
        }
        val secretsRaw = repository.kernelSecretsRaw()
        if (secretsRaw == null) {
            _uiState.update { it.copy(snackbarMessage = "请先在「密钥连接」中输入密钥并连接") }
            return
        }
        val entryId = (secretsRaw[0].toInt() and 0xFF) or ((secretsRaw[1].toInt() and 0xFF) shl 8)
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isDirectFlashing = true,
                    directFlashDone = false,
                    directFlashStep = 0,
                    directFlashTotalSteps = 5,
                    directFlashStageTitle = "准备中",
                    directFlashError = null,
                    directFlashVerifiedSha256 = null,
                    directFlashBackupPath = null,
                    directFlashInitBootRestored = false,
                    directFlashInitBootMethod = null,
                    directFlashLogs = emptyList(),
                    directFlashRollbackAttempted = false,
                    directFlashRollbackSucceeded = false,
                    directFlashRollbackSummary = null,
                    directFlashNeedsManualRecovery = false,
                    directFlashRecoveryCommands = emptyList(),
                    confirmRebootPending = false,
                    confirmRestorePending = false,
                )
            }
            try {
                directFlasher.runDirectPatchAndFlash(
                    channel = channel,
                    sourceBootFile = sourceBootFile,
                    patchEngine = patchEngine,
                    entryId = entryId,
                    secretsName = state.patchKeyFileName ?: "当前内核密钥",
                    secretsRaw = secretsRaw,
                ).collect { ev ->
                    _uiState.update { cur ->
                        cur.copy(
                            directFlashStep = ev.stepIndex,
                            directFlashTotalSteps = ev.totalSteps.coerceAtLeast(1),
                            directFlashStageTitle = ev.stageTitle,
                            directFlashError = ev.error,
                            directFlashLogs = cur.directFlashLogs + "[${ev.stepIndex}/${ev.totalSteps}] ${ev.stageTitle}: ${ev.logLine}",
                            directFlashVerifiedSha256 = ev.verifiedSha256 ?: cur.directFlashVerifiedSha256,
                            directFlashFlashedPartition = ev.flashedPartition ?: cur.directFlashFlashedPartition,
                            directFlashBackupPath = ev.backupPath ?: cur.directFlashBackupPath,
                            directFlashInitBootRestored = ev.initBootRestored || cur.directFlashInitBootRestored,
                            directFlashInitBootMethod = ev.initBootRestoreMethod ?: cur.directFlashInitBootMethod,
                            directFlashRollbackAttempted = ev.rollbackAttempted || cur.directFlashRollbackAttempted,
                            directFlashRollbackSucceeded = ev.rollbackSucceeded || cur.directFlashRollbackSucceeded,
                            directFlashRollbackSummary = ev.rollbackSummary ?: cur.directFlashRollbackSummary,
                            directFlashNeedsManualRecovery = ev.needsManualRecovery || cur.directFlashNeedsManualRecovery,
                            directFlashRecoveryCommands = if (ev.recoveryCommands.isNotEmpty()) ev.recoveryCommands else cur.directFlashRecoveryCommands,
                            directFlashDone = ev.completed,
                            snackbarMessage = ev.error ?: cur.snackbarMessage,
                        )
                    }
                }
                repository.invalidatePartitionHashCache()
                refresh()
                if (_uiState.value.directFlashDone) {
                    probeDirectFlashState()
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        directFlashError = t.message ?: "直接刷入失败",
                        snackbarMessage = t.message ?: "直接刷入失败",
                        directFlashLogs = it.directFlashLogs + "失败: ${t.message ?: t.javaClass.simpleName}",
                    )
                }
            } finally {
                _uiState.update { it.copy(isDirectFlashing = false) }
            }
        }
    }

    /** Flashes the already-patched `patchArtifact` directly to `boot<slot>` (and restores `init_boot` if KSU-patched). */
    fun startFlashExistingArtifact() {
        val state = _uiState.value
        val artifact = state.patchArtifact ?: return
        if (state.isDirectFlashing) return
        val channel = activeDirectChannel
        if (channel == null) {
            _uiState.update { it.copy(snackbarMessage = "未检测到可用的刷入通道") }
            return
        }
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isDirectFlashing = true,
                    directFlashDone = false,
                    directFlashStep = 0,
                    directFlashTotalSteps = 5,
                    directFlashStageTitle = "准备中",
                    directFlashError = null,
                    directFlashVerifiedSha256 = null,
                    directFlashLogs = emptyList(),
                    confirmRebootPending = false,
                )
            }
            try {
                directFlasher.flashExistingArtifact(channel, artifact, patchEngine).collect { ev ->
                    _uiState.update { cur ->
                        cur.copy(
                            directFlashStep = ev.stepIndex,
                            directFlashTotalSteps = ev.totalSteps.coerceAtLeast(1),
                            directFlashStageTitle = ev.stageTitle,
                            directFlashError = ev.error,
                            directFlashLogs = cur.directFlashLogs + "[${ev.stepIndex}/${ev.totalSteps}] ${ev.stageTitle}: ${ev.logLine}",
                            directFlashVerifiedSha256 = ev.verifiedSha256 ?: cur.directFlashVerifiedSha256,
                            directFlashFlashedPartition = ev.flashedPartition ?: cur.directFlashFlashedPartition,
                            directFlashBackupPath = ev.backupPath ?: cur.directFlashBackupPath,
                            directFlashInitBootRestored = ev.initBootRestored || cur.directFlashInitBootRestored,
                            directFlashInitBootMethod = ev.initBootRestoreMethod ?: cur.directFlashInitBootMethod,
                            directFlashRollbackAttempted = ev.rollbackAttempted || cur.directFlashRollbackAttempted,
                            directFlashRollbackSucceeded = ev.rollbackSucceeded || cur.directFlashRollbackSucceeded,
                            directFlashRollbackSummary = ev.rollbackSummary ?: cur.directFlashRollbackSummary,
                            directFlashNeedsManualRecovery = ev.needsManualRecovery || cur.directFlashNeedsManualRecovery,
                            directFlashRecoveryCommands = if (ev.recoveryCommands.isNotEmpty()) ev.recoveryCommands else cur.directFlashRecoveryCommands,
                            directFlashDone = ev.completed,
                            snackbarMessage = ev.error ?: cur.snackbarMessage,
                        )
                    }
                }
                repository.invalidatePartitionHashCache()
                refresh()
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        directFlashError = t.message ?: "直接刷入失败",
                        snackbarMessage = t.message ?: "直接刷入失败",
                        directFlashLogs = it.directFlashLogs + "失败: ${t.message ?: t.javaClass.simpleName}",
                    )
                }
            } finally {
                _uiState.update { it.copy(isDirectFlashing = false) }
            }
        }
    }

    fun requestRebootDirect() {
        if (_uiState.value.isRebooting) return
        if (!_uiState.value.confirmRebootPending) {
            _uiState.update { it.copy(confirmRebootPending = true, confirmRestorePending = false) }
            return
        }
        val channel = activeDirectChannel ?: return
        val mode = _uiState.value.selectedRebootMode
        viewModelScope.launch {
            _uiState.update { it.copy(isRebooting = true) }
            val res = withContext(Dispatchers.IO) { directFlasher.rebootDevice(channel, mode) }
            _uiState.update {
                it.copy(
                    isRebooting = false,
                    confirmRebootPending = false,
                    snackbarMessage = if (res.isSuccess) null else (res.exceptionOrNull()?.message ?: "重启失败"),
                )
            }
        }
    }

    fun cancelRebootDirect() {
        _uiState.update { it.copy(confirmRebootPending = false) }
    }

    fun requestRestoreStockBoot() {
        val state = _uiState.value
        if (!state.confirmRestorePending) {
            _uiState.update { it.copy(confirmRestorePending = true, confirmRebootPending = false) }
            return
        }
        val channel = activeDirectChannel
        if (channel == null || state.restoringStockBoot) return
        viewModelScope.launch {
            _uiState.update { it.copy(restoringStockBoot = true, confirmRestorePending = false) }
            val res = withContext(Dispatchers.IO) { directFlasher.restoreStockBackup(channel) }
            repository.invalidatePartitionHashCache()
            refresh()
            res.onSuccess { (part, sha) ->
                _uiState.update {
                    it.copy(
                        restoringStockBoot = false,
                        directFlashDone = true,
                        directFlashVerifiedSha256 = sha,
                        directFlashFlashedPartition = part,
                        snackbarMessage = "已还原原厂 $part · SHA-256 ${sha.take(16)}…",
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        restoringStockBoot = false,
                        snackbarMessage = err.message ?: "还原原厂镜像失败",
                    )
                }
            }
        }
    }

    fun cancelRestoreStockBoot() {
        _uiState.update { it.copy(confirmRestorePending = false) }
    }

    /** Opens the DirectFlashSheet with the complete uninstall panel expanded. */
    fun openUninstallSheet() {
        _uiState.update {
            it.copy(
                showDirectFlashSheet = true,
                showSetupSheet = false,
                showPowerSheet = false,
                openUninstallPanelOnSheet = true,
                directFlashDone = false,
                directFlashError = null,
                directFlashStep = 0,
                directFlashStageTitle = "",
                directFlashVerifiedSha256 = null,
                directFlashBackupPath = null,
                directFlashLogs = emptyList(),
                directFlashRollbackAttempted = false,
                directFlashRollbackSucceeded = false,
                directFlashRollbackSummary = null,
                directFlashNeedsManualRecovery = false,
                directFlashRecoveryCommands = emptyList(),
                confirmRebootPending = false,
                confirmRestorePending = false,
                uninstallDone = false,
                uninstallError = null,
                uninstallStep = 0,
                uninstallStageTitle = "",
                uninstallVerifiedSha256 = null,
                uninstallRestoredPartition = null,
                uninstallRestoreSource = null,
                uninstallCleanupSummary = null,
                uninstallLogs = emptyList(),
            )
        }
        if (activeDirectChannel == null || _uiState.value.bootSlotInfo == null) {
            probeDirectFlashState(checkInitBoot = false, delayMs = 150L)
        }
    }

    fun setUninstallCleanForeign(enabled: Boolean) {
        _uiState.update { it.copy(uninstallCleanForeign = enabled) }
    }

    fun pickUninstallStockImage(uri: Uri) {
        viewModelScope.launch {
            val copied = withContext(Dispatchers.IO) {
                runCatching {
                    val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { "stock_boot.img" } ?: "stock_boot.img"
                    val dir = File(appContext.cacheDir, "phaseroot-direct-flash").apply { mkdirs() }
                    val dst = File(dir, "user_stock_boot.img")
                    if (dst.exists()) dst.delete()
                    appContext.contentResolver.openInputStream(uri)?.use { input ->
                        dst.outputStream().use { out -> input.copyTo(out) }
                    } ?: error("无法读取所选原厂镜像")
                    if (dst.length() <= 4096L) error("所选镜像过小，不是有效的 Android boot 镜像")
                    dst to name
                }
            }
            copied.onSuccess { (file, name) ->
                uninstallCustomStockFile = file
                _uiState.update {
                    it.copy(
                        uninstallCustomStockName = name,
                        uninstallError = null,
                        snackbarMessage = "已选择原厂镜像：$name",
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(snackbarMessage = err.localizedMessage ?: "读取原厂镜像失败")
                }
            }
        }
    }

    fun clearUninstallCustomStockImage() {
        uninstallCustomStockFile = null
        _uiState.update { it.copy(uninstallCustomStockName = null) }
    }

    /** Runs the complete uninstall pipeline: restore stock boot, repair keystore, wipe state, and clean local secrets. */
    fun startCompleteUninstall() {
        val state = _uiState.value
        if (state.isUninstalling || state.isDirectFlashing) return
        val channel = activeDirectChannel
        if (channel == null) {
            _uiState.update { it.copy(uninstallError = "未检测到可用的 Root 通道，无法还原原厂 boot", snackbarMessage = "未检测到可用的 Root 通道") }
            return
        }
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isUninstalling = true,
                    uninstallDone = false,
                    uninstallStep = 0,
                    uninstallTotalSteps = 5,
                    uninstallStageTitle = "准备彻底卸载",
                    uninstallError = null,
                    uninstallVerifiedSha256 = null,
                    uninstallRestoredPartition = null,
                    uninstallRestoreSource = null,
                    uninstallCleanupSummary = null,
                    uninstallLogs = emptyList(),
                    confirmRebootPending = false,
                    confirmRestorePending = false,
                )
            }
            try {
                directFlasher.runCompleteUninstall(
                    channel = channel,
                    patchEngine = patchEngine,
                    customStockFile = uninstallCustomStockFile,
                    cleanForeign = state.uninstallCleanForeign,
                    onCleanLocalState = {
                        // Preserve activeDirectChannel in memory so the user can still reboot immediately using the running kernel.
                        runCatching { BootStageJobService.cancelAll(appContext) }
                        runCatching { repository.clearStoredPassphrase() }
                        runCatching { repository.clearPrivateKey() }
                        runCatching {
                            val dirs = listOf("pass.tmp", "pass.config.tmp", "pass.seal.tmp", "pass.sealed")
                            dirs.forEach { name -> File(appContext.noBackupFilesDir, name).takeIf { it.exists() }?.delete() }
                        }
                    },
                ).collect { ev ->
                    _uiState.update { cur ->
                        cur.copy(
                            uninstallStep = ev.stepIndex,
                            uninstallTotalSteps = ev.totalSteps.coerceAtLeast(1),
                            uninstallStageTitle = ev.stageTitle,
                            uninstallError = ev.error,
                            uninstallLogs = cur.uninstallLogs + "[${ev.stepIndex}/${ev.totalSteps}] ${ev.stageTitle}: ${ev.logLine}",
                            uninstallVerifiedSha256 = ev.verifiedSha256 ?: cur.uninstallVerifiedSha256,
                            uninstallRestoredPartition = ev.restoredPartition ?: cur.uninstallRestoredPartition,
                            uninstallRestoreSource = ev.restoreSource ?: cur.uninstallRestoreSource,
                            uninstallCleanupSummary = ev.cleanupSummary ?: cur.uninstallCleanupSummary,
                            uninstallDone = ev.completed,
                            snackbarMessage = ev.error ?: cur.snackbarMessage,
                        )
                    }
                }
                repository.invalidatePartitionHashCache()
                if (_uiState.value.uninstallDone) {
                    _uiState.update {
                        it.copy(
                            rawKeyInput = "",
                            patchSecretsReady = false,
                            patchKeyFileName = null,
                            bootSlotInfo = _uiState.value.bootSlotInfo?.copy(
                                isPatched = false,
                                hasStockBackup = false,
                                backupPath = "",
                                backupSha256 = "",
                                bootInspectState = com.phaseroot.manager.util.BootInspectState.UNPATCHED,
                            ),
                            snackbarMessage = "原厂 boot 已恢复并通过校验，请立即重启设备",
                        )
                    }
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(
                        uninstallError = t.message ?: "彻底卸载失败",
                        uninstallLogs = it.uninstallLogs + "失败: ${t.message ?: t.javaClass.simpleName}",
                        snackbarMessage = t.message ?: "彻底卸载失败",
                    )
                }
            } finally {
                _uiState.update { it.copy(isUninstalling = false) }
            }
        }
    }

    fun dismissSetupSheet() {
        _uiState.update { it.copy(showSetupSheet = false) }
    }

    fun updateRawKey(value: String) {
        _uiState.update {
            it.copy(
                rawKeyInput = value,
                keyValidationError = null,
            )
        }
    }

    fun connectWithPrivateKey() {
        val state = _uiState.value
        val raw = KeyDerivation.normalizePrivateKey(state.rawKeyInput)
        if (raw.isEmpty()) {
            _uiState.update {
                it.copy(keyValidationError = "请输入创建凭据文件时使用的密钥")
            }
            return
        }
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isConnecting = true,
                    keyValidationError = null,
                    connectFeedback = null,
                    connectFeedbackOk = null,
                )
            }
            if (raw.isNotEmpty()) {
                repository.savePrivateKey(raw)
            }
            when (val res = repository.getStatus()) {
                is BridgeResult.Success -> {
                    // The daemon signs root grants: start it while the passphrase is available.
                    var status = res.data
                    var daemonNote = ""
                    var entryWarning: String? = null
                    if (!status.daemonReady && raw.isNotEmpty()) {
                        val started = repository.startDaemon(raw)
                        if (started is BridgeResult.Success) {
                            (repository.getStatus() as? BridgeResult.Success)?.let { status = it.data }
                            daemonNote = " · 授权服务已启动（密钥已封装，重启免输入）"
                        } else if (started is BridgeResult.Error) {
                            daemonNote = " · 授权服务启动失败：${started.message}"
                        }
                    } else if (!status.daemonReady && repository.hasStoredPassphrase()) {
                        // When no passphrase was entered, try starting from the Keystore-wrapped passphrase (post-reboot case).
                        if (repository.startDaemonFromVault()) {
                            (repository.getStatus() as? BridgeResult.Success)?.let { status = it.data }
                            daemonNote = " · 授权服务已通过已保存密钥启动"
                        } else {
                            daemonNote = " · 已保存密钥无法解封，请重新输入"
                        }
                    }
                    if (status.daemonReady) {
                        entryReconciledOnce = true
                        val reconcile = repository.reconcilePolicies()
                        if (reconcile is BridgeResult.Success && !reconcile.data.entryPrepared) {
                            entryWarning = reconcile.data.entryError ?: "入口程序未就绪"
                            daemonNote += " · 入口准备提示：$entryWarning"
                        }
                    }
                    _uiState.update {
                        it.copy(
                            isConnecting = false,
                            status = status,
                            errorCode = null,
                            errorMessage = null,
                            connectFeedbackOk = true,
                            connectFeedback = "已通过密钥连接 · SELinux ${status.selinuxMode}" + daemonNote,
                        )
                    }
                }
                is BridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            isConnecting = false,
                            connectFeedbackOk = false,
                            connectFeedback = res.message,
                        )
                    }
                }
            }
        }
    }

    /**
     * Creates a 64-hex keyfile from (userPrivateKey + built-in APP_PUBLIC_KEY),
     * saves the private key to Keystore, writes `phaseroot_key.bin`, and binds it
     * directly to the active boot.img patch job.
     */
    fun createKeyFileForPatch(rawPrivateKey: String) {
        val cleaned = KeyDerivation.normalizePrivateKey(rawPrivateKey)
        if (cleaned.isEmpty()) return
        viewModelScope.launch {
            val pair = repository.savePrivateKey(cleaned)
            val keyFile = withContext(Dispatchers.IO) {
                val dir = File(appContext.cacheDir, "phaseroot-keys")
                KeyDerivation.writeKeyFile(dir, pair)
            }
            _uiState.update { state ->
                val cmd = state.patchBootMeta?.let {
                    patchEngine.buildCliCommand(it, keyFile.name, derivedEntryId())
                }
                state.copy(
                    rawKeyInput = pair.rawPrivateKey,
                    patchKeyFileName = keyFile.name,
                    patchKeyFileFingerprint = null,
                    patchGeneratedKeyFile = keyFile,
                    patchCliCommand = cmd,
                    snackbarMessage = "已生成 64 位密钥文件 (${keyFile.name}) 并自动关联修补",
                )
            }
        }
    }

    fun pickBootImage(uri: Uri) {
        viewModelScope.launch {
            runCatching { patchEngine.inspectBootImage(uri) }
                .onSuccess { meta ->
                    _uiState.update {
                        it.copy(
                            patchBootUri = uri,
                            patchBootMeta = meta,
                            patchLogs = emptyList(),
                            patchStep = 0,
                            patchCompleted = false,
                            patchError = null,
                            patchArtifact = null,
                            patchCliCommand = patchEngine.buildCliCommand(meta, it.patchKeyFileName, derivedEntryId()),
                            patchSecretsReady = repository.kernelSecretsRaw() != null,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(snackbarMessage = err.localizedMessage ?: "读取镜像失败")
                    }
                }
        }
    }

    fun pickExistingKeyFile(uri: Uri) {
        viewModelScope.launch {
            runCatching { patchEngine.inspectSecretsFile(uri) }
                .onSuccess { (name, fp) ->
                    _uiState.update { state ->
                        val cmd = state.patchBootMeta?.let {
                            patchEngine.buildCliCommand(it, name, derivedEntryId())
                        }
                        state.copy(
                            patchKeyFileName = name,
                            patchKeyFileFingerprint = fp,
                            patchGeneratedKeyFile = null,
                            patchCliCommand = cmd,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(snackbarMessage = err.localizedMessage ?: "读取密钥文件失败")
                    }
                }
        }
    }

    /** Entry selection is derived from device material; the UI no longer hardcodes an entry ID. */
    private fun derivedEntryId(): Int = repository.kernelSecretsRaw()?.let {
        (it[0].toInt() and 0xFF) or ((it[1].toInt() and 0xFF) shl 8)
    } ?: 3

    fun startOneClickPatch() {
        val state = _uiState.value
        val uri = state.patchBootUri ?: return
        val meta = state.patchBootMeta ?: return
        if (state.isPatching) return

        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isPatching = true,
                    patchStep = 0,
                    patchStageTitle = "准备修补…",
                    patchLogs = emptyList(),
                    patchCompleted = false,
                    patchError = null,
                    patchArtifact = null,
                )
            }
            val secretsRaw = repository.kernelSecretsRaw()
            try {
                patchEngine.runOneClickPatch(
                    bootUri = uri,
                    metadata = meta,
                    entryId = derivedEntryId(),
                    secretsName = state.patchKeyFileName,
                    secretsRaw = secretsRaw,
                ).collect { event ->
                _uiState.update { cur ->
                    cur.copy(
                        patchStep = event.stepIndex,
                        patchStageTitle = event.stageTitle,
                        patchLogs = cur.patchLogs + event.logLine,
                        isPatching = !event.completed && event.error == null,
                        patchCompleted = event.completed,
                        patchError = event.error,
                        patchArtifact = event.artifact ?: cur.patchArtifact,
                        patchCliCommand = patchEngine.buildCliCommand(meta, cur.patchKeyFileName, derivedEntryId()),
                    )
                }
                }
            } catch (t: Throwable) {
                _uiState.update {
                    it.copy(patchError = t.message ?: "修补失败", patchCompleted = false)
                }
            } finally {
                // 无论成功、失败还是协程被取消，界面都不能永久停在「修补中」。
                _uiState.update { it.copy(isPatching = false) }
            }
        }
    }

    fun exportPatchedImage(targetUri: Uri) {
        val artifact = _uiState.value.patchArtifact ?: return
        viewModelScope.launch {
            runCatching { patchEngine.exportPatchedFile(artifact, targetUri) }
                .onSuccess {
                    _uiState.update { it.copy(snackbarMessage = "已导出修补镜像") }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(snackbarMessage = err.localizedMessage ?: "导出失败")
                    }
                }
        }
    }

    fun exportImageInspection(targetUri: Uri, metadata: BootImageMetadata) {
        viewModelScope.launch {
            runCatching { patchEngine.exportInspection(metadata, targetUri) }
                .onSuccess { _uiState.update { it.copy(snackbarMessage = "已导出镜像检查报告") } }
                .onFailure { err ->
                    _uiState.update { it.copy(snackbarMessage = err.localizedMessage ?: "导出检查报告失败") }
                }
        }
    }

    fun exportGeneratedKeyFile(targetUri: Uri) {
        val file = _uiState.value.patchGeneratedKeyFile ?: return
        viewModelScope.launch {
            runCatching { patchEngine.exportGeneratedKeyFile(file, targetUri) }
                .onSuccess {
                    _uiState.update { it.copy(snackbarMessage = "已导出 64 位密钥文件") }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(snackbarMessage = err.localizedMessage ?: "导出密钥文件失败")
                    }
                }
        }
    }

    fun runSelfTest() {
        if (_uiState.value.isRunningSelfTest) return
        viewModelScope.launch {
            _uiState.update { it.copy(isRunningSelfTest = true, selfTestError = null) }
            when (val res = repository.runSelfTest()) {
                is BridgeResult.Success -> {
                    _uiState.update {
                        it.copy(
                            isRunningSelfTest = false,
                            selfTestResult = res.data,
                            selfTestError = null,
                        )
                    }
                }
                is BridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            isRunningSelfTest = false,
                            selfTestError = res.message,
                        )
                    }
                }
            }
        }
    }

    fun dismissAppUpdateBanner() {
        _uiState.update { it.copy(appUpdateDismissed = true) }
    }

    fun toggleAppUpdateNotes() {
        _uiState.update { it.copy(appUpdateNotesExpanded = !it.appUpdateNotesExpanded) }
    }

    fun startAppHotUpdate() {
        val info = _uiState.value.appUpdateInfo ?: return
        val useMirror = repository.appPreferences.value.githubMirrorEnabled
        appUpdateManager?.downloadAndInstall(info, useMirror = useMirror)
    }

    fun installDownloadedAppUpdate() {
        appUpdateManager?.installCachedApk()
    }

    fun cancelAppUpdateDownload() {
        appUpdateManager?.cancelDownload()
    }

    fun clearAppUpdateError() {
        appUpdateManager?.clearError()
    }

    fun setGithubMirrorEnabled(enabled: Boolean) {
        repository.setGithubMirrorEnabled(enabled)
    }

    fun clearSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }
}
