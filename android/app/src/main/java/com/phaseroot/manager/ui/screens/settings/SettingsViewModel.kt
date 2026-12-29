// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import android.content.Context
import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phaseroot.manager.BootStageJobService
import com.phaseroot.manager.data.bridge.KeyDerivation
import com.phaseroot.manager.data.model.AppPreferences
import com.phaseroot.manager.data.model.BootPropStatus
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.data.model.SveStatus
import com.phaseroot.manager.data.model.ThemeMode
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.util.AppUpdateDownloadState
import com.phaseroot.manager.util.AppUpdateInfo
import com.phaseroot.manager.util.AppUpdateManager
import com.phaseroot.manager.util.BootDirectFlasher
import com.phaseroot.manager.util.BootPatchEngine
import com.phaseroot.manager.util.DirectRootChannel
import com.phaseroot.manager.util.GitHubUpdateChecker
import com.phaseroot.manager.util.RebootMode
import com.phaseroot.manager.util.UpdateCheckResult
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

@Immutable
data class SettingsUiState(
    val appPreferences: AppPreferences = AppPreferences(),
    val sveStatus: SveStatus = SveStatus(),
    val isSveBusy: Boolean = false,
    val bootPropStatus: BootPropStatus = BootPropStatus(),
    val isPropBusy: Boolean = false,
    val isCheckingUpdate: Boolean = false,
    val updateCheckResult: AppUpdateInfo? = null,
    val updateDownload: AppUpdateDownloadState = AppUpdateDownloadState(),
    val showUpdateSheet: Boolean = false,
    val updateCheckStatusText: String? = null,
    val snackbarMessage: String? = null,
    val showRestoreSheet: Boolean = false,
    val restoreKeyInput: String = "",
    val hasStoredKey: Boolean = false,
    val isRestoreBusy: Boolean = false,
    val restoreAction: String = "",
    val restoreStep: Int = 0,
    val restoreTotalSteps: Int = 3,
    val restoreStage: String = "",
    val restoreError: String? = null,
    val restoreDone: Boolean = false,
    val restoreVerifiedSha: String? = null,
    val restorePartition: String? = null,
    val migrationReport: MigrationReport? = null,
    val isScanningMigration: Boolean = false,
    val isCleaningMigration: Boolean = false,
)

class SettingsViewModel(
    private val repository: PhaseRootRepository,
    private val appUpdateManager: AppUpdateManager? = null,
    private val bootPatchEngine: BootPatchEngine? = null,
    private val appContext: Context? = null,
) : ViewModel() {

    private val directFlasher: BootDirectFlasher? = appContext?.let { BootDirectFlasher(it) }
    private var lastRestoreChannel: DirectRootChannel? = null

    private val _uiState = MutableStateFlow(
        SettingsUiState(
            appPreferences = repository.appPreferences.value,
        )
    )
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            repository.appPreferences.collect { prefs ->
                _uiState.update { it.copy(appPreferences = prefs) }
            }
        }
        viewModelScope.launch {
            repository.bridgeConfig.collectLatest {
                coroutineScope {
                    launch { repository.getSveStatus() }
                    launch {
                        when (val res = repository.getBootPropStatus()) {
                            is BridgeResult.Success -> {
                                val st = res.data
                                if (st.persisted && !st.hardened) {
                                    when (val applied = repository.propApplyPersisted()) {
                                        is BridgeResult.Success -> _uiState.update { it.copy(bootPropStatus = applied.data) }
                                        is BridgeResult.Error -> _uiState.update { it.copy(bootPropStatus = st) }
                                    }
                                } else {
                                    _uiState.update { it.copy(bootPropStatus = st) }
                                }
                            }
                            is BridgeResult.Error -> Unit
                        }
                    }
                }
            }
        }
        viewModelScope.launch {
            repository.sveStatus.collect { status ->
                _uiState.update { it.copy(sveStatus = status) }
            }
        }
        viewModelScope.launch {
            appUpdateManager?.latestUpdate?.collect { info ->
                if (info != null && _uiState.value.updateCheckResult == null) {
                    _uiState.update {
                        it.copy(
                            updateCheckResult = info,
                            updateCheckStatusText = "发现新版本 ${info.tagName}",
                        )
                    }
                }
            }
        }
        viewModelScope.launch {
            appUpdateManager?.downloadState?.collect { dl ->
                _uiState.update { it.copy(updateDownload = dl) }
            }
        }
    }

    fun refreshSveStatus() {
        viewModelScope.launch {
            repository.getSveStatus()
        }
    }

    fun refreshBootPropStatus() {
        viewModelScope.launch {
            when (val res = repository.getBootPropStatus()) {
                is BridgeResult.Success -> {
                    val st = res.data
                    if (st.persisted && !st.hardened) {
                        reapplyBootProps()
                    } else {
                        _uiState.update { it.copy(bootPropStatus = st) }
                    }
                }
                is BridgeResult.Error -> Unit
            }
        }
    }

    fun reapplyBootProps() {
        if (_uiState.value.isPropBusy) return
        _uiState.update { it.copy(isPropBusy = true) }
        viewModelScope.launch {
            when (val res = repository.propApplyPersisted()) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isPropBusy = false,
                        bootPropStatus = res.data,
                        snackbarMessage = if (res.data.hardened) {
                            "Bootloader 属性隐藏已对齐"
                        } else {
                            "部分 Bootloader 属性尚未生效，请查看日志排查"
                        },
                    )
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(isPropBusy = false, snackbarMessage = res.message)
                }
            }
        }
    }

    fun setBootPropHardened(enable: Boolean) {
        if (_uiState.value.isPropBusy) return
        _uiState.update { it.copy(isPropBusy = true) }
        viewModelScope.launch {
            when (val res = repository.setBootPropHardened(enable)) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isPropBusy = false,
                        bootPropStatus = res.data,
                        snackbarMessage = when {
                            !enable -> "已关闭 Bootloader 属性隐藏持久化（重启后恢复）"
                            res.data.hardened -> "Bootloader 属性隐藏已生效"
                            else -> "部分 Bootloader 属性尚未生效，请查看日志排查"
                        },
                    )
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(isPropBusy = false, snackbarMessage = res.message)
                }
            }
        }
    }

    fun setSveEnabled(enabled: Boolean) {
        if (_uiState.value.isSveBusy) return
        _uiState.update { it.copy(isSveBusy = true) }
        viewModelScope.launch {
            when (val res = repository.setSveEnabled(enabled)) {
                is BridgeResult.Success -> {
                    val msg = if (res.data.enabled) {
                        "SVE 已开启"
                    } else {
                        "SVE 已关闭"
                    }
                    _uiState.update {
                        it.copy(
                            isSveBusy = false,
                            sveStatus = res.data,
                            snackbarMessage = msg,
                        )
                    }
                }
                is BridgeResult.Error -> {
                    _uiState.update {
                        it.copy(
                            isSveBusy = false,
                            snackbarMessage = res.message.ifBlank { "切换 SVE 失败" },
                        )
                    }
                }
            }
        }
    }

    fun updateSveConfig(
        appopsConfinement: Boolean? = null,
        observationSettings: Boolean? = null,
        decoySu: Boolean? = null,
        kgslIsolation: Boolean? = null,
        pidClockIsolation: Boolean? = null,
        oemBinderGuard: Boolean? = null,
    ) {
        if (_uiState.value.isSveBusy) return
        _uiState.update { it.copy(isSveBusy = true) }
        viewModelScope.launch {
            when (
                val res = repository.updateSveConfig(
                    appopsConfinement = appopsConfinement,
                    observationSettings = observationSettings,
                    decoySu = decoySu,
                    kgslIsolation = kgslIsolation,
                    pidClockIsolation = pidClockIsolation,
                    oemBinderGuard = oemBinderGuard,
                )
            ) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isSveBusy = false,
                        sveStatus = res.data,
                        snackbarMessage = "SVE 配置已更新",
                    )
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(
                        isSveBusy = false,
                        snackbarMessage = res.message.ifBlank { "更新 SVE 策略失败" },
                    )
                }
            }
        }
    }

    fun pruneSveArtifacts() {
        if (_uiState.value.isSveBusy) return
        _uiState.update { it.copy(isSveBusy = true) }
        viewModelScope.launch {
            when (val res = repository.pruneSveArtifacts()) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isSveBusy = false,
                        sveStatus = res.data,
                        snackbarMessage = if (res.data.staleArtifacts == 0) {
                            "残留文件已清理"
                        } else {
                            "仍有 ${res.data.staleArtifacts} 项残留未清理"
                        },
                    )
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(
                        isSveBusy = false,
                        snackbarMessage = res.message.ifBlank { "清理残留产物失败" },
                    )
                }
            }
        }
    }

    fun reconcileSveAll() {
        if (_uiState.value.isSveBusy) return
        _uiState.update { it.copy(isSveBusy = true) }
        viewModelScope.launch {
            when (val res = repository.reconcileSveAll()) {
                is BridgeResult.Success -> _uiState.update {
                    it.copy(
                        isSveBusy = false,
                        sveStatus = res.data,
                        snackbarMessage = "内核状态已同步（生效 ${res.data.runtimeUids.size}/${res.data.uids.size}）",
                    )
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(
                        isSveBusy = false,
                        snackbarMessage = res.message.ifBlank { "对齐内核状态失败" },
                    )
                }
            }
        }
    }

    fun setThemeMode(mode: ThemeMode) = repository.setThemeMode(mode)

    fun setReducedMotion(enabled: Boolean) = repository.setReducedMotion(enabled)

    fun setGithubMirrorEnabled(enabled: Boolean) = repository.setGithubMirrorEnabled(enabled)

    fun dismissUpdateSheet() {
        _uiState.update { it.copy(showUpdateSheet = false) }
    }

    fun openUpdateSheet() {
        if (_uiState.value.updateCheckResult != null) {
            _uiState.update { it.copy(showUpdateSheet = true) }
        }
    }

    fun checkForUpdates() {
        if (_uiState.value.isCheckingUpdate) return
        val useMirror = repository.appPreferences.value.githubMirrorEnabled
        _uiState.update { it.copy(isCheckingUpdate = true, updateCheckStatusText = null) }
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { GitHubUpdateChecker.checkLatestRelease(useMirror = useMirror) }
                    .getOrElse { UpdateCheckResult.Error(it.message ?: "检查更新失败") }
            }
            when (res) {
                is UpdateCheckResult.Success -> {
                    if (res.info.hasUpdate) {
                        appUpdateManager?.publishUpdateInfo(res.info)
                    }
                    _uiState.update {
                        it.copy(
                            isCheckingUpdate = false,
                            updateCheckResult = res.info,
                            showUpdateSheet = res.info.hasUpdate,
                            updateCheckStatusText = if (res.info.hasUpdate) {
                                "发现新版本 ${res.info.tagName}"
                            } else {
                                "已是最新版本 v${com.phaseroot.manager.BuildConfig.VERSION_NAME}"
                            },
                        )
                    }
                }
                is UpdateCheckResult.Error -> _uiState.update {
                    it.copy(
                        isCheckingUpdate = false,
                        updateCheckStatusText = res.message,
                    )
                }
            }
        }
    }

    fun startAppHotUpdate() {
        val info = _uiState.value.updateCheckResult?.takeIf { it.hasUpdate } ?: return
        val useMirror = repository.appPreferences.value.githubMirrorEnabled
        appUpdateManager?.downloadAndInstall(info, useMirror = useMirror)
    }

    fun installDownloadedAppUpdate() {
        appUpdateManager?.installCachedApk()
    }

    fun cancelAppUpdateDownload() {
        appUpdateManager?.cancelDownload()
    }

    fun clearSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun openRestoreSheet() {
        _uiState.update {
            it.copy(
                showRestoreSheet = true,
                hasStoredKey = repository.getRawPrivateKey().isNotBlank(),
                isRestoreBusy = false,
                restoreAction = "",
                restoreStep = 0,
                restoreTotalSteps = 3,
                restoreStage = "",
                restoreError = null,
                restoreDone = false,
                restoreVerifiedSha = null,
                restorePartition = null,
            )
        }
    }

    fun dismissRestoreSheet() {
        if (_uiState.value.isRestoreBusy) return
        _uiState.update { it.copy(showRestoreSheet = false) }
    }

    fun updateRestoreKeyInput(value: String) {
        _uiState.update { it.copy(restoreKeyInput = value, restoreError = null) }
    }

    private fun resolveRestoreChannel(flasher: BootDirectFlasher): DirectRootChannel? {
        val raw = KeyDerivation.normalizePrivateKey(_uiState.value.restoreKeyInput)
            .ifBlank { KeyDerivation.normalizePrivateKey(repository.getRawPrivateKey()) }
        val keyHex = if (raw.isNotEmpty()) {
            runCatching {
                KeyDerivation.deriveKeyBytes(raw).joinToString("") { "%02x".format(it) }
            }.getOrNull()
        } else {
            null
        }
        return flasher.detectChannel(keyHex)
    }

    fun runAutoRestoreStock() {
        val cur = _uiState.value
        if (cur.isRestoreBusy) return
        val flasher = directFlasher
        val engine = bootPatchEngine
        if (flasher == null || engine == null) {
            _uiState.update { it.copy(restoreError = "当前环境不支持内部还原") }
            return
        }
        _uiState.update {
            it.copy(
                isRestoreBusy = true,
                restoreAction = "restore",
                restoreStep = 0,
                restoreTotalSteps = 3,
                restoreStage = "正在定位通道...",
                restoreError = null,
                restoreDone = false,
                restoreVerifiedSha = null,
                restorePartition = null,
            )
        }
        viewModelScope.launch {
            val channel = withContext(Dispatchers.IO) { resolveRestoreChannel(flasher) }
            if (channel == null) {
                _uiState.update {
                    it.copy(isRestoreBusy = false, restoreError = "未检测到可用通道，请检查密钥")
                }
                return@launch
            }
            lastRestoreChannel = channel
            try {
                flasher.restoreStockAuto(channel, engine).collect { ev ->
                    _uiState.update {
                        it.copy(
                            restoreStep = ev.stepIndex,
                            restoreTotalSteps = ev.totalSteps.coerceAtLeast(1),
                            restoreStage = ev.stageTitle,
                            restoreError = ev.error,
                            restoreDone = ev.completed,
                            restoreVerifiedSha = ev.verifiedSha256 ?: it.restoreVerifiedSha,
                            restorePartition = ev.restoredPartition ?: it.restorePartition,
                        )
                    }
                }
                if (_uiState.value.restoreDone) {
                    repository.invalidatePartitionHashCache()
                }
            } catch (t: Throwable) {
                _uiState.update { it.copy(restoreError = t.message ?: "还原失败") }
            } finally {
                _uiState.update { it.copy(isRestoreBusy = false) }
            }
        }
    }

    fun runAutoCompleteUninstall() {
        val cur = _uiState.value
        if (cur.isRestoreBusy) return
        val flasher = directFlasher
        val engine = bootPatchEngine
        val ctx = appContext
        if (flasher == null || engine == null || ctx == null) {
            _uiState.update { it.copy(restoreError = "当前环境不支持内部卸载") }
            return
        }
        _uiState.update {
            it.copy(
                isRestoreBusy = true,
                restoreAction = "uninstall",
                restoreStep = 0,
                restoreTotalSteps = 5,
                restoreStage = "正在定位通道...",
                restoreError = null,
                restoreDone = false,
                restoreVerifiedSha = null,
                restorePartition = null,
            )
        }
        viewModelScope.launch {
            val channel = withContext(Dispatchers.IO) { resolveRestoreChannel(flasher) }
            if (channel == null) {
                _uiState.update {
                    it.copy(isRestoreBusy = false, restoreError = "未检测到可用通道，请检查密钥")
                }
                return@launch
            }
            lastRestoreChannel = channel
            try {
                flasher.runCompleteUninstall(
                    channel = channel,
                    patchEngine = engine,
                    customStockFile = null,
                    cleanForeign = false,
                    onCleanLocalState = {
                        runCatching { BootStageJobService.cancelAll(ctx) }
                        runCatching { repository.clearStoredPassphrase() }
                        runCatching { repository.clearPrivateKey() }
                        runCatching {
                            listOf("pass.tmp", "pass.config.tmp", "pass.seal.tmp", "pass.sealed")
                                .forEach { name ->
                                    File(ctx.noBackupFilesDir, name).takeIf { f -> f.exists() }?.delete()
                                }
                        }
                    },
                ).collect { ev ->
                    _uiState.update {
                        it.copy(
                            restoreStep = ev.stepIndex,
                            restoreTotalSteps = ev.totalSteps.coerceAtLeast(1),
                            restoreStage = ev.stageTitle,
                            restoreError = ev.error,
                            restoreDone = ev.completed,
                            restoreVerifiedSha = ev.verifiedSha256 ?: it.restoreVerifiedSha,
                            restorePartition = ev.restoredPartition ?: it.restorePartition,
                        )
                    }
                }
                if (_uiState.value.restoreDone) {
                    repository.invalidatePartitionHashCache()
                }
            } catch (t: Throwable) {
                _uiState.update { it.copy(restoreError = t.message ?: "卸载失败") }
            } finally {
                _uiState.update { it.copy(isRestoreBusy = false) }
            }
        }
    }

    fun rebootAfterRestore() {
        val flasher = directFlasher ?: return
        val channel = lastRestoreChannel ?: return
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) {
                flasher.rebootDevice(channel, RebootMode.NORMAL)
            }
            res.onFailure { err ->
                _uiState.update { it.copy(snackbarMessage = err.message ?: "重启失败") }
            }
        }
    }

    fun scanMigrationManual() {
        if (_uiState.value.isScanningMigration || _uiState.value.isCleaningMigration) return
        _uiState.update { it.copy(isScanningMigration = true) }
        viewModelScope.launch {
            when (val res = repository.scanMigration()) {
                is BridgeResult.Success -> {
                    val report = res.data
                    _uiState.update {
                        if (report.detections.isNotEmpty()) {
                            it.copy(isScanningMigration = false, migrationReport = report)
                        } else {
                            it.copy(isScanningMigration = false, snackbarMessage = "未检测到旧框架残留")
                        }
                    }
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(
                        isScanningMigration = false,
                        snackbarMessage = res.message.ifBlank { "扫描旧框架残留失败" },
                    )
                }
            }
        }
    }

    fun cleanMigrationManual() {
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
                                migrationReport = null,
                                snackbarMessage = "已清理 $removed 项旧框架残留",
                            )
                        }
                    } else {
                        val refreshed = (repository.scanMigration() as? BridgeResult.Success)?.data
                            ?.takeIf { it.detections.isNotEmpty() }
                            ?: _uiState.value.migrationReport
                        _uiState.update {
                            it.copy(
                                isCleaningMigration = false,
                                migrationReport = refreshed,
                                snackbarMessage = "部分清理：已移除 $removed 项，失败 $failed 项，拒绝 $refused 项",
                            )
                        }
                    }
                }
                is BridgeResult.Error -> _uiState.update {
                    it.copy(
                        isCleaningMigration = false,
                        snackbarMessage = res.message.ifBlank { "清理旧框架残留失败" },
                    )
                }
            }
        }
    }

    fun dismissMigrationManual() {
        if (_uiState.value.isCleaningMigration) return
        _uiState.update { it.copy(migrationReport = null) }
    }
}
