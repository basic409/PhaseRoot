// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phaseroot.manager.data.model.AppPreferences
import com.phaseroot.manager.data.model.BootPropStatus
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.SveStatus
import com.phaseroot.manager.data.model.ThemeMode
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.util.AppUpdateDownloadState
import com.phaseroot.manager.util.AppUpdateInfo
import com.phaseroot.manager.util.AppUpdateManager
import com.phaseroot.manager.util.GitHubUpdateChecker
import com.phaseroot.manager.util.UpdateCheckResult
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
)

class SettingsViewModel(
    private val repository: PhaseRootRepository,
    private val appUpdateManager: AppUpdateManager? = null,
) : ViewModel() {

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
                        snackbarMessage = "SVE 策略已更新",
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
                            "临时残留产物已清理完成"
                        } else {
                            "仍有 ${res.data.staleArtifacts} 项残留产物未清理"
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
                        snackbarMessage = "内核生效 ${res.data.runtimeUids.size} / 已配置 ${res.data.uids.size} 个应用",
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
}
