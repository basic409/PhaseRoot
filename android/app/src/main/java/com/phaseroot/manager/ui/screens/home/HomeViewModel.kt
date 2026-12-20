// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import android.content.Context
import android.net.Uri
import android.os.Build
import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phaseroot.manager.data.bridge.KeyDerivation
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.KernelStatus
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.data.model.SelfTestResult
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.util.BootImageMetadata
import com.phaseroot.manager.util.BootPatchEngine
import kotlinx.coroutines.Dispatchers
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
    val isMockMode: Boolean = false,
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
)

class HomeViewModel(
    private val repository: PhaseRootRepository,
    private val patchEngine: BootPatchEngine,
    private val appContext: Context,
) : ViewModel() {

    private var migrationChecked = false
    private var lastDaemonAutoStartMs = 0L

    private companion object {
        const val DAEMON_AUTO_START_COOLDOWN_MS = 5_000L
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
            repository.bridgeConfig.collectLatest { config ->
                _uiState.update { it.copy(isMockMode = config.mockMode) }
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
                        if (!status.daemonReady && !repository.isMockMode() &&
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
                                snackbarMessage = "已清理 " + removed + " 项上一个管理器的残留",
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
        _uiState.update {
            it.copy(
                showSetupSheet = true,
                setupInitialTabIndex = initialTabIndex.coerceIn(0, 1),
                connectFeedback = null,
                connectFeedbackOk = null,
            )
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
        val raw = state.rawKeyInput.trim()
        if (!state.isMockMode && raw.isEmpty()) {
            _uiState.update {
                it.copy(keyValidationError = "请输入创建凭据文件时使用的连接口令")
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
                    if (!status.daemonReady && raw.isNotEmpty()) {
                        val started = repository.startDaemon(raw)
                        if (started is BridgeResult.Success) {
                            (repository.getStatus() as? BridgeResult.Success)?.let { status = it.data }
                            daemonNote = " · 授权服务已启动（口令已封装，重启免输入）"
                        } else if (started is BridgeResult.Error) {
                            daemonNote = " · 授权服务启动失败：${started.message}"
                        }
                    } else if (!status.daemonReady && repository.hasStoredPassphrase()) {
                        // When no passphrase was entered, try starting from the Keystore-wrapped passphrase (post-reboot case).
                        if (repository.startDaemonFromVault()) {
                            (repository.getStatus() as? BridgeResult.Success)?.let { status = it.data }
                            daemonNote = " · 授权服务已用已保存口令启动"
                        } else {
                            daemonNote = " · 已保存口令无法解封，请重新输入"
                        }
                    }
                    _uiState.update {
                        it.copy(
                            isConnecting = false,
                            status = status,
                            errorCode = null,
                            errorMessage = null,
                            connectFeedbackOk = true,
                            connectFeedback = "已通过口令连接 · SELinux ${status.selinuxMode}" + daemonNote,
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
        val cleaned = rawPrivateKey.trim()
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
                    isMockMode = state.isMockMode,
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

    fun setMockMode(enabled: Boolean) {
        repository.setMockMode(enabled)
        _uiState.update {
            it.copy(
                connectFeedback = if (enabled) "已切换至离线演示模式" else "已切换至本地实时模式",
                connectFeedbackOk = true,
            )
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

    fun clearSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }
}
