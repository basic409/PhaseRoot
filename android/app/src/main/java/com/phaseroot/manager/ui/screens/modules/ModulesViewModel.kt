// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.modules

import android.content.Context
import android.net.Uri
import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.L0Module
import com.phaseroot.manager.data.model.ModulePackageLibrary
import com.phaseroot.manager.data.model.ModulePackagePreview
import com.phaseroot.manager.data.model.ModuleRunEvidence
import com.phaseroot.manager.data.model.SavedModulePackage
import com.phaseroot.manager.data.model.moduleRunEvidence
import com.phaseroot.manager.data.model.reconcileModuleEvidence
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.ui.components.TerminalOutputData
import com.phaseroot.manager.util.ModuleUpdateChecker
import com.phaseroot.manager.util.ModuleUpdateInfo
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Immutable
data class ModuleItemUi(
    val module: L0Module,
    val isRunning: Boolean = false,
    val isRemoving: Boolean = false,
    val shakeCount: Int = 0,
    val runEvidence: ModuleRunEvidence? = null,
)

@Immutable
data class ModulesUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val items: List<ModuleItemUi> = emptyList(),
    val errorMessage: String? = null,
    val snackbarMessage: String? = null,
    val terminalOutput: TerminalOutputData? = null,
    val isInspectingZip: Boolean = false,
    val packageError: String? = null,
    val zipPreview: ModulePackagePreview? = null,
    val savedPackages: List<SavedModulePackage> = emptyList(),
    val isPackageLibraryOpen: Boolean = false,
    val pendingRemoval: L0Module? = null,
    val removalAvailable: Boolean = false,
    val removalError: String? = null,
    val removalInProgress: Boolean = false,
    val moduleUpdates: Map<String, ModuleUpdateInfo> = emptyMap(),
    val isCheckingUpdates: Boolean = false,
    val activeUpdateInfo: ModuleUpdateInfo? = null,
    val isDownloadingUpdate: Boolean = false,
    val updateDownloadError: String? = null,
)

internal fun ModuleItemUi.canRemove(): Boolean = !isRunning && !isRemoving && !module.running

internal fun ModulesUiState.removalTarget(): ModuleItemUi? {
    val selected = pendingRemoval ?: return null
    return items.firstOrNull {
        it.module.id == selected.id && it.module.version == selected.version && it.canRemove()
    }
}

class ModulesViewModel(
    private val repository: PhaseRootRepository,
    context: Context,
) : ViewModel() {

    private val app = context.applicationContext
    private val packageLibrary = ModulePackageLibrary(File(app.noBackupFilesDir, "module-packages"), app.cacheDir)
    private var pendingZipFile: File? = null
    private var refreshGeneration = 0L
    private var lastUpdateCheckAtMs = 0L
    private val _uiState = MutableStateFlow(ModulesUiState())
    val uiState: StateFlow<ModulesUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            repository.bridgeConfig.collectLatest {
                refresh()
            }
        }
        viewModelScope.launch {
            repository.appPreferences
                .map { it.githubMirrorEnabled }
                .distinctUntilChanged()
                .drop(1)
                .collect {
                    checkModuleUpdates(manual = false)
                }
        }
    }

    private fun clearPendingZipFile() {
        runCatching { pendingZipFile?.delete() }
        pendingZipFile = null
    }

    override fun onCleared() {
        clearPendingZipFile()
        super.onCleared()
    }

    fun previewZip(uri: Uri) = packageAction("无法读取 ZIP，请检查文件是否完整") {
        val (staged, preview) = withContext(Dispatchers.IO) {
            val file = stageZipToCache(uri)
            try {
                val p = file.inputStream().use(packageLibrary::preview)
                file to p
            } catch (t: Throwable) {
                runCatching { file.delete() }
                throw t
            }
        }
        clearPendingZipFile()
        pendingZipFile = staged
        _uiState.update { it.copy(zipPreview = preview) }
    }

    fun savePreviewedZip() {
        val file = pendingZipFile ?: return
        val preview = _uiState.value.zipPreview ?: return
        packageAction("无法保存模块包") {
            withContext(Dispatchers.IO) {
                file.inputStream().use { input -> packageLibrary.save(input, preview.sha256) }
            }
            clearPendingZipFile()
            _uiState.update { it.copy(zipPreview = null, snackbarMessage = "模块包已保存") }
        }
    }

    fun installPreviewedZip() {
        val file = pendingZipFile ?: return
        val preview = _uiState.value.zipPreview ?: return
        packageAction("无法读取或解压模块包") {
            val result = withContext(Dispatchers.IO) {
                val wasRunning = _uiState.value.items.firstOrNull { it.module.id == preview.metadata.id }?.module?.running == true
                if (wasRunning) {
                    when (val stopRes = repository.stopModule(preview.metadata.id)) {
                        is BridgeResult.Error -> return@withContext BridgeResult.Error(stopRes.code, "更新前停止模块失败：${stopRes.message}")
                        is BridgeResult.Success -> Unit
                    }
                }
                file.inputStream().use { packageLibrary.save(it, preview.sha256) }
                val installRes = installPackage(preview.sha256)
                if (installRes is BridgeResult.Success && wasRunning) {
                    repository.runModule(preview.metadata.id)
                }
                installRes
            }
            if (result is BridgeResult.Success) {
                clearPendingZipFile()
                _uiState.update { it.copy(zipPreview = null) }
            }
            showInstallationResult(result)
        }
    }

    fun installSavedPackage(sha256: String) = packageAction("无法读取或解压模块包") {
        showInstallationResult(withContext(Dispatchers.IO) { installPackage(sha256) })
    }

    private suspend fun installPackage(sha256: String): BridgeResult<String> =
        packageLibrary.withInstallDirectory(sha256) { source, _ -> repository.installModule(source) }

    private fun showInstallationResult(result: BridgeResult<String>) {
        when (result) {
            is BridgeResult.Success -> {
                _uiState.update {
                    it.copy(isPackageLibraryOpen = false, snackbarMessage = "已安装 ${result.data}，可在模块列表运行")
                }
                refresh()
            }
            is BridgeResult.Error -> showPackageError(result.message)
        }
    }

    fun dismissZipPreview() {
        if (_uiState.value.isInspectingZip) return
        clearPendingZipFile()
        _uiState.update { it.copy(zipPreview = null) }
    }

    fun openPackageLibrary() = packageAction("无法读取已保存的模块包") {
        val packages = withContext(Dispatchers.IO) { packageLibrary.list() }
        _uiState.update { it.copy(isPackageLibraryOpen = true, savedPackages = packages) }
    }

    fun closePackageLibrary() {
        if (_uiState.value.isInspectingZip) return
        _uiState.update { it.copy(isPackageLibraryOpen = false) }
    }

    fun removeSavedPackage(sha256: String) = packageAction("无法删除模块包") {
        withContext(Dispatchers.IO) { packageLibrary.remove(sha256) }
        _uiState.update { state ->
            state.copy(savedPackages = state.savedPackages.filterNot { it.sha256 == sha256 })
        }
    }

    private fun openZip(uri: Uri): InputStream =
        if (uri.scheme.equals("file", ignoreCase = true)) {
            File(uri.path ?: throw IOException("无法打开所选文件")).inputStream()
        } else {
            app.contentResolver.openInputStream(uri) ?: throw IOException("无法打开所选文件")
        }

    private fun stageZipToCache(uri: Uri): File {
        val maxBytes = 32L * 1024L * 1024L
        val target = File(app.cacheDir, "incoming_module_${System.nanoTime()}.zip")
        try {
            openZip(uri).use { input ->
                target.outputStream().use { out ->
                    val buf = ByteArray(16 * 1024)
                    var total = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        require(total <= maxBytes) { "支持最大 32 MiB 的 ZIP 文件" }
                        out.write(buf, 0, n)
                    }
                }
            }
            return target
        } catch (t: Throwable) {
            runCatching { target.delete() }
            throw t
        }
    }

    private fun showPackageError(message: String) {
        _uiState.update {
            if (it.zipPreview != null || it.isPackageLibraryOpen) it.copy(packageError = message)
            else it.copy(snackbarMessage = message)
        }
    }

    private fun packageAction(ioMessage: String, action: suspend () -> Unit) {
        if (_uiState.value.isInspectingZip) return
        _uiState.update { it.copy(isInspectingZip = true, packageError = null) }
        viewModelScope.launch {
            try {
                action()
            } catch (error: IllegalArgumentException) {
                showPackageError(error.message ?: "模块包无效")
            } catch (_: IOException) {
                showPackageError(ioMessage)
            } catch (_: SecurityException) {
                showPackageError("无法访问模块包")
            } finally {
                _uiState.update { it.copy(isInspectingZip = false) }
            }
        }
    }

    fun refresh() {
        val generation = ++refreshGeneration
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isLoading = it.items.isEmpty(),
                    isRefreshing = it.items.isNotEmpty(),
                    errorMessage = null,
                )
            }
            try {
                val res = repository.getModuleList()
                if (generation != refreshGeneration) return@launch
                when (res) {
                    is BridgeResult.Success -> {
                        _uiState.update { state ->
                            val existing = state.items.associateBy { it.module.id }
                            state.copy(
                                isLoading = false,
                                isRefreshing = false,
                                removalAvailable = true,
                                items = res.data.map { mod ->
                                    val previous = existing[mod.id]?.takeIf { it.module.version == mod.version }
                                    ModuleItemUi(
                                        module = mod,
                                        isRunning = previous?.isRunning ?: false,
                                        isRemoving = previous?.isRemoving ?: false,
                                        shakeCount = previous?.shakeCount ?: 0,
                                        runEvidence = reconcileModuleEvidence(
                                            previous?.runEvidence?.takeUnless { it == ModuleRunEvidence.SIMULATED },
                                            mod.isDaemon, mod.running,
                                        ),
                                    )
                                },
                                errorMessage = null,
                            )
                        }
                        checkModuleUpdates(res.data)
                    }
                    is BridgeResult.Error -> {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                isRefreshing = false,
                                errorMessage = res.message,
                            )
                        }
                    }
                }
            } finally {
                if (generation == refreshGeneration) {
                    _uiState.update { it.copy(isLoading = false, isRefreshing = false) }
                }
            }
        }
    }

    fun toggleModule(item: ModuleItemUi, newEnabled: Boolean) {
        val current = _uiState.value.items.firstOrNull { it.module.id == item.module.id } ?: return
        if (current.isRemoving || current.isRunning) return
        val id = item.module.id
        val prevEnabled = current.module.enabled
        val isDaemon = current.module.isDaemon
        val wasRunning = current.module.running
        updateModule(id) {
            it.copy(
                isRunning = true,
                module = it.module.copy(enabled = newEnabled),
            )
        }
        viewModelScope.launch {
            if (!newEnabled) {
                if (isDaemon && wasRunning) {
                    val stopRes = repository.stopModule(id)
                    if (stopRes is BridgeResult.Error) {
                        updateModule(id) {
                            it.copy(
                                isRunning = false,
                                module = it.module.copy(enabled = prevEnabled),
                                shakeCount = it.shakeCount + 1,
                            )
                        }
                        _uiState.update { it.copy(snackbarMessage = "停止模块失败：${stopRes.message}") }
                        return@launch
                    }
                }
                when (val res = repository.toggleModule(id, false)) {
                    is BridgeResult.Success -> {
                        updateModule(id) {
                            it.copy(
                                isRunning = false,
                                module = it.module.copy(enabled = res.data, running = false, pid = null),
                            )
                        }
                        refresh()
                    }
                    is BridgeResult.Error -> {
                        updateModule(id) {
                            it.copy(
                                isRunning = false,
                                module = it.module.copy(enabled = prevEnabled),
                                shakeCount = it.shakeCount + 1,
                            )
                        }
                        _uiState.update { it.copy(snackbarMessage = res.message) }
                        refresh()
                    }
                }
            } else {
                when (val res = repository.toggleModule(id, true)) {
                    is BridgeResult.Success -> {
                        updateModule(id) { it.copy(module = it.module.copy(enabled = res.data)) }
                        if (isDaemon && !wasRunning) {
                            when (val runRes = repository.runModule(id)) {
                                is BridgeResult.Success -> {
                                    updateModule(id) {
                                        it.copy(
                                            isRunning = false,
                                            module = it.module.copy(enabled = res.data),
                                        )
                                    }
                                }
                                is BridgeResult.Error -> {
                                    updateModule(id) { it.copy(isRunning = false) }
                                    _uiState.update { it.copy(snackbarMessage = "已启用，但启动失败：${runRes.message}") }
                                }
                            }
                        } else {
                            updateModule(id) { it.copy(isRunning = false) }
                        }
                        refresh()
                    }
                    is BridgeResult.Error -> {
                        updateModule(id) {
                            it.copy(
                                isRunning = false,
                                module = it.module.copy(enabled = prevEnabled),
                                shakeCount = it.shakeCount + 1,
                            )
                        }
                        _uiState.update { it.copy(snackbarMessage = res.message) }
                    }
                }
            }
        }
    }

    fun runModule(item: ModuleItemUi) {
        val current = _uiState.value.items.firstOrNull { it.module.id == item.module.id } ?: return
        if (!current.module.enabled || current.isRunning || current.isRemoving) return
        val id = item.module.id
        val simulated = false
        updateModule(id) { it.copy(isRunning = true) }
        viewModelScope.launch {
            when (val res = repository.runModule(id)) {
                is BridgeResult.Success -> {
                    val evidence = moduleRunEvidence(res.data.exitCode, item.module.isDaemon, simulated)
                    updateModule(id) { it.copy(isRunning = false, runEvidence = evidence) }
                    if (item.module.isDaemon && res.data.exitCode == 0) {
                        refresh()
                    } else {
                        _uiState.update {
                            it.copy(
                                terminalOutput = TerminalOutputData(
                                    title = item.module.name,
                                    subtitle = "${item.module.id} · ${evidence.label}",
                                    exitCode = res.data.exitCode,
                                    stdout = res.data.stdout,
                                    stderr = res.data.stderr,
                                ),
                            )
                        }
                    }
                }
                is BridgeResult.Error -> {
                    updateModule(id) {
                        it.copy(
                            isRunning = false,
                            shakeCount = it.shakeCount + 1,
                            runEvidence = if (simulated) ModuleRunEvidence.SIMULATED else ModuleRunEvidence.FAILED,
                        )
                    }
                    _uiState.update { it.copy(snackbarMessage = res.message) }
                }
            }
        }
    }

    fun stopModule(item: ModuleItemUi) {
        val current = _uiState.value.items.firstOrNull { it.module.id == item.module.id } ?: return
        if (current.isRunning || current.isRemoving) return
        val id = item.module.id
        updateModule(id) { it.copy(isRunning = true) }
        viewModelScope.launch {
            when (val res = repository.stopModule(id)) {
                is BridgeResult.Success -> {
                    updateModule(id) { it.copy(isRunning = false) }
                    refresh()
                }
                is BridgeResult.Error -> {
                    updateModule(id) {
                        it.copy(
                            isRunning = false,
                            shakeCount = it.shakeCount + 1,
                        )
                    }
                    _uiState.update { it.copy(snackbarMessage = res.message) }
                }
            }
        }
    }

    fun requestRemoval(item: ModuleItemUi) {
        val state = _uiState.value
        if (!state.removalAvailable || state.pendingRemoval != null || state.removalInProgress) return
        val current = state.items.firstOrNull { it.module.id == item.module.id } ?: return
        if (!current.canRemove()) return
        _uiState.update { it.copy(pendingRemoval = current.module, removalError = null) }
    }

    fun dismissRemoval() {
        if (_uiState.value.removalInProgress) return
        _uiState.update { it.copy(pendingRemoval = null, removalError = null) }
    }

    fun confirmRemoval() {
        val state = _uiState.value
        val selected = state.pendingRemoval ?: return
        if (!state.removalAvailable || state.removalInProgress) return
        if (state.removalTarget() == null) {
            _uiState.update { it.copy(removalError = "模块状态已变化，请关闭并重新选择") }
            return
        }
        val id = selected.id
        updateModule(id) { it.copy(isRemoving = true) }
        _uiState.update { it.copy(removalError = null, removalInProgress = true) }
        viewModelScope.launch {
            try {
                when (val result = repository.removeModule(id)) {
                    is BridgeResult.Success -> {
                        _uiState.update {
                            it.copy(
                                pendingRemoval = null,
                                items = it.items.filterNot { item -> item.module.id == id },
                                snackbarMessage = "已卸载 ${selected.name}",
                            )
                        }
                        refresh()
                    }
                    is BridgeResult.Error -> {
                        _uiState.update { it.copy(removalError = result.message) }
                    }
                }
            } finally {
                updateModule(id) { it.copy(isRemoving = false) }
                _uiState.update { it.copy(removalInProgress = false) }
            }
        }
    }

    fun viewLogs(item: ModuleItemUi) {
        val id = item.module.id
        viewModelScope.launch {
            when (val res = repository.getModuleLogs(id)) {
                is BridgeResult.Success -> {
                    _uiState.update {
                        it.copy(
                            terminalOutput = TerminalOutputData(
                                title = "${item.module.name} · 日志",
                                subtitle = "${item.module.id} · ${item.module.mode}",
                                exitCode = null,
                                stdout = res.data.stdout.ifBlank { "(暂无标准输出)" },
                                stderr = res.data.stderr,
                            ),
                        )
                    }
                }
                is BridgeResult.Error -> {
                    _uiState.update { it.copy(snackbarMessage = res.message) }
                }
            }
        }
    }

    fun dismissTerminal() {
        _uiState.update { it.copy(terminalOutput = null) }
    }

    fun repositoryHandle(): PhaseRootRepository = repository

    suspend fun stageModuleWebroot(moduleId: String, destDir: File) =
        repository.stageModuleWebroot(moduleId, destDir)

    suspend fun execModuleShell(moduleId: String, command: String) =
        repository.execModuleShell(moduleId, command)

    fun checkModuleUpdates(manual: Boolean = false) {
        checkModuleUpdates(_uiState.value.items.map { it.module }, manual)
    }

    fun checkModuleUpdatesIfStale(minIntervalMs: Long = 60_000L) {
        val now = System.currentTimeMillis()
        if (now - lastUpdateCheckAtMs < minIntervalMs) return
        if (_uiState.value.items.none { ModuleUpdateChecker.effectiveUpdateJson(it.module) != null }) return
        checkModuleUpdates(_uiState.value.items.map { it.module }, manual = false)
    }

    private fun checkModuleUpdates(modules: List<L0Module>, manual: Boolean = false) {
        val checkable = modules.filter { ModuleUpdateChecker.effectiveUpdateJson(it) != null }
        if (checkable.isEmpty()) {
            _uiState.update { it.copy(moduleUpdates = emptyMap(), isCheckingUpdates = false) }
            return
        }
        val useMirror = repository.appPreferences.value.githubMirrorEnabled
        lastUpdateCheckAtMs = System.currentTimeMillis()
        viewModelScope.launch {
            _uiState.update { it.copy(isCheckingUpdates = true) }
            val found = withContext(Dispatchers.IO) {
                coroutineScope {
                    val results = checkable.map { mod ->
                        async {
                            runCatching { ModuleUpdateChecker.checkModuleUpdate(mod, useMirror = useMirror) }
                                .getOrNull()
                        }
                    }.awaitAll()
                    val map = LinkedHashMap<String, ModuleUpdateInfo>()
                    checkable.forEachIndexed { index, mod ->
                        results[index]?.let { map[mod.id] = it }
                    }
                    map
                }
            }
            lastUpdateCheckAtMs = System.currentTimeMillis()
            _uiState.update { state ->
                val updatesCount = found.values.count { it.hasUpdate }
                val snack = if (!manual) null else when {
                    found.isEmpty() -> "检查模块更新失败，请检查网络或开启 GitHub 镜像加速"
                    updatesCount > 0 -> "发现 $updatesCount 个模块有新版本"
                    else -> "模块均已是最新版本"
                }
                state.copy(
                    moduleUpdates = found,
                    isCheckingUpdates = false,
                    snackbarMessage = snack ?: state.snackbarMessage,
                )
            }
        }
    }

    fun openUpdateDialog(info: ModuleUpdateInfo) {
        _uiState.update { it.copy(activeUpdateInfo = info, updateDownloadError = null) }
    }

    fun dismissUpdateDialog() {
        if (_uiState.value.isDownloadingUpdate) return
        _uiState.update { it.copy(activeUpdateInfo = null, updateDownloadError = null) }
    }

    fun downloadAndInstallUpdate(info: ModuleUpdateInfo) {
        if (_uiState.value.isDownloadingUpdate) return
        val useMirror = repository.appPreferences.value.githubMirrorEnabled
        _uiState.update { it.copy(isDownloadingUpdate = true, updateDownloadError = null) }
        viewModelScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val tmp = File(app.cacheDir, "module-update-${info.moduleId}.zip")
                    try {
                        downloadZip(info.zipUrl, tmp, useMirror)
                        val wasRunning = _uiState.value.items.firstOrNull { it.module.id == info.moduleId }?.module?.running == true
                        if (wasRunning) {
                            when (val stopRes = repository.stopModule(info.moduleId)) {
                                is BridgeResult.Error -> return@withContext BridgeResult.Error(stopRes.code, "更新前停止模块失败：${stopRes.message}")
                                is BridgeResult.Success -> Unit
                            }
                        }
                        tmp.inputStream().use { input ->
                            val preview = packageLibrary.preview(input)
                            input.close()
                            packageLibrary.save(tmp.inputStream(), preview.sha256)
                            val installRes = installPackage(preview.sha256)
                            if (installRes is BridgeResult.Success && wasRunning) {
                                repository.runModule(info.moduleId)
                            }
                            installRes
                        }
                    } finally {
                        runCatching { tmp.delete() }
                    }
                }
                when (result) {
                    is BridgeResult.Success -> {
                        _uiState.update {
                            it.copy(
                                activeUpdateInfo = null,
                                isDownloadingUpdate = false,
                                snackbarMessage = "已更新 ${info.moduleName} 至 v${info.latestVersion}",
                            )
                        }
                        refresh()
                    }
                    is BridgeResult.Error -> {
                        _uiState.update { it.copy(isDownloadingUpdate = false, updateDownloadError = result.message) }
                    }
                }
            } catch (e: Throwable) {
                _uiState.update {
                    it.copy(isDownloadingUpdate = false, updateDownloadError = e.message ?: "下载或更新失败")
                }
            }
        }
    }

    private fun downloadZip(rawUrl: String, target: File, useMirror: Boolean) {
        val candidates = ModuleUpdateChecker.candidateUrls(rawUrl, useMirror)
        var lastErr: Throwable? = null
        for (urlStr in candidates) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    instanceFollowRedirects = true
                    connectTimeout = 10000
                    readTimeout = 30000
                    setRequestProperty("User-Agent", "PhaseRootManager/${com.phaseroot.manager.BuildConfig.VERSION_NAME}")
                }
                if (conn.responseCode !in 200..299) {
                    lastErr = IOException("HTTP ${conn.responseCode}")
                    continue
                }
                conn.inputStream.use { input -> target.outputStream().use { out -> input.copyTo(out) } }
                return
            } catch (t: Throwable) {
                lastErr = t
            } finally {
                conn?.disconnect()
            }
        }
        throw lastErr ?: IOException("无法下载更新包")
    }

    fun clearSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    private fun updateModule(id: String, transform: (ModuleItemUi) -> ModuleItemUi) {
        _uiState.update { state ->
            state.copy(
                items = state.items.map { if (it.module.id == id) transform(it) else it },
            )
        }
    }
}
