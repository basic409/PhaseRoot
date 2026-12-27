// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.util

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class AppUpdatePhase {
    IDLE,
    DOWNLOADING,
    READY_TO_INSTALL,
    ERROR,
}

data class AppUpdateDownloadState(
    val phase: AppUpdatePhase = AppUpdatePhase.IDLE,
    val tagName: String? = null,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val progress: Float? = null,
    val apkFilePath: String? = null,
    val errorMessage: String? = null,
    val needsInstallPermission: Boolean = false,
)

class AppUpdateManager(
    private val appContext: Context,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val _latestUpdate = MutableStateFlow<AppUpdateInfo?>(null)
    val latestUpdate: StateFlow<AppUpdateInfo?> = _latestUpdate.asStateFlow()

    private val _downloadState = MutableStateFlow(AppUpdateDownloadState())
    val downloadState: StateFlow<AppUpdateDownloadState> = _downloadState.asStateFlow()

    @Volatile
    private var activeJob: Job? = null

    fun publishUpdateInfo(info: AppUpdateInfo) {
        _latestUpdate.value = info.takeIf { it.hasUpdate }
    }

    fun clearError() {
        _downloadState.update { state ->
            if (state.phase == AppUpdatePhase.ERROR) AppUpdateDownloadState() else state
        }
    }

    fun cancelDownload() {
        activeJob?.cancel()
        activeJob = null
        _downloadState.update { state ->
            if (state.phase == AppUpdatePhase.DOWNLOADING) {
                AppUpdateDownloadState(phase = AppUpdatePhase.IDLE, tagName = state.tagName)
            } else {
                state
            }
        }
    }

    fun installCachedApk() {
        val path = _downloadState.value.apkFilePath ?: return
        val file = File(path)
        if (!file.exists()) {
            _downloadState.value = AppUpdateDownloadState(
                phase = AppUpdatePhase.ERROR,
                errorMessage = "安装包已失效，请重新下载",
            )
            return
        }
        val verifyErr = verifyDownloadedApk(file)
        if (verifyErr != null) {
            runCatching { file.delete() }
            _downloadState.value = AppUpdateDownloadState(
                phase = AppUpdatePhase.ERROR,
                tagName = _downloadState.value.tagName,
                errorMessage = "安装包校验失败：$verifyErr",
            )
            return
        }
        installApk(file)
    }

    fun downloadAndInstall(info: AppUpdateInfo, useMirror: Boolean) {
        if (_downloadState.value.phase == AppUpdatePhase.DOWNLOADING) return
        val rawUrl = info.apkDownloadUrl ?: info.htmlUrl
        activeJob?.cancel()
        _downloadState.value = AppUpdateDownloadState(
            phase = AppUpdatePhase.DOWNLOADING,
            tagName = info.tagName,
            totalBytes = info.apkSizeBytes,
        )
        activeJob = scope.launch {
            val updatesDir = File(appContext.cacheDir, "updates").apply { mkdirs() }
            val safeTag = info.tagName.replace(Regex("[^A-Za-z0-9._-]"), "_")
            val targetFile = File(updatesDir, "PhaseRootManager-$safeTag.apk")
            val tmpFile = File(updatesDir, "PhaseRootManager-$safeTag.apk.tmp")

            if (verifyDownloadedApk(targetFile, info.apkSizeBytes) == null) {
                installApk(targetFile)
                return@launch
            }
            if (targetFile.exists()) {
                runCatching { targetFile.delete() }
            }

            var lastError: Throwable? = null
            for (candidate in GitHubUpdateChecker.candidateUrls(rawUrl, useMirror)) {
                var conn: HttpURLConnection? = null
                try {
                    runCatching { tmpFile.delete() }
                    conn = GitHubUpdateChecker.openHttpsConnection(
                        url = candidate,
                        connectTimeoutMs = 8000,
                        readTimeoutMs = 30000,
                        headers = mapOf(
                            "User-Agent" to "PhaseRootManager/${com.phaseroot.manager.BuildConfig.VERSION_NAME}",
                        ),
                    )
                    val code = conn.responseCode
                    if (code !in 200..299) {
                        lastError = IOException("HTTP $code")
                        continue
                    }
                    val contentLength = conn.contentLengthLong.takeIf { it > 0L } ?: info.apkSizeBytes
                    _downloadState.update {
                        it.copy(
                            phase = AppUpdatePhase.DOWNLOADING,
                            downloadedBytes = 0L,
                            totalBytes = contentLength,
                            progress = if (contentLength > 0L) 0f else null,
                            errorMessage = null,
                            needsInstallPermission = false,
                        )
                    }
                    var downloaded = 0L
                    var lastEmitMs = 0L
                    conn.inputStream.use { input ->
                        tmpFile.outputStream().use { out ->
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                val read = input.read(buffer)
                                if (read <= 0) break
                                out.write(buffer, 0, read)
                                downloaded += read
                                val now = System.currentTimeMillis()
                                if (now - lastEmitMs >= 100L || (contentLength > 0L && downloaded >= contentLength)) {
                                    lastEmitMs = now
                                    val frac = if (contentLength > 0L) {
                                        (downloaded.toFloat() / contentLength.toFloat()).coerceIn(0f, 1f)
                                    } else {
                                        null
                                    }
                                    _downloadState.update {
                                        it.copy(
                                            downloadedBytes = downloaded,
                                            totalBytes = contentLength,
                                            progress = frac,
                                        )
                                    }
                                }
                            }
                        }
                    }
                    val verifyErr = verifyDownloadedApk(tmpFile, contentLength)
                    if (verifyErr != null) {
                        lastError = IOException("下载文件校验失败：$verifyErr")
                        continue
                    }
                    if (targetFile.exists()) targetFile.delete()
                    if (!tmpFile.renameTo(targetFile)) {
                        tmpFile.copyTo(targetFile, overwrite = true)
                        tmpFile.delete()
                    }
                    // Clean stale APK files from previous versions.
                    updatesDir.listFiles()?.forEach { f ->
                        if (f.name.endsWith(".apk", ignoreCase = true) && f.name != targetFile.name) {
                            runCatching { f.delete() }
                        }
                    }
                    installApk(targetFile)
                    return@launch
                } catch (t: Throwable) {
                    lastError = t
                } finally {
                    conn?.disconnect()
                    runCatching { if (tmpFile.exists()) tmpFile.delete() }
                }
            }
            _downloadState.value = AppUpdateDownloadState(
                phase = AppUpdatePhase.ERROR,
                tagName = info.tagName,
                errorMessage = "下载更新失败：${lastError?.message ?: "请检查网络或开启 GitHub 镜像加速"}",
            )
        }
    }

    private fun installApk(file: File) {
        val canInstall = runCatching {
            appContext.packageManager.canRequestPackageInstalls()
        }.getOrDefault(true)

        if (!canInstall) {
            _downloadState.value = AppUpdateDownloadState(
                phase = AppUpdatePhase.READY_TO_INSTALL,
                tagName = _downloadState.value.tagName,
                downloadedBytes = file.length(),
                totalBytes = file.length(),
                progress = 1f,
                apkFilePath = file.absolutePath,
                needsInstallPermission = true,
            )
            runCatching {
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${appContext.packageName}"),
                ).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                appContext.startActivity(permIntent)
            }.onFailure { err ->
                _downloadState.value = AppUpdateDownloadState(
                    phase = AppUpdatePhase.ERROR,
                    tagName = _downloadState.value.tagName,
                    errorMessage = "无法打开安装权限设置：${err.message ?: "未知错误"}",
                )
            }
            return
        }

        val launched = runCatching {
            val uri = FileProvider.getUriForFile(
                appContext,
                "${appContext.packageName}.fileprovider",
                file,
            )
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            appContext.startActivity(installIntent)
            true
        }.getOrElse { err ->
            _downloadState.value = AppUpdateDownloadState(
                phase = AppUpdatePhase.ERROR,
                tagName = _downloadState.value.tagName,
                errorMessage = "拉起系统安装器失败：${err.message ?: "未知错误"}",
            )
            false
        }

        if (launched) {
            _downloadState.value = AppUpdateDownloadState(
                phase = AppUpdatePhase.READY_TO_INSTALL,
                tagName = _downloadState.value.tagName,
                downloadedBytes = file.length(),
                totalBytes = file.length(),
                progress = 1f,
                apkFilePath = file.absolutePath,
                needsInstallPermission = false,
            )
        }
    }

    private fun verifyDownloadedApk(file: File, expectedBytes: Long = 0L): String? {
        if (!isValidApk(file, expectedBytes)) return "文件格式或体积不匹配"
        val pm = appContext.packageManager
        val flags = PackageManager.GET_SIGNING_CERTIFICATES
        val installed = runCatching { getInstalledPackageInfo(pm, appContext.packageName, flags) }.getOrNull()
            ?: return "无法读取当前应用签名"
        val archive = runCatching { getArchivePackageInfo(pm, file.absolutePath, flags) }.getOrNull()
            ?: return "无法解析安装包签名"
        return verifyApkMetadata(
            expectedPackageName = appContext.packageName,
            archivePackageName = archive.packageName,
            currentVersionCode = installed.longVersionCode,
            archiveVersionCode = archive.longVersionCode,
            installedSignerDigests = signerDigestsOf(installed),
            archiveSignerDigests = signerDigestsOf(archive),
        )
    }

    @Suppress("DEPRECATION")
    private fun getInstalledPackageInfo(pm: PackageManager, pkg: String, flags: Int): PackageInfo =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageInfo(pkg, flags)
        }

    @Suppress("DEPRECATION")
    private fun getArchivePackageInfo(pm: PackageManager, path: String, flags: Int): PackageInfo? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageArchiveInfo(path, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageArchiveInfo(path, flags)
        }

    private fun signerDigestsOf(info: PackageInfo): Set<String> {
        val signingInfo = info.signingInfo ?: return emptySet()
        val sigs = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        }
        return sigs.orEmpty().map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }.toSet()
    }

    companion object {
        private const val MIN_VALID_APK_BYTES = 256L * 1024L

        internal fun verifyApkMetadata(
            expectedPackageName: String,
            archivePackageName: String?,
            currentVersionCode: Long,
            archiveVersionCode: Long?,
            installedSignerDigests: Set<String>,
            archiveSignerDigests: Set<String>,
        ): String? {
            if (archivePackageName != expectedPackageName) return "包名不匹配"
            if (archiveVersionCode == null || archiveVersionCode < currentVersionCode) return "拒绝版本降级"
            if (installedSignerDigests.isEmpty() || archiveSignerDigests != installedSignerDigests) {
                return "签名证书不匹配"
            }
            return null
        }

        internal fun isValidApk(file: File, expectedBytes: Long = 0L): Boolean {
            if (!file.exists() || file.length() < MIN_VALID_APK_BYTES) return false
            if (expectedBytes > 0L && file.length() != expectedBytes) return false
            return try {
                file.inputStream().use { input ->
                    val header = ByteArray(4)
                    if (input.read(header) < 4) return false
                    header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
                        header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
                }
            } catch (_: Throwable) {
                false
            }
        }
    }
}
