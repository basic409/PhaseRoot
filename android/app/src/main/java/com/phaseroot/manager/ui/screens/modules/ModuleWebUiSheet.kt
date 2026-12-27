// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.modules

import android.annotation.SuppressLint
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.util.LruCache
import android.view.MotionEvent
import android.view.ViewGroup
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.displayCutout
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBars
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.ExecResult
import com.phaseroot.manager.data.model.L0Module
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.AppIconCache
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.net.URI
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject

private const val WEBUI_HOST = "mui.kernelsu.org"
private const val WEBUI_ORIGIN = "https://$WEBUI_HOST"
private const val WEBUI_CSP =
    "default-src 'self' 'unsafe-inline' 'unsafe-eval' data: blob:; frame-src 'none'; object-src 'none'; connect-src 'self'; base-uri 'self'"

internal object WebUiDisplayPolicy {
    const val SUPPORT_ZOOM = false
    const val BUILT_IN_ZOOM_CONTROLS = false
    const val DISPLAY_ZOOM_CONTROLS = false
    const val USE_WIDE_VIEWPORT = false
    const val LOAD_WITH_OVERVIEW_MODE = false
    const val TEXT_ZOOM = 100
}

/** True for a touch event that should be consumed to prevent multi-finger pinch zoom. */
internal fun shouldBlockWebUiMultiTouch(action: Int, pointerCount: Int): Boolean =
    pointerCount > 1 || action == MotionEvent.ACTION_POINTER_DOWN || action == MotionEvent.ACTION_POINTER_UP

internal fun isTrustedWebUiOrigin(
    scheme: String?,
    userInfo: String?,
    host: String?,
    port: Int,
): Boolean {
    if (!scheme.equals("https", ignoreCase = true)) return false
    if (!userInfo.isNullOrEmpty()) return false
    if (!host.equals(WEBUI_HOST, ignoreCase = true)) return false
    return port == -1 || port == 443
}

internal fun isTrustedWebUiUrlString(url: String?): Boolean {
    if (url.isNullOrBlank()) return false
    return runCatching {
        val parsed = URI(url)
        isTrustedWebUiOrigin(parsed.scheme, parsed.userInfo, parsed.host, parsed.port)
    }.getOrDefault(false)
}

internal fun isTrustedWebUiUri(uri: Uri?): Boolean {
    if (uri == null) return false
    return isTrustedWebUiOrigin(uri.scheme, uri.userInfo, uri.host, uri.port)
}

internal fun isPathContainedIn(rootCanon: File, targetCanon: File): Boolean {
    val rootPath = rootCanon.path
    val rootPrefix = if (rootPath.endsWith(File.separator)) rootPath else rootPath + File.separator
    return targetCanon.path.startsWith(rootPrefix)
}

internal fun resolveSafeWebUiAsset(rootDir: File, rawPath: String?): File? {
    val trimmed = rawPath?.trimStart('/')?.takeIf { it.isNotEmpty() } ?: "index.html"
    if (trimmed.contains('\u0000') || trimmed.contains('\\')) return null
    val segments = trimmed.split('/')
    if (segments.any { it == ".." || it == "." }) return null
    val rootCanon = runCatching { rootDir.canonicalFile }.getOrNull() ?: return null
    val target = runCatching { File(rootCanon, trimmed).canonicalFile }.getOrNull() ?: return null
    if (!isPathContainedIn(rootCanon, target) || !target.isFile) return null
    return target
}

@Composable
fun ModuleWebUiDialog(
    module: L0Module,
    repository: PhaseRootRepository,
    onDismiss: () -> Unit,
) {
    ModuleWebUiDialog(
        module = module,
        onStageWebroot = { dest -> repository.stageModuleWebroot(module.id, dest) },
        onExecShell = { cmd -> repository.execModuleShell(module.id, cmd) },
        onDismiss = onDismiss,
    )
}

@Composable
fun ModuleWebUiDialog(
    module: L0Module,
    onStageWebroot: suspend (File) -> BridgeResult<File>,
    onExecShell: suspend (String) -> BridgeResult<ExecResult>,
    onDismiss: () -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        val window = (LocalView.current.parent as? DialogWindowProvider)?.window
        LaunchedEffect(window) {
            if (window != null) {
                window.setLayout(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                )
                WindowCompat.setDecorFitsSystemWindows(window, false)
            }
        }
        ModuleWebUiOverlay(
            module = module,
            onStageWebroot = onStageWebroot,
            onExecShell = onExecShell,
            onDismiss = onDismiss,
        )
    }
}

@SuppressLint("SetJavaScriptEnabled")
@Composable
fun ModuleWebUiOverlay(
    module: L0Module,
    onStageWebroot: suspend (File) -> BridgeResult<File>,
    onExecShell: suspend (String) -> BridgeResult<ExecResult>,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var stagedDir by remember(module.id) { mutableStateOf<File?>(null) }
    var loadError by remember(module.id) { mutableStateOf<String?>(null) }
    var isFullScreen by remember { mutableStateOf(false) }
    var webViewRef by remember { mutableStateOf<WebView?>(null) }
    var pendingFileCallback by remember { mutableStateOf<ValueCallback<Array<Uri>>?>(null) }
    var execApproved by remember(module.id) { mutableStateOf(false) }
    var pendingExecApproval by remember(module.id) { mutableStateOf<Pair<String, CompletableDeferred<Boolean>>?>(null) }
    val execApprovalLock = remember(module.id) { kotlinx.coroutines.sync.Mutex() }
    val fileChooserLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        pendingFileCallback?.onReceiveValue(if (uri != null) arrayOf(uri) else null)
        pendingFileCallback = null
    }

    LaunchedEffect(module.id) {
        val dest = File(context.cacheDir, "webui/${module.id}")
        when (val res = onStageWebroot(dest)) {
            is BridgeResult.Success -> stagedDir = res.data
            is BridgeResult.Error -> loadError = res.message
        }
    }

    BackHandler {
        val wv = webViewRef
        if (wv != null && wv.canGoBack()) {
            wv.goBack()
        } else {
            onDismiss()
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = colors.surface0,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .then(
                    if (isFullScreen) {
                        Modifier
                    } else {
                        Modifier
                            .windowInsetsPadding(WindowInsets.systemBars.union(WindowInsets.displayCutout))
                            .imePadding()
                    },
                ),
            contentAlignment = Alignment.Center,
        ) {
            when {
                loadError != null -> {
                    Text(
                        text = loadError ?: "WebUI 加载失败",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.statusDanger,
                        modifier = Modifier.padding(24.dp),
                    )
                }
                stagedDir == null -> CircularProgressIndicator(color = colors.primary)
                else -> {
                    val rootDir = stagedDir!!
                    AndroidView(
                        modifier = Modifier.fillMaxSize(),
                        factory = { ctx ->
                            WebView(ctx).apply {
                                layoutParams = ViewGroup.LayoutParams(
                                    ViewGroup.LayoutParams.MATCH_PARENT,
                                    ViewGroup.LayoutParams.MATCH_PARENT,
                                )
                                setBackgroundColor(AndroidColor.TRANSPARENT)
                                settings.javaScriptEnabled = true
                                settings.domStorageEnabled = true
                                settings.setSupportZoom(WebUiDisplayPolicy.SUPPORT_ZOOM)
                                settings.builtInZoomControls = WebUiDisplayPolicy.BUILT_IN_ZOOM_CONTROLS
                                settings.displayZoomControls = WebUiDisplayPolicy.DISPLAY_ZOOM_CONTROLS
                                settings.useWideViewPort = WebUiDisplayPolicy.USE_WIDE_VIEWPORT
                                settings.loadWithOverviewMode = WebUiDisplayPolicy.LOAD_WITH_OVERVIEW_MODE
                                settings.textZoom = WebUiDisplayPolicy.TEXT_ZOOM
                                var multiTouchGesture = false
                                setOnTouchListener { _, event ->
                                    when {
                                        shouldBlockWebUiMultiTouch(event.actionMasked, event.pointerCount) -> {
                                            multiTouchGesture = true
                                            true
                                        }
                                        multiTouchGesture -> {
                                            if (event.actionMasked == MotionEvent.ACTION_UP ||
                                                event.actionMasked == MotionEvent.ACTION_CANCEL
                                            ) {
                                                multiTouchGesture = false
                                            }
                                            true
                                        }
                                        else -> false
                                    }
                                }
                                settings.allowFileAccess = false
                                settings.allowContentAccess = false
                                @Suppress("DEPRECATION")
                                settings.allowFileAccessFromFileURLs = false
                                @Suppress("DEPRECATION")
                                settings.allowUniversalAccessFromFileURLs = false
                                settings.setSupportMultipleWindows(false)
                                settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW

                                        val webView = this
                                        val bridge = object {
                                            @JavascriptInterface
                                            fun exec(cmd: String, callback: String) {
                                                exec(cmd, "{}", callback)
                                            }

                                            @JavascriptInterface
                                            fun exec(cmd: String, @Suppress("UNUSED_PARAMETER") options: String, callback: String) {
                                                if (!WEBUI_CALLBACK_RE.matches(callback)) return
                                                scope.launch(Dispatchers.IO) {
                                                    val urlDeferred = CompletableDeferred<String?>()
                                                    post { urlDeferred.complete(webView.url) }
                                                    val currentUrl = urlDeferred.await()
                                                    if (!isTrustedWebUiUrlString(currentUrl)) {
                                                        post {
                                                            if (isTrustedWebUiUrlString(webView.url)) {
                                                                val js = "window[${JSONObject.quote(callback)}] && window[${JSONObject.quote(callback)}](1, \"\", \"blocked: untrusted origin\");"
                                                                evaluateJavascript(js, null)
                                                            }
                                                        }
                                                        return@launch
                                                    }
                                                    if (!execApproved) {
                                                        val approved = execApprovalLock.withLock {
                                                            if (execApproved) {
                                                                true
                                                            } else {
                                                                val deferred = CompletableDeferred<Boolean>()
                                                                post { pendingExecApproval = cmd to deferred }
                                                                deferred.await().also { ok ->
                                                                    if (ok) execApproved = true
                                                                }
                                                            }
                                                        }
                                                        if (!approved) {
                                                            post {
                                                                if (isTrustedWebUiUrlString(webView.url)) {
                                                                    val js = "window[${JSONObject.quote(callback)}] && window[${JSONObject.quote(callback)}](1, \"\", \"denied by user\");"
                                                                    evaluateJavascript(js, null)
                                                                }
                                                            }
                                                            return@launch
                                                        }
                                                    }
                                                    val res = onExecShell(cmd)
                                                    val (rc, out, err) = when (res) {
                                                        is BridgeResult.Success -> Triple(res.data.exitCode, res.data.stdout, res.data.stderr)
                                                        is BridgeResult.Error -> Triple(1, "", res.message)
                                                    }
                                                    post {
                                                        if (isTrustedWebUiUrlString(webView.url)) {
                                                            val js = "window[${JSONObject.quote(callback)}] && window[${JSONObject.quote(callback)}]($rc, ${JSONObject.quote(out)}, ${JSONObject.quote(err)});"
                                                            evaluateJavascript(js, null)
                                                        }
                                                    }
                                                }
                                            }

                                            @JavascriptInterface
                                            fun toast(msg: String) {
                                                post {
                                                    if (isTrustedWebUiUrlString(webView.url)) {
                                                        Toast.makeText(ctx, msg, Toast.LENGTH_SHORT).show()
                                                    }
                                                }
                                            }

                                            @JavascriptInterface
                                            fun fullScreen(enable: Boolean) {
                                                post {
                                                    if (isTrustedWebUiUrlString(webView.url)) {
                                                        isFullScreen = enable
                                                    }
                                                }
                                            }

                                            @JavascriptInterface
                                            fun moduleInfo(): String = JSONObject()
                                                .put("id", module.id)
                                                .put("name", module.name)
                                                .put("version", module.version)
                                                .put("moduleDir", "/data/adb/phaseroot/modules/${module.id}")
                                                .toString()
                                        }
                                        addJavascriptInterface(bridge, "ksu")
                                        webChromeClient = object : WebChromeClient() {
                                            override fun onShowFileChooser(
                                                view: WebView?,
                                                filePathCallback: ValueCallback<Array<Uri>>?,
                                                params: FileChooserParams?,
                                            ): Boolean {
                                                pendingFileCallback?.onReceiveValue(null)
                                                pendingFileCallback = filePathCallback
                                                val mimeTypes = params?.acceptTypes
                                                    ?.mapNotNull { it.trim().substringBefore(';').takeIf { t -> t.contains('/') } }
                                                    ?.toTypedArray()
                                                    ?.takeIf { it.isNotEmpty() }
                                                    ?: arrayOf("*/*")
                                                return runCatching {
                                                    fileChooserLauncher.launch(mimeTypes)
                                                    true
                                                }.getOrElse {
                                                    pendingFileCallback = null
                                                    filePathCallback?.onReceiveValue(null)
                                                    false
                                                }
                                            }
                                        }
                                        webViewClient = object : WebViewClient() {
                                            override fun shouldOverrideUrlLoading(
                                                view: WebView?,
                                                request: WebResourceRequest?,
                                            ): Boolean {
                                                return !isTrustedWebUiUri(request?.url)
                                            }

                                            override fun shouldInterceptRequest(
                                                view: WebView?,
                                                request: WebResourceRequest?,
                                            ): WebResourceResponse {
                                                val url = request?.url
                                                if (!isTrustedWebUiUri(url)) {
                                                    return WebResourceResponse(
                                                        "text/plain",
                                                        "utf-8",
                                                        403,
                                                        "Forbidden",
                                                        emptyMap(),
                                                        ByteArrayInputStream(ByteArray(0)),
                                                    )
                                                }
                                                val path = url?.path.orEmpty()
                                                if (path.startsWith("/__pr_icon/")) {
                                                    val pkg = path.removePrefix("/__pr_icon/").substringBefore('?')
                                                    if (!ICON_PKG_RE.matches(pkg)) {
                                                        return WebResourceResponse(
                                                            "text/plain",
                                                            "utf-8",
                                                            400,
                                                            "Bad Request",
                                                            emptyMap(),
                                                            ByteArrayInputStream(ByteArray(0)),
                                                        )
                                                    }
                                                    val png = renderAppIconPng(ctx, pkg)
                                                    return if (png != null) {
                                                        WebResourceResponse(
                                                            "image/png",
                                                            null,
                                                            200,
                                                            "OK",
                                                            mapOf("Cache-Control" to "max-age=3600"),
                                                            ByteArrayInputStream(png),
                                                        )
                                                    } else {
                                                        WebResourceResponse(
                                                            "text/plain",
                                                            "utf-8",
                                                            404,
                                                            "Not Found",
                                                            emptyMap(),
                                                            ByteArrayInputStream(ByteArray(0)),
                                                        )
                                                    }
                                                }
                                                val target = resolveSafeWebUiAsset(rootDir, url?.path)
                                                    ?: return WebResourceResponse(
                                                        "text/plain",
                                                        "utf-8",
                                                        404,
                                                        "Not Found",
                                                        emptyMap(),
                                                        ByteArrayInputStream(ByteArray(0)),
                                                    )
                                                val mime = mimeFor(target.name)
                                                val headers = if (mime == "text/html") {
                                                    mapOf("Content-Security-Policy" to WEBUI_CSP)
                                                } else {
                                                    emptyMap()
                                                }
                                                return WebResourceResponse(
                                                    mime,
                                                    "utf-8",
                                                    200,
                                                    "OK",
                                                    headers,
                                                    FileInputStream(target),
                                                )
                                            }
                                        }
                                        webViewRef = this
                                        loadUrl("$WEBUI_ORIGIN/index.html")
                                    }
                                },
                                onRelease = { it.destroy() },
                            )
                        }
                    }
                }
            }

    pendingExecApproval?.let { (cmd, deferred) ->
        val preview = if (cmd.length > 240) cmd.take(240) + "…" else cmd
        AlertDialog(
            onDismissRequest = {
                pendingExecApproval = null
                if (!deferred.isCompleted) deferred.complete(false)
            },
            title = { Text("允许模块执行 Shell 命令？") },
            text = {
                Text("模块 ${module.name.ifBlank { module.id }} 的 WebUI 请求执行：\n\n$preview\n\n本次允许将在当前 WebUI 会话内生效。")
            },
            dismissButton = {
                TextButton(onClick = {
                    pendingExecApproval = null
                    if (!deferred.isCompleted) deferred.complete(false)
                }) {
                    Text("拒绝")
                }
            },
            confirmButton = {
                Button(onClick = {
                    pendingExecApproval = null
                    if (!deferred.isCompleted) deferred.complete(true)
                }) {
                    Text("允许本次会话")
                }
            },
        )
    }
}

private val ICON_PKG_RE = Regex("^[A-Za-z0-9_.]+$")
internal val WEBUI_CALLBACK_RE = Regex("^[A-Za-z0-9_$]{1,128}$")
private val iconCache = LruCache<String, ByteArray>(128)

private fun renderAppIconPng(context: android.content.Context, pkg: String): ByteArray? {
    iconCache.get(pkg)?.let { return it }
    return try {
        val drawable = context.packageManager.getApplicationIcon(pkg)
        val bmp = AppIconCache.renderDrawableToBitmap(drawable, 96) ?: return null
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        bmp.recycle()
        val bytes = out.toByteArray()
        iconCache.put(pkg, bytes)
        bytes
    } catch (_: Throwable) {
        null
    }
}

private fun mimeFor(name: String): String = when (name.substringAfterLast('.', "").lowercase()) {
    "html", "htm" -> "text/html"
    "js", "mjs" -> "application/javascript"
    "css" -> "text/css"
    "json" -> "application/json"
    "svg" -> "image/svg+xml"
    "png" -> "image/png"
    "jpg", "jpeg" -> "image/jpeg"
    "woff2" -> "font/woff2"
    "wasm" -> "application/wasm"
    else -> "application/octet-stream"
}
