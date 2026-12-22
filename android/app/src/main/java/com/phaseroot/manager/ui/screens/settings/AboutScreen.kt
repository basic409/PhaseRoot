// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.BuildConfig
import com.phaseroot.manager.R
import com.phaseroot.manager.ui.components.AntCard
import com.phaseroot.manager.ui.components.AntDivider
import com.phaseroot.manager.ui.components.PhaseRootMark
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private const val REPO_URL = "https://github.com/basic409/PhaseRoot"
private const val AUTHOR_URL = "https://github.com/basic409"
private const val ISSUES_URL = "$REPO_URL/issues"
private const val RELEASES_URL = "$REPO_URL/releases"
private const val AVATAR_URL = "https://avatars.githubusercontent.com/u/198170029?v=4&s=192"
private const val AVATAR_MIRROR_URL = "https://gh-proxy.com/https://avatars.githubusercontent.com/u/198170029?v=4&s=192"

@Composable
fun AboutScreen(
    isExpandedWidth: Boolean = false,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val bottomSpace = if (isExpandedWidth) 28.dp else 108.dp
    var copiedVersion by remember { mutableStateOf(false) }
    val bundledAvatar = remember(context) {
        runCatching {
            BitmapFactory.decodeResource(context.resources, R.drawable.avatar_basic409)?.asImageBitmap()
        }.getOrNull()
    }
    var avatar by remember { mutableStateOf(bundledAvatar) }

    BackHandler(onBack = onBack)

    LaunchedEffect(Unit) {
        val loaded = withContext(Dispatchers.IO) { loadDeveloperAvatar(context) }
        if (loaded != null) avatar = loaded
    }

    LaunchedEffect(copiedVersion) {
        if (copiedVersion) {
            delay(1500L)
            copiedVersion = false
        }
    }

    val openUrl: (String) -> Unit = { url ->
        runCatching {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.surface0),
    ) {
        // Top navigation bar matching app-wide header rhythm
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = if (isExpandedWidth) 20.dp else 16.dp,
                    vertical = if (isExpandedWidth) 14.dp else 12.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Surface(
                onClick = onBack,
                shape = CircleShape,
                color = colors.surface1,
                tonalElevation = 0.dp,
                shadowElevation = 2.dp,
                border = null,
                modifier = Modifier
                    .size(36.dp)
                    .pressScale(),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = "返回设置",
                        tint = colors.textPrimary,
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
            Text(
                text = "关于 PhaseRoot",
                style = MaterialTheme.typography.headlineSmall,
                color = colors.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = 2.dp,
                bottom = bottomSpace,
            ),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // 1. Hero Brand & Version Card
            item(key = "about_hero") {
                StaggeredEntrance(index = 0, animate = true) {
                    AntCard(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(20.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Surface(
                                shape = RoundedCornerShape(18.dp),
                                color = colors.surface2,
                                tonalElevation = 0.dp,
                                shadowElevation = 0.dp,
                                border = null,
                                modifier = Modifier.size(64.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    PhaseRootMark(size = 34.dp, tint = colors.textPrimary)
                                }
                            }
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = "PhaseRoot",
                                    style = MaterialTheme.typography.headlineSmall.copy(fontWeight = FontWeight.SemiBold),
                                    color = colors.textPrimary,
                                )
                                Text(
                                    text = "新一代 Android 内核权限与模块架构",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                            Surface(
                                onClick = {
                                    val info = "PhaseRoot v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}) · ${BuildConfig.APPLICATION_ID}"
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("PhaseRoot 版本信息", info))
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    copiedVersion = true
                                },
                                shape = RoundedCornerShape(999.dp),
                                color = colors.surface2,
                                tonalElevation = 0.dp,
                                shadowElevation = 0.dp,
                                border = null,
                                modifier = Modifier.pressScale(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        text = "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE}) · arm64-v8a",
                                        style = PhaseRootMonoStyle,
                                        color = colors.textSecondary,
                                    )
                                    AnimatedContent(
                                        targetState = copiedVersion,
                                        transitionSpec = {
                                            (fadeIn(MotionSpecs.standardTween(150)) + scaleIn(initialScale = 0.8f)) togetherWith
                                                (fadeOut(MotionSpecs.standardTween(100)) + scaleOut(targetScale = 0.8f))
                                        },
                                        label = "about_copy_ver",
                                    ) { copied ->
                                        Icon(
                                            imageVector = if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                            contentDescription = "复制版本信息",
                                            tint = if (copied) colors.statusActive else colors.textSecondary,
                                            modifier = Modifier.size(13.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2. Author & Maintainer Card
            item(key = "about_author") {
                StaggeredEntrance(index = 1, animate = true) {
                    AboutSectionCard(title = "开发者") {
                        val devInteraction = remember { MutableInteractionSource() }
                        val devPressed by devInteraction.collectIsPressedAsState()
                        val devPressBg by animateColorAsState(
                            targetValue = if (devPressed) colors.surface1.copy(alpha = 0.85f) else colors.surface1.copy(alpha = 0f),
                            animationSpec = tween(MotionSpecs.REDUCED_FADE_MS),
                            label = "about_dev_press",
                        )
                        Surface(
                            shape = RoundedCornerShape(14.dp),
                            color = colors.surface2,
                            tonalElevation = 0.dp,
                            shadowElevation = 0.dp,
                            border = null,
                            modifier = Modifier
                                .fillMaxWidth()
                                .pressScale(pressedScale = 0.985f),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .drawBehind { drawRect(devPressBg) }
                                    .clickable(
                                        interactionSource = devInteraction,
                                        indication = null,
                                    ) { openUrl(AUTHOR_URL) }
                                    .padding(14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Surface(
                                    shape = CircleShape,
                                    color = colors.surface1,
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                    modifier = Modifier.size(48.dp),
                                ) {
                                    val currentAvatar = avatar
                                    if (currentAvatar != null) {
                                        Image(
                                            bitmap = currentAvatar,
                                            contentDescription = "basic409 头像",
                                            contentScale = ContentScale.Crop,
                                            modifier = Modifier
                                                .fillMaxSize()
                                                .clip(CircleShape),
                                        )
                                    } else {
                                        Box(contentAlignment = Alignment.Center) {
                                            Text(
                                                text = "B4",
                                                style = PhaseRootMonoStyle.copy(fontWeight = FontWeight.SemiBold),
                                                color = colors.textPrimary,
                                            )
                                        }
                                    }
                                }
                                Column(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    ) {
                                        Text(
                                            text = "basic409",
                                            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                                            color = colors.textPrimary,
                                        )
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = colors.surface1,
                                            border = null,
                                        ) {
                                            Text(
                                                text = "Author",
                                                style = PhaseRootMonoStyle,
                                                color = colors.textSecondary,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                            )
                                        }
                                    }
                                    Text(
                                        text = "PhaseRoot 核心架构设计与维护",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.textSecondary,
                                    )
                                    Text(
                                        text = "github.com/basic409",
                                        style = PhaseRootMonoStyle,
                                        color = colors.primary,
                                    )
                                }
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                                    contentDescription = "打开开发者 GitHub 主页",
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    }
                }
            }

            // 3. Architecture Highlights
            item(key = "about_arch") {
                StaggeredEntrance(index = 2, animate = true) {
                    AboutSectionCard(title = "核心架构") {
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            AboutFeatureRow(
                                icon = Icons.Rounded.AutoFixHigh,
                                title = "原厂 boot 镜像直修",
                                description = "离线解析并修补原厂 boot.img，不改动 init_boot / ramdisk，不加载外部 .ko 模块。",
                            )
                            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                            AboutFeatureRow(
                                icon = Icons.Rounded.Shield,
                                title = "Subject View Emulation (SVE)",
                                description = "授权表、视图表与管理树按 UID 解耦，未授权应用保持原厂级运行表面。",
                            )
                            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                            AboutFeatureRow(
                                icon = Icons.Rounded.Key,
                                title = "独立密钥鉴权与防重放",
                                description = "设备口令派生双密钥树，EL1 两阶段 HMAC-SHA256 握手，默认 fail-closed。",
                            )
                            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                            AboutFeatureRow(
                                icon = Icons.Rounded.Extension,
                                title = "用户态模块生态 (ABI v2)",
                                description = "支持独立能力掩码、SELinux 域策略切换、依赖拓扑解析与安全 WebUI 承载。",
                            )
                        }
                    }
                }
            }

            // 4. Build & Spec Grid (Strictly Symmetric 1f | 1f)
            item(key = "about_specs") {
                StaggeredEntrance(index = 3, animate = true) {
                    AboutSectionCard(title = "构建与规格") {
                        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                AboutSpecCell(
                                    label = "应用版本",
                                    value = "v${BuildConfig.VERSION_NAME} (#${BuildConfig.VERSION_CODE})",
                                    modifier = Modifier.weight(1f),
                                )
                                AboutSpecCell(
                                    label = "构建类型",
                                    value = BuildConfig.BUILD_TYPE,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                AboutSpecCell(
                                    label = "目标架构",
                                    value = "AArch64 · GKI 5.10–6.6",
                                    modifier = Modifier.weight(1f),
                                )
                                AboutSpecCell(
                                    label = "模块接口",
                                    value = "Module ABI v2",
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                AboutSpecCell(
                                    label = "内核实现",
                                    value = "Rust (no_std, EL1)",
                                    modifier = Modifier.weight(1f),
                                )
                                AboutSpecCell(
                                    label = "开源协议",
                                    value = "GPL-2.0-only",
                                    modifier = Modifier.weight(1f),
                                )
                            }
                            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                            AboutSpecCell(
                                label = "应用包名",
                                value = BuildConfig.APPLICATION_ID,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                }
            }

            // 5. Open Source & Links (Symmetric 2x2 Action Grid)
            item(key = "about_links") {
                StaggeredEntrance(index = 4, animate = true) {
                    AboutSectionCard(title = "开源与链接") {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { openUrl(REPO_URL) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp)
                                        .pressScale(),
                                    shape = RoundedCornerShape(14.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Code,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("GitHub 仓库", style = MaterialTheme.typography.labelMedium, maxLines = 1)
                                }
                                OutlinedButton(
                                    onClick = { openUrl(RELEASES_URL) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp)
                                        .pressScale(),
                                    shape = RoundedCornerShape(14.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Security,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("发布版本", style = MaterialTheme.typography.labelMedium, maxLines = 1)
                                }
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                OutlinedButton(
                                    onClick = { openUrl(ISSUES_URL) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp)
                                        .pressScale(),
                                    shape = RoundedCornerShape(14.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Text("问题反馈", style = MaterialTheme.typography.labelMedium, maxLines = 1)
                                }
                                OutlinedButton(
                                    onClick = { openUrl(AUTHOR_URL) },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp)
                                        .pressScale(),
                                    shape = RoundedCornerShape(14.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Text("开发者主页", style = MaterialTheme.typography.labelMedium, maxLines = 1)
                                }
                            }
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = "PhaseRoot 基于 GNU General Public License v2.0 (GPL-2.0-only) 开源发布。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.statusMuted,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AboutSectionCard(
    title: String,
    content: @Composable () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = colors.textSecondary,
            modifier = Modifier.padding(start = 4.dp),
        )
        AntCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            contentPadding = PaddingValues(16.dp),
        ) {
            Box(modifier = Modifier.fillMaxWidth()) {
                content()
            }
        }
    }
}

@Composable
private fun AboutFeatureRow(
    icon: ImageVector,
    title: String,
    description: String,
) {
    val colors = PhaseRootThemeTokens.colors
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = colors.surface2,
            border = null,
            modifier = Modifier.size(34.dp),
        ) {
            Box(contentAlignment = Alignment.Center) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = colors.textPrimary,
                    modifier = Modifier.size(17.dp),
                )
            }
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = colors.textPrimary,
            )
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
        }
    }
}

@Composable
private fun AboutSpecCell(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    Column(modifier = modifier) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = colors.statusMuted,
        )
        Spacer(modifier = Modifier.height(2.dp))
        Text(
            text = value,
            style = PhaseRootMonoStyle,
            color = colors.textPrimary,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private fun loadDeveloperAvatar(context: Context): ImageBitmap? {
    val cacheFile = File(context.cacheDir, "avatar_basic409.img")
    if (cacheFile.exists() && cacheFile.length() > 0L) {
        runCatching { BitmapFactory.decodeFile(cacheFile.absolutePath) }.getOrNull()?.let {
            return it.asImageBitmap()
        }
    }
    for (url in listOf(AVATAR_URL, AVATAR_MIRROR_URL)) {
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                instanceFollowRedirects = true
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("User-Agent", "PhaseRootManager/${BuildConfig.VERSION_NAME}")
            }
            if (conn.responseCode in 200..299) {
                val bytes = conn.inputStream.use { it.readBytes() }
                if (bytes.isNotEmpty()) {
                    val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                    if (bmp != null) {
                        runCatching { cacheFile.writeBytes(bytes) }
                        return bmp.asImageBitmap()
                    }
                }
            }
        } catch (_: Throwable) {
            // Try next candidate
        } finally {
            conn?.disconnect()
        }
    }
    return null
}
