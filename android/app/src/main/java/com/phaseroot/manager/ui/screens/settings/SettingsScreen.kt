// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phaseroot.manager.BuildConfig
import com.phaseroot.manager.data.bridge.ClientEnrollmentKey
import com.phaseroot.manager.data.model.ThemeMode
import com.phaseroot.manager.ui.components.PhaseRootSegmentedControl
import com.phaseroot.manager.ui.components.PhaseRootSnackbarHost
import com.phaseroot.manager.ui.components.PhaseRootSwitch
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel,
    isExpandedWidth: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    var entranceSettled by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (!entranceSettled) {
            delay(380L)
            entranceSettled = true
        }
    }

    val exportClientKey = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/x-pem-file"),
    ) { uri ->
        if (uri != null) scope.launch {
            val result = try {
                withContext(Dispatchers.IO) {
                    val pem = ClientEnrollmentKey.exportPublicPem()
                    checkNotNull(resolver.openOutputStream(uri, "wt")).use {
                        it.write(pem.toByteArray(Charsets.US_ASCII))
                    }
                }
                "客户端公钥已导出，可交给安装管理员登记"
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                "导出失败，请检查密钥库和文件位置（${e.javaClass.simpleName}）"
            }
            snackbarHostState.showSnackbar(result)
        }
    }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearSnackbar()
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = colors.surface0,
        snackbarHost = {
            PhaseRootSnackbarHost(
                hostState = snackbarHostState,
                isExpandedWidth = isExpandedWidth,
            )
        },
    ) { innerPadding ->
        val bottomSpace = if (isExpandedWidth) 28.dp else 108.dp
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
            contentPadding = PaddingValues(
                start = 16.dp,
                end = 16.dp,
                top = 16.dp,
                bottom = bottomSpace,
            ),
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            item(key = "header") {
                Text(
                    text = "设置",
                    style = MaterialTheme.typography.headlineSmall,
                    color = colors.textPrimary,
                    modifier = Modifier.padding(start = 4.dp),
                )
            }

            item(key = "appearance_section") {
                StaggeredEntrance(index = 0, animate = !entranceSettled) {
                    SettingsGroup(title = "外观") {
                        Text(
                            text = "主题模式",
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.textPrimary,
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        val orderedModes = listOf(ThemeMode.DARK, ThemeMode.LIGHT, ThemeMode.SYSTEM)
                        val selectedIdx = orderedModes.indexOf(state.appPreferences.themeMode).coerceAtLeast(0)
                        PhaseRootSegmentedControl(
                            options = listOf("深色", "浅色", "跟随系统"),
                            selectedIndex = selectedIdx,
                            onSelect = { viewModel.setThemeMode(orderedModes[it]) },
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(10.dp))
                        SettingToggleRow(
                            title = "减弱动效",
                            subtitle = "关闭位移动画与弹性缩放，仅保留淡入淡出效果",
                            checked = state.appPreferences.reducedMotion,
                            onCheckedChange = viewModel::setReducedMotion,
                        )
                    }
                }
            }

            item(key = "experimental_section") {
                StaggeredEntrance(index = 1, animate = !entranceSettled) {
                    SettingsGroup(title = "实验性功能") {
                        SettingToggleRow(
                            title = "SVE",
                            subtitle = "为指定未授权应用提供独立视图与隐私隔离，开启后可在「授权」页按应用配置。",
                            checked = state.sveStatus.enabled,
                            isBusy = state.isSveBusy,
                            onCheckedChange = {
                                if (!state.isSveBusy) viewModel.setSveEnabled(it)
                            },
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        val statusText = when {
                            state.isSveBusy -> "正在切换 SVE..."
                            state.sveStatus.enabled && state.sveStatus.runtimeUids.size != state.sveStatus.uids.size ->
                                "已开启 · 内核生效 ${state.sveStatus.runtimeUids.size} / 共配置 ${state.sveStatus.uids.size} 个应用"
                            state.sveStatus.enabled -> "已开启 · 正在保护 ${state.sveStatus.runtimeUids.size} 个应用"
                            else -> "未开启"
                        }
                        val statusColor by animateColorAsState(
                            targetValue = if (state.sveStatus.enabled) MaterialTheme.colorScheme.primary else colors.textSecondary,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                            label = "sve_status_color",
                        )
                        Crossfade(
                            targetState = statusText,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
                            label = "sve_status_text",
                        ) { text ->
                            Text(
                                text = text,
                                style = PhaseRootMonoStyle,
                                color = statusColor,
                            )
                        }
                    }
                }
            }

            item(key = "env_section") {
                StaggeredEntrance(index = 2, animate = !entranceSettled) {
                    SettingsGroup(title = "环境隐藏") {
                        val bootPropSubtitle = when {
                            state.bootPropStatus.persisted && state.bootPropStatus.hardened ->
                                "已生效 · 引导状态已对齐"
                            state.bootPropStatus.persisted && !state.bootPropStatus.hardened -> {
                                val diag = buildList {
                                    if (state.bootPropStatus.flashLocked.isNotBlank()) add("locked=${state.bootPropStatus.flashLocked}")
                                    if (state.bootPropStatus.verifiedBootState.isNotBlank()) add("vbs=${state.bootPropStatus.verifiedBootState}")
                                    if (state.bootPropStatus.vbmetaState.isNotBlank()) add("vbmeta=${state.bootPropStatus.vbmetaState}")
                                    if (state.bootPropStatus.verityMode.isNotBlank()) add("verity=${state.bootPropStatus.verityMode}")
                                }.joinToString(" · ")
                                if (diag.isNotBlank()) {
                                    "已开启持久化，但部分属性尚未生效（$diag），可点击重试"
                                } else {
                                    "已开启持久化，但部分属性尚未生效，可点击重试"
                                }
                            }
                            state.bootPropStatus.hardened ->
                                "本次运行有效 · 重启后恢复默认"
                            else -> {
                                val diag = buildList {
                                    if (state.bootPropStatus.flashLocked.isNotBlank()) add("locked=${state.bootPropStatus.flashLocked}")
                                    if (state.bootPropStatus.verifiedBootState.isNotBlank()) add("vbs=${state.bootPropStatus.verifiedBootState}")
                                    if (state.bootPropStatus.vbmetaState.isNotBlank()) add("vbmeta=${state.bootPropStatus.vbmetaState}")
                                    if (state.bootPropStatus.verityMode.isNotBlank()) add("verity=${state.bootPropStatus.verityMode}")
                                }.joinToString(" · ")
                                if (diag.isNotBlank()) {
                                    "保持系统引导状态属性一致（当前 $diag）"
                                } else {
                                    "保持系统引导状态属性一致，降低环境检测干扰。"
                                }
                            }
                        }
                        SettingToggleRow(
                            title = "Bootloader 属性隐藏",
                            subtitle = bootPropSubtitle,
                            checked = state.bootPropStatus.persisted,
                            isBusy = state.isPropBusy,
                            onCheckedChange = {
                                if (!state.isPropBusy) viewModel.setBootPropHardened(it)
                            },
                        )
                        if (state.bootPropStatus.persisted && !state.bootPropStatus.hardened && !state.isPropBusy) {
                            TextButton(
                                onClick = viewModel::reapplyBootProps,
                                modifier = Modifier.pressScale(),
                            ) {
                                Text("立即重试对齐")
                            }
                        }
                    }
                }
            }

            item(key = "client_enrollment") {
                StaggeredEntrance(index = 3, animate = !entranceSettled) {
                    SettingsGroup(title = "客户端公钥") {
                        Text(
                            "导出本机公钥文件，用于设备登记。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                        TextButton(
                            onClick = { exportClientKey.launch("phaseroot-client-public.pem") },
                            modifier = Modifier.pressScale(),
                        ) {
                            Text("导出公钥")
                        }
                    }
                }
            }

            item(key = "about_section") {
                StaggeredEntrance(index = 4, animate = !entranceSettled) {
                    SettingsGroup(title = "关于") {
                        Text(
                            text = "PhaseRoot v${BuildConfig.VERSION_NAME}",
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.textPrimary,
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "无感内核权限管理 · 模块环境 · 隔离视图",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "架构：arm64-v8a · 协议：GPL-2.0-only",
                            style = PhaseRootMonoStyle,
                            color = colors.statusMuted,
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(6.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            TextButton(
                                onClick = viewModel::checkForUpdates,
                                enabled = !state.isCheckingUpdate,
                                modifier = Modifier.pressScale(enabled = !state.isCheckingUpdate),
                            ) {
                                if (state.isCheckingUpdate) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(14.dp),
                                        strokeWidth = 2.dp,
                                        color = colors.primary,
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("检查中…")
                                } else {
                                    Text("检查更新")
                                }
                            }
                            TextButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/basic409/PhaseRoot")))
                                    }
                                },
                                modifier = Modifier.pressScale(),
                            ) {
                                Text("GitHub 仓库")
                            }
                            TextButton(
                                onClick = {
                                    runCatching {
                                        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/basic409/PhaseRoot/issues")))
                                    }
                                },
                                modifier = Modifier.pressScale(),
                            ) {
                                Text("问题反馈")
                            }
                        }
                        state.updateCheckStatusText?.let { msg ->
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = msg,
                                style = PhaseRootMonoStyle,
                                color = colors.statusActive,
                            )
                        }
                        state.updateCheckResult?.takeIf { it.hasUpdate }?.let { info ->
                            Spacer(modifier = Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                androidx.compose.material3.Button(
                                    onClick = {
                                        val target = info.apkDownloadUrl ?: info.htmlUrl
                                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(target))) }
                                    },
                                    modifier = Modifier.pressScale(),
                                ) {
                                    Text("下载 ${info.tagName}")
                                }
                                TextButton(
                                    onClick = {
                                        runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(info.htmlUrl))) }
                                    },
                                    modifier = Modifier.pressScale(),
                                ) {
                                    Text("发布页")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsGroup(
    title: String,
    content: @Composable () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val rimBrush = remember(colors.isDark, colors.outlineSubtle) {
        if (colors.isDark) {
            androidx.compose.ui.graphics.Brush.verticalGradient(
                listOf(
                    androidx.compose.ui.graphics.Color.White.copy(alpha = 0.09f),
                    colors.outlineSubtle.copy(alpha = 0.55f),
                ),
            )
        } else {
            androidx.compose.ui.graphics.Brush.verticalGradient(listOf(colors.outlineSubtle, colors.outlineSubtle))
        }
    }
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium,
            color = colors.textSecondary,
            modifier = Modifier.padding(start = 6.dp, bottom = 8.dp),
        )
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(22.dp),
            color = colors.surface1,
            border = BorderStroke(1.dp, rimBrush),
            tonalElevation = 0.dp,
            shadowElevation = 0.dp,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
            ) {
                content()
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SettingToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    isBusy: Boolean = false,
    onCheckedChange: (Boolean) -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val pressBg by animateColorAsState(
        targetValue = if (isPressed && !isBusy) colors.surface2.copy(alpha = 0.7f) else androidx.compose.ui.graphics.Color.Transparent,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "setting_row_press_bg",
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(pressBg)
            .clickable(
                enabled = !isBusy,
                interactionSource = interactionSource,
                indication = null,
            ) {
                val next = !checked
                haptic.performHapticFeedback(
                    if (next) HapticFeedbackType.LongPress else HapticFeedbackType.TextHandleMove,
                )
                onCheckedChange(next)
            }
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.textPrimary,
                )
                AnimatedVisibility(
                    visible = isBusy,
                    enter = fadeIn(MotionSpecs.standardTween(180)),
                    exit = fadeOut(MotionSpecs.fastExitTween(150)),
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(13.dp),
                        strokeWidth = 1.8.dp,
                        color = colors.primary,
                    )
                }
            }
            Spacer(modifier = Modifier.height(2.dp))
            Crossfade(
                targetState = subtitle,
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
                label = "setting_row_subtitle",
            ) { text ->
                Text(
                    text = text,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            }
        }
        Spacer(modifier = Modifier.width(12.dp))
        PhaseRootSwitch(
            checked = checked,
            enabled = !isBusy,
            onCheckedChange = onCheckedChange,
            activeTrackColor = colors.primary,
            contentDescriptionText = title,
        )
    }
}
