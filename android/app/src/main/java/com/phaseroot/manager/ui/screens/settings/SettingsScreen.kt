// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phaseroot.manager.BuildConfig
import com.phaseroot.manager.data.bridge.ClientEnrollmentKey
import com.phaseroot.manager.data.model.ThemeMode
import com.phaseroot.manager.ui.components.AntCard
import com.phaseroot.manager.ui.components.AntDivider
import com.phaseroot.manager.ui.components.MarkdownText
import com.phaseroot.manager.ui.components.PhaseRootMark
import com.phaseroot.manager.ui.components.PhaseRootSegmentedControl
import com.phaseroot.manager.util.AppUpdatePhase
import com.phaseroot.manager.util.GitHubUpdateChecker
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

private enum class SettingsSubPage {
    NONE,
    SVE,
    ABOUT,
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    viewModel: SettingsViewModel,
    isExpandedWidth: Boolean = false,
    modifier: Modifier = Modifier,
    onOpenUninstall: () -> Unit = {},
    onNavigateToSuperuser: () -> Unit = {},
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val snackbarHostState = remember { SnackbarHostState() }
    val context = LocalContext.current
    val resolver = context.contentResolver
    val scope = rememberCoroutineScope()
    var entranceSettled by rememberSaveable { mutableStateOf(false) }
    var activeSubPage by rememberSaveable { mutableStateOf(SettingsSubPage.NONE) }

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
        AnimatedContent(
            targetState = activeSubPage,
            transitionSpec = {
                if (reducedMotion) {
                    fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                        fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                } else if (targetState != SettingsSubPage.NONE) {
                    (slideInHorizontally(MotionSpecs.drawerTween(260)) { it / 4 } + fadeIn(MotionSpecs.standardTween(200))) togetherWith
                        (slideOutHorizontally(MotionSpecs.drawerTween(220)) { -it / 6 } + fadeOut(MotionSpecs.fastExitTween(140)))
                } else {
                    (slideInHorizontally(MotionSpecs.drawerTween(240)) { -it / 6 } + fadeIn(MotionSpecs.standardTween(180))) togetherWith
                        (slideOutHorizontally(MotionSpecs.drawerTween(220)) { it / 4 } + fadeOut(MotionSpecs.fastExitTween(140)))
                }
            },
            label = "settings_subpage_nav",
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) { subPage ->
            when (subPage) {
                SettingsSubPage.ABOUT -> AboutScreen(
                    isExpandedWidth = isExpandedWidth,
                    onBack = { activeSubPage = SettingsSubPage.NONE },
                )
                SettingsSubPage.SVE -> SveSettingsScreen(
                    status = state.sveStatus,
                    isBusy = state.isSveBusy,
                    isExpandedWidth = isExpandedWidth,
                    onBack = { activeSubPage = SettingsSubPage.NONE },
                    onToggleEnabled = viewModel::setSveEnabled,
                    onToggleAppops = { viewModel.updateSveConfig(appopsConfinement = it) },
                    onToggleObservationSettings = { viewModel.updateSveConfig(observationSettings = it) },
                    onToggleDecoySu = { viewModel.updateSveConfig(decoySu = it) },
                    onToggleKgslIsolation = { viewModel.updateSveConfig(kgslIsolation = it) },
                    onTogglePidClockIsolation = { viewModel.updateSveConfig(pidClockIsolation = it) },
                    onToggleOemBinderGuard = { viewModel.updateSveConfig(oemBinderGuard = it) },
                    onReconcile = viewModel::reconcileSveAll,
                    onPrune = viewModel::pruneSveArtifacts,
                    onManageApps = {
                        activeSubPage = SettingsSubPage.NONE
                        onNavigateToSuperuser()
                    },
                )
                SettingsSubPage.NONE -> {
        Column(
            modifier = Modifier.fillMaxSize(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        horizontal = if (isExpandedWidth) 20.dp else 16.dp,
                        vertical = if (isExpandedWidth) 14.dp else 12.dp,
                    ),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "设置",
                    style = MaterialTheme.typography.headlineSmall,
                    color = colors.textPrimary,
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
                        AntDivider()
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
                    val sveInteraction = remember { MutableInteractionSource() }
                    val svePressed by sveInteraction.collectIsPressedAsState()
                    val svePressBg by animateColorAsState(
                        targetValue = if (svePressed) colors.surface2.copy(alpha = 0.65f) else colors.surface2.copy(alpha = 0f),
                        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                        label = "sve_entry_press_bg",
                    )
                    Column(modifier = Modifier.fillMaxWidth()) {
                        Text(
                            text = "实验性功能",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.textSecondary,
                            modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
                        )
                        AntCard(
                            shape = RoundedCornerShape(18.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .pressScale(pressedScale = 0.985f),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .drawBehind { drawRect(svePressBg) }
                                    .clickable(
                                        interactionSource = sveInteraction,
                                        indication = null,
                                    ) { activeSubPage = SettingsSubPage.SVE }
                                    .padding(horizontal = 16.dp, vertical = 14.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(12.dp),
                                    color = if (state.sveStatus.enabled) colors.primary.copy(alpha = 0.14f) else colors.surface2,
                                    tonalElevation = 0.dp,
                                    shadowElevation = 0.dp,
                                    border = null,
                                    modifier = Modifier.size(40.dp),
                                ) {
                                    Box(contentAlignment = Alignment.Center) {
                                        Icon(
                                            imageVector = Icons.Rounded.Shield,
                                            contentDescription = null,
                                            tint = if (state.sveStatus.enabled) colors.primary else colors.textPrimary,
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                }
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Text(
                                            text = "SVE 配置",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = colors.textPrimary,
                                        )
                                        Surface(
                                            shape = RoundedCornerShape(999.dp),
                                            color = if (state.sveStatus.enabled) colors.primary.copy(alpha = 0.14f) else colors.surface2,
                                            border = null,
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                                            ) {
                                                val dotColor by animateColorAsState(
                                                    targetValue = if (state.sveStatus.enabled) colors.primary else colors.statusMuted,
                                                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
                                                    label = "settings_sve_dot",
                                                )
                                                Box(
                                                    modifier = Modifier
                                                        .size(5.dp)
                                                        .clip(CircleShape)
                                                        .background(dotColor),
                                                )
                                                Text(
                                                    text = "EL1",
                                                    style = PhaseRootMonoStyle,
                                                    color = if (state.sveStatus.enabled) colors.primary else colors.textSecondary,
                                                )
                                            }
                                        }
                                    }
                                    Spacer(modifier = Modifier.height(2.dp))
                                    val tableLabel = if (state.sveStatus.decoySu) "TABLE_VIEW" else "TABLE_TREE"
                                    val statusText = when {
                                        state.isSveBusy -> "同步中…"
                                        state.sveStatus.enabled && state.sveStatus.runtimeUids.size != state.sveStatus.uids.size ->
                                            "已启用 · $tableLabel · ${state.sveStatus.runtimeUids.size}/${state.sveStatus.uids.size}"
                                        state.sveStatus.enabled -> "已启用 · $tableLabel · UID ${state.sveStatus.runtimeUids.size}"
                                        else -> "未启用 · EL1 钩子与框架隔离"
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
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                                Icon(
                                    imageVector = Icons.Rounded.ChevronRight,
                                    contentDescription = "进入 SVE 配置",
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }
                    }
                }
            }

            item(key = "env_section") {
                StaggeredEntrance(index = 2, animate = !entranceSettled) {
                    SettingsGroup(title = "安全与环境") {
                        val bootPropSubtitle = when {
                            state.bootPropStatus.persisted && state.bootPropStatus.hardened ->
                                "已生效 · 引导属性已对齐"
                            state.bootPropStatus.persisted && !state.bootPropStatus.hardened ->
                                "部分引导属性尚未生效，可点击下方重试"
                            state.bootPropStatus.hardened ->
                                "本次运行有效 · 重启后恢复默认"
                            else ->
                                "隐藏 ro.boot.* 系统引导属性"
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
                            Spacer(modifier = Modifier.height(6.dp))
                            OutlinedButton(
                                onClick = viewModel::reapplyBootProps,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(40.dp)
                                    .pressScale(),
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Text("重新对齐属性", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "客户端公钥",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "导出本机公钥文件，用于设备登记",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                            OutlinedButton(
                                onClick = { exportClientKey.launch("phaseroot-client-public.pem") },
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                modifier = Modifier
                                    .height(36.dp)
                                    .pressScale(),
                            ) {
                                Text("导出", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }

            item(key = "uninstall_section") {
                StaggeredEntrance(index = 5, animate = !entranceSettled) {
                    SettingsGroup(title = "卸载与还原") {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "彻底卸载 PhaseRoot",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "自动还原原厂 boot 或彻底卸载 PhaseRoot",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                            OutlinedButton(
                                onClick = { viewModel.openRestoreSheet() },
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                modifier = Modifier
                                    .height(36.dp)
                                    .pressScale(),
                            ) {
                                Text("打开", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }

            item(key = "update_section") {
                StaggeredEntrance(index = 4, animate = !entranceSettled) {
                    SettingsGroup(title = "更新与网络") {
                        SettingToggleRow(
                            title = "GitHub 镜像加速",
                            subtitle = "未开启 VPN 时可打开，检查更新与下载安装包将走国内镜像",
                            checked = state.appPreferences.githubMirrorEnabled,
                            onCheckedChange = viewModel::setGithubMirrorEnabled,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        AntDivider()
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "应用更新",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                val statusLine = state.updateCheckStatusText
                                    ?: "当前版本 v${BuildConfig.VERSION_NAME}"
                                Text(
                                    text = statusLine,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (state.updateCheckResult?.hasUpdate == true) {
                                        colors.statusActive
                                    } else {
                                        colors.textSecondary
                                    },
                                )
                            }
                            Button(
                                onClick = viewModel::checkForUpdates,
                                enabled = !state.isCheckingUpdate,
                                shape = RoundedCornerShape(999.dp),
                                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                                modifier = Modifier.pressScale(enabled = !state.isCheckingUpdate),
                            ) {
                                if (state.isCheckingUpdate) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(14.dp),
                                        strokeWidth = 2.dp,
                                        color = colors.onPrimary,
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("检查中", style = MaterialTheme.typography.labelMedium)
                                } else {
                                    Text("检查更新", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                        state.updateCheckResult?.takeIf { it.hasUpdate }?.let { info ->
                            val dl = state.updateDownload
                            val isDownloading = dl.phase == AppUpdatePhase.DOWNLOADING
                            val isReadyToInstall = dl.phase == AppUpdatePhase.READY_TO_INSTALL
                            Spacer(modifier = Modifier.height(12.dp))
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = colors.surface2,
                                tonalElevation = 0.dp,
                                shadowElevation = 0.dp,
                                border = null,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Text(
                                        text = "${info.tagName} 更新日志",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = colors.statusActive,
                                    )
                                    MarkdownText(
                                        markdown = info.releaseNotes,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                }
                            }
                            if (isDownloading) {
                                val pct = dl.progress?.let { (it * 100f).toInt().coerceIn(0, 100) }
                                val progressLabel = if (pct != null) {
                                    "正在下载 $pct% · ${formatSettingsBytes(dl.downloadedBytes)} / ${formatSettingsBytes(dl.totalBytes)}"
                                } else {
                                    "正在下载 · ${formatSettingsBytes(dl.downloadedBytes)}"
                                }
                                Spacer(modifier = Modifier.height(10.dp))
                                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(
                                        text = progressLabel,
                                        style = PhaseRootMonoStyle,
                                        color = colors.textSecondary,
                                    )
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(6.dp)
                                            .clip(RoundedCornerShape(999.dp))
                                            .background(colors.surface1),
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .fillMaxWidth(dl.progress ?: 0.25f)
                                                .height(6.dp)
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(colors.statusActive),
                                        )
                                    }
                                }
                            }
                            if (dl.phase == AppUpdatePhase.READY_TO_INSTALL) {
                                Spacer(modifier = Modifier.height(10.dp))
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = colors.statusActive.copy(alpha = 0.12f),
                                    tonalElevation = 0.dp,
                                    shadowElevation = 0.dp,
                                    border = null,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = if (dl.needsInstallPermission) {
                                            "已下载完成，请在系统页面允许安装未知应用后点击「立即安装」"
                                        } else {
                                            "安装包已就绪，点击「立即安装」拉起系统安装器"
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.statusActive,
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    )
                                }
                            }
                            if (dl.phase == AppUpdatePhase.ERROR && !dl.errorMessage.isNullOrBlank()) {
                                Spacer(modifier = Modifier.height(10.dp))
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = colors.statusDanger.copy(alpha = 0.12f),
                                    tonalElevation = 0.dp,
                                    shadowElevation = 0.dp,
                                    border = null,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(
                                        text = dl.errorMessage,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.statusDanger,
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.height(10.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                androidx.compose.material3.OutlinedButton(
                                    onClick = {
                                        if (isDownloading) {
                                            viewModel.cancelAppUpdateDownload()
                                        } else {
                                            runCatching { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(info.htmlUrl))) }
                                        }
                                    },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                    modifier = Modifier.weight(1f).height(44.dp).pressScale(),
                                    shape = RoundedCornerShape(14.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Text(
                                        text = if (isDownloading) "取消下载" else "发布页",
                                        style = MaterialTheme.typography.labelLarge,
                                        color = colors.textPrimary,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Button(
                                    onClick = {
                                        if (isReadyToInstall) {
                                            viewModel.installDownloadedAppUpdate()
                                        } else {
                                            viewModel.startAppHotUpdate()
                                        }
                                    },
                                    enabled = !isDownloading,
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                    modifier = Modifier.weight(1f).height(44.dp).pressScale(enabled = !isDownloading),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Text(
                                        text = when {
                                            isDownloading -> "下载中…"
                                            isReadyToInstall -> "立即安装"
                                            else -> "立即更新"
                                        },
                                        style = MaterialTheme.typography.labelLarge,
                                        maxLines = 1,
                                        softWrap = false,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            item(key = "about_entry") {
                StaggeredEntrance(index = 4, animate = !entranceSettled) {
                    val aboutInteraction = remember { MutableInteractionSource() }
                    val aboutPressed by aboutInteraction.collectIsPressedAsState()
                    val aboutPressBg by animateColorAsState(
                        targetValue = if (aboutPressed) colors.surface2.copy(alpha = 0.65f) else colors.surface2.copy(alpha = 0f),
                        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                        label = "about_entry_press_bg",
                    )
                    AntCard(
                        shape = RoundedCornerShape(18.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .pressScale(pressedScale = 0.985f),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .drawBehind { drawRect(aboutPressBg) }
                                .clickable(
                                    interactionSource = aboutInteraction,
                                    indication = null,
                                ) { activeSubPage = SettingsSubPage.ABOUT }
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = colors.surface2,
                                tonalElevation = 0.dp,
                                shadowElevation = 0.dp,
                                border = null,
                                modifier = Modifier.size(40.dp),
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    PhaseRootMark(size = 22.dp, tint = colors.textPrimary)
                                }
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "关于 PhaseRoot",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "v${BuildConfig.VERSION_NAME} · 开发者 basic409 · 架构与开源信息",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                            Icon(
                                imageVector = Icons.Rounded.ChevronRight,
                                contentDescription = "进入关于页面",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }
                }
            }
            }
        }
            }
        }
        }
    }

    if (state.showRestoreSheet) {
        RestoreUninstallSheet(
            state = state,
            onKeyChange = viewModel::updateRestoreKeyInput,
            onRestore = viewModel::runAutoRestoreStock,
            onUninstall = viewModel::runAutoCompleteUninstall,
            onReboot = viewModel::rebootAfterRestore,
            onDismiss = viewModel::dismissRestoreSheet,
        )
    }

}

@Composable
private fun SettingsGroup(
    title: String,
    content: @Composable () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelMedium,
            color = colors.textSecondary,
            modifier = Modifier.padding(start = 4.dp, bottom = 8.dp),
        )
        AntCard(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            contentPadding = PaddingValues(16.dp),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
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
    val pressBgState = animateColorAsState(
        targetValue = if (isPressed && !isBusy) colors.surface2.copy(alpha = 0.72f) else colors.surface2.copy(alpha = 0f),
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "setting_row_press_bg",
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .drawBehind { drawRect(pressBgState.value) }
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

private fun formatSettingsBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) String.format("%.1f MB", mb) else String.format("%.0f KB", bytes / 1024.0)
}
