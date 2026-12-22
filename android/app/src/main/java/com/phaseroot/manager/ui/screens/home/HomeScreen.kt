// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.SystemUpdateAlt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phaseroot.manager.BuildConfig
import com.phaseroot.manager.data.model.KernelStatus
import com.phaseroot.manager.data.model.SelfTestResult
import com.phaseroot.manager.util.KernelUpdateState
import com.phaseroot.manager.ui.components.AnimatedMetricText
import com.phaseroot.manager.ui.components.KernelRingState
import com.phaseroot.manager.ui.components.MigrationDialog
import com.phaseroot.manager.ui.components.PhaseRootMark
import com.phaseroot.manager.ui.components.PhaseRootPullToRefreshBox
import com.phaseroot.manager.ui.components.PhaseRootSnackbarHost
import com.phaseroot.manager.ui.components.ShimmerCard
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.StatusPulseRing
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootHeroTitleStyle
import com.phaseroot.manager.ui.theme.PhaseRootMetricStyle
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    viewModel: HomeViewModel,
    isExpandedWidth: Boolean,
    onNavigateToSuperuser: () -> Unit,
    onNavigateToModules: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val snackbarHostState = remember { SnackbarHostState() }
    var entranceSettled by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(state.isLoading) {
        if (!state.isLoading && !entranceSettled) {
            delay(360L)
            entranceSettled = true
        }
    }

    // First connection only: an earlier root manager (KernelSU / APatch / Magisk) may have left its own
    // tree under /data/adb. Both managers writing that tree makes modules run twice and hides which one
    // actually granted root, so the question is asked here and nothing is deleted without the answer.
    state.migration?.let { report ->
        MigrationDialog(
            report = report,
            isCleaning = state.isCleaningMigration,
            onClean = viewModel::cleanMigration,
            onKeep = viewModel::keepMigration,
        )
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
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            // Precision brand header (pull down to refresh)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.surface1,
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                    ) {
                        Box(
                            modifier = Modifier.size(36.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            PhaseRootMark(size = 24.dp, tint = colors.textPrimary)
                        }
                    }
                    Text(
                        text = "PhaseRoot",
                        style = MaterialTheme.typography.headlineSmall,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Spacer(modifier = Modifier.width(8.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    val hasKernelUpdate = state.bootSlotInfo?.updateState == KernelUpdateState.UPDATE_AVAILABLE
                    val directLabel = if (hasKernelUpdate) "可更新" else "刷入"
                    Surface(
                        onClick = viewModel::openDirectFlashSheet,
                        shape = RoundedCornerShape(20.dp),
                        color = if (hasKernelUpdate) {
                            colors.statusDegraded.copy(alpha = 0.14f)
                        } else {
                            colors.surface1
                        },
                        border = BorderStroke(
                            1.dp,
                            if (hasKernelUpdate) {
                                colors.statusDegraded.copy(alpha = 0.42f)
                            } else {
                                colors.outlineSubtle
                            },
                        ),
                        modifier = Modifier
                            .height(36.dp)
                            .pressScale()
                            .semantics { contentDescription = "内核刷入管理" },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            Icon(
                                imageVector = if (hasKernelUpdate) {
                                    Icons.Rounded.SystemUpdateAlt
                                } else {
                                    Icons.Rounded.AutoFixHigh
                                },
                                contentDescription = null,
                                tint = if (hasKernelUpdate) colors.statusDegraded else colors.textPrimary,
                                modifier = Modifier.size(15.dp),
                            )
                            Text(
                                text = directLabel,
                                style = MaterialTheme.typography.labelMedium,
                                color = if (hasKernelUpdate) colors.statusDegraded else colors.textPrimary,
                                maxLines = 1,
                                softWrap = false,
                            )
                        }
                    }
                    Surface(
                        onClick = { viewModel.openPowerSheet(postFlash = false) },
                        shape = CircleShape,
                        color = colors.surface1,
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                        modifier = Modifier
                            .size(36.dp)
                            .pressScale()
                            .semantics { contentDescription = "电源与重启" },
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.PowerSettingsNew,
                                contentDescription = null,
                                tint = colors.textPrimary,
                                modifier = Modifier.size(17.dp),
                            )
                        }
                    }
                }
            }

            Crossfade(
                targetState = state.isLoading && state.status == null,
                animationSpec = tween(
                    if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.SHIMMER_CROSSFADE_MS,
                ),
                label = "home_loading_crossfade",
            ) { showSkeleton ->
                if (showSkeleton) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(horizontal = 16.dp),
                        verticalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        ShimmerCard(showAvatar = true, lineCount = 3)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            ShimmerCard(modifier = Modifier.weight(1f), showAvatar = false, lineCount = 2)
                            ShimmerCard(modifier = Modifier.weight(1f), showAvatar = false, lineCount = 2)
                        }
                        ShimmerCard(showAvatar = false, lineCount = 3)
                    }
                } else {
                    val bottomSpace = if (isExpandedWidth) 28.dp else 108.dp
                    PhaseRootPullToRefreshBox(
                        isRefreshing = state.isRefreshing,
                        onRefresh = viewModel::refresh,
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        LazyColumn(
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(
                                start = 16.dp,
                                end = 16.dp,
                                top = 2.dp,
                                bottom = bottomSpace,
                            ),
                            verticalArrangement = Arrangement.spacedBy(14.dp),
                        ) {
                            val appUpdate = state.appUpdateInfo?.takeIf { it.hasUpdate && !state.appUpdateDismissed }
                            if (appUpdate != null) {
                                item(key = "app_update_card") {
                                    val ctx = LocalContext.current
                                    val summaryLine = appUpdate.releaseNotes.lineSequence()
                                        .map { it.trim().trimStart('#', '-', '*', ' ') }
                                        .firstOrNull { it.isNotEmpty() && !it.startsWith("PhaseRoot") }
                                        ?: "点击查看 GitHub 发布说明并下载最新安装包"
                                    Surface(
                                        shape = RoundedCornerShape(18.dp),
                                        color = colors.statusActive.copy(alpha = 0.10f),
                                        border = BorderStroke(1.dp, colors.statusActive.copy(alpha = 0.38f)),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(horizontal = 14.dp, vertical = 12.dp),
                                            verticalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Row(
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Rounded.SystemUpdateAlt,
                                                    contentDescription = null,
                                                    tint = colors.statusActive,
                                                    modifier = Modifier.size(18.dp),
                                                )
                                                Text(
                                                    text = "发现应用新版本 ${appUpdate.tagName}",
                                                    style = MaterialTheme.typography.titleSmall,
                                                    color = colors.statusActive,
                                                    modifier = Modifier.weight(1f),
                                                )
                                                Surface(
                                                    onClick = viewModel::dismissAppUpdateBanner,
                                                    shape = CircleShape,
                                                    color = colors.surface1,
                                                    modifier = Modifier.size(26.dp),
                                                ) {
                                                    Box(contentAlignment = Alignment.Center) {
                                                        Icon(
                                                            imageVector = Icons.Rounded.Close,
                                                            contentDescription = "忽略本次更新提示",
                                                            tint = colors.textSecondary,
                                                            modifier = Modifier.size(14.dp),
                                                        )
                                                    }
                                                }
                                            }
                                            Text(
                                                text = summaryLine,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = colors.textSecondary,
                                                maxLines = 2,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            ) {
                                                Button(
                                                    onClick = {
                                                        val target = appUpdate.apkDownloadUrl ?: appUpdate.htmlUrl
                                                        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(target))) }
                                                    },
                                                    modifier = Modifier.weight(1f).height(38.dp).pressScale(),
                                                    shape = RoundedCornerShape(11.dp),
                                                    colors = ButtonDefaults.buttonColors(
                                                        containerColor = colors.statusActive,
                                                        contentColor = colors.onPrimary,
                                                    ),
                                                ) {
                                                    Text("下载更新", style = MaterialTheme.typography.labelMedium)
                                                }
                                                Surface(
                                                    onClick = {
                                                        runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(appUpdate.htmlUrl))) }
                                                    },
                                                    shape = RoundedCornerShape(11.dp),
                                                    color = colors.surface1,
                                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                                    modifier = Modifier.weight(0.7f).height(38.dp).pressScale(),
                                                ) {
                                                    Box(contentAlignment = Alignment.Center) {
                                                        Text("发布详情", style = MaterialTheme.typography.labelMedium, color = colors.textPrimary)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if (isExpandedWidth) {
                                item(key = "tablet_bento") {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                                        verticalAlignment = Alignment.Top,
                                    ) {
                                        Column(
                                            modifier = Modifier.weight(1.2f),
                                            verticalArrangement = Arrangement.spacedBy(14.dp),
                                        ) {
                                            StaggeredEntrance(index = 0, animate = !entranceSettled) {
                                                HeroKernelCard(
                                                    state = state,
                                                    onOpenSetup = viewModel::openSetupSheet,
                                                    onOpenDirectFlash = viewModel::openDirectFlashSheet,
                                                    onRefresh = viewModel::refresh,
                                                    onToggleHashes = viewModel::togglePartitionHashes,
                                                )
                                            }
                                            StaggeredEntrance(index = 1, animate = !entranceSettled) {
                                                DeviceTelemetryCard(telemetry = state.deviceTelemetry)
                                            }
                                        }
                                        Column(
                                            modifier = Modifier.weight(1f),
                                            verticalArrangement = Arrangement.spacedBy(14.dp),
                                        ) {
                                            StaggeredEntrance(index = 2, animate = !entranceSettled) {
                                                BentoMetricsRow(
                                                    status = state.status,
                                                    enabledModuleCount = state.enabledModuleCount,
                                                    onOpenSuperuser = onNavigateToSuperuser,
                                                    onOpenModules = onNavigateToModules,
                                                )
                                            }
                                        }
                                    }
                                }
                            } else {
                                item(key = "hero_card") {
                                    StaggeredEntrance(index = 0, animate = !entranceSettled) {
                                        HeroKernelCard(
                                            state = state,
                                            onOpenSetup = viewModel::openSetupSheet,
                                            onOpenDirectFlash = viewModel::openDirectFlashSheet,
                                            onRefresh = viewModel::refresh,
                                            onToggleHashes = viewModel::togglePartitionHashes,
                                        )
                                    }
                                }
                                item(key = "bento_metrics") {
                                    StaggeredEntrance(index = 1, animate = !entranceSettled) {
                                        BentoMetricsRow(
                                            status = state.status,
                                            enabledModuleCount = state.enabledModuleCount,
                                            onOpenSuperuser = onNavigateToSuperuser,
                                            onOpenModules = onNavigateToModules,
                                        )
                                    }
                                }
                                item(key = "device_telemetry") {
                                    StaggeredEntrance(index = 2, animate = !entranceSettled) {
                                        DeviceTelemetryCard(telemetry = state.deviceTelemetry)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (state.showSetupSheet) {
        KernelSetupSheet(
            state = state,
            initialTabIndex = state.setupInitialTabIndex,
            onUpdateRawKey = viewModel::updateRawKey,
            onConnectWithPrivateKey = viewModel::connectWithPrivateKey,
            onPickBootImage = viewModel::pickBootImage,
            onPickExistingKeyFile = viewModel::pickExistingKeyFile,
            onCreateKeyFileForPatch = viewModel::createKeyFileForPatch,
            onStartOneClickPatch = viewModel::startOneClickPatch,
            onExportPatchedImage = viewModel::exportPatchedImage,
            onExportImageInspection = viewModel::exportImageInspection,
            onExportKeyFile = viewModel::exportGeneratedKeyFile,
            onFlashExistingArtifact = viewModel::startFlashExistingArtifact,
            onProbeDirectFlash = { viewModel.probeDirectFlashState(checkInitBoot = true, delayMs = 0L) },
            onDismiss = viewModel::dismissSetupSheet,
        )
    }

    if (state.showDirectFlashSheet) {
        DirectFlashSheet(
            state = state,
            onStartDirectPatchAndFlash = { viewModel.startDirectPatchAndFlash(null) },
            onSavePassphraseAndFlash = viewModel::savePassphraseAndStartDirectFlash,
            onProbeDirectFlash = { viewModel.probeDirectFlashState(checkInitBoot = true, delayMs = 0L) },
            onOpenPowerAfterFlash = viewModel::openPowerSheetFromFlash,
            onRequestRestoreStockBoot = viewModel::requestRestoreStockBoot,
            onCancelRestoreStockBoot = viewModel::cancelRestoreStockBoot,
            onSwitchToConnect = viewModel::switchDirectFlashToConnect,
            onDismiss = viewModel::dismissDirectFlashSheet,
        )
    }

    if (state.showPowerSheet) {
        PowerActionSheet(
            state = state,
            onSelectRebootMode = viewModel::selectRebootMode,
            onRequestReboot = viewModel::requestRebootDirect,
            onCancelReboot = viewModel::cancelRebootDirect,
            onSwitchToConnect = viewModel::switchPowerToConnect,
            onDismiss = viewModel::dismissPowerSheet,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun HeroKernelCard(
    state: HomeUiState,
    onOpenSetup: (Int) -> Unit,
    onOpenDirectFlash: () -> Unit,
    onRefresh: () -> Unit,
    onToggleHashes: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val status = state.status

    val ringState = when {
        status != null && status.kernelActive -> KernelRingState.ACTIVE
        status == null && state.directRootAvailable -> KernelRingState.DEGRADED
        state.errorCode == "EACCES" || state.errorCode == "EPERM" -> KernelRingState.ERROR
        else -> KernelRingState.DEGRADED
    }
    val ringAnimate = !state.showSetupSheet && !state.showDirectFlashSheet && !state.showPowerSheet

    val ambientTint = when (ringState) {
        KernelRingState.ACTIVE -> colors.statusActive
        KernelRingState.DEGRADED -> colors.statusDegraded
        KernelRingState.ERROR -> colors.statusDanger
    }

    val migrationReady = status == null && state.directRootAvailable
    val titleText = when {
        status != null && status.kernelActive -> "内核已激活"
        status != null -> "内核未激活"
        migrationReady -> "准备迁移至 PhaseRoot"
        state.errorCode == "EACCES" -> "口令校验失败"
        else -> "未连接"
    }

    val subtitleText = when {
        status != null && status.kernelActive -> "已接入 ${status.bootPartitionName} · 点击管理连接与镜像"
        status != null -> "等待连接 · 点击配置口令或修补镜像"
        migrationReady -> "已检测到 ${state.directRootChannelLabel ?: "外部 Root"} · 无需先输入口令，一键设置并刷入"
        state.errorMessage != null -> state.errorMessage
        else -> "点击配置访问口令或修补镜像"
    }

    val borderColorState = animateColorAsState(
        targetValue = when (ringState) {
            KernelRingState.ACTIVE -> colors.statusActive.copy(alpha = 0.40f)
            KernelRingState.ERROR -> colors.statusDanger.copy(alpha = 0.36f)
            KernelRingState.DEGRADED -> colors.outlineSubtle
        },
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.STATUS_COLOR_MS),
        label = "hero_border_color",
    )

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .drawWithContent {
                drawContent()
                val strokePx = 1.dp.toPx()
                val r = 24.dp.toPx()
                drawRoundRect(
                    color = borderColorState.value,
                    cornerRadius = CornerRadius(r, r),
                    style = Stroke(width = strokePx),
                )
            },
        shape = RoundedCornerShape(24.dp),
        color = colors.surface1,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
    ) {
        val heroAmbientBrush = remember(ambientTint, colors.isDark) {
            Brush.radialGradient(
                colors = listOf(
                    ambientTint.copy(alpha = if (colors.isDark) 0.13f else 0.08f),
                    Color.Transparent,
                ),
                center = Offset(110f, 100f),
                radius = 440f,
            )
        }
        val heroRimBrush = remember(colors.isDark) {
            Brush.horizontalGradient(
                colors = listOf(
                    Color.Transparent,
                    Color.White.copy(alpha = if (colors.isDark) 0.12f else 0.65f),
                    Color.Transparent,
                ),
            )
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .background(heroAmbientBrush),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .padding(horizontal = 20.dp)
                    .background(heroRimBrush)
                    .align(Alignment.TopCenter),
            )
            Column(
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .pressScale(pressedScale = 0.985f)
                        .clickable { if (migrationReady) onOpenDirectFlash() else onOpenSetup(0) }
                        .padding(
                            start = 18.dp,
                            end = 18.dp,
                            top = 18.dp,
                            bottom = 14.dp,
                        ),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        StatusPulseRing(state = ringState, size = 58.dp, animate = ringAnimate)
                        Spacer(modifier = Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            AnimatedContent(
                                targetState = titleText to subtitleText,
                                transitionSpec = {
                                    fadeIn(MotionSpecs.standardTween(200)) togetherWith
                                        fadeOut(MotionSpecs.standardTween(130))
                                },
                                label = "hero_title_subtitle",
                            ) { (title, subtitle) ->
                                Column {
                                    Text(
                                        text = title,
                                        style = PhaseRootHeroTitleStyle,
                                        color = colors.textPrimary,
                                    )
                                    Spacer(modifier = Modifier.height(2.dp))
                                    Text(
                                        text = subtitle,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.textSecondary,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Box(
                            modifier = Modifier
                                .size(36.dp)
                                .clip(CircleShape)
                                .background(colors.surface2),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ChevronRight,
                                contentDescription = "打开连接与修补",
                                tint = colors.textPrimary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }

                    if (migrationReady) {
                        Spacer(modifier = Modifier.height(12.dp))
                        Surface(
                            onClick = onOpenDirectFlash,
                            shape = RoundedCornerShape(12.dp),
                            color = colors.statusActive.copy(alpha = 0.16f),
                            border = BorderStroke(1.dp, colors.statusActive.copy(alpha = 0.42f)),
                            modifier = Modifier.pressScale(),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.AutoFixHigh,
                                    contentDescription = null,
                                    tint = colors.statusActive,
                                    modifier = Modifier.size(15.dp),
                                )
                                Text(
                                    text = "开始迁移刷入",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.statusActive,
                                    maxLines = 1,
                                    softWrap = false,
                                )
                            }
                        }
                    }

                    if (status != null) {
                        Spacer(modifier = Modifier.height(16.dp))
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            val selinuxColor = if (status.selinuxMode.equals("Enforcing", ignoreCase = true)) {
                                colors.statusActive
                            } else {
                                colors.statusDegraded
                            }
                            StatusBadge(label = "SELinux ${status.selinuxMode}", tint = selinuxColor)
                            // The authorization daemon signs root grants: when offline, all su requests fail closed.
                            StatusBadge(
                                label = if (status.daemonReady) "授权服务 在线" else "授权服务 离线",
                                tint = if (status.daemonReady) selinuxColor else colors.statusDanger,
                            )
                            StatusBadge(label = "入口 ${status.entryLabel}", tint = colors.textSecondary)
                            StatusBadge(
                                label = if (status.kernelsuActive) "KernelSU 运行中" else "独立运行",
                                tint = if (status.kernelsuActive) colors.statusDegraded else colors.statusMuted,
                            )
                            when (state.bootSlotInfo?.updateState) {
                                KernelUpdateState.UPDATE_AVAILABLE -> {
                                    Surface(
                                        onClick = onOpenDirectFlash,
                                        shape = RoundedCornerShape(999.dp),
                                        color = colors.statusDegraded.copy(alpha = 0.14f),
                                        border = BorderStroke(1.dp, colors.statusDegraded.copy(alpha = 0.36f)),
                                        modifier = Modifier.pressScale(),
                                    ) {
                                        Text(
                                            text = "有内核更新",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = colors.statusDegraded,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                        )
                                    }
                                }
                                KernelUpdateState.UP_TO_DATE -> {
                                    StatusBadge(
                                        label = "内核已同步",
                                        tint = colors.statusActive,
                                    )
                                }
                                else -> Unit
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(6.dp))
                }

                if (status != null) {
                    val chevronRotationState = animateFloatAsState(
                        targetValue = if (state.showPartitionHashes) 180f else 0f,
                        animationSpec = if (reducedMotion) {
                            tween(MotionSpecs.REDUCED_FADE_MS)
                        } else {
                            MotionSpecs.drawerTween(260)
                        },
                        label = "partition_hashes_chevron",
                    )
                    HorizontalDivider(
                        color = colors.outlineSubtle,
                        thickness = 1.dp,
                        modifier = Modifier.padding(horizontal = 18.dp),
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 18.dp, end = 18.dp, top = 4.dp, bottom = 14.dp),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(onClick = onToggleHashes)
                                .padding(vertical = 10.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "分区校验",
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.textPrimary,
                            )
                            Icon(
                                imageVector = Icons.Rounded.ExpandMore,
                                contentDescription = if (state.showPartitionHashes) "收起" else "展开",
                                tint = colors.textSecondary,
                                modifier = Modifier.graphicsLayer { rotationZ = chevronRotationState.value },
                            )
                        }

                        AnimatedVisibility(
                            visible = state.showPartitionHashes,
                            enter = if (reducedMotion) {
                                fadeIn(tween(MotionSpecs.REDUCED_FADE_MS))
                            } else {
                                fadeIn(MotionSpecs.standardTween(200)) +
                                    expandVertically(MotionSpecs.drawerTween(260))
                            },
                            exit = if (reducedMotion) {
                                fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                            } else {
                                fadeOut(MotionSpecs.fastExitTween()) +
                                    shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS))
                            },
                        ) {
                            Column(
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.padding(top = 4.dp),
                            ) {
                                HashCopyRow(label = status.bootPartitionName, value = status.bootBSha256)
                                if (status.initBootBSha256.isNotBlank()) {
                                    HashCopyRow(label = status.initBootPartitionName, value = status.initBootBSha256)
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
private fun BentoMetricsRow(
    status: KernelStatus?,
    enabledModuleCount: Int?,
    onOpenSuperuser: () -> Unit,
    onOpenModules: () -> Unit,
) {
    val policyText = status?.policyCount?.toString() ?: "—"
    val moduleText = when {
        status == null -> "—"
        enabledModuleCount != null -> "$enabledModuleCount / ${status.moduleCount}"
        else -> "${status.moduleCount}"
    }

    val policyRatio = if (status != null && status.policyCount > 0) 1f else 0f
    val moduleRatio = when {
        status == null || status.moduleCount <= 0 -> 0f
        enabledModuleCount != null -> (enabledModuleCount.toFloat() / status.moduleCount.toFloat()).coerceIn(0f, 1f)
        else -> 0f
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        BentoMetricCard(
            title = "已授权应用",
            value = policyText,
            icon = Icons.Rounded.AdminPanelSettings,
            accentFraction = policyRatio,
            onClick = onOpenSuperuser,
            modifier = Modifier.weight(1f),
        )
        BentoMetricCard(
            title = "模块",
            value = moduleText,
            icon = Icons.Rounded.Extension,
            accentFraction = moduleRatio,
            onClick = onOpenModules,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun BentoMetricCard(
    title: String,
    value: String,
    icon: ImageVector,
    accentFraction: Float,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val rimBrush = remember(colors.isDark, colors.outlineSubtle) {
        if (colors.isDark) {
            Brush.verticalGradient(
                listOf(
                    Color.White.copy(alpha = 0.11f),
                    colors.outlineSubtle.copy(alpha = 0.50f),
                )
            )
        } else {
            Brush.verticalGradient(listOf(colors.outlineSubtle, colors.outlineSubtle))
        }
    }

    Surface(
        onClick = onClick,
        modifier = modifier.pressScale(),
        shape = RoundedCornerShape(22.dp),
        color = colors.surface1,
        border = BorderStroke(1.dp, rimBrush),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(30.dp)
                        .clip(RoundedCornerShape(9.dp))
                        .background(colors.surface2),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = colors.textPrimary,
                        modifier = Modifier.size(16.dp),
                    )
                }
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.ArrowForward,
                    contentDescription = "前往 $title",
                    tint = colors.statusMuted,
                    modifier = Modifier.size(15.dp),
                )
            }
            Spacer(modifier = Modifier.height(14.dp))
            AnimatedMetricText(
                text = value,
                style = PhaseRootMetricStyle,
                color = colors.textPrimary,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(12.dp))
            val reducedMotion = LocalReducedMotion.current
            val animatedFractionState = animateFloatAsState(
                targetValue = accentFraction.coerceIn(0f, 1f),
                animationSpec = if (reducedMotion) {
                    tween(MotionSpecs.REDUCED_FADE_MS)
                } else {
                    MotionSpecs.drawerTween(420)
                },
                label = "metric_bar_fraction",
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(3.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(colors.surface2),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(3.dp)
                        .graphicsLayer {
                            scaleX = animatedFractionState.value
                            transformOrigin = TransformOrigin(0f, 0.5f)
                        }
                        .clip(RoundedCornerShape(2.dp))
                        .background(colors.primary),
                )
            }
        }
    }
}

@Composable
private fun DeviceTelemetryCard(
    telemetry: DeviceTelemetry,
) {
    val colors = PhaseRootThemeTokens.colors
    val telemetryRimBrush = remember(colors.isDark) {
        Brush.horizontalGradient(
            colors = listOf(
                Color.Transparent,
                Color.White.copy(alpha = if (colors.isDark) 0.09f else 0.55f),
                Color.Transparent,
            ),
        )
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = colors.surface1,
        border = BorderStroke(1.dp, colors.outlineSubtle),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
    ) {
        Box(modifier = Modifier.fillMaxWidth()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .padding(horizontal = 20.dp)
                    .background(telemetryRimBrush)
                    .align(Alignment.TopCenter),
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(18.dp),
            ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "设备信息",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary,
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = colors.surface2,
                    ) {
                        Text(
                            text = "v${BuildConfig.VERSION_NAME}",
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(6.dp),
                        color = colors.surface2,
                    ) {
                        Text(
                            text = telemetry.abi,
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                SpecCell(
                    label = "型号",
                    value = "${telemetry.brand} ${telemetry.model}",
                    modifier = Modifier.weight(1f),
                )
                SpecCell(
                    label = "系统",
                    value = telemetry.androidVersion,
                    modifier = Modifier.weight(1f),
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                SpecCell(
                    label = "内核",
                    value = telemetry.kernelVersion,
                    isMono = true,
                    maxLines = 2,
                    copyable = true,
                    modifier = Modifier.weight(1.25f),
                )
                SpecCell(
                    label = "安全补丁",
                    value = telemetry.securityPatch,
                    isMono = true,
                    modifier = Modifier.weight(0.85f),
                )
            }
            }
        }
    }
}

@Composable
private fun SpecCell(
    label: String,
    value: String,
    isMono: Boolean = false,
    maxLines: Int = 1,
    copyable: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1400L)
            copied = false
        }
    }

    Column(
        modifier = modifier
            .then(
                if (copyable) {
                    Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText(label, value))
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            copied = true
                        }
                        .padding(vertical = 2.dp)
                } else {
                    Modifier
                },
            ),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = colors.statusMuted,
            )
            if (copyable) {
                AnimatedContent(
                    targetState = copied,
                    transitionSpec = {
                        (fadeIn(MotionSpecs.standardTween(150)) + scaleIn(initialScale = 0.8f)) togetherWith
                            (fadeOut(MotionSpecs.standardTween(100)) + scaleOut(targetScale = 0.8f))
                    },
                    label = "spec_copy_icon",
                ) { isCopied ->
                    Icon(
                        imageVector = if (isCopied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                        contentDescription = "复制 $label",
                        tint = if (isCopied) colors.statusActive else colors.statusMuted,
                        modifier = Modifier.size(11.dp),
                    )
                }
            }
        }
        Spacer(modifier = Modifier.height(3.dp))
        Text(
            text = value,
            style = if (isMono) PhaseRootMonoStyle else MaterialTheme.typography.bodyMedium,
            color = colors.textPrimary,
            maxLines = maxLines,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun CompactSelfTestBar(
    state: HomeUiState,
    onRunSelfTest: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val canRun = !state.isRunningSelfTest && state.status != null

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
            ),
        shape = RoundedCornerShape(22.dp),
        color = colors.surface1,
        border = BorderStroke(1.dp, colors.outlineSubtle),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 14.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "提权链路自检",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "验证提权与自动还原闭环",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                }
                Spacer(modifier = Modifier.width(12.dp))
                Button(
                    onClick = onRunSelfTest,
                    enabled = canRun,
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp),
                    modifier = Modifier
                        .height(44.dp)
                        .pressScale(enabled = canRun),
                    shape = RoundedCornerShape(22.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.primary,
                        contentColor = colors.onPrimary,
                        disabledContainerColor = colors.surface2,
                        disabledContentColor = colors.statusMuted,
                    ),
                ) {
                    Crossfade(
                        targetState = state.isRunningSelfTest,
                        animationSpec = tween(
                            if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                        ),
                        label = "self_test_btn_crossfade",
                    ) { running ->
                        if (running) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = colors.onPrimary,
                            )
                        } else {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Rounded.PlayArrow,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(text = "自检", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }

            if (state.selfTestError != null) {
                Spacer(modifier = Modifier.height(10.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(colors.statusDanger.copy(alpha = 0.14f))
                        .padding(10.dp),
                ) {
                    Text(
                        text = state.selfTestError,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.statusDanger,
                    )
                }
            }

            AnimatedVisibility(
                visible = state.isRunningSelfTest,
                enter = fadeIn(MotionSpecs.standardTween(180)) + expandVertically(MotionSpecs.drawerTween(240)),
                exit = fadeOut(MotionSpecs.standardTween(140)) + shrinkVertically(MotionSpecs.drawerTween(200)),
            ) {
                Column {
                    Spacer(modifier = Modifier.height(12.dp))
                    SelfTestPipelineStepper(
                        isRunning = true,
                        result = null,
                    )
                }
            }

            state.selfTestResult?.let { result ->
                Spacer(modifier = Modifier.height(12.dp))
                SelfTestResultPanel(result = result)
            }
        }
    }
}

@Composable
private fun HeroQuickActionDeck(
    isRefreshing: Boolean,
    isRunningSelfTest: Boolean,
    canRunSelfTest: Boolean,
    onConnect: () -> Unit,
    onPatch: () -> Unit,
    onRefresh: () -> Unit,
    onSelfTest: () -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        QuickDeckTile(
            icon = Icons.Rounded.Key,
            label = "连接口令",
            onClick = onConnect,
            modifier = Modifier.weight(1f),
        )
        QuickDeckTile(
            icon = Icons.Rounded.AutoFixHigh,
            label = "修补镜像",
            onClick = onPatch,
            modifier = Modifier.weight(1f),
        )
        QuickDeckTile(
            icon = Icons.Rounded.Refresh,
            label = "刷新状态",
            isBusy = isRefreshing,
            enabled = !isRefreshing,
            onClick = onRefresh,
            modifier = Modifier.weight(1f),
        )
        QuickDeckTile(
            icon = Icons.Rounded.PlayArrow,
            label = "一键自检",
            isBusy = isRunningSelfTest,
            enabled = canRunSelfTest,
            onClick = onSelfTest,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
private fun QuickDeckTile(
    icon: ImageVector,
    label: String,
    isBusy: Boolean = false,
    enabled: Boolean = true,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val haptic = LocalHapticFeedback.current
    Surface(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        enabled = enabled,
        shape = RoundedCornerShape(14.dp),
        color = colors.surface2,
        border = BorderStroke(1.dp, colors.outlineSubtle),
        modifier = modifier
            .height(60.dp)
            .pressScale(enabled = enabled, pressedScale = 0.95f),
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 4.dp, vertical = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center,
        ) {
            if (isBusy) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                    color = colors.textPrimary,
                )
            } else {
                Icon(
                    imageVector = icon,
                    contentDescription = label,
                    tint = if (enabled) colors.textPrimary else colors.statusMuted,
                    modifier = Modifier.size(17.dp),
                )
            }
            Spacer(modifier = Modifier.height(5.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = if (enabled) colors.textSecondary else colors.statusMuted,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun SelfTestPipelineStepper(
    isRunning: Boolean,
    result: SelfTestResult?,
) {
    val colors = PhaseRootThemeTokens.colors
    val steps = if (result != null) {
        listOf(
            "当前态" to "UID ${result.uidBefore}",
            "提权态" to "UID ${result.uidElevated}",
            "已还原" to "UID ${result.uidReverted}",
        )
    } else {
        listOf(
            "当前态" to "采样中",
            "提权态" to "验证中",
            "已还原" to "待闭环",
        )
    }

    val activeTint = when {
        isRunning -> colors.statusDegraded
        result?.passed == true -> colors.statusActive
        else -> colors.statusDanger
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .background(colors.surface1)
            .padding(horizontal = 10.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        steps.forEachIndexed { idx, (title, detail) ->
            val nodeDone = result != null || (isRunning && idx == 0)
            val nodeColor = if (nodeDone) activeTint else colors.statusMuted
            Column(
                modifier = Modifier.weight(1f),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .background(nodeColor.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center,
                ) {
                    if (isRunning && idx == 1) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(12.dp),
                            strokeWidth = 1.8.dp,
                            color = activeTint,
                        )
                    } else if (result?.passed == true) {
                        Icon(
                            imageVector = Icons.Rounded.Check,
                            contentDescription = null,
                            tint = activeTint,
                            modifier = Modifier.size(13.dp),
                        )
                    } else {
                        Text(
                            text = "${idx + 1}",
                            style = PhaseRootMonoStyle,
                            color = nodeColor,
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.textPrimary,
                    maxLines = 1,
                )
                Text(
                    text = detail,
                    style = PhaseRootMonoStyle,
                    color = nodeColor,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (idx < steps.lastIndex) {
                Box(
                    modifier = Modifier
                        .width(18.dp)
                        .height(2.dp)
                        .clip(CircleShape)
                        .background(if (result != null) activeTint.copy(alpha = 0.55f) else colors.outlineSubtle),
                )
            }
        }
    }
}

@Composable
private fun StatusBadge(
    label: String,
    tint: Color,
) {
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = tint.copy(alpha = 0.12f),
        border = BorderStroke(1.dp, tint.copy(alpha = 0.26f)),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = tint,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
        )
    }
}

@Composable
private fun HashCopyRow(
    label: String,
    value: String,
) {
    val colors = PhaseRootThemeTokens.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1500L)
            copied = false
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .pressScale(pressedScale = 0.985f)
            .clip(RoundedCornerShape(12.dp))
            .background(colors.surface2)
            .clickable {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.setPrimaryClip(ClipData.newPlainText(label, value))
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                copied = true
            }
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = "$label SHA-256",
                style = MaterialTheme.typography.labelSmall,
                color = colors.textSecondary,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = value.ifBlank { "—" },
                style = PhaseRootMonoStyle,
                color = colors.textPrimary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Spacer(modifier = Modifier.width(8.dp))
        AnimatedContent(
            targetState = copied,
            transitionSpec = {
                (fadeIn(MotionSpecs.standardTween(150)) + scaleIn(initialScale = 0.8f)) togetherWith
                    (fadeOut(MotionSpecs.standardTween(100)) + scaleOut(targetScale = 0.8f))
            },
            label = "hash_copy_icon",
        ) { isCopied ->
            Icon(
                imageVector = if (isCopied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                contentDescription = "复制 $label 校验值",
                tint = if (isCopied) colors.statusActive else colors.textSecondary,
                modifier = Modifier.size(18.dp),
            )
        }
    }
}

@Composable
private fun SelfTestResultPanel(result: SelfTestResult) {
    val colors = PhaseRootThemeTokens.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val badgeColor = if (result.passed) colors.statusActive else colors.statusDanger
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1500L)
            copied = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surface2)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        SelfTestPipelineStepper(
            isRunning = false,
            result = result,
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "自检回执",
                style = MaterialTheme.typography.labelMedium,
                color = colors.textSecondary,
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = colors.surface1,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable {
                            val summary = buildString {
                                appendLine("SelfTest: ${if (result.passed) "PASSED" else "FAILED"}")
                                appendLine("UID: ${result.uidBefore} -> ${result.uidElevated} -> ${result.uidReverted}")
                                appendLine("SELinux: ${result.ctxBefore} -> ${result.ctxElevated} -> ${result.ctxReverted}")
                                append("CapEff: ${result.capEff}")
                            }
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("PhaseRoot 自检回执", summary))
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            copied = true
                        },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                            contentDescription = "复制自检回执",
                            tint = if (copied) colors.statusActive else colors.textSecondary,
                            modifier = Modifier.size(13.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = if (copied) "已复制" else "复制",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (copied) colors.statusActive else colors.textSecondary,
                        )
                    }
                }
                StatusBadge(
                    label = if (result.passed) "通过 · 已还原" else "异常",
                    tint = badgeColor,
                )
            }
        }
        SelfTestTraceLine(
            label = "UID",
            value = "${result.uidBefore} -> ${result.uidElevated} -> ${result.uidReverted}",
        )
        SelfTestTraceLine(
            label = "SELinux",
            value = "${result.ctxBefore} -> ${result.ctxElevated} -> ${result.ctxReverted}",
        )
        SelfTestTraceLine(
            label = "CapEff",
            value = result.capEff,
        )
    }
}

@Composable
private fun SelfTestTraceLine(
    label: String,
    value: String,
) {
    val colors = PhaseRootThemeTokens.colors
    Column {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = colors.textSecondary,
        )
        Text(
            text = value,
            style = PhaseRootMonoStyle,
            color = colors.textPrimary,
        )
    }
}
