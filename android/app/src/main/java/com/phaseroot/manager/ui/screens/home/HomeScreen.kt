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
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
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
import androidx.compose.ui.draw.drawBehind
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
import com.phaseroot.manager.util.AppUpdatePhase
import com.phaseroot.manager.util.GitHubUpdateChecker
import com.phaseroot.manager.util.KernelUpdateState
import com.phaseroot.manager.ui.components.AnimatedMetricText
import com.phaseroot.manager.ui.components.AntCard
import com.phaseroot.manager.ui.components.AntDivider
import com.phaseroot.manager.ui.components.KernelRingState
import com.phaseroot.manager.ui.components.MarkdownText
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
                    .padding(
                        horizontal = if (isExpandedWidth) 18.dp else 16.dp,
                        vertical = if (isExpandedWidth) 14.dp else 10.dp,
                    ),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = colors.surface2,
                        tonalElevation = 0.dp,
                        shadowElevation = 0.dp,
                        border = null,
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
                    val directLabel = if (hasKernelUpdate) "内核更新" else "内核刷写"
                    Surface(
                        onClick = viewModel::openDirectFlashSheet,
                        shape = RoundedCornerShape(999.dp),
                        color = if (hasKernelUpdate) {
                            colors.statusDegraded.copy(alpha = 0.14f)
                        } else {
                            colors.surface1
                        },
                        tonalElevation = 0.dp,
                        shadowElevation = if (hasKernelUpdate) 0.dp else 2.dp,
                        border = null,
                        modifier = Modifier
                            .height(36.dp)
                            .pressScale()
                            .semantics { contentDescription = "内核刷写" },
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
                        tonalElevation = 0.dp,
                        shadowElevation = 2.dp,
                        border = null,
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
                                    val notesExpanded = state.appUpdateNotesExpanded
                                    val dl = state.appUpdateDownload
                                    val isDownloading = dl.phase == AppUpdatePhase.DOWNLOADING
                                    val isReadyToInstall = dl.phase == AppUpdatePhase.READY_TO_INSTALL
                                    val headInteraction = remember { MutableInteractionSource() }
                                    val headPressed by headInteraction.collectIsPressedAsState()
                                    val headPressBg by animateColorAsState(
                                        targetValue = if (headPressed) colors.surface2.copy(alpha = if (colors.isDark) 0.75f else 0.65f) else colors.surface2.copy(alpha = 0f),
                                        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                                        label = "app_update_head_press",
                                    )
                                    AntCard(
                                        shape = RoundedCornerShape(18.dp),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .then(
                                                if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
                                            ),
                                    ) {
                                        Column(
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .padding(14.dp),
                                            verticalArrangement = Arrangement.spacedBy(10.dp),
                                        ) {
                                            Row(
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .pressScale(pressedScale = 0.985f)
                                                    .clip(RoundedCornerShape(14.dp))
                                                    .drawBehind { drawRect(headPressBg) }
                                                    .clickable(
                                                        interactionSource = headInteraction,
                                                        indication = null,
                                                        onClick = viewModel::toggleAppUpdateNotes,
                                                    )
                                                    .padding(4.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                            ) {
                                                Surface(
                                                    shape = RoundedCornerShape(12.dp),
                                                    color = colors.surface2,
                                                    tonalElevation = 0.dp,
                                                    shadowElevation = 0.dp,
                                                    border = null,
                                                    modifier = Modifier.size(34.dp),
                                                ) {
                                                    Box(contentAlignment = Alignment.Center) {
                                                        Icon(
                                                            imageVector = Icons.Rounded.SystemUpdateAlt,
                                                            contentDescription = null,
                                                            tint = colors.textPrimary,
                                                            modifier = Modifier.size(18.dp),
                                                        )
                                                    }
                                                }
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(
                                                        text = "新版本 ${appUpdate.tagName}",
                                                        style = MaterialTheme.typography.titleSmall,
                                                        color = colors.textPrimary,
                                                    )
                                                    Text(
                                                        text = if (notesExpanded) "点击收起更新日志" else "点击展开更新日志",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = colors.primaryText,
                                                    )
                                                }
                                                Surface(
                                                    onClick = viewModel::dismissAppUpdateBanner,
                                                    shape = CircleShape,
                                                    color = colors.surface2,
                                                    modifier = Modifier.size(28.dp),
                                                ) {
                                                    Box(contentAlignment = Alignment.Center) {
                                                        Icon(
                                                            imageVector = Icons.Rounded.Close,
                                                            contentDescription = "忽略本次更新",
                                                            tint = colors.textSecondary,
                                                            modifier = Modifier.size(14.dp),
                                                        )
                                                    }
                                                }
                                            }
                                            AnimatedVisibility(
                                                visible = notesExpanded,
                                                enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(MotionSpecs.drawerTween(200)),
                                                exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(160)),
                                            ) {
                                                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                                    Surface(
                                                        shape = RoundedCornerShape(14.dp),
                                                        color = colors.surface2,
                                                        tonalElevation = 0.dp,
                                                        shadowElevation = 0.dp,
                                                        border = null,
                                                        modifier = Modifier.fillMaxWidth(),
                                                    ) {
                                                        MarkdownText(
                                                            markdown = appUpdate.releaseNotes,
                                                            modifier = Modifier.padding(12.dp),
                                                        )
                                                    }
                                                    if (isDownloading) {
                                                        val pct = dl.progress?.let { (it * 100f).toInt().coerceIn(0, 100) }
                                                        val progressLabel = if (pct != null) {
                                                            "正在下载 $pct% · ${formatBytes(dl.downloadedBytes)} / ${formatBytes(dl.totalBytes)}"
                                                        } else {
                                                            "正在下载 · ${formatBytes(dl.downloadedBytes)}"
                                                        }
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
                                                                    .background(colors.surface2),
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
                                                    Row(
                                                        modifier = Modifier.fillMaxWidth(),
                                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                                    ) {
                                                        androidx.compose.material3.OutlinedButton(
                                                            onClick = {
                                                                if (isDownloading) {
                                                                    viewModel.cancelAppUpdateDownload()
                                                                } else {
                                                                    runCatching { ctx.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(appUpdate.htmlUrl))) }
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
                                                            colors = ButtonDefaults.buttonColors(
                                                                containerColor = colors.primary,
                                                                contentColor = colors.onPrimary,
                                                            ),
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
            onToggleUninstallCleanForeign = viewModel::setUninstallCleanForeign,
            onPickUninstallStockImage = viewModel::pickUninstallStockImage,
            onClearUninstallCustomStock = viewModel::clearUninstallCustomStockImage,
            onStartCompleteUninstall = viewModel::startCompleteUninstall,
            onRebootAfterUninstall = viewModel::openPowerSheetFromFlash,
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
        migrationReady -> "内核迁移"
        state.errorCode == "EACCES" -> "密钥校验失败"
        else -> "未连接"
    }

    val subtitleText = when {
        status != null && status.kernelActive -> "${status.bootPartitionName} · 管理连接与镜像修补"
        status != null -> "等待连接 · 配置密钥或修补镜像"
        migrationReady -> "检测到 ${state.directRootChannelLabel ?: "外部 Root"}，可直接迁移并刷写 PhaseRoot"
        state.errorMessage != null -> state.errorMessage
        else -> "配置密钥或修补 boot 镜像"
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

    val heroInteraction = remember { MutableInteractionSource() }
    val heroPressed by heroInteraction.collectIsPressedAsState()
    val heroPressBg by animateColorAsState(
        targetValue = if (heroPressed) colors.surface2.copy(alpha = if (colors.isDark) 0.45f else 0.35f) else colors.surface2.copy(alpha = 0f),
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "hero_press_bg",
    )

    AntCard(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .pressScale(pressedScale = 0.985f)
                    .clip(RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 0.dp, bottomEnd = 0.dp))
                    .drawBehind { drawRect(heroPressBg) }
                    .clickable(
                        interactionSource = heroInteraction,
                        indication = null,
                    ) { if (migrationReady) onOpenDirectFlash() else onOpenSetup(0) }
                    .padding(
                        start = 16.dp,
                        end = 16.dp,
                        top = 16.dp,
                        bottom = 14.dp,
                    ),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    StatusPulseRing(state = ringState, size = 50.dp, animate = ringAnimate)
                    Spacer(modifier = Modifier.width(12.dp))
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
                            .size(32.dp)
                            .clip(CircleShape)
                            .background(colors.surface2),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ChevronRight,
                            contentDescription = "打开连接与修补",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }

                if (migrationReady) {
                    Spacer(modifier = Modifier.height(12.dp))
                    Surface(
                        onClick = onOpenDirectFlash,
                        shape = RoundedCornerShape(999.dp),
                        color = colors.primaryBg,
                        border = null,
                        modifier = Modifier.pressScale(),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.AutoFixHigh,
                                contentDescription = null,
                                tint = colors.primaryText,
                                modifier = Modifier.size(15.dp),
                            )
                            Text(
                                text = "开始内核迁移",
                                style = MaterialTheme.typography.labelMedium,
                                color = colors.primaryText,
                                maxLines = 1,
                                softWrap = false,
                            )
                        }
                    }
                }

                    if (status != null) {
                        Spacer(modifier = Modifier.height(14.dp))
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
                            StatusBadge(
                                label = if (status.daemonReady) "授权服务在线" else "授权服务离线",
                                tint = if (status.daemonReady) colors.statusActive else colors.statusDanger,
                            )
                            if (state.bootSlotInfo?.updateState == KernelUpdateState.UPDATE_AVAILABLE) {
                                StatusBadge(
                                    label = "内核可更新",
                                    tint = colors.statusDegraded,
                                    onClick = onOpenDirectFlash,
                                )
                            } else if (status.kernelsuActive) {
                                StatusBadge(label = "KernelSU 共存", tint = colors.statusDegraded)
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
                    AntDivider(
                        modifier = Modifier.padding(horizontal = 16.dp),
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 18.dp, end = 18.dp, top = 4.dp, bottom = 14.dp),
                    ) {
                        val hashInteraction = remember { MutableInteractionSource() }
                        val hashPressed by hashInteraction.collectIsPressedAsState()
                        val hashPressBg by animateColorAsState(
                            targetValue = if (hashPressed) colors.surface2.copy(alpha = if (colors.isDark) 0.65f else 0.55f) else colors.surface2.copy(alpha = 0f),
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                            label = "partition_hash_press",
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .drawBehind { drawRect(hashPressBg) }
                                .clickable(
                                    interactionSource = hashInteraction,
                                    indication = null,
                                    onClick = onToggleHashes,
                                )
                                .padding(horizontal = 8.dp, vertical = 10.dp),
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
    AntCard(
        onClick = onClick,
        modifier = modifier.pressScale(),
        shape = RoundedCornerShape(18.dp),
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
                        .size(32.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(colors.primaryBg),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = colors.primaryText,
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
    AntCard(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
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
                        shape = RoundedCornerShape(999.dp),
                        color = colors.surface2,
                    ) {
                        Text(
                            text = "v${BuildConfig.VERSION_NAME}",
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = colors.surface2,
                    ) {
                        Text(
                            text = telemetry.abi,
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            AntDivider()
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
                    label = "安全补丁",
                    value = telemetry.securityPatch,
                    isMono = true,
                    modifier = Modifier.weight(1f),
                )
                SpecCell(
                    label = "架构",
                    value = telemetry.abi,
                    isMono = true,
                    modifier = Modifier.weight(1f),
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            SpecCell(
                label = "内核版本",
                value = telemetry.kernelVersion,
                isMono = true,
                maxLines = 2,
                copyable = true,
                modifier = Modifier.fillMaxWidth(),
            )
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
    val reducedMotion = LocalReducedMotion.current
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    var copied by remember { mutableStateOf(false) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1400L)
            copied = false
        }
    }

    val specInteraction = remember { MutableInteractionSource() }
    val specPressed by specInteraction.collectIsPressedAsState()
    val specPressBg by animateColorAsState(
        targetValue = if (specPressed) colors.surface2.copy(alpha = 0.72f) else colors.surface2.copy(alpha = 0f),
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "spec_copy_press",
    )

    Column(
        modifier = modifier
            .then(
                if (copyable) {
                    Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .drawBehind { drawRect(specPressBg) }
                        .clickable(
                            interactionSource = specInteraction,
                            indication = null,
                        ) {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText(label, value))
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            copied = true
                        }
                        .padding(horizontal = 6.dp, vertical = 4.dp)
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
private fun StatusBadge(
    label: String,
    tint: Color,
    onClick: (() -> Unit)? = null,
) {
    val badgeModifier = if (onClick != null) {
        Modifier
            .pressScale(pressedScale = 0.96f)
            .clip(RoundedCornerShape(999.dp))
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onClick,
            )
    } else {
        Modifier
    }
    Box(
        modifier = badgeModifier
            .clip(RoundedCornerShape(999.dp))
            .background(tint.copy(alpha = 0.14f)),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = tint,
            maxLines = 1,
            softWrap = false,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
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
    val reducedMotion = LocalReducedMotion.current
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val pressBg by animateColorAsState(
        targetValue = if (pressed) colors.surface2.copy(alpha = 0.72f) else colors.surface2.copy(alpha = 0f),
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "hash_row_press_bg",
    )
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
            .clip(RoundedCornerShape(14.dp))
            .background(colors.surface2)
            .drawBehind { drawRect(pressBg) }
            .clickable(
                interactionSource = interaction,
                indication = null,
            ) {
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

private fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) String.format("%.1f MB", mb) else String.format("%.0f KB", bytes / 1024.0)
}
