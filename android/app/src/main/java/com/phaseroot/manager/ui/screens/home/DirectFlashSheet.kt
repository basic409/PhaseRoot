// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.components.PhaseRootMark
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.BootInspectState
import com.phaseroot.manager.util.InitBootCheckState
import com.phaseroot.manager.util.KernelUpdateState
import kotlinx.coroutines.launch
import java.security.SecureRandom

private data class PipelineStage(
    val index: Int,
    val title: String,
    val detail: String,
)

/**
 * Flagship Kernel Direct Flash Center — visual partition topology, 5-stage live pipeline timeline,
 * verified dual-partition rollback/recovery card, and unified power activation handoff.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DirectFlashSheet(
    state: HomeUiState,
    onStartDirectPatchAndFlash: () -> Unit,
    onSavePassphraseAndFlash: (String) -> Unit = {},
    onProbeDirectFlash: () -> Unit,
    onOpenPowerAfterFlash: () -> Unit,
    onRequestRestoreStockBoot: () -> Unit,
    onCancelRestoreStockBoot: () -> Unit,
    onSwitchToConnect: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val slotInfo = state.bootSlotInfo
    var showDetails by remember { mutableStateOf(false) }
    var showRestoreConfirm by remember { mutableStateOf(false) }
    var copiedSha by remember { mutableStateOf(false) }
    var inlinePassphrase by remember { mutableStateOf("") }
    var inlinePassVisible by remember { mutableStateOf(false) }
    var inlinePassCopied by remember { mutableStateOf(false) }

    val slotLabel = slotInfo?.bootPartitionName ?: "boot"
    val blocked = slotInfo?.isFlashBlockedByCheck == true
    val needsPassphraseSetup = state.directRootAvailable &&
        !state.patchSecretsReady &&
        state.patchKeyFileName == null &&
        !state.directFlashDone
    val canFlashDirect = state.directRootAvailable &&
        (state.patchSecretsReady || state.patchKeyFileName != null) &&
        !state.isDirectFlashing &&
        !blocked
    val canSavePassAndFlash = needsPassphraseSetup &&
        inlinePassphrase.trim().isNotEmpty() &&
        !state.isDirectFlashing &&
        !blocked
    val canFlash = canFlashDirect || canSavePassAndFlash

    val accent = when {
        state.directFlashError != null -> colors.statusDanger
        blocked -> colors.statusDanger
        state.directFlashDone -> colors.statusActive
        slotInfo?.updateState == KernelUpdateState.UPDATE_AVAILABLE -> colors.statusDegraded
        state.directRootAvailable -> colors.statusActive
        else -> colors.statusMuted
    }
    val ambientWash = remember(accent, colors.isDark) {
        Brush.radialGradient(
            colors = listOf(
                accent.copy(alpha = if (colors.isDark) 0.14f else 0.07f),
                Color.Transparent,
            ),
        )
    }

    val progressTarget = when {
        state.directFlashDone -> 1f
        state.directFlashTotalSteps > 0 && state.directFlashStep > 0 ->
            (state.directFlashStep.toFloat() / state.directFlashTotalSteps.toFloat()).coerceIn(0f, 1f)
        else -> 0f
    }
    val animatedProgress by animateFloatAsState(
        targetValue = progressTarget,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
        label = "direct_flash_progress",
    )

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface1,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(ambientWash)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // A. Precision Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = accent.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.36f)),
                ) {
                    Box(
                        modifier = Modifier.size(40.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        if (state.isDirectFlashing) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = accent,
                            )
                        } else {
                            PhaseRootMark(size = 21.dp, tint = accent)
                        }
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = when {
                            blocked -> "内核分区预检受阻"
                            slotInfo?.updateState == KernelUpdateState.UPDATE_AVAILABLE -> "内核载荷更新"
                            slotInfo?.updateState == KernelUpdateState.UP_TO_DATE -> "内核分区管理"
                            else -> "内核直刷中心"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(if (state.directRootAvailable) colors.statusActive else colors.statusMuted),
                        )
                        Text(
                            text = state.directRootChannelLabel ?: "等待 Root 通道",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (state.directRootAvailable) colors.statusActive else colors.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Surface(
                    onClick = onProbeDirectFlash,
                    enabled = !state.isProbingBootSlot && !state.isDirectFlashing,
                    shape = CircleShape,
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.size(36.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        if (state.isProbingBootSlot) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(15.dp),
                                strokeWidth = 2.dp,
                                color = colors.primary,
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Rounded.Refresh,
                                contentDescription = "重新检测",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(17.dp),
                            )
                        }
                    }
                }
            }

            // B. Visual Partition Topology Card
            val topRimBrush = remember(colors.isDark) {
                Brush.horizontalGradient(
                    colors = listOf(
                        Color.Transparent,
                        Color.White.copy(alpha = if (colors.isDark) 0.14f else 0.70f),
                        Color.Transparent,
                    ),
                )
            }
            Surface(
                shape = RoundedCornerShape(18.dp),
                color = colors.surface2,
                border = BorderStroke(1.dp, colors.outlineSubtle),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(1.dp)
                            .padding(horizontal = 18.dp)
                            .background(topRimBrush),
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(15.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        if (!state.directRootAvailable) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Key,
                                    contentDescription = null,
                                    tint = colors.statusDegraded,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = if (state.isProbingBootSlot) {
                                        "正在检测刷入通道…"
                                    } else {
                                        "未检测到可用通道，请先完成连接或授予权限。"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        } else {
                            slotInfo?.let { info ->
                                // Row 1: Active boot partition
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    val slotTag = info.slotSuffix.uppercase().removePrefix("_").ifEmpty { "A/B" }
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = colors.surface1,
                                        border = BorderStroke(1.dp, colors.outlineSubtle),
                                    ) {
                                        Text(
                                            text = if (info.slotSuffix.isEmpty()) "NON-A/B" else "SLOT $slotTag",
                                            style = PhaseRootMonoStyle,
                                            color = colors.textSecondary,
                                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                        )
                                    }
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = info.bootPartitionName,
                                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = colors.textPrimary,
                                        )
                                        Text(
                                            text = info.partitionSizeLabel,
                                            style = PhaseRootMonoStyle,
                                            color = colors.textSecondary,
                                        )
                                    }
                                    val (chipText, chipColor) = when (info.bootInspectState) {
                                        BootInspectState.UNKNOWN -> "检测异常" to colors.statusDanger
                                        BootInspectState.PATCHED -> "已注入" to colors.statusActive
                                        BootInspectState.UNPATCHED -> "原厂" to colors.textSecondary
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(999.dp),
                                        color = chipColor.copy(alpha = 0.14f),
                                        border = BorderStroke(1.dp, chipColor.copy(alpha = 0.34f)),
                                    ) {
                                        Text(
                                            text = chipText,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = chipColor,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                        )
                                    }
                                }

                                // Payload Fingerprint Diff Strip
                                when (info.updateState) {
                                    KernelUpdateState.UNKNOWN -> {
                                        Surface(
                                            shape = RoundedCornerShape(12.dp),
                                            color = colors.statusDanger.copy(alpha = 0.12f),
                                            border = BorderStroke(1.dp, colors.statusDanger.copy(alpha = 0.38f)),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(10.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            ) {
                                                Icon(
                                                    imageVector = Icons.Rounded.ErrorOutline,
                                                    contentDescription = null,
                                                    tint = colors.statusDanger,
                                                    modifier = Modifier.size(16.dp),
                                                )
                                                Text(
                                                    text = info.bootInspectError ?: "无法识别当前 boot 分区状态，已阻止写入",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = colors.statusDanger,
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                        }
                                    }
                                    KernelUpdateState.UPDATE_AVAILABLE -> {
                                        Surface(
                                            shape = RoundedCornerShape(12.dp),
                                            color = colors.surface1,
                                            border = BorderStroke(1.dp, colors.statusDegraded.copy(alpha = 0.32f)),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Column(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                                verticalArrangement = Arrangement.spacedBy(4.dp),
                                            ) {
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                ) {
                                                    Text(
                                                        text = "v${info.appVersionName}",
                                                        style = PhaseRootMonoStyle,
                                                        color = colors.statusDegraded,
                                                        fontWeight = FontWeight.SemiBold,
                                                    )
                                                    Text(
                                                        text = "#${info.installedPayloadVersion ?: "旧"} → #${info.appVersionCode}",
                                                        style = PhaseRootMonoStyle,
                                                        color = colors.textSecondary,
                                                    )
                                                    Spacer(modifier = Modifier.weight(1f))
                                                    Text(
                                                        text = "可更新",
                                                        style = MaterialTheme.typography.labelSmall,
                                                        color = colors.statusDegraded,
                                                    )
                                                }
                                                Row(
                                                    modifier = Modifier.fillMaxWidth(),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                                ) {
                                                    Text(
                                                        text = "[ ${info.installedStubFp.take(8).ifEmpty { "旧版" }} ]",
                                                        style = PhaseRootMonoStyle,
                                                        color = colors.textSecondary,
                                                    )
                                                    Text("→", style = PhaseRootMonoStyle, color = colors.statusDegraded)
                                                    Text(
                                                        text = "[ ${info.bundledStubFp.take(8)} ]",
                                                        style = PhaseRootMonoStyle,
                                                        color = colors.statusDegraded,
                                                        fontWeight = FontWeight.SemiBold,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                    KernelUpdateState.UP_TO_DATE -> {
                                        Surface(
                                            shape = RoundedCornerShape(12.dp),
                                            color = colors.surface1,
                                            border = BorderStroke(1.dp, colors.outlineSubtle),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            ) {
                                                Text(
                                                    text = "v${info.appVersionName} (#${info.installedPayloadVersion ?: info.appVersionCode}) · [ ${info.installedStubFp.take(8)} ]",
                                                    style = PhaseRootMonoStyle,
                                                    color = colors.statusActive,
                                                    maxLines = 1,
                                                    overflow = TextOverflow.Ellipsis,
                                                    modifier = Modifier.weight(1f),
                                                )
                                                Text(
                                                    text = "已是最新",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = colors.statusActive,
                                                )
                                            }
                                        }
                                    }
                                    KernelUpdateState.NOT_INSTALLED -> {
                                        Surface(
                                            shape = RoundedCornerShape(12.dp),
                                            color = colors.surface1,
                                            border = BorderStroke(1.dp, colors.outlineSubtle),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            ) {
                                                Text("原厂镜像", style = PhaseRootMonoStyle, color = colors.textSecondary)
                                                Text("→", style = PhaseRootMonoStyle, color = colors.statusActive)
                                                Text(
                                                    text = "[ ${info.bundledStubFp.take(8).ifEmpty { "就绪" }} ]",
                                                    style = PhaseRootMonoStyle,
                                                    color = colors.statusActive,
                                                    fontWeight = FontWeight.SemiBold,
                                                )
                                                Spacer(modifier = Modifier.weight(1f))
                                                Text(
                                                    text = "待刷入",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    color = colors.textSecondary,
                                                )
                                            }
                                        }
                                    }
                                }

                                // Row 2: init_boot partition (fixed-height structure, zero jump)
                                if (info.hasInitBoot) {
                                    val initSize = "%.1f".format(info.initBootBytes / (1024.0 * 1024.0))
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        when (info.initBootCheckState) {
                                            InitBootCheckState.UNCHECKED -> {
                                                if (state.isProbingBootSlot) {
                                                    CircularProgressIndicator(
                                                        modifier = Modifier.size(13.dp),
                                                        strokeWidth = 1.8.dp,
                                                        color = colors.textSecondary,
                                                    )
                                                } else {
                                                    Box(
                                                        modifier = Modifier
                                                            .size(7.dp)
                                                            .clip(CircleShape)
                                                            .background(colors.statusMuted),
                                                    )
                                                }
                                                Text(
                                                    text = "${info.initBootPartitionName} ($initSize MiB) · " +
                                                        if (state.isProbingBootSlot) "检测中…" else "待检测",
                                                    style = PhaseRootMonoStyle,
                                                    color = colors.textSecondary,
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                            InitBootCheckState.CLEAN -> {
                                                Box(
                                                    modifier = Modifier
                                                        .size(7.dp)
                                                        .clip(CircleShape)
                                                        .background(colors.statusActive),
                                                )
                                                Text(
                                                    text = "${info.initBootPartitionName} ($initSize MiB) · 原厂洁净",
                                                    style = PhaseRootMonoStyle,
                                                    color = colors.textSecondary,
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                            InitBootCheckState.KSU_PATCHED -> {
                                                Icon(
                                                    imageVector = Icons.Rounded.Warning,
                                                    contentDescription = null,
                                                    tint = colors.statusDegraded,
                                                    modifier = Modifier.size(15.dp),
                                                )
                                                Text(
                                                    text = "${info.initBootPartitionName} 已由 KernelSU 修改 · 刷入时自动还原",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = colors.statusDegraded,
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                            InitBootCheckState.CHECK_FAILED -> {
                                                Icon(
                                                    imageVector = Icons.Rounded.ErrorOutline,
                                                    contentDescription = null,
                                                    tint = colors.statusDanger,
                                                    modifier = Modifier.size(15.dp),
                                                )
                                                Text(
                                                    text = "${info.initBootPartitionName} 检测失败 · 已阻止刷写",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = colors.statusDanger,
                                                    fontWeight = FontWeight.Medium,
                                                    modifier = Modifier.weight(1f),
                                                )
                                            }
                                            InitBootCheckState.NOT_APPLICABLE -> Unit
                                        }
                                    }
                                    if (info.initBootCheckState == InitBootCheckState.CHECK_FAILED && !info.initBootCheckError.isNullOrBlank()) {
                                        Text(
                                            text = info.initBootCheckError,
                                            style = PhaseRootMonoStyle,
                                            color = colors.statusDanger,
                                        )
                                    }
                                }

                                // Backup protection footer strip
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Security,
                                        contentDescription = null,
                                        tint = if (info.hasStockBackup) colors.statusActive else colors.statusMuted,
                                        modifier = Modifier.size(14.dp),
                                    )
                                    Text(
                                        text = if (info.hasStockBackup) {
                                            "已保护原厂备份" +
                                                if (info.backupSha256.isNotBlank()) " · SHA ${info.backupSha256.take(10)}…" else ""
                                        } else {
                                            "首次刷入将自动备份原厂分区"
                                        },
                                        style = PhaseRootMonoStyle,
                                        color = colors.textSecondary,
                                    )
                                }
                            } ?: Text(
                                text = if (state.isProbingBootSlot) "正在读取当前槽位信息…" else "未读取到槽位详情，点击右上角刷新",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary,
                            )
                        }
                    }
                }
            }

            // C. 5-Stage Visual Pipeline Timeline
            if (state.isDirectFlashing || state.directFlashStep > 0 || state.directFlashStageTitle.isNotBlank()) {
                val stages = listOf(
                    PipelineStage(1, "分区预检与保护", "校验 boot / init_boot 状态并锁定原厂备份"),
                    PipelineStage(2, "提取活动分区镜像", "读取当前 $slotLabel 作为源镜像与回滚快照"),
                    PipelineStage(3, "写入内核组件与配置", "写入内核组件与配置信息"),
                    PipelineStage(4, "写入分区并完成完整性校验", "写入目标分区并完成完整性校验"),
                    PipelineStage(5, "整理启动镜像与同步组件", "清理旧残留并同步用户态工具"),
                )
                // Map backend step 1..7 onto 1..5 intuitive stages
                val currentStage = when {
                    state.directFlashDone -> 5
                    state.directFlashStep <= 1 -> 1
                    state.directFlashStep == 2 -> 2
                    state.directFlashStep == 3 -> 3
                    state.directFlashStep == 4 -> 4
                    state.directFlashStep in 5..6 -> 5
                    else -> 5
                }
                val pct = (animatedProgress * 100f).toInt().coerceIn(0, 100)
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = colors.surface2,
                    border = BorderStroke(
                        1.dp,
                        if (state.directFlashError != null) colors.statusDanger.copy(alpha = 0.42f)
                        else if (state.directFlashDone) colors.statusActive.copy(alpha = 0.42f)
                        else colors.outlineSubtle,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(15.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = state.directFlashStageTitle.ifBlank {
                                    if (state.directFlashDone) "刷写完成" else "正在处理…"
                                },
                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                color = if (state.directFlashError != null) colors.statusDanger else colors.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = "$pct%",
                                style = PhaseRootMonoStyle,
                                color = if (state.directFlashError != null) colors.statusDanger
                                else if (state.directFlashDone) colors.statusActive
                                else colors.primary,
                            )
                        }
                        LinearProgressIndicator(
                            progress = { animatedProgress },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(5.dp)
                                .clip(CircleShape),
                            color = when {
                                state.directFlashError != null -> colors.statusDanger
                                state.directFlashDone -> colors.statusActive
                                else -> colors.primary
                            },
                            trackColor = colors.surface1,
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            stages.forEach { stage ->
                                val failedHere = state.directFlashError != null && stage.index == currentStage
                                val done = state.directFlashDone || stage.index < currentStage
                                val active = !state.directFlashDone && !failedHere && stage.index == currentStage && state.isDirectFlashing
                                val tint = when {
                                    failedHere -> colors.statusDanger
                                    done -> colors.statusActive
                                    active -> colors.primary
                                    else -> colors.statusMuted
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(20.dp)
                                            .clip(CircleShape)
                                            .background(tint.copy(alpha = 0.16f)),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        when {
                                            failedHere -> Icon(
                                                Icons.Rounded.ErrorOutline,
                                                contentDescription = null,
                                                tint = colors.statusDanger,
                                                modifier = Modifier.size(13.dp),
                                            )
                                            done -> Icon(
                                                Icons.Rounded.Check,
                                                contentDescription = null,
                                                tint = colors.statusActive,
                                                modifier = Modifier.size(13.dp),
                                            )
                                            active -> CircularProgressIndicator(
                                                modifier = Modifier.size(12.dp),
                                                strokeWidth = 1.8.dp,
                                                color = colors.primary,
                                            )
                                            else -> Box(
                                                modifier = Modifier
                                                    .size(5.dp)
                                                    .clip(CircleShape)
                                                    .background(colors.statusMuted),
                                            )
                                        }
                                    }
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = stage.title,
                                            style = MaterialTheme.typography.bodySmall.copy(
                                                fontWeight = if (done || active || failedHere) FontWeight.Medium else FontWeight.Normal,
                                            ),
                                            color = if (done || active || failedHere) colors.textPrimary else colors.textSecondary,
                                        )
                                        if (active && state.directFlashLogs.isNotEmpty()) {
                                            Text(
                                                text = state.directFlashLogs.last(),
                                                style = PhaseRootMonoStyle,
                                                color = colors.textSecondary,
                                                maxLines = 1,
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

            // D. Hero Success Result Card
            AnimatedVisibility(
                visible = state.directFlashDone && !state.isDirectFlashing,
                enter = fadeIn(MotionSpecs.standardTween(180)) + expandVertically(MotionSpecs.drawerTween(210)),
                exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
            ) {
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = colors.statusActive.copy(alpha = 0.10f),
                    border = BorderStroke(1.dp, colors.statusActive.copy(alpha = 0.40f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(15.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = colors.statusActive,
                                modifier = Modifier.size(20.dp),
                            )
                            Text(
                                text = "分区刷入并回读校验通过",
                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                color = colors.statusActive,
                            )
                        }
                        state.directFlashFlashedPartition?.let { part ->
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = colors.surface1,
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Text(
                                    text = "目标分区：$part",
                                    style = PhaseRootMonoStyle,
                                    color = colors.textPrimary,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                )
                            }
                        }
                        state.directFlashVerifiedSha256?.takeIf { it.isNotBlank() }?.let { sha ->
                            val copied = copiedSha
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(colors.surface1)
                                    .clickable {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cm.setPrimaryClip(ClipData.newPlainText("boot SHA-256", sha))
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        copiedSha = true
                                    }
                                    .padding(horizontal = 10.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "SHA-256 $sha",
                                    style = PhaseRootMonoStyle,
                                    color = colors.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                Icon(
                                    imageVector = if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                    contentDescription = "复制 SHA-256",
                                    tint = if (copied) colors.statusActive else colors.textSecondary,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                        if (state.directFlashInitBootRestored) {
                            Text(
                                text = "已还原 ${slotInfo?.initBootPartitionName ?: "init_boot"}（${state.directFlashInitBootMethod ?: "自动还原"}）",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.statusActive,
                            )
                        }
                    }
                }
            }

            // Safety & Recovery Card (Rollback / Manual Recovery)
            val showRecoveryCard = state.directFlashError != null && !state.isDirectFlashing
            AnimatedVisibility(
                visible = showRecoveryCard,
                enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(MotionSpecs.drawerTween(180)),
                exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
            ) {
                val manual = state.directFlashNeedsManualRecovery
                val cardTint = if (manual) colors.statusDanger else colors.statusDegraded
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = cardTint.copy(alpha = 0.11f),
                    border = BorderStroke(1.dp, cardTint.copy(alpha = 0.42f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ErrorOutline,
                                contentDescription = null,
                                tint = cardTint,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = state.directFlashError.orEmpty(),
                                style = MaterialTheme.typography.bodySmall.copy(fontWeight = FontWeight.Medium),
                                color = cardTint,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        state.directFlashRollbackSummary?.takeIf { it.isNotBlank() }?.let { summary ->
                            Text(
                                text = summary,
                                style = PhaseRootMonoStyle,
                                color = colors.textPrimary,
                            )
                        }
                        if (state.directFlashRecoveryCommands.isNotEmpty()) {
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = colors.terminalBg,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    state.directFlashRecoveryCommands.forEach { cmd ->
                                        Text(
                                            text = cmd,
                                            style = PhaseRootMonoStyle,
                                            color = colors.terminalText,
                                        )
                                    }
                                }
                            }
                        }
                        if (manual && slotInfo?.hasStockBackup == true) {
                            Button(
                                onClick = onRequestRestoreStockBoot,
                                enabled = !state.restoringStockBoot,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(44.dp),
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.statusDanger,
                                    contentColor = colors.onPrimary,
                                ),
                            ) {
                                Text(if (state.restoringStockBoot) "正在还原原厂 boot…" else "立即还原原厂 boot")
                            }
                        }
                    }
                }
            }

            // E. Unified Action Dock
            if (state.directRootAvailable) {
                if (!state.directFlashDone) {
                    if (needsPassphraseSetup) {
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = colors.surface2,
                            border = BorderStroke(1.dp, colors.outlineSubtle),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Key,
                                        contentDescription = null,
                                        tint = colors.primary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Text(
                                        text = "设置访问口令",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = colors.textPrimary,
                                        modifier = Modifier.weight(1f),
                                    )
                                    Text(
                                        text = if (inlinePassCopied) "已复制" else "随机生成 / 复制",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.primary,
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .clickable {
                                                val rng = SecureRandom()
                                                val bytes = ByteArray(12)
                                                rng.nextBytes(bytes)
                                                val token = bytes.joinToString("") { "%02x".format(it) }
                                                inlinePassphrase = token
                                                inlinePassCopied = false
                                            }
                                            .padding(horizontal = 6.dp, vertical = 2.dp),
                                    )
                                }
                                OutlinedTextField(
                                    value = inlinePassphrase,
                                    onValueChange = {
                                        inlinePassphrase = it
                                        inlinePassCopied = false
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    placeholder = {
                                        Text(
                                            text = "输入或随机生成访问口令",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = colors.statusMuted,
                                        )
                                    },
                                    visualTransformation = if (inlinePassVisible) VisualTransformation.None else PasswordVisualTransformation(),
                                    trailingIcon = {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            TextButton(
                                                onClick = { inlinePassVisible = !inlinePassVisible },
                                                modifier = Modifier.height(32.dp),
                                            ) {
                                                Text(
                                                    text = if (inlinePassVisible) "隐藏" else "显示",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    maxLines = 1,
                                                )
                                            }
                                            if (inlinePassphrase.isNotEmpty()) {
                                                IconButton(
                                                    onClick = {
                                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                        cm.setPrimaryClip(ClipData.newPlainText("phaseroot-pass", inlinePassphrase))
                                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                                        inlinePassCopied = true
                                                    },
                                                    modifier = Modifier.size(32.dp),
                                                ) {
                                                    Icon(
                                                        imageVector = if (inlinePassCopied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                                        contentDescription = "复制口令",
                                                        tint = if (inlinePassCopied) colors.statusActive else colors.textSecondary,
                                                        modifier = Modifier.size(15.dp),
                                                    )
                                                }
                                            }
                                        }
                                    },
                                    shape = RoundedCornerShape(12.dp),
                                )
                                Text(
                                    text = "该口令同时用于派生你的 PhaseRoot 私钥，刷入重启后需用同一口令连接；系统重启后无法找回，请妥善保存。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                        }
                    }
                    val ctaText = when {
                        state.isDirectFlashing -> state.directFlashStageTitle.ifBlank { "正在直接刷入分区…" }
                        blocked -> "预检未通过 · 已阻止刷写"
                        needsPassphraseSetup -> "保存口令并刷入 $slotLabel"
                        slotInfo?.updateState == KernelUpdateState.UPDATE_AVAILABLE -> "更新内核载荷至 $slotLabel"
                        slotInfo?.updateState == KernelUpdateState.UP_TO_DATE -> "重新刷入 $slotLabel"
                        else -> "修补并刷入 $slotLabel"
                    }
                    val ctaContainer = when {
                        blocked -> colors.statusDanger.copy(alpha = 0.16f)
                        needsPassphraseSetup -> colors.statusActive
                        slotInfo?.updateState == KernelUpdateState.UP_TO_DATE -> colors.surface2
                        else -> colors.statusActive
                    }
                    val ctaContent = when {
                        blocked -> colors.statusDanger
                        slotInfo?.updateState == KernelUpdateState.UP_TO_DATE -> colors.textPrimary
                        else -> colors.onPrimary
                    }
                    Button(
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            if (needsPassphraseSetup) {
                                onSavePassphraseAndFlash(inlinePassphrase.trim())
                            } else {
                                onStartDirectPatchAndFlash()
                            }
                        },
                        enabled = canFlash,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .pressScale(enabled = canFlash),
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ctaContainer,
                            contentColor = ctaContent,
                            disabledContainerColor = colors.surface2,
                            disabledContentColor = colors.statusMuted,
                        ),
                    ) {
                        if (state.isDirectFlashing) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                strokeWidth = 2.dp,
                                color = colors.onPrimary,
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(state.directFlashStageTitle.ifBlank { "正在直接刷入分区…" })
                        } else {
                            Icon(
                                imageVector = if (blocked) Icons.Rounded.Warning else Icons.Rounded.AutoFixHigh,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(ctaText)
                        }
                    }
                    if (blocked) {
                        OutlinedButton(
                            onClick = onProbeDirectFlash,
                            enabled = !state.isProbingBootSlot,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(44.dp),
                            shape = RoundedCornerShape(13.dp),
                            border = BorderStroke(1.dp, colors.outlineSubtle),
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("重新检测分区状态")
                        }
                    } else if (!state.patchSecretsReady && state.patchKeyFileName == null && !needsPassphraseSetup) {
                        Text(
                            text = "需先完成连接或关联凭据文件后才能修补并刷入。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                    }
                } else {
                    // Post-flash hero activation CTA -> opens flagship PowerActionSheet
                    Button(
                        onClick = {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onOpenPowerAfterFlash()
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(52.dp)
                            .pressScale(),
                        shape = RoundedCornerShape(16.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.statusActive,
                            contentColor = colors.onPrimary,
                        ),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.PowerSettingsNew,
                            contentDescription = null,
                            modifier = Modifier.size(19.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("重启设备以激活新内核")
                    }
                }
            }

            // Inline Stock Restore Drawer (triggered from utility chip)
            AnimatedVisibility(
                visible = showRestoreConfirm && slotInfo?.hasStockBackup == true && !state.isDirectFlashing,
                enter = fadeIn(MotionSpecs.standardTween(140)) + expandVertically(MotionSpecs.drawerTween(160)),
                exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
            ) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = if (state.confirmRestorePending) "确认将原厂备份写回 ${slotInfo?.bootPartitionName ?: "boot"}？" else "使用已备份的原厂 boot 镜像恢复分区",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textPrimary,
                        )
                        slotInfo?.backupSha256?.takeIf { it.isNotBlank() }?.let { sha ->
                            Text(
                                text = "备份 SHA-256 ${sha.take(16)}…",
                                style = PhaseRootMonoStyle,
                                color = colors.textSecondary,
                            )
                        }
                        if (state.confirmRestorePending) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Button(
                                    onClick = {
                                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                        onRequestRestoreStockBoot()
                                    },
                                    modifier = Modifier.weight(1f).height(40.dp),
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.statusDanger,
                                        contentColor = colors.onPrimary,
                                    ),
                                ) {
                                    Text("确认还原")
                                }
                                OutlinedButton(
                                    onClick = {
                                        showRestoreConfirm = false
                                        onCancelRestoreStockBoot()
                                    },
                                    modifier = Modifier.weight(1f).height(40.dp),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Text("取消")
                                }
                            }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    showRestoreConfirm = true
                                    onRequestRestoreStockBoot()
                                },
                                enabled = !state.restoringStockBoot,
                                modifier = Modifier.fillMaxWidth().height(40.dp),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Text(if (state.restoringStockBoot) "正在还原原厂镜像…" else "还原原厂 boot")
                            }
                        }
                    }
                }
            }

            // Compact Utility Chip Footer
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (slotInfo?.hasStockBackup == true) {
                    Surface(
                        onClick = {
                            showRestoreConfirm = !showRestoreConfirm
                            if (!showRestoreConfirm) onCancelRestoreStockBoot()
                        },
                        enabled = !state.isDirectFlashing,
                        shape = RoundedCornerShape(10.dp),
                        color = colors.surface2,
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                        modifier = Modifier.weight(1f).pressScale(enabled = !state.isDirectFlashing),
                    ) {
                        Row(
                            modifier = Modifier.padding(vertical = 10.dp),
                            horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(Icons.Rounded.RestartAlt, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(14.dp))
                            Text("原厂还原", style = MaterialTheme.typography.labelSmall, color = colors.textSecondary, maxLines = 1)
                        }
                    }
                }
                Surface(
                    onClick = onSwitchToConnect,
                    enabled = !state.isDirectFlashing,
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.weight(1f).pressScale(enabled = !state.isDirectFlashing),
                ) {
                    Row(
                        modifier = Modifier.padding(vertical = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.Key, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(14.dp))
                        Text("口令连接", style = MaterialTheme.typography.labelSmall, color = colors.textSecondary, maxLines = 1)
                    }
                }
                Surface(
                    onClick = { showDetails = !showDetails },
                    enabled = state.directFlashLogs.isNotEmpty(),
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.weight(1f).pressScale(enabled = state.directFlashLogs.isNotEmpty()),
                ) {
                    Row(
                        modifier = Modifier.padding(vertical = 10.dp),
                        horizontalArrangement = Arrangement.spacedBy(5.dp, Alignment.CenterHorizontally),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(Icons.Rounded.Terminal, contentDescription = null, tint = colors.textSecondary, modifier = Modifier.size(14.dp))
                        Text(
                            text = if (showDetails) "收起日志" else "日志 (${state.directFlashLogs.size})",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                            maxLines = 1,
                        )
                    }
                }
            }

            if (showDetails && state.directFlashLogs.isNotEmpty()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.terminalBg,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("刷入日志", style = MaterialTheme.typography.labelSmall, color = colors.textSecondary)
                            IconButton(
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("phaseroot-flash-log", state.directFlashLogs.joinToString("\n")))
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                },
                                modifier = Modifier.size(28.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.ContentCopy,
                                    contentDescription = "复制日志",
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            state.directFlashLogs.forEach { line ->
                                Text(
                                    text = line,
                                    style = PhaseRootMonoStyle,
                                    color = colors.terminalText,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
