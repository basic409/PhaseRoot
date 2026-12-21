// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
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
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.BuildCircle
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeveloperBoard
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Usb
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.RebootMode

/**
 * Flagship Power & Reboot Sheet — replaces legacy inline red confirmation buttons with a calm
 * two-stage instrument dock, live slot/post-flash context, and a 2x2 precision bento boot grid.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PowerActionSheet(
    state: HomeUiState,
    onSelectRebootMode: (RebootMode) -> Unit,
    onRequestReboot: () -> Unit,
    onCancelReboot: () -> Unit,
    onSwitchToConnect: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val selectedMode = state.selectedRebootMode
    val postFlash = state.powerSheetPostFlash

    val accent = if (postFlash) colors.statusActive else colors.primary
    val ambientGlow = remember(accent, colors.isDark) {
        Brush.radialGradient(
            colors = listOf(
                accent.copy(alpha = if (colors.isDark) 0.16f else 0.08f),
                Color.Transparent,
            ),
        )
    }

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
                .background(ambientGlow)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // Custom precision drag handle
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 2.dp, bottom = 4.dp),
                contentAlignment = Alignment.Center,
            ) {
                Box(
                    modifier = Modifier
                        .size(width = 36.dp, height = 4.dp)
                        .clip(CircleShape)
                        .background(colors.outlineSubtle),
                )
            }

            // Header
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
                        Icon(
                            imageVector = Icons.Rounded.PowerSettingsNew,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(21.dp),
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "电源与重启",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    val subtitle = if (postFlash) {
                        "新内核已写入 · 重启后生效"
                    } else if (state.directRootAvailable) {
                        "当前通道：${state.directRootChannelLabel ?: "Root 已就绪"}"
                    } else {
                        "需先连接内核或授予 Root 权限"
                    }
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (postFlash) colors.statusActive else colors.textSecondary,
                    )
                }
                if (postFlash) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = colors.statusActive.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, colors.statusActive.copy(alpha = 0.34f)),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(6.dp)
                                    .clip(CircleShape)
                                    .background(colors.statusActive),
                            )
                            Text(
                                text = "待重启",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.statusActive,
                            )
                        }
                    }
                }
            }

            // Hero Primary Mode Card — Normal Reboot
            val isNormalSelected = selectedMode == RebootMode.NORMAL
            val normalBorder by animateColorAsState(
                targetValue = if (isNormalSelected) accent.copy(alpha = 0.55f) else colors.outlineSubtle,
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                label = "power_normal_border",
            )
            Surface(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectRebootMode(RebootMode.NORMAL)
                },
                shape = RoundedCornerShape(18.dp),
                color = if (isNormalSelected) accent.copy(alpha = if (colors.isDark) 0.11f else 0.07f) else colors.surface2,
                border = BorderStroke(1.dp, normalBorder),
                modifier = Modifier
                    .fillMaxWidth()
                    .pressScale(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(accent.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.RestartAlt,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(24.dp),
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = RebootMode.NORMAL.label,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = RebootMode.NORMAL.subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                    }
                    if (isNormalSelected) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = "已选择",
                            tint = accent,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                }
            }

            // Advanced Boot Modes — 2x2 Precision Bento Grid
            Text(
                text = "高级启动模式",
                style = MaterialTheme.typography.labelMedium,
                color = colors.textSecondary,
                modifier = Modifier.padding(start = 2.dp),
            )
            val advancedModes = listOf(
                Triple(RebootMode.USERSPACE, Icons.Rounded.Bolt, "软重启"),
                Triple(RebootMode.RECOVERY, Icons.Rounded.BuildCircle, "Recovery"),
                Triple(RebootMode.BOOTLOADER, Icons.Rounded.DeveloperBoard, "Bootloader"),
                Triple(RebootMode.FASTBOOTD, Icons.Rounded.Usb, "Fastbootd"),
            )
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                advancedModes.chunked(2).forEach { rowModes ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        rowModes.forEach { (mode, icon, shortLabel) ->
                            val selected = selectedMode == mode
                            val tileBorder by animateColorAsState(
                                targetValue = if (selected) accent.copy(alpha = 0.55f) else colors.outlineSubtle,
                                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 150),
                                label = "power_mode_border_${mode.name}",
                            )
                            Surface(
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelectRebootMode(mode)
                                },
                                shape = RoundedCornerShape(16.dp),
                                color = if (selected) accent.copy(alpha = if (colors.isDark) 0.11f else 0.07f) else colors.surface2,
                                border = BorderStroke(1.dp, tileBorder),
                                modifier = Modifier
                                    .weight(1f)
                                    .pressScale(),
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(13.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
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
                                                .background(if (selected) accent.copy(alpha = 0.18f) else colors.surface1),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Icon(
                                                imageVector = icon,
                                                contentDescription = null,
                                                tint = if (selected) accent else colors.textPrimary,
                                                modifier = Modifier.size(16.dp),
                                            )
                                        }
                                        if (selected) {
                                            Box(
                                                modifier = Modifier
                                                    .size(7.dp)
                                                    .clip(CircleShape)
                                                    .background(accent),
                                            )
                                        }
                                    }
                                    Text(
                                        text = shortLabel,
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = colors.textPrimary,
                                        maxLines = 1,
                                    )
                                    Text(
                                        text = mode.subtitle,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.textSecondary,
                                        maxLines = 2,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Unified Two-Stage Confirmation Dock
            if (!state.directRootAvailable) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.WarningAmber,
                                contentDescription = null,
                                tint = colors.statusDegraded,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = "未检测到可用 Root 通道，连接口令或授予 Root 后即可重启。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        OutlinedButton(
                            onClick = onSwitchToConnect,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(44.dp)
                                .pressScale(),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.outlineSubtle),
                        ) {
                            Text("前往连接")
                        }
                    }
                }
            } else {
                val armed = state.confirmRebootPending
                val armedBorder by animateColorAsState(
                    targetValue = if (armed) colors.statusDanger.copy(alpha = 0.50f) else colors.outlineSubtle,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 150),
                    label = "power_dock_border",
                )
                Surface(
                    shape = RoundedCornerShape(18.dp),
                    color = if (armed) colors.statusDanger.copy(alpha = 0.10f) else colors.surface2,
                    border = BorderStroke(1.dp, armedBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AnimatedContent(
                            targetState = armed,
                            transitionSpec = {
                                fadeIn(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 120)) togetherWith
                                    fadeOut(tween(MotionSpecs.EXIT_FADE_MS))
                            },
                            label = "power_dock_stage",
                        ) { isArmed ->
                            if (isArmed) {
                                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.WarningAmber,
                                            contentDescription = null,
                                            tint = colors.statusDanger,
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Text(
                                            text = "即将执行：${selectedMode.label}（${selectedMode.subtitle}）",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = colors.statusDanger,
                                            modifier = Modifier.weight(1f),
                                        )
                                    }
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        Button(
                                            onClick = {
                                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                                onRequestReboot()
                                            },
                                            enabled = !state.isRebooting,
                                            modifier = Modifier
                                                .weight(1.35f)
                                                .height(46.dp)
                                                .pressScale(enabled = !state.isRebooting),
                                            shape = RoundedCornerShape(13.dp),
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = colors.statusDanger,
                                                contentColor = colors.onPrimary,
                                            ),
                                        ) {
                                            if (state.isRebooting) {
                                                CircularProgressIndicator(
                                                    modifier = Modifier.size(16.dp),
                                                    strokeWidth = 2.dp,
                                                    color = colors.onPrimary,
                                                )
                                                Spacer(modifier = Modifier.width(8.dp))
                                                Text("正在重启…")
                                            } else {
                                                Text("确认执行")
                                            }
                                        }
                                        OutlinedButton(
                                            onClick = onCancelReboot,
                                            enabled = !state.isRebooting,
                                            modifier = Modifier
                                                .weight(0.85f)
                                                .height(46.dp)
                                                .pressScale(enabled = !state.isRebooting),
                                            shape = RoundedCornerShape(13.dp),
                                            border = BorderStroke(1.dp, colors.outlineSubtle),
                                        ) {
                                            Text("取消")
                                        }
                                    }
                                }
                            } else {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(
                                        onClick = {
                                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                            onRequestReboot()
                                        },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(50.dp)
                                            .pressScale(),
                                        shape = RoundedCornerShape(14.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = if (postFlash) colors.statusActive else colors.primary,
                                            contentColor = if (postFlash) colors.onPrimary else colors.onPrimary,
                                        ),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.PowerSettingsNew,
                                            contentDescription = null,
                                            modifier = Modifier.size(18.dp),
                                        )
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Text(
                                            text = if (selectedMode == RebootMode.NORMAL) {
                                                if (postFlash) "重启并激活新内核" else "重启系统"
                                            } else {
                                                "重启至 ${selectedMode.label}"
                                            },
                                        )
                                    }
                                    Text(
                                        text = "重启前自动执行 sync 落盘，保护已写入分区数据",
                                        style = PhaseRootMonoStyle,
                                        color = colors.textSecondary,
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
