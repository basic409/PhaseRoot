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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.RebootMode

private data class PowerModeItem(
    val mode: RebootMode,
    val icon: ImageVector,
    val title: String,
    val desc: String,
)

/**
 * Clean, strictly symmetric Power & Reboot sheet:
 * - Equal-height 2x2 boot mode grid (`IntrinsicSize.Max` + `fillMaxHeight`)
 * - 50/50 balanced Cancel / Confirm bar with zero redundant nested containers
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
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // Header
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = accent.copy(alpha = 0.14f),
                    border = BorderStroke(1.dp, accent.copy(alpha = 0.32f)),
                ) {
                    Box(
                        modifier = Modifier.size(40.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.PowerSettingsNew,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(20.dp),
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
                    val subtitle = when {
                        postFlash -> "新内核已写入 · 重启后生效"
                        state.directRootAvailable -> "Root 通道已就绪"
                        else -> "需先连接内核或获取 Root 权限"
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

            // Primary Normal Reboot Card
            val isNormalSelected = selectedMode == RebootMode.NORMAL
            val normalBorder by animateColorAsState(
                targetValue = if (isNormalSelected) accent.copy(alpha = 0.55f) else colors.outlineSubtle,
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                label = "power_normal_border",
            )
            val normalBg by animateColorAsState(
                targetValue = if (isNormalSelected) accent.copy(alpha = if (colors.isDark) 0.12f else 0.08f) else colors.surface2,
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                label = "power_normal_bg",
            )
            Surface(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectRebootMode(RebootMode.NORMAL)
                },
                shape = RoundedCornerShape(16.dp),
                color = normalBg,
                border = BorderStroke(1.dp, normalBorder),
                modifier = Modifier
                    .fillMaxWidth()
                    .pressScale(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(11.dp))
                            .background(if (isNormalSelected) accent.copy(alpha = 0.18f) else colors.surface1),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.RestartAlt,
                            contentDescription = null,
                            tint = if (isNormalSelected) accent else colors.textPrimary,
                            modifier = Modifier.size(22.dp),
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "重启系统",
                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                            color = colors.textPrimary,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "正常重启设备并加载内核",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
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

            // Strictly Symmetric 2x2 Advanced Boot Mode Grid
            val advancedModes = listOf(
                PowerModeItem(RebootMode.USERSPACE, Icons.Rounded.Bolt, "软重启", "仅重启系统框架"),
                PowerModeItem(RebootMode.RECOVERY, Icons.Rounded.BuildCircle, "Recovery", "进入恢复模式"),
                PowerModeItem(RebootMode.BOOTLOADER, Icons.Rounded.DeveloperBoard, "Bootloader", "进入引导加载器"),
                PowerModeItem(RebootMode.FASTBOOTD, Icons.Rounded.Usb, "Fastbootd", "进入动态分区刷机"),
            )
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                advancedModes.chunked(2).forEach { rowModes ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(IntrinsicSize.Max),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        rowModes.forEach { item ->
                            val selected = selectedMode == item.mode
                            val tileBorder by animateColorAsState(
                                targetValue = if (selected) accent.copy(alpha = 0.55f) else colors.outlineSubtle,
                                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 150),
                                label = "power_mode_border_${item.mode.name}",
                            )
                            val tileBg by animateColorAsState(
                                targetValue = if (selected) accent.copy(alpha = if (colors.isDark) 0.12f else 0.08f) else colors.surface2,
                                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 150),
                                label = "power_mode_bg_${item.mode.name}",
                            )
                            Surface(
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelectRebootMode(item.mode)
                                },
                                shape = RoundedCornerShape(16.dp),
                                color = tileBg,
                                border = BorderStroke(1.dp, tileBorder),
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxHeight()
                                    .pressScale(),
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .size(32.dp)
                                                .clip(RoundedCornerShape(9.dp))
                                                .background(if (selected) accent.copy(alpha = 0.18f) else colors.surface1),
                                            contentAlignment = Alignment.Center,
                                        ) {
                                            Icon(
                                                imageVector = item.icon,
                                                contentDescription = null,
                                                tint = if (selected) accent else colors.textPrimary,
                                                modifier = Modifier.size(17.dp),
                                            )
                                        }
                                        if (selected) {
                                            Icon(
                                                imageVector = Icons.Rounded.CheckCircle,
                                                contentDescription = "已选择",
                                                tint = accent,
                                                modifier = Modifier.size(18.dp),
                                            )
                                        }
                                    }
                                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                        Text(
                                            text = item.title,
                                            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                            color = colors.textPrimary,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = item.desc,
                                            style = MaterialTheme.typography.labelSmall,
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

            // Clean Action Area (no redundant nested container)
            if (!state.directRootAvailable) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = colors.statusDegraded,
                            modifier = Modifier.size(18.dp),
                        )
                        Text(
                            text = "尚未获取 Root 权限，请先连接内核。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
                OutlinedButton(
                    onClick = onSwitchToConnect,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .pressScale(),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                ) {
                    Text("前往连接")
                }
            } else {
                val armed = state.confirmRebootPending
                AnimatedContent(
                    targetState = armed,
                    transitionSpec = {
                        fadeIn(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140)) togetherWith
                            fadeOut(tween(MotionSpecs.EXIT_FADE_MS))
                    },
                    label = "power_confirm_bar",
                ) { isArmed ->
                    if (isArmed) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedButton(
                                onClick = onCancelReboot,
                                enabled = !state.isRebooting,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .pressScale(enabled = !state.isRebooting),
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Text("取消", maxLines = 1)
                            }
                            Button(
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    onRequestReboot()
                                },
                                enabled = !state.isRebooting,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .pressScale(enabled = !state.isRebooting),
                                shape = RoundedCornerShape(14.dp),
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
                                    Text("重启中…", maxLines = 1)
                                } else {
                                    Text("确认重启", maxLines = 1)
                                }
                            }
                        }
                    } else {
                        Button(
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                onRequestReboot()
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .pressScale(),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (postFlash) colors.statusActive else colors.primary,
                                contentColor = colors.onPrimary,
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
                                    if (postFlash) "重启并启用新内核" else "重启系统"
                                } else {
                                    "重启至 ${selectedMode.label}"
                                },
                                maxLines = 1,
                            )
                        }
                    }
                }
            }
        }
    }
}
