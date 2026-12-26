// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.components.StaggeredEntrance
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
    val armed = state.confirmRebootPending
    val targetAccent = when {
        armed -> colors.statusDanger
        postFlash -> colors.statusActive
        else -> colors.primary
    }
    val accent by animateColorAsState(
        targetValue = targetAccent,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 220),
        label = "power_accent_color",
    )
    val headerIcon = when (selectedMode) {
        RebootMode.NORMAL -> Icons.Rounded.PowerSettingsNew
        RebootMode.USERSPACE -> Icons.Rounded.Bolt
        RebootMode.RECOVERY -> Icons.Rounded.BuildCircle
        RebootMode.BOOTLOADER -> Icons.Rounded.DeveloperBoard
        RebootMode.FASTBOOTD -> Icons.Rounded.Usb
    }
    val pulseScale = if ((armed || postFlash) && !reducedMotion) {
        rememberInfiniteTransition(label = "power_header_pulse").animateFloat(
            initialValue = 1.0f,
            targetValue = 1.07f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = if (armed) 900 else 1600, easing = MotionSpecs.EaseInOut),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "power_pulse_scale",
        ).value
    } else {
        1f
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface1,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .then(
                    if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
                )
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // Header
            StaggeredEntrance(index = 0, animate = !reducedMotion) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = accent.copy(alpha = 0.14f),
                        border = null,
                        modifier = Modifier.graphicsLayer {
                            scaleX = pulseScale
                            scaleY = pulseScale
                        },
                    ) {
                        Box(
                            modifier = Modifier.size(42.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            AnimatedContent(
                                targetState = headerIcon,
                                transitionSpec = {
                                    if (reducedMotion) {
                                        fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                                            fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                                    } else {
                                        (fadeIn(MotionSpecs.standardTween(180)) + scaleIn(MotionSpecs.standardTween(180), 0.72f)) togetherWith
                                            (fadeOut(MotionSpecs.fastExitTween(120)) + scaleOut(MotionSpecs.fastExitTween(120), 0.72f))
                                    }
                                },
                                label = "power_header_icon",
                            ) { icon ->
                                Icon(
                                    imageVector = icon,
                                    contentDescription = null,
                                    tint = accent,
                                    modifier = Modifier.size(21.dp),
                                )
                            }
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
                            armed -> "再次确认以执行${selectedMode.label}"
                            postFlash -> "新内核已写入 · 重启后生效"
                            state.directRootAvailable -> "Root 通道已就绪"
                            else -> "需先连接内核或获取 Root 权限"
                        }
                        AnimatedContent(
                            targetState = subtitle,
                            transitionSpec = {
                                fadeIn(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160)) togetherWith
                                    fadeOut(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 120))
                            },
                            label = "power_header_subtitle",
                        ) { text ->
                            Text(
                                text = text,
                                style = MaterialTheme.typography.bodySmall,
                                color = when {
                                    armed -> colors.statusDanger
                                    postFlash -> colors.statusActive
                                    else -> colors.textSecondary
                                },
                            )
                        }
                    }
                    AnimatedVisibility(
                        visible = postFlash,
                        enter = scaleIn(MotionSpecs.SwitchSpring, initialScale = 0.7f) + fadeIn(MotionSpecs.standardTween(180)),
                        exit = scaleOut(MotionSpecs.fastExitTween(140), targetScale = 0.7f) + fadeOut(MotionSpecs.fastExitTween(140)),
                    ) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = colors.statusActive.copy(alpha = 0.14f),
                            border = null,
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
            }

            // Primary Normal Reboot Card
            StaggeredEntrance(index = 1, animate = !reducedMotion) {
                val isNormalSelected = selectedMode == RebootMode.NORMAL
                val normalBorder by animateColorAsState(
                    targetValue = if (isNormalSelected) accent else Color.Transparent,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                    label = "power_normal_border",
                )
                val normalBg by animateColorAsState(
                    targetValue = if (isNormalSelected) accent.copy(alpha = 0.08f) else colors.surface2,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                    label = "power_normal_bg",
                )
                val normalIconBg by animateColorAsState(
                    targetValue = if (isNormalSelected) accent.copy(alpha = 0.18f) else colors.surface1,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                    label = "power_normal_icon_bg",
                )
                val normalIconTint by animateColorAsState(
                    targetValue = if (isNormalSelected) accent else colors.textPrimary,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                    label = "power_normal_icon_tint",
                )
                val normalScale by animateFloatAsState(
                    targetValue = if (isNormalSelected && !reducedMotion) 1.012f else 1f,
                    animationSpec = MotionSpecs.TactileSpring,
                    label = "power_normal_scale",
                )
                Surface(
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelectRebootMode(RebootMode.NORMAL)
                    },
                    shape = RoundedCornerShape(14.dp),
                    color = normalBg,
                    border = BorderStroke(1.5.dp, normalBorder),
                    modifier = Modifier
                        .fillMaxWidth()
                        .graphicsLayer {
                            scaleX = normalScale
                            scaleY = normalScale
                        }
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
                                .background(normalIconBg),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.RestartAlt,
                                contentDescription = null,
                                tint = normalIconTint,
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
                        AnimatedVisibility(
                            visible = isNormalSelected,
                            enter = scaleIn(MotionSpecs.SwitchSpring, initialScale = 0.45f) + fadeIn(MotionSpecs.standardTween(160)),
                            exit = scaleOut(MotionSpecs.fastExitTween(120), targetScale = 0.45f) + fadeOut(MotionSpecs.fastExitTween(120)),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.CheckCircle,
                                contentDescription = "已选择",
                                tint = accent,
                                modifier = Modifier.size(20.dp),
                            )
                        }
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
                advancedModes.chunked(2).forEachIndexed { rowIdx, rowModes ->
                    StaggeredEntrance(index = rowIdx + 2, animate = !reducedMotion) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(IntrinsicSize.Max),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            rowModes.forEach { item ->
                                val selected = selectedMode == item.mode
                                val tileBg by animateColorAsState(
                                    targetValue = if (selected) accent.copy(alpha = 0.08f) else colors.surface2,
                                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                                    label = "power_mode_bg_${item.mode.name}",
                                )
                                val tileBorder by animateColorAsState(
                                    targetValue = if (selected) accent else Color.Transparent,
                                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                                    label = "power_mode_border_${item.mode.name}",
                                )
                                val tileIconBg by animateColorAsState(
                                    targetValue = if (selected) accent.copy(alpha = 0.18f) else colors.surface1,
                                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                                    label = "power_mode_icon_bg_${item.mode.name}",
                                )
                                val tileIconTint by animateColorAsState(
                                    targetValue = if (selected) accent else colors.textPrimary,
                                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                                    label = "power_mode_icon_tint_${item.mode.name}",
                                )
                                val tileScale by animateFloatAsState(
                                    targetValue = if (selected && !reducedMotion) 1.018f else 1f,
                                    animationSpec = MotionSpecs.TactileSpring,
                                    label = "power_mode_scale_${item.mode.name}",
                                )
                                Surface(
                                    onClick = {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        onSelectRebootMode(item.mode)
                                    },
                                    shape = RoundedCornerShape(14.dp),
                                    color = tileBg,
                                    border = BorderStroke(1.5.dp, tileBorder),
                                    modifier = Modifier
                                        .weight(1f)
                                        .fillMaxHeight()
                                        .graphicsLayer {
                                            scaleX = tileScale
                                            scaleY = tileScale
                                        }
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
                                                    .background(tileIconBg),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Icon(
                                                    imageVector = item.icon,
                                                    contentDescription = null,
                                                    tint = tileIconTint,
                                                    modifier = Modifier.size(17.dp),
                                                )
                                            }
                                            AnimatedVisibility(
                                                visible = selected,
                                                enter = scaleIn(MotionSpecs.SwitchSpring, initialScale = 0.4f) + fadeIn(MotionSpecs.standardTween(160)),
                                                exit = scaleOut(MotionSpecs.fastExitTween(120), targetScale = 0.4f) + fadeOut(MotionSpecs.fastExitTween(120)),
                                            ) {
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
            }

            // Clean Action Area
            StaggeredEntrance(index = 4, animate = !reducedMotion) {
                if (!state.directRootAvailable) {
                    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = colors.surface2,
                            border = null,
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
                    }
                } else {
                    AnimatedContent(
                        targetState = armed,
                        transitionSpec = {
                            if (reducedMotion) {
                                fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                                    fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                            } else {
                                val dir = if (targetState) 1 else -1
                                (fadeIn(MotionSpecs.standardTween(190)) +
                                    slideInVertically(MotionSpecs.standardTween(210)) { dir * it / 4 } +
                                    scaleIn(MotionSpecs.standardTween(190), 0.96f)) togetherWith
                                    (fadeOut(MotionSpecs.fastExitTween(130)) +
                                        slideOutVertically(MotionSpecs.fastExitTween(140)) { -dir * it / 5 })
                            }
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
                            val ctaLabel = if (selectedMode == RebootMode.NORMAL) {
                                if (postFlash) "重启并启用新内核" else "重启系统"
                            } else {
                                "重启至 ${selectedMode.label}"
                            }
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
                                AnimatedContent(
                                    targetState = ctaLabel,
                                    transitionSpec = {
                                        fadeIn(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160)) togetherWith
                                            fadeOut(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 120))
                                    },
                                    label = "power_cta_label",
                                ) { label ->
                                    Text(text = label, maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
