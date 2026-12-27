// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.data.model.SveStatus
import com.phaseroot.manager.ui.components.AntCard
import com.phaseroot.manager.ui.components.PhaseRootSwitch
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

private enum class SveRiskPrompt {
    MASTER,
    TABLE_VIEW,
    OEM_BINDER,
}

@Composable
fun SveSettingsScreen(
    status: SveStatus,
    isBusy: Boolean,
    isExpandedWidth: Boolean = false,
    onBack: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onToggleAppops: (Boolean) -> Unit,
    onToggleObservationSettings: (Boolean) -> Unit,
    onToggleDecoySu: (Boolean) -> Unit,
    onToggleKgslIsolation: (Boolean) -> Unit,
    onTogglePidClockIsolation: (Boolean) -> Unit,
    onToggleOemBinderGuard: (Boolean) -> Unit,
    onReconcile: () -> Unit,
    onPrune: () -> Unit,
    onManageApps: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val bottomSpace = if (isExpandedWidth) 28.dp else 108.dp
    var pendingRiskPrompt by remember { mutableStateOf<SveRiskPrompt?>(null) }
    val sectionAlpha by animateFloatAsState(
        targetValue = if (status.enabled) 1f else 0.72f,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 220),
        label = "sve_section_alpha",
    )

    BackHandler(onBack = onBack)

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(colors.surface0),
    ) {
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
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "SVE 配置",
                    style = MaterialTheme.typography.headlineSmall,
                    color = colors.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = if (status.enabled) colors.primary.copy(alpha = 0.14f) else colors.surface2,
                    border = null,
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        val dotColor by animateColorAsState(
                            targetValue = if (status.enabled) colors.primary else colors.statusMuted,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
                            label = "sve_header_dot",
                        )
                        Box(
                            modifier = Modifier
                                .size(6.dp)
                                .clip(CircleShape)
                                .background(dotColor),
                        )
                        Text(
                            text = "EL1",
                            style = PhaseRootMonoStyle,
                            color = if (status.enabled) colors.primary else colors.textSecondary,
                        )
                    }
                }
            }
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
            item(key = "sve_master") {
                StaggeredEntrance(index = 0, animate = true) {
                    SveSectionCard(title = "运行状态") {
                        SveToggleRow(
                            title = "启用 SVE",
                            subtitle = "按 UID 启用 EL1 钩子与框架隔离",
                            checked = status.enabled,
                            isBusy = isBusy,
                            onCheckedChange = { want ->
                                if (want && !status.enabled) {
                                    pendingRiskPrompt = SveRiskPrompt.MASTER
                                } else {
                                    onToggleEnabled(want)
                                }
                            },
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        val modeLabel = if (status.decoySu) "TABLE_VIEW" else "TABLE_TREE"
                        val uidText = if (status.enabled && status.runtimeUids.size != status.uids.size) {
                            "UID ${status.runtimeUids.size}/${status.uids.size}"
                        } else {
                            "UID ${status.runtimeUids.size}/${status.tableCapacity}"
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            SveMetricChip(
                                text = if (isBusy) "同步中…" else modeLabel,
                                active = status.enabled,
                                modifier = Modifier.weight(1f),
                            )
                            SveMetricChip(
                                text = uidText,
                                active = status.enabled && status.runtimeUids.isNotEmpty(),
                                modifier = Modifier.weight(1f),
                            )
                            SveMetricChip(
                                text = "残留 ${status.staleArtifacts}",
                                active = status.staleArtifacts > 0,
                                isWarning = status.staleArtifacts > 0,
                                modifier = Modifier.weight(0.85f),
                            )
                        }
                    }
                }
            }

            item(key = "sve_kernel_isolation") {
                StaggeredEntrance(index = 1, animate = true) {
                    SveSectionCard(
                        title = "EL1 内核态",
                        modifier = Modifier.graphicsLayer { alpha = sectionAlpha },
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "VFS / dirfd 规范化拦截",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "零栈规范化预过滤、dirfd 相对路径与 /proc/*/root 别名",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                            Spacer(modifier = Modifier.width(8.dp))
                            Surface(
                                shape = RoundedCornerShape(999.dp),
                                color = colors.surface2,
                                border = null,
                            ) {
                                Text(
                                    text = "常驻",
                                    style = PhaseRootMonoStyle,
                                    color = colors.textSecondary,
                                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "KGSL 隔离",
                            subtitle = "vfs_ioctl O(1) f_op 校验与 sysfs 负载节点限制",
                            checked = status.kgslIsolation,
                            isBusy = isBusy,
                            onCheckedChange = onToggleKgslIsolation,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "PID 时钟与进程信号一致",
                            subtitle = "同步约束 /proc/<pid>、clock_* 与 kill/tgkill/pidfd/sched 等跨进程探针（受保护 ${status.hiddenPidCount}）",
                            checked = status.pidClockIsolation,
                            isBusy = isBusy,
                            onCheckedChange = onTogglePidClockIsolation,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "OEM Binder 过滤",
                            subtitle = "精准匹配厂商私有 AIDL 描述符，透传 AOSP 服务",
                            checked = status.oemBinderGuard,
                            isBusy = isBusy,
                            onCheckedChange = { want ->
                                if (want && !status.oemBinderGuard) {
                                    pendingRiskPrompt = SveRiskPrompt.OEM_BINDER
                                } else {
                                    onToggleOemBinderGuard(want)
                                }
                            },
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "TABLE_VIEW 视图表",
                            subtitle = "暴露虚拟 su 与视图树；默认关闭以保持原生语义",
                            checked = status.decoySu,
                            isBusy = isBusy,
                            onCheckedChange = { want ->
                                if (want && !status.decoySu) {
                                    pendingRiskPrompt = SveRiskPrompt.TABLE_VIEW
                                } else {
                                    onToggleDecoySu(want)
                                }
                            },
                        )
                    }
                }
            }

            item(key = "sve_framework_isolation") {
                StaggeredEntrance(index = 2, animate = true) {
                    SveSectionCard(
                        title = "框架层",
                        modifier = Modifier.graphicsLayer { alpha = sectionAlpha },
                    ) {
                        SveToggleRow(
                            title = "AppOps 静默收紧",
                            subtitle = "已授权项置为 ignore，不覆写原生 default / ignore",
                            checked = status.appopsConfinement,
                            isBusy = isBusy,
                            onCheckedChange = onToggleAppops,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "观察组件清理",
                            subtitle = "从无障碍与通知监听移除目标，空值恢复 null",
                            checked = status.observationSettings,
                            isBusy = isBusy,
                            onCheckedChange = onToggleObservationSettings,
                        )
                    }
                }
            }

            item(key = "sve_maintenance") {
                StaggeredEntrance(index = 3, animate = true) {
                    SveSectionCard(title = "主体与维护") {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "受隔离主体",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "已配置 ${status.uids.size} · 内核生效 ${status.runtimeUids.size} · 表容量 ${status.tableCapacity}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                            OutlinedButton(
                                onClick = onManageApps,
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                modifier = Modifier
                                    .height(36.dp)
                                    .pressScale(),
                            ) {
                                Text("主体管理", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedButton(
                                onClick = onReconcile,
                                enabled = !isBusy,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(42.dp)
                                    .pressScale(enabled = !isBusy),
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Text(
                                    text = "同步内核表",
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                    softWrap = false,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            OutlinedButton(
                                onClick = onPrune,
                                enabled = !isBusy,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(42.dp)
                                    .pressScale(enabled = !isBusy),
                                shape = RoundedCornerShape(14.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Text(
                                    text = if (status.staleArtifacts > 0) "清理残留 (${status.staleArtifacts})" else "清理残留",
                                    style = MaterialTheme.typography.labelMedium,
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

    pendingRiskPrompt?.let { prompt ->
        val (title, body, onConfirm) = when (prompt) {
            SveRiskPrompt.MASTER -> Triple(
                "启用 SVE",
                "• 不同 GKI/OEM 内核钩子行为可能存在差异，异常时可随时关闭恢复。\n" +
                    "• AppOps 与组件清理将收紧目标应用权限，不影响未选中应用。",
                { onToggleEnabled(true) },
            )
            SveRiskPrompt.TABLE_VIEW -> Triple(
                "开启 TABLE_VIEW",
                "• 将释放 .pr_sve 与虚拟视图目录，增加本地可见文件表面。\n" +
                    "• 无兼容需求建议保持关闭（默认 TABLE_TREE）。",
                { onToggleDecoySu(true) },
            )
            SveRiskPrompt.OEM_BINDER -> Triple(
                "开启 OEM Binder 过滤",
                "• 仅拦截白名单内厂商私有 AIDL 接口描述符，透传标准 AOSP 服务。\n" +
                    "• 部分定制 ROM 依赖对应私有接口，异常时关闭即可。",
                { onToggleOemBinderGuard(true) },
            )
        }
        AlertDialog(
            onDismissRequest = { pendingRiskPrompt = null },
            containerColor = colors.surface1,
            titleContentColor = colors.textPrimary,
            textContentColor = colors.textSecondary,
            shape = RoundedCornerShape(18.dp),
            title = {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleMedium,
                )
            },
            text = {
                Text(
                    text = body,
                    style = MaterialTheme.typography.bodySmall,
                )
            },
            dismissButton = {
                TextButton(onClick = { pendingRiskPrompt = null }) {
                    Text("取消", color = colors.textSecondary)
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingRiskPrompt = null
                        onConfirm()
                    },
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text("确认开启")
                }
            },
        )
    }
}

@Composable
private fun SveMetricChip(
    text: String,
    active: Boolean,
    isWarning: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val bg by animateColorAsState(
        targetValue = when {
            isWarning -> colors.statusDegraded.copy(alpha = 0.14f)
            active -> colors.primary.copy(alpha = 0.12f)
            else -> colors.surface2
        },
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
        label = "sve_chip_bg",
    )
    val fg by animateColorAsState(
        targetValue = when {
            isWarning -> colors.statusDegraded
            active -> colors.primary
            else -> colors.textSecondary
        },
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
        label = "sve_chip_fg",
    )
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(10.dp),
        color = bg,
        border = null,
    ) {
        Box(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 6.dp),
            contentAlignment = Alignment.Center,
        ) {
            AnimatedContent(
                targetState = text,
                transitionSpec = {
                    if (reducedMotion) {
                        fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                            fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                    } else {
                        (fadeIn(MotionSpecs.standardTween(160)) + scaleIn(MotionSpecs.standardTween(160), 0.94f)) togetherWith
                            (fadeOut(MotionSpecs.fastExitTween(120)) + scaleOut(MotionSpecs.fastExitTween(120), 0.94f))
                    }
                },
                label = "sve_chip_text",
            ) { label ->
                Text(
                    text = label,
                    style = PhaseRootMonoStyle,
                    color = fg,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun SveSectionCard(
    title: String,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    Column(modifier = modifier.fillMaxWidth()) {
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
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .then(
                        if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
                    ),
            ) {
                content()
            }
        }
    }
}

@Composable
private fun SveToggleRow(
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
        label = "sve_row_press_bg",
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
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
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
