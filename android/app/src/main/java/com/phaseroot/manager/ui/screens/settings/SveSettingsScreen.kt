// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import androidx.activity.compose.BackHandler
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
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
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
            Text(
                text = "SVE 配置",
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
            item(key = "sve_master") {
                StaggeredEntrance(index = 0, animate = true) {
                    SveSectionCard(title = "运行状态") {
                        SveToggleRow(
                            title = "启用 SVE",
                            subtitle = "按 UID 启用内核态与框架层隔离策略，目标应用在「授权」页配置。",
                            checked = status.enabled,
                            isBusy = isBusy,
                            onCheckedChange = onToggleEnabled,
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        val modeLabel = if (status.decoySu) "TABLE_VIEW" else "TABLE_TREE"
                        val statusText = when {
                            isBusy -> "正在同步 SVE 运行时状态..."
                            status.enabled && status.runtimeUids.size != status.uids.size ->
                                "已启用 · $modeLabel · 内核 ${status.runtimeUids.size}/${status.uids.size} · 残留 ${status.staleArtifacts}"
                            status.enabled ->
                                "已启用 · $modeLabel · 生效 UID ${status.runtimeUids.size} · 残留 ${status.staleArtifacts}"
                            else ->
                                "未启用 · $modeLabel · 残留 ${status.staleArtifacts}"
                        }
                        val statusColor by animateColorAsState(
                            targetValue = if (status.enabled) colors.primary else colors.textSecondary,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                            label = "sve_sub_status_color",
                        )
                        Crossfade(
                            targetState = statusText,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
                            label = "sve_sub_status_text",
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

            item(key = "sve_kernel_isolation") {
                StaggeredEntrance(index = 1, animate = true) {
                    SveSectionCard(title = "内核态隔离 (EL1)") {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "VFS 路径拦截（常驻）",
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.textPrimary,
                            )
                            Text(
                                text = "拦截受隔离 UID 对管理树、内部临时文件及 /proc/<pid>/root 路径别名的访问。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary,
                            )
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "TABLE_VIEW 兼容模式",
                            subtitle = "启用独立虚拟视图表（默认关闭）；关闭时仅运行 TABLE_TREE 并清理历史视图文件。",
                            checked = status.decoySu,
                            isBusy = isBusy,
                            onCheckedChange = onToggleDecoySu,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "KGSL ioctl / sysfs 隔离",
                            subtitle = "按 32 位精确命令校验 DrawContext / Timeline 所有权与性能计数器访问，并限制 GPU sysfs 负载节点，旁路渲染提交热路径。",
                            checked = status.kgslIsolation,
                            isBusy = isBusy,
                            onCheckedChange = onToggleKgslIsolation,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "PID 时钟与 procfs 一致性",
                            subtitle = "对受保护进程同步拦截跨 PID 的 clock_gettime 与 /proc/<pid>（当前受保护 PID：${status.hiddenPidCount}），保持系统进程与自身线程时钟透传。",
                            checked = status.pidClockIsolation,
                            isBusy = isBusy,
                            onCheckedChange = onTogglePidClockIsolation,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "OEM 私有 Binder 接口过滤",
                            subtitle = "解析 Parcel UTF-16 接口描述符，仅过滤厂商私有扩展服务调用，透传标准 AOSP 系统服务（默认关闭）。",
                            checked = status.oemBinderGuard,
                            isBusy = isBusy,
                            onCheckedChange = onToggleOemBinderGuard,
                        )
                    }
                }
            }

            item(key = "sve_framework_isolation") {
                StaggeredEntrance(index = 2, animate = true) {
                    SveSectionCard(title = "框架层约束") {
                        SveToggleRow(
                            title = "AppOps 策略收紧",
                            subtitle = "仅对已授权敏感项写入 deny，保留原生 default / deny / ignore 状态，避免冗余策略覆写。",
                            checked = status.appopsConfinement,
                            isBusy = isBusy,
                            onCheckedChange = onToggleAppops,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "Secure Settings 组件清理",
                            subtitle = "从无障碍与通知监听组件列表中剔除目标包名；列表为空时执行 delete 恢复原生 null。",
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
                                    text = "已配置 ${status.uids.size} · 内核生效 ${status.runtimeUids.size}",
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
}

@Composable
private fun SveSectionCard(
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
