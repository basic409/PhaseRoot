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
                text = "SVE 设置",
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
                    SveSectionCard(title = "SVE 状态") {
                        SveToggleRow(
                            title = "启用 SVE",
                            subtitle = "按 UID 对未授权 App 生效，可在「授权」页勾选目标应用。",
                            checked = status.enabled,
                            isBusy = isBusy,
                            onCheckedChange = onToggleEnabled,
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        val modeLabel = if (status.decoySu) "Decoy SU" else "默认模式"
                        val statusText = when {
                            isBusy -> "正在同步 SVE 配置..."
                            status.enabled && status.runtimeUids.size != status.uids.size ->
                                "已启用 · $modeLabel · 内核 ${status.runtimeUids.size}/${status.uids.size} · 残留 ${status.staleArtifacts}"
                            status.enabled ->
                                "已启用 · $modeLabel · 生效 ${status.runtimeUids.size} 个应用 · 残留 ${status.staleArtifacts}"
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
                    SveSectionCard(title = "内核层") {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "VFS 路径拦截（常驻）",
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.textPrimary,
                            )
                            Text(
                                text = "内核态拦截 /data/adb、/data/local/tmp 内部文件及 /proc/.../root 路径别名。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.textSecondary,
                            )
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "Decoy SU 兼容模式",
                            subtitle = "默认关闭，不创建 .pr_sve 与虚拟目录；关闭后自动清理历史文件。",
                            checked = status.decoySu,
                            isBusy = isBusy,
                            onCheckedChange = onToggleDecoySu,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "KGSL GPU 隔离",
                            subtitle = "精确匹配 KGSL ioctl 与 sysfs 负载节点，拦住跨进程上下文/Timeline 探测和性能计数器读取，不碰渲染热路径。",
                            checked = status.kgslIsolation,
                            isBusy = isBusy,
                            onCheckedChange = onToggleKgslIsolation,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "PID CPU 时钟同步隐藏",
                            subtitle = "对受保护进程同步拦截跨 PID 的 clock_gettime 与 /proc/<pid>（当前保护 ${status.hiddenPidCount} 个 PID），不影响系统进程和 App 自身线程。",
                            checked = status.pidClockIsolation,
                            isBusy = isBusy,
                            onCheckedChange = onTogglePidClockIsolation,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "OEM Binder 扩展过滤",
                            subtitle = "按 Parcel 接口描述符过滤欧加 / 努比亚 / ZUI 私有扩展接口，不碰 AOSP 标准服务，默认关闭。",
                            checked = status.oemBinderGuard,
                            isBusy = isBusy,
                            onCheckedChange = onToggleOemBinderGuard,
                        )
                    }
                }
            }

            item(key = "sve_framework_isolation") {
                StaggeredEntrance(index = 2, animate = true) {
                    SveSectionCard(title = "系统框架层") {
                        SveToggleRow(
                            title = "AppOps 权限收紧",
                            subtitle = "只收紧已放行的敏感项，原生 default / deny / ignore 保持不动，不留多余覆盖记录。",
                            checked = status.appopsConfinement,
                            isBusy = isBusy,
                            onCheckedChange = onToggleAppops,
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                        Spacer(modifier = Modifier.height(12.dp))
                        SveToggleRow(
                            title = "无障碍与通知监听清理",
                            subtitle = "把名单内的 App 从安全设置移除；列表清空时直接 delete 恢复原生 null。",
                            checked = status.observationSettings,
                            isBusy = isBusy,
                            onCheckedChange = onToggleObservationSettings,
                        )
                    }
                }
            }

            item(key = "sve_maintenance") {
                StaggeredEntrance(index = 3, animate = true) {
                    SveSectionCard(title = "名单与维护") {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "SVE 名单",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "已配置 ${status.uids.size} 个 · 内核生效 ${status.runtimeUids.size} 个",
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
                                Text("去配置", style = MaterialTheme.typography.labelMedium)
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
                                    text = "同步内核状态",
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
