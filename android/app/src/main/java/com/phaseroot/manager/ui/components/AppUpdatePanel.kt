// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.AppUpdateDownloadState
import com.phaseroot.manager.util.AppUpdatePhase

/**
 * Clean, bounded-height release notes container shared across HomeScreen and SettingsScreen.
 * Uses a soft neutral inset surface with a subtle border so Markdown typography stays crisp
 * in both light and dark themes without patchy inline-code backgrounds.
 */
@Composable
fun ReleaseNotesPanel(
    markdown: String,
    modifier: Modifier = Modifier,
    headerLabel: String? = null,
    maxHeight: Dp = 320.dp,
) {
    val colors = PhaseRootThemeTokens.colors
    val panelBg = if (colors.isDark) {
        colors.surface0.copy(alpha = 0.72f)
    } else {
        Color(0xFFF7F6F3)
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = panelBg,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        border = BorderStroke(1.dp, colors.outlineSubtle),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(max = maxHeight)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (!headerLabel.isNullOrBlank()) {
                Text(
                    text = headerLabel,
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.statusActive,
                )
            }
            MarkdownText(
                markdown = markdown,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

/**
 * Shared download progress indicator, install-ready / error notices, and action buttons for
 * in-app release updates.
 */
@Composable
fun AppUpdateActionFooter(
    downloadState: AppUpdateDownloadState,
    onOpenReleasePage: () -> Unit,
    onCancelDownload: () -> Unit,
    onStartDownload: () -> Unit,
    onInstallReady: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val isDownloading = downloadState.phase == AppUpdatePhase.DOWNLOADING
    val isReadyToInstall = downloadState.phase == AppUpdatePhase.READY_TO_INSTALL

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (isDownloading) {
            val rawProgress = downloadState.progress
            val pct = rawProgress?.let { (it * 100f).toInt().coerceIn(0, 100) }
            val progressLabel = when {
                pct != null -> "正在下载 $pct% · ${formatUpdateBytes(downloadState.downloadedBytes)} / ${formatUpdateBytes(downloadState.totalBytes)}"
                downloadState.downloadedBytes > 0L -> "正在下载 · ${formatUpdateBytes(downloadState.downloadedBytes)}"
                else -> "正在连接下载服务器…"
            }
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = progressLabel,
                    style = PhaseRootMonoStyle,
                    color = colors.textSecondary,
                )
                if (rawProgress != null) {
                    val animatedProgress by animateFloatAsState(
                        targetValue = rawProgress.coerceIn(0f, 1f),
                        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                        label = "app_update_progress",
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
                                .fillMaxWidth(animatedProgress)
                                .height(6.dp)
                                .clip(RoundedCornerShape(999.dp))
                                .background(colors.statusActive),
                        )
                    }
                } else {
                    LinearProgressIndicator(
                        color = colors.statusActive,
                        trackColor = colors.surface2,
                        strokeCap = StrokeCap.Round,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(999.dp)),
                    )
                }
            }
        }

        if (isReadyToInstall) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.statusActive.copy(alpha = 0.10f),
                tonalElevation = 0.dp,
                shadowElevation = 0.dp,
                border = BorderStroke(1.dp, colors.statusActive.copy(alpha = 0.24f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = if (downloadState.needsInstallPermission) {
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

        if (downloadState.phase == AppUpdatePhase.ERROR && !downloadState.errorMessage.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.statusDanger.copy(alpha = 0.10f),
                tonalElevation = 0.dp,
                shadowElevation = 0.dp,
                border = BorderStroke(1.dp, colors.statusDanger.copy(alpha = 0.24f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(
                    text = downloadState.errorMessage,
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
            OutlinedButton(
                onClick = {
                    if (isDownloading) onCancelDownload() else onOpenReleasePage()
                },
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp)
                    .pressScale(),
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
                    if (isReadyToInstall) onInstallReady() else onStartDownload()
                },
                enabled = !isDownloading,
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(44.dp)
                    .pressScale(enabled = !isDownloading),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary,
                    contentColor = colors.onPrimary,
                ),
            ) {
                val primaryLabel = when {
                    isDownloading -> "下载中…"
                    isReadyToInstall -> "立即安装"
                    else -> "立即更新"
                }
                AnimatedContent(
                    targetState = primaryLabel,
                    transitionSpec = {
                        fadeIn(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 150)) togetherWith
                            fadeOut(tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 110))
                    },
                    label = "app_update_primary_label",
                ) { label ->
                    Text(
                        text = label,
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

private fun formatUpdateBytes(bytes: Long): String {
    if (bytes <= 0L) return "0 B"
    val mb = bytes / (1024.0 * 1024.0)
    return if (mb >= 1.0) String.format("%.1f MB", mb) else String.format("%.0f KB", bytes / 1024.0)
}
