// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

/**
 * First-connection question: remove what the previous root manager left?
 *
 * Both managers write the same tree, which makes modules run twice and hides which one actually
 * granted root. Nothing is removed without this answer: [onClean] is the only path that deletes.
 */
@Composable
fun MigrationDialog(
    report: MigrationReport,
    isCleaning: Boolean,
    onClean: () -> Unit,
    onKeep: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val shared = report.detections.count { it.shared }
    AlertDialog(
        onDismissRequest = { if (!isCleaning) onKeep() },
        containerColor = colors.surface1,
        shape = RoundedCornerShape(24.dp),
        titleContentColor = colors.textPrimary,
        textContentColor = colors.textSecondary,
        title = {
            Text(
                text = "检测到旧 Root 管理器残留",
                style = MaterialTheme.typography.titleMedium,
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "在 ${report.root} 里扫到了 KernelSU / APatch / Magisk 留下的目录。两套混着跑容易让模块重复启动，出问题也不好排查，建议清理干净。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 220.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    items(report.detections, key = { it.name }) { entry ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(colors.surface2)
                                .padding(horizontal = 12.dp, vertical = 9.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = entry.name,
                                    style = PhaseRootMonoStyle,
                                    color = colors.textPrimary,
                                )
                                Spacer(modifier = Modifier.height(2.dp))
                                Text(
                                    text = "${entry.displayOwner} · ${entry.kind} · ${entry.entries} 项",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = colors.textSecondary,
                                )
                            }
                            Text(
                                text = humanBytes(entry.bytes),
                                style = PhaseRootMonoStyle,
                                color = colors.textSecondary,
                            )
                        }
                    }
                }
                if (shared > 0) {
                    Text(
                        text = "注意：其中 $shared 个是共享模块目录，清掉后旧管理器装过的模块也会一起删掉。",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.statusDegraded,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onClean,
                enabled = !isCleaning,
                modifier = Modifier.pressScale(enabled = !isCleaning),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary,
                    contentColor = colors.onPrimary,
                ),
            ) {
                Crossfade(
                    targetState = isCleaning,
                    animationSpec = tween(
                        if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                    ),
                    label = "migration_clean_crossfade",
                ) { cleaning ->
                    if (cleaning) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = colors.onPrimary,
                        )
                    } else {
                        Text("帮我清理")
                    }
                }
            }
        },
        dismissButton = {
            TextButton(
                onClick = onKeep,
                enabled = !isCleaning,
                modifier = Modifier.pressScale(enabled = !isCleaning),
            ) {
                Text("先留着", color = colors.textSecondary)
            }
        },
    )
}

private fun humanBytes(bytes: Long): String = when {
    bytes >= 1_048_576L -> String.format("%.1f MB", bytes / 1_048_576.0)
    bytes >= 1024L -> String.format("%.0f KB", bytes / 1024.0)
    else -> bytes.toString() + " B"
}
