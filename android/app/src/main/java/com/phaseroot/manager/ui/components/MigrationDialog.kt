// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.data.model.MigrationReport
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

/**
 * Clean, symmetric bottom sheet for handling leftover files from a previous root manager
 * (KernelSU / APatch / Magisk) without jarring AlertDialog walls of text.
 */
@OptIn(ExperimentalMaterial3Api::class)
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
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = { if (!isCleaning) onKeep() },
        sheetState = sheetState,
        containerColor = colors.surface1,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = "清理旧 Root 残留",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary,
                )
                Text(
                    text = "检测到旧 Root 管理器的残留文件，建议清理以避免模块或挂载冲突。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            }

            LazyColumn(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 200.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(report.detections, key = { it.path.ifBlank { it.name } }) { entry ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(colors.surface2)
                            .padding(horizontal = 12.dp, vertical = 10.dp),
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
                                text = "${entry.displayOwner} · ${entry.entries} 项",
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
                    text = "其中 $shared 项包含共享模块目录，清理会一并移除旧模块。",
                    style = MaterialTheme.typography.labelSmall,
                    color = colors.statusDegraded,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onKeep,
                    enabled = !isCleaning,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .pressScale(enabled = !isCleaning),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                ) {
                    Text("暂不清理", maxLines = 1)
                }
                Button(
                    onClick = onClean,
                    enabled = !isCleaning,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .pressScale(enabled = !isCleaning),
                    shape = RoundedCornerShape(14.dp),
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
                            Text("清理残留", maxLines = 1)
                        }
                    }
                }
            }
        }
    }
}

private fun humanBytes(bytes: Long): String = when {
    bytes >= 1_048_576L -> String.format("%.1f MB", bytes / 1_048_576.0)
    bytes >= 1024L -> String.format("%.0f KB", bytes / 1024.0)
    else -> "$bytes B"
}
