// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.settings

import android.content.Intent
import android.net.Uri
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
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
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.horizontalShake
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RestoreUninstallSheet(
    state: SettingsUiState,
    onKeyChange: (String) -> Unit,
    onRestore: () -> Unit,
    onUninstall: () -> Unit,
    onReboot: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var keyVisible by remember { mutableStateOf(false) }
    var pendingAction by remember { mutableStateOf<String?>(null) }
    var errorShakeTrigger by remember { mutableIntStateOf(0) }
    val progressTarget = (state.restoreStep.toFloat() / state.restoreTotalSteps.coerceAtLeast(1).toFloat())
        .coerceIn(0f, 1f)
    val animatedProgress by animateFloatAsState(
        targetValue = progressTarget,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 220),
        label = "restore_progress",
    )

    LaunchedEffect(state.restoreError) {
        if (!state.restoreError.isNullOrBlank()) {
            errorShakeTrigger++
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!state.isRestoreBusy) onDismiss() },
        sheetState = sheetState,
        containerColor = colors.surface1,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(
                    if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
                )
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            StaggeredEntrance(index = 0, animate = !reducedMotion) {
                Text(
                    text = "还原与卸载",
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = colors.textPrimary,
                )
            }

            StaggeredEntrance(index = 1, animate = !reducedMotion) {
                OutlinedTextField(
                    value = state.restoreKeyInput,
                    onValueChange = onKeyChange,
                    enabled = !state.isRestoreBusy && !state.restoreDone,
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("密钥") },
                    placeholder = {
                        Text(
                            text = if (state.hasStoredKey) "已保存本机密钥，可留空" else "输入密钥",
                            color = colors.statusMuted,
                        )
                    },
                    visualTransformation = if (keyVisible) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { keyVisible = !keyVisible }) {
                            Icon(
                                imageVector = if (keyVisible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (keyVisible) "隐藏密钥" else "显示密钥",
                                tint = colors.textSecondary,
                            )
                        }
                    },
                    shape = RoundedCornerShape(12.dp),
                )
            }

            val actionPhase = when {
                state.restoreDone && !state.isRestoreBusy -> "done"
                pendingAction != null -> "confirm:$pendingAction"
                else -> "idle"
            }
            StaggeredEntrance(index = 2, animate = !reducedMotion) {
                AnimatedContent(
                    targetState = actionPhase,
                    transitionSpec = {
                        if (reducedMotion) {
                            fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                                fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                        } else {
                            (fadeIn(MotionSpecs.standardTween(190)) +
                                slideInVertically(MotionSpecs.standardTween(200)) { it / 6 } +
                                scaleIn(MotionSpecs.standardTween(180), 0.97f)) togetherWith
                                (fadeOut(MotionSpecs.fastExitTween(130)) +
                                    slideOutVertically(MotionSpecs.fastExitTween(130)) { -it / 8 })
                        }
                    },
                    label = "restore_action_phase",
                ) { phase ->
                    when {
                        phase.startsWith("confirm:") -> {
                            val isUninstall = phase == "confirm:uninstall"
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = if (isUninstall) colors.statusDanger.copy(alpha = 0.10f) else colors.surface2,
                                border = BorderStroke(
                                    1.dp,
                                    if (isUninstall) colors.statusDanger.copy(alpha = 0.36f) else colors.outlineSubtle,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Text(
                                        text = if (isUninstall) "确认还原原厂 boot 并彻底卸载？" else "确认还原原厂 boot？",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.textPrimary,
                                    )
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    ) {
                                        OutlinedButton(
                                            onClick = { pendingAction = null },
                                            modifier = Modifier
                                                .weight(1f)
                                                .height(42.dp)
                                                .pressScale(),
                                            shape = RoundedCornerShape(12.dp),
                                            border = BorderStroke(1.dp, colors.outlineSubtle),
                                        ) {
                                            Text("取消", color = colors.textPrimary)
                                        }
                                        Button(
                                            onClick = {
                                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                                pendingAction = null
                                                if (isUninstall) onUninstall() else onRestore()
                                            },
                                            modifier = Modifier
                                                .weight(1f)
                                                .height(42.dp)
                                                .pressScale(),
                                            shape = RoundedCornerShape(12.dp),
                                            colors = ButtonDefaults.buttonColors(
                                                containerColor = if (isUninstall) colors.statusDanger else colors.primary,
                                                contentColor = if (isUninstall) Color.White else colors.onPrimary,
                                            ),
                                        ) {
                                            Text("确认")
                                        }
                                    }
                                }
                            }
                        }
                        phase == "idle" -> {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        pendingAction = "restore"
                                    },
                                    enabled = !state.isRestoreBusy,
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp)
                                        .pressScale(enabled = !state.isRestoreBusy),
                                    shape = RoundedCornerShape(12.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    if (state.isRestoreBusy && state.restoreAction == "restore") {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(16.dp),
                                            strokeWidth = 2.dp,
                                            color = colors.primary,
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                    }
                                    Text("还原", color = colors.textPrimary)
                                }
                                Button(
                                    onClick = {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        pendingAction = "uninstall"
                                    },
                                    enabled = !state.isRestoreBusy,
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp)
                                        .pressScale(enabled = !state.isRestoreBusy),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.statusDanger.copy(alpha = 0.16f),
                                        contentColor = colors.statusDanger,
                                        disabledContainerColor = colors.surface2,
                                        disabledContentColor = colors.statusMuted,
                                    ),
                                ) {
                                    if (state.isRestoreBusy && state.restoreAction == "uninstall") {
                                        CircularProgressIndicator(
                                            modifier = Modifier.size(16.dp),
                                            strokeWidth = 2.dp,
                                            color = colors.statusDanger,
                                        )
                                        Spacer(modifier = Modifier.width(6.dp))
                                    }
                                    Text("卸载")
                                }
                            }
                        }
                        else -> {
                            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                state.restoreVerifiedSha?.takeIf { it.isNotBlank() }?.let { sha ->
                                    Text(
                                        text = "${state.restorePartition ?: "boot"} · SHA-256 ${sha.take(16)}…",
                                        style = PhaseRootMonoStyle,
                                        color = colors.statusActive,
                                    )
                                }
                                Button(
                                    onClick = {
                                        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                        onReboot()
                                    },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(44.dp)
                                        .pressScale(),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.statusActive,
                                        contentColor = colors.onPrimary,
                                    ),
                                ) {
                                    Icon(Icons.Rounded.PowerSettingsNew, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("立即重启")
                                }
                                if (state.restoreAction == "uninstall") {
                                    OutlinedButton(
                                        onClick = {
                                            runCatching {
                                                context.startActivity(
                                                    Intent(Intent.ACTION_DELETE, Uri.parse("package:${context.packageName}")),
                                                )
                                            }
                                        },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(42.dp)
                                            .pressScale(),
                                        shape = RoundedCornerShape(12.dp),
                                        border = BorderStroke(1.dp, colors.outlineSubtle),
                                    ) {
                                        Text("卸载应用", color = colors.textPrimary)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            AnimatedVisibility(
                visible = state.isRestoreBusy,
                enter = expandVertically(MotionSpecs.standardTween(200)) + fadeIn(MotionSpecs.standardTween(160)),
                exit = shrinkVertically(MotionSpecs.fastExitTween(160)) + fadeOut(MotionSpecs.fastExitTween(140)),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    LinearProgressIndicator(
                        progress = { animatedProgress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(4.dp)
                            .clip(CircleShape),
                        color = colors.primary,
                        trackColor = colors.surface2,
                    )
                    if (state.restoreStage.isNotBlank()) {
                        Text(
                            text = state.restoreStage,
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                        )
                    }
                }
            }

            AnimatedVisibility(
                visible = !state.restoreError.isNullOrBlank(),
                enter = expandVertically(MotionSpecs.standardTween(180)) + fadeIn(MotionSpecs.standardTween(160)),
                exit = shrinkVertically(MotionSpecs.fastExitTween(140)) + fadeOut(MotionSpecs.fastExitTween(120)),
            ) {
                Text(
                    text = state.restoreError.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.statusDanger,
                    modifier = Modifier.horizontalShake(errorShakeTrigger),
                )
            }
        }
    }
}
