// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.WrapText
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

data class TerminalOutputData(
    val title: String,
    val subtitle: String = "",
    val exitCode: Int?,
    val stdout: String,
    val stderr: String,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TerminalSheet(
    data: TerminalOutputData,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    val dismissWithAnimation: () -> Unit = {
        scope.launch { sheetState.hide() }.invokeOnCompletion {
            if (!sheetState.isVisible) onDismiss()
        }
    }
    var copied by remember { mutableStateOf(false) }
    var wrapLines by remember { mutableStateOf(true) }

    LaunchedEffect(copied) {
        if (copied) {
            delay(1600L)
            copied = false
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface2,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp),
    ) {
        val contentModifier = if (reducedMotion) {
            Modifier.fillMaxWidth()
        } else {
            Modifier
                .fillMaxWidth()
                .animateContentSize(MotionSpecs.SheetContentSpring)
        }

        Column(
            modifier = contentModifier
                .padding(horizontal = 16.dp)
                .navigationBarsPadding()
                .padding(bottom = 20.dp),
        ) {
            // Header row: module/command title + exit_code badge
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Terminal,
                        contentDescription = null,
                        tint = colors.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Column {
                        Text(
                            text = data.title,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                        )
                        if (data.subtitle.isNotBlank()) {
                            Text(
                                text = data.subtitle,
                                style = PhaseRootMonoStyle,
                                color = colors.textSecondary,
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.width(12.dp))
                val badgeColor = when (data.exitCode) {
                    null -> colors.textSecondary
                    0 -> colors.statusActive
                    else -> colors.statusDanger
                }
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = badgeColor.copy(alpha = 0.16f),
                    border = BorderStroke(1.dp, badgeColor.copy(alpha = 0.45f)),
                ) {
                    Text(
                        text = data.exitCode?.let { "exit $it" } ?: "无退出码",
                        style = PhaseRootMonoStyle,
                        color = badgeColor,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            // Compact terminal toolbar: word-wrap toggle
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val wrapBg by animateColorAsState(
                    targetValue = if (wrapLines) colors.primary.copy(alpha = 0.14f) else colors.surface1,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                    label = "wrap_bg",
                )
                val wrapBorder by animateColorAsState(
                    targetValue = if (wrapLines) colors.primary.copy(alpha = 0.35f) else colors.outlineSubtle,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                    label = "wrap_border",
                )
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = wrapBg,
                    border = BorderStroke(1.dp, wrapBorder),
                    modifier = Modifier
                        .pressScale(pressedScale = 0.96f)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            wrapLines = !wrapLines
                        },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.WrapText,
                            contentDescription = null,
                            tint = if (wrapLines) colors.primary else colors.textSecondary,
                            modifier = Modifier.size(14.dp),
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(
                            text = if (wrapLines) "自动换行" else "横向滚动",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (wrapLines) colors.primary else colors.textSecondary,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            // Scrollable dark monospace terminal panel (#060709)
            val vScroll = rememberScrollState()
            val hScroll = rememberScrollState()
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 160.dp, max = 380.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(colors.terminalBg)
                    .padding(14.dp),
            ) {
                SelectionContainer {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .verticalScroll(vScroll)
                            .then(if (wrapLines) Modifier else Modifier.horizontalScroll(hScroll)),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Text(
                            text = "STDOUT",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.statusMuted,
                        )
                        Text(
                            text = data.stdout.ifBlank { "(无输出)" },
                            style = PhaseRootMonoStyle,
                            color = colors.terminalText,
                        )
                        if (data.stderr.isNotBlank()) {
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "STDERR",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.statusDanger,
                            )
                            Text(
                                text = data.stderr,
                                style = PhaseRootMonoStyle,
                                color = colors.terminalError,
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // Footer actions (minimum 48dp height for touch accessibility)
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        val combined = buildString {
                            if (data.stdout.isNotBlank()) append(data.stdout)
                            if (data.stderr.isNotBlank()) {
                                if (isNotEmpty()) append("\n--- stderr ---\n")
                                append(data.stderr)
                            }
                        }
                        val clipboard =
                            context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        clipboard.setPrimaryClip(ClipData.newPlainText(data.title, combined))
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        copied = true
                    },
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .pressScale(),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                ) {
                    AnimatedContent(
                        targetState = copied,
                        transitionSpec = {
                            (fadeIn(MotionSpecs.standardTween(150)) + scaleIn(initialScale = 0.88f)) togetherWith
                                (fadeOut(MotionSpecs.standardTween(100)) + scaleOut(targetScale = 0.88f))
                        },
                        label = "terminal_copy_anim",
                    ) { isCopied ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = if (isCopied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(text = if (isCopied) "已复制" else "复制输出")
                        }
                    }
                }

                Button(
                    onClick = dismissWithAnimation,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .pressScale(),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.primary,
                        contentColor = colors.onPrimary,
                    ),
                ) {
                    Text(text = "关闭")
                }
            }
        }
    }
}
