// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

/**
 * Borderless tonal-lift card: obsidian/warm-stone canvas vs graphite/white surface,
 * zero wireframe outlines. Soft ambient shadow only in light mode.
 */
@Composable
fun AntCard(
    modifier: Modifier = Modifier,
    shape: RoundedCornerShape = RoundedCornerShape(18.dp),
    color: Color? = null,
    contentPadding: PaddingValues = PaddingValues(0.dp),
    content: @Composable BoxScope.() -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val elevation = if (colors.isDark) 0.dp else 3.dp
    Surface(
        modifier = if (elevation > 0.dp) {
            modifier.graphicsLayer {
                shadowElevation = elevation.toPx()
                this.shape = shape
                clip = false
                ambientShadowColor = colors.cardShadow
                spotShadowColor = colors.cardShadow
            }
        } else {
            modifier
        },
        shape = shape,
        color = color ?: colors.surface1,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        border = null,
    ) {
        Box(
            modifier = Modifier.padding(contentPadding),
            content = content,
        )
    }
}

@Composable
fun AntCard(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    shape: RoundedCornerShape = RoundedCornerShape(18.dp),
    color: Color? = null,
    contentPadding: PaddingValues = PaddingValues(0.dp),
    content: @Composable BoxScope.() -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val elevation = if (colors.isDark) 0.dp else 3.dp
    val reducedMotion = LocalReducedMotion.current
    val interactionSource = remember { MutableInteractionSource() }
    val pressed by interactionSource.collectIsPressedAsState()
    val pressTint by animateColorAsState(
        targetValue = if (pressed && enabled) colors.surface2.copy(alpha = if (colors.isDark) 0.72f else 0.65f) else colors.surface2.copy(alpha = 0f),
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "ant_card_press_tint",
    )
    Surface(
        modifier = if (elevation > 0.dp) {
            modifier.graphicsLayer {
                shadowElevation = elevation.toPx()
                this.shape = shape
                clip = false
                ambientShadowColor = colors.cardShadow
                spotShadowColor = colors.cardShadow
            }
        } else {
            modifier
        },
        shape = shape,
        color = color ?: colors.surface1,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        border = null,
    ) {
        Box(
            modifier = Modifier
                .clip(shape)
                .drawBehind { drawRect(pressTint) }
                .clickable(
                    enabled = enabled,
                    interactionSource = interactionSource,
                    indication = null,
                    onClick = onClick,
                )
                .padding(contentPadding),
            content = content,
        )
    }
}

@Composable
fun AntTag(
    text: String,
    modifier: Modifier = Modifier,
    textColor: Color,
    backgroundColor: Color,
    shape: RoundedCornerShape = RoundedCornerShape(999.dp),
    horizontalPadding: Dp = 9.dp,
    verticalPadding: Dp = 3.dp,
) {
    Surface(
        modifier = modifier,
        shape = shape,
        color = backgroundColor,
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
        border = null,
    ) {
        Box(
            modifier = Modifier.padding(horizontal = horizontalPadding, vertical = verticalPadding),
        ) {
            Text(
                text = text,
                style = MaterialTheme.typography.labelSmall,
                color = textColor,
                maxLines = 1,
                softWrap = false,
            )
        }
    }
}

@Composable
fun AntDivider(
    modifier: Modifier = Modifier,
    thickness: Dp = 0.5.dp,
) {
    val colors = PhaseRootThemeTokens.colors
    HorizontalDivider(
        modifier = modifier,
        color = colors.divider,
        thickness = thickness,
    )
}
