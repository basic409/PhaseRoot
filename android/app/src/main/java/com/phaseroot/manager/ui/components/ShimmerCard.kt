// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.LocalTabVisible
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.delay

private val ShimmerCardShape = RoundedCornerShape(20.dp)
private val ShimmerAvatarShape = RoundedCornerShape(10.dp)
private val ShimmerBarShape = RoundedCornerShape(6.dp)

/**
 * Horizontal shimmer sweep skeleton card (1100ms LinearEasing).
 * Reads animation state inside drawBehind so composition never re-runs per frame.
 */
@Composable
fun ShimmerCard(
    modifier: Modifier = Modifier,
    showAvatar: Boolean = true,
    lineCount: Int = 2,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val tabVisible = LocalTabVisible.current

    val translateXState: State<Float>? = if (!reducedMotion && tabVisible) {
        val transition = rememberInfiniteTransition(label = "shimmer_sweep")
        transition.animateFloat(
            initialValue = -300f,
            targetValue = 900f,
            animationSpec = infiniteRepeatable(
                animation = tween(
                    durationMillis = MotionSpecs.SHIMMER_DURATION_MS,
                    easing = LinearEasing,
                ),
                repeatMode = RepeatMode.Restart,
            ),
            label = "shimmer_x",
        )
    } else {
        null
    }

    val baseColor = colors.surface2
    val highlightColor = colors.outlineSubtle.copy(alpha = 0.7f)
    val shimmerColors = remember(baseColor, highlightColor) {
        listOf(baseColor, highlightColor, baseColor)
    }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = ShimmerCardShape,
        color = colors.surface1,
        border = BorderStroke(1.dp, colors.outlineSubtle),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (showAvatar) {
                Box(
                    modifier = Modifier
                        .size(40.dp)
                        .clip(ShimmerAvatarShape)
                        .shimmerFill(baseColor, shimmerColors, translateXState, 10.dp),
                )
                Spacer(modifier = Modifier.width(12.dp))
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                ShimmerBar(
                    baseColor = baseColor,
                    shimmerColors = shimmerColors,
                    translateXState = translateXState,
                    widthFraction = 0.56f,
                    height = 14.dp,
                )
                repeat((lineCount - 1).coerceAtLeast(1)) { idx ->
                    ShimmerBar(
                        baseColor = baseColor,
                        shimmerColors = shimmerColors,
                        translateXState = translateXState,
                        widthFraction = if (idx % 2 == 0) 0.82f else 0.44f,
                        height = 12.dp,
                    )
                }
            }
        }
    }
}

private fun Modifier.shimmerFill(
    baseColor: Color,
    shimmerColors: List<Color>,
    translateXState: State<Float>?,
    cornerDp: Dp,
): Modifier = if (translateXState == null) {
    this.background(baseColor)
} else {
    this.drawBehind {
        val tx = translateXState.value
        val radius = cornerDp.toPx()
        drawRoundRect(
            brush = Brush.linearGradient(
                colors = shimmerColors,
                start = Offset(tx, 0f),
                end = Offset(tx + 280f, 0f),
            ),
            cornerRadius = CornerRadius(radius, radius),
        )
    }
}

@Composable
private fun ShimmerBar(
    baseColor: Color,
    shimmerColors: List<Color>,
    translateXState: State<Float>?,
    widthFraction: Float,
    height: Dp,
) {
    Box(
        modifier = Modifier
            .fillMaxWidth(widthFraction)
            .height(height)
            .clip(ShimmerBarShape)
            .shimmerFill(baseColor, shimmerColors, translateXState, 6.dp),
    )
}

/**
 * One-shot GPU-only staggered entrance for initial list load.
 * Uses graphicsLayer (0 layout passes, 0 recompositions) and skips wrapper entirely once settled.
 */
@Composable
fun StaggeredEntrance(
    index: Int,
    animate: Boolean = true,
    modifier: Modifier = Modifier,
    content: @Composable () -> Unit,
) {
    if (!animate || index >= MotionSpecs.LIST_STAGGER_MAX_INDEX) {
        if (modifier == Modifier) {
            content()
        } else {
            Box(modifier = modifier) { content() }
        }
        return
    }

    val reducedMotion = LocalReducedMotion.current
    val density = LocalDensity.current
    val offsetPx = with(density) { MotionSpecs.ListStaggerOffset.toPx() }
    val progress = remember { Animatable(0f) }

    LaunchedEffect(Unit) {
        if (reducedMotion) {
            progress.animateTo(1f, tween(MotionSpecs.REDUCED_FADE_MS))
        } else {
            val stepDelay = index * MotionSpecs.LIST_STAGGER_STEP_MS.toLong()
            if (stepDelay > 0L) delay(stepDelay)
            progress.animateTo(
                targetValue = 1f,
                animationSpec = MotionSpecs.standardTween(MotionSpecs.LIST_STAGGER_DURATION_MS),
            )
        }
    }

    Box(
        modifier = modifier.graphicsLayer {
            val p = progress.value
            alpha = p
            if (!reducedMotion) {
                translationY = (1f - p) * offsetPx
                val s = 0.97f + 0.03f * p
                scaleX = s
                scaleY = s
            }
        },
    ) {
        content()
    }
}
