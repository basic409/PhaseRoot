// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.keyframes
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.LocalTabVisible
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

enum class KernelRingState {
    ACTIVE,
    DEGRADED,
    ERROR,
}

/**
 * Restrained, precision-lit kernel status medallion:
 * - Soft radial breathing aura (smooth Reverse EaseInOut, zero jarring restart pops)
 * - Studio top-rim metallic bevel border
 * - Periodic diagonal liquid-glass specular sheen sweep when ACTIVE
 */
@Composable
fun StatusPulseRing(
    state: KernelRingState,
    modifier: Modifier = Modifier,
    size: Dp = 56.dp,
    animate: Boolean = true,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val tabVisible = LocalTabVisible.current

    val targetColor: Color = when (state) {
        KernelRingState.ACTIVE -> colors.statusActive
        KernelRingState.DEGRADED -> colors.statusDegraded
        KernelRingState.ERROR -> colors.statusDanger
    }

    val ringColor by animateColorAsState(
        targetValue = targetColor,
        animationSpec = tween(
            durationMillis = if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.STATUS_COLOR_MS,
        ),
        label = "status_ring_color",
    )

    val isActiveAnimated = state == KernelRingState.ACTIVE && !reducedMotion && tabVisible && animate

    Box(
        modifier = modifier.size(size),
        contentAlignment = Alignment.Center,
    ) {
        val infiniteTransition = if (isActiveAnimated) {
            rememberInfiniteTransition(label = "kernel_medallion_motion")
        } else {
            null
        }

        // Single 0..1 breath driver instead of two redundant infinite channels.
        val breathState = infiniteTransition?.animateFloat(
            initialValue = 0f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 2800, easing = MotionSpecs.EaseInOut),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "aura_breath",
        )

        // Sleep with ZERO frame invalidations between specular sheen sweeps (only animates 850ms every 4.2s).
        val sheenAnim = remember { androidx.compose.animation.core.Animatable(-0.6f) }
        androidx.compose.runtime.LaunchedEffect(isActiveAnimated) {
            if (!isActiveAnimated) {
                sheenAnim.snapTo(-0.6f)
                return@LaunchedEffect
            }
            while (true) {
                sheenAnim.snapTo(-0.6f)
                sheenAnim.animateTo(
                    targetValue = 1.6f,
                    animationSpec = tween(durationMillis = 860, easing = MotionSpecs.EaseInOut),
                )
                kotlinx.coroutines.delay(3340L)
            }
        }

        if (isActiveAnimated && breathState != null) {
            val auraBrush = remember(ringColor) {
                Brush.radialGradient(
                    colors = listOf(
                        ringColor.copy(alpha = 0.55f),
                        ringColor.copy(alpha = 0.16f),
                        Color.Transparent,
                    ),
                )
            }
            Box(
                modifier = Modifier
                    .size(size * 1.12f)
                    .graphicsLayer {
                        val b = breathState.value
                        val s = 1.0f + 0.24f * b
                        scaleX = s
                        scaleY = s
                        alpha = 0.24f + 0.20f * b
                    }
                    .background(
                        brush = auraBrush,
                        shape = CircleShape,
                    ),
            )
        }

        val rimBrush = remember(ringColor, state) {
            Brush.verticalGradient(
                colors = listOf(
                    ringColor.copy(alpha = if (state == KernelRingState.ACTIVE) 0.80f else 0.60f),
                    ringColor.copy(alpha = 0.18f),
                ),
            )
        }

        val coreFillBrush = remember(ringColor, colors.isDark) {
            Brush.radialGradient(
                colors = listOf(
                    ringColor.copy(alpha = if (colors.isDark) 0.22f else 0.16f),
                    ringColor.copy(alpha = if (colors.isDark) 0.08f else 0.06f),
                ),
                center = Offset(0.32f, 0.28f),
            )
        }

        Box(
            modifier = Modifier
                .size(size)
                .clip(CircleShape)
                .background(brush = coreFillBrush, shape = CircleShape)
                .border(width = 1.25.dp, brush = rimBrush, shape = CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            if (isActiveAnimated) {
                val sheenColors = remember(colors.isDark) {
                    val sheenAlpha = if (colors.isDark) 0.24f else 0.34f
                    listOf(
                        Color.Transparent,
                        Color.White.copy(alpha = sheenAlpha),
                        Color.Transparent,
                    )
                }
                Canvas(modifier = Modifier.matchParentSize()) {
                    val p = sheenAnim.value
                    if (p in -0.55f..1.55f) {
                        val w = this.size.width
                        val h = this.size.height
                        val centerX = w * p
                        val bandWidth = w * 0.42f
                        drawRect(
                            brush = Brush.linearGradient(
                                colors = sheenColors,
                                start = Offset(centerX - bandWidth, 0f),
                                end = Offset(centerX + bandWidth, h),
                            ),
                        )
                    }
                }
            }

            AnimatedContent(
                targetState = state,
                transitionSpec = {
                    if (reducedMotion) {
                        fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                            fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                    } else {
                        (fadeIn(MotionSpecs.standardTween(200)) + scaleIn(
                            animationSpec = MotionSpecs.standardTween(220),
                            initialScale = 0.88f,
                        )) togetherWith (fadeOut(MotionSpecs.standardTween(130)) + scaleOut(
                            animationSpec = MotionSpecs.standardTween(130),
                            targetScale = 0.88f,
                        ))
                    }
                },
                label = "status_ring_icon",
            ) { currentState ->
                val icon = when (currentState) {
                    KernelRingState.ACTIVE -> Icons.Rounded.VerifiedUser
                    KernelRingState.DEGRADED -> Icons.Rounded.LinkOff
                    KernelRingState.ERROR -> Icons.Rounded.GppBad
                }
                val desc = when (currentState) {
                    KernelRingState.ACTIVE -> "内核已激活"
                    KernelRingState.DEGRADED -> "Bridge 未连接或降级"
                    KernelRingState.ERROR -> "鉴权或内核异常"
                }
                Icon(
                    imageVector = icon,
                    contentDescription = desc,
                    tint = ringColor,
                    modifier = Modifier.size(size * 0.46f),
                )
            }
        }
    }
}
