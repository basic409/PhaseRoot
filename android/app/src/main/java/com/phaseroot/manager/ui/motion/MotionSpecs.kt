// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.motion

import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.Easing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.SpringSpec
import androidx.compose.animation.core.TweenSpec
import androidx.compose.animation.core.VisibilityThreshold
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp

/**
 * Continuity motion physics & duration constants tuned for crisp 120fps tactile instrument craft.
 */
object MotionSpecs {
    // Bespoke ui-pro cubic-bezier curves (never ease-in for UI entrances)
    val EaseOut: Easing = CubicBezierEasing(0.23f, 1f, 0.32f, 1f)
    val EaseInOut: Easing = CubicBezierEasing(0.77f, 0f, 0.175f, 1f)
    val EaseDrawer: Easing = CubicBezierEasing(0.32f, 0.72f, 0f, 1f)

    // 1. Kernel status breathing ring
    const val PULSE_DURATION_MS = 2200
    const val PULSE_SCALE_START = 1.0f
    const val PULSE_SCALE_END = 1.48f
    const val PULSE_ALPHA_START = 0.42f
    const val PULSE_ALPHA_END = 0.0f
    const val STATUS_COLOR_MS = 240
    const val THEME_COLOR_MS = 220

    // 2. Bottom navigation & segmented pill indicator (crisp 120fps fluid spring)
    val NavPillSpring: SpringSpec<Float> = spring(
        dampingRatio = 0.82f,
        stiffness = 540f,
    )
    val TactileSpring: SpringSpec<Float> = spring(
        dampingRatio = 0.76f,
        stiffness = 680f,
    )
    val SmoothSpring: SpringSpec<Float> = spring(
        dampingRatio = 0.84f,
        stiffness = 460f,
    )
    const val NAV_ICON_CROSSFADE_MS = 140

    // 3. Tab page transition (snappy asymmetric exit ~60% of entrance)
    const val TAB_FADE_IN_MS = 180
    const val TAB_SLIDE_IN_MS = 210
    const val TAB_FADE_OUT_MS = 110
    const val TAB_SLIDE_OUT_MS = 130
    val TabSlideOffset = 18.dp

    // 4. Superuser switch & grant-to-top reorder micro-interaction
    val SwitchSpring: SpringSpec<Float> = spring(
        dampingRatio = 0.74f,
        stiffness = 620f,
    )
    val ListReorderSpring: SpringSpec<IntOffset> = spring(
        dampingRatio = 0.82f,
        stiffness = 380f,
        visibilityThreshold = IntOffset.VisibilityThreshold,
    )
    val ListItemFadeIn: FiniteAnimationSpec<Float> = tween(180, easing = EaseOut)
    val ListItemFadeOut: FiniteAnimationSpec<Float> = tween(140, easing = EaseOut)
    const val ACCENT_BAR_MS = 200
    const val PROMOTE_GLOW_MS = 900

    // 5. Auth failure horizontal shake
    const val SHAKE_DURATION_MS = 300

    // 6. List staggered entrance
    const val LIST_STAGGER_DURATION_MS = 260
    const val LIST_STAGGER_STEP_MS = 28
    const val LIST_STAGGER_MAX_INDEX = 8
    val ListStaggerOffset = 14.dp

    // 7. Button loading Crossfade & BottomSheet content resize
    const val BUTTON_CROSSFADE_MS = 160
    val SheetContentSpring: SpringSpec<IntSize> = spring(
        dampingRatio = 0.86f,
        stiffness = 360f,
    )

    // 8. Shimmer skeleton
    const val SHIMMER_DURATION_MS = 1100
    const val SHIMMER_CROSSFADE_MS = 200

    // 9. Reduced motion fallback
    const val REDUCED_FADE_MS = 120

    fun <T> standardTween(durationMillis: Int): TweenSpec<T> =
        tween(durationMillis = durationMillis, easing = EaseOut)

    fun <T> drawerTween(durationMillis: Int): TweenSpec<T> =
        tween(durationMillis = durationMillis, easing = EaseDrawer)

    fun <T> linearTween(durationMillis: Int): TweenSpec<T> =
        tween(durationMillis = durationMillis, easing = LinearEasing)
}
