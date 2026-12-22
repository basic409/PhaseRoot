// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.keyframes
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.PointerEvent
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerEventType
import androidx.compose.ui.layout.Measurable
import androidx.compose.ui.layout.MeasureResult
import androidx.compose.ui.layout.MeasureScope
import androidx.compose.ui.node.CompositionLocalConsumerModifierNode
import androidx.compose.ui.node.LayoutModifierNode
import androidx.compose.ui.node.ModifierNodeElement
import androidx.compose.ui.node.PointerInputModifierNode
import androidx.compose.ui.node.currentValueOf
import androidx.compose.ui.platform.InspectorInfo
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalViewConfiguration
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

private val SegmentedOuterShape = RoundedCornerShape(14.dp)
private val SegmentedPillShape = RoundedCornerShape(11.dp)
private val SwitchTrackShape = RoundedCornerShape(999.dp)
private val InputFieldShape = RoundedCornerShape(14.dp)
private val SearchBarShape = RoundedCornerShape(16.dp)
private val SnackbarCapsuleShape = RoundedCornerShape(999.dp)

/**
 * Zero-recomposition Modifier.Node tactile press feedback (scale 0.965f) per ui-pro continuity physics.
 * Never consumes pointer events so clickable() and LazyColumn scroll/fling remain unaffected.
 */
fun Modifier.pressScale(
    enabled: Boolean = true,
    pressedScale: Float = 0.965f,
): Modifier = if (!enabled) this else this then PressScaleElement(enabled, pressedScale)

private data class PressScaleElement(
    val enabled: Boolean,
    val pressedScale: Float,
) : ModifierNodeElement<PressScaleNode>() {
    override fun create(): PressScaleNode = PressScaleNode(enabled, pressedScale)

    override fun update(node: PressScaleNode) {
        node.updateParams(enabled, pressedScale)
    }

    override fun InspectorInfo.inspectableProperties() {
        name = "pressScale"
        properties["enabled"] = enabled
        properties["pressedScale"] = pressedScale
    }
}

private class PressScaleNode(
    private var enabled: Boolean,
    private var pressedScale: Float,
) : Modifier.Node(),
    PointerInputModifierNode,
    LayoutModifierNode,
    CompositionLocalConsumerModifierNode {

    private val scaleAnim = Animatable(1f)
    private var animJob: Job? = null
    private var isPressed = false
    private var downPosition = Offset.Zero

    fun updateParams(enabled: Boolean, pressedScale: Float) {
        this.enabled = enabled
        this.pressedScale = pressedScale
        if (!enabled && isPressed) {
            setPressed(false)
        }
    }

    private fun setPressed(next: Boolean) {
        if (isPressed == next) return
        isPressed = next
        if (!isAttached) return
        val reducedMotion = currentValueOf(LocalReducedMotion)
        animJob?.cancel()
        if (reducedMotion || !enabled) {
            if (scaleAnim.value != 1f) {
                animJob = coroutineScope.launch { scaleAnim.snapTo(1f) }
            }
            return
        }
        val target = if (next) pressedScale else 1f
        animJob = coroutineScope.launch {
            scaleAnim.animateTo(targetValue = target, animationSpec = MotionSpecs.TactileSpring)
        }
    }

    override fun onPointerEvent(
        pointerEvent: PointerEvent,
        pass: PointerEventPass,
        bounds: IntSize,
    ) {
        if (pass != PointerEventPass.Main || !enabled) return
        val changes = pointerEvent.changes
        when (pointerEvent.type) {
            PointerEventType.Press -> {
                val first = changes.firstOrNull { it.pressed }
                if (first != null) {
                    downPosition = first.position
                    setPressed(true)
                }
            }
            PointerEventType.Move -> {
                if (isPressed) {
                    val active = changes.firstOrNull { it.pressed }
                    if (active == null) {
                        setPressed(false)
                    } else {
                        val slop = currentValueOf(LocalViewConfiguration).touchSlop
                        if ((active.position - downPosition).getDistance() > slop) {
                            setPressed(false)
                        }
                    }
                }
            }
            PointerEventType.Release, PointerEventType.Exit -> {
                if (isPressed && changes.none { it.pressed }) {
                    setPressed(false)
                } else if (pointerEvent.type == PointerEventType.Exit) {
                    setPressed(false)
                }
            }
        }
    }

    override fun onCancelPointerInput() {
        setPressed(false)
    }

    override fun MeasureScope.measure(
        measurable: Measurable,
        constraints: Constraints,
    ): MeasureResult {
        val placeable = measurable.measure(constraints)
        return layout(placeable.width, placeable.height) {
            placeable.placeWithLayer(0, 0) {
                val s = scaleAnim.value
                scaleX = s
                scaleY = s
            }
        }
    }
}

/**
 * Clean minimalist "PR + Dual Phase Arcs + Emerald Node" brand emblem
 * matching ic_launcher_foreground.xml v5.
 */
@Composable
fun PhaseRootMark(
    size: Dp = 24.dp,
    tint: Color = PhaseRootThemeTokens.colors.textPrimary,
    @Suppress("UNUSED_PARAMETER") cutoutColor: Color = PhaseRootThemeTokens.colors.surface0,
    modifier: Modifier = Modifier,
) {
    val activeGreen = PhaseRootThemeTokens.colors.statusActive
    Box(
        modifier = modifier
            .size(size)
            .drawWithCache {
                val u = this.size.width / 72f
                val v = this.size.height / 72f
                val stroke = Stroke(
                    width = 5.4f * u,
                    cap = StrokeCap.Round,
                    join = StrokeJoin.Round,
                )
                val arcStroke = Stroke(width = 2.8f * u, cap = StrokeCap.Round)
                val arcTopLeft = Offset(6f * u, 6f * v)
                val arcSize = androidx.compose.ui.geometry.Size(60f * u, 60f * v)
                val arcColor = tint.copy(alpha = 0.34f)
                val mutedNodeColor = tint.copy(alpha = 0.72f)
                val pPath = Path().apply {
                    moveTo(19.5f * u, 48f * v)
                    lineTo(19.5f * u, 24f * v)
                    lineTo(27.8f * u, 24f * v)
                    cubicTo(31.8f * u, 24f * v, 34.4f * u, 26.6f * v, 34.4f * u, 30.3f * v)
                    cubicTo(34.4f * u, 34.0f * v, 31.8f * u, 36.6f * v, 27.8f * u, 36.6f * v)
                    lineTo(19.5f * u, 36.6f * v)
                }
                val rPath = Path().apply {
                    moveTo(40.5f * u, 48f * v)
                    lineTo(40.5f * u, 24f * v)
                    lineTo(48.2f * u, 24f * v)
                    cubicTo(52.1f * u, 24f * v, 54.5f * u, 26.5f * v, 54.5f * u, 30.1f * v)
                    cubicTo(54.5f * u, 33.7f * v, 52.1f * u, 36.2f * v, 48.2f * u, 36.2f * v)
                    lineTo(40.5f * u, 36.2f * v)
                }
                val rLegStart = Offset(47.4f * u, 36.6f * v)
                val rLegEnd = Offset(54.5f * u, 48f * v)
                val legWidth = 5.4f * u
                val activeCenter = Offset(66f * u, 36f * v)
                val mutedCenter = Offset(6f * u, 36f * v)
                val activeRadius = 2.8f * u
                val mutedRadius = 2.2f * u

                onDrawBehind {
                    drawArc(
                        color = arcColor,
                        startAngle = -90f,
                        sweepAngle = 78f,
                        useCenter = false,
                        topLeft = arcTopLeft,
                        size = arcSize,
                        style = arcStroke,
                    )
                    drawArc(
                        color = arcColor,
                        startAngle = 90f,
                        sweepAngle = 78f,
                        useCenter = false,
                        topLeft = arcTopLeft,
                        size = arcSize,
                        style = arcStroke,
                    )
                    drawCircle(color = activeGreen, radius = activeRadius, center = activeCenter)
                    drawCircle(color = mutedNodeColor, radius = mutedRadius, center = mutedCenter)
                    drawPath(path = pPath, color = tint, style = stroke)
                    drawPath(path = rPath, color = tint, style = stroke)
                    drawLine(
                        color = tint,
                        start = rLegStart,
                        end = rLegEnd,
                        strokeWidth = legWidth,
                        cap = StrokeCap.Round,
                    )
                }
            },
    )
}

/**
 * Reusable spring-sliding monochrome segmented control (ui-pro Pattern g).
 */
@Composable
fun PhaseRootSegmentedControl(
    options: List<String>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    if (options.isEmpty()) return
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val safeIndex = selectedIndex.coerceIn(0, options.lastIndex)

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .height(38.dp)
            .clip(SegmentedOuterShape)
            .background(colors.surface2)
            .padding(3.dp),
    ) {
        val segmentWidth = maxWidth / options.size
        val segmentWidthPx = with(LocalDensity.current) { segmentWidth.toPx() }
        val targetOffsetPx = segmentWidthPx * safeIndex
        val indicatorOffsetPxState = animateFloatAsState(
            targetValue = targetOffsetPx,
            animationSpec = if (reducedMotion) {
                tween(MotionSpecs.REDUCED_FADE_MS)
            } else {
                MotionSpecs.NavPillSpring
            },
            label = "segmented_control_pill_px",
        )

        val thumbColor = if (colors.isDark) Color(0xFF282832) else colors.surface1
        val thumbShadow = if (colors.isDark) Color.Transparent else colors.cardShadow
        Box(
            modifier = Modifier
                .width(segmentWidth)
                .fillMaxHeight()
                .graphicsLayer {
                    val currentPx = indicatorOffsetPxState.value
                    translationX = currentPx
                    shadowElevation = if (colors.isDark) 0.dp.toPx() else 2.dp.toPx()
                    shape = SegmentedPillShape
                    clip = false
                    ambientShadowColor = thumbShadow
                    spotShadowColor = thumbShadow
                    if (!reducedMotion && segmentWidthPx > 1f) {
                        val dist = (kotlin.math.abs(targetOffsetPx - currentPx) / segmentWidthPx).coerceIn(0f, 1.5f)
                        scaleX = 1f + dist * 0.10f
                        scaleY = 1f - dist * 0.08f
                    }
                }
                .clip(SegmentedPillShape)
                .background(thumbColor),
        )

        Row(modifier = Modifier.fillMaxWidth().fillMaxHeight()) {
            options.forEachIndexed { idx, label ->
                val isSelected = idx == safeIndex
                val textColor by animateColorAsState(
                    targetValue = if (isSelected) colors.textPrimary else colors.textSecondary,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 150),
                    label = "segmented_text_color",
                )
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .pressScale(pressedScale = 0.96f)
                        .clip(SegmentedPillShape)
                        .clickable(
                            role = Role.Tab,
                            interactionSource = remember { MutableInteractionSource() },
                            indication = null,
                        ) {
                            if (!isSelected) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSelect(idx)
                            }
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        color = textColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

/**
 * Modern soft-filled input field replacing clunky Material OutlinedTextField white boxes.
 */
@Composable
fun PhaseRootInputField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    modifier: Modifier = Modifier,
    errorText: String? = null,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
    textStyle: TextStyle = PhaseRootMonoStyle,
    trailingContent: (@Composable () -> Unit)? = null,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    var isFocused by remember { mutableStateOf(false) }

    val borderColorState = animateColorAsState(
        targetValue = when {
            errorText != null -> colors.statusDanger
            isFocused -> colors.textPrimary.copy(alpha = 0.42f)
            else -> colors.outlineSubtle
        },
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
        label = "input_border_color",
    )

    Column(modifier = modifier.fillMaxWidth()) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = if (errorText != null) colors.statusDanger else colors.textSecondary,
            modifier = Modifier.padding(start = 2.dp, bottom = 6.dp),
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 44.dp)
                .clip(InputFieldShape)
                .background(if (colors.isDark) colors.surface2 else colors.surface1)
                .drawWithContent {
                    drawContent()
                    val strokePx = (if (isFocused || errorText != null) 1.5.dp else 1.dp).toPx()
                    val r = 8.dp.toPx()
                    drawRoundRect(
                        color = borderColorState.value,
                        cornerRadius = CornerRadius(r, r),
                        style = Stroke(width = strokePx),
                    )
                }
                .padding(start = 14.dp, end = if (trailingContent != null) 4.dp else 14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .padding(vertical = 12.dp),
                contentAlignment = Alignment.CenterStart,
            ) {
                if (value.isEmpty()) {
                    Text(
                        text = placeholder,
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.statusMuted,
                        maxLines = 1,
                    )
                }
                BasicTextField(
                    value = value,
                    onValueChange = onValueChange,
                    singleLine = true,
                    textStyle = textStyle.copy(color = colors.textPrimary),
                    cursorBrush = SolidColor(colors.textPrimary),
                    visualTransformation = visualTransformation,
                    keyboardOptions = keyboardOptions,
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { isFocused = it.isFocused },
                )
            }
            if (trailingContent != null) {
                trailingContent()
            }
        }

        if (errorText != null) {
            Text(
                text = errorText,
                style = MaterialTheme.typography.labelSmall,
                color = colors.statusDanger,
                modifier = Modifier.padding(start = 4.dp, top = 5.dp),
            )
        }
    }
}

/**
 * Sleek pill-rounded search bar without harsh floating borders.
 */
@Composable
fun PhaseRootSearchBar(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    var isFocused by remember { mutableStateOf(false) }

    val borderColorState = animateColorAsState(
        targetValue = if (isFocused) colors.textPrimary.copy(alpha = 0.42f) else colors.outlineSubtle,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
        label = "search_border_color",
    )

    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(42.dp)
            .clip(SearchBarShape)
            .background(colors.surface1)
            .drawWithContent {
                drawContent()
                val strokePx = (if (isFocused) 1.5.dp else 1.dp).toPx()
                val r = 8.dp.toPx()
                drawRoundRect(
                    color = borderColorState.value,
                    cornerRadius = CornerRadius(r, r),
                    style = Stroke(width = strokePx),
                )
            }
            .padding(start = 14.dp, end = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = Icons.Rounded.Search,
            contentDescription = null,
            tint = colors.textSecondary,
            modifier = Modifier.size(18.dp),
        )
        Spacer(modifier = Modifier.width(10.dp))
        Box(
            modifier = Modifier.weight(1f),
            contentAlignment = Alignment.CenterStart,
        ) {
            if (value.isEmpty()) {
                Text(
                    text = placeholder,
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.statusMuted,
                    maxLines = 1,
                )
            }
            BasicTextField(
                value = value,
                onValueChange = onValueChange,
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.textPrimary),
                cursorBrush = SolidColor(colors.textPrimary),
                modifier = Modifier
                    .fillMaxWidth()
                    .onFocusChanged { isFocused = it.isFocused },
            )
        }
        AnimatedVisibility(
            visible = value.isNotEmpty(),
            enter = if (reducedMotion) {
                fadeIn(tween(MotionSpecs.REDUCED_FADE_MS))
            } else {
                fadeIn(MotionSpecs.standardTween(150)) + scaleIn(
                    animationSpec = MotionSpecs.standardTween(150),
                    initialScale = 0.88f,
                )
            },
            exit = if (reducedMotion) {
                fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
            } else {
                fadeOut(MotionSpecs.standardTween(110)) + scaleOut(
                    animationSpec = MotionSpecs.standardTween(110),
                    targetScale = 0.88f,
                )
            },
        ) {
            IconButton(
                onClick = { onValueChange("") },
                modifier = Modifier.size(44.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Close,
                    contentDescription = "清除搜索",
                    tint = colors.textSecondary,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

/**
 * Zero-recomposition Modifier.Node horizontal error shake implementing UI_REQUIREMENTS.md §4.5.
 * Short-circuits when triggerKey <= 0 so idle list rows pay zero allocation cost.
 */
fun Modifier.horizontalShake(triggerKey: Int): Modifier =
    if (triggerKey <= 0) this else this then HorizontalShakeElement(triggerKey)

private data class HorizontalShakeElement(
    val triggerKey: Int,
) : ModifierNodeElement<HorizontalShakeNode>() {
    override fun create(): HorizontalShakeNode = HorizontalShakeNode(triggerKey)

    override fun update(node: HorizontalShakeNode) {
        node.updateTrigger(triggerKey)
    }

    override fun InspectorInfo.inspectableProperties() {
        name = "horizontalShake"
        properties["triggerKey"] = triggerKey
    }
}

private class HorizontalShakeNode(
    private var lastTrigger: Int,
) : Modifier.Node(),
    LayoutModifierNode,
    CompositionLocalConsumerModifierNode {

    private val offsetX = Animatable(0f)
    private var shakeJob: Job? = null

    override fun onAttach() {
        if (lastTrigger > 0) {
            triggerShake()
        }
    }

    fun updateTrigger(next: Int) {
        if (next == lastTrigger) return
        lastTrigger = next
        if (next > 0 && isAttached) {
            triggerShake()
        }
    }

    private fun triggerShake() {
        shakeJob?.cancel()
        val reducedMotion = currentValueOf(LocalReducedMotion)
        if (reducedMotion) {
            shakeJob = coroutineScope.launch { offsetX.snapTo(0f) }
            return
        }
        val density = currentValueOf(LocalDensity)
        val dp8 = with(density) { 8.dp.toPx() }
        val dp4 = with(density) { 4.dp.toPx() }
        shakeJob = coroutineScope.launch {
            offsetX.snapTo(0f)
            offsetX.animateTo(
                targetValue = 0f,
                animationSpec = keyframes {
                    durationMillis = MotionSpecs.SHAKE_DURATION_MS
                    0f at 0
                    -dp8 at 60
                    dp8 at 120
                    -dp4 at 180
                    dp4 at 240
                    0f at 300
                },
            )
        }
    }

    override fun MeasureScope.measure(
        measurable: Measurable,
        constraints: Constraints,
    ): MeasureResult {
        val placeable = measurable.measure(constraints)
        return layout(placeable.width, placeable.height) {
            placeable.placeWithLayer(0, 0) {
                translationX = offsetX.value
            }
        }
    }
}

/**
 * Tactile spring switch driven by a single Animatable progress read in drawBehind/graphicsLayer
 * for zero recompositions during toggle at 120fps.
 */
@Composable
fun PhaseRootSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    activeTrackColor: Color? = null,
    contentDescriptionText: String? = null,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val density = LocalDensity.current

    val progressState = animateFloatAsState(
        targetValue = if (checked) 1f else 0f,
        animationSpec = if (reducedMotion) {
            tween(MotionSpecs.REDUCED_FADE_MS)
        } else {
            MotionSpecs.SwitchSpring
        },
        label = "switch_thumb_progress",
    )

    val onColor = activeTrackColor ?: colors.statusActive
    val offTrack = colors.controlTrackOff
    val thumbColor = if (!enabled) colors.statusMuted else Color.White

    val maxTravelPx = with(density) { 20.dp.toPx() }
    val cornerPx = with(density) { 12.dp.toPx() }

    Box(
        modifier = modifier
            .size(width = 48.dp, height = 44.dp)
            .semantics {
                if (contentDescriptionText != null) {
                    contentDescription = contentDescriptionText
                }
            }
            .clickable(
                enabled = enabled,
                role = Role.Switch,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
            ) {
                val next = !checked
                haptic.performHapticFeedback(
                    if (next) HapticFeedbackType.LongPress else HapticFeedbackType.TextHandleMove,
                )
                onCheckedChange(next)
            },
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .width(44.dp)
                .height(24.dp)
                .clip(SwitchTrackShape)
                .drawBehind {
                    val p = progressState.value.coerceIn(0f, 1f)
                    val track = if (enabled) lerp(offTrack, onColor, p) else offTrack.copy(alpha = 0.5f)
                    drawRoundRect(
                        color = track,
                        cornerRadius = CornerRadius(cornerPx, cornerPx),
                    )
                }
                .padding(2.dp),
            contentAlignment = Alignment.CenterStart,
        ) {
            Box(
                modifier = Modifier
                    .size(20.dp)
                    .graphicsLayer {
                        val p = progressState.value
                        val stretch = if (reducedMotion) 1f else 1f + (1f - kotlin.math.abs(p * 2f - 1f)) * 0.12f
                        translationX = p * maxTravelPx
                        scaleX = stretch
                        scaleY = 1f / (1f + (stretch - 1f) * 0.35f)
                        shadowElevation = 1.5.dp.toPx()
                        shape = CircleShape
                        clip = false
                    }
                    .clip(CircleShape)
                    .background(thumbColor),
            )
        }
    }
}

/**
 * Monochrome-styled SnackbarHost that floats cleanly above the phone FloatingCapsuleDock
 * with a crisp spring slide-up + scale-in entrance.
 */
@Composable
fun PhaseRootSnackbarHost(
    hostState: SnackbarHostState,
    isExpandedWidth: Boolean,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val density = LocalDensity.current
    val slidePx = with(density) { 16.dp.toPx() }

    SnackbarHost(
        hostState = hostState,
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(
                start = 24.dp,
                end = 24.dp,
                top = 8.dp,
                bottom = if (isExpandedWidth) 20.dp else 94.dp,
            ),
    ) { snackbarData ->
        val enterAnim = remember(snackbarData) { Animatable(if (reducedMotion) 1f else 0f) }
        LaunchedEffect(snackbarData, reducedMotion) {
            if (reducedMotion) {
                enterAnim.snapTo(1f)
            } else {
                enterAnim.snapTo(0f)
                enterAnim.animateTo(1f, MotionSpecs.standardTween(200))
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .graphicsLayer {
                    clip = false
                    val p = enterAnim.value
                    alpha = p.coerceIn(0f, 1f)
                    translationY = (1f - p) * slidePx
                },
            contentAlignment = Alignment.BottomCenter,
        ) {
            Surface(
                shape = SnackbarCapsuleShape,
                color = if (colors.isDark) Color(0xFF27272A) else Color(0xFF18181B),
                border = BorderStroke(1.dp, Color.White.copy(alpha = 0.08f)),
                shadowElevation = 0.dp,
                tonalElevation = 0.dp,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 18.dp, vertical = 11.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(6.dp)
                            .clip(CircleShape)
                            .background(Color(0xFFFAFAFA)),
                    )
                    Text(
                        text = snackbarData.visuals.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = Color(0xFFFAFAFA),
                    )
                    snackbarData.visuals.actionLabel?.let { action ->
                        Text(
                            text = action,
                            style = MaterialTheme.typography.labelMedium,
                            color = Color(0xFFFAFAFA),
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .clickable { snackbarData.performAction() }
                                .padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }
    }
}

/**
 * Smooth vertical odometer-style metric text transition (ui-pro continuity for live counters).
 */
@Composable
fun AnimatedMetricText(
    text: String,
    style: TextStyle,
    color: Color,
    modifier: Modifier = Modifier,
) {
    val reducedMotion = LocalReducedMotion.current
    AnimatedContent(
        targetState = text,
        transitionSpec = {
            if (reducedMotion) {
                fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                    fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
            } else {
                (fadeIn(MotionSpecs.standardTween(200)) +
                    slideInVertically(MotionSpecs.standardTween(220)) { it / 3 }) togetherWith
                    (fadeOut(MotionSpecs.standardTween(130)) +
                        slideOutVertically(MotionSpecs.standardTween(150)) { -it / 3 })
            }
        },
        label = "animated_metric_text",
        modifier = modifier,
    ) { value ->
        Text(
            text = value,
            style = style,
            color = color,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
