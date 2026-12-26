// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.superuser

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.data.model.CapabilityCatalog
import com.phaseroot.manager.ui.components.PhaseRootSwitch
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun CapConfigSheet(
    item: SuperuserAppItem,
    isBusy: Boolean,
    isCompact: Boolean = true,
    sveGlobalEnabled: Boolean = false,
    sveMessage: String? = null,
    sheetFeedback: String? = null,
    sheetFeedbackIsError: Boolean = false,
    onToggleSve: (Boolean) -> Unit = {},
    onEnableGlobalAndAppSve: (() -> Unit)? = null,
    onToggleAllowed: ((Boolean) -> Unit)? = null,
    onCapsChanged: ((Long) -> Unit)? = null,
    onSave: (allowed: Boolean, capsMask: Long) -> Unit,
    onRemove: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface1,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
    ) {
        CapConfigContent(
            item = item,
            isBusy = isBusy,
            isCompact = isCompact,
            sveGlobalEnabled = sveGlobalEnabled,
            sveMessage = sveMessage,
            sheetFeedback = sheetFeedback,
            sheetFeedbackIsError = sheetFeedbackIsError,
            onToggleSve = onToggleSve,
            onEnableGlobalAndAppSve = onEnableGlobalAndAppSve,
            onToggleAllowed = onToggleAllowed,
            onCapsChanged = onCapsChanged,
            onSave = onSave,
            onRemove = onRemove,
            modifier = Modifier
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = if (isCompact) 16.dp else 20.dp)
                .padding(bottom = 28.dp),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CapConfigContent(
    item: SuperuserAppItem,
    isBusy: Boolean,
    isCompact: Boolean = true,
    sveGlobalEnabled: Boolean = false,
    sveMessage: String? = null,
    sheetFeedback: String? = null,
    sheetFeedbackIsError: Boolean = false,
    onToggleSve: (Boolean) -> Unit = {},
    onEnableGlobalAndAppSve: (() -> Unit)? = null,
    onToggleAllowed: ((Boolean) -> Unit)? = null,
    onCapsChanged: ((Long) -> Unit)? = null,
    onSave: (allowed: Boolean, capsMask: Long) -> Unit,
    onRemove: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val allowed = item.allowed
    var capsMask by remember(item.key, item.capsMask) { mutableLongStateOf(item.capsMask) }
    val scrollState = rememberScrollState()
    val effectiveToggleAllowed: (Boolean) -> Unit = onToggleAllowed ?: { nextAllowed ->
        onSave(nextAllowed, capsMask)
    }
    val effectiveCapsChanged: (Long) -> Unit = onCapsChanged ?: { nextMask ->
        if (allowed) onSave(true, nextMask)
    }
    val applyCapsMask: (Long) -> Unit = { nextMask ->
        if (!isBusy) {
            capsMask = nextMask
            if (CapabilityCatalog.isEnforced(nextMask)) {
                effectiveCapsChanged(nextMask)
            }
        }
    }

    val bodyModifier = Modifier.fillMaxWidth()

    Column(
        modifier = bodyModifier
            .verticalScroll(scrollState)
            .then(
                if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
            )
            .then(modifier),
    ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.appName,
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "${item.packageName} · UID ${item.uid}",
                        style = PhaseRootMonoStyle,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(modifier = Modifier.width(8.dp))
                PhaseRootSwitch(
                    checked = allowed,
                    onCheckedChange = { if (!isBusy) effectiveToggleAllowed(it) },
                    contentDescriptionText = "启用 ${item.appName} Root 授权",
                )
            }

            AnimatedVisibility(
                visible = !sheetFeedback.isNullOrBlank(),
                enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(),
                exit = fadeOut(MotionSpecs.fastExitTween()) +
                    shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
            ) {
                val fbColor = if (sheetFeedbackIsError) colors.statusDanger else colors.statusActive
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = fbColor.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, fbColor.copy(alpha = 0.36f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 10.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = if (sheetFeedbackIsError) Icons.Rounded.Info else Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            tint = fbColor,
                            modifier = Modifier.size(16.dp),
                        )
                        Text(
                            text = sheetFeedback.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            color = fbColor,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            val sveActive = item.emulatedView && sveGlobalEnabled && !allowed
            val sveRowAlphaState = animateFloatAsState(
                targetValue = if ((sveGlobalEnabled && !allowed) || (!sveGlobalEnabled && !allowed)) 0.96f else 0.56f,
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                label = "sve_row_alpha",
            )
            val sveBorderColor by animateColorAsState(
                targetValue = if (sveActive) colors.primary.copy(alpha = 0.42f) else colors.outlineSubtle.copy(alpha = 0.6f),
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180),
                label = "sve_row_border",
            )

            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .graphicsLayer { alpha = sveRowAlphaState.value },
                shape = RoundedCornerShape(14.dp),
                color = colors.surface2,
                border = BorderStroke(1.dp, sveBorderColor),
            ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "SVE",
                        style = MaterialTheme.typography.labelMedium,
                        color = colors.textPrimary,
                    )
                    val sveHint = when {
                        isBusy -> "同步中…"
                        allowed -> "已授权 Root 时不适用"
                        !sveGlobalEnabled -> "点右侧一键开启 SVE"
                        else -> "独立视图与隐私隔离"
                    }
                    Crossfade(
                        targetState = sveHint,
                        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 200),
                        label = "sve_hint_anim",
                    ) { hint ->
                        Text(
                            text = hint,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                    }
                    AnimatedVisibility(
                        visible = !sveMessage.isNullOrBlank(),
                        enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(),
                        exit = fadeOut(MotionSpecs.fastExitTween()) +
                    shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
                    ) {
                        Column {
                            Spacer(modifier = Modifier.height(2.dp))
                            val msgText = sveMessage.orEmpty()
                            val isOk = msgText.startsWith("已为") || msgText.startsWith("已关闭") || msgText.startsWith("已开启")
                            Text(
                                text = msgText,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (isOk) colors.statusActive else colors.statusDanger,
                            )
                        }
                    }
                }
                Spacer(modifier = Modifier.width(8.dp))
                if (!sveGlobalEnabled && !allowed) {
                    FilledTonalButton(
                        onClick = { if (!isBusy) onEnableGlobalAndAppSve?.invoke() },
                        enabled = !isBusy && onEnableGlobalAndAppSve != null,
                        modifier = Modifier.height(34.dp),
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                    ) {
                        Text(
                            text = "开启 SVE",
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                } else {
                    PhaseRootSwitch(
                        checked = item.emulatedView && sveGlobalEnabled && !allowed,
                        onCheckedChange = {
                            if (!isBusy && sveGlobalEnabled && !allowed) {
                                onToggleSve(it)
                            }
                        },
                        enabled = !isBusy && sveGlobalEnabled && !allowed,
                        contentDescriptionText = "启用 ${item.appName} 的 SVE",
                    )
                }
            }
            }

            Spacer(modifier = Modifier.height(14.dp))

            Text(
                text = "能力预设",
                style = MaterialTheme.typography.titleSmall,
                color = colors.textPrimary,
            )
            Spacer(modifier = Modifier.height(8.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                PresetChip(
                    label = "完整 Root",
                    selected = capsMask == CapabilityCatalog.PRESET_FULL_ROOT,
                    onClick = { applyCapsMask(CapabilityCatalog.PRESET_FULL_ROOT) },
                )
                PresetChip(
                    label = "最小文件+挂载",
                    selected = capsMask == CapabilityCatalog.PRESET_MINIMAL_FILE_MOUNT,
                    onClick = { applyCapsMask(CapabilityCatalog.PRESET_MINIMAL_FILE_MOUNT) },
                )
                PresetChip(
                    label = "网络+调试",
                    selected = capsMask == CapabilityCatalog.PRESET_NETWORK_DEBUG,
                    onClick = { applyCapsMask(CapabilityCatalog.PRESET_NETWORK_DEBUG) },
                )
            }

            if (!CapabilityCatalog.RESTRICTED_PRESETS_ENABLED) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "当前默认授予完整权限，自定义预设将在后续版本开放。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
            }

            var showCapsDetail by remember(item.key, isCompact) {
                mutableStateOf(!isCompact && CapabilityCatalog.RESTRICTED_PRESETS_ENABLED)
            }
            val selectedCapCount = CapabilityCatalog.commonCapabilities.count { (capsMask and it.mask) != 0L }
            val totalCapCount = CapabilityCatalog.commonCapabilities.size
            val capsChevronRotState = animateFloatAsState(
                targetValue = if (showCapsDetail) 180f else 0f,
                animationSpec = if (reducedMotion) {
                    tween(MotionSpecs.REDUCED_FADE_MS)
                } else {
                    MotionSpecs.drawerTween(240)
                },
                label = "caps_detail_chevron",
            )

            Spacer(modifier = Modifier.height(14.dp))
            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
            Spacer(modifier = Modifier.height(6.dp))

            val capsRowInteraction = remember { MutableInteractionSource() }
            val capsRowPressed by capsRowInteraction.collectIsPressedAsState()
            val capsRowPressBg by animateColorAsState(
                targetValue = if (capsRowPressed) colors.surface2.copy(alpha = 0.72f) else colors.surface2.copy(alpha = 0f),
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                label = "caps_row_press_bg",
            )
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .drawBehind { drawRect(capsRowPressBg) }
                    .pressScale(pressedScale = 0.985f)
                    .clickable(
                        interactionSource = capsRowInteraction,
                        indication = null,
                    ) { showCapsDetail = !showCapsDetail }
                    .padding(horizontal = 8.dp, vertical = 10.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "细粒度 Linux Capabilities",
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                ) {
                    Text(
                        text = "$selectedCapCount/$totalCapCount 项",
                        style = PhaseRootMonoStyle,
                        color = colors.textSecondary,
                        maxLines = 1,
                        softWrap = false,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
                Icon(
                    imageVector = Icons.Rounded.ExpandMore,
                    contentDescription = if (showCapsDetail) "收起能力列表" else "展开能力列表",
                    tint = colors.textSecondary,
                    modifier = Modifier.graphicsLayer { rotationZ = capsChevronRotState.value },
                )
            }

            AnimatedVisibility(
                visible = showCapsDetail,
                enter = if (reducedMotion) {
                    fadeIn(tween(MotionSpecs.REDUCED_FADE_MS))
                } else {
                    fadeIn(MotionSpecs.standardTween(200)) +
                        expandVertically(MotionSpecs.drawerTween(240))
                },
                exit = if (reducedMotion) {
                    fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                } else {
                    fadeOut(MotionSpecs.fastExitTween()) +
                        shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS))
                },
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .background(colors.surface2)
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "当前掩码",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textSecondary,
                        )
                        Text(
                            text = "0x${capsMask.toString(16)}",
                            style = PhaseRootMonoStyle,
                            color = colors.textPrimary,
                        )
                    }
                    CapabilityCatalog.commonCapabilities.forEach { cap ->
                        val checked = (capsMask and cap.mask) != 0L
                        val interactive = CapabilityCatalog.RESTRICTED_PRESETS_ENABLED
                        val rowBg by animateColorAsState(
                            targetValue = if (checked && interactive) colors.primary.copy(alpha = 0.08f) else Color.Transparent,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                            label = "cap_row_bg",
                        )
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(rowBg)
                                .then(
                                    if (interactive) {
                                        Modifier.clickable(enabled = !isBusy) {
                                            val nextMask = if (checked) {
                                                capsMask and cap.mask.inv()
                                            } else {
                                                capsMask or cap.mask
                                            }
                                            applyCapsMask(nextMask)
                                        }
                                    } else {
                                        Modifier
                                    },
                                )
                                .padding(vertical = 6.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Checkbox(
                                checked = checked,
                                enabled = interactive && !isBusy,
                                onCheckedChange = null,
                                colors = CheckboxDefaults.colors(
                                    checkedColor = colors.primary,
                                    uncheckedColor = colors.outlineSubtle,
                                    checkmarkColor = colors.onPrimary,
                                ),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = cap.constantName,
                                    style = PhaseRootMonoStyle,
                                    color = colors.textPrimary,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${cap.description} (0x${cap.mask.toString(16)})",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            val canSync = !allowed || CapabilityCatalog.isEnforced(capsMask)
            AnimatedVisibility(
                visible = !canSync,
                enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(),
                exit = fadeOut(MotionSpecs.fastExitTween()) +
                    shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
            ) {
                Column {
                    Text(
                        text = "启用 Root 授权时至少需要保留 1 项 Linux Capability。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.statusDanger,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                }
            }

            val bannerKey = when {
                isBusy -> "busy"
                item.allowed && item.replayState == "unconfirmed" -> "unconfirmed"
                item.allowed -> "active"
                else -> "idle"
            }
            Crossfade(
                targetState = bannerKey,
                animationSpec = tween(
                    if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                ),
                label = "live_sync_status_banner",
            ) { statusKey ->
                when (statusKey) {
                    "busy" -> {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = colors.surface2,
                            border = BorderStroke(1.dp, colors.outlineSubtle),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = colors.primary,
                                )
                                Text(
                                    text = "正在同步策略到内核...",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.textPrimary,
                                )
                            }
                        }
                    }
                    "unconfirmed" -> {
                        Surface(
                            onClick = { if (!isBusy && canSync) onSave(true, capsMask) },
                            enabled = !isBusy && canSync,
                            modifier = Modifier
                                .fillMaxWidth()
                                .pressScale(enabled = !isBusy && canSync),
                            shape = RoundedCornerShape(14.dp),
                            color = colors.statusDegraded.copy(alpha = 0.14f),
                            border = BorderStroke(1.dp, colors.statusDegraded.copy(alpha = 0.45f)),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Sync,
                                    contentDescription = null,
                                    tint = colors.statusDegraded,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "内核未同步 · 点击立即同步",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.statusDegraded,
                                )
                            }
                        }
                    }
                    "active" -> {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = colors.statusActive.copy(alpha = 0.12f),
                            border = BorderStroke(1.dp, colors.statusActive.copy(alpha = 0.35f)),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.CheckCircle,
                                    contentDescription = null,
                                    tint = colors.statusActive,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "已实时生效 · 开关与能力修改自动同步",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = colors.statusActive,
                                )
                            }
                        }
                    }
                    else -> {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = colors.surface2,
                            border = BorderStroke(1.dp, colors.outlineSubtle),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Info,
                                    contentDescription = null,
                                    tint = colors.statusMuted,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "开启上方开关即可授予 Root 权限，无需手动保存",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary,
                                )
                            }
                        }
                    }
                }
            }

            // Only show record-cleanup when Root is already OFF but a stored deny/history record remains,
            // avoiding any conflict with the top Root switch.
            AnimatedVisibility(
                visible = item.hasPolicyRecord && !allowed,
                enter = fadeIn(MotionSpecs.standardTween(200)) + expandVertically(MotionSpecs.drawerTween(240)),
                exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
            ) {
                Column {
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = "已关闭 Root 授权，当前仍保留历史策略记录；点击下方可清除并恢复默认状态。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onRemove,
                        enabled = !isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp)
                            .pressScale(enabled = !isBusy),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                        colors = ButtonDefaults.outlinedButtonColors(
                            contentColor = colors.textPrimary,
                        ),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.DeleteOutline,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = "清除历史策略记录", maxLines = 1)
                    }
                }
            }
        }
}

@Composable
private fun PresetChip(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val bgColor by animateColorAsState(
        targetValue = if (selected) colors.primary else colors.surface2,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180, easing = MotionSpecs.EaseOut),
        label = "preset_chip_bg",
    )
    val textColor by animateColorAsState(
        targetValue = if (selected) colors.onPrimary else colors.textSecondary,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180, easing = MotionSpecs.EaseOut),
        label = "preset_chip_text",
    )
    val borderColor by animateColorAsState(
        targetValue = if (selected) colors.primary else colors.outlineSubtle,
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 180, easing = MotionSpecs.EaseOut),
        label = "preset_chip_border",
    )
    val chipScale by animateFloatAsState(
        targetValue = if (selected && !reducedMotion) 1.02f else 1f,
        animationSpec = MotionSpecs.TactileSpring,
        label = "preset_chip_scale",
    )
    Surface(
        onClick = {
            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
            onClick()
        },
        modifier = Modifier
            .graphicsLayer {
                scaleX = chipScale
                scaleY = chipScale
            }
            .pressScale(pressedScale = 0.95f),
        shape = RoundedCornerShape(999.dp),
        color = bgColor,
        border = BorderStroke(1.dp, borderColor),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            AnimatedVisibility(
                visible = selected,
                enter = fadeIn(MotionSpecs.standardTween(160)) + scaleIn(MotionSpecs.standardTween(160), initialScale = 0.72f),
                exit = fadeOut(MotionSpecs.standardTween(110)) + scaleOut(MotionSpecs.standardTween(110), targetScale = 0.72f),
            ) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = null,
                    tint = textColor,
                    modifier = Modifier.size(14.dp),
                )
            }
            Text(
                text = label,
                style = MaterialTheme.typography.labelMedium,
                color = textColor,
            )
        }
    }
}
