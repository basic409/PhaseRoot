// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.superuser

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyItemScope
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Android
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phaseroot.manager.PhaseRootApp
import com.phaseroot.manager.ui.components.AntCard
import com.phaseroot.manager.ui.components.AntDivider
import com.phaseroot.manager.ui.components.PhaseRootPullToRefreshBox
import com.phaseroot.manager.ui.components.PhaseRootSearchBar
import com.phaseroot.manager.ui.components.PhaseRootSegmentedControl
import com.phaseroot.manager.ui.components.PhaseRootSnackbarHost
import com.phaseroot.manager.ui.components.PhaseRootSwitch
import com.phaseroot.manager.ui.components.ShimmerCard
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.horizontalShake
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.LocalTabVisible
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.AppIconCache
import kotlinx.coroutines.delay

private val RowShapeSingle = RoundedCornerShape(18.dp)
private val RowShapeTop = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp)
private val RowShapeBottom = RoundedCornerShape(bottomStart = 18.dp, bottomEnd = 18.dp)
private val RowShapeMiddle = RoundedCornerShape(0.dp)
private val AccentPillShape = RoundedCornerShape(999.dp)
private val BadgeShape = RoundedCornerShape(999.dp)
private val IconBadgeShape = RoundedCornerShape(12.dp)
private val SyncBtnShape = RoundedCornerShape(999.dp)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SuperuserScreen(
    viewModel: SuperuserViewModel,
    isExpandedWidth: Boolean = false,
    iconCache: AppIconCache? = null,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val resolvedIconCache = remember(iconCache, context) {
        iconCache ?: (context.applicationContext as? PhaseRootApp)?.container?.appIconCache
            ?: AppIconCache(context.applicationContext)
    }

    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val tabVisible = LocalTabVisible.current
    val snackbarHostState = remember { SnackbarHostState() }
    val listState = rememberLazyListState()
    val lifecycleOwner = LocalLifecycleOwner.current
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    LaunchedEffect(listState.isScrollInProgress) {
        if (listState.isScrollInProgress) {
            focusManager.clearFocus()
            keyboardController?.hide()
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                viewModel.refreshSilently()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    LaunchedEffect(tabVisible) {
        if (tabVisible) {
            viewModel.refreshSilently()
        }
    }

    var entranceSettled by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(state.isLoading) {
        if (!state.isLoading && !entranceSettled) {
            delay(420L)
            entranceSettled = true
        }
    }

    // Smoothly glide viewport to top whenever an app is newly granted root
    LaunchedEffect(state.scrollToTopEvent) {
        if (state.scrollToTopEvent > 0) {
            if (!reducedMotion) delay(45L)
            if (reducedMotion) {
                listState.scrollToItem(0)
            } else {
                if (listState.firstVisibleItemIndex > 12) {
                    listState.scrollToItem(12)
                }
                listState.animateScrollToItem(0)
            }
        }
    }

    var prevFilter by remember { mutableStateOf(state.selectedFilter) }
    LaunchedEffect(state.selectedFilter) {
        if (prevFilter != state.selectedFilter) {
            prevFilter = state.selectedFilter
            if (reducedMotion) {
                listState.scrollToItem(0)
            } else {
                if (listState.firstVisibleItemIndex > 10) {
                    listState.scrollToItem(10)
                }
                listState.animateScrollToItem(0)
            }
        }
    }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearSnackbar()
    }

    val haptic = LocalHapticFeedback.current
    val itemAnimModifier: LazyItemScope.() -> Modifier = {
        if (reducedMotion) {
            Modifier
        } else {
            Modifier.animateItem(
                fadeInSpec = MotionSpecs.ListItemFadeIn,
                placementSpec = MotionSpecs.ListReorderSpring,
                fadeOutSpec = MotionSpecs.ListItemFadeOut,
            )
        }
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        containerColor = colors.surface0,
        snackbarHost = {
            PhaseRootSnackbarHost(
                hostState = snackbarHostState,
                isExpandedWidth = isExpandedWidth,
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        horizontal = if (isExpandedWidth) 20.dp else 16.dp,
                        vertical = if (isExpandedWidth) 14.dp else 12.dp,
                    ),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "应用授权",
                    style = MaterialTheme.typography.headlineSmall,
                    color = colors.textPrimary,
                )
                val syncEnabled = !state.isLoading && !state.isSyncing
                val syncSpinState = if (state.isSyncing && !reducedMotion) {
                    rememberInfiniteTransition(label = "sync_icon_spin").animateFloat(
                        initialValue = 0f,
                        targetValue = 360f,
                        animationSpec = infiniteRepeatable(
                            animation = tween(durationMillis = 760, easing = LinearEasing),
                            repeatMode = RepeatMode.Restart,
                        ),
                        label = "sync_spin_deg",
                    )
                } else {
                    null
                }
                Surface(
                    onClick = {
                        if (syncEnabled) {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            viewModel.syncPolicies()
                        }
                    },
                    enabled = syncEnabled,
                    shape = SyncBtnShape,
                    color = colors.surface1,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier
                        .height(38.dp)
                        .pressScale(enabled = syncEnabled),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Sync,
                            contentDescription = "同步策略",
                            tint = colors.textPrimary,
                            modifier = Modifier
                                .size(16.dp)
                                .graphicsLayer {
                                    rotationZ = syncSpinState?.value ?: 0f
                                },
                        )
                        Text(
                            text = if (state.isSyncing) "同步中" else "同步",
                            style = MaterialTheme.typography.labelMedium,
                            color = colors.textPrimary,
                        )
                    }
                }
            }

            PhaseRootSearchBar(
                value = state.searchQuery,
                onValueChange = viewModel::updateSearch,
                placeholder = "搜索应用名、包名或 UID",
                modifier = Modifier.padding(horizontal = 16.dp),
            )

            Spacer(modifier = Modifier.height(10.dp))

            PhaseRootSegmentedControl(
                options = listOf(
                    "用户 ${state.userCount}",
                    "已授权 ${state.allowedCount}",
                    "系统 ${state.systemCount}",
                ),
                selectedIndex = state.selectedFilter.ordinal,
                onSelect = { viewModel.selectFilter(AppFilter.entries[it]) },
                modifier = Modifier.padding(horizontal = 16.dp),
            )

            Spacer(modifier = Modifier.height(12.dp))

            val contentPhase = when {
                state.isLoading && state.items.isEmpty() -> "loading"
                state.errorMessage != null -> "error"
                state.filteredItems.isEmpty() -> "empty"
                else -> "list"
            }
            AnimatedContent(
                targetState = contentPhase,
                transitionSpec = {
                    if (reducedMotion) {
                        fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                            fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                    } else {
                        (fadeIn(MotionSpecs.standardTween(200)) +
                            scaleIn(MotionSpecs.standardTween(200), initialScale = 0.985f)) togetherWith
                            fadeOut(MotionSpecs.standardTween(130))
                    }
                },
                label = "superuser_content_phase",
            ) { phase ->
                when (phase) {
                    "loading" -> {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(horizontal = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            repeat(5) {
                                ShimmerCard(showAvatar = true, lineCount = 2)
                            }
                        }
                    }
                    "error" -> {
                        SuperuserMessageCard(
                            title = "未能加载授权列表",
                            description = state.errorMessage ?: "",
                            ctaLabel = "重试",
                            onCtaClick = viewModel::refresh,
                        )
                    }
                    "empty" -> {
                        val other = if (state.searchQuery.isBlank()) null else
                            listOf(AppFilter.SYSTEM, AppFilter.USER).firstOrNull {
                                it != state.selectedFilter && state.matchingItems(it).isNotEmpty()
                            }
                        SuperuserMessageCard(
                            title = "未找到匹配的应用",
                            description = other?.let { "在「${it.label}」分类下有匹配结果。" }
                                ?: "当前仅筛选「${state.selectedFilter.label}」分类。",
                            ctaLabel = other?.let { "切换至${it.label}" } ?: "返回用户应用",
                            onCtaClick = {
                                if (other == null) viewModel.updateSearch("")
                                viewModel.selectFilter(other ?: AppFilter.USER)
                            },
                        )
                    }
                    else -> {
                        val filtered = state.filteredItems
                        val bottomSpace = if (isExpandedWidth) 28.dp else 108.dp
                        if (isExpandedWidth) {
                            Row(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(horizontal = 16.dp),
                                horizontalArrangement = Arrangement.spacedBy(16.dp),
                            ) {
                                PhaseRootPullToRefreshBox(
                                    isRefreshing = state.isRefreshing,
                                    onRefresh = viewModel::refresh,
                                    modifier = Modifier
                                        .weight(1.05f)
                                        .fillMaxHeight(),
                                ) {
                                    LazyColumn(
                                        state = listState,
                                        modifier = Modifier.fillMaxSize(),
                                        contentPadding = PaddingValues(top = 2.dp, bottom = bottomSpace),
                                    ) {
                                        itemsIndexed(
                                            items = filtered,
                                            key = { _, item -> item.key },
                                            contentType = { _, _ -> "superuser_row" },
                                        ) { index, item ->
                                            val isFirst = index == 0
                                            val isLast = index == filtered.lastIndex
                                            val rowShape = when {
                                                isFirst && isLast -> RowShapeSingle
                                                isFirst -> RowShapeTop
                                                isLast -> RowShapeBottom
                                                else -> RowShapeMiddle
                                            }
                                            val promotedSeq = if (state.recentlyPromotedKey == item.key) {
                                                state.recentlyPromotedSeq
                                            } else {
                                                0
                                            }
                                            StaggeredEntrance(
                                                index = index,
                                                animate = !entranceSettled,
                                                modifier = itemAnimModifier(),
                                            ) {
                                                val onRowToggle = remember(item.key, item) { { allowed: Boolean -> viewModel.toggleAllowed(item, allowed) } }
                                                val onRowClick = remember(item.key, item) { { viewModel.openCapConfig(item) } }
                                                SuperuserGroupedRow(
                                                    item = item,
                                                    iconCache = resolvedIconCache,
                                                    shape = rowShape,
                                                    showBottomDivider = !isLast,
                                                    isSelected = state.selectedForSheet?.key == item.key,
                                                    showSveBadge = item.emulatedView && state.sveGlobalEnabled && !item.allowed,
                                                    promotedSeq = promotedSeq,
                                                    onToggle = onRowToggle,
                                                    onClick = onRowClick,
                                                )
                                            }
                                        }
                                    }
                                }

                                AntCard(
                                    modifier = Modifier
                                        .weight(0.95f)
                                        .fillMaxHeight()
                                        .padding(bottom = 20.dp),
                                    shape = RoundedCornerShape(18.dp),
                                ) {
                                    AnimatedContent(
                                        targetState = state.selectedForSheet,
                                        contentKey = { it?.key },
                                        transitionSpec = {
                                            if (reducedMotion) {
                                                fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                                                    fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                                            } else {
                                                (fadeIn(MotionSpecs.standardTween(220)) +
                                                    scaleIn(MotionSpecs.standardTween(220), initialScale = 0.985f)) togetherWith
                                                    fadeOut(MotionSpecs.fastExitTween(160)) using SizeTransform(clip = false)
                                            }
                                        },
                                        label = "tablet_cap_inspector",
                                    ) { selected ->
                                        if (selected != null) {
                                            CapConfigContent(
                                                item = selected,
                                                isBusy = state.isSheetBusy || selected.key in state.busyKeys,
                                                isCompact = false,
                                                sveGlobalEnabled = state.sveGlobalEnabled,
                                                sveMessage = state.sveSheetMessage,
                                                sheetFeedback = state.sheetFeedback,
                                                sheetFeedbackIsError = state.sheetFeedbackIsError,
                                                onToggleSve = { enabled -> viewModel.toggleSveForSelected(selected, enabled) },
                                                onEnableGlobalAndAppSve = { viewModel.enableGlobalAndAppSve(selected) },
                                                onToggleAllowed = { allowed -> viewModel.toggleAllowed(selected, allowed) },
                                                onCapsChanged = { mask -> viewModel.updateCapabilitiesImmediate(selected, mask) },
                                                onSave = { allowed, mask -> viewModel.saveCapabilities(selected, allowed, mask) },
                                                onRemove = { viewModel.removePolicy(selected) },
                                                modifier = Modifier.fillMaxSize().padding(20.dp),
                                            )
                                        } else {
                                            Box(
                                                modifier = Modifier
                                                    .fillMaxSize()
                                                    .padding(24.dp),
                                                contentAlignment = Alignment.Center,
                                            ) {
                                                Column(
                                                    horizontalAlignment = Alignment.CenterHorizontally,
                                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                                ) {
                                                    Icon(
                                                        imageVector = Icons.Rounded.Shield,
                                                        contentDescription = null,
                                                        tint = colors.statusMuted,
                                                        modifier = Modifier.size(32.dp),
                                                    )
                                                    Text(
                                                        text = "在左侧选择应用以配置权限",
                                                        style = MaterialTheme.typography.titleSmall,
                                                        color = colors.textPrimary,
                                                    )
                                                    Text(
                                                        text = "可在此管理 Root 授权、为未授权应用开启 SVE，或查看 Linux Capabilities 配置。",
                                                        style = MaterialTheme.typography.bodySmall,
                                                        color = colors.textSecondary,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            PhaseRootPullToRefreshBox(
                                isRefreshing = state.isRefreshing,
                                onRefresh = viewModel::refresh,
                                modifier = Modifier.fillMaxSize(),
                            ) {
                                LazyColumn(
                                    state = listState,
                                    modifier = Modifier.fillMaxSize(),
                                    contentPadding = PaddingValues(
                                        start = 16.dp,
                                        end = 16.dp,
                                        top = 2.dp,
                                        bottom = bottomSpace,
                                    ),
                                ) {
                                    itemsIndexed(
                                        items = filtered,
                                        key = { _, item -> item.key },
                                        contentType = { _, _ -> "superuser_row" },
                                    ) { index, item ->
                                        val isFirst = index == 0
                                        val isLast = index == filtered.lastIndex
                                        val rowShape = when {
                                            isFirst && isLast -> RowShapeSingle
                                            isFirst -> RowShapeTop
                                            isLast -> RowShapeBottom
                                            else -> RowShapeMiddle
                                        }
                                        val promotedSeq = if (state.recentlyPromotedKey == item.key) {
                                            state.recentlyPromotedSeq
                                        } else {
                                            0
                                        }
                                        StaggeredEntrance(
                                            index = index,
                                            animate = !entranceSettled,
                                            modifier = itemAnimModifier(),
                                        ) {
                                            val onRowToggle = remember(item.key, item) { { allowed: Boolean -> viewModel.toggleAllowed(item, allowed) } }
                                            val onRowClick = remember(item.key, item) { { viewModel.openCapConfig(item) } }
                                            SuperuserGroupedRow(
                                                item = item,
                                                iconCache = resolvedIconCache,
                                                shape = rowShape,
                                                showBottomDivider = !isLast,
                                                showSveBadge = item.emulatedView && state.sveGlobalEnabled && !item.allowed,
                                                promotedSeq = promotedSeq,
                                                onToggle = onRowToggle,
                                                onClick = onRowClick,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (!isExpandedWidth) {
        state.selectedForSheet?.let { selected ->
            CapConfigSheet(
                item = selected,
                isBusy = state.isSheetBusy || selected.key in state.busyKeys,
                isCompact = true,
                sveGlobalEnabled = state.sveGlobalEnabled,
                sveMessage = state.sveSheetMessage,
                sheetFeedback = state.sheetFeedback,
                sheetFeedbackIsError = state.sheetFeedbackIsError,
                onToggleSve = { enabled -> viewModel.toggleSveForSelected(selected, enabled) },
                onEnableGlobalAndAppSve = { viewModel.enableGlobalAndAppSve(selected) },
                onToggleAllowed = { allowed -> viewModel.toggleAllowed(selected, allowed) },
                onCapsChanged = { mask -> viewModel.updateCapabilitiesImmediate(selected, mask) },
                onSave = { allowed, mask -> viewModel.saveCapabilities(selected, allowed, mask) },
                onRemove = { viewModel.removePolicy(selected) },
                onDismiss = viewModel::dismissCapConfig,
            )
        }
    }
}

/**
 * Clean grouped hairline row with GPU-only accent pill, arrival glow on grant-to-top, and zero-recomp icons.
 */
@Composable
private fun SuperuserGroupedRow(
    item: SuperuserAppItem,
    iconCache: AppIconCache,
    shape: RoundedCornerShape,
    showBottomDivider: Boolean,
    isSelected: Boolean = false,
    showSveBadge: Boolean = false,
    promotedSeq: Int = 0,
    onToggle: (Boolean) -> Unit,
    onClick: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current

    val accentProgressState = animateFloatAsState(
        targetValue = if (item.allowed || isSelected) 1f else 0f,
        animationSpec = tween(
            if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.ACCENT_BAR_MS,
            easing = MotionSpecs.EaseOut,
        ),
        label = "accent_pill_scale",
    )

    val promoteGlow = remember { Animatable(0f) }
    LaunchedEffect(promotedSeq) {
        if (promotedSeq > 0 && !reducedMotion) {
            promoteGlow.snapTo(0f)
            promoteGlow.animateTo(1f, tween(180, easing = MotionSpecs.EaseOut))
            promoteGlow.animateTo(0f, tween(MotionSpecs.PROMOTE_GLOW_MS - 180, easing = MotionSpecs.EaseOut))
        } else {
            promoteGlow.snapTo(0f)
        }
    }

    val activeTint = colors.statusActive
    val interactionSource = remember { MutableInteractionSource() }
    val isPressed by interactionSource.collectIsPressedAsState()
    val rowBg by animateColorAsState(
        targetValue = when {
            isPressed -> colors.surface2
            isSelected -> colors.surface2
            else -> colors.surface1
        },
        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
        label = "superuser_row_bg",
    )

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalShake(item.shakeCount)
            .clip(shape)
            .background(rowBg)
            .drawBehind {
                val glow = promoteGlow.value
                if (glow > 0.002f) {
                    drawRect(
                        brush = Brush.horizontalGradient(
                            colors = listOf(
                                activeTint.copy(alpha = 0.22f * glow),
                                activeTint.copy(alpha = 0.08f * glow),
                                Color.Transparent,
                            ),
                        ),
                    )
                }
            }
            .clickable(
                interactionSource = interactionSource,
                indication = null,
                onClick = onClick,
            ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(start = 10.dp, end = 12.dp, top = 11.dp, bottom = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Subtle rounded vertical emerald status pill on left (pure graphicsLayer, 0 layout passes)
            Box(
                modifier = Modifier
                    .width(3.dp)
                    .height(28.dp)
                    .graphicsLayer {
                        val p = accentProgressState.value
                        scaleY = p
                        alpha = p
                        transformOrigin = TransformOrigin.Center
                    }
                    .clip(AccentPillShape)
                    .background(colors.statusActive),
            )
            Spacer(modifier = Modifier.width(10.dp))
            AppIconBadge(packageName = item.packageName, iconCache = iconCache)
            Spacer(modifier = Modifier.width(12.dp))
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
                    text = item.packageName,
                    style = PhaseRootMonoStyle,
                    color = colors.textSecondary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(modifier = Modifier.height(2.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "UID ${item.uid}",
                        style = MaterialTheme.typography.labelSmall,
                        color = colors.statusMuted,
                    )
                    AnimatedVisibility(
                        visible = showSveBadge,
                        enter = fadeIn(MotionSpecs.standardTween(150)) + scaleIn(MotionSpecs.standardTween(150), initialScale = 0.92f),
                        exit = fadeOut(MotionSpecs.standardTween(100)) + scaleOut(MotionSpecs.standardTween(100), targetScale = 0.92f),
                    ) {
                        Surface(
                            shape = BadgeShape,
                            color = colors.surface2,
                        ) {
                            Text(
                                text = "SVE",
                                style = MaterialTheme.typography.labelSmall,
                                color = colors.textPrimary,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                            )
                        }
                    }
                    AnimatedVisibility(
                        visible = item.allowed,
                        enter = fadeIn(MotionSpecs.standardTween(160)) + scaleIn(MotionSpecs.standardTween(160), initialScale = 0.92f),
                        exit = fadeOut(MotionSpecs.standardTween(100)) + scaleOut(MotionSpecs.standardTween(100), targetScale = 0.92f),
                    ) {
                        Text(
                            text = item.capsHex,
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.statusActive,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    val replayBadge = when (item.replayState) {
                        "unconfirmed" -> "待核对" to colors.statusDegraded
                        "pending_revoke" -> "撤销待确认" to colors.statusDegraded
                        "rejected" -> "被拒绝" to colors.statusDanger
                        "failed" -> "同步失败" to colors.statusDanger
                        else -> null
                    }
                    replayBadge?.let { (label, tint) ->
                        Surface(
                            shape = BadgeShape,
                            color = tint.copy(alpha = 0.14f),
                        ) {
                            Text(
                                text = label,
                                style = MaterialTheme.typography.labelSmall,
                                color = tint,
                                modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                            )
                        }
                    }
                }
                AnimatedVisibility(
                    visible = !item.replayReason.isNullOrBlank(),
                    enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(),
                    exit = fadeOut(MotionSpecs.standardTween(120)) + shrinkVertically(),
                ) {
                    Column {
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = item.replayReason.orEmpty(),
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.statusDegraded,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            PhaseRootSwitch(
                checked = item.allowed,
                onCheckedChange = onToggle,
                contentDescriptionText = "切换 ${item.appName} Root 授权",
            )
        }
        if (showBottomDivider) {
            AntDivider(
                modifier = Modifier.padding(start = 68.dp, end = 16.dp),
            )
        }
    }
}

@Composable
private fun AppIconBadge(
    packageName: String,
    iconCache: AppIconCache,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val iconSizePx = with(androidx.compose.ui.platform.LocalDensity.current) { 42.dp.roundToPx() }
    val cached = remember(packageName) { iconCache.getCached(packageName) }
    var bitmap by remember(packageName) { mutableStateOf<ImageBitmap?>(cached) }
    LaunchedEffect(packageName) {
        if (bitmap == null) {
            bitmap = iconCache.load(packageName, sizePx = iconSizePx)
        }
    }

    // Defer alpha read to graphicsLayer so icon fade-in causes ZERO recompositions during fast flings.
    val iconAlphaState = animateFloatAsState(
        targetValue = if (bitmap != null) 1f else 0f,
        animationSpec = tween(if (cached != null || reducedMotion) 0 else 110),
        label = "app_icon_fade",
    )

    Box(
        modifier = Modifier
            .size(42.dp)
            .clip(IconBadgeShape)
            .then(if (bitmap == null) Modifier.background(colors.surface2) else Modifier),
        contentAlignment = Alignment.Center,
    ) {
        val bmp = bitmap
        if (bmp != null) {
            Image(
                bitmap = bmp,
                contentDescription = null,
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer { alpha = iconAlphaState.value },
            )
        } else {
            Icon(
                imageVector = Icons.Rounded.Android,
                contentDescription = null,
                tint = colors.textPrimary,
                modifier = Modifier.size(22.dp),
            )
        }
    }
}

@Composable
private fun SuperuserMessageCard(
    title: String,
    description: String,
    ctaLabel: String,
    onCtaClick: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    AntCard(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp),
        shape = RowShapeSingle,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                imageVector = Icons.Rounded.Shield,
                contentDescription = null,
                tint = colors.statusMuted,
                modifier = Modifier.size(32.dp),
            )
            Spacer(modifier = Modifier.height(10.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = colors.textPrimary,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary,
            )
            Spacer(modifier = Modifier.height(16.dp))
            Button(
                onClick = onCtaClick,
                shape = SyncBtnShape,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.primary,
                    contentColor = colors.onPrimary,
                ),
                modifier = Modifier
                    .height(38.dp)
                    .pressScale(),
            ) {
                Text(text = ctaLabel)
            }
        }
    }
}
