// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager

import android.content.Intent
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AdminPanelSettings
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.Dashboard
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.phaseroot.manager.data.model.L0Module
import com.phaseroot.manager.data.model.ThemeMode
import com.phaseroot.manager.ui.components.PhaseRootMark
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.LocalTabVisible
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.motion.rememberEffectiveReducedMotion
import com.phaseroot.manager.util.AppIconCache
import com.phaseroot.manager.util.extractIncomingModuleZipUri
import com.phaseroot.manager.ui.screens.home.HomeScreen
import com.phaseroot.manager.ui.screens.home.HomeViewModel
import com.phaseroot.manager.ui.screens.modules.ModuleWebUiOverlay
import com.phaseroot.manager.ui.screens.modules.ModulesScreen
import com.phaseroot.manager.ui.screens.modules.ModulesViewModel
import com.phaseroot.manager.ui.screens.settings.SettingsScreen
import com.phaseroot.manager.ui.screens.settings.SettingsViewModel
import com.phaseroot.manager.ui.screens.superuser.SuperuserScreen
import com.phaseroot.manager.ui.screens.superuser.SuperuserViewModel
import com.phaseroot.manager.ui.theme.PhaseRootTheme
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens

enum class PhaseRootTab(
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
) {
    HOME("总览", Icons.Rounded.Dashboard, Icons.Outlined.Dashboard),
    SUPERUSER("授权", Icons.Rounded.AdminPanelSettings, Icons.Outlined.AdminPanelSettings),
    MODULES("模块", Icons.Rounded.Extension, Icons.Outlined.Extension),
    SETTINGS("设置", Icons.Rounded.Settings, Icons.Outlined.Settings),
}

class MainActivity : ComponentActivity() {
    private var incomingZipSeq = 0L
    private val incomingZipRequest = mutableStateOf<Pair<Long, Uri>?>(null)

    private fun handleIncomingIntent(intent: Intent?) {
        val uri = extractIncomingModuleZipUri(intent) ?: return
        incomingZipRequest.value = (++incomingZipSeq) to uri
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            handleIncomingIntent(intent)
        }

        val container = (application as PhaseRootApp).container

        setContent {
            val prefs by container.repository.appPreferences.collectAsStateWithLifecycle()
            val effectiveReducedMotion = rememberEffectiveReducedMotion(prefs.reducedMotion)
            val isDark = when (prefs.themeMode) {
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
            }

            DisposableEffect(isDark) {
                enableEdgeToEdge(
                    statusBarStyle = if (isDark) {
                        SystemBarStyle.dark(AndroidColor.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
                    },
                    navigationBarStyle = if (isDark) {
                        SystemBarStyle.dark(AndroidColor.TRANSPARENT)
                    } else {
                        SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
                    },
                )
                onDispose {}
            }

            CompositionLocalProvider(LocalReducedMotion provides effectiveReducedMotion) {
                PhaseRootTheme(themeMode = prefs.themeMode) {
                    PhaseRootRootShell(
                        container = container,
                        incomingZipRequest = incomingZipRequest.value,
                        onConsumeIncomingZip = { incomingZipRequest.value = null },
                    )
                }
            }
        }
    }
}

@Composable
private fun PhaseRootRootShell(
    container: AppContainer,
    incomingZipRequest: Pair<Long, Uri>? = null,
    onConsumeIncomingZip: () -> Unit = {},
) {
    val factory = remember(container) {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = when (modelClass) {
                HomeViewModel::class.java -> HomeViewModel(
                    container.repository,
                    container.bootPatchEngine,
                    container.appContext,
                    appUpdateManager = container.appUpdateManager,
                ) as T
                SuperuserViewModel::class.java -> SuperuserViewModel(
                    container.repository,
                    container.packageLoader,
                    container.appIconCache,
                ) as T
                ModulesViewModel::class.java -> ModulesViewModel(container.repository, container.appContext) as T
                SettingsViewModel::class.java -> SettingsViewModel(
                    container.repository,
                    appUpdateManager = container.appUpdateManager,
                    bootPatchEngine = container.bootPatchEngine,
                    appContext = container.appContext,
                ) as T
                else -> error("Unknown ViewModel class: ${modelClass.name}")
            }
        }
    }

    val homeVm: HomeViewModel = viewModel(factory = factory)
    val superuserVm: SuperuserViewModel = viewModel(factory = factory)
    val modulesVm: ModulesViewModel = viewModel(factory = factory)
    val settingsVm: SettingsViewModel = viewModel(factory = factory)

    var selectedTabIndex by rememberSaveable { mutableIntStateOf(0) }
    var activeWebUiModule by remember { mutableStateOf<L0Module?>(null) }

    LaunchedEffect(incomingZipRequest) {
        val req = incomingZipRequest ?: return@LaunchedEffect
        activeWebUiModule = null
        selectedTabIndex = PhaseRootTab.MODULES.ordinal
        modulesVm.previewZip(req.second)
        onConsumeIncomingZip()
    }
    val selectedTab = PhaseRootTab.entries[selectedTabIndex]
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val density = LocalDensity.current
    val slideOffsetPx = with(density) { MotionSpecs.TabSlideOffset.roundToPx() }
    val bottomFadeBrush = remember(colors.surface0) {
        Brush.verticalGradient(
            colors = listOf(
                Color.Transparent,
                colors.surface0.copy(alpha = 0.55f),
            )
        )
    }

    BoxWithConstraints(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.surface0),
    ) {
        val useRail = maxWidth >= 600.dp

        if (useRail) {
            Row(modifier = Modifier.fillMaxSize()) {
                PhaseRootNavigationRail(
                    selectedTab = selectedTab,
                    homeVm = homeVm,
                    onSelect = { selectedTabIndex = it.ordinal },
                )
                VerticalDivider(color = colors.divider, thickness = 0.5.dp)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .statusBarsPadding()
                        .navigationBarsPadding(),
                ) {
                    AnimatedTabContent(
                        selectedTab = selectedTab,
                        reducedMotion = reducedMotion,
                        slideOffsetPx = slideOffsetPx,
                        isExpandedWidth = true,
                        iconCache = container.appIconCache,
                        homeVm = homeVm,
                        superuserVm = superuserVm,
                        modulesVm = modulesVm,
                        settingsVm = settingsVm,
                        onSelectTab = { selectedTabIndex = it.ordinal },
                        onOpenWebUi = { activeWebUiModule = it },
                    )
                }
            }
        } else {
            Box(modifier = Modifier.fillMaxSize()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .statusBarsPadding(),
                ) {
                    AnimatedTabContent(
                        selectedTab = selectedTab,
                        reducedMotion = reducedMotion,
                        slideOffsetPx = slideOffsetPx,
                        isExpandedWidth = false,
                        iconCache = container.appIconCache,
                        homeVm = homeVm,
                        superuserVm = superuserVm,
                        modulesVm = modulesVm,
                        settingsVm = settingsVm,
                        onSelectTab = { selectedTabIndex = it.ordinal },
                        onOpenWebUi = { activeWebUiModule = it },
                    )
                }

                // Subtle bottom edge fade only below the floating dock; content remains visible under the capsule.
                Box(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .fillMaxWidth()
                        .height(20.dp)
                        .background(bottomFadeBrush),
                )

                FloatingCapsuleDock(
                    selectedTab = selectedTab,
                    onSelect = { selectedTabIndex = it.ordinal },
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .navigationBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                )
            }
        }

        activeWebUiModule?.let { mod ->
            ModuleWebUiOverlay(
                module = mod,
                onStageWebroot = { dest -> modulesVm.stageModuleWebroot(mod.id, dest) },
                onExecShell = { cmd -> modulesVm.execModuleShell(mod.id, cmd) },
                onDismiss = { activeWebUiModule = null },
            )
        }
    }
}

@Composable
private fun AnimatedTabContent(
    selectedTab: PhaseRootTab,
    reducedMotion: Boolean,
    slideOffsetPx: Int,
    isExpandedWidth: Boolean,
    iconCache: AppIconCache,
    homeVm: HomeViewModel,
    superuserVm: SuperuserViewModel,
    modulesVm: ModulesViewModel,
    settingsVm: SettingsViewModel,
    onSelectTab: (PhaseRootTab) -> Unit,
    onOpenWebUi: (L0Module) -> Unit,
) {
    var visitedTabs by remember { mutableStateOf(setOf(selectedTab)) }
    var currentTab by remember { mutableStateOf(selectedTab) }
    var previousTab by remember { mutableStateOf<PhaseRootTab?>(null) }
    var transitionDirection by remember { mutableIntStateOf(1) }
    val transitionProgress = remember { Animatable(1f) }

    LaunchedEffect(selectedTab, reducedMotion) {
        if (selectedTab !in visitedTabs) {
            visitedTabs = visitedTabs + selectedTab
        }
        if (selectedTab != currentTab) {
            val oldTab = currentTab
            transitionDirection = if (selectedTab.ordinal >= oldTab.ordinal) 1 else -1
            previousTab = oldTab
            currentTab = selectedTab
            if (reducedMotion) {
                transitionProgress.snapTo(0f)
                transitionProgress.animateTo(1f, tween(MotionSpecs.REDUCED_FADE_MS))
            } else {
                transitionProgress.snapTo(0f)
                transitionProgress.animateTo(
                    targetValue = 1f,
                    animationSpec = MotionSpecs.standardTween(MotionSpecs.TAB_SLIDE_IN_MS),
                )
            }
            previousTab = null
        }
    }

    val renderedTabs = remember(visitedTabs) {
        PhaseRootTab.entries.filter { it in visitedTabs }
    }

    Layout(
        modifier = Modifier.fillMaxSize(),
        content = {
            renderedTabs.forEach { tab ->
                val isCurrent = tab == currentTab
                val isOutgoing = tab == previousTab
                val isVisible = isCurrent || isOutgoing
                val layerModifier = Modifier
                    .fillMaxSize()
                    .graphicsLayer {
                        val p = transitionProgress.value
                        when {
                            isCurrent && previousTab == null -> {
                                alpha = 1f
                                translationX = 0f
                                scaleX = 1f
                                scaleY = 1f
                            }
                            isCurrent -> {
                                alpha = p.coerceIn(0f, 1f)
                                if (!reducedMotion) {
                                    translationX = (1f - p) * transitionDirection * slideOffsetPx
                                    val s = 0.99f + 0.01f * p
                                    scaleX = s
                                    scaleY = s
                                }
                            }
                            isOutgoing -> {
                                alpha = (1f - p * 1.15f).coerceIn(0f, 1f)
                                if (!reducedMotion) {
                                    translationX = -p * transitionDirection * (slideOffsetPx * 0.45f)
                                    val s = 1f - 0.01f * p
                                    scaleX = s
                                    scaleY = s
                                }
                            }
                            else -> {
                                alpha = 0f
                            }
                        }
                    }
                    .let { if (isCurrent) it else it.clearAndSetSemantics {} }

                Box(modifier = layerModifier) {
                    CompositionLocalProvider(LocalTabVisible provides isVisible) {
                        when (tab) {
                            PhaseRootTab.HOME -> HomeScreen(
                                viewModel = homeVm,
                                isExpandedWidth = isExpandedWidth,
                                onNavigateToSuperuser = { onSelectTab(PhaseRootTab.SUPERUSER) },
                                onNavigateToModules = { onSelectTab(PhaseRootTab.MODULES) },
                            )
                            PhaseRootTab.SUPERUSER -> SuperuserScreen(
                                viewModel = superuserVm,
                                isExpandedWidth = isExpandedWidth,
                                iconCache = iconCache,
                            )
                            PhaseRootTab.MODULES -> ModulesScreen(
                                viewModel = modulesVm,
                                isExpandedWidth = isExpandedWidth,
                                onOpenWebUi = onOpenWebUi,
                            )
                            PhaseRootTab.SETTINGS -> SettingsScreen(
                                viewModel = settingsVm,
                                isExpandedWidth = isExpandedWidth,
                                onOpenUninstall = {
                                    onSelectTab(PhaseRootTab.HOME)
                                    homeVm.openUninstallSheet()
                                },
                                onNavigateToSuperuser = { onSelectTab(PhaseRootTab.SUPERUSER) },
                            )
                        }
                    }
                }
            }
        },
    ) { measurables, constraints ->
        val loose = constraints.copy(minWidth = 0, minHeight = 0)
        // Only measure visible tabs (current & outgoing); hidden tabs stay composed with 0 layout/draw cost.
        val outgoingIdx = renderedTabs.indexOf(previousTab)
        val currentIdx = renderedTabs.indexOf(currentTab)
        val outgoingPlaceable = if (outgoingIdx in measurables.indices) measurables[outgoingIdx].measure(loose) else null
        val currentPlaceable = if (currentIdx in measurables.indices) measurables[currentIdx].measure(loose) else null
        layout(constraints.maxWidth, constraints.maxHeight) {
            outgoingPlaceable?.place(0, 0)
            currentPlaceable?.place(0, 0)
        }
    }
}

@Composable
private fun FloatingCapsuleDock(
    selectedTab: PhaseRootTab,
    onSelect: (PhaseRootTab) -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val tabs = PhaseRootTab.entries

    val dockRimBrush = remember(colors.isDark) {
        Brush.verticalGradient(
            colors = listOf(
                Color.White.copy(alpha = if (colors.isDark) 0.16f else 0.92f),
                colors.outlineSubtle.copy(alpha = if (colors.isDark) 0.50f else 0.72f),
            ),
        )
    }
    val dockSurface = if (colors.isDark) Color(0xE818181E) else Color(0xEEFFFFFF)
    val dockShadow = if (colors.isDark) Color.Black.copy(alpha = 0.58f) else Color.Black.copy(alpha = 0.20f)

    Surface(
        modifier = modifier
            .widthIn(max = 368.dp)
            .fillMaxWidth()
            .height(60.dp)
            .graphicsLayer {
                this.shadowElevation = 20.dp.toPx()
                this.shape = RoundedCornerShape(30.dp)
                this.clip = false
                this.ambientShadowColor = dockShadow
                this.spotShadowColor = dockShadow
            },
        shape = RoundedCornerShape(30.dp),
        color = dockSurface,
        border = BorderStroke(1.dp, dockRimBrush),
        tonalElevation = 0.dp,
        shadowElevation = 0.dp,
    ) {
        Box(modifier = Modifier.fillMaxSize()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(1.dp)
                    .padding(horizontal = 24.dp)
                    .background(dockRimBrush)
                    .align(Alignment.TopCenter),
            )
            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(4.dp),
            ) {
                val itemWidth = maxWidth / tabs.size
                val itemWidthPx = with(LocalDensity.current) { itemWidth.toPx() }
                val targetOffsetPx = itemWidthPx * selectedTab.ordinal
                val pillOffsetPxState = animateFloatAsState(
                    targetValue = targetOffsetPx,
                    animationSpec = if (reducedMotion) {
                        tween(MotionSpecs.REDUCED_FADE_MS)
                    } else {
                        MotionSpecs.NavPillSpring
                    },
                    label = "dock_sliding_pill_px",
                )

                Box(
                    modifier = Modifier
                        .width(itemWidth)
                        .fillMaxHeight()
                        .graphicsLayer {
                            val currentPx = pillOffsetPxState.value
                            translationX = currentPx
                            if (!reducedMotion && itemWidthPx > 1f) {
                                val dist = (kotlin.math.abs(targetOffsetPx - currentPx) / itemWidthPx).coerceIn(0f, 1.5f)
                                val stretch = 1f + dist * 0.05f
                                val squash = 1f - dist * 0.04f
                                scaleX = stretch
                                scaleY = squash
                            }
                        }
                        .clip(RoundedCornerShape(26.dp))
                        .background(colors.primary),
                )

                Row(modifier = Modifier.fillMaxSize()) {
                    tabs.forEach { tab ->
                        val selected = tab == selectedTab
                        val contentColor by animateColorAsState(
                            targetValue = if (selected) colors.onPrimary else colors.textSecondary,
                            animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                            label = "dock_content_color",
                        )
                        val iconScaleState = animateFloatAsState(
                            targetValue = if (selected && !reducedMotion) 1.08f else 1f,
                            animationSpec = MotionSpecs.TactileSpring,
                            label = "dock_icon_scale",
                        )
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .pressScale(pressedScale = 0.94f)
                                .clip(RoundedCornerShape(25.dp))
                                .clickable(
                                    role = Role.Tab,
                                    interactionSource = remember { MutableInteractionSource() },
                                    indication = null,
                                ) {
                                    if (!selected) {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        onSelect(tab)
                                    }
                                },
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.Center,
                        ) {
                            Icon(
                                imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                contentDescription = tab.label,
                                tint = contentColor,
                                modifier = Modifier
                                    .size(19.dp)
                                    .graphicsLayer {
                                        val s = iconScaleState.value
                                        scaleX = s
                                        scaleY = s
                                    },
                            )
                            Spacer(modifier = Modifier.height(1.dp))
                            Text(
                                text = tab.label,
                                style = MaterialTheme.typography.labelSmall,
                                color = contentColor,
                                maxLines = 1,
                                softWrap = false,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PhaseRootNavigationRail(
    selectedTab: PhaseRootTab,
    homeVm: HomeViewModel,
    onSelect: (PhaseRootTab) -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val haptic = LocalHapticFeedback.current
    val tabs = PhaseRootTab.entries
    val itemHeight = 62.dp
    val itemGap = 8.dp

    Column(
        modifier = Modifier
            .width(92.dp)
            .fillMaxHeight()
            .background(colors.surface1)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(vertical = 18.dp, horizontal = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.surface2,
            border = null,
        ) {
            Box(
                modifier = Modifier.size(42.dp),
                contentAlignment = Alignment.Center,
            ) {
                PhaseRootMark(size = 24.dp, tint = colors.textPrimary)
            }
        }
        Spacer(modifier = Modifier.height(22.dp))

        Box(modifier = Modifier.fillMaxWidth()) {
            val stepPx = with(LocalDensity.current) { (itemHeight + itemGap).toPx() }
            val targetOffsetY = stepPx * selectedTab.ordinal
            val pillOffsetYState = animateFloatAsState(
                targetValue = targetOffsetY,
                animationSpec = if (reducedMotion) {
                    tween(MotionSpecs.REDUCED_FADE_MS)
                } else {
                    MotionSpecs.NavPillSpring
                },
                label = "rail_sliding_pill_px",
            )

            Box(
                modifier = Modifier
                    .graphicsLayer {
                        val currentY = pillOffsetYState.value
                        translationY = currentY
                        if (!reducedMotion && stepPx > 1f) {
                            val dist = (kotlin.math.abs(targetOffsetY - currentY) / stepPx).coerceIn(0f, 1.5f)
                            scaleY = 1f + dist * 0.11f
                            scaleX = 1f - dist * 0.07f
                        }
                    }
                    .fillMaxWidth()
                    .height(itemHeight)
                    .clip(RoundedCornerShape(18.dp))
                    .background(colors.primary),
            )

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(itemGap),
            ) {
                tabs.forEach { tab ->
                    val selected = tab == selectedTab
                    val contentColor by animateColorAsState(
                        targetValue = if (selected) colors.onPrimary else colors.textSecondary,
                        animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 140),
                        label = "rail_content_color",
                    )
                    val iconScaleState = animateFloatAsState(
                        targetValue = if (selected && !reducedMotion) 1.08f else 1f,
                        animationSpec = MotionSpecs.TactileSpring,
                        label = "rail_icon_scale",
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(itemHeight)
                            .pressScale(pressedScale = 0.94f)
                            .clip(RoundedCornerShape(18.dp))
                            .clickable(
                                role = Role.Tab,
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null,
                            ) {
                                if (!selected) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelect(tab)
                                }
                            },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Icon(
                            imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                            contentDescription = tab.label,
                            tint = contentColor,
                            modifier = Modifier
                                .size(22.dp)
                                .graphicsLayer {
                                    val s = iconScaleState.value
                                    scaleX = s
                                    scaleY = s
                                },
                        )
                        Spacer(modifier = Modifier.height(3.dp))
                        Text(
                            text = tab.label,
                            style = MaterialTheme.typography.labelSmall,
                            color = contentColor,
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.weight(1f))

        RailKernelStatusBadge(homeVm = homeVm)
    }
}

@Composable
private fun RailKernelStatusBadge(homeVm: HomeViewModel) {
    val colors = PhaseRootThemeTokens.colors
    val homeState by homeVm.uiState.collectAsStateWithLifecycle()
    val kernelActive = homeState.status?.kernelActive == true
    val isError = homeState.errorCode == "EACCES" || homeState.errorCode == "EPERM"
    val statusColor = when {
        kernelActive -> colors.statusActive
        isError -> colors.statusDanger
        else -> colors.statusDegraded
    }
    val statusLabel = when {
        kernelActive -> "已激活"
        isError -> "鉴权"
        else -> "离线"
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = statusColor.copy(alpha = 0.14f),
        border = null,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(vertical = 8.dp, horizontal = 4.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(statusColor),
            )
            Text(
                text = statusLabel,
                style = MaterialTheme.typography.labelSmall,
                color = statusColor,
                maxLines = 1,
            )
        }
    }
}
