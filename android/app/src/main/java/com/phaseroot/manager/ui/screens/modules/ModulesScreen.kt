// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.modules

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.itemsIndexed as gridItemsIndexed
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Extension
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.NorthEast
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phaseroot.manager.ui.components.AntCard
import com.phaseroot.manager.ui.components.AntDivider
import com.phaseroot.manager.ui.components.MarkdownText
import com.phaseroot.manager.ui.components.PhaseRootPullToRefreshBox
import com.phaseroot.manager.ui.components.PhaseRootSegmentedControl
import com.phaseroot.manager.ui.components.PhaseRootSnackbarHost
import com.phaseroot.manager.ui.components.PhaseRootSwitch
import com.phaseroot.manager.ui.components.ShimmerCard
import com.phaseroot.manager.ui.components.StaggeredEntrance
import com.phaseroot.manager.ui.components.TerminalSheet
import com.phaseroot.manager.ui.components.horizontalShake
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.util.ModuleUpdateChecker
import com.phaseroot.manager.util.ModuleUpdateInfo
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.LocalTabVisible
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ModulesScreen(
    viewModel: ModulesViewModel,
    isExpandedWidth: Boolean = false,
    onOpenWebUi: ((com.phaseroot.manager.data.model.L0Module) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val tabVisible = LocalTabVisible.current
    val snackbarHostState = remember { SnackbarHostState() }
    val zipPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) viewModel.previewZip(uri)
    }

    var entranceSettled by rememberSaveable { mutableStateOf(false) }
    var selectedFilter by rememberSaveable { mutableStateOf(ModuleFilter.ALL) }
    var webUiModule by remember { mutableStateOf<com.phaseroot.manager.data.model.L0Module?>(null) }
    val listState = rememberLazyListState()
    val gridState = rememberLazyGridState()
    LaunchedEffect(state.isLoading) {
        if (!state.isLoading && !entranceSettled) {
            delay(420L)
            entranceSettled = true
        }
    }
    var prevFilter by remember { mutableStateOf(selectedFilter) }
    LaunchedEffect(selectedFilter) {
        if (prevFilter != selectedFilter) {
            prevFilter = selectedFilter
            if (reducedMotion) {
                listState.scrollToItem(0)
                gridState.scrollToItem(0)
            } else {
                listState.animateScrollToItem(0)
                gridState.animateScrollToItem(0)
            }
        }
    }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.clearSnackbar()
    }

    LaunchedEffect(tabVisible, state.items.size) {
        if (tabVisible && state.items.isNotEmpty()) {
            viewModel.checkModuleUpdatesIfStale()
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
                    text = "模块",
                    style = MaterialTheme.typography.headlineSmall,
                    color = colors.textPrimary,
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (state.items.any { ModuleUpdateChecker.effectiveUpdateJson(it.module) != null }) {
                        IconButton(
                            onClick = { viewModel.checkModuleUpdates(manual = true) },
                            enabled = !state.isCheckingUpdates,
                            modifier = Modifier.size(38.dp),
                        ) {
                            if (state.isCheckingUpdates) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                    color = colors.primary,
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Rounded.Refresh,
                                    contentDescription = "检查模块更新",
                                    tint = colors.textSecondary,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }
                    }
                    Button(
                        onClick = { zipPicker.launch(arrayOf("application/zip", "application/octet-stream")) },
                        enabled = !state.isInspectingZip,
                        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                        modifier = Modifier
                            .height(38.dp)
                            .pressScale(enabled = !state.isInspectingZip),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.primary,
                            contentColor = colors.onPrimary,
                            disabledContainerColor = colors.surface2,
                            disabledContentColor = colors.statusMuted,
                        ),
                    ) {
                        Crossfade(
                            targetState = state.isInspectingZip,
                            animationSpec = tween(
                                if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                            ),
                            label = "zip_import_crossfade",
                        ) { inspecting ->
                            if (inspecting) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = colors.onPrimary,
                                )
                            } else {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Rounded.Add,
                                        contentDescription = null,
                                        modifier = Modifier.size(17.dp),
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(text = "安装模块", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }

            if (state.items.isNotEmpty()) {
                val (allCount, enabledCount, runningCount) = remember(state.items) {
                    Triple(
                        state.items.size,
                        state.items.count { it.module.enabled },
                        state.items.count { it.module.running },
                    )
                }
                PhaseRootSegmentedControl(
                    options = listOf(
                        "全部 $allCount",
                        "已启用 $enabledCount",
                        "运行中 $runningCount",
                    ),
                    selectedIndex = selectedFilter.ordinal,
                    onSelect = { selectedFilter = ModuleFilter.entries[it] },
                    modifier = Modifier.padding(horizontal = 16.dp),
                )
                Spacer(modifier = Modifier.height(12.dp))
            }

            val contentPhase = when {
                state.isLoading && state.items.isEmpty() -> "loading"
                state.errorMessage != null -> "error"
                state.items.isEmpty() -> "empty"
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
                label = "modules_content_phase",
            ) { phase ->
                when (phase) {
                    "loading" -> {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(horizontal = 16.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            repeat(3) {
                                ShimmerCard(showAvatar = false, lineCount = 3)
                            }
                        }
                    }
                    "error" -> {
                        ModulesMessageCard(
                            title = "未能加载模块列表",
                            description = state.errorMessage ?: "",
                            ctaLabel = "重试",
                            onCtaClick = viewModel::refresh,
                        )
                    }
                    "empty" -> {
                        ModulesMessageCard(
                            title = "暂未安装模块",
                            description = "点击右上角选择模块 ZIP 安装，或放入模块目录后下拉刷新。",
                            ctaLabel = "刷新",
                            onCtaClick = viewModel::refresh,
                        )
                    }
                    else -> {
                        val filteredItems = remember(state.items, selectedFilter) {
                            when (selectedFilter) {
                                ModuleFilter.ALL -> state.items
                                ModuleFilter.ENABLED -> state.items.filter { it.module.enabled }
                                ModuleFilter.RUNNING -> state.items.filter { it.module.running }
                            }
                        }
                        val bottomSpace = if (isExpandedWidth) 28.dp else 108.dp
                        PhaseRootPullToRefreshBox(
                            isRefreshing = state.isRefreshing,
                            onRefresh = viewModel::refresh,
                            modifier = Modifier.fillMaxSize(),
                        ) {
                            if (filteredItems.isEmpty()) {
                                ModulesMessageCard(
                                    title = "当前分类下暂无模块",
                                    description = "切换至「全部」可查看所有已安装模块。",
                                    ctaLabel = "查看全部",
                                    onCtaClick = { selectedFilter = ModuleFilter.ALL },
                                )
                            } else if (isExpandedWidth) {
                                LazyVerticalGrid(
                                    state = gridState,
                                    columns = GridCells.Fixed(2),
                                    modifier = Modifier.fillMaxSize(),
                                    contentPadding = PaddingValues(
                                        start = 16.dp,
                                        end = 16.dp,
                                        top = 2.dp,
                                        bottom = bottomSpace,
                                    ),
                                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(14.dp),
                                ) {
                                    gridItemsIndexed(
                                        items = filteredItems,
                                        key = { _, item -> item.module.id },
                                    ) { index, item ->
                                        StaggeredEntrance(
                                            index = index,
                                            animate = !entranceSettled,
                                            modifier = if (reducedMotion) {
                                                Modifier
                                            } else {
                                                Modifier.animateItem(
                                                    fadeInSpec = MotionSpecs.ListItemFadeIn,
                                                    placementSpec = MotionSpecs.ListReorderSpring,
                                                    fadeOutSpec = MotionSpecs.ListItemFadeOut,
                                                )
                                            },
                                        ) {
                                            val updateInfo = state.moduleUpdates[item.module.id]?.takeIf { it.hasUpdate }
                                            ModuleCard(
                                                item = item,
                                                allowRemoval = state.removalAvailable && !state.removalInProgress,
                                                updateInfo = updateInfo,
                                                onUpdateClick = { updateInfo?.let { viewModel.openUpdateDialog(it) } },
                                                onToggle = { enabled -> viewModel.toggleModule(item, enabled) },
                                                onRun = { viewModel.runModule(item) },
                                                onStop = { viewModel.stopModule(item) },
                                                onLogs = { viewModel.viewLogs(item) },
                                                onWebUi = {
                                                    if (onOpenWebUi != null) {
                                                        onOpenWebUi(item.module)
                                                    } else {
                                                        webUiModule = item.module
                                                    }
                                                },
                                                onRemove = { viewModel.requestRemoval(item) },
                                            )
                                        }
                                    }
                                }
                            } else {
                                LazyColumn(
                                    state = listState,
                                    modifier = Modifier.fillMaxSize(),
                                    contentPadding = PaddingValues(
                                        start = 16.dp,
                                        end = 16.dp,
                                        top = 2.dp,
                                        bottom = bottomSpace,
                                    ),
                                    verticalArrangement = Arrangement.spacedBy(14.dp),
                                ) {
                                    itemsIndexed(
                                        items = filteredItems,
                                        key = { _, item -> item.module.id },
                                    ) { index, item ->
                                        StaggeredEntrance(
                                            index = index,
                                            animate = !entranceSettled,
                                            modifier = if (reducedMotion) {
                                                Modifier
                                            } else {
                                                Modifier.animateItem(
                                                    fadeInSpec = MotionSpecs.ListItemFadeIn,
                                                    placementSpec = MotionSpecs.ListReorderSpring,
                                                    fadeOutSpec = MotionSpecs.ListItemFadeOut,
                                                )
                                            },
                                        ) {
                                            val updateInfo = state.moduleUpdates[item.module.id]?.takeIf { it.hasUpdate }
                                            ModuleCard(
                                                item = item,
                                                allowRemoval = state.removalAvailable && !state.removalInProgress,
                                                updateInfo = updateInfo,
                                                onUpdateClick = { updateInfo?.let { viewModel.openUpdateDialog(it) } },
                                                onToggle = { enabled -> viewModel.toggleModule(item, enabled) },
                                                onRun = { viewModel.runModule(item) },
                                                onStop = { viewModel.stopModule(item) },
                                                onLogs = { viewModel.viewLogs(item) },
                                                onWebUi = {
                                                    if (onOpenWebUi != null) {
                                                        onOpenWebUi(item.module)
                                                    } else {
                                                        webUiModule = item.module
                                                    }
                                                },
                                                onRemove = { viewModel.requestRemoval(item) },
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

    state.terminalOutput?.let { output ->
        TerminalSheet(
            data = output,
            onDismiss = viewModel::dismissTerminal,
        )
    }

    webUiModule?.let { mod ->
        ModuleWebUiDialog(
            module = mod,
            onStageWebroot = { dest -> viewModel.stageModuleWebroot(mod.id, dest) },
            onExecShell = { cmd -> viewModel.execModuleShell(mod.id, cmd) },
            onDismiss = { webUiModule = null },
        )
    }

    state.pendingRemoval?.let { selected ->
        val removeSheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { if (!state.removalInProgress) viewModel.dismissRemoval() },
            sheetState = removeSheetState,
            containerColor = colors.surface1,
            contentColor = colors.textPrimary,
            shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .navigationBarsPadding()
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "卸载「${selected.name}」",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Text(
                        text = selected.id,
                        style = PhaseRootMonoStyle,
                        color = colors.textSecondary,
                    )
                }
                Text(
                    text = "将删除模块文件与私有数据，并执行卸载脚本（如有）；已保存的本地 ZIP 副本不受影响。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )
                state.removalError?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = colors.statusDanger)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = viewModel::dismissRemoval,
                        enabled = !state.removalInProgress,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .pressScale(enabled = !state.removalInProgress),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                    ) {
                        Text("取消", color = colors.textPrimary)
                    }
                    Button(
                        onClick = viewModel::confirmRemoval,
                        enabled = !state.removalInProgress && state.removalAvailable,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .pressScale(enabled = !state.removalInProgress && state.removalAvailable),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.statusDanger,
                            contentColor = Color.White,
                        ),
                    ) {
                        Crossfade(
                            targetState = state.removalInProgress,
                            animationSpec = tween(
                                if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                            ),
                            label = "module_remove_crossfade",
                        ) { removing ->
                            if (removing) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(16.dp),
                                    strokeWidth = 2.dp,
                                    color = Color.White,
                                )
                            } else {
                                Text("确认卸载")
                            }
                        }
                    }
                }
            }
        }
    }

    state.zipPreview?.let { selected ->
        val preview = selected.metadata
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = viewModel::dismissZipPreview,
            sheetState = sheetState,
            containerColor = colors.surface1,
            contentColor = colors.textPrimary,
            shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .then(if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring))
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .navigationBarsPadding()
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = preview.name,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = "${preview.id} · " +
                                (if (preview.version.startsWith("v", ignoreCase = true)) preview.version else "v${preview.version}") +
                                (preview.versionCode?.let { " ($it)" } ?: ""),
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                        )
                    }
                    Spacer(modifier = Modifier.width(8.dp))
                    val compatColor = if (preview.installable) colors.statusActive else colors.statusDanger
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = compatColor.copy(alpha = 0.14f),
                        border = BorderStroke(1.dp, compatColor.copy(alpha = 0.35f)),
                    ) {
                        Text(
                            text = if (preview.installable) "可安装" else "不兼容",
                            style = MaterialTheme.typography.labelSmall,
                            color = compatColor,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                        )
                    }
                }

                Text(
                    text = "请确认模块来源可信。安装后可手动运行，包内的启动脚本也可能在开机时执行。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary,
                )

                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ModuleMetaRow("类型", preview.moduleType.uppercase())
                        if (preview.requires.isNotEmpty()) {
                            ModuleMetaRow("能力要求", preview.requires.joinToString(", "))
                        }
                        ModuleMetaRow("兼容结论", preview.compatNote)
                        preview.updateJson?.takeIf { it.isNotEmpty() }?.let {
                            ModuleMetaRow("更新源（可选）", it)
                        }
                        preview.author?.takeIf { it.isNotEmpty() }?.let {
                            ModuleMetaRow("作者", it)
                        }
                        preview.description?.takeIf { it.isNotEmpty() }?.let {
                            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                            Text(text = it, style = MaterialTheme.typography.bodySmall, color = colors.textSecondary)
                        }
                    }
                }

                state.packageError?.let { err ->
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(colors.statusDanger.copy(alpha = 0.14f))
                            .padding(12.dp),
                    ) {
                        Text(text = err, style = MaterialTheme.typography.bodySmall, color = colors.statusDanger)
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = viewModel::dismissZipPreview,
                        enabled = !state.isInspectingZip,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .pressScale(enabled = !state.isInspectingZip),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                    ) {
                        Text("取消")
                    }
                    Button(
                        onClick = viewModel::installPreviewedZip,
                        enabled = !state.isInspectingZip && preview.installable,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .pressScale(enabled = !state.isInspectingZip && preview.installable),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.primary,
                            contentColor = colors.onPrimary,
                            disabledContainerColor = colors.surface2,
                            disabledContentColor = colors.statusMuted,
                        ),
                    ) {
                        Text(if (preview.installable) "安装模块" else "不可安装")
                    }
                }
            }
        }
    }

    state.activeUpdateInfo?.let { upd ->
        val updateContext = androidx.compose.ui.platform.LocalContext.current
        val updateSheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = viewModel::dismissUpdateDialog,
            sheetState = updateSheetState,
            containerColor = colors.surface1,
            contentColor = colors.textPrimary,
            shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .navigationBarsPadding()
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = "${upd.moduleName} 更新",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = colors.statusActive.copy(alpha = if (colors.isDark) 0.16f else 0.12f),
                        tonalElevation = 0.dp,
                        shadowElevation = 0.dp,
                        border = null,
                    ) {
                        Text(
                            text = "v${upd.currentVersion} → v${upd.latestVersion}",
                            style = PhaseRootMonoStyle,
                            color = colors.statusActive,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                }
                if (upd.changelog.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = colors.surface2,
                        border = null,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        MarkdownText(
                            markdown = upd.changelog,
                            modifier = Modifier.padding(14.dp),
                        )
                    }
                }
                state.updateDownloadError?.let { err ->
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(colors.statusDanger.copy(alpha = 0.14f))
                            .padding(12.dp),
                    ) {
                        Text(text = err, style = MaterialTheme.typography.bodySmall, color = colors.statusDanger)
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                updateContext.startActivity(
                                    android.content.Intent(
                                        android.content.Intent.ACTION_VIEW,
                                        android.net.Uri.parse(upd.zipUrl),
                                    )
                                )
                            }
                        },
                        enabled = !state.isDownloadingUpdate,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .pressScale(enabled = !state.isDownloadingUpdate),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                    ) {
                        Text("浏览器下载", color = colors.textPrimary)
                    }
                    Button(
                        onClick = { viewModel.downloadAndInstallUpdate(upd) },
                        enabled = !state.isDownloadingUpdate,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .pressScale(enabled = !state.isDownloadingUpdate),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.primary,
                            contentColor = colors.onPrimary,
                        ),
                    ) {
                        if (state.isDownloadingUpdate) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = colors.onPrimary,
                            )
                        } else {
                            Text("下载并更新")
                        }
                    }
                }
            }
        }
    }

    if (state.isPackageLibraryOpen) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = viewModel::closePackageLibrary,
            sheetState = sheetState,
            containerColor = colors.surface1,
            contentColor = colors.textPrimary,
            shape = RoundedCornerShape(topStart = 16.dp, topEnd = 16.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .navigationBarsPadding()
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = "已保存的模块包",
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                        )
                        Text(
                            text = "本地离线副本，可随时重新安装",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                    }
                    Text(
                        text = "${state.savedPackages.size} 个",
                        style = PhaseRootMonoStyle,
                        color = colors.textSecondary,
                    )
                }

                state.packageError?.let { err ->
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(colors.statusDanger.copy(alpha = 0.14f))
                            .padding(12.dp),
                    ) {
                        Text(text = err, style = MaterialTheme.typography.bodySmall, color = colors.statusDanger)
                    }
                }

                if (state.savedPackages.isEmpty()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(16.dp))
                            .background(colors.surface2)
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = "尚未保存任何模块包",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary,
                        )
                    }
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        for (item in state.savedPackages) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(16.dp))
                                    .background(colors.surface2)
                                    .padding(horizontal = 14.dp, vertical = 12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = item.metadata?.name ?: "模块包损坏",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = colors.textPrimary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Spacer(modifier = Modifier.height(2.dp))
                                    Text(
                                        text = item.metadata?.let { "${it.id} · ${it.version}" } ?: item.sha256.take(12),
                                        style = PhaseRootMonoStyle,
                                        color = colors.textSecondary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Spacer(modifier = Modifier.width(8.dp))
                                Button(
                                    onClick = { viewModel.installSavedPackage(item.sha256) },
                                    enabled = item.metadata != null && !state.isInspectingZip,
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 0.dp),
                                    modifier = Modifier
                                        .height(40.dp)
                                        .pressScale(enabled = item.metadata != null && !state.isInspectingZip),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.primary,
                                        contentColor = colors.onPrimary,
                                    ),
                                ) {
                                    Text("安装", style = MaterialTheme.typography.labelMedium)
                                }
                                Spacer(modifier = Modifier.width(4.dp))
                                IconButton(
                                    onClick = { viewModel.removeSavedPackage(item.sha256) },
                                    enabled = !state.isInspectingZip,
                                    modifier = Modifier.size(44.dp),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.DeleteOutline,
                                        contentDescription = "移除副本",
                                        tint = colors.statusDanger,
                                        modifier = Modifier.size(19.dp),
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ModuleCard(
    item: ModuleItemUi,
    allowRemoval: Boolean,
    updateInfo: ModuleUpdateInfo? = null,
    onUpdateClick: () -> Unit = {},
    onToggle: (Boolean) -> Unit,
    onRun: () -> Unit,
    onStop: () -> Unit,
    onLogs: () -> Unit,
    onWebUi: () -> Unit = {},
    onRemove: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val mod = item.module

    AntCard(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalShake(item.shakeCount),
        shape = RoundedCornerShape(18.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.Top,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = mod.name,
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        Text(
                            text = "v${mod.version}",
                            style = PhaseRootMonoStyle,
                            color = colors.statusMuted,
                            maxLines = 1,
                            softWrap = false,
                        )
                        if (updateInfo != null) {
                            Surface(
                                onClick = onUpdateClick,
                                shape = RoundedCornerShape(999.dp),
                                color = colors.statusActive.copy(alpha = if (colors.isDark) 0.16f else 0.12f),
                                tonalElevation = 0.dp,
                                shadowElevation = 0.dp,
                                border = null,
                                modifier = Modifier.pressScale(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    Text(
                                        text = "有新版本",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.statusActive,
                                        maxLines = 1,
                                        softWrap = false,
                                    )
                                    Icon(
                                        imageVector = Icons.Rounded.NorthEast,
                                        contentDescription = "查看更新",
                                        tint = colors.statusActive,
                                        modifier = Modifier.size(12.dp),
                                    )
                                }
                            }
                        }
                    }
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "${mod.author} · ${mod.id}",
                        style = PhaseRootMonoStyle,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(modifier = Modifier.width(10.dp))
                PhaseRootSwitch(
                    checked = mod.enabled,
                    enabled = mod.unsupportedRequirement == null && !item.isRemoving && !item.isRunning,
                    onCheckedChange = onToggle,
                    contentDescriptionText = "启用或禁用模块 ${mod.name}",
                )
            }

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = mod.description,
                style = MaterialTheme.typography.bodyMedium,
                color = colors.textSecondary,
            )

            mod.unsupportedRequirement?.let { requirement ->
                Spacer(modifier = Modifier.height(6.dp))
                Text("运行时不支持 $requirement", style = MaterialTheme.typography.bodySmall, color = colors.statusDanger)
            }

            AnimatedVisibility(
                visible = item.runEvidence != null,
                enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(),
                exit = fadeOut(MotionSpecs.standardTween(120)) + shrinkVertically(),
            ) {
                item.runEvidence?.let { evidence ->
                    Column {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(evidence.label, style = MaterialTheme.typography.bodySmall, color = colors.textSecondary)
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (mod.isDaemon) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = if (mod.running) colors.statusActive.copy(alpha = if (colors.isDark) 0.18f else 0.11f) else colors.surface2,
                        tonalElevation = 0.dp,
                        shadowElevation = 0.dp,
                        border = null,
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            if (mod.running) {
                                LivePulseDot(
                                    color = colors.statusActive,
                                    reducedMotion = reducedMotion,
                                )
                            }
                            Text(
                                text = when {
                                    mod.running -> "运行中 · PID ${mod.pid ?: "?"}"
                                    mod.enabled && mod.autostart -> "已停止 · 开机自启"
                                    mod.enabled -> "已停止"
                                    else -> "已禁用"
                                },
                                style = PhaseRootMonoStyle,
                                color = if (mod.running) colors.statusActive else colors.textSecondary,
                            )
                        }
                    }
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = colors.surface2,
                    tonalElevation = 0.dp,
                    shadowElevation = 0.dp,
                    border = null,
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Code,
                            contentDescription = null,
                            tint = colors.textSecondary,
                            modifier = Modifier.size(13.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = mod.entry,
                            style = PhaseRootMonoStyle,
                            color = colors.textSecondary,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            AntDivider()
            Spacer(modifier = Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (mod.hasWebroot) {
                        OutlinedButton(
                            onClick = onWebUi,
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, colors.outlineSubtle),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 0.dp),
                            modifier = Modifier
                                .height(38.dp)
                                .pressScale(),
                        ) {
                            Text("WebUI", style = MaterialTheme.typography.labelMedium, color = colors.textPrimary)
                        }
                    }
                    Surface(
                        onClick = onLogs,
                        shape = RoundedCornerShape(12.dp),
                        color = colors.surface2,
                        tonalElevation = 0.dp,
                        shadowElevation = 0.dp,
                        border = null,
                        modifier = Modifier
                            .size(38.dp)
                            .pressScale(),
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.Description,
                                contentDescription = "查看模块日志",
                                tint = colors.textSecondary,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                    }
                    if (allowRemoval || item.isRemoving) {
                        Surface(
                            onClick = onRemove,
                            enabled = allowRemoval && item.canRemove(),
                            shape = RoundedCornerShape(12.dp),
                            color = colors.surface2,
                            tonalElevation = 0.dp,
                            shadowElevation = 0.dp,
                            border = null,
                            modifier = Modifier
                                .size(38.dp)
                                .pressScale(enabled = allowRemoval && item.canRemove()),
                        ) {
                            Box(contentAlignment = Alignment.Center) {
                                if (item.isRemoving) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(15.dp),
                                        strokeWidth = 2.dp,
                                        color = colors.statusDanger,
                                    )
                                } else {
                                    Icon(
                                        imageVector = Icons.Rounded.DeleteOutline,
                                        contentDescription = "卸载模块 ${mod.name}",
                                        tint = if (allowRemoval && item.canRemove()) colors.statusDanger else colors.statusMuted,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                            }
                        }
                    }
                }

                val isStopAction = mod.isDaemon && mod.running
                val canPress = !item.isRemoving && !item.isRunning && (isStopAction || mod.enabled)
                val stopBg = colors.statusDanger.copy(alpha = if (colors.isDark) 0.18f else 0.10f)
                val btnContainerColor by animateColorAsState(
                    targetValue = if (isStopAction) stopBg else colors.primary,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                    label = "mod_btn_bg",
                )
                val btnContentColor by animateColorAsState(
                    targetValue = if (isStopAction) colors.statusDanger else colors.onPrimary,
                    animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 160),
                    label = "mod_btn_fg",
                )
                Button(
                    onClick = { if (isStopAction) onStop() else onRun() },
                    enabled = canPress,
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 0.dp),
                    modifier = Modifier
                        .height(38.dp)
                        .pressScale(enabled = canPress),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = btnContainerColor,
                        contentColor = btnContentColor,
                        disabledContainerColor = colors.surface2,
                        disabledContentColor = colors.statusMuted,
                    ),
                ) {
                    Crossfade(
                        targetState = item.isRunning,
                        animationSpec = tween(
                            if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                        ),
                        label = "mod_run_crossfade",
                    ) { running ->
                        if (running) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(15.dp),
                                strokeWidth = 2.dp,
                                color = if (isStopAction) colors.statusDanger else colors.onPrimary,
                            )
                        } else {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = if (isStopAction) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                                    contentDescription = null,
                                    modifier = Modifier.size(15.dp),
                                )
                                Spacer(modifier = Modifier.width(4.dp))
                                Text(
                                    text = when {
                                        isStopAction -> "停止"
                                        mod.isDaemon && mod.enabled -> "启动"
                                        mod.enabled -> "运行"
                                        else -> "已禁用"
                                    },
                                    style = MaterialTheme.typography.labelMedium,
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ModuleMetaRow(
    label: String,
    value: String,
) {
    val colors = PhaseRootThemeTokens.colors
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = colors.textSecondary,
        )
        Spacer(modifier = Modifier.width(12.dp))
        Text(
            text = value,
            style = PhaseRootMonoStyle,
            color = colors.textPrimary,
        )
    }
}

@Composable
private fun LivePulseDot(
    color: Color,
    reducedMotion: Boolean,
) {
    val tabVisible = LocalTabVisible.current
    val alphaState = if (!reducedMotion && tabVisible) {
        val infinite = rememberInfiniteTransition(label = "daemon_pulse_dot")
        infinite.animateFloat(
            initialValue = 0.35f,
            targetValue = 1f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 1000, easing = MotionSpecs.EaseInOut),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "daemon_dot_alpha",
        )
    } else {
        null
    }
    Box(
        modifier = Modifier
            .size(6.dp)
            .graphicsLayer {
                alpha = alphaState?.value ?: 1f
            }
            .clip(CircleShape)
            .background(color),
    )
}

private enum class ModuleFilter(val label: String) {
    ALL("全部"),
    ENABLED("已启用"),
    RUNNING("运行中"),
}

@Composable
private fun ModulesMessageCard(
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
        shape = RoundedCornerShape(18.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Icon(
                imageVector = Icons.Rounded.Extension,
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
                shape = RoundedCornerShape(8.dp),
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
