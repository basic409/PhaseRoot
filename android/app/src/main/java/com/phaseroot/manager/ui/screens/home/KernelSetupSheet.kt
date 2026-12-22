// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.home

import android.content.ClipData
import android.content.ClipboardManager
import android.os.PersistableBundle
import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoFixHigh
import androidx.compose.material.icons.rounded.Casino
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.SaveAlt
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.data.bridge.KeyDerivation
import com.phaseroot.manager.ui.components.PhaseRootInputField
import com.phaseroot.manager.ui.components.PhaseRootMark
import com.phaseroot.manager.ui.components.PhaseRootSegmentedControl
import com.phaseroot.manager.ui.components.PhaseRootSwitch
import com.phaseroot.manager.ui.components.horizontalShake
import com.phaseroot.manager.ui.components.pressScale
import com.phaseroot.manager.ui.motion.LocalReducedMotion
import com.phaseroot.manager.ui.motion.MotionSpecs
import com.phaseroot.manager.ui.theme.PhaseRootMonoStyle
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import com.phaseroot.manager.util.BootExportNaming
import com.phaseroot.manager.util.BootImageMetadata
import kotlinx.coroutines.launch

enum class SetupSheetTab(val label: String) {
    CONNECT("口令连接"),
    PATCH("镜像修补"),
}

private enum class InlineKeyPanelState {
    COLLAPSED,
    CHOOSE_MODE,
    CREATE_NEW,
}

/**
 * Continuity-first Kernel Connection & Boot Patch sheet (zero stacked AlertDialog popups!).
 * Tapping the keyfile card smoothly expands inline options ("Select existing key" vs "Create new key").
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KernelSetupSheet(
    state: HomeUiState,
    initialTabIndex: Int = 0,
    onUpdateRawKey: (String) -> Unit,
    onConnectWithPrivateKey: () -> Unit,
    onPickBootImage: (Uri) -> Unit,
    onPickExistingKeyFile: (Uri) -> Unit,
    onCreateKeyFileForPatch: (String) -> Unit,
    onStartOneClickPatch: () -> Unit,
    onExportPatchedImage: (Uri) -> Unit,
    onExportImageInspection: (Uri, BootImageMetadata) -> Unit,
    onExportKeyFile: (Uri) -> Unit,
    onFlashExistingArtifact: () -> Unit,
    onProbeDirectFlash: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var activeTab by remember(initialTabIndex) {
        mutableStateOf(SetupSheetTab.entries.getOrElse(initialTabIndex) { SetupSheetTab.CONNECT })
    }
    LaunchedEffect(activeTab) {
        if (activeTab == SetupSheetTab.PATCH) {
            onProbeDirectFlash()
        }
    }

    val bootPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri -> if (uri != null) onPickBootImage(uri) }

    val existingKeyPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri -> if (uri != null) onPickExistingKeyFile(uri) }

    val exportBootPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { uri -> if (uri != null) onExportPatchedImage(uri) }

    var reportMetadata by remember { mutableStateOf<BootImageMetadata?>(null) }
    val exportReportPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val metadata = reportMetadata
        reportMetadata = null
        if (uri != null && metadata != null) onExportImageInspection(uri, metadata)
    }

    val exportKeyPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { uri -> if (uri != null) onExportKeyFile(uri) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface1,
        contentColor = colors.textPrimary,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .navigationBarsPadding()
                .padding(bottom = 24.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = colors.surface2,
                    border = BorderStroke(1.dp, colors.outlineSubtle),
                ) {
                    Box(
                        modifier = Modifier.size(34.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        PhaseRootMark(size = 20.dp, tint = colors.textPrimary)
                    }
                }
                Column {
                    Text(
                        text = "内核连接与修补",
                        style = MaterialTheme.typography.titleMedium,
                        color = colors.textPrimary,
                    )
                    Text(
                        text = "配置访问口令，或修补原厂 boot 镜像",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            PhaseRootSegmentedControl(
                options = SetupSheetTab.entries.map { it.label },
                selectedIndex = activeTab.ordinal,
                onSelect = { activeTab = SetupSheetTab.entries[it] },
            )

            Spacer(modifier = Modifier.height(18.dp))

            AnimatedContent(
                targetState = activeTab,
                transitionSpec = {
                    if (reducedMotion) {
                        fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) togetherWith
                            fadeOut(tween(MotionSpecs.REDUCED_FADE_MS))
                    } else {
                        val dir = if (targetState.ordinal >= initialState.ordinal) 1 else -1
                        (fadeIn(MotionSpecs.standardTween(190)) +
                            slideInHorizontally(MotionSpecs.standardTween(210)) { dir * it / 8 }) togetherWith
                            (fadeOut(MotionSpecs.standardTween(120)) +
                                slideOutHorizontally(MotionSpecs.standardTween(140)) { -dir * it / 12 })
                    }
                },
                label = "setup_tab_switch",
            ) { tab ->
                when (tab) {
                    SetupSheetTab.CONNECT -> PrivateKeyConnectTab(
                        state = state,
                        context = context,
                        onUpdateRawKey = onUpdateRawKey,
                        onConnect = onConnectWithPrivateKey,
                    )
                    SetupSheetTab.PATCH -> BootPatchTab(
                        state = state,
                        context = context,
                        onPickBoot = { bootPicker.launch(arrayOf("*/*")) },
                        onPickExistingKey = { existingKeyPicker.launch(arrayOf("*/*")) },
                        onCreateKeyFile = onCreateKeyFileForPatch,
                        onExportKeyFile = { exportKeyPicker.launch(BootExportNaming.buildKeyFileExportName()) },
                        onStartPatch = onStartOneClickPatch,
                        onExportReport = { metadata ->
                            reportMetadata = metadata
                            exportReportPicker.launch(
                                BootExportNaming.buildInspectionReportExportName(metadata.displayName)
                            )
                        },
                        onExportBoot = {
                            val name = BootExportNaming.buildPatchedBootExportName(
                                sourceDisplayName = state.patchBootMeta?.displayName,
                                artifactSha256 = state.patchArtifact?.sha256,
                            )
                            exportBootPicker.launch(name)
                        },
                        onFlashExistingArtifact = onFlashExistingArtifact,
                    )
                }
            }
        }
    }
}

@Composable
private fun PrivateKeyConnectTab(
    state: HomeUiState,
    context: Context,
    onUpdateRawKey: (String) -> Unit,
    onConnect: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    var revealKey by remember { mutableStateOf(false) }
    var shakeTrigger by remember { mutableIntStateOf(0) }

    LaunchedEffect(state.keyValidationError, state.connectFeedbackOk, state.connectFeedback) {
        if (state.keyValidationError != null || state.connectFeedbackOk == false) {
            shakeTrigger++
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
        PhaseRootInputField(
            value = state.rawKeyInput,
            onValueChange = onUpdateRawKey,
            label = "访问口令",
            placeholder = "输入创建凭据文件时设置的口令",
            errorText = state.keyValidationError,
            modifier = Modifier.horizontalShake(shakeTrigger),
            visualTransformation = if (revealKey) {
                VisualTransformation.None
            } else {
                PasswordVisualTransformation()
            },
            trailingContent = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(
                        onClick = {
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            val text = cm.primaryClip?.getItemAt(0)?.text?.toString()
                            if (!text.isNullOrBlank()) onUpdateRawKey(text)
                        },
                        modifier = Modifier.size(44.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.ContentPaste,
                            contentDescription = "粘贴口令",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                    IconButton(
                        onClick = { revealKey = !revealKey },
                        modifier = Modifier.size(44.dp),
                    ) {
                        Icon(
                            imageVector = if (revealKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (revealKey) "隐藏口令" else "显示口令",
                            tint = colors.textSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                }
            },
        )

        Button(
            onClick = onConnect,
            enabled = !state.isConnecting,
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .pressScale(enabled = !state.isConnecting),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.primary,
                contentColor = colors.onPrimary,
            ),
        ) {
            Crossfade(
                targetState = state.isConnecting,
                animationSpec = tween(
                    if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                ),
                label = "connect_btn_crossfade",
            ) { connecting ->
                if (connecting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = colors.onPrimary,
                    )
                } else {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Key,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(text = "连接内核")
                    }
                }
            }
        }

        AnimatedVisibility(
            visible = state.connectFeedback != null,
            enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(MotionSpecs.drawerTween(190)),
            exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(MotionSpecs.EXIT_SHRINK_MS)),
        ) {
            state.connectFeedback?.let { msg ->
                val tint = if (state.connectFeedbackOk == true) colors.statusActive else colors.statusDanger
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(tint.copy(alpha = 0.14f))
                        .padding(12.dp),
                ) {
                    Text(
                        text = msg,
                        style = MaterialTheme.typography.bodySmall,
                        color = tint,
                    )
                }
            }
        }
    }
}

@Composable
private fun BootPatchTab(
    state: HomeUiState,
    context: Context,
    onPickBoot: () -> Unit,
    onPickExistingKey: () -> Unit,
    onCreateKeyFile: (String) -> Unit,
    onExportKeyFile: () -> Unit,
    onStartPatch: () -> Unit,
    onExportReport: (BootImageMetadata) -> Unit,
    onExportBoot: () -> Unit,
    onFlashExistingArtifact: () -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val reducedMotion = LocalReducedMotion.current
    var copiedCmd by remember { mutableStateOf(false) }
    var keyPanelState by remember { mutableStateOf(InlineKeyPanelState.COLLAPSED) }
    var newKeyInput by remember(state.rawKeyInput) { mutableStateOf(state.rawKeyInput) }
    var copiedNewKey by remember { mutableStateOf(false) }

    fun copyRawKey(text: String) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("PhaseRoot 连接口令", text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean("android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        copiedNewKey = true
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        BootPatchProgressStepper(
            hasBoot = state.patchBootMeta?.isValidAndroidBoot == true || state.bootSlotInfo != null,
            hasKey = state.patchSecretsReady || state.patchKeyFileName != null,
            isPatching = state.isPatching || state.isDirectFlashing,
            isPatched = state.patchCompleted || state.directFlashDone,
        )

        // Compact post-patch shortcut only; direct flash status/CTA lives in DirectFlashSheet.
        val slotInfo = state.bootSlotInfo

        // Step 1: Select stock boot.img (with optional collapsible inspection drawer to keep flow uncluttered)
        var showBootDetails by remember(state.patchBootMeta?.sha256) { mutableStateOf(false) }
        val bootMeta = state.patchBootMeta
        val bootReady = bootMeta?.isValidAndroidBoot == true
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface2,
            border = BorderStroke(
                1.dp,
                when {
                    bootMeta != null && !bootMeta.isValidAndroidBoot -> colors.statusDanger.copy(alpha = 0.45f)
                    bootReady -> colors.statusActive.copy(alpha = 0.45f)
                    else -> colors.outlineSubtle
                },
            ),
            modifier = Modifier
                .fillMaxWidth()
                .then(
                    if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
                ),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onPickBoot)
                        .padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.FileUpload,
                        contentDescription = null,
                        tint = if (bootReady) colors.statusActive else colors.textPrimary,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = bootMeta?.displayName ?: "选择原厂 boot.img",
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = if (bootMeta != null) {
                                if (bootMeta.isValidAndroidBoot) {
                                    "v${bootMeta.headerVersion} · ${bootMeta.sizeLabel}"
                                } else {
                                    bootMeta.issue.orEmpty()
                                }
                            } else {
                                "点击选择镜像文件"
                            },
                            style = PhaseRootMonoStyle,
                            color = if (bootMeta != null && !bootMeta.isValidAndroidBoot) {
                                colors.statusDanger
                            } else {
                                colors.textSecondary
                            },
                        )
                    }
                    if (bootMeta != null) {
                        val detailChevronRot by animateFloatAsState(
                            targetValue = if (showBootDetails) 180f else 0f,
                            animationSpec = if (reducedMotion) {
                                tween(MotionSpecs.REDUCED_FADE_MS)
                            } else {
                                MotionSpecs.drawerTween(220)
                            },
                            label = "boot_detail_chevron",
                        )
                        IconButton(
                            onClick = { showBootDetails = !showBootDetails },
                            modifier = Modifier.size(36.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ExpandMore,
                                contentDescription = "展开镜像校验详情",
                                tint = colors.textSecondary,
                                modifier = Modifier
                                    .size(20.dp)
                                    .graphicsLayer { rotationZ = detailChevronRot },
                            )
                        }
                    }
                }

                AnimatedVisibility(
                    visible = showBootDetails && bootMeta != null,
                    enter = fadeIn(MotionSpecs.standardTween(160)) + expandVertically(MotionSpecs.drawerTween(200)),
                    exit = fadeOut(MotionSpecs.fastExitTween()) + shrinkVertically(MotionSpecs.drawerTween(160)),
                ) {
                    bootMeta?.let { metadata ->
                        val haptic = LocalHapticFeedback.current
                        var copiedSha by remember(metadata.sha256) { mutableStateOf(false) }
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)
                            if (metadata.isValidAndroidBoot) {
                                Text(
                                    text = "Kernel ${metadata.kernelSizeBytes} B · Ramdisk ${metadata.ramdiskSizeBytes} B",
                                    style = PhaseRootMonoStyle,
                                    color = colors.textSecondary,
                                )
                            }
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(colors.surface1)
                                    .clickable {
                                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                        cm.setPrimaryClip(ClipData.newPlainText("boot SHA-256", metadata.sha256))
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        copiedSha = true
                                    }
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = "SHA-256",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = colors.textSecondary,
                                    )
                                    Text(
                                        text = metadata.sha256,
                                        style = PhaseRootMonoStyle,
                                        color = colors.textPrimary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Spacer(modifier = Modifier.width(8.dp))
                                Icon(
                                    imageVector = if (copiedSha) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                    contentDescription = "复制镜像 SHA-256",
                                    tint = if (copiedSha) colors.statusActive else colors.textSecondary,
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                            OutlinedButton(
                                onClick = { onExportReport(metadata) },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(40.dp)
                                    .pressScale(),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, colors.outlineSubtle),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.SaveAlt,
                                    contentDescription = null,
                                    modifier = Modifier.size(15.dp),
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("导出 JSON 报告", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                    }
                }
            }
        }

        if (!state.hasNativePatcher) {
            Text("当前 APK 缺少镜像修补引擎。", color = colors.textSecondary)
            return@Column
        }

        // Step 2: Inline continuity Keyfile card (no stacked AlertDialog!)
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surface2,
            border = BorderStroke(
                1.dp,
                if (state.patchKeyFileName != null) colors.statusActive.copy(alpha = 0.45f) else colors.outlineSubtle,
            ),
            modifier = Modifier
                .fillMaxWidth()
                .then(
                    if (reducedMotion) Modifier else Modifier.animateContentSize(MotionSpecs.SheetContentSpring),
                ),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                Surface(
                    onClick = {
                        keyPanelState = if (keyPanelState == InlineKeyPanelState.COLLAPSED) {
                            InlineKeyPanelState.CHOOSE_MODE
                        } else {
                            InlineKeyPanelState.COLLAPSED
                        }
                    },
                    color = colors.surface2,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.VpnKey,
                            contentDescription = null,
                            tint = if (state.patchKeyFileName != null) colors.statusActive else colors.textPrimary,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = state.patchKeyFileName ?: if (state.patchSecretsReady) "当前连接密钥" else "添加或创建密钥文件",
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.textPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = state.patchKeyFileFingerprint?.let { "文件 SHA-256 ${it.take(16)}…" }
                                    ?: if (state.patchKeyFileName != null) "密钥文件已生成"
                                    else "选择已有凭据文件，或创建新口令",
                                style = PhaseRootMonoStyle,
                                color = colors.textSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (state.patchGeneratedKeyFile != null) {
                            IconButton(
                                onClick = onExportKeyFile,
                                modifier = Modifier.size(44.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.SaveAlt,
                                    contentDescription = "导出密钥文件",
                                    tint = colors.textPrimary,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                        val keyChevronRotState = animateFloatAsState(
                            targetValue = if (keyPanelState != InlineKeyPanelState.COLLAPSED) 180f else 0f,
                            animationSpec = if (reducedMotion) {
                                tween(MotionSpecs.REDUCED_FADE_MS)
                            } else {
                                MotionSpecs.drawerTween(240)
                            },
                            label = "key_panel_chevron",
                        )
                        Icon(
                            imageVector = Icons.Rounded.ExpandMore,
                            contentDescription = null,
                            tint = colors.textSecondary,
                            modifier = Modifier
                                .size(20.dp)
                                .graphicsLayer { rotationZ = keyChevronRotState.value },
                        )
                    }
                }

                // Inline choice or key creator smoothly expanding inside the card
                AnimatedVisibility(
                    visible = keyPanelState != InlineKeyPanelState.COLLAPSED,
                    enter = if (reducedMotion) fadeIn(tween(MotionSpecs.REDUCED_FADE_MS)) else fadeIn() + expandVertically(),
                    exit = if (reducedMotion) fadeOut(tween(MotionSpecs.REDUCED_FADE_MS)) else fadeOut() + shrinkVertically(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 14.dp, end = 14.dp, bottom = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        HorizontalDivider(color = colors.outlineSubtle, thickness = 1.dp)

                        if (keyPanelState == InlineKeyPanelState.CHOOSE_MODE) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        keyPanelState = InlineKeyPanelState.COLLAPSED
                                        onPickExistingKey()
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp),
                                    shape = RoundedCornerShape(12.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.FileOpen,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("已有密钥", maxLines = 1)
                                }
                                Button(
                                    onClick = { keyPanelState = InlineKeyPanelState.CREATE_NEW },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(44.dp),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = colors.primary,
                                        contentColor = colors.onPrimary,
                                    ),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Key,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp),
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("创建新密钥", maxLines = 1)
                                }
                            }
                        } else if (keyPanelState == InlineKeyPanelState.CREATE_NEW) {
                            PhaseRootInputField(
                                value = newKeyInput,
                                onValueChange = {
                                    newKeyInput = it
                                    copiedNewKey = false
                                },
                                label = "访问口令",
                                placeholder = "输入口令或点击随机生成",
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        newKeyInput = KeyDerivation.generateReadablePrivateKey()
                                        copiedNewKey = false
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(42.dp),
                                    shape = RoundedCornerShape(12.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Icon(
                                        imageVector = Icons.Rounded.Casino,
                                        contentDescription = null,
                                        modifier = Modifier.size(15.dp),
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("随机生成", maxLines = 1)
                                }
                                OutlinedButton(
                                    onClick = { if (newKeyInput.isNotBlank()) copyRawKey(newKeyInput.trim()) },
                                    enabled = newKeyInput.isNotBlank(),
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(42.dp),
                                    shape = RoundedCornerShape(12.dp),
                                    border = BorderStroke(1.dp, colors.outlineSubtle),
                                ) {
                                    Icon(
                                        imageVector = if (copiedNewKey) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                        contentDescription = null,
                                        modifier = Modifier.size(15.dp),
                                    )
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text(if (copiedNewKey) "已复制" else "复制口令", maxLines = 1)
                                }
                            }
                            Button(
                                onClick = {
                                    val trimmed = newKeyInput.trim()
                                    if (trimmed.isNotEmpty()) {
                                        onCreateKeyFile(trimmed)
                                        keyPanelState = InlineKeyPanelState.COLLAPSED
                                    }
                                },
                                enabled = newKeyInput.isNotBlank(),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(44.dp),
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.primary,
                                    contentColor = colors.onPrimary,
                                ),
                            ) {
                                Text("生成密钥文件并关联修补")
                            }
                        }
                    }
                }
            }
        }

        val canPatch = state.patchBootMeta?.isValidAndroidBoot == true &&
            (state.patchKeyFileName != null || state.patchSecretsReady) &&
            !state.isPatching
        Button(
            onClick = onStartPatch,
            enabled = canPatch,
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .pressScale(enabled = canPatch),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = colors.primary,
                contentColor = colors.onPrimary,
                disabledContainerColor = colors.surface2,
                disabledContentColor = colors.statusMuted,
            ),
        ) {
            Crossfade(
                targetState = state.isPatching,
                animationSpec = tween(
                    if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else MotionSpecs.BUTTON_CROSSFADE_MS,
                ),
                label = "patch_btn_crossfade",
            ) { patching ->
                if (patching) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = colors.onPrimary,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(text = state.patchStageTitle.ifBlank { "修补执行中…" })
                    }
                } else {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.AutoFixHigh,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(text = "开始修补")
                    }
                }
            }
        }

        if (state.patchLogs.isNotEmpty()) {
            val targetProgress = (state.patchStep.toFloat() / 6f).coerceIn(0f, 1f)
            val animatedProgress by animateFloatAsState(
                targetValue = targetProgress,
                animationSpec = tween(if (reducedMotion) MotionSpecs.REDUCED_FADE_MS else 260),
                label = "patch_progress",
            )

            LinearProgressIndicator(
                progress = { animatedProgress },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(4.dp)
                    .clip(RoundedCornerShape(2.dp)),
                color = if (state.patchError != null) colors.statusDanger else colors.statusActive,
                trackColor = colors.surface2,
            )

            val logScrollState = rememberScrollState()
            LaunchedEffect(state.patchLogs.size) {
                logScrollState.animateScrollTo(logScrollState.maxValue)
            }
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 220.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(colors.terminalBg)
                    .padding(12.dp),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(logScrollState),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    state.patchLogs.forEach { line ->
                        Text(
                            text = line,
                            style = PhaseRootMonoStyle,
                            color = colors.terminalText,
                        )
                    }
                }
            }
        }

        AnimatedVisibility(
            visible = state.patchCompleted,
            enter = fadeIn(MotionSpecs.standardTween(200)) + expandVertically(MotionSpecs.drawerTween(240)),
            exit = fadeOut(MotionSpecs.standardTween(120)) + shrinkVertically(MotionSpecs.drawerTween(180)),
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (state.directRootAvailable) {
                    val slotLabel = state.bootSlotInfo?.bootPartitionName ?: "boot"
                    Button(
                        onClick = onFlashExistingArtifact,
                        enabled = !state.isDirectFlashing,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp)
                            .pressScale(enabled = !state.isDirectFlashing),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.statusActive,
                            contentColor = colors.onPrimary,
                        ),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.AutoFixHigh,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = "刷写至 $slotLabel")
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            val cmd = state.patchCliCommand ?: return@OutlinedButton
                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cm.setPrimaryClip(ClipData.newPlainText("patch-engine", cmd))
                            copiedCmd = true
                        },
                        modifier = Modifier
                            .weight(1f)
                            .height(46.dp)
                            .pressScale(),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, colors.outlineSubtle),
                    ) {
                        Icon(
                            imageVector = if (copiedCmd) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = if (copiedCmd) "已复制命令" else "复制命令")
                    }

                    Button(
                        onClick = onExportBoot,
                        modifier = Modifier
                            .weight(1f)
                            .height(46.dp)
                            .pressScale(),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.primary,
                            contentColor = colors.onPrimary,
                        ),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.SaveAlt,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(text = "导出镜像")
                    }
                }
            }
        }
    }
}

@Composable
private fun BootPatchProgressStepper(
    hasBoot: Boolean,
    hasKey: Boolean,
    isPatching: Boolean,
    isPatched: Boolean,
) {
    val colors = PhaseRootThemeTokens.colors
    val steps = listOf(
        Triple("1. 选择镜像", hasBoot, !hasBoot),
        Triple("2. 配置密钥", hasKey, hasBoot && !hasKey),
        Triple("3. 修补输出", isPatched, hasBoot && hasKey && !isPatched),
    )

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = colors.surface2,
        border = BorderStroke(1.dp, colors.outlineSubtle),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            steps.forEachIndexed { idx, (label, done, active) ->
                val tint = when {
                    done -> colors.statusActive
                    active -> colors.primary
                    else -> colors.statusMuted
                }
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                ) {
                    Box(
                        modifier = Modifier
                            .size(18.dp)
                            .clip(CircleShape)
                            .background(tint.copy(alpha = 0.16f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        if (idx == 2 && isPatching) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(10.dp),
                                strokeWidth = 1.6.dp,
                                color = colors.primary,
                            )
                        } else if (done) {
                            Icon(
                                imageVector = Icons.Rounded.Check,
                                contentDescription = null,
                                tint = colors.statusActive,
                                modifier = Modifier.size(12.dp),
                            )
                        } else {
                            Box(
                                modifier = Modifier
                                    .size(6.dp)
                                    .clip(CircleShape)
                                    .background(tint),
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (done || active) colors.textPrimary else colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                if (idx < steps.lastIndex) {
                    Box(
                        modifier = Modifier
                            .width(12.dp)
                            .height(1.5.dp)
                            .background(if (done) colors.statusActive.copy(alpha = 0.55f) else colors.outlineSubtle),
                    )
                }
            }
        }
    }
}
