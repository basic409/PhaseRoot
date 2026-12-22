// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.screens.superuser

import androidx.compose.runtime.Immutable
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.phaseroot.manager.data.model.BridgeResult
import com.phaseroot.manager.data.model.CapabilityCatalog
import com.phaseroot.manager.data.model.PolicyRule
import com.phaseroot.manager.data.model.SveStatus
import com.phaseroot.manager.data.repo.PhaseRootRepository
import com.phaseroot.manager.util.AppIconCache
import com.phaseroot.manager.util.AppPackageLoader
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class AppFilter(val label: String) {
    USER("用户应用"),
    ALLOWED("已授权"),
    SYSTEM("系统应用"),
}

@Immutable
data class SuperuserAppItem(
    val uid: Int,
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val allowed: Boolean,
    val capsMask: Long,
    val hasPolicyRecord: Boolean,
    /** Most recent replay state: `applied` / `rejected` / `failed` / `revoked` / `pending_revoke`; null if not replayed. */
    val replayState: String? = null,
    /** Specific rejection or failure reason for direct UI display. */
    val replayReason: String? = null,
    val emulatedView: Boolean = false,
    val shakeCount: Int = 0,
    val isSynthetic: Boolean = false,
    val promotedAtMs: Long = 0L,
    val searchKey: String = "${appName.lowercase()}\u0000${packageName.lowercase()}\u0000$uid",
) {
    val key: String get() = "$uid:$packageName"
    val capsHex: String get() = "0x${capsMask.toString(16)}"
}

@Immutable
data class SuperuserUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val isSyncing: Boolean = false,
    val searchQuery: String = "",
    val selectedFilter: AppFilter = AppFilter.USER,
    val items: List<SuperuserAppItem> = emptyList(),
    val filteredItems: List<SuperuserAppItem> = emptyList(),
    val userCount: Int = 0,
    val allowedCount: Int = 0,
    val systemCount: Int = 0,
    val errorMessage: String? = null,
    val snackbarMessage: String? = null,
    val selectedForSheet: SuperuserAppItem? = null,
    val isSheetBusy: Boolean = false,
    val busyKeys: Set<String> = emptySet(),
    val sveGlobalEnabled: Boolean = false,
    val sveSheetMessage: String? = null,
    val sheetFeedback: String? = null,
    val sheetFeedbackIsError: Boolean = false,
    val scrollToTopEvent: Int = 0,
    val recentlyPromotedKey: String? = null,
    val recentlyPromotedSeq: Int = 0,
) {
    fun matchingItems(filter: AppFilter): List<SuperuserAppItem> =
        filterSuperuserItems(items, filter, searchQuery)

    fun withDerived(
        items: List<SuperuserAppItem> = this.items,
        selectedFilter: AppFilter = this.selectedFilter,
        searchQuery: String = this.searchQuery,
    ): SuperuserUiState = copy(
        items = items,
        selectedFilter = selectedFilter,
        searchQuery = searchQuery,
        filteredItems = filterSuperuserItems(items, selectedFilter, searchQuery),
        userCount = items.count { !it.isSystemApp },
        allowedCount = items.count { it.allowed },
        systemCount = items.count { it.isSystemApp },
    )
}

internal fun filterSuperuserItems(
    items: List<SuperuserAppItem>,
    filter: AppFilter,
    searchQuery: String,
): List<SuperuserAppItem> {
    val q = searchQuery.trim().lowercase()
    return items.filter { item ->
        val matchesFilter = when (filter) {
            AppFilter.USER -> !item.isSystemApp
            AppFilter.ALLOWED -> item.allowed
            AppFilter.SYSTEM -> item.isSystemApp
        }
        val matchesQuery = q.isEmpty() || item.searchKey.contains(q)
        matchesFilter && matchesQuery
    }
}

internal fun isManagerPackage(packageName: String): Boolean =
    packageName == "com.phaseroot.manager" || packageName.startsWith("com.phaseroot.manager.")

internal fun effectiveSveUids(status: SveStatus?): Set<Int> =
    if (status?.enabled == true) status.runtimeUids.toSet() else emptySet()

internal fun shouldSynthesizeUninstalledRule(
    rule: PolicyRule,
    isMockMode: Boolean,
    currentUserId: Int = 0,
): Boolean {
    if (isMockMode) return true
    if (isManagerPackage(rule.packageName)) return false
    if (rule.uid < 10_000) {
        return rule.allowed ||
            rule.replayState == "pending_revoke" ||
            rule.replayState == "unconfirmed"
    }
    if (rule.uid / 100_000 != currentUserId) {
        return rule.allowed
    }
    return false
}

internal fun sortSuperuserItems(items: List<SuperuserAppItem>): List<SuperuserAppItem> =
    items.sortedWith(
        compareByDescending<SuperuserAppItem> { it.allowed }
            .thenByDescending { it.promotedAtMs }
            .thenByDescending { it.hasPolicyRecord }
            .thenBy { it.appName.lowercase() },
    )

class SuperuserViewModel(
    private val repository: PhaseRootRepository,
    private val packageLoader: AppPackageLoader,
    private val appIconCache: AppIconCache? = null,
) : ViewModel() {

    private val _uiState = MutableStateFlow(SuperuserUiState())
    val uiState: StateFlow<SuperuserUiState> = _uiState.asStateFlow()

    private var refreshGeneration = 0L
    private var lastSilentRefreshMs = 0L

    init {
        viewModelScope.launch {
            repository.bridgeConfig.collectLatest {
                refresh()
            }
        }
        viewModelScope.launch {
            repository.sveStatus.collect { status ->
                val uids = effectiveSveUids(status)
                _uiState.update { st ->
                    val updatedItems = st.items.map { it.copy(emulatedView = it.uid in uids) }
                    st.withDerived(items = updatedItems).copy(
                        sveGlobalEnabled = status.enabled,
                        selectedForSheet = st.selectedForSheet?.let { sel ->
                            sel.copy(emulatedView = sel.uid in uids)
                        },
                    )
                }
            }
        }
        viewModelScope.launch {
            repository.packageChanges.collect { event ->
                packageLoader.invalidateCache()
                if (event.isRemoved) {
                    _uiState.update { st ->
                        val remaining = st.items.filterNot {
                            it.uid == event.uid || it.packageName == event.packageName
                        }
                        val nextSelected = st.selectedForSheet?.takeUnless {
                            it.uid == event.uid || it.packageName == event.packageName
                        }
                        st.withDerived(items = remaining).copy(selectedForSheet = nextSelected)
                    }
                    refreshSilently(force = true, forcePackageReload = true)
                } else {
                    refreshSilently(force = true, forcePackageReload = true)
                }
            }
        }
    }

    fun toggleSveForSelected(item: SuperuserAppItem, enabled: Boolean) {
        if (_uiState.value.isSheetBusy) return
        _uiState.update { it.copy(isSheetBusy = true, sveSheetMessage = null, sheetFeedback = null) }
        viewModelScope.launch {
            when (val res = repository.setSveUid(item.uid, enabled)) {
                is BridgeResult.Success -> {
                    val confirmed = res.data.runtime == "confirmed"
                    val effective = if (confirmed) {
                        res.data.view
                    } else {
                        item.uid in effectiveSveUids(repository.sveStatus.value)
                    }
                    val msg = when {
                        confirmed && res.data.view -> "已为 ${item.appName} 开启 SVE"
                        confirmed && !res.data.view -> "已关闭 ${item.appName} 的 SVE"
                        else -> "内核尚未确认 ${item.appName} 的 SVE 状态（runtime=${res.data.runtime}，disk=${res.data.disk}）"
                    }
                    _uiState.update { st ->
                        val updatedItems = st.items.map {
                            if (it.uid == item.uid) it.copy(emulatedView = effective) else it
                        }
                        val selected = st.selectedForSheet?.let { sel ->
                            if (sel.uid == item.uid) sel.copy(emulatedView = effective) else sel
                        }
                        st.withDerived(items = updatedItems).copy(
                            isSheetBusy = false,
                            selectedForSheet = selected,
                            sveSheetMessage = msg,
                            sheetFeedback = if (selected?.key == item.key) msg else st.sheetFeedback,
                            sheetFeedbackIsError = if (selected?.key == item.key) !confirmed else st.sheetFeedbackIsError,
                            snackbarMessage = msg,
                        )
                    }
                }
                is BridgeResult.Error -> {
                    val msg = res.message.ifBlank { "更新 SVE 状态失败" }
                    _uiState.update { st ->
                        val inSheet = st.selectedForSheet?.key == item.key
                        st.copy(
                            isSheetBusy = false,
                            sveSheetMessage = msg,
                            sheetFeedback = if (inSheet) msg else st.sheetFeedback,
                            sheetFeedbackIsError = if (inSheet) true else st.sheetFeedbackIsError,
                            snackbarMessage = msg,
                        )
                    }
                }
            }
        }
    }

    /** One-tap fix when the global SVE switch is still off: enables SVE globally then for this app. */
    fun enableGlobalAndAppSve(item: SuperuserAppItem) {
        if (_uiState.value.isSheetBusy) return
        _uiState.update { it.copy(isSheetBusy = true, sveSheetMessage = null, sheetFeedback = null) }
        viewModelScope.launch {
            try {
                when (val globalRes = repository.setSveEnabled(true)) {
                    is BridgeResult.Error -> {
                        val msg = globalRes.message.ifBlank { "开启全局 SVE 失败" }
                        _uiState.update { st ->
                            st.copy(
                                isSheetBusy = false,
                                sveSheetMessage = msg,
                                sheetFeedback = msg,
                                sheetFeedbackIsError = true,
                                snackbarMessage = msg,
                            )
                        }
                        return@launch
                    }
                    is BridgeResult.Success -> {
                        _uiState.update { it.copy(sveGlobalEnabled = true) }
                    }
                }
                when (val uidRes = repository.setSveUid(item.uid, true)) {
                    is BridgeResult.Success -> {
                        val confirmed = uidRes.data.runtime == "confirmed"
                        val effective = if (confirmed) {
                            uidRes.data.view
                        } else {
                            item.uid in effectiveSveUids(repository.sveStatus.value)
                        }
                        val msg = if (confirmed && effective) {
                            "已开启全局 SVE，并为 ${item.appName} 启用 SVE"
                        } else {
                            "已开启全局 SVE，但 ${item.appName} 尚未被内核确认（runtime=${uidRes.data.runtime}，disk=${uidRes.data.disk}）"
                        }
                        _uiState.update { st ->
                            val updatedItems = st.items.map {
                                if (it.uid == item.uid) it.copy(emulatedView = effective) else it
                            }
                            val selected = st.selectedForSheet?.let { sel ->
                                if (sel.uid == item.uid) sel.copy(emulatedView = effective) else sel
                            }
                            st.withDerived(items = updatedItems).copy(
                                isSheetBusy = false,
                                selectedForSheet = selected,
                                sveSheetMessage = msg,
                                sheetFeedback = if (selected?.key == item.key) msg else st.sheetFeedback,
                                sheetFeedbackIsError = if (selected?.key == item.key) !(confirmed && effective) else st.sheetFeedbackIsError,
                                snackbarMessage = msg,
                            )
                        }
                    }
                    is BridgeResult.Error -> {
                        val msg = uidRes.message.ifBlank { "为 ${item.appName} 开启 SVE 失败" }
                        _uiState.update { st ->
                            val inSheet = st.selectedForSheet?.key == item.key
                            st.copy(
                                isSheetBusy = false,
                                sveSheetMessage = msg,
                                sheetFeedback = if (inSheet) msg else st.sheetFeedback,
                                sheetFeedbackIsError = if (inSheet) true else st.sheetFeedbackIsError,
                                snackbarMessage = msg,
                            )
                        }
                    }
                }
            } finally {
                _uiState.update { it.copy(isSheetBusy = false) }
            }
        }
    }

    fun refresh() = refreshInternal(silent = false, forcePackageReload = true)

    fun refreshSilently(force: Boolean = false, forcePackageReload: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force && now - lastSilentRefreshMs < 800L) return
        lastSilentRefreshMs = now
        refreshInternal(silent = true, forcePackageReload = forcePackageReload)
    }

    private fun refreshInternal(silent: Boolean, forcePackageReload: Boolean = false) {
        val gen = ++refreshGeneration
        viewModelScope.launch {
            if (!silent) {
                _uiState.update { st ->
                    st.copy(
                        isLoading = st.items.isEmpty(),
                        isRefreshing = st.items.isNotEmpty(),
                        errorMessage = null,
                    )
                }
            }

            try {
                val (installed, sveStatus, policyRes) = coroutineScope {
                    val installedDef = async { packageLoader.loadInstalledApps(forceRefresh = forcePackageReload) }
                    val sveDef = async { (repository.getSveStatus() as? BridgeResult.Success)?.data }
                    val policyDef = async { repository.getPolicyList() }
                    Triple(installedDef.await(), sveDef.await(), policyDef.await())
                }
                if (gen != refreshGeneration) return@launch

                val sveGlobal = sveStatus?.enabled ?: false
                val sveUids = effectiveSveUids(sveStatus)
                val isMock = false
                val currentUserId = packageLoader.currentUserId

                when (policyRes) {
                    is BridgeResult.Success -> {
                        val existingItems = _uiState.value.items
                        val (sorted, staleUninstalledAllowed) = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Default) {
                            val existingByKey = existingItems.associateBy { it.key }
                            val rulesByKey = policyRes.data.associateBy { "${it.uid}:${it.packageName}" }
                            val merged = ArrayList<SuperuserAppItem>(installed.size + 8)
                            val seenKeys = HashSet<String>(installed.size * 2)

                            for (app in installed) {
                                if (isManagerPackage(app.packageName)) continue
                                val k = "${app.uid}:${app.packageName}"
                                seenKeys.add(k)
                                val rule = rulesByKey[k]
                                val prev = existingByKey[k]
                                val allowed = rule?.allowed ?: false
                                merged.add(
                                    SuperuserAppItem(
                                        uid = app.uid,
                                        packageName = app.packageName,
                                        appName = app.label,
                                        isSystemApp = app.isSystemApp,
                                        allowed = allowed,
                                        capsMask = rule?.capsMask ?: CapabilityCatalog.PRESET_FULL_ROOT,
                                        hasPolicyRecord = rule != null,
                                        replayState = rule?.replayState,
                                        emulatedView = app.uid in sveUids,
                                        shakeCount = prev?.shakeCount ?: 0,
                                        isSynthetic = false,
                                        promotedAtMs = if (allowed) prev?.promotedAtMs ?: 0L else 0L,
                                    ),
                                )
                            }

                            val stale = mutableListOf<PolicyRule>()
                            for (rule in policyRes.data) {
                                if (isManagerPackage(rule.packageName)) continue
                                val k = "${rule.uid}:${rule.packageName}"
                                if (k !in seenKeys) {
                                    if (shouldSynthesizeUninstalledRule(rule, isMock, currentUserId)) {
                                        val prev = existingByKey[k]
                                        merged.add(
                                            ruleToSyntheticItem(
                                                rule = rule,
                                                sveUids = sveUids,
                                                promotedAtMs = if (rule.allowed) prev?.promotedAtMs ?: 0L else 0L,
                                                shakeCount = prev?.shakeCount ?: 0,
                                            ),
                                        )
                                    } else if (!isMock && rule.uid >= 10_000 && rule.uid / 100_000 == currentUserId && rule.allowed) {
                                        stale.add(rule)
                                    }
                                }
                            }

                            sortSuperuserItems(merged) to stale
                        }

                        if (staleUninstalledAllowed.isNotEmpty() && installed.count { !isManagerPackage(it.packageName) } >= 5) {
                            viewModelScope.launch {
                                for (stale in staleUninstalledAllowed) {
                                    repository.removePolicy(stale.uid, stale.packageName)
                                }
                                repository.reconcilePolicies()
                            }
                        }

                        appIconCache?.prewarm(
                            scope = viewModelScope,
                            packageNames = sorted.asSequence().filter { !it.isSystemApp }.take(28).map { it.packageName }.toList(),
                        )
                        _uiState.update { st ->
                            st.withDerived(items = sorted).copy(
                                isLoading = false,
                                isRefreshing = false,
                                sveGlobalEnabled = sveGlobal,
                                errorMessage = null,
                                selectedForSheet = st.selectedForSheet?.let { sel ->
                                    sorted.firstOrNull { it.key == sel.key } ?: sel
                                },
                            )
                        }
                    }
                    is BridgeResult.Error -> {
                        _uiState.update {
                            it.copy(
                                isLoading = false,
                                isRefreshing = false,
                                errorMessage = if (it.items.isEmpty()) policyRes.message else null,
                                snackbarMessage = if (it.items.isNotEmpty()) policyRes.message else null,
                            )
                        }
                    }
                }
            } finally {
                if (gen == refreshGeneration) {
                    _uiState.update { it.copy(isLoading = false, isRefreshing = false) }
                }
            }
        }
    }

    fun updateSearch(query: String) {
        _uiState.update { it.withDerived(searchQuery = query) }
    }

    fun selectFilter(filter: AppFilter) {
        _uiState.update { it.withDerived(selectedFilter = filter) }
    }

    fun toggleAllowed(item: SuperuserAppItem, newAllowed: Boolean) {
        val currentState = _uiState.value
        if (item.key in currentState.busyKeys) return
        val previousItem = currentState.items.firstOrNull { it.key == item.key } ?: item
        val promoted = newAllowed && !previousItem.allowed
        val demoted = !newAllowed && previousItem.allowed
        val nowMs = if (promoted) System.currentTimeMillis() else if (newAllowed) previousItem.promotedAtMs else 0L
        val effectiveMask = previousItem.capsMask.takeIf { CapabilityCatalog.isEnforced(it) }
            ?: CapabilityCatalog.PRESET_FULL_ROOT

        // When turning Root OFF, keep the row in place for 260ms so the switch & accent bar
        // animate smoothly before the list gracefully glides it down to its demoted slot.
        _uiState.update { st ->
            val updated = st.items.map {
                if (it.key == item.key) {
                    it.copy(
                        allowed = newAllowed,
                        hasPolicyRecord = true,
                        promotedAtMs = nowMs,
                    )
                } else {
                    it
                }
            }
            val nextItems = if (demoted) updated else sortSuperuserItems(updated)
            val nextSelected = st.selectedForSheet?.let { sel ->
                if (sel.key == item.key) {
                    sel.copy(
                        allowed = newAllowed,
                        hasPolicyRecord = true,
                        promotedAtMs = nowMs,
                    )
                } else {
                    sel
                }
            }
            st.withDerived(items = nextItems).copy(
                busyKeys = st.busyKeys + item.key,
                selectedForSheet = nextSelected,
                scrollToTopEvent = if (promoted) st.scrollToTopEvent + 1 else st.scrollToTopEvent,
                recentlyPromotedKey = if (promoted) item.key else st.recentlyPromotedKey,
                recentlyPromotedSeq = if (promoted) st.recentlyPromotedSeq + 1 else st.recentlyPromotedSeq,
            )
        }

        if (demoted) {
            viewModelScope.launch {
                delay(260L)
                _uiState.update { st ->
                    val stillOff = st.items.firstOrNull { it.key == item.key }?.allowed == false
                    if (stillOff) st.withDerived(items = sortSuperuserItems(st.items)) else st
                }
            }
        }

        viewModelScope.launch {
            try {
                when (
                    val res = repository.setPolicy(
                        uid = previousItem.uid,
                        packageName = previousItem.packageName,
                        allowed = newAllowed,
                        capsMask = effectiveMask,
                    )
                ) {
                    is BridgeResult.Success -> {
                        val r = res.data
                        val needsSort = r.rule.allowed != newAllowed
                        updateItem(item.key, resort = needsSort) {
                            it.copy(
                                allowed = r.rule.allowed,
                                capsMask = r.rule.capsMask,
                                hasPolicyRecord = true,
                                replayState = r.rule.replayState,
                                replayReason = if (r.pendingRevoke) "运行期撤销待确认" else null,
                                promotedAtMs = if (r.rule.allowed) it.promotedAtMs else 0L,
                            )
                        }
                        val msg = "${previousItem.appName}：" + r.message
                        _uiState.update { st ->
                            val inSheet = st.selectedForSheet?.key == item.key
                            st.copy(
                                snackbarMessage = msg,
                                sheetFeedback = if (inSheet) msg else st.sheetFeedback,
                                sheetFeedbackIsError = if (inSheet) r.pendingRevoke else st.sheetFeedbackIsError,
                            )
                        }
                    }
                    is BridgeResult.Error -> {
                        val unconfirmed = res.message.contains("待确认") ||
                            res.message.contains("待核对") ||
                            res.message.contains("运行期")
                        updateItem(item.key, resort = true) {
                            it.copy(
                                allowed = previousItem.allowed,
                                hasPolicyRecord = previousItem.hasPolicyRecord,
                                promotedAtMs = previousItem.promotedAtMs,
                                shakeCount = it.shakeCount + 1,
                                replayState = if (unconfirmed) "unconfirmed" else previousItem.replayState,
                                replayReason = if (unconfirmed) res.message else previousItem.replayReason,
                            )
                        }
                        _uiState.update { st ->
                            val inSheet = st.selectedForSheet?.key == item.key
                            st.copy(
                                snackbarMessage = res.message,
                                sheetFeedback = if (inSheet) res.message else st.sheetFeedback,
                                sheetFeedbackIsError = if (inSheet) true else st.sheetFeedbackIsError,
                            )
                        }
                    }
                }
            } finally {
                _uiState.update { it.copy(busyKeys = it.busyKeys - item.key) }
            }
        }
    }

    /**
     * Updates capability mask immediately in UI state, and if the app currently has Root allowed
     * and the mask is enforced, persists directly to the kernel without closing the detail sheet.
     */
    fun updateCapabilitiesImmediate(item: SuperuserAppItem, capsMask: Long) {
        val currentState = _uiState.value
        val currentItem = currentState.items.firstOrNull { it.key == item.key } ?: item
        if (currentItem.capsMask == capsMask) return
        if (currentItem.allowed && item.key in currentState.busyKeys) return

        val previousMask = currentItem.capsMask
        val previousReplayState = currentItem.replayState
        val previousReplayReason = currentItem.replayReason

        updateItem(item.key, resort = false) { it.copy(capsMask = capsMask) }

        if (!currentItem.allowed || !CapabilityCatalog.isEnforced(capsMask)) {
            return
        }

        _uiState.update { it.copy(busyKeys = it.busyKeys + item.key) }
        viewModelScope.launch {
            try {
                when (
                    val res = repository.setPolicy(
                        uid = currentItem.uid,
                        packageName = currentItem.packageName,
                        allowed = true,
                        capsMask = capsMask,
                    )
                ) {
                    is BridgeResult.Success -> {
                        val r = res.data
                        updateItem(item.key, resort = false) {
                            it.copy(
                                allowed = r.rule.allowed,
                                capsMask = r.rule.capsMask,
                                hasPolicyRecord = true,
                                replayState = r.rule.replayState,
                                replayReason = if (r.pendingRevoke) "运行期撤销待确认" else null,
                            )
                        }
                        val msg = "${currentItem.appName}：" + r.message
                        _uiState.update { st ->
                            val inSheet = st.selectedForSheet?.key == item.key
                            st.copy(
                                snackbarMessage = msg,
                                sheetFeedback = if (inSheet) msg else st.sheetFeedback,
                                sheetFeedbackIsError = if (inSheet) r.pendingRevoke else st.sheetFeedbackIsError,
                            )
                        }
                    }
                    is BridgeResult.Error -> {
                        updateItem(item.key, resort = false) {
                            it.copy(
                                capsMask = previousMask,
                                replayState = previousReplayState,
                                replayReason = previousReplayReason,
                                shakeCount = it.shakeCount + 1,
                            )
                        }
                        _uiState.update { st ->
                            val inSheet = st.selectedForSheet?.key == item.key
                            st.copy(
                                snackbarMessage = res.message,
                                sheetFeedback = if (inSheet) res.message else st.sheetFeedback,
                                sheetFeedbackIsError = if (inSheet) true else st.sheetFeedbackIsError,
                            )
                        }
                    }
                }
            } finally {
                _uiState.update { it.copy(busyKeys = it.busyKeys - item.key) }
            }
        }
    }

    /** Explicit reconciliation: replays persisted rules and revokes stale entries; results are shown per item. */
    fun syncPolicies() {
        if (_uiState.value.isSyncing) return
        viewModelScope.launch {
            _uiState.update { it.copy(isSyncing = true) }
            when (val res = repository.reconcilePolicies()) {
                is BridgeResult.Success -> {
                    val r = res.data
                    _uiState.update { state ->
                        val updatedItems = state.items.map { item ->
                            item.copy(
                                replayState = r.states[item.uid] ?: item.replayState,
                                replayReason = r.reasons[item.uid],
                            )
                        }
                        state.withDerived(items = updatedItems).copy(
                            isSyncing = false,
                            snackbarMessage = when {
                                r.aborted -> "账本损坏，已中止同步（未改动运行期）"
                                r.rejected > 0 || r.failed > 0 || r.revokeFailed > 0 ->
                                    "部分同步完成：生效 ${r.applied}，被拒 ${r.rejected}，失败 ${r.failed}，" +
                                        "撤销 ${r.revoked}，撤销失败 ${r.revokeFailed}"
                                else -> "同步完成：生效 ${r.applied}，撤销 ${r.revoked}"
                            },
                        )
                    }
                }
                is BridgeResult.Error -> {
                    _uiState.update { it.copy(isSyncing = false, snackbarMessage = res.message) }
                }
            }
        }
    }

    fun openCapConfig(item: SuperuserAppItem) {
        _uiState.update {
            it.copy(
                selectedForSheet = item,
                sveSheetMessage = null,
                sheetFeedback = null,
                sheetFeedbackIsError = false,
            )
        }
        viewModelScope.launch { repository.getSveStatus() }
    }

    fun dismissCapConfig() {
        _uiState.update {
            it.copy(
                selectedForSheet = null,
                sveSheetMessage = null,
                sheetFeedback = null,
                sheetFeedbackIsError = false,
            )
        }
    }

    fun saveCapabilities(
        item: SuperuserAppItem,
        allowed: Boolean,
        capsMask: Long,
        dismissSheet: Boolean = false,
    ) {
        if (item.key in _uiState.value.busyKeys) return
        viewModelScope.launch {
            _uiState.update { it.copy(isSheetBusy = true, busyKeys = it.busyKeys + item.key) }
            try {
                when (
                    val res = repository.setPolicy(
                        uid = item.uid,
                        packageName = item.packageName,
                        allowed = allowed,
                        capsMask = capsMask,
                    )
                ) {
                    is BridgeResult.Success -> {
                        val r = res.data
                        val promoted = r.rule.allowed && !item.allowed
                        val promotedAt = when {
                            promoted -> System.currentTimeMillis()
                            r.rule.allowed -> item.promotedAtMs
                            else -> 0L
                        }
                        _uiState.update { st ->
                            val updated = st.items.map {
                                if (it.key == item.key) {
                                    it.copy(
                                        allowed = r.rule.allowed,
                                        capsMask = r.rule.capsMask,
                                        hasPolicyRecord = true,
                                        replayState = r.rule.replayState,
                                        replayReason = if (r.pendingRevoke) "运行期撤销待确认" else null,
                                        promotedAtMs = promotedAt,
                                    )
                                } else {
                                    it
                                }
                            }
                            val sorted = sortSuperuserItems(updated)
                            val nextSelected = if (dismissSheet) {
                                null
                            } else {
                                st.selectedForSheet?.let { sel ->
                                    if (sel.key == item.key) {
                                        sorted.firstOrNull { it.key == item.key } ?: sel
                                    } else {
                                        sel
                                    }
                                }
                            }
                            st.withDerived(items = sorted).copy(
                                isSheetBusy = false,
                                selectedForSheet = nextSelected,
                                sheetFeedback = if (st.selectedForSheet?.key == item.key) "${item.appName}：" + r.message else st.sheetFeedback,
                                sheetFeedbackIsError = if (st.selectedForSheet?.key == item.key) r.pendingRevoke else st.sheetFeedbackIsError,
                                snackbarMessage = "${item.appName}：" + r.message,
                                scrollToTopEvent = if (promoted) st.scrollToTopEvent + 1 else st.scrollToTopEvent,
                                recentlyPromotedKey = if (promoted) item.key else st.recentlyPromotedKey,
                                recentlyPromotedSeq = if (promoted) st.recentlyPromotedSeq + 1 else st.recentlyPromotedSeq,
                            )
                        }
                    }
                    is BridgeResult.Error -> {
                        updateItem(item.key, resort = false) { it.copy(shakeCount = it.shakeCount + 1) }
                        _uiState.update { st ->
                            val inSheet = st.selectedForSheet?.key == item.key
                            st.copy(
                                isSheetBusy = false,
                                snackbarMessage = res.message,
                                sheetFeedback = if (inSheet) res.message else st.sheetFeedback,
                                sheetFeedbackIsError = if (inSheet) true else st.sheetFeedbackIsError,
                            )
                        }
                    }
                }
            } finally {
                _uiState.update { it.copy(isSheetBusy = false, busyKeys = it.busyKeys - item.key) }
            }
        }
    }

    fun removePolicy(item: SuperuserAppItem) {
        viewModelScope.launch {
            _uiState.update { it.copy(isSheetBusy = true) }
            when (val res = repository.removePolicy(item.uid, item.packageName)) {
                is BridgeResult.Success -> {
                    val r = res.data
                    _uiState.update { st ->
                        val updated = if (item.isSynthetic && !r.pendingRevoke) {
                            st.items.filterNot { it.key == item.key }
                        } else {
                            st.items.map {
                                if (it.key == item.key) {
                                    it.copy(
                                        allowed = false,
                                        capsMask = CapabilityCatalog.PRESET_FULL_ROOT,
                                        hasPolicyRecord = r.pendingRevoke,
                                        replayState = r.rule.replayState,
                                        replayReason = if (r.pendingRevoke) "运行期撤销待确认" else null,
                                        promotedAtMs = 0L,
                                    )
                                } else {
                                    it
                                }
                            }
                        }
                        st.withDerived(items = sortSuperuserItems(updated)).copy(
                            isSheetBusy = false,
                            selectedForSheet = null,
                            sheetFeedback = if (st.selectedForSheet?.key == item.key) "${item.appName}：" + r.message else st.sheetFeedback,
                            sheetFeedbackIsError = if (st.selectedForSheet?.key == item.key) r.pendingRevoke else st.sheetFeedbackIsError,
                            snackbarMessage = "${item.appName}：" + r.message,
                        )
                    }
                }
                is BridgeResult.Error -> {
                    val unconfirmed = res.message.contains("待确认") ||
                        res.message.contains("待核对") ||
                        res.message.contains("运行期")
                    updateItem(item.key, resort = false) {
                        it.copy(
                            replayState = if (unconfirmed) "unconfirmed" else it.replayState,
                            replayReason = if (unconfirmed) res.message else it.replayReason,
                        )
                    }
                    _uiState.update { st ->
                        val inSheet = st.selectedForSheet?.key == item.key
                        st.copy(
                            isSheetBusy = false,
                            sheetFeedback = if (inSheet) res.message else st.sheetFeedback,
                            sheetFeedbackIsError = if (inSheet) true else st.sheetFeedbackIsError,
                            snackbarMessage = res.message,
                        )
                    }
                }
            }
        }
    }

    fun clearSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    private fun updateItem(
        key: String,
        resort: Boolean = false,
        transform: (SuperuserAppItem) -> SuperuserAppItem,
    ) {
        _uiState.update { state ->
            val mapped = state.items.map { if (it.key == key) transform(it) else it }
            val finalList = if (resort) sortSuperuserItems(mapped) else mapped
            val updatedSheet = state.selectedForSheet?.let { sheet ->
                if (sheet.key == key) transform(sheet) else sheet
            }
            state.withDerived(items = finalList).copy(selectedForSheet = updatedSheet)
        }
    }

    private fun ruleToSyntheticItem(
        rule: PolicyRule,
        sveUids: Set<Int> = emptySet(),
        promotedAtMs: Long = 0L,
        shakeCount: Int = 0,
    ): SuperuserAppItem {
        val display = rule.packageName.substringAfterLast('.').replaceFirstChar { it.uppercase() }
        return SuperuserAppItem(
            uid = rule.uid,
            packageName = rule.packageName,
            appName = display,
            isSystemApp = rule.uid < 10000 || rule.kind == "system",
            allowed = rule.allowed,
            capsMask = rule.capsMask,
            hasPolicyRecord = true,
            replayState = rule.replayState,
            emulatedView = rule.uid in sveUids,
            shakeCount = shakeCount,
            isSynthetic = true,
            promotedAtMs = promotedAtMs,
        )
    }
}
