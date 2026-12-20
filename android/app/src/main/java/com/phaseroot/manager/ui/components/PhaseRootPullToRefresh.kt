// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.components

import androidx.compose.foundation.layout.BoxScope
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.pulltorefresh.PullToRefreshDefaults
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import com.phaseroot.manager.ui.theme.PhaseRootThemeTokens
import kotlinx.coroutines.delay

/**
 * Bulletproof PullToRefreshBox wrapper for fast local-daemon / IPC refreshes:
 * - Guarantees a minimum 280ms `effectiveRefreshing = true` window so fast <10ms local refreshes
 *   never conflate `false -> true -> false` and leave the Material3 indicator stuck at threshold.
 * - Explicitly animates hidden whenever `!effectiveRefreshing && !state.isAnimating && distanceFraction > 0f`.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PhaseRootPullToRefreshBox(
    isRefreshing: Boolean,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier,
    contentAlignment: Alignment = Alignment.TopStart,
    content: @Composable BoxScope.() -> Unit,
) {
    val colors = PhaseRootThemeTokens.colors
    val state = rememberPullToRefreshState()
    var pendingTrigger by remember { mutableStateOf(false) }
    var triggerSeq by remember { mutableIntStateOf(0) }

    val effectiveRefreshing = isRefreshing || pendingTrigger

    LaunchedEffect(triggerSeq) {
        if (triggerSeq > 0) {
            delay(280L)
            pendingTrigger = false
        }
    }

    LaunchedEffect(effectiveRefreshing, state.isAnimating) {
        if (!effectiveRefreshing && !state.isAnimating && state.distanceFraction > 0f) {
            state.animateToHidden()
        }
    }

    PullToRefreshBox(
        isRefreshing = effectiveRefreshing,
        onRefresh = {
            pendingTrigger = true
            triggerSeq++
            onRefresh()
        },
        modifier = modifier,
        state = state,
        contentAlignment = contentAlignment,
        indicator = {
            PullToRefreshDefaults.Indicator(
                state = state,
                isRefreshing = effectiveRefreshing,
                modifier = Modifier.align(Alignment.TopCenter),
                containerColor = colors.surface2,
                color = colors.primary,
            )
        },
        content = content,
    )
}
