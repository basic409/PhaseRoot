// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.motion

import android.content.Context
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.platform.LocalContext

val LocalReducedMotion = staticCompositionLocalOf { false }
val LocalTabVisible = staticCompositionLocalOf { true }

private fun readSystemAnimatorDisabled(context: Context): Boolean {
    val scale = runCatching {
        Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1f,
        )
    }.getOrDefault(1f)
    return scale == 0f
}

/**
 * Observes Android's system-wide "Remove animations" setting (ANIMATOR_DURATION_SCALE == 0f)
 * and combines it with the in-app Reduced Motion preference.
 */
@Composable
fun rememberEffectiveReducedMotion(appReducedMotion: Boolean): Boolean {
    val context = LocalContext.current
    var systemDisabled by remember(context) {
        mutableStateOf(readSystemAnimatorDisabled(context))
    }

    DisposableEffect(context) {
        val observer = object : ContentObserver(Handler(Looper.getMainLooper())) {
            override fun onChange(selfChange: Boolean) {
                systemDisabled = readSystemAnimatorDisabled(context)
            }
        }
        val uri = Settings.Global.getUriFor(Settings.Global.ANIMATOR_DURATION_SCALE)
        runCatching {
            context.contentResolver.registerContentObserver(uri, false, observer)
        }
        onDispose {
            runCatching {
                context.contentResolver.unregisterContentObserver(observer)
            }
        }
    }

    return appReducedMotion || systemDisabled
}
