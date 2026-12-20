// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.unit.dp
import com.phaseroot.manager.data.model.ThemeMode

private val DarkMaterialScheme = darkColorScheme(
    primary = DarkPrimary,
    onPrimary = DarkOnPrimary,
    primaryContainer = DarkSurface2,
    onPrimaryContainer = DarkTextPrimary,
    secondary = DarkStatusMuted,
    onSecondary = DarkTextPrimary,
    background = DarkSurface0,
    onBackground = DarkTextPrimary,
    surface = DarkSurface1,
    onSurface = DarkTextPrimary,
    surfaceVariant = DarkSurface2,
    onSurfaceVariant = DarkTextSecondary,
    outline = DarkOutlineSubtle,
    outlineVariant = DarkOutlineSubtle,
    error = DarkStatusDanger,
    onError = DarkTextPrimary,
)

private val LightMaterialScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    primaryContainer = LightSurface2,
    onPrimaryContainer = LightTextPrimary,
    secondary = LightStatusMuted,
    onSecondary = LightOnPrimary,
    background = LightSurface0,
    onBackground = LightTextPrimary,
    surface = LightSurface1,
    onSurface = LightTextPrimary,
    surfaceVariant = LightSurface2,
    onSurfaceVariant = LightTextSecondary,
    outline = LightOutlineSubtle,
    outlineVariant = LightOutlineSubtle,
    error = LightStatusDanger,
    onError = LightOnPrimary,
)

val PhaseRootShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

object PhaseRootThemeTokens {
    val colors: PhaseRootColors
        @Composable get() = LocalPhaseRootColors.current
}

/**
 * Locked monochrome tactical palette (Dark / Light / System) with smooth color morphing on theme switch.
 */
@Composable
fun PhaseRootTheme(
    themeMode: ThemeMode = ThemeMode.SYSTEM,
    content: @Composable () -> Unit,
) {
    val darkTheme = when (themeMode) {
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
    }
    val targetColors = if (darkTheme) DarkPhaseRootColors else LightPhaseRootColors

    // ui-pro Theme Switch Guard (0ms): pass semantic tokens directly to staticCompositionLocalOf
    // so Dark/Light switching is instantaneous without a 26-frame full-tree recomposition storm.
    val semanticColors = targetColors

    val materialScheme = if (darkTheme) DarkMaterialScheme else LightMaterialScheme

    CompositionLocalProvider(
        LocalPhaseRootColors provides semanticColors,
    ) {
        MaterialTheme(
            colorScheme = materialScheme,
            typography = PhaseRootTypography,
            shapes = PhaseRootShapes,
            content = content,
        )
    }
}
