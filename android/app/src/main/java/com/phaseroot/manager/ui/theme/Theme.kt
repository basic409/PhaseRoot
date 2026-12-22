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
    primaryContainer = DarkPrimaryBg,
    onPrimaryContainer = DarkPrimaryText,
    secondary = DarkStatusMuted,
    onSecondary = DarkTextPrimary,
    background = DarkSurface0,
    onBackground = DarkTextPrimary,
    surface = DarkSurface1,
    onSurface = DarkTextPrimary,
    surfaceVariant = DarkSurface2,
    onSurfaceVariant = DarkTextSecondary,
    outline = DarkOutlineSubtle,
    outlineVariant = DarkDivider,
    error = DarkStatusDanger,
    onError = DarkTextPrimary,
)

private val LightMaterialScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    primaryContainer = LightPrimaryBg,
    onPrimaryContainer = LightPrimaryText,
    secondary = LightStatusMuted,
    onSecondary = LightOnPrimary,
    background = LightSurface0,
    onBackground = LightTextPrimary,
    surface = LightSurface1,
    onSurface = LightTextPrimary,
    surfaceVariant = LightSurface2,
    onSurfaceVariant = LightTextSecondary,
    outline = LightOutlineSubtle,
    outlineVariant = LightDivider,
    error = LightStatusDanger,
    onError = LightOnPrimary,
)

val PhaseRootShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

object PhaseRootThemeTokens {
    val colors: PhaseRootColors
        @Composable get() = LocalPhaseRootColors.current
}

/**
 * Ant Design 5.x palette (Dark / Light / System) with instant semantic token switching.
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
    val materialScheme = if (darkTheme) DarkMaterialScheme else LightMaterialScheme

    CompositionLocalProvider(
        LocalPhaseRootColors provides targetColors,
    ) {
        MaterialTheme(
            colorScheme = materialScheme,
            typography = PhaseRootTypography,
            shapes = PhaseRootShapes,
            content = content,
        )
    }
}
