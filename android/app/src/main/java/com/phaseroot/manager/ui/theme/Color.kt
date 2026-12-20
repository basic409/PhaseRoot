// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

// Layer 1: Monochrome Tactical Instrument Primitives (Dark Default)
val DarkSurface0 = Color(0xFF09090B)      // Obsidian canvas
val DarkSurface1 = Color(0xFF121216)      // Primary graphite card
val DarkSurface2 = Color(0xFF1B1B21)      // Sheet / inset / input surface
val DarkOutlineSubtle = Color(0xFF27272F) // Crisp 1dp architectural hairline
val DarkPrimary = Color(0xFFFAFAFA)       // Stark bone-white primary accent
val DarkOnPrimary = Color(0xFF09090B)     // Deep ink on bone-white CTA
val DarkStatusActive = Color(0xFF22C55E)  // Signal emerald (kernel active)
val DarkStatusDegraded = Color(0xFFF59E0B)// Signal amber (unpaired / mock)
val DarkStatusDanger = Color(0xFFEF4444)  // Signal crimson (revoke / auth error)
val DarkStatusMuted = Color(0xFF71717A)   // Muted zinc
val DarkTextPrimary = Color(0xFFFAFAFA)
val DarkTextSecondary = Color(0xFFA1A1AA)
val TerminalSurfaceDark = Color(0xFF060709)

// Light Mode Primitives (Warm Alabaster + Deep Obsidian Ink)
val LightSurface0 = Color(0xFFF5F5F4)
val LightSurface1 = Color(0xFFFFFFFF)
val LightSurface2 = Color(0xFFECECE9)
val LightOutlineSubtle = Color(0xFFE0E0DC)
val LightPrimary = Color(0xFF111114)
val LightOnPrimary = Color(0xFFFAFAFA)
val LightStatusActive = Color(0xFF15803D)
val LightStatusDegraded = Color(0xFFB45309)
val LightStatusDanger = Color(0xFFDC2626)
val LightStatusMuted = Color(0xFF71717A)
val LightTextPrimary = Color(0xFF111114)
val LightTextSecondary = Color(0xFF52525B)

// Layer 2: Semantic Token Bundle
@Immutable
data class PhaseRootColors(
    val surface0: Color,
    val surface1: Color,
    val surface2: Color,
    val outlineSubtle: Color,
    val primary: Color,
    val onPrimary: Color,
    val statusActive: Color,
    val statusDegraded: Color,
    val statusDanger: Color,
    val statusMuted: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val terminalBg: Color,
    val terminalText: Color,
    val terminalError: Color,
    val isDark: Boolean,
)

val DarkPhaseRootColors = PhaseRootColors(
    surface0 = DarkSurface0,
    surface1 = DarkSurface1,
    surface2 = DarkSurface2,
    outlineSubtle = DarkOutlineSubtle,
    primary = DarkPrimary,
    onPrimary = DarkOnPrimary,
    statusActive = DarkStatusActive,
    statusDegraded = DarkStatusDegraded,
    statusDanger = DarkStatusDanger,
    statusMuted = DarkStatusMuted,
    textPrimary = DarkTextPrimary,
    textSecondary = DarkTextSecondary,
    terminalBg = TerminalSurfaceDark,
    terminalText = Color(0xFFE4E4E7),
    terminalError = Color(0xFFFCA5A5),
    isDark = true,
)

val LightPhaseRootColors = PhaseRootColors(
    surface0 = LightSurface0,
    surface1 = LightSurface1,
    surface2 = LightSurface2,
    outlineSubtle = LightOutlineSubtle,
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    statusActive = LightStatusActive,
    statusDegraded = LightStatusDegraded,
    statusDanger = LightStatusDanger,
    statusMuted = LightStatusMuted,
    textPrimary = LightTextPrimary,
    textSecondary = LightTextSecondary,
    terminalBg = Color(0xFF09090B),
    terminalText = Color(0xFFE4E4E7),
    terminalError = Color(0xFFFCA5A5),
    isDark = false,
)

val LocalPhaseRootColors = staticCompositionLocalOf { DarkPhaseRootColors }
