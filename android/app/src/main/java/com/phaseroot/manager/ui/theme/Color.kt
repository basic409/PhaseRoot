// SPDX-License-Identifier: GPL-2.0-only
package com.phaseroot.manager.ui.theme

import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

// Dark Mode Primitives: Monochrome Obsidian + Signal Emerald
val DarkSurface0 = Color(0xFF09090B)       // Obsidian canvas
val DarkSurface1 = Color(0xFF141419)       // Clean graphite card (tonal lift without wireframe border)
val DarkSurface2 = Color(0xFF1E1E25)       // Inset / segmented track / subtle chip
val DarkDivider = Color(0xFF23232B)        // Hairline inner divider
val DarkOutlineSubtle = Color(0xFF2A2A34)  // Inputs & OutlinedButton borders only
val DarkPrimary = Color(0xFFFAFAFA)        // Stark bone-white primary accent
val DarkOnPrimary = Color(0xFF09090B)
val DarkPrimaryText = Color(0xFFFAFAFA)
val DarkPrimaryBg = Color(0xFF22222A)      // Subtle tonal highlight
val DarkStatusActive = Color(0xFF22C55E)   // Signal emerald
val DarkStatusDegraded = Color(0xFFF59E0B) // Signal amber
val DarkStatusDanger = Color(0xFFEF4444)   // Signal crimson
val DarkStatusMuted = Color(0xFF71717A)
val DarkTextPrimary = Color(0xFFFAFAFA)
val DarkTextSecondary = Color(0xFFA1A1AA)
val DarkCardShadow = Color(0x40000000)
val DarkControlTrackOff = Color(0xFF2E2E38)
val TerminalSurfaceDark = Color(0xFF060709)

// Light Mode Primitives: Warm Stone Canvas + Pure White Cards + Deep Obsidian Ink
val LightSurface0 = Color(0xFFEFEEEB)      // Slightly deeper warm stone canvas so white cards float crisply
val LightSurface1 = Color(0xFFFFFFFF)      // Pure white card surface
val LightSurface2 = Color(0xFFE7E6E2)      // Warm stone inset / segmented track
val LightDivider = Color(0xFFEAE9E5)       // Hairline inner divider
val LightOutlineSubtle = Color(0xFFDAD9D4) // Inputs & OutlinedButton borders only
val LightPrimary = Color(0xFF111114)       // Deep obsidian ink
val LightOnPrimary = Color(0xFFFAFAFA)
val LightPrimaryText = Color(0xFF111114)
val LightPrimaryBg = Color(0xFFEAE9E5)     // Clean warm neutral highlight
val LightStatusActive = Color(0xFF15803D)  // Deep emerald
val LightStatusDegraded = Color(0xFFB45309)// Warm amber
val LightStatusDanger = Color(0xFFDC2626)  // Crimson
val LightStatusMuted = Color(0xFF71717A)
val LightTextPrimary = Color(0xFF111114)
val LightTextSecondary = Color(0xFF52525B)
val LightCardShadow = Color(0x10000000)    // Whisper-soft ambient shadow
val LightControlTrackOff = Color(0xFFD4D4D8)

// Layer 2: Semantic Token Bundle
@Immutable
data class PhaseRootColors(
    val surface0: Color,
    val surface1: Color,
    val surface2: Color,
    val divider: Color,
    val outlineSubtle: Color,
    val primary: Color,
    val onPrimary: Color,
    val primaryText: Color,
    val primaryBg: Color,
    val statusActive: Color,
    val statusDegraded: Color,
    val statusDanger: Color,
    val statusMuted: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val cardShadow: Color,
    val controlTrackOff: Color,
    val terminalBg: Color,
    val terminalText: Color,
    val terminalError: Color,
    val isDark: Boolean,
)

val DarkPhaseRootColors = PhaseRootColors(
    surface0 = DarkSurface0,
    surface1 = DarkSurface1,
    surface2 = DarkSurface2,
    divider = DarkDivider,
    outlineSubtle = DarkOutlineSubtle,
    primary = DarkPrimary,
    onPrimary = DarkOnPrimary,
    primaryText = DarkPrimaryText,
    primaryBg = DarkPrimaryBg,
    statusActive = DarkStatusActive,
    statusDegraded = DarkStatusDegraded,
    statusDanger = DarkStatusDanger,
    statusMuted = DarkStatusMuted,
    textPrimary = DarkTextPrimary,
    textSecondary = DarkTextSecondary,
    cardShadow = DarkCardShadow,
    controlTrackOff = DarkControlTrackOff,
    terminalBg = TerminalSurfaceDark,
    terminalText = Color(0xFFE4E4E7),
    terminalError = Color(0xFFFCA5A5),
    isDark = true,
)

val LightPhaseRootColors = PhaseRootColors(
    surface0 = LightSurface0,
    surface1 = LightSurface1,
    surface2 = LightSurface2,
    divider = LightDivider,
    outlineSubtle = LightOutlineSubtle,
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    primaryText = LightPrimaryText,
    primaryBg = LightPrimaryBg,
    statusActive = LightStatusActive,
    statusDegraded = LightStatusDegraded,
    statusDanger = LightStatusDanger,
    statusMuted = LightStatusMuted,
    textPrimary = LightTextPrimary,
    textSecondary = LightTextSecondary,
    cardShadow = LightCardShadow,
    controlTrackOff = LightControlTrackOff,
    terminalBg = Color(0xFF09090B),
    terminalText = Color(0xFFE4E4E7),
    terminalError = Color(0xFFFCA5A5),
    isDark = false,
)

val LocalPhaseRootColors = staticCompositionLocalOf { DarkPhaseRootColors }
