// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// Graphite (dark) and warm paper (light) with one accent, cyan-teal. Status colours are used
// for marks (rings, dots), never for running text. Every Material role is set here so none of
// Material's default purples can show through.
val Ok = Color(0xFF69DB7C)
val Warn = Color(0xFFF5B942)
val Bad = Color(0xFFFF6B6B)

private val Dark = run {
    val accent = Color(0xFF22B8CF)
    val bg = Color(0xFF0C0D0E)
    val card = Color(0xFF16181A)
    val raised = Color(0xFF1E2124)
    val text = Color(0xFFECEEEF)
    val muted = Color(0xFF8B9398)
    val line = Color(0xFF2A2E31)
    darkColorScheme(
        primary = accent, onPrimary = Color(0xFF04191D),
        primaryContainer = Color(0xFF0E3A42), onPrimaryContainer = Color(0xFFC5F1F8),
        inversePrimary = Color(0xFF0B7285),
        secondary = accent, onSecondary = Color(0xFF04191D),
        secondaryContainer = Color(0xFF0E3A42), onSecondaryContainer = Color(0xFFC5F1F8),
        tertiary = accent, onTertiary = Color(0xFF04191D),
        tertiaryContainer = raised, onTertiaryContainer = text,
        background = bg, onBackground = text,
        surface = card, onSurface = text,
        surfaceVariant = raised, onSurfaceVariant = muted,
        surfaceTint = accent,
        inverseSurface = text, inverseOnSurface = card,
        error = Bad, onError = Color(0xFF2B0A0A),
        errorContainer = Color(0xFF3A1414), onErrorContainer = Color(0xFFFFD6D6),
        outline = Color(0xFF3A4044), outlineVariant = line, scrim = Color.Black,
        surfaceBright = raised, surfaceDim = bg,
        surfaceContainerLowest = bg, surfaceContainerLow = card, surfaceContainer = card,
        surfaceContainerHigh = raised, surfaceContainerHighest = Color(0xFF25292C),
    )
}

private val Light = run {
    val accent = Color(0xFF0B7285)
    val bg = Color(0xFFF4F2EC)
    val card = Color(0xFFFFFFFF)
    val sunk = Color(0xFFEAE7DF)
    val text = Color(0xFF16181A)
    val muted = Color(0xFF5F676B)
    val line = Color(0xFFDDD9CF)
    lightColorScheme(
        primary = accent, onPrimary = Color.White,
        primaryContainer = Color(0xFFD3EEF3), onPrimaryContainer = Color(0xFF07343D),
        inversePrimary = Color(0xFF22B8CF),
        secondary = accent, onSecondary = Color.White,
        secondaryContainer = Color(0xFFD3EEF3), onSecondaryContainer = Color(0xFF07343D),
        tertiary = accent, onTertiary = Color.White,
        tertiaryContainer = sunk, onTertiaryContainer = text,
        background = bg, onBackground = text,
        surface = card, onSurface = text,
        surfaceVariant = sunk, onSurfaceVariant = muted,
        surfaceTint = accent,
        inverseSurface = text, inverseOnSurface = card,
        error = Color(0xFFC92A2A), onError = Color.White,
        errorContainer = Color(0xFFFFE3E3), onErrorContainer = Color(0xFF5C1010),
        outline = Color(0xFFB9B4A8), outlineVariant = line, scrim = Color.Black,
        surfaceBright = card, surfaceDim = sunk,
        surfaceContainerLowest = card, surfaceContainerLow = card, surfaceContainer = card,
        surfaceContainerHigh = sunk, surfaceContainerHighest = line,
    )
}

@Composable
fun UnlistTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}

/** Status colour for a band level from `bandLevel`: 0 low, 1 moderate, 2 high or severe. */
fun levelColor(level: Int) = when (level) { 0 -> Ok; 1 -> Warn; else -> Bad }
