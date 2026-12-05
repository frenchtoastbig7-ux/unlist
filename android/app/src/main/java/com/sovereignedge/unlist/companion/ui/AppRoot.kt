// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.key
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.sovereignedge.unlist.companion.R

@Composable
fun AppRoot(model: AppModel, onScreenshots: (Boolean) -> Unit) {
    Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize()) {
        Box(Modifier.windowInsetsPadding(WindowInsets.safeDrawing)) {
            when (val s = model.screen) {
                Screen.Connect -> ConnectScreen(model)
                Screen.Home -> HomeScreen(model)
                is Screen.Dashboard -> key(s) { DashboardScreen(model, s.path) }
                Screen.Settings -> SettingsScreen(model, onScreenshots)
            }
        }
    }
}

/** The one container the screens are built from: a card on the page, hairline border, no shadow. */
@Composable
fun Panel(modifier: Modifier = Modifier, onClick: (() -> Unit)? = null, content: @Composable ColumnScope.() -> Unit) {
    val shape = RoundedCornerShape(16.dp)
    val border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant)
    val body: @Composable () -> Unit = { Column(Modifier.padding(16.dp), content = content) }
    if (onClick != null) {
        Surface(onClick = onClick, modifier = modifier.fillMaxWidth(), shape = shape, border = border, color = MaterialTheme.colorScheme.surface, content = body)
    } else {
        Surface(modifier = modifier.fillMaxWidth(), shape = shape, border = border, color = MaterialTheme.colorScheme.surface, content = body)
    }
}

/** The unlist mark: a page of text with one line redacted. */
@Composable
fun Mark(size: Dp) {
    Image(painterResource(R.drawable.ic_mark), contentDescription = null, modifier = Modifier.size(size))
}
