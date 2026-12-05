// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import android.Manifest
import android.net.Uri
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.sovereignedge.unlist.companion.R
import com.sovereignedge.unlist.companion.Subject
import com.sovereignedge.unlist.companion.Tile
import com.sovereignedge.unlist.companion.bandLevel
import java.text.DateFormat
import java.util.Date

/** The native summary: a score per person, the counts, and the way into the dashboard. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(model: AppModel) {
    val s = model.summary
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    PullToRefreshBox(isRefreshing = model.loading, onRefresh = model::refresh, modifier = Modifier.fillMaxSize()) {
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Mark(30.dp)
                Spacer(Modifier.width(10.dp))
                Text("unlist", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                IconButton(onClick = model::settings) { Icon(painterResource(R.drawable.ic_settings), contentDescription = "Settings") }
            }

            model.homeError?.let { message ->
                Panel {
                    Text(message, style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = model::refresh, enabled = !model.loading, modifier = Modifier.align(Alignment.End)) { Text("Try again") }
                }
            }

            if (s != null) {
                if (model.alerts && !model.notificationsAllowed && !model.alertsOffered) AlertsOffer(model)

                if (s.subjects.isEmpty()) {
                    Panel(onClick = { model.open("/subjects/new") }) {
                        Text("No one is set up yet", style = MaterialTheme.typography.titleMedium)
                        Text("Add yourself in the dashboard to start looking for your listings.", style = MaterialTheme.typography.bodyMedium, color = muted)
                    }
                }
                s.subjects.forEach { SubjectCard(it) { model.open("/subjects/" + Uri.encode(it.id)) } }

                Tile.entries.chunked(2).forEach { pair ->
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        pair.forEach { t -> CountTile(t, t.value(s.counts), Modifier.weight(1f)) { model.open(t.path) } }
                    }
                }
            } else if (model.homeError == null) {
                Text("Asking your computer…", style = MaterialTheme.typography.bodyMedium, color = muted, modifier = Modifier.padding(vertical = 24.dp))
            }

            BigButton("Open dashboard") { model.open("/") }

            if (s != null) {
                val at = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(model.updatedAt))
                Text(
                    "From ${model.host} at $at. Pull down to refresh.",
                    style = MaterialTheme.typography.bodySmall, color = muted, modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@Composable
private fun SubjectCard(subject: Subject, onClick: () -> Unit) {
    val level = bandLevel(subject.band, subject.score)
    Panel(onClick = onClick) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ScoreRing(subject.score, levelColor(level))
            Spacer(Modifier.width(16.dp))
            Column {
                Text(subject.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("Exposure score, 0 to 100", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.size(6.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Dot(levelColor(level))
                    Spacer(Modifier.width(8.dp))
                    Text(subject.band.replaceFirstChar { it.uppercase() }.ifBlank { "Unrated" }, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}

@Composable
private fun ScoreRing(score: Int, color: Color) {
    val track = MaterialTheme.colorScheme.outlineVariant
    Box(Modifier.size(84.dp).semantics { contentDescription = "Exposure score $score out of 100" }, contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val w = 8.dp.toPx()
            val at = Offset(w / 2, w / 2)
            val box = Size(size.width - w, size.height - w)
            drawArc(track, 0f, 360f, false, at, box, style = Stroke(w))
            if (score > 0) drawArc(color, -90f, 360f * score / 100f, false, at, box, style = Stroke(w, cap = StrokeCap.Round))
        }
        Text("$score", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun CountTile(tile: Tile, value: Int, modifier: Modifier, onClick: () -> Unit) {
    val scheme = MaterialTheme.colorScheme
    // One accent for "yours to act on"; a status dot for the three that are a verdict.
    val dot = when (tile) {
        Tile.Overdue -> Bad
        Tile.Reappeared -> Warn
        Tile.Removed -> Ok
        else -> null
    }
    val number = when {
        value == 0 -> scheme.onSurfaceVariant
        tile == Tile.Listings || tile == Tile.Accounts || tile == Tile.Approve -> scheme.primary
        else -> scheme.onSurface
    }
    Panel(modifier = modifier, onClick = onClick) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("$value", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold, color = number, modifier = Modifier.weight(1f))
            if (dot != null && value > 0) Dot(dot)
        }
        Text(tile.label, style = MaterialTheme.typography.bodyMedium, color = scheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun Dot(color: Color) {
    Box(Modifier.size(10.dp).background(color, CircleShape))
}

/** Asked here, once there is something on screen to be alerted about, not at first launch. */
@Composable
private fun AlertsOffer(model: AppModel) {
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted -> model.setAlertsOn(granted) }
    Panel {
        Text("Hear when something needs you", style = MaterialTheme.typography.titleMedium)
        Text(
            "This phone can check your computer now and then and notify you when there is a new listing to review, a request to approve, " +
                "an overdue request or a listing that came back. No push service is involved.",
            style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)) {
            TextButton(onClick = { model.setAlertsOn(false) }) { Text("Not now") }
            OutlinedButton(onClick = { if (Build.VERSION.SDK_INT >= 33) ask.launch(Manifest.permission.POST_NOTIFICATIONS) else model.setAlertsOn(true) }) { Text("Turn on alerts") }
        }
    }
}
