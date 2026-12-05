// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import android.Manifest
import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.sovereignedge.unlist.companion.BuildConfig
import com.sovereignedge.unlist.companion.PollJob
import com.sovereignedge.unlist.companion.R
import java.text.DateFormat
import java.util.Date

@Composable
fun SettingsScreen(model: AppModel, onScreenshots: (Boolean) -> Unit) {
    val muted = MaterialTheme.colorScheme.onSurfaceVariant
    var confirmUnpair by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted -> model.setAlertsOn(granted) }
    BackHandler { model.home() }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(Modifier.fillMaxWidth().padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = model::home) { Icon(painterResource(R.drawable.ic_arrow_back), contentDescription = "Back") }
            Text("Settings", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
        }

        Panel {
            Heading("This phone")
            Fact("Paired with", model.host)
            Fact("Known there as", model.device)
            Spacer(Modifier.height(12.dp))
            OutlinedButton(onClick = { confirmUnpair = true }) { Text("Unpair this device", color = MaterialTheme.colorScheme.error) }
        }

        Panel {
            Heading("Alerts")
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Notify me when something new needs review", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f).padding(end = 12.dp))
                Switch(
                    checked = model.alerts && model.notificationsAllowed,
                    onCheckedChange = { on ->
                        if (on && !model.notificationsAllowed && Build.VERSION.SDK_INT >= 33) ask.launch(Manifest.permission.POST_NOTIFICATIONS) else model.setAlertsOn(on)
                    },
                )
            }
            if (model.alertsOffered && !model.notificationsAllowed) {
                Text(
                    "Android is not letting unlist show notifications. If the switch does not ask, allow them for unlist in the phone's own settings.",
                    style = MaterialTheme.typography.bodySmall, color = muted,
                )
            }
            Spacer(Modifier.height(8.dp))
            Text("How often to check", style = MaterialTheme.typography.bodyMedium, color = muted)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                PollJob.INTERVALS.forEach { minutes ->
                    FilterChip(
                        selected = model.interval == minutes, enabled = model.alerts && model.notificationsAllowed,
                        onClick = { model.chooseInterval(minutes) },
                        label = { Text(if (minutes < 60) "$minutes min" else if (minutes == 60) "1 hour" else "${minutes / 60} hours") },
                    )
                }
            }
            val last = model.lastCheck
            Text(
                "The phone asks your computer directly; there is no push service. Android may stretch the interval to save battery." +
                    if (last > 0) " Last answer: ${DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(last))}." else "",
                style = MaterialTheme.typography.bodySmall, color = muted,
            )
        }

        if (BuildConfig.DEBUG) {
            Panel {
                Heading("Debug build")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Allow screenshots", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                    Switch(checked = model.screenshots, onCheckedChange = { model.screenshots = it; onScreenshots(it) })
                }
                Text("Release builds have no such switch: the screen always stays out of screenshots and the recents view.", style = MaterialTheme.typography.bodySmall, color = muted)
            }
        }

        Panel {
            Heading("About")
            Row(verticalAlignment = Alignment.CenterVertically) {
                Mark(36.dp)
                Column(Modifier.padding(start = 12.dp)) {
                    Text("unlist for Android ${BuildConfig.VERSION_NAME}", style = MaterialTheme.typography.bodyLarge)
                    Text("An Edge Labs product", style = MaterialTheme.typography.bodyMedium, color = muted)
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                "This app keeps no copy of your data: it shows what your own computer sends, and remembers only the pairing and the last four counts so it can tell when one goes up.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(Modifier.height(10.dp))
            Text("© 2026 Sovereign Edge Inc. Released under the MIT licence.", style = MaterialTheme.typography.bodySmall, color = muted)
        }
    }

    if (confirmUnpair) {
        AlertDialog(
            onDismissRequest = { confirmUnpair = false },
            title = { Text("Unpair this device?") },
            text = {
                Text("The token is deleted from this phone straight away. The computer still lists “${model.device}” until you remove it there: Settings, Paired devices.")
            },
            confirmButton = { TextButton(onClick = { confirmUnpair = false; model.unpair() }) { Text("Unpair", color = MaterialTheme.colorScheme.error) } },
            dismissButton = { TextButton(onClick = { confirmUnpair = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(bottom = 8.dp))
}

@Composable
private fun Fact(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.weight(0.4f))
        Text(value, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(0.6f))
    }
}
