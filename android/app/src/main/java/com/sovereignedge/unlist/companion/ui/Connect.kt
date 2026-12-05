// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import android.os.Build
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sovereignedge.unlist.companion.formatCode
import com.sovereignedge.unlist.companion.hostOf
import com.sovereignedge.unlist.companion.normaliseCode

/** First run, and wherever pairing ended: the computer's address, then the code shown on it. */
@Composable
fun ConnectScreen(model: AppModel) {
    var address by rememberSaveable { mutableStateOf(model.host) }
    var code by rememberSaveable { mutableStateOf("") }
    var name by rememberSaveable { mutableStateOf(model.device.ifBlank { Build.MODEL ?: "Android phone" }) }
    val found = model.found
    val muted = MaterialTheme.colorScheme.onSurfaceVariant

    BackHandler(enabled = found != null) { model.changeAddress() }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 20.dp, vertical = 24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Mark(44.dp)
            Spacer(Modifier.width(12.dp))
            Text("unlist", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
        }
        Text(
            if (found == null) "Connect to your computer" else "Pair this phone",
            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold,
        )
        if (model.notice.isNotBlank() && found == null) {
            Panel { Text(model.notice, style = MaterialTheme.typography.bodyMedium) }
        }

        if (found == null) {
            Text(
                "unlist runs on your own computer. This app is a window onto it, reached over your Tailscale network. Nothing is kept in a cloud.",
                style = MaterialTheme.typography.bodyMedium, color = muted,
            )
            OutlinedTextField(
                value = address, onValueChange = { address = it },
                label = { Text("Computer's address") },
                placeholder = { Text("my-mac.example-tailnet.ts.net") },
                supportingText = { Text("Shown on the computer in unlist under Settings, Remote access. A pasted https:// link works too.") },
                singleLine = true, enabled = !model.busy,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go, autoCorrectEnabled = false),
                keyboardActions = KeyboardActions(onGo = { model.checkAddress(address) }),
                modifier = Modifier.fillMaxWidth(),
            )
            ErrorText(model.connectError)
            BigButton("Continue", busy = model.busy, enabled = address.isNotBlank()) { model.checkAddress(address) }
        } else {
            Text(
                "Found unlist ${model.foundVersion} at ${hostOf(found)}.\n\nOn the computer, open Settings, Paired devices, Pair a device. " +
                    "It shows a code that works once, for ten minutes.",
                style = MaterialTheme.typography.bodyMedium, color = muted,
            )
            val shown = formatCode(code)
            OutlinedTextField(
                value = TextFieldValue(shown, TextRange(shown.length)),
                onValueChange = { code = normaliseCode(it.text) },
                label = { Text("Pairing code") },
                placeholder = { Text("XXXX-XXXX") },
                singleLine = true, enabled = !model.busy,
                textStyle = MaterialTheme.typography.headlineSmall.copy(fontFamily = FontFamily.Monospace, letterSpacing = 2.sp),
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.Characters, keyboardType = KeyboardType.Ascii,
                    imeAction = ImeAction.Next, autoCorrectEnabled = false,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = name, onValueChange = { name = it.take(60) },
                label = { Text("Name for this phone") },
                supportingText = { Text("How it appears in the computer's list of devices.") },
                singleLine = true, enabled = !model.busy,
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { model.pair(code, name) }),
                modifier = Modifier.fillMaxWidth(),
            )
            ErrorText(model.connectError)
            BigButton("Pair this phone", busy = model.busy, enabled = code.isNotEmpty()) { model.pair(code, name) }
            TextButton(onClick = model::changeAddress, enabled = !model.busy) { Text("Use a different address") }
        }
    }
}

@Composable
fun ErrorText(message: String?) {
    if (message != null) Text(message, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
}

@Composable
fun BigButton(label: String, busy: Boolean = false, enabled: Boolean = true, onClick: () -> Unit) {
    Button(onClick = onClick, enabled = enabled && !busy, modifier = Modifier.fillMaxWidth().height(52.dp)) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onSurface)
        } else {
            Text(label, style = MaterialTheme.typography.titleMedium)
        }
    }
}
