package com.keptino.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.keptino.app.ui.theme.Nautilus as N

@Composable
internal fun InspectBackup(view: BitcoinInspection, name: String, status: String, back: () -> Unit,
                          fill: (Int) -> Unit, copyAddress: (Int) -> Unit) {
    var details by remember { mutableStateOf(false) }
    BackHandler(onBack = back)
    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        Row(Modifier.fillMaxWidth().background(N.bar), verticalAlignment = Alignment.CenterVertically) {
            ActionIcon(R.drawable.action_back, "Back to entry", click = back)
            Text(if (name.isBlank()) "Inspect backup" else "Inspect $name", Modifier.weight(1f),
                style = MaterialTheme.typography.titleLarge, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState()).semantics { isSensitiveData = true }
            .padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            InspectValue("Source", if (view.withPassphrase) "Recovery phrase with its BIP39 passphrase"
                else "Recovery phrase, no BIP39 passphrase")
            InspectValue("Account", view.account)
            InspectValue("Path", view.path, if (view.assumedPath) ({ fill(13) }) else null)
            if (view.assumedPath) Readout("Assumed because the entry stores no path", color = N.muted)
            HorizontalDivider()
            Text("Receive addresses", style = MaterialTheme.typography.titleMedium)
            view.receive.forEachIndexed { index, address ->
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Readout(index.toString(), Modifier.width(24.dp), N.muted)
                    Text(address.chunked(4).joinToString(" "), Modifier.weight(1f), fontFamily = N.mono)
                    ActionIcon(R.drawable.action_copy, "Copy receive address $index") { copyAddress(index) }
                }
            }
            Text("Compare these addresses with those on your hardware wallet’s own screen. A match with this entry’s stored fields only shows that the entry agrees with itself.")
            HorizontalDivider()
            InspectValue("Fingerprint", view.fingerprint, if (view.fingerprintState == "empty") ({ fill(12) }) else null)
            when (view.fingerprintState) {
                "match" -> Readout("Matches the entry’s fingerprint")
                "mismatch" -> Readout("The entry stores a different fingerprint", color = N.amber)
            }
            OutlinedButton(onClick = { details = !details }) { Text(if (details) "Hide details" else "Details") }
            if (details) {
                InspectValue("Account key", view.accountKey)
                Readout("A wallet showing a zpub or vpub uses another prefix for this key.", color = N.muted)
                InspectValue("Descriptor", view.descriptor, if (view.descriptorState == "empty") ({ fill(11) }) else null)
                when (view.descriptorState) {
                    "match" -> Readout("Matches the entry’s descriptor")
                    "mismatch" -> Readout("The stored descriptor is for another wallet", color = N.amber)
                    "other" -> Readout("The stored descriptor is for another script or account path", color = N.amber)
                    "unsupported" -> Readout("The stored descriptor cannot be compared", color = N.muted)
                }
                InspectValue("Master public key", view.masterKey)
            }
        }
        if (status.isNotEmpty()) Readout(status, Modifier.fillMaxWidth().background(N.bar).padding(12.dp))
    }
}

@Composable
private fun InspectValue(label: String, value: String, fill: (() -> Unit)? = null) {
    Column {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(label, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge, color = N.muted)
            if (fill != null) TextButton(onClick = fill,
                modifier = Modifier.semantics { contentDescription = "Fill $label" }) { Text("Fill") }
        }
        Text(value, fontFamily = N.mono, modifier = Modifier.fillMaxWidth())
    }
}
