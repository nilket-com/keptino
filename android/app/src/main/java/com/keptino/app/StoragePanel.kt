package com.keptino.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.keptino.app.ui.theme.Nautilus as N
import javax.crypto.Cipher

@Composable
internal fun StoragePanel(vm: VaultViewModel, authenticate: suspend (Cipher) -> Cipher) {
    var editing by remember { mutableStateOf(false) }
    var original by remember { mutableStateOf<BucketProfile?>(null) }
    var confirm by remember { mutableStateOf<BucketChoice?>(null) }
    BackHandler(!editing && confirm == null) { vm.closeStorage() }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ActionIcon(R.drawable.action_back, "Back", !vm.busy, click = vm::closeStorage)
            Text("Storage", style = MaterialTheme.typography.headlineMedium)
        }
        Text(vm.dbName, style = MaterialTheme.typography.titleLarge)
        if (vm.bucketRows.isEmpty()) Text("This vault is saved locally. Add a bucket to sync it.")
        for (row in vm.bucketRows) {
            val p = row.profile
            HorizontalDivider()
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(p.displayName, style = MaterialTheme.typography.titleMedium)
                    Text(if (p.name == p.provider) p.bucket else "${p.label} · ${p.bucket}")
                    Text(if (row.enabled) row.message else "Sync off")
                }
                Switch(row.enabled, { vm.switchBucket(p, it, authenticate) }, enabled = !vm.busy && !vm.dirty && !vm.editing,
                    modifier = Modifier.semantics { contentDescription = "Sync ${p.displayName}" })
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(enabled = !vm.busy, onClick = { original = p; editing = true }) { Text("Change keys") }
            }
            if (row.enabled && row.status == BucketStatus.Conflict && vm.unlocked && !vm.dirty && !vm.editing) {
                vm.reviewChoice(p)?.let { other ->
                    Text("Device revision ${vm.savedRevision} · bucket revision ${other.stamp.revision} · ${other.stamp.displayTime}")
                    if (other.stamp.revision >= vm.savedRevision)
                        TextButton(enabled = !vm.busy, onClick = { vm.openBucketCopy(other) }) { Text("Open bucket copy") }
                    if (vm.canReplaceBucket(p))
                        TextButton(enabled = !vm.busy, onClick = { confirm = other }) { Text("Replace bucket copy") }
                }
            }
        }
        OutlinedButton(enabled = !vm.busy, onClick = { original = null; editing = true }) { Text("Add bucket") }
        if (vm.unlocked && vm.bucketRows.any { it.enabled && it.status == BucketStatus.Pending })
            OutlinedButton(enabled = !vm.busy, onClick = vm::retryBuckets) { Text("Retry pending buckets") }
        if (vm.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (vm.status.isNotEmpty()) Readout(vm.status)
    }
    if (editing) BucketProfileDialog(original, { editing = false }) { profile ->
        editing = false
        vm.addProfile(profile, authenticate)
    }
    confirm?.let { other ->
        val profile = vm.bucketRows.first { it.profile.name == other.profile }.profile
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("Replace the copy in ${profile.displayName}?") },
            text = { Text("Replace revision ${other.stamp.revision} in this bucket with the device’s revision ${vm.savedRevision}?") },
            confirmButton = { TextButton(onClick = { confirm = null; vm.replaceBucket(profile, other.stamp.digest) }) { Text("Replace copy") } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } })
    }
}

@Composable
private fun BucketProfileDialog(original: BucketProfile?, close: () -> Unit, save: (BucketProfile) -> Unit) {
    var name by remember { mutableStateOf(original?.name.orEmpty()) }
    var provider by remember { mutableStateOf(original?.provider ?: "backblaze") }
    var bucket by remember { mutableStateOf(original?.bucket.orEmpty()) }
    var location by remember { mutableStateOf(original?.location.orEmpty()) }
    var endpoint by remember { mutableStateOf(original?.endpoint.orEmpty()) }
    var id by remember { mutableStateOf(original?.keyId.orEmpty()) }
    var secret by remember { mutableStateOf("") }
    var menu by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = close, title = { Text(if (original == null) "Add bucket" else "Change keys for ${original.displayName}") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (original == null) {
                    Input("Profile name", name, { name = it })
                    Box {
                        OutlinedButton(onClick = { menu = true }) { Text(providerNames.getValue(provider)) }
                        DropdownMenu(menu, { menu = false }) {
                            providerNames.forEach { (code, label) ->
                                DropdownMenuItem(text = { Text(label) }, onClick = {
                                    provider = code; location = ""; endpoint = ""; id = ""; secret = ""; menu = false
                                })
                            }
                        }
                    }
                    Input("Bucket name", bucket, { bucket = it })
                    if (provider == "s3") Input("HTTPS endpoint", endpoint, { endpoint = it })
                    val label = when (provider) {
                        "r2" -> "R2 account ID"
                        "backblaze" -> "S3 region or endpoint"
                        else -> "Signing region"
                    }
                    Input(label, location, { location = it })
                } else Text("${original.label} · ${original.bucket}")
                Input("Access key ID", id, { id = it })
                Input("Secret access key", secret, { secret = it }, secret = true)
                if (error.isNotEmpty()) Text(error, color = N.rose)
            }
        },
        confirmButton = { TextButton(onClick = {
            try {
                val region = if (provider == "backblaze") Settings.backblazeRegion(location) else location.trim().lowercase()
                val profile = BucketProfile(name.trim(), provider, bucket.trim(), region, id.trim(), secret.trim(), endpoint.trim().removeSuffix("/"))
                secret = ""; save(profile)
            } catch (e: IllegalArgumentException) { error = e.message ?: "Check the profile fields" }
        }) { Text("Save profile") } },
        dismissButton = { TextButton(onClick = close) { Text("Cancel") } })
}
