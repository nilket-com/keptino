package com.keptino.app

import androidx.activity.compose.BackHandler
import androidx.activity.compose.LocalActivity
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

// Only the activity's view model owns these fields. Android saved state must never serialize them.
internal class BucketDraft(profile: BucketProfile? = null) {
    val existingName = profile?.displayName
    var name by mutableStateOf(profile?.name.orEmpty())
    var provider by mutableStateOf(profile?.provider ?: "backblaze")
        private set
    var bucket by mutableStateOf(profile?.bucket.orEmpty())
    var location by mutableStateOf(profile?.location.orEmpty())
    var endpoint by mutableStateOf(profile?.endpoint.orEmpty())
    var keyId by mutableStateOf(profile?.keyId.orEmpty())
    var secret by mutableStateOf("")

    fun chooseProvider(code: String) {
        if (code == provider) return
        provider = code
        location = ""
        endpoint = ""
        keyId = ""
        secret = ""
    }

    fun profile(): BucketProfile {
        val region = if (provider == "backblaze") Settings.backblazeRegion(location) else location.trim().lowercase()
        return BucketProfile(name.trim(), provider, bucket.trim(), region, keyId.trim(), secret.trim(), endpoint.trim().removeSuffix("/"))
    }
}

@Composable
internal fun StoragePanel(vm: VaultViewModel, authenticate: suspend (Cipher) -> Cipher, securityKey: () -> AndroidSecurityKey) {
    val draft = vm.editingBucket
    var confirm by remember { mutableStateOf<BucketChoice?>(null) }
    BackHandler(draft == null && confirm == null && vm.crossMerge == null) { vm.closeStorage() }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            ActionIcon(R.drawable.action_back, "Back", !vm.busy, click = vm::closeStorage)
            Text("Storage", style = MaterialTheme.typography.headlineMedium)
        }
        Text(vm.dbName, style = MaterialTheme.typography.titleLarge)
        vm.displacedCopy?.takeIf { vm.unlocked }?.let { DisplacedCopy(vm, it, authenticate) }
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
                TextButton(enabled = !vm.busy, onClick = { vm.editingBucket = BucketDraft(p) }) { Text("Change keys") }
            }
            vm.mergeChoice(row)?.let { choice ->
                TextButton(enabled = !vm.busy && !vm.dirty && !vm.editing,
                    onClick = { vm.startCrossMerge(choice) }) { Text("Merge with this copy") }
            }
            if (row.enabled && row.status == BucketStatus.Missing && vm.unlocked) {
                TextButton(enabled = !vm.busy && !vm.dirty && !vm.editing, onClick = { vm.recoverBucket(p) }) {
                    Text("Upload this device's copy")
                }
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
        OutlinedButton(enabled = !vm.busy, onClick = { vm.editingBucket = BucketDraft() }) { Text("Add bucket") }
        if (vm.unlocked && vm.bucketRows.any { it.enabled && it.status == BucketStatus.Pending })
            OutlinedButton(enabled = !vm.busy, onClick = vm::retryBuckets) { Text("Retry pending buckets") }
        if (vm.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (vm.status.isNotEmpty()) Readout(vm.status)
    }
    if (draft != null) BucketProfileDialog(draft, { vm.editingBucket = null }) { profile ->
        vm.editingBucket = null
        vm.addProfile(profile, authenticate)
    }
    vm.crossMerge?.let { CrossMergePrompt(vm, it, authenticate, securityKey) }
    confirm?.let { other ->
        val profile = vm.bucketRows.first { it.profile.name == other.profile }.profile
        AlertDialog(onDismissRequest = { confirm = null }, title = { Text("Replace the copy in ${profile.displayName}?") },
            text = { Text("Replace revision ${other.stamp.revision} in this bucket with the device’s revision ${vm.savedRevision}?") },
            confirmButton = { TextButton(onClick = { confirm = null; vm.replaceBucket(profile, other.stamp.digest) }) { Text("Replace copy") } },
            dismissButton = { TextButton(onClick = { confirm = null }) { Text("Cancel") } })
    }
}

@Composable
private fun CrossMergePrompt(vm: VaultViewModel, dialog: CrossMergeDialog,
                             authenticate: suspend (Cipher) -> Cipher, securityKey: () -> AndroidSecurityKey) {
    val password = rememberSecretDraft()
    val saving = dialog is CrossMergeDialog.Saving
    AlertDialog(onDismissRequest = { if (!saving) vm.cancelCrossMerge() }, title = { Text("Merge with this copy") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                when (dialog) {
                    is CrossMergeDialog.Fetching -> Text("Checking ${dialog.attempt.target.displayName}…")
                    is CrossMergeDialog.Password -> {
                        Text("Open ${dialog.attempt.target.displayName} with its password.")
                        SecretInput("Password for this copy", password, enabled = !vm.busy)
                    }
                    is CrossMergeDialog.Opening -> Text(vm.keyInstruction.ifEmpty { "Opening the copy…" })
                    is CrossMergeDialog.Choose -> {
                        if (dialog.confirm == null) {
                            ProtectionDetails("This device's copy", "The password this vault opened with", dialog.here)
                            ProtectionDetails(dialog.attempt.target.displayName, "The password you just entered", dialog.there)
                        } else dialog.losses.forEach { Text(it) }
                    }
                    is CrossMergeDialog.Saving -> Text("Saving the merge…")
                }
            }
        },
        confirmButton = {
            when (dialog) {
                is CrossMergeDialog.Password -> TextButton(enabled = password.filled && !vm.busy,
                    onClick = { vm.openCrossMerge(password.take(), authenticate, securityKey) }) { Text("Open") }
                is CrossMergeDialog.Choose -> if (dialog.confirm != null) {
                    TextButton(enabled = !vm.busy, onClick = { vm.chooseCrossMerge() }) { Text("Merge, dropping these") }
                } else {
                    Column {
                        TextButton(enabled = !vm.busy, onClick = { vm.chooseCrossMerge(false) }) { Text("Keep this device's") }
                        TextButton(enabled = !vm.busy, onClick = { vm.chooseCrossMerge(true) }) { Text("Keep this copy's") }
                    }
                }
                else -> Unit
            }
        },
        dismissButton = { if (!saving) TextButton(onClick = { vm.cancelCrossMerge() }) { Text("Cancel") } })
}

@Composable
private fun ProtectionDetails(label: String, password: String, protection: MergeProtection) {
    Text(label, style = MaterialTheme.typography.titleMedium)
    Text(password)
    Text(protection.cost)
    if (protection.slots.isEmpty()) Text("No security keys") else protection.slots.forEach { Text(it) }
}

@Composable
private fun DisplacedCopy(vm: VaultViewModel, stamp: BucketStamp, authenticate: suspend (Cipher) -> Cipher) {
    var keep by remember(stamp) { mutableStateOf(false) }
    var discard by remember(stamp) { mutableStateOf(false) }
    var fresh by remember(stamp) { mutableStateOf("") }
    HorizontalDivider()
    Text("Displaced copy", style = MaterialTheme.typography.titleMedium)
    Text("Revision ${stamp.revision} · ${stamp.displayTime}")
    Text(stamp.digest)
    if (vm.canMergeDisplaced) TextButton(enabled = !vm.busy && !vm.dirty && !vm.editing,
        onClick = { vm.mergeDisplaced(stamp.digest) }) { Text("Merge into this vault") }
    if (vm.canMergeAcrossDisplaced) TextButton(enabled = !vm.busy && !vm.dirty && !vm.editing,
        onClick = { vm.startCrossMerge(BucketChoice(null, stamp, "the displaced copy")) }) { Text("Merge with this copy") }
    TextButton(enabled = !vm.busy, onClick = { keep = true }) { Text("Keep as a new vault") }
    TextButton(enabled = !vm.busy, onClick = { discard = true }) { Text("Discard displaced copy") }
    if (keep) AlertDialog(onDismissRequest = { keep = false }, title = { Text("Keep as a new vault") },
        text = { Input("New vault name", fresh, { fresh = it }) },
        confirmButton = { TextButton(enabled = validVaultName(fresh), onClick = {
            keep = false; vm.keepDisplaced(stamp.digest, fresh, authenticate)
        }) { Text("Keep") } }, dismissButton = { TextButton(onClick = { keep = false }) { Text("Cancel") } })
    if (discard) AlertDialog(onDismissRequest = { discard = false }, title = { Text("Discard the displaced copy?") },
        text = { Text("Remove the retained revision ${stamp.revision} from this device?") },
        confirmButton = { TextButton(onClick = {
            discard = false; vm.discardDisplaced(stamp.digest)
        }) { Text("Discard") } }, dismissButton = { TextButton(onClick = { discard = false }) { Text("Cancel") } })
}

@Composable
private fun BucketProfileDialog(draft: BucketDraft, close: () -> Unit, save: (BucketProfile) -> Unit) {
    val activity = LocalActivity.current
    // The dialog owns its window, so edits do not reach MainActivity.onUserInteraction.
    fun edit(change: (String) -> Unit): (String) -> Unit = { value ->
        activity?.onUserInteraction()
        change(value)
    }
    var menu by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = close, title = { Text(draft.existingName?.let { "Change keys for $it" } ?: "Add bucket") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (draft.existingName == null) {
                    Input("Profile name", draft.name, edit { draft.name = it })
                    Box {
                        OutlinedButton(onClick = { menu = true }) { Text(providerNames.getValue(draft.provider)) }
                        DropdownMenu(menu, { menu = false }) {
                            providerNames.forEach { (code, label) ->
                                DropdownMenuItem(text = { Text(label) }, onClick = {
                                    activity?.onUserInteraction()
                                    draft.chooseProvider(code)
                                    menu = false
                                })
                            }
                        }
                    }
                    Input("Bucket name", draft.bucket, edit { draft.bucket = it })
                    if (draft.provider == "s3") Input("HTTPS endpoint", draft.endpoint, edit { draft.endpoint = it })
                    val label = when (draft.provider) {
                        "r2" -> "R2 account ID"
                        "backblaze" -> "S3 region or endpoint"
                        else -> "Signing region"
                    }
                    Input(label, draft.location, edit { draft.location = it })
                } else Text("${providerNames.getValue(draft.provider)} · ${draft.bucket}")
                Input("Access key ID", draft.keyId, edit { draft.keyId = it })
                Input("Secret access key", draft.secret, edit { draft.secret = it }, secret = true)
                if (error.isNotEmpty()) Text(error, color = N.rose)
            }
        },
        confirmButton = { TextButton(onClick = {
            try {
                save(draft.profile())
            } catch (e: IllegalArgumentException) { error = e.message ?: "Check the profile fields" }
        }) { Text("Save profile") } },
        dismissButton = { TextButton(onClick = close) { Text("Cancel") } })
}
