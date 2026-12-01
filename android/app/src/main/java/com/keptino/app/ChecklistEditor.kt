package com.keptino.app

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.platform.Clipboard
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.toggleableState
import androidx.compose.ui.state.ToggleableState
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import com.keptino.app.ui.theme.Nautilus as N

/** Selection copy and cut in these text fields use the same expiry as the copy button. */
@Composable
internal fun EntryClipboard(copyText: (String) -> Unit, content: @Composable () -> Unit) {
    val system = LocalClipboard.current
    val clipboard = remember(system, copyText) {
        object : Clipboard by system {
            override suspend fun setClipEntry(clipEntry: ClipEntry?) {
                if (clipEntry == null) system.setClipEntry(null)
                else clipEntry.clipData.getItemAt(0).text?.let { copyText(it.toString()) }
            }
        }
    }
    CompositionLocalProvider(LocalClipboard provides clipboard, content = content)
}

@Composable
internal fun UnknownEntry(vm: VaultViewModel) {
    Readout("Read-only")
    Text("This entry was written by a version that supports the “${vm.fields[9]}” kind.")
    if (vm.fields[6].isNotBlank()) Text("Tags · ${vm.fields[6]}")
}

@Composable
internal fun OlderLoginFields(vm: VaultViewModel, copy: (Int) -> Unit) {
    if (vm.fields[1].isEmpty() && vm.fields[5].isEmpty() && vm.olderSecretFields.isEmpty()) return
    HorizontalDivider()
    Readout("Login fields from an earlier version")
    if (vm.fields[1].isNotEmpty()) Text("Username · ${vm.fields[1]}")
    if (vm.fields[5].isNotEmpty()) Text("URL · ${vm.fields[5]}")
    vm.olderSecretFields.forEach { id ->
        val label = if (id == 3) "Password" else "PIN"
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, Modifier.weight(1f))
            ActionIcon(R.drawable.action_copy, "Copy $label") { copy(id) }
        }
    }
}

@Composable
internal fun ChecklistEditor(vm: VaultViewModel, copy: (Int) -> Unit, modifier: Modifier) {
    var added by remember { mutableStateOf("") }
    var confirmClear by remember { mutableStateOf(false) }
    val checklist = vm.checklist ?: return
    val items = checklist.items.asList()
    val checked = remember(items) { items.count { it.checked } }
    fun add() {
        if (added.isNotBlank()) {
            vm.editChecklist(ChecklistAction.Add, label = added) { added = "" }
        }
    }
    LazyColumn(modifier.fillMaxWidth(), contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            for ((id, label) in listOf(1 to "Name", 7 to "Tags")) {
                OutlinedTextField(vm.fields[id - 1], { vm.edit(id, it) }, label = { Text(label) },
                    singleLine = true, shape = MaterialTheme.shapes.small, modifier = Modifier.fillMaxWidth())
            }
        }
        item {
            if (checklist.oversized) {
                Text("Read-only checklist. Showing the first %,d items.".format(items.size), color = N.amber)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Readout("$checked / ${items.size} checked", Modifier.weight(1f))
                if (!checklist.oversized) TextButton(enabled = checked > 0, onClick = { confirmClear = true }) { Text("Clear checked") }
            }
            if (!checklist.oversized) OutlinedTextField(added, { added = it }, label = { Text("Add item") }, modifier = Modifier.fillMaxWidth(),
                shape = MaterialTheme.shapes.small, maxLines = 3,
                keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Done),
                keyboardActions = KeyboardActions(onDone = { add() }),
                trailingIcon = { ActionIcon(R.drawable.action_plus, "Add to checklist", added.isNotBlank(), click = ::add) })
        }
        itemsIndexed(items) { index, item ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                val toggle = if (checklist.oversized) Modifier.semantics(mergeDescendants = true) {
                    role = Role.Checkbox
                    toggleableState = ToggleableState(item.checked)
                } else Modifier.toggleable(value = item.checked,
                    role = Role.Checkbox, onValueChange = { vm.editChecklist(ChecklistAction.Toggle, index) })
                Row(Modifier.weight(1f).heightIn(min = 48.dp).then(toggle)
                    .semantics { isSensitiveData = true }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(item.checked, onCheckedChange = null)
                    Text(item.label, Modifier.padding(start = 10.dp), color = if (item.checked) N.muted else N.text,
                        textDecoration = if (item.checked) TextDecoration.LineThrough else null)
                }
                if (!checklist.oversized) ActionIcon(R.drawable.action_delete, "Remove item ${index + 1}", tint = N.muted) {
                    vm.editChecklist(ChecklistAction.Remove, index)
                }
            }
        }
        item { OlderLoginFields(vm, copy) }
    }
    if (confirmClear) AlertDialog(onDismissRequest = { confirmClear = false },
        title = { Text("Clear $checked checked items?") },
        confirmButton = { TextButton(onClick = {
            confirmClear = false
            vm.editChecklist(ChecklistAction.ClearChecked)
        }) { Text("Clear") } },
        dismissButton = { TextButton(onClick = { confirmClear = false }) { Text("Cancel") } })
}
