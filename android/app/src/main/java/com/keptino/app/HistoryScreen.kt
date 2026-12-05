package com.keptino.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.keptino.app.ui.theme.Nautilus as N

@Composable
internal fun HistoryScreen(vm: VaultViewModel) {
    val current = vm.historySetting
    var choice by remember(current) { mutableStateOf(current) }
    HistoryPage("History · ${vm.dbName}", vm.status, vm::closeHistory) {
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            item {
                Text("Entry history", style = MaterialTheme.typography.titleMedium)
                if (current == null) Text(DAMAGED_HISTORY_SETTING)
                Column(Modifier.selectableGroup()) {
                    for (option in HistorySetting.entries) {
                        Row(
                            Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(
                                selected = choice == option, role = Role.RadioButton, onClick = { choice = option }),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            RadioButton(selected = choice == option, onClick = null)
                            Text(option.label + if (option == current) " (current)" else "")
                        }
                    }
                }
                Text("Keeps the last 3 earlier contents of each entry, up to 16 KiB for the vault. Anyone who opens this vault can read them.")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(enabled = choice != null && choice != current,
                        onClick = { choice?.let(vm::requestHistorySetting) }) { Text("Change") }
                    if (current != HistorySetting.Off) {
                        TextButton(onClick = vm::requestClearAllHistory) { Text("Clear all history") }
                    }
                }
            }
            item {
                HorizontalDivider(Modifier.padding(bottom = 12.dp))
                Text("Change log", style = MaterialTheme.typography.titleMedium)
                Text("Entries are named as they are now.")
                TextButton(onClick = vm::requestClearChangeLog) { Text("Clear change log") }
            }
            val log = vm.changeLog
            if (log == null) item { Text("This vault's change log is from a later Keptino or damaged.") }
            else items(log) { event ->
                Column(Modifier.semantics { isSensitiveData = true }) {
                    Readout("${versionDate(event.time)} · ${event.who}")
                    Text(event.what)
                }
            }
        }
    }
    HistoryConfirmation(vm)
}

@Composable
internal fun EntryHistoryScreen(vm: VaultViewModel, name: String) {
    val history = vm.entryHistory
    HistoryPage("History of '$name'", vm.status, vm::closeEntryHistory) {
        LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)) {
            history?.problem?.let { problem -> item { Text(problem) } }
            if (history?.token != null) {
                item { TextButton(onClick = vm::requestClearEntryHistory) { Text("Clear history") } }
            }
            items(history?.cards.orEmpty(), key = { it.selector }) { card ->
                OutlinedCard(Modifier.fillMaxWidth().semantics { isSensitiveData = true }) {
                    TextButton(onClick = { vm.selectHistory(card.selector) }, modifier = Modifier.fillMaxWidth()) {
                        Text("${versionDate(card.time)} · ${card.who}")
                    }
                    if (vm.shownHistory == card.selector) Column(Modifier.padding(start = 12.dp, end = 12.dp, bottom = 8.dp)) {
                        for ((id, value) in card.fields) {
                            Text("${versionLabel(id, card.kind)} · $value")
                        }
                        for (id in card.secrets) {
                            val label = versionLabel(id, card.kind)
                            val value = vm.revealedHistory?.takeIf { it.first == id }?.second
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(label, Modifier.weight(1f))
                                TextButton(onClick = { vm.revealHistory(card.selector, id) }) {
                                    Text(if (value == null) "Reveal $label" else "Hide $label")
                                }
                            }
                            if (value != null) key(value) { RevealedVersionField(value) }
                        }
                        TextButton(onClick = { vm.restoreHistory(card.selector) }) { Text("Restore") }
                    }
                }
            }
        }
    }
    HistoryConfirmation(vm)
}

@Composable
private fun HistoryPage(title: String, status: String, close: () -> Unit, body: @Composable () -> Unit) {
    BackHandler(onBack = close)
    Column(Modifier.fillMaxSize().safeDrawingPadding()) {
        Row(Modifier.fillMaxWidth().background(N.bar), verticalAlignment = Alignment.CenterVertically) {
            ActionIcon(R.drawable.action_back, "Back", click = close)
            Text(title, Modifier.weight(1f), style = MaterialTheme.typography.titleLarge,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Box(Modifier.weight(1f)) { body() }
        Readout(status, Modifier.fillMaxWidth().background(N.bar).padding(12.dp))
    }
}

@Composable
private fun HistoryConfirmation(vm: VaultViewModel) {
    val action = vm.historyConfirmation ?: return
    AlertDialog(
        onDismissRequest = vm::dismissHistoryConfirmation,
        title = { Text(action.title) },
        text = action.details.takeIf(String::isNotEmpty)?.let { details -> { Text(details) } },
        confirmButton = { TextButton(onClick = { vm.confirmHistory(action) }) { Text(action.button) } },
        dismissButton = { TextButton(onClick = vm::dismissHistoryConfirmation) { Text("Cancel") } },
    )
}
