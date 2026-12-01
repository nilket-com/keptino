package com.keptino.app

import android.view.View
import android.widget.TextView
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.foundation.text.input.TextObfuscationMode
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.keptino.app.ui.theme.Nautilus as N
import java.nio.ByteBuffer
import java.nio.CharBuffer

internal enum class BackupSecret(val id: Int, val label: String) {
    Phrase(3, "Recovery phrase"), Passphrase(4, "BIP39 passphrase"),
    Descriptor(11, "Descriptor"), Notes(5, "Wallet notes")
}

@Composable
internal fun BitcoinFields(vm: VaultViewModel) {
    var reveal by remember { mutableStateOf<BackupSecret?>(null) }
    var replace by remember { mutableStateOf<BackupSecret?>(null) }
    var generateInNewEntry by remember { mutableStateOf<Boolean?>(null) }
    var picker by remember { mutableStateOf(false) }
    var consent by remember { mutableStateOf(false) }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_STOP) {
                reveal = null; replace = null; picker = false; consent = false; generateInNewEntry = null
            }
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text("Bitcoin backup", Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
        OutlinedButton(enabled = !vm.busy, onClick = vm::showInspect) { Text("Inspect") }
    }
    Input("Name", vm.fields[0], { vm.edit(1, it) })
    val edit: (BackupSecret) -> Unit = { field ->
        if (!vm.busy) {
            if (field == BackupSecret.Passphrase) consent = true else replace = field
        }
    }
    val show: (BackupSecret) -> Unit = { if (!vm.busy) reveal = it }
    BackupRow(BackupSecret.Phrase, !vm.busy, edit, show) {
        ActionIcon(R.drawable.action_die, "Generate recovery phrase", enabled = !vm.busy) {
            vm.chooseRecoveryLength { generateInNewEntry = it }
        }
    }
    OutlinedButton(enabled = !vm.busy, onClick = { picker = true }) { Text("Pick recovery words") }
    BackupRow(BackupSecret.Passphrase, !vm.busy, edit, show)
    BackupRow(BackupSecret.Descriptor, !vm.busy, edit, show)
    for ((id, label) in listOf(12 to "Fingerprint", 13 to "Derivation path", 7 to "Tags")) {
        val value = vm.fields[id - 1]
        Input(label, value, { vm.edit(id, it) })
        if (id != 7) CheckLine(remember(value) { vm.backupCheck(id) })
    }
    BackupRow(BackupSecret.Notes, !vm.busy, edit, show)
    generateInNewEntry?.let { fresh ->
        AlertDialog(onDismissRequest = { generateInNewEntry = null }, title = { Text("Generate recovery phrase") },
            text = { Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("This device makes the recovery phrase. Generate it on your hardware wallet if you want it to originate there.")
                if (fresh) Text(if (vm.editing) "Set or revert your edits first. The new phrase goes into a new Bitcoin entry."
                    else "The new phrase goes into a new Bitcoin entry. This backup stays intact.")
            } },
            confirmButton = { Row {
                for (words in listOf(12, 24)) TextButton(enabled = !fresh || !vm.editing, onClick = {
                    generateInNewEntry = null
                    vm.generateRecoveryPhrase(words) { reveal = BackupSecret.Phrase }
                }) { Text("$words words") }
            } },
            dismissButton = { TextButton(onClick = { generateInNewEntry = null }) { Text("Cancel") } })
    }
    if (consent) AlertDialog(onDismissRequest = { consent = false },
        title = { Text("Store the passphrase here?") },
        text = { Text("Anyone who unlocks this vault can read both the recovery phrase and its BIP39 passphrase.") },
        confirmButton = { TextButton(onClick = { consent = false; replace = BackupSecret.Passphrase }) { Text("Continue") } },
        dismissButton = { TextButton(onClick = { consent = false }) { Text("Cancel") } })
    if (!vm.busy) reveal?.let { field -> key(field) { RevealBackup(vm, field) { reveal = null } } }
    replace?.let { field -> key(field) {
        ReplaceBackup(field, { replace = null }) { bytes -> vm.replaceSecret(field.id, bytes); replace = null }
    } }
    if (picker) WordPicker({ picker = false }) { bytes -> vm.replaceSecret(3, bytes); picker = false }
}

@Composable
internal fun BackupRow(field: BackupSecret, enabled: Boolean, edit: (BackupSecret) -> Unit, show: (BackupSecret) -> Unit, leadingAction: @Composable () -> Unit = {}) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(field.label, Modifier.weight(1f))
        leadingAction()
        ActionIcon(R.drawable.action_edit, "Edit ${field.label}", enabled) { edit(field) }
        ActionIcon(R.drawable.action_hidden, "Reveal ${field.label}", enabled) { show(field) }
    }
}

@Composable
private fun CheckLine(check: BackupCheck?) {
    check?.let { Readout(it.message, color = if (it.problem) N.amber else N.muted) }
}

@Composable
private fun ProtectBackupDialog() {
    val root = LocalView.current.rootView
    SideEffect {
        root.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        root.filterTouchesWhenObscured = true
    }
}

private const val MAX_PHRASE_WORDS = 24
private const val MAX_PREVIEW_WORD_CHARS = 32

/** Preview limits apply only to the display. The caller owns the returned characters. */
internal fun displayChars(bytes: ByteArray, numberWords: Boolean): CharArray {
    try {
        val decoded = Charsets.UTF_8.decode(ByteBuffer.wrap(bytes))
        try {
            if (!numberWords) return CharArray(decoded.remaining()).also { decoded.get(it) }
            val preview = CharBuffer.allocate(MAX_PHRASE_WORDS * (MAX_PREVIEW_WORD_CHARS + 6) + 40)
            try {
                var words = 0
                var wordChars = 0
                while (decoded.hasRemaining()) {
                    val c = decoded.get()
                    if (c.isWhitespace()) {
                        wordChars = 0
                        continue
                    }
                    if (wordChars == 0) {
                        words++
                        if (words <= MAX_PHRASE_WORDS) {
                            if (words > 1) preview.put('\n')
                            preview.put(words.toString()).put(". ")
                        }
                    }
                    wordChars++
                    if (words <= MAX_PHRASE_WORDS) {
                        if (wordChars <= MAX_PREVIEW_WORD_CHARS) preview.put(c)
                        else if (wordChars == MAX_PREVIEW_WORD_CHARS + 1) preview.put('…')
                    }
                }
                val extra = words - MAX_PHRASE_WORDS
                if (extra > 0) preview.put(if (extra == 1) "\n1 more word" else "\n$extra more words")
                return preview.array().copyOf(preview.position())
            } finally { preview.array().fill('\u0000') }
        } finally { decoded.array().fill('\u0000') }
    } finally { bytes.fill(0) }
}

@Composable
private fun RevealBackup(vm: VaultViewModel, field: BackupSecret, close: () -> Unit) {
    val chars = remember { displayChars(vm.backupBytes(field.id), field == BackupSecret.Phrase) }
    val check = remember(field) {
        if (field == BackupSecret.Phrase || field == BackupSecret.Descriptor) vm.backupCheck(field.id) else null
    }
    DisposableEffect(chars) { onDispose { chars.fill('\u0000') } }
    AlertDialog(onDismissRequest = close, title = { Text(field.label) }, text = {
        ProtectBackupDialog()
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            CheckLine(check)
            if (chars.isEmpty()) Text("Empty") else AndroidView(factory = { context -> TextView(context).apply {
                setTextColor(N.cyan.toArgb())
                textSize = 18f
                isSaveEnabled = false
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                setTextIsSelectable(false)
                setText(chars, 0, chars.size)
            } }, onRelease = { it.text = "" }, update = {})
        }
    }, confirmButton = { TextButton(onClick = close) { Text("Hide") } })
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ReplaceBackup(field: BackupSecret, close: () -> Unit, apply: (ByteArray) -> Unit) {
    val prefs = LocalContext.current.keypadPreferences()
    val buffer = remember { SecretDraft(true) }
    val ordinary = remember { TextFieldState() }
    var keypad by remember { mutableStateOf(prefs.getBoolean("keypad", false)) }
    DisposableEffect(Unit) { onDispose { buffer.clear(); ordinary.edit { replace(0, length, "") } } }
    fun switch(useKeypad: Boolean) {
        buffer.clear()
        ordinary.edit { replace(0, length, "") }
        keypad = useKeypad
        prefs.edit().putBoolean("keypad", useKeypad).apply()
    }
    var clearing by remember { mutableStateOf(false) }
    if (clearing) {
        AlertDialog(onDismissRequest = { clearing = false }, title = { Text("Clear ${field.label}?") },
            confirmButton = { TextButton(onClick = { apply(byteArrayOf()) }) { Text("Clear field") } },
            dismissButton = { TextButton(onClick = { clearing = false }) { Text("Cancel") } })
    } else if (keypad) {
        KeypadDialog("Replace ${field.label}", buffer, false, close,
            accept = { if (buffer.filled) apply(buffer.take()) else clearing = true },
            systemKeyboard = { switch(false) })
    } else AlertDialog(onDismissRequest = close, title = { Text("Replace ${field.label}") }, text = {
        ProtectBackupDialog()
        Column {
            OutlinedSecureTextField(state = ordinary, textObfuscationMode = TextObfuscationMode.Hidden,
                label = { Text(field.label) })
            TextButton(onClick = { switch(true) }) { Text("Use randomized keypad") }
        }
    }, confirmButton = { TextButton(onClick = {
        if (ordinary.text.isEmpty()) clearing = true else {
            val encoded = Charsets.UTF_8.encode(CharBuffer.wrap(ordinary.text))
            try { apply(ByteArray(encoded.remaining()).also { encoded.get(it) }) }
            finally { encoded.array().fill(0) }
        }
    }) { Text("Apply") } }, dismissButton = { TextButton(onClick = close) { Text("Cancel") } })
}

@Composable
private fun WordPicker(close: () -> Unit, apply: (ByteArray) -> Unit) {
    val phrase = remember { SecretDraft(true) }
    val prefix = remember { ByteArray(4) }
    val offsets = remember { IntArray(MAX_PHRASE_WORDS) }
    var length by remember { mutableIntStateOf(0) }
    var count by remember { mutableIntStateOf(0) }
    var candidate by remember { mutableIntStateOf(-1) }
    var keys by remember { mutableStateOf(KeyLayer.Lower.shuffled().filter { it in 'a'..'z' }) }
    DisposableEffect(Unit) { onDispose { phrase.clear(); prefix.fill(0); offsets.fill(0) } }
    fun clearPrefix() { prefix.fill(0); length = 0; candidate = -1 }
    fun identify() {
        val typed = prefix.copyOf(length)
        try { candidate = Core.bitcoinWord(typed) } finally { typed.fill(0) }
    }
    AlertDialog(onDismissRequest = close, title = { Text("Pick recovery words") }, text = {
        ProtectBackupDialog()
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Text("$count of $MAX_PHRASE_WORDS words entered")
            if (count < MAX_PHRASE_WORDS) {
                Text("Word ${count + 1} · " + "•".repeat(length))
                KeyGrid(keys, 6) { letter ->
                    if (length < prefix.size) { prefix[length++] = letter.code.toByte(); identify() }
                }
                Row {
                    TextButton(onClick = { keys = KeyLayer.Lower.shuffled().filter { it in 'a'..'z' } }) { Text("Shuffle") }
                    TextButton(enabled = length != 0, onClick = {
                        prefix[--length] = 0; identify()
                    }) { Text("Delete letter") }
                }
                OutlinedButton(enabled = candidate >= 0, onClick = {
                    if (candidate >= 0 && count < MAX_PHRASE_WORDS) {
                        val bytes = Core.bitcoinWordBytes(candidate)
                        try {
                            offsets[count] = phrase.size
                            if (count != 0) phrase.append(' ')
                            for (byte in bytes) phrase.append(byte.toInt().toChar())
                            count++
                        } finally { bytes.fill(0) }
                        clearPrefix()
                    }
                }) {
                    Row(Modifier.clearAndSetSemantics { contentDescription = "Add word" }) {
                        if (candidate < 0) Text("Add word") else {
                            Text("Add ")
                            val bytes = Core.bitcoinWordBytes(candidate)
                            val label = try { String(bytes, Charsets.US_ASCII) } finally { bytes.fill(0) }
                            Text(label)
                        }
                    }
                }
            }
            TextButton(enabled = count > 0, onClick = {
                clearPrefix()
                val start = offsets[--count]
                while (phrase.size > start) phrase.backspace()
                offsets[count] = 0
            }) { Text("Remove last word") }
        }
    }, confirmButton = { TextButton(enabled = count in listOf(12, 15, 18, 21, 24) && length == 0,
        onClick = { apply(phrase.take()) }) { Text("Use phrase") } },
        dismissButton = { TextButton(onClick = close) { Text("Cancel") } })
}
