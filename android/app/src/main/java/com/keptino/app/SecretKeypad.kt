package com.keptino.app

import android.content.Context
import android.content.SharedPreferences
import android.view.View
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.keptino.app.ui.theme.Nautilus as N
import java.security.SecureRandom

internal enum class KeyLayer(val label: String, val keys: String) {
    Lower("abc", ('a'..'z').joinToString("") + "0123456789"),
    Upper("ABC", ('A'..'Z').joinToString("") + "0123456789"),
    Symbols("#+=", (' '..'~').filterNot { it.isLetterOrDigit() }.joinToString("")),
    Digits("123", "0123456789");

    fun shuffled(): List<Char> = keys.toList().shuffled(random)

    companion object { private val random = SecureRandom() }
}

/** Owns the tappable field's bytes. Ordinary Unicode entry uses the platform editor. */
internal class SecretDraft(keypad: Boolean) {
    var keypad by mutableStateOf(keypad)
        private set
    var ordinary by mutableStateOf("")
    private var bytes = ByteArray(32)
    var size by mutableIntStateOf(0)
        private set
    val filled get() = if (keypad) size != 0 else ordinary.isNotEmpty()

    fun append(key: Char) {
        require(key in ' '..'~')
        if (size == bytes.size) {
            val old = bytes
            bytes = old.copyOf(old.size * 2)
            old.fill(0)
        }
        bytes[size++] = key.code.toByte()
    }

    fun backspace() {
        if (size > 0) bytes[--size] = 0
    }

    fun clear() {
        bytes.fill(0)
        size = 0
        ordinary = ""
    }

    fun switch(useKeypad: Boolean) {
        clear()
        keypad = useKeypad
    }

    fun take(): ByteArray = (if (keypad) bytes.copyOf(size) else ordinary.toByteArray()).also { clear() }

    fun matches(other: SecretDraft): Boolean {
        if (!keypad && !other.keypad) return ordinary == other.ordinary
        if (keypad && other.keypad) return size == other.size && (0 until size).all { bytes[it] == other.bytes[it] }
        // Keypad characters are printable ASCII, each exactly one UTF-16 code unit.
        val tapped = if (keypad) this else other
        val text = if (keypad) other.ordinary else ordinary
        return tapped.size == text.length && text.indices.all { tapped.bytes[it].toInt() == text[it].code }
    }
}

internal fun Context.keypadPreferences() = getSharedPreferences("secret_input", Context.MODE_PRIVATE)

@Composable
internal fun rememberSecretDraft(vararg keys: Any?): SecretDraft {
    val prefs = LocalContext.current.keypadPreferences()
    val owner = LocalLifecycleOwner.current
    val draft = remember(*keys) { SecretDraft(prefs.getBoolean("keypad", false)) }
    DisposableEffect(owner, draft) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_STOP) draft.clear() }
        // Other empty fields adopt the preference without discarding a partly filled form.
        val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, key ->
            if (key == "keypad" && !draft.filled) draft.switch(prefs.getBoolean(key, false))
        }
        prefs.registerOnSharedPreferenceChangeListener(listener)
        owner.lifecycle.addObserver(observer)
        onDispose {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
            owner.lifecycle.removeObserver(observer)
            draft.clear()
        }
    }
    return draft
}

@Composable
internal fun SecretInput(label: String, draft: SecretDraft, enabled: Boolean = true,
                        digits: Boolean = false, visible: Boolean = false, toggle: (() -> Unit)? = null) {
    val prefs = LocalContext.current.keypadPreferences()
    DisposableEffect(draft) { onDispose { draft.clear() } }
    val focus = LocalFocusManager.current
    val ime = LocalSoftwareKeyboardController.current
    var typing by remember(draft) { mutableStateOf(false) }
    if (draft.keypad) {
        OutlinedButton(onClick = { focus.clearFocus(); ime?.hide(); typing = true },
            enabled = enabled, modifier = Modifier.fillMaxWidth()) {
            Text(label, Modifier.weight(1f))
            MaskedCount(draft.size)
        }
    } else Input(label, draft.ordinary, { draft.ordinary = it }, secret = true, enabled = enabled,
        visible = visible, toggle = toggle)
    fun switchMode() {
        focus.clearFocus()
        ime?.hide()
        if (visible) toggle?.invoke()
        draft.switch(!draft.keypad)
        prefs.edit().putBoolean("keypad", draft.keypad).apply()
        typing = draft.keypad
    }
    TextButton(enabled = enabled, onClick = ::switchMode) {
        Text(if (draft.keypad) "Use system keyboard" else "Use randomized keypad")
    }
    if (typing && draft.keypad && enabled) KeypadDialog(label, draft, digits, { typing = false },
        systemKeyboard = ::switchMode)
}

@Composable
private fun MaskedCount(size: Int) {
    Text(if (size <= 12) "•".repeat(size) else "•••••••••••• ($size)", maxLines = 1)
}

@Composable
internal fun KeypadDialog(label: String, draft: SecretDraft, digits: Boolean, close: () -> Unit,
                          accept: () -> Unit = close, systemKeyboard: (() -> Unit)? = null) {
    var layer by remember { mutableStateOf(if (digits) KeyLayer.Digits else KeyLayer.Lower) }
    var keys by remember { mutableStateOf(layer.shuffled()) }
    val owner = LocalLifecycleOwner.current
    val cancel = { draft.clear(); close() }
    val onStop by rememberUpdatedState(cancel)
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_STOP) onStop() }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    AlertDialog(onDismissRequest = cancel,
        title = { Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, Modifier.weight(1f)); MaskedCount(draft.size)
        } },
        text = {
            // A dialog owns a separate view root from the hardened activity window.
            val root = LocalView.current.rootView
            SideEffect {
                root.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
                root.filterTouchesWhenObscured = true
            }
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (systemKeyboard != null) TextButton(onClick = systemKeyboard) { Text("Use system keyboard") }
                Row(Modifier.selectableGroup()) {
                    KeyLayer.entries.forEach { choice ->
                        val active = layer == choice
                        val focus = remember { FocusRequester() }
                        TextButton(
                            modifier = Modifier.weight(1f).focusRequester(focus).semantics { selected = active },
                            colors = ButtonDefaults.textButtonColors(
                                containerColor = if (active) N.cobalt else Color.Transparent,
                                contentColor = if (active) N.text else N.cyan,
                            ),
                            contentPadding = PaddingValues(0.dp),
                            onClick = {
                                focus.requestFocus()
                                layer = choice
                                keys = choice.shuffled()
                            },
                        ) { Text(choice.label) }
                    }
                }
                val columns = if (layer == KeyLayer.Digits) 3 else 6
                KeyGrid(keys, columns, draft::append)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    TextButton(onClick = { keys = layer.shuffled() }) { Text("Shuffle") }
                    TextButton(onClick = draft::backspace) { Text("Delete") }
                    TextButton(onClick = draft::clear) { Text("Clear") }
                }
            }
        }, confirmButton = { TextButton(onClick = accept) { Text("Done") } },
        dismissButton = { TextButton(onClick = cancel) { Text("Cancel") } })
}

@Composable
internal fun KeyGrid(keys: List<Char>, columns: Int, onKey: (Char) -> Unit) {
    val press by rememberUpdatedState(onKey)
    Column(Modifier.clearAndSetSemantics { }) {
        for (row in keys.chunked(columns)) {
            Row(Modifier.fillMaxWidth()) {
                row.forEach { key ->
                    Box(Modifier.weight(1f).height(44.dp).padding(1.dp)
                        .background(N.field, MaterialTheme.shapes.small)
                        .pointerInput(key) { detectTapGestures { press(key) } },
                        contentAlignment = Alignment.Center) {
                        Text(if (key == ' ') "␣" else key.toString(), color = N.cyan)
                    }
                }
                if (row.size < columns) Spacer(Modifier.weight((columns - row.size).toFloat()))
            }
        }
    }
}
