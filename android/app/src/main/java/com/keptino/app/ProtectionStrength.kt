package com.keptino.app

import android.app.ActivityManager
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import java.util.Locale
import javax.crypto.Cipher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

internal data class Strength(val mib: Int, val passes: Int) {
    companion object {
        val presets by lazy {
            Core.strengthPresets().asList().chunked(3).map { (name, mib, passes) ->
                name to Strength(mib.toInt(), passes.toInt())
            }
        }
        val standard get() = presets.first().second
    }
}

internal class StrengthFields(initial: Strength) {
    var memory by mutableStateOf(initial.mib.toString())
    var passes by mutableStateOf(initial.passes.toString())
    val selection get() = Strength(memory.toIntOrNull() ?: 0, passes.toIntOrNull() ?: 0)
    var available by mutableLongStateOf(KeptinoApplication.availableArenaBytes())
    val problem by derivedStateOf {
        val cost = selection
        Core.strengthProblem(cost.mib, cost.passes) ?: if ((cost.mib.toLong() shl 20) > available)
            "This needs ${cost.mib} MiB. This phone can provide ${available shr 20} MiB." else null
    }
}

private val probeLock = Mutex()
private var measuredSeconds: Double? = null

@Composable
internal fun rememberStrengthFields(initial: Strength): StrengthFields {
    val fields = remember(initial) { StrengthFields(initial) }
    LaunchedEffect(fields) {
        while (true) {
            fields.available = KeptinoApplication.availableArenaBytes()
            delay(3000)
        }
    }
    return fields
}

@Composable
internal fun StrengthPicker(fields: StrengthFields, enabled: Boolean = true) {
    var seconds by remember { mutableStateOf<Double?>(null) }
    LaunchedEffect(Unit) {
        seconds = withContext(Dispatchers.Default) {
            probeLock.withLock {
                measuredSeconds ?: try {
                    Core.strengthProbeSeconds().also { measuredSeconds = it }
                } catch (_: RuntimeException) { null }
            }
        }
    }
    Text("Protection strength", style = MaterialTheme.typography.titleMedium)
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Strength.presets.forEach { (name, cost) ->
            FilterChip(selected = fields.selection == cost, enabled = enabled, onClick = {
                fields.memory = cost.mib.toString()
                fields.passes = cost.passes.toString()
            }, label = { Text(name) })
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(fields.memory, { fields.memory = it }, label = { Text("Memory (MiB)") },
            singleLine = true, enabled = enabled, modifier = Modifier.weight(1.4f),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
        OutlinedTextField(fields.passes, { fields.passes = it }, label = { Text("Passes") },
            singleLine = true, enabled = enabled, modifier = Modifier.weight(1f),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
    }
    val issue = fields.problem
    if (issue != null) Text(issue, color = MaterialTheme.colorScheme.error)
    else {
        val cost = fields.selection
        val estimate = seconds?.let { String.format(Locale.getDefault(), " · About %.1f s here", it * cost.mib / 64 * cost.passes) }.orEmpty()
        Text("${fields.available shr 20} MiB available for the native arena$estimate")
        val manager = LocalContext.current.getSystemService(ActivityManager::class.java)
        if (cost.mib > manager.largeMemoryClass) {
            Text("The managed heap class is ${manager.largeMemoryClass} MiB. Argon2id uses native memory.",
                style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
internal fun ChangeStrengthDialog(vm: VaultViewModel, current: IntArray,
                                 authenticate: suspend (Cipher) -> Cipher, key: () -> AndroidSecurityKey) {
    val (kib, passes, lanes) = current
    val fields = rememberStrengthFields(Strength(kib / 1024, passes))
    var master by remember { mutableStateOf("") }
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner) {
        val observer = LifecycleEventObserver { _, event -> if (event == Lifecycle.Event.ON_STOP) master = "" }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
    AlertDialog(onDismissRequest = vm::closeStrength, title = { Text("Change protection strength") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val memory = if (kib % 1024 == 0) "${kib / 1024} MiB" else "$kib KiB"
                Text("Current: $memory · $passes passes · $lanes lanes")
                StrengthPicker(fields, !vm.busy)
                Text("Backups keep their previous strength. Other devices need enough memory to open future saves.")
                Input("Master password", master, { master = it }, secret = true, enabled = !vm.busy)
                if (vm.keyInstruction.isNotEmpty()) Text(vm.keyInstruction)
                if (vm.status.isNotEmpty()) Text(vm.status)
            }
        },
        confirmButton = {
            val cost = fields.selection
            TextButton(enabled = !vm.busy && master.isNotEmpty() && fields.problem == null &&
                (cost.mib * 1024 != kib || cost.passes != passes || lanes != 1), onClick = {
                    vm.changeProtection(master, authenticate, key(), strength = cost)
                    master = ""
                }) { Text("Save strength") }
        },
        dismissButton = { TextButton(onClick = { if (vm.busy) vm.cancelKeyOperation() else vm.closeStrength() }) { Text("Cancel") } })
}
