package com.keptino.app

import android.icu.text.ListFormatter
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean

internal sealed interface MergeBase {
    data class Unlock(val observed: VaultRead?) : MergeBase
    data class Save(val bytes: ByteArray, val revision: ULong) : MergeBase
}

internal data class MergeInput(val index: Int, val revision: ULong, val digest: String)

internal class CrossMergeAttempt(
    val target: BucketChoice, val group: BucketSync, val base: MergeBase.Save, val handle: Long, val generation: Long,
) {
    val canceled = AtomicBoolean()
    val displaced get() = target.profile == null
}

internal sealed interface CrossMergeDialog {
    val attempt: CrossMergeAttempt
    data class Fetching(override val attempt: CrossMergeAttempt) : CrossMergeDialog
    data class Password(override val attempt: CrossMergeAttempt, val bytes: ByteArray) : CrossMergeDialog
    data class Opening(override val attempt: CrossMergeAttempt) : CrossMergeDialog
    data class Choose(override val attempt: CrossMergeAttempt, val copy: Long, val here: MergeProtection,
                      val there: MergeProtection, val confirm: Boolean? = null, val losses: List<String> = emptyList()) : CrossMergeDialog
    data class Saving(override val attempt: CrossMergeAttempt) : CrossMergeDialog
}

internal data class MergeProtection(val cost: String, val slots: List<String>) {
    companion object {
        fun read(rows: Array<String>): MergeProtection = MergeProtection(
            "${rows[0]} MiB · ${rows[1]} passes · ${rows[2]} lanes",
            rows.drop(3).chunked(3).map { (number, mode, id) -> "Slot $number · $mode · $id" },
        )
    }
}

internal class CommittedMerge(rows: Array<String>, val bytes: ByteArray?, val problems: List<String>) {
    val here = rows[0].toInt()
    val hold = rows[1].ifEmpty { null }
    val outcomes = rows.drop(8)
    private val step = when (rows[2]) {
        "name" -> "Copy one to another name, delete the old one, then save."
        "kind" -> "Update Keptino on this device."
        else -> "This copy needs a look."
    }
    private val clock = rows[3].toLongOrNull()
        ?.takeIf { it > System.currentTimeMillis() + 86_400_000 }
    private val counts = listOf(6 to "added", 5 to "updated", 7 to "removed", 4 to "changed on two devices")
        .mapNotNull { (index, label) -> rows[index].toInt().takeIf { it > 0 }?.let { "$it $label" } }

    fun reports(index: Int): Boolean = outcomes[index] == when {
        bytes != null -> "merged"
        hold != null -> "held"
        else -> "unopened"
    }

    fun message(names: List<String>): String {
        val from = ListFormatter.getInstance(Locale.getDefault()).format(names)
        return when {
            hold != null -> "Not merged with $from: $hold $step"
            bytes == null -> "Not merged with $from: This copy could not be opened. This copy needs a look."
            else -> buildString {
                if (counts.isEmpty()) append("Merged with $from; nothing changed here.")
                else append("Merged with $from: ${counts.joinToString()}.")
                clock?.let { append(" A device's clock runs ahead: this vault holds a change dated ${versionDate(it)}.") }
                problems.forEach { append(" ").append(it) }
            }
        }
    }
}

internal fun versionDate(milliseconds: Long): String =
    DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault())
        .format(Instant.ofEpochMilli(milliseconds))

internal data class EntryVersion(
    val selector: Long, val date: String, val thisDevice: Boolean, val kind: EntryKind,
    val fields: Map<Int, String>, val secrets: List<Int>
) {
    companion object {
        fun read(rows: Array<String>): List<EntryVersion> {
            val result = mutableListOf<EntryVersion>()
            var index = 0
            while (index < rows.size) {
                val selector = rows[index++].toLong()
                val date = versionDate(rows[index++].toLong())
                val thisDevice = rows[index++] == "1"
                val kind = EntryKind.fromWire(rows[index++])
                val secrets = rows[index++].split(',').mapNotNull(String::toIntOrNull)
                val count = rows[index++].toInt()
                val fields = buildMap {
                    repeat(count) { put(rows[index++].toInt(), rows[index++]) }
                }
                result += EntryVersion(selector, date, thisDevice, kind, fields, secrets)
            }
            return result
        }
    }
}
