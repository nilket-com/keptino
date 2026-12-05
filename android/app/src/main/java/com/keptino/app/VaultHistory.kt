package com.keptino.app

internal const val DAMAGED_HISTORY_SETTING = "This vault's entry history setting is from a later Keptino or damaged."
internal const val HISTORY_CHANGED = "The vault changed. Review it again."

internal enum class HistorySetting(val code: Int, val label: String, val description: String) {
    Off(0, "Off", "off"),
    On(1, "On", "on"),
    Wallets(2, "On, including Bitcoin wallets", "on, including Bitcoin wallets");

    companion object {
        fun read(code: Int) = entries.firstOrNull { it.code == code }
    }
}

internal data class HistoryLine(val time: Long, val who: String, val what: String) {
    companion object {
        fun read(lines: Array<String>?) = lines?.asList()?.chunked(3) { (time, who, what) ->
            HistoryLine(time.toLong(), who, what)
        }
    }
}

internal data class HistoryCard(
    val selector: Long,
    val time: Long,
    val who: String,
    val kind: EntryKind,
    val fields: List<Pair<Int, String>>,
    val secrets: List<Int>,
)

internal data class EntryHistory(val token: Long?, val problem: String?, val cards: List<HistoryCard>) {
    companion object {
        fun read(rows: Array<String>): EntryHistory {
            val input = rows.iterator()
            val token = input.next().toLongOrNull()
            val problem = when (input.next()) {
                "entry" -> "This entry's history is from a later Keptino or damaged."
                "setting" -> "$DAMAGED_HISTORY_SETTING Change it in History."
                else -> null
            }
            val cards = buildList {
                while (input.hasNext()) {
                    val selector = input.next().toLong()
                    val time = input.next().toLong()
                    val who = input.next()
                    val kind = EntryKind.fromWire(input.next())
                    val secrets = input.next().split(',').mapNotNull(String::toIntOrNull)
                    val fields = List(input.next().toInt()) { input.next().toInt() to input.next() }
                    add(HistoryCard(selector, time, who, kind, fields, secrets))
                }
            }
            return EntryHistory(token, problem, cards)
        }
    }
}

internal sealed class HistoryAction(
    val title: String,
    val button: String,
    val details: String,
    val saved: String,
    val blocked: String,
) {
    class Setting(val shown: HistorySetting?, val choice: HistorySetting, val revision: ULong) : HistoryAction(
        "Change entry history?", "Change",
        listOfNotNull(
            "This clears the history of every entry, logins and notes included.".takeIf { shown != HistorySetting.Off },
            when (choice) {
                HistorySetting.Off -> null
                HistorySetting.On -> "Earlier passwords, PINs and notes will be kept in the vault."
                HistorySetting.Wallets -> "Earlier passwords, PINs, notes, recovery phrases and BIP39 passphrases will be kept in the vault."
            },
        ).joinToString(" "),
        "Entry history is now ${choice.description}. Saving the vault.",
        "Save or discard your changes before changing entry history.",
    )

    class ClearAll(val revision: ULong) : HistoryAction(
        "Clear all history?", "Clear all history", "Clear the history of every entry?",
        "Cleared all entry history. Saving the vault.",
        "Save or discard your changes before clearing entry history.",
    )

    class ClearLog(val revision: ULong) : HistoryAction(
        "Clear the change log?", "Clear change log", "",
        "Cleared the change log. Saving the vault.",
        "Save or discard your changes before clearing the change log.",
    )

    class ClearEntry(val name: String, val token: Long) : HistoryAction(
        "Clear the history of '$name'?", "Clear history", "",
        "Cleared the history of '$name'. Saving the vault.",
        "Save or discard your changes before clearing entry history.",
    )
}
