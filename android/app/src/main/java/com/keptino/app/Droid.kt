package com.keptino.app

/** A foreground operation on one security key. Native code calls these on its I/O worker. */
interface SecurityKeyIo {
    /** Returns 1 for a USB connection, 2 for NFC, or 0 if canceled. */
    fun purpose(message: String) {}
    fun begin(): Int
    fun write(packet: ByteArray)
    fun read(): ByteArray?
    fun apdu(request: ByteArray): ByteArray
    /** Native code wipes the returned byte array after copying the PIN. */
    fun pin(): ByteArray?
}

class UnreadableCopy(message: String) : RuntimeException(message)

class DifferentVault(message: String) : RuntimeException(message)

class ChecklistItem(val checked: Boolean, val label: String)
class ChecklistView(val items: Array<ChecklistItem>, val oversized: Boolean)

internal enum class ChecklistAction(val code: Int) { Toggle(0), Add(1), Remove(2), ClearChecked(3) }

data class BackupCheck(val message: String, val problem: Boolean)

/** Public results for a single account. The recovery phrase and passphrase stay in Rust. */
data class BitcoinInspection(
    val withPassphrase: Boolean, val assumedPath: Boolean,
    val account: String, val path: String, val receive: Array<String>,
    val fingerprint: String, val fingerprintState: String, val accountKey: String,
    val descriptor: String, val descriptorState: String, val masterKey: String
)

fun interface CandidateReader { fun read(index: Int): ByteArray? }

object Core {
    @JvmStatic external fun readVault(fd: Int): VaultRead
    init { System.loadLibrary("droid") }
    @JvmStatic external fun signStorage(put: Boolean, provider: String, location: String, endpoint: String, bucket: String, name: String,
        id: String, secret: String, body: ByteArray, seconds: Long): Array<String>
    @JvmStatic external fun renameNoReplace(temp: String, destination: String): Int
    @JvmStatic external fun syncStamp(bytes: ByteArray): String
    @JvmStatic external fun syncDecide(local: String?, floor: String, verified: Array<String>, found: Array<String>, predecessor: String?, opened: String?, inputs: Array<String> = emptyArray()): Array<String>
    @JvmStatic external fun syncWriteDecision(verified: String, found: String, predecessor: String?, local: String? = null, inputs: Array<String> = emptyArray()): String
    @JvmStatic external fun preflight(): Array<String>
    @JvmStatic external fun derivePepper(seed: ByteArray, memKib: Int): ByteArray
    @JvmStatic external fun create(dbName: String, password: ByteArray, pepper: ByteArray, mib: Int, passes: Int): Long
    @JvmStatic external fun strengthPresets(): Array<String>
    @JvmStatic external fun strengthProblem(mib: Int, passes: Int): String?
    @JvmStatic external fun strengthProbeSeconds(): Double
    @JvmStatic external fun currentStrength(h: Long): IntArray
    @JvmStatic external fun prepareStrength(h: Long, file: ByteArray, password: ByteArray, pepper: ByteArray,
        mib: Int, passes: Int, io: SecurityKeyIo): Long
    @JvmStatic external fun preparePassword(h: Long, file: ByteArray, password: ByteArray, pepper: ByteArray,
        replacement: ByteArray, io: SecurityKeyIo): Long
    fun open(dbName: String, password: ByteArray, pepper: ByteArray, local: ByteArray?, remote: ByteArray?, kdfMemKib: Int, io: SecurityKeyIo? = null): Long =
        openWithKey(dbName, password, pepper, local, remote, kdfMemKib, io)
    @JvmStatic private external fun openWithKey(dbName: String, password: ByteArray, pepper: ByteArray, local: ByteArray?, remote: ByteArray?, kdfMemKib: Int, io: SecurityKeyIo?): Long
    @JvmStatic external fun openCandidates(dbName: String, password: ByteArray, pepper: ByteArray, count: Int, localIndex: Int,
        kdfMemKib: Int, reader: CandidateReader, io: SecurityKeyIo?): Long
    @JvmStatic external fun keySlots(h: Long): Array<String>
    @JvmStatic external fun hasKeySlots(file: ByteArray): Boolean
    @JvmStatic external fun fileStamp(file: ByteArray): ByteArray
    @JvmStatic external fun prepareKeys(h: Long, file: ByteArray, password: ByteArray, pepper: ByteArray, remove: Int, touchOnly: Boolean, io: SecurityKeyIo): Long
    @JvmStatic external fun modifiedTs(h: Long): Long
    @JvmStatic external fun revision(h: Long): Long
    @JvmStatic external fun uploadsPaused(h: Long): Boolean
    @JvmStatic external fun source(h: Long): Int
    @JvmStatic external fun checklist(h: Long): ChecklistView
    @JvmStatic external fun editChecklist(h: Long, action: Int, index: Int, label: String): Boolean
    @JvmStatic external fun hasField(h: Long, field: Int): Boolean
    @JvmStatic external fun listRows(h: Long): Array<String>
    @JvmStatic external fun findNames(h: Long, query: String): Array<String>
    @JvmStatic external fun generatePreview(h: Long, kind: Int, count: Int, classes: Int): Int
    @JvmStatic external fun readPreview(h: Long): ByteArray
    @JvmStatic external fun finishPreview(h: Long, apply: Boolean)
    @JvmStatic external fun bitcoinWord(prefix: ByteArray): Int
    @JvmStatic external fun bitcoinWordBytes(index: Int): ByteArray
    @JvmStatic external fun holdsBackup(h: Long): Boolean
    @JvmStatic external fun generateRecoveryPhrase(h: Long, words: Int, edited: Boolean): Boolean
    @JvmStatic external fun inspectBitcoin(h: Long): BitcoinInspection
    @JvmStatic external fun fillBitcoinField(h: Long, field: Int, value: String)
    @JvmStatic external fun bitcoinCheck(h: Long, field: Int): BackupCheck?
    @JvmStatic external fun healthReport(h: Long): Array<String>
    @JvmStatic external fun query(h: Long, q: String): Boolean
    @JvmStatic external fun next(h: Long): Boolean
    @JvmStatic external fun previous(h: Long): Boolean
    @JvmStatic external fun clear(h: Long)
    @JvmStatic external fun getField(h: Long, field: Int): ByteArray
    @JvmStatic external fun setField(h: Long, field: Int, value: ByteArray)
    /** Returns the entropy in whole bits. Only an explicit field read returns the generated text. */
    @JvmStatic external fun generatePassword(h: Long, kind: Int, count: Int, classes: Int): Int
    @JvmStatic external fun deleteSelected(h: Long, confirmedName: String): Boolean
    @JvmStatic external fun commit(h: Long): Int
    @JvmStatic external fun rename(h: Long, old: String, new: String): String?
    @JvmStatic external fun replaceEntry(h: Long, confirmedName: String): Int
    @JvmStatic external fun save(h: Long): ByteArray
    @JvmStatic external fun saveWithWriter(h: Long, previous: ByteArray?, commit: VaultCommit): ByteArray
    @JvmStatic external fun historySetting(h: Long): Int
    @JvmStatic external fun historyLog(h: Long, writer: ByteArray?): Array<String>?
    @JvmStatic external fun hasHistory(h: Long, name: String): Boolean
    @JvmStatic external fun entryHistory(h: Long, name: String, writer: ByteArray?): Array<String>
    @JvmStatic external fun historyField(h: Long, name: String, selector: Long, field: Int): ByteArray
    @JvmStatic external fun restoreHistory(h: Long, name: String, selector: Long): Long
    @JvmStatic external fun saveHistorySetting(h: Long, shown: Int, value: Int, revision: Long,
                                               previous: ByteArray?, commit: VaultCommit): ByteArray?
    @JvmStatic external fun clearAllHistory(h: Long, revision: Long, previous: ByteArray?, commit: VaultCommit): ByteArray
    @JvmStatic external fun clearChangeLog(h: Long, revision: Long, previous: ByteArray?, commit: VaultCommit): ByteArray
    @JvmStatic external fun clearEntryHistory(h: Long, name: String, token: Long, previous: ByteArray?, commit: VaultCommit): ByteArray
    @JvmStatic external fun protection(file: ByteArray): String
    @JvmStatic external fun openCopy(file: ByteArray, password: ByteArray, pepper: ByteArray, io: SecurityKeyIo?): Long
    @JvmStatic external fun hasVaultId(h: Long): Boolean
    @JvmStatic external fun sameVault(h: Long, copy: Long): Boolean
    @JvmStatic external fun protectionOf(h: Long): Array<String>
    @JvmStatic external fun drops(h: Long, copy: Long, keepOther: Boolean): Array<String>
    @JvmStatic external fun mergeAcrossAndSave(h: Long, copy: Long, keepOther: Boolean, writer: ByteArray?, commit: MergeCommit): Array<String>
    @JvmStatic external fun mergeAndSave(h: Long, copies: Array<ByteArray>, here: Int, writer: ByteArray?, commit: MergeCommit): Array<String>
    @JvmStatic external fun siblings(h: Long, name: String, writer: ByteArray?): Array<String>
    @JvmStatic external fun siblingField(h: Long, name: String, selector: Long, field: Int): ByteArray
    @JvmStatic external fun keepOne(h: Long, name: String, selector: Long)
    @JvmStatic external fun keepBoth(h: Long, name: String, selector: Long, newName: String)
    @JvmStatic external fun close(h: Long)
}


@androidx.annotation.Keep
fun interface VaultCommit {
    fun persist(bytes: ByteArray, writer: ByteArray?, revision: Long)
}


@androidx.annotation.Keep
fun interface MergeCommit {
    fun persist(bytes: ByteArray, writer: ByteArray?, revision: Long, inputs: Array<String>)
}
