package com.keptino.app

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.util.AtomicFile
import androidx.annotation.Keep
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest

@Keep
class VaultRead(val bytes: ByteArray, val guard: ByteArray, private val state: Int) {
    val damaged get() = state == 3
    val repaired get() = state == 1 || state == 2
    val refusedBlocks get() = state == 2
    val candidate get() = bytes.takeUnless { damaged }
}

// Only accessed under VaultStorage's revision lock. A journal binds a staged
// authenticated file to its original primary and the chosen preservation name.
internal class VaultRepair(private val primary: File) {
    private val stage = File(primary.path + ".install.data")
    private val journal = File(primary.path + ".install")
    private val directory = primary.parentFile!!
    private fun present(file: File) = Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS)
    private fun syncDir() {
        val fd = Os.open(directory.path, OsConstants.O_RDONLY, 0)
        try { Os.fsync(fd) } finally { Os.close(fd) }
    }

    private fun regular(file: File) {
        if (present(file)) check(Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) { "Not a regular vault file." }
    }

    fun snapshot(): VaultRead? {
        val backup = File(primary.path + ".bak")
        regular(primary)
        regular(backup)
        if (!present(primary) && !present(backup)) return null
        return AtomicFile(primary).openRead().use { stream ->
            ParcelFileDescriptor.dup(stream.fd).use { Core.readVault(it.fd) }
        }
    }

    fun checkGuard(expected: VaultRead?) {
        val current = snapshot()
        check(current?.guard.contentEquals(expected?.guard)) { "The local vault changed while unlocking. Unlock again." }
    }

    private fun temp(bytes: ByteArray): File {
        val file = Files.createTempFile(directory.toPath(), ".vault-", ".tmp").toFile()
        try {
            file.outputStream().use { it.write(bytes); it.fd.sync() }
            return file
        } catch (e: Exception) { file.delete(); throw e }
    }

    private fun renameNew(from: File, to: File) {
        val errno = Core.renameNoReplace(from.path, to.path)
        if (errno != 0) throw IOException(android.system.ErrnoException("renameat2", errno))
    }

    private fun stageNew(file: File, bytes: ByteArray) {
        val tmp = temp(bytes)
        try { renameNew(tmp, file); syncDir() } finally { tmp.delete() }
    }

    // Read back plain bytes. A second repairing read could mask a failed write.
    private fun raw(file: File): ByteArray {
        regular(file)
        return file.inputStream().use { it.readBounded(MAX_VAULT_BYTES, "Vault") }
    }
    private fun digest(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
    private fun ByteArray.toHex() = joinToString("") { "%02x".format(it) }
    private fun archive(number: Int) = File(primary.path + if (number == 1) ".damaged" else ".damaged.$number")

    fun writeDurably(bytes: ByteArray, create: Boolean = false,
                     sync: () -> Unit = ::syncDir, readBack: (File) -> ByteArray = ::raw) {
        regular(primary)
        val tmp = temp(bytes)
        try {
            if (create) renameNew(tmp, primary) else Os.rename(tmp.path, primary.path)
            try {
                sync()
            } catch (first: Exception) {
                try {
                    check(readBack(primary).contentEquals(bytes)) { "Stored bytes differ." }
                    sync()
                } catch (second: Exception) {
                    second.addSuppressed(first)
                    throw UnverifiedVaultSave(second)
                }
            }
        } finally { tmp.delete() }
    }

    fun repair(expected: VaultRead, readBack: (File) -> ByteArray = ::raw): String {
        checkGuard(expected)
        var committed = false
        try {
            val tmp = temp(expected.bytes)
            try {
                Os.rename(tmp.path, primary.path)
                committed = true
                syncDir()
                check(readBack(primary).contentEquals(expected.bytes)) { "Stored bytes differ." }
            } finally { tmp.delete() }
        } catch (e: Exception) {
            if (committed) throw IOException("The repaired file could not be verified. Unlock again.", e)
            return "The vault was recovered in memory. The file on disk is still damaged. The next save writes a new one."
        }
        return if (expected.refusedBlocks) "The vault file was repaired after storage refused part of it." else "The vault file was repaired."
    }

    fun keepDamaged(expected: VaultRead, winner: ByteArray, afterArchive: () -> Unit = {}) {
        checkGuard(expected)
        val index = generateSequence(1) { Math.addExact(it, 1) }.first { !present(archive(it)) }
        val record = listOf(index.toString(), expected.guard.toHex(), digest(winner)).joinToString("\n")
        stageNew(stage, winner)
        stageNew(journal, record.toByteArray(Charsets.US_ASCII))
        resume(afterArchive)
    }

    fun resume(afterArchive: () -> Unit = {}) {
        if (!present(journal)) {
            // Killed after staging, before publishing the intent. The primary
            // still owns its name; a subsequent attempt can stage afresh.
            if (present(primary) && Files.deleteIfExists(stage.toPath())) syncDir()
            return
        }
        regular(journal)
        val fields = journal.inputStream().use { it.readBounded(256, "Recovery record") }.decodeToString().split('\n')
        require(fields.size == 3 && fields[1].matches(Regex("[0-9a-f]{64}")) && fields[2].matches(Regex("[0-9a-f]{64}"))) { "Invalid recovery record." }
        val damaged = archive(fields[0].toInt().also { require(it > 0) })
        if (present(primary) && present(damaged)) {
            check(digest(raw(primary)) == fields[2]) { "The local vault changed during recovery. Unlock again." }
            // A previous process may have installed the copy just before dying.
            syncDir()
        } else {
            val staged = try { digest(raw(stage)) == fields[2] } catch (_: IOException) { false }
            if (!staged) {
                if (!present(primary) && present(damaged)) { renameNew(damaged, primary); syncDir() }
                Files.deleteIfExists(journal.toPath()); syncDir()
                throw IOException("Recovery still needs the bucket. Switch it on and unlock again.")
            }
            if (present(primary)) {
                check(snapshot()?.guard?.toHex() == fields[1]) { "The local vault changed while unlocking. Unlock again." }
                renameNew(primary, damaged)
                syncDir()
                afterArchive()
            } else {
                check(present(damaged)) { "The damaged copy is missing. Recovery stopped." }
                // Make the prior archive rename durable before installing over its old name.
                syncDir()
            }
            renameNew(stage, primary); syncDir()
            check(digest(raw(primary)) == fields[2]) { "Could not verify the installed bucket copy. Unlock again." }
        }
        Files.delete(journal.toPath()); syncDir()
    }
}

internal class UnverifiedVaultSave(cause: Throwable) : IOException("The saved vault could not be verified. Unlock again.", cause)
