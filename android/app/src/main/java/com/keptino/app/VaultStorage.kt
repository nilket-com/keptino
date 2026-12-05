package com.keptino.app

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.security.KeyStore
import java.security.MessageDigest
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import org.json.JSONArray

const val PRODUCTION_MEMORY_KIB = 4194304
const val MAX_VAULT_BYTES = 64 * 1024 * 1024
/** A vault body travels base64-encoded: four thirds of the file budget, plus line breaks a server may add. */
const val MAX_VAULT_BODY_BYTES = MAX_VAULT_BYTES / 3 * 4 + 64 * 1024
/** Bound the S3 error response separately from the vault body. */
const val MAX_METADATA_BYTES = 64 * 1024

internal fun validVaultName(name: String) = name.isNotEmpty() && '/' !in name && '\u0000' !in name

internal enum class MergeCheckpoint { Admitted, BeforeInstall, BeforeReadback, BeforeAcceptRevision }

class VaultStorage internal constructor(
    private val context: Context,
    private val mergeCheckpoint: (MergeCheckpoint) -> Unit,
) {
    constructor(context: Context) : this(context, {})

    internal companion object {
        @Volatile var settingsVersion = 0L
            private set
        private val settingsLock = Mutex()
        private val migrationLock = Any()
        private val revisionLock = Any()
    }

    private val legacy = AtomicFile(File(context.filesDir, "settings.enc"))
    private val unpersistedGuards = mutableSetOf<String>()
    private val secure = AtomicFile(File(context.filesDir, "settings-v2.enc"))
    private val store get() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val legacyAlias = "digisafe-settings"
    private val securePrefix = "digisafe-settings-v2-"

    // AtomicFile.openRead also recovers a .bak left by older framework versions.
    private fun AtomicFile.present() = Files.exists(baseFile.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS) ||
        Files.exists(File(baseFile.path + ".bak").toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS)

    init {
        for (entry in context.filesDir.list().orEmpty()) {
            val base = entry.removeSuffix(".bak")
            val name = base.removeSuffix(".digisafe")
            if (base != name && validVaultName(name)) {
                // Retry on access so a failed move of one vault cannot block other vaults.
                try { file(name) } catch (_: IOException) {}
            }
        }
    }

    fun configured() = secure.present() || legacy.present()

    // The v2 file contains a 16-byte key ID, a 12-byte GCM IV, and ciphertext + tag.
    // A fresh alias per write keeps the previous file/key pair usable until atomic commit.
    private fun alias(bytes: ByteArray): String {
        require(bytes.size >= 16 + 12 + 16) { "Invalid protected settings" }
        val id = ByteBuffer.wrap(bytes)
        return securePrefix + UUID(id.long, id.long)
    }

    private fun generateKey(alias: String): SecretKey {
        check(context.getSystemService(KeyguardManager::class.java).isDeviceSecure) {
            "Set a device PIN, pattern or password to protect Keptino setup."
        }
        fun generate(strongBox: Boolean): SecretKey {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUnlockedDeviceRequired(true)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                .build()
            return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
        }
        if (context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) {
            try { return generate(true) } catch (_: StrongBoxUnavailableException) { /* Try the default Keystore. */ }
        }
        return generate(false)
    }

    suspend fun keyProtection(): String? = settingsLock.withLock {
        if (!secure.present()) return@withLock if (legacy.present()) "Setup protection will be upgraded on authentication." else null
        val key = store.getKey(alias(secure.readFully()), null) as? SecretKey ?: return@withLock "Settings key unavailable."
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
        if (Build.VERSION.SDK_INT >= 31) when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "Settings key protected by StrongBox."
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "Settings key protected by the trusted execution environment."
            KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "Settings key is hardware-backed."
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "Settings key is software-backed."
            else -> "Settings key security level is unknown."
        } else {
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) "Settings key is hardware-backed." else "Settings key is software-backed."
        }
    }

    private fun decryptCipher(alias: String, bytes: ByteArray, offset: Int): Cipher {
        val key = store.getKey(alias, null) as? SecretKey ?: error("Settings key unavailable. Re-enter setup using the original pepper.")
        return Cipher.getInstance("AES/GCM/NoPadding").apply {
            try { init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, offset, 12)) }
            catch (e: KeyPermanentlyInvalidatedException) {
                throw IllegalStateException("Settings key invalidated. Use Change setup with the original pepper.", e)
            }
        }
    }

    private suspend fun replaceSettings(authenticate: suspend (Cipher) -> Cipher, plaintext: () -> ByteArray) {
        val previous = if (secure.present()) runCatching { alias(secure.readFully()) }.getOrNull() else null
        val id = UUID.randomUUID()
        val name = securePrefix + id
        val key = generateKey(name)
        var committed = false
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key) }
            val authorized = authenticate(cipher)
            val plain = plaintext()
            val encrypted = try { authorized.doFinal(plain) } finally { plain.fill(0) }
            val header = ByteBuffer.allocate(16).putLong(id.mostSignificantBits).putLong(id.leastSignificantBits).array()
            val blob = header + authorized.iv + encrypted
            synchronized(revisionLock) {
                settingsVersion++
                writeAtomic(secure, blob)
            }
            committed = true
            // Some AtomicFile implementations log a failed rename instead of throwing.
            // Keep both keys if the committed file cannot be verified.
            check(secure.readFully().contentEquals(blob)) { "Protected setup was not saved. Retry setup." }
        } finally {
            if (!committed) store.deleteEntry(name)
        }
        if (previous != null) store.deleteEntry(previous)
        retireLegacy()
    }

    private fun retireLegacy() {
        if (legacy.present()) {
            store.deleteEntry(legacyAlias)
            legacy.delete()
        }
    }

    suspend fun writeSettings(settings: Settings, authenticate: suspend (Cipher) -> Cipher) = settingsLock.withLock {
        replaceSettings(authenticate) { settings.encode() }
    }

    internal suspend fun configureSettings(allowKeyRecovery: Boolean, authenticate: suspend (Cipher) -> Cipher,
                                           incoming: (Settings?) -> Settings) = settingsLock.withLock {
        val old = if (configured()) try { readSettings(authenticate) } catch (e: Exception) {
            val invalidKey = generateSequence<Throwable>(e) { it.cause }.any {
                it is KeyPermanentlyInvalidatedException || it is java.security.UnrecoverableKeyException
            } || e.message?.startsWith("Settings key unavailable.") == true
            if (!allowKeyRecovery || !invalidKey) throw e
            null
        } else null
        try {
            val next = incoming(old)
            replaceSettings(authenticate) { (old?.changeDefault(next) ?: next).encode() }
        }
        finally { old?.pepper?.fill(0) }
    }

    suspend fun settings(authenticate: suspend (Cipher) -> Cipher): Settings = settingsLock.withLock { readSettings(authenticate) }

    internal suspend fun updateSettings(authenticate: suspend (Cipher) -> Cipher, change: (Settings) -> Settings): Settings = settingsLock.withLock {
        val old = readSettings(authenticate)
        try {
            val next = change(old)
            replaceSettings(authenticate) { next.encode() }
            next.copy(pepper = byteArrayOf(), settingsVersion = settingsVersion)
        } finally { old.pepper.fill(0) }
    }

    private suspend fun readSettings(authenticate: suspend (Cipher) -> Cipher): Settings {
        if (secure.present()) {
            val bytes = secure.readFully()
            val cipher = authenticate(decryptCipher(alias(bytes), bytes, 16))
            val plain = cipher.doFinal(bytes, 28, bytes.size - 28)
            // Finish retiring the old credential if a prior migration was interrupted after commit.
            return try { retireLegacy(); Settings.parse(plain) } finally { plain.fill(0) }
        }
        val bytes = legacy.readFully()
        require(bytes.size >= 28) { "Invalid legacy settings" }
        var migrated: Settings? = null
        return try {
            replaceSettings(authenticate) {
                val plain = decryptCipher(legacyAlias, bytes, 0).doFinal(bytes, 12, bytes.size - 12)
                try { Settings.parse(plain).also { migrated = it }.encode() } finally { plain.fill(0) }
            }
            checkNotNull(migrated).copy(settingsVersion = settingsVersion)
        } catch (e: Exception) {
            migrated?.pepper?.fill(0)
            throw e
        }
    }
    fun file(name: String): File {
        require(validVaultName(name)) { "Enter a vault name without a slash or NUL." }
        val current = File(context.filesDir, "$name.keptino")
        synchronized(migrationLock) {
            val old = AtomicFile(File(context.filesDir, "$name.digisafe"))
            if (old.present() && !AtomicFile(current).present()) {
                old.openRead().close() // Recover the committed file if an old atomic save was interrupted.
                Files.move(old.baseFile.toPath(), current.toPath())
            }
        }
        return current
    }
    internal fun bucketRecords(name: String): Map<String, BucketRecord> = synchronized(revisionLock) {
        val record = AtomicFile(file(name).resolveSibling("$name.buckets"))
        if (!record.present()) return@synchronized emptyMap()
        val json = JSONObject(record.openRead().use { it.readBounded(1024 * 1024, "Bucket records") }.decodeToString())
        json.keys().asSequence().associateWith { BucketRecord.from(json.getJSONObject(it)) }
    }

    internal fun writeBucketRecord(name: String, profile: String, value: BucketRecord) = synchronized(revisionLock) {
        writeBucketRecords(name, bucketRecords(name) + (profile to value))
    }

    private fun writeBucketRecords(name: String, records: Map<String, BucketRecord>) {
        val bytes = JSONObject().apply { records.forEach { (key, state) -> put(key, state.json()) } }.toString().toByteArray()
        check(bytes.size <= 1024 * 1024) { "Bucket records exceed their size limit." }
        val file = AtomicFile(file(name).resolveSibling("$name.buckets"))
        writeAtomic(file, bytes)
        verify(file, bytes)
    }

    internal fun revisionFloor(name: String): ULong = synchronized(revisionLock) {
        require(validVaultName(name))
        val record = AtomicFile(File(context.filesDir, "$name.revision"))
        val alias = "keptino-revision-$name"
        val ks = store
        val existingKey = ks.getKey(alias, null) as? SecretKey
        val aad = alias.toByteArray(Charsets.UTF_8)
        if (existingKey == null && !record.present()) 0uL else {
            check(existingKey != null && record.present()) {
                "Vault revision record unavailable. To recover, import a saved copy under a fresh name."
            }
            val bytes = record.openRead().use { input ->
                check(input.channel.size() == 36L) { "Invalid vault revision record" }
                input.readBytes()
            }
            val decrypt = Cipher.getInstance("AES/GCM/NoPadding")
            decrypt.init(Cipher.DECRYPT_MODE, existingKey, GCMParameterSpec(128, bytes, 0, 12))
            decrypt.updateAAD(aad)
            ByteBuffer.wrap(decrypt.doFinal(bytes, 12, 24)).long.toULong()
        }
    }

    // A separate keystore alias per vault also distinguishes first use from a missing record.
    // The encrypted counter is independent of pepper rotation and does not require another prompt.
    fun acceptRevision(name: String, revision: ULong, previous: ULong = revision, persist: () -> Unit = {}) = synchronized(revisionLock) {
        val floor = revisionFloor(name)
        val alias = "keptino-revision-$name"
        val existingKey = store.getKey(alias, null) as? SecretKey
        val record = AtomicFile(File(context.filesDir, "$name.revision"))
        val aad = alias.toByteArray(Charsets.UTF_8)
        check(revision >= floor) {
            "This copy is revision $revision. This device has seen $floor. To recover it, import under a fresh name and open locally."
        }
        check(previous >= floor) {
            "Another session saved revision $floor. Reopen before replacing the local vault."
        }
        persist()
        if (revision > floor) {
            val key = existingKey ?: KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).build())
                generateKey()
            }
            val encrypt = Cipher.getInstance("AES/GCM/NoPadding")
            encrypt.init(Cipher.ENCRYPT_MODE, key)
            encrypt.updateAAD(aad)
            val bytes = encrypt.iv + encrypt.doFinal(ByteBuffer.allocate(8).putLong(revision.toLong()).array())
            writeAtomic(record, bytes)
            check(record.readFully().contentEquals(bytes)) { "Could not verify the vault revision record" }
        }
    }
    internal fun requireUnusedName(name: String) = synchronized(revisionLock) {
        require(validVaultName(name)) { "Enter a vault name without a slash or NUL." }
        val endings = listOf(".keptino", ".digisafe", ".revision", ".keptino.rekey", ".keptino.merge", ".keptino.displaced", ".keptino.install", ".keptino.install.data", ".buckets", ".writer")
        // Leave room for AtomicFile's suffix on every file this head writes.
        require((name + ".keptino.rekey.new").toByteArray().size <= 255) { "Vault name is too long." }
        val occupied = endings.any { ending ->
            val target = File(context.filesDir, name + ending)
            AtomicFile(target).present() || File(target.path + ".new").exists()
        }
        val generation = Regex(Regex.escape(name) + """\.(keptino|digisafe)\.(damaged(\.[0-9]+)?|[0-9]+)(\.(bak|new))?""")
        val names = context.filesDir.list() ?: throw IOException("Could not check existing vault names.")
        check(!occupied && names.none(generation::matches) && !store.containsAlias("keptino-revision-$name")) {
            "This name already has a local vault or recovery data. Use Unlock or choose another name."
        }
    }

    internal fun acceptNewName(name: String, revision: ULong, persist: () -> Unit = {}) = synchronized(revisionLock) {
        requireUnusedName(name)
        acceptRevision(name, revision, 0uL, persist)
    }

    private fun displaced(name: String) = File(file(name).path + ".displaced")

    private fun readDisplaced(name: String): ByteArray? {
        val path = displaced(name)
        return VaultRepair(path).snapshot()?.bytes
    }
    internal fun displacedStamp(name: String) = synchronized(revisionLock) { readDisplaced(name)?.let(BucketStamp::of) }

    // A regular AtomicFile save can replace the destination. These copies must never do so.
    private fun installNew(target: File, bytes: ByteArray, acceptIdentical: Boolean = false) {
        require(bytes.size <= MAX_VAULT_BYTES) { "Vault is too large" }
        val tmp = Files.createTempFile(context.filesDir.toPath(), ".vault-", ".tmp").toFile()
        try {
            android.system.Os.chmod(tmp.path, 0x180) // 0600
            tmp.outputStream().use { it.write(bytes); it.fd.sync() }
            val errno = Core.renameNoReplace(tmp.path, target.path)
            if (errno == android.system.OsConstants.EEXIST) {
                if (!acceptIdentical) throw IOException("This name is already in use.")
                try { target.inputStream().use { verifyBytes(it, bytes) } } catch (error: IOException) {
                    throw IOException("A displaced copy is already waiting in ${target.name}. Review it in Storage.", error)
                }
            } else {
                if (errno != 0) throw IOException(android.system.ErrnoException("renameat2", errno))
                target.inputStream().use { verifyBytes(it, bytes) }
            }
            // Make the new name durable before replacing the original or removing the displaced copy.
            val directory = android.system.Os.open(context.filesDir.path, android.system.OsConstants.O_RDONLY, 0)
            try { android.system.Os.fsync(directory) } finally { android.system.Os.close(directory) }
        } finally { tmp.delete() }
    }

    internal fun adoptRanked(name: String, expected: ByteArray, winner: ByteArray) = synchronized(revisionLock) {
        try {
            installNew(displaced(name), expected, acceptIdentical = true)
        } catch (e: Exception) {
            throw IOException("Could not retain this device’s copy. ${e.message ?: displaced(name).name}", e)
        }
        check(read(name).contentEquals(expected)) { "The local vault changed. Unlock again before choosing a copy." }
        adopt(name, expected, winner)
    }

    internal fun displacedForMerge(name: String, digest: String) = synchronized(revisionLock) { pinned(name, digest) }

    private fun pinned(name: String, digest: String): ByteArray {
        val bytes = readDisplaced(name)
        check(bytes != null && BucketStamp.of(bytes).digest == digest) { "The displaced copy changed. Review it again." }
        return bytes
    }
    internal fun discardDisplaced(name: String, digest: String) = synchronized(revisionLock) {
        pinned(name, digest)
        Files.delete(displaced(name).toPath())
    }
    internal suspend fun keepDisplaced(name: String, digest: String, fresh: String,
        authenticate: suspend (Cipher) -> Cipher, settingsSaved: (Settings) -> Unit, active: () -> Boolean) = settingsLock.withLock {
        val old = readSettings(authenticate)
        try {
            check(fresh !in old.selections) { "Storage switches already exist for this name. Choose another name." }
            val next = old.copy(selections = old.selections + (fresh to emptySet()))
            replaceSettings(authenticate) {
                check(active()) { "Storage changed. Reopen the vault." }
                synchronized(revisionLock) { requireUnusedName(fresh); pinned(name, digest) }
                next.encode()
            }
            settingsSaved(next.copy(pepper = byteArrayOf(), settingsVersion = settingsVersion))
            synchronized(revisionLock) {
                check(active()) { "Storage changed. Reopen the vault." }
                requireUnusedName(fresh)
                installNew(file(fresh), pinned(name, digest))
                discardDisplaced(name, digest)
            }
        } finally { old.pepper.fill(0) }
    }

    internal suspend fun importNew(name: String, bytes: ByteArray, authenticate: suspend (Cipher) -> Cipher,
                                  active: () -> Boolean) = settingsLock.withLock {
        val settings = if (configured()) readSettings(authenticate) else null
        try {
            check(settings == null || name !in settings.selections) { "Storage switches already exist for this name. Choose another name." }
            synchronized(revisionLock) {
                check(active()) { "Import canceled." }
                requireUnusedName(name)
                installNew(file(name), bytes)
            }
        } finally { settings?.pepper?.fill(0) }
    }

    internal fun observed(name: String): VaultRead? = synchronized(revisionLock) {
        VaultRepair(file(name)).run { resume(); snapshot() }
    }

    fun read(name: String): ByteArray? = observed(name)?.bytes

    internal fun checkObserved(name: String, expected: VaultRead?) =
        synchronized(revisionLock) { VaultRepair(file(name)).checkGuard(expected) }

    // Called after authentication inside acceptRevision's lock, before the
    // revision or any bucket line moves. Returning a warning still allows
    // the authenticated in-memory copy to open.
    internal fun finishRepair(name: String, observed: VaultRead?, winner: ByteArray, localWon: Boolean): String? =
        synchronized(revisionLock) {
            val repair = VaultRepair(file(name))
            when {
                observed?.damaged == true -> {
                    check(!localWon)
                    stageMergeAdoption(name, null, winner)
                    repair.keepDamaged(observed, winner)
                    "The damaged copy was kept on this device."
                }
                observed?.repaired == true && localWon -> repair.repair(observed)
                else -> { repair.checkGuard(observed); null }
            }
        }

    internal fun save(name: String, handle: Long, previous: ULong, create: Boolean = false,
                      rekey: Boolean = false, expected: ByteArray? = null,
                      beforeCommit: (ByteArray) -> Unit = {}): ByteArray =
        checkNotNull(saveUsing(name, previous, create, rekey, expected, beforeCommit) { writer, commit ->
            Core.saveWithWriter(handle, writer, commit)
        })

    internal fun saveHistory(name: String, handle: Long, previous: ULong, expected: ByteArray?, action: HistoryAction) =
        saveUsing(name, previous, create = false, rekey = false, expected, beforeCommit = {}) { writer, commit ->
            when (action) {
                is HistoryAction.Setting -> Core.saveHistorySetting(handle, action.shown?.code ?: -1,
                    action.choice.code, action.revision.toLong(), writer, commit)
                is HistoryAction.ClearAll -> Core.clearAllHistory(handle, action.revision.toLong(), writer, commit)
                is HistoryAction.ClearLog -> Core.clearChangeLog(handle, action.revision.toLong(), writer, commit)
                is HistoryAction.ClearEntry -> Core.clearEntryHistory(handle, action.name, action.token, writer, commit)
            }
        }

    private fun saveUsing(name: String, previous: ULong, create: Boolean, rekey: Boolean, expected: ByteArray?,
                          beforeCommit: (ByteArray) -> Unit,
                          nativeSave: (ByteArray?, VaultCommit) -> ByteArray?): ByteArray? = synchronized(revisionLock) {
        if (create) requireUnusedName(name)
        check(previous >= revisionFloor(name)) { "Another session saved this vault. Reopen before saving." }
        val writer = File(context.filesDir, "$name.writer")
        val last = writerStamp(name)
        var revision = previous
        val bytes = nativeSave(last) { encoded, next, saved ->
            val original = if (hasMergeFile(name)) observed(name)?.candidate else null
            if (hasMergeFile(name) && expected != null) {
                check(original.contentEquals(expected)) { "The local vault changed. Reopen before saving." }
            }
            if (original != null) discardStagedEmpty(name, BucketStamp.of(original))
            beforeCommit(encoded)
            if (rekey && hasMergeFile(name)) {
                check(original != null) { DAMAGED_MERGE_EVIDENCE }
                stageMergeRekey(name, original, encoded)
            } else if (original != null) stageMergeCarry(name, original, encoded)
            mergeCheckpoint(MergeCheckpoint.BeforeInstall)
            if (next != null) {
                try { VaultRepair(writer).writeDurably(next) }
                catch (failure: Exception) { throw IOException("Could not record the writer stamp.", failure) }
            }
            val primary = VaultRepair(file(name))
            if (!create) primary.resume()
            primary.writeDurably(encoded, create)
            if (hasMergeFile(name)) {
                try {
                    mergeCheckpoint(MergeCheckpoint.BeforeReadback)
                    file(name).inputStream().use { verifyBytes(it, encoded) }
                } catch (e: Exception) {
                    throw UnverifiedVaultSave(e)
                }
            }
            compactMerge(name, encoded)
            revision = saved.toULong()
        } ?: return@synchronized null
        try {
            acceptRevision(name, revision, previous)
        } catch (failure: Exception) {
            // The vault committed, but this session should reopen before
            // publishing or accepting another local save.
            throw UnverifiedVaultSave(failure)
        }
        bytes
    }

    internal fun writerStamp(name: String): ByteArray? {
        val writer = File(file(name).parentFile, "$name.writer")
        return try {
            if (Files.isRegularFile(writer.toPath(), java.nio.file.LinkOption.NOFOLLOW_LINKS) && writer.length() == 16L) {
                writer.inputStream().use { it.readBounded(16, "Writer file").takeIf { bytes -> bytes.size == 16 } }
            } else null
        } catch (_: IOException) { null }
    }

    internal fun mergeAndCommit(
        name: String, handle: Long, copies: List<ByteArray>, here: Int,
        base: MergeBase, displacedDigest: String? = null,
        admit: () -> Unit, recordPeers: (List<MergeInput>) -> List<String> = { emptyList() }
    ): CommittedMerge = synchronized(revisionLock) {
        var encoded: ByteArray? = null
        val problems = mutableListOf<String>()
        val result = Core.mergeAndSave(handle, copies.toTypedArray(), here, writerStamp(name)) { bytes, writer, counter, inputs ->
            admit()
            mergeCheckpoint(MergeCheckpoint.Admitted)
            val opened = inputs.asList().chunked(3) { (index, revision, digest) ->
                MergeInput(index.toInt(), revision.toULong(), digest)
            }
            val floor = revisionFloor(name)
            val target = file(name)
            val repair = VaultRepair(target)
            val local = when (base) {
                is MergeBase.Unlock -> {
                    repair.checkGuard(base.observed)
                    check(opened.all { it.revision >= floor }) { "The revision floor changed while unlocking. Unlock again." }
                    base.observed
                }
                is MergeBase.Save -> {
                    val current = repair.snapshot()
                    check(current?.candidate.contentEquals(base.bytes) && current?.repaired == false) {
                        "The local vault changed. Reopen before merging."
                    }
                    check(base.revision >= floor && opened.first().revision == base.revision) {
                        "Another session saved this vault. Reopen before merging."
                    }
                    current
                }
            }
            if (displacedDigest != null) pinned(name, displacedDigest)
            if (writer != null) VaultRepair(File(target.parentFile, "$name.writer")).writeDurably(writer)
            val deviceBytes = local?.candidate
            val deviceDigest = deviceBytes?.let { runCatching { BucketStamp.of(it).digest }.getOrNull() }
            if (opened.none { it.digest == deviceDigest }) stageMergeAdoption(name, deviceBytes, bytes)
            else if (deviceBytes != null) stageMergeCarry(name, deviceBytes, bytes)
            mergeCheckpoint(MergeCheckpoint.BeforeInstall)
            when {
                local == null -> repair.writeDurably(bytes, create = true)
                local.damaged -> repair.keepDamaged(local, bytes)
                else -> {
                    VaultRepair(File(target.path + ".1")).writeDurably(local.bytes)
                    repair.writeDurably(bytes)
                }
            }
            try {
                mergeCheckpoint(MergeCheckpoint.BeforeReadback)
                target.inputStream().use { verifyBytes(it, bytes) }
                compactMerge(name, bytes)
                mergeCheckpoint(MergeCheckpoint.BeforeAcceptRevision)
                acceptRevision(name, counter.toULong())
            } catch (e: Exception) {
                throw UnverifiedVaultSave(e)
            }
            problems += recordPeers(opened)
            if (displacedDigest != null) {
                try { discardDisplaced(name, displacedDigest) }
                catch (e: Exception) { problems += "Could not remove ${displaced(name).name}: ${e.message.orEmpty()}" }
            }
            encoded = bytes
        }
        CommittedMerge(result, encoded, problems)
    }

    internal fun mergeAcrossAndCommit(
        name: String, handle: Long, copy: Long, keepOther: Boolean, base: MergeBase.Save,
        other: BucketStamp, displacedDigest: String?, admit: () -> Unit,
        recordPeers: (List<MergeInput>) -> List<String> = { emptyList() },
    ): CommittedMerge = synchronized(revisionLock) {
        var encoded: ByteArray? = null
        val problems = mutableListOf<String>()
        val result = Core.mergeAcrossAndSave(handle, copy, keepOther, writerStamp(name)) { bytes, writer, counter, inputs ->
            admit()
            mergeCheckpoint(MergeCheckpoint.Admitted)
            val opened = inputs.asList().chunked(3).map { (index, revision, digest) -> MergeInput(index.toInt(), revision.toULong(), digest) }
            val before = BucketStamp.of(base.bytes)
            check(opened.map { it.digest } == listOf(before.digest, other.digest)) { "The copies changed. Reopen before merging." }
            val target = file(name)
            val repair = VaultRepair(target)
            val local = repair.snapshot()
            check(local?.candidate.contentEquals(base.bytes) && local?.repaired == false) { "The local vault changed. Reopen before merging." }
            check(base.revision >= revisionFloor(name) && opened.first().revision == base.revision) {
                "Another session saved this vault. Reopen before merging."
            }
            if (displacedDigest != null) pinned(name, displacedDigest)
            val earlier = mergeEvidence(name, before)
            check(!earlier.damaged) { DAMAGED_MERGE_EVIDENCE }
            val after = BucketStamp.of(bytes)
            val previous = earlier.evidence ?: MergeEvidence.forCopy(before)
            val next = previous.boundTo(after).copy(
                inputs = previous.inputs + opened.map { it.digest },
                guardedSalts = previous.guardedSalts + setOf(before.salt, other.salt),
                predecessors = if (previous.guard) previous.predecessors
                    else recordedPredecessors(name, before.salt) + previous.predecessors)
            stageMerge(name, previous, next)
            mergeCheckpoint(MergeCheckpoint.BeforeInstall)
            if (writer != null) VaultRepair(File(target.parentFile, "$name.writer")).writeDurably(writer)
            VaultRepair(File(target.path + ".1")).writeDurably(checkNotNull(local).bytes)
            repair.writeDurably(bytes)
            try {
                mergeCheckpoint(MergeCheckpoint.BeforeReadback)
                target.inputStream().use { verifyBytes(it, bytes) }
                mergeCheckpoint(MergeCheckpoint.BeforeAcceptRevision)
                acceptRevision(name, counter.toULong())
            } catch (e: Exception) { throw UnverifiedVaultSave(e) }
            try {
                // The active evidence already grants these exact predecessors if this write is interrupted.
                if (keepOther) next.predecessors.forEach { (profile, predecessor) ->
                    bucketRecords(name)[profile]?.let { record ->
                        writeBucketRecord(name, profile, record.copy(rekeySalt = after.salt,
                            predecessor = predecessor.digest, predecessorSalt = predecessor.salt))
                    }
                }
                writeMergeEvidence(name, listOf(next))
                problems += recordPeers(opened)
            } catch (e: Exception) { problems += "Could not finish recording the merge: ${e.message.orEmpty()}" }
            if (displacedDigest != null) {
                try { discardDisplaced(name, displacedDigest) }
                catch (e: Exception) { problems += "Could not remove ${displaced(name).name}: ${e.message.orEmpty()}" }
            }
            encoded = bytes
        }
        CommittedMerge(result, encoded, problems)
    }

    fun write(name: String, bytes: ByteArray) = synchronized(revisionLock) {
        require(bytes.size <= MAX_VAULT_BYTES) { "Vault is too large to save" }
        val target = AtomicFile(file(name))
        writeAtomic(target, bytes)
        verify(target, bytes)
    }

    private fun verify(target: AtomicFile, bytes: ByteArray) {
        // AtomicFile can log a failed rename without throwing. Verify the committed
        // bytes before the caller marks the vault clean or starts a remote upload.
        target.openRead().use { verifyBytes(it, bytes) }
    }

    private fun verifyBytes(input: java.io.InputStream, bytes: ByteArray) {
        val buffer = ByteArray(8192)
        var offset = 0
        while (offset < bytes.size) {
            val n = input.read(buffer, 0, minOf(buffer.size, bytes.size - offset))
            if (n <= 0 || (0 until n).any { buffer[it] != bytes[offset + it] }) {
                throw IOException("Could not verify the saved vault")
            }
            offset += n
        }
        if (input.read() != -1) throw IOException("Could not verify the saved vault")
    }
    private fun marker(name: String) = AtomicFile(File(file(name).path + ".rekey"))

    private fun mergeFile(name: String) = AtomicFile(File(file(name).path + ".merge"))

    internal fun hasMergeFile(name: String) = synchronized(revisionLock) {
        name in unpersistedGuards || mergeFile(name).present()
    }

    private fun evidenceRows(name: String): List<MergeEvidence> {
        val file = mergeFile(name)
        if (!file.present()) return emptyList()
        val data = file.openRead().use { it.readBounded(MAX_METADATA_BYTES, "Merge evidence") }.decodeToString().trim()
        val legacy = data.startsWith("[")
        val rows = if (legacy) JSONArray(data) else JSONObject(data).let {
            require(it.get("version") == 2)
            it.getJSONArray("entries")
        }
        require(rows.length() in 1..2)
        return (0 until rows.length()).map { MergeEvidence.parse(rows.getJSONObject(it), legacy) }.also {
            require(it.mapNotNull(MergeEvidence::installedDigest).let { digests -> digests.size == digests.toSet().size })
        }
    }

    private fun writeMergeEvidence(name: String, rows: List<MergeEvidence>) {
        check(rows.all { it.installedDigest != null })
        val data = JSONObject().put("version", 2).put("entries", JSONArray(rows.map(MergeEvidence::json)))
            .toString().toByteArray()
        check(data.size <= MAX_METADATA_BYTES) { "Merge evidence exceeds its size limit." }
        val file = mergeFile(name)
        writeAtomic(file, data)
        verify(file, data)
        syncMergeDirectory()
    }

    private fun syncMergeDirectory() {
        val directory = android.system.Os.open(context.filesDir.path, android.system.OsConstants.O_RDONLY, 0)
        try { android.system.Os.fsync(directory) } finally { android.system.Os.close(directory) }
    }

    internal fun mergeEvidence(name: String, local: BucketStamp?): MergeEvidenceRead = synchronized(revisionLock) {
        if (name in unpersistedGuards) return@synchronized MergeEvidenceRead(damaged = true)
        readMergeEvidence(name, local)
    }

    private fun readMergeEvidence(name: String, local: BucketStamp?): MergeEvidenceRead =
        try {
            val rows = evidenceRows(name)
            val selected = local?.let { stamp -> rows.firstOrNull { it.covers(stamp) }?.boundTo(stamp) }
            MergeEvidenceRead(selected?.takeUnless { it.empty }, rows.isNotEmpty() && selected == null)
        } catch (_: Exception) { MergeEvidenceRead(damaged = true) }

    private fun recordedPredecessors(name: String, salt: String): Map<String, MergePredecessor> =
        bucketRecords(name).mapNotNull { (profile, value) ->
            val digest = value.predecessor
            val earlierSalt = value.predecessorSalt
            if (value.rekeySalt == salt && digest != null && earlierSalt != null)
                profile to MergePredecessor(digest, earlierSalt) else null
        }.toMap()

    internal fun stageMergeRekey(name: String, original: ByteArray, successor: ByteArray): Boolean = synchronized(revisionLock) {
        val before = BucketStamp.of(original)
        val after = BucketStamp.of(successor)
        val read = mergeEvidence(name, before)
        check(!read.damaged) { DAMAGED_MERGE_EVIDENCE }
        val previous = read.evidence ?: return@synchronized false
        val base = bucketRecords(name).filterValues { it.verified == before.digest }
            .mapValues { MergePredecessor(before.digest, before.salt) }
        val predecessors = if (previous.guard) previous.predecessors + base
            else recordedPredecessors(name, before.salt) + previous.predecessors + base
        stageMerge(name, previous, previous.boundTo(after).copy(predecessors = predecessors))
        true
    }

    private fun stageMerge(name: String, previous: MergeEvidence?, next: MergeEvidence) {
        if (previous?.installedDigest == next.installedDigest) return
        writeMergeEvidence(name, listOfNotNull(previous, next))
    }

    private fun stageMergeCarry(name: String, previous: ByteArray, successor: ByteArray) {
        val stamp = BucketStamp.of(previous)
        val active = mergeEvidence(name, stamp).evidence ?: return
        stageMerge(name, active, active.boundTo(BucketStamp.of(successor)))
    }

    private fun stageMergeAdoption(name: String, previous: ByteArray?, successor: ByteArray) {
        if (!hasMergeFile(name)) return
        val stamp = previous?.let { runCatching { BucketStamp.of(it) }.getOrNull() }
        val read = mergeEvidence(name, stamp)
        val active = read.evidence ?: stamp?.takeIf { read.damaged }?.let { MergeEvidence.forCopy(it, guard = true) }
        if (active == null && !read.damaged) {
            if (stamp != null) discardStagedEmpty(name, stamp)
            return
        }
        val records = bucketRecords(name)
        val detached = records.mapValues { (profile, record) ->
            if (record.verified == stamp?.digest || record.verified in active?.inputs.orEmpty() ||
                active?.predecessors?.get(profile)?.digest == record.verified ||
                record.rekeySalt != null && record.predecessor != null && (read.damaged || record.rekeySalt == stamp?.salt))
                BucketRecord("new", BucketStatus.Conflict, "choose a copy", mergeHold = record.mergeHold)
            else record
        }
        stageMerge(name, active, MergeEvidence.forCopy(BucketStamp.of(successor), guard = true))
        unpersistedGuards.remove(name)
        if (records != detached) writeBucketRecords(name, detached)
    }

    // A first merge can stop before installing anything. Finish retiring
    // its empty entry before an unrelated write can replace those bytes.
    private fun discardStagedEmpty(name: String, stamp: BucketStamp) {
        if (hasMergeFile(name) && mergeEvidence(name, stamp) == MergeEvidenceRead()) {
            mergeFile(name).delete()
            check(!hasMergeFile(name)) { "Could not clear staged merge evidence." }
            syncMergeDirectory()
        }
    }

    /** Reconcile only from the readable bytes installed in the local vault. */
    internal fun reconcileMerge(name: String, committed: ByteArray): String? = synchronized(revisionLock) {
        if (!hasMergeFile(name)) return@synchronized null
        val installed = observed(name)?.takeUnless { it.repaired || it.damaged }?.candidate ?: return@synchronized null
        if (!installed.contentEquals(committed)) return@synchronized null
        val stamp = BucketStamp.of(installed)
        if (mergeEvidence(name, stamp).damaged) {
            return@synchronized try {
                writeMergeEvidence(name, listOf(MergeEvidence.forCopy(stamp, guard = true)))
                unpersistedGuards.remove(name)
                RECOVERED_MERGE_EVIDENCE
            } catch (_: Exception) {
                unpersistedGuards.add(name)
                DAMAGED_MERGE_EVIDENCE
            }
        }
        compactMerge(name, committed)
        null
    }

    private fun compactMerge(name: String, committed: ByteArray) {
        if (!hasMergeFile(name) || name in unpersistedGuards) return
        val stamp = BucketStamp.of(committed)
        val local = observed(name)?.takeUnless { it.repaired || it.damaged }?.candidate
        if (!local.contentEquals(committed)) return
        val rows = runCatching { evidenceRows(name) }.getOrNull() ?: return
        val active = rows.firstOrNull { it.covers(stamp) }?.boundTo(stamp) ?: return
        if (active.empty) mergeFile(name).delete()
        else runCatching { writeMergeEvidence(name, listOf(active)) }
    }

    internal fun canSettleMerge(name: String, stamp: BucketStamp, enabled: Set<String>): Boolean = synchronized(revisionLock) {
        enabled.isNotEmpty() && mergeEvidence(name, stamp).evidence != null &&
            bucketRecords(name).keys.all { it in enabled }
    }

    internal fun settleMerge(name: String, committed: ByteArray, freshEtags: Map<String, String?>,
                             current: () -> Boolean, record: (Map<String, BucketRecord>) -> Unit) =
        synchronized(revisionLock) {
            val stamp = BucketStamp.of(committed)
            if (!current() || !canSettleMerge(name, stamp, freshEtags.keys)) return@synchronized
            val local = observed(name)?.takeUnless { it.repaired || it.damaged }?.candidate
            if (local.contentEquals(committed)) {
                val synced = freshEtags.mapValues { (_, etag) ->
                    BucketRecord(stamp.digest, BucketStatus.Synced, "revision ${stamp.revision}", etag)
                }
                if (bucketRecords(name) != synced) writeBucketRecords(name, synced)
                record(synced)
                mergeFile(name).delete()
            }
    }

    internal fun markers(name: String): List<RekeyMarker> = synchronized(revisionLock) {
        val file = marker(name)
        if (!file.present()) return@synchronized emptyList()
        val bytes = file.openRead().use {
            check(it.channel.size() in 1..512) { "Invalid rekey marker" }
            it.readBytes()
        }
        bytes.toString(Charsets.US_ASCII).lines().map(RekeyMarker::parse).also { require(it.size in 1..2) }
    }

    // Keep the previous marker until the successor file has committed. After
    // a crash either file can still identify its own predecessor.
    internal fun writeRekey(name: String, before: ByteArray?, successor: ByteArray, predecessor: String) {
        stageRekey(name, before, successor, predecessor)
        write(name, successor)
    }

    internal fun stageRekey(name: String, before: ByteArray?, successor: ByteArray, predecessor: String) {
        val stamp = Core.fileStamp(successor)
        val previous = before?.let { Core.fileStamp(it) }?.let { stamp -> markers(name).lastOrNull { it.covers(stamp) } }
        val rows = listOfNotNull(previous, RekeyMarker.from(stamp, predecessor))
        val data = rows.joinToString("\n") { it.encode() }.toByteArray(Charsets.US_ASCII)
        val target = marker(name)
        writeAtomic(target, data)
        verify(target, data)
    }

    internal fun clearMarker(name: String, committed: ByteArray) = synchronized(revisionLock) {
        if (marker(name).present() && read(name).contentEquals(committed)) marker(name).delete()
    }

    internal fun adopt(name: String, expected: ByteArray?, downloaded: ByteArray) = synchronized(revisionLock) {
        val current = read(name)
        if (current.contentEquals(downloaded)) { clearMarker(name, downloaded); return@synchronized }
        check(current.contentEquals(expected)) { "Local vault changed. Reopen before adopting." }
        if (expected != null) {
            val generation = AtomicFile(File(file(name).path + ".1"))
            writeAtomic(generation, expected)
            verify(generation, expected)
        }
        stageMergeAdoption(name, expected, downloaded)
        mergeCheckpoint(MergeCheckpoint.BeforeInstall)
        write(name, downloaded)
        mergeCheckpoint(MergeCheckpoint.BeforeReadback)
        marker(name).delete()
        compactMerge(name, downloaded)
    }

    private fun writeAtomic(file: AtomicFile, bytes: ByteArray) {
        val stream = file.startWrite()
        try { stream.write(bytes); file.finishWrite(stream) }
        catch (e: Exception) { file.failWrite(stream); throw e }
    }
}

internal fun java.io.InputStream.readBounded(limit: Int, label: String): ByteArray {
    val output = java.io.ByteArrayOutputStream()
    val buffer = ByteArray(8192)
    while (true) {
        val count = read(buffer, 0, minOf(buffer.size, limit - output.size() + 1))
        if (count < 0) return output.toByteArray()
        check(count <= limit - output.size()) { "$label is too large" }
        output.write(buffer, 0, count)
    }
}

/** Compare against the encrypted object observed at unlock or the last successful upload. */
// "-" identifies an observed missing object. "?" records an offline rekey.
internal fun fingerprint(bytes: ByteArray?): String = bytes?.let {
    android.util.Base64.encodeToString(MessageDigest.getInstance("SHA-256").digest(it), android.util.Base64.NO_WRAP)
} ?: "-"

internal data class RekeyMarker(val salt: String, val revision: ULong, val predecessor: String) {
    fun covers(stamp: ByteArray): Boolean {
        val local = from(stamp, predecessor)
        return salt == local.salt && local.revision >= revision
    }
    fun encode() = "$salt $revision $predecessor"
    companion object {
        fun from(stamp: ByteArray, predecessor: String): RekeyMarker {
            require(stamp.size == 40)
            val salt = android.util.Base64.encodeToString(stamp, 0, 32, android.util.Base64.NO_WRAP)
            return RekeyMarker(salt, ByteBuffer.wrap(stamp, 32, 8).long.toULong(), predecessor)
        }
        fun parse(line: String): RekeyMarker {
            val fields = line.split(' ')
            require(fields.size == 3 && fields[0].length == 44 &&
                (fields[2].length == 44 || fields[2] == "-" || fields[2] == "?")) { "Invalid rekey marker" }
            return RekeyMarker(fields[0], fields[1].toULong(), fields[2])
        }
    }
}

internal class CloudSession(
    private val client: VaultRemote,
    private val name: String,
    original: ByteArray?,
    private var offline: Boolean,
    initiallyPaused: Boolean,
    pendingPredecessor: String? = null,
) {
    val label get() = client.label
    private var expected = pendingPredecessor ?: fingerprint(original)
    val predecessor get() = if (offline && pendingPredecessorAtOpen == null) "?" else expected
    private val pendingPredecessorAtOpen = pendingPredecessor
    fun allowEmpty() { expected = "-"; offline = false; paused = false }
    fun rekeyCommitted() { if (predecessor == "?") paused = true }
    var paused = initiallyPaused
        private set

    suspend fun upload(bytes: ByteArray, active: () -> Boolean): Boolean {
        if (paused) return false
        val remote = withContext(Dispatchers.IO) { client.fetch(name) }
        val observed = fingerprint(remote.bytes)
        if (!active()) return false
        if (observed != expected && !(offline && pendingPredecessorAtOpen == null && observed == "-")) {
            paused = true
            return false
        }
        if (!withContext(Dispatchers.IO) { client.put(name, bytes, remote) }) {
            paused = true
            return false
        }
        expected = fingerprint(bytes)
        offline = false
        return true
    }
}
