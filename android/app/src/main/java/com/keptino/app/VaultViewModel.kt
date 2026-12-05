package com.keptino.app

import android.app.Application
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.icu.text.ListFormatter
import android.os.PowerManager
import androidx.core.content.ContextCompat
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.util.Locale
import javax.crypto.Cipher
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal data class GeneratorOptions(
    val passphrase: Boolean = false,
    val length: String = "24",
    val words: String = "6",
    val classes: Int = 15,
) {
    val count: Int? get() = (if (passphrase) words else length).toIntOrNull()
    val valid: Boolean get() = if (passphrase) (count ?: 0) in 1..32 else (count ?: 0) in 1..256 && classes != 0
}

internal enum class EntryKind(val wire: String?, val label: String) {
    Login("", "Login"), Bitcoin("bitcoin", "Bitcoin backup"), Note("note", "Note"),
    Checklist("checklist", "Checklist"), Unknown(null, "Unknown kind");

    companion object {
        fun fromWire(text: String) = entries.firstOrNull { it.wire == text } ?: Unknown
    }
}

internal data class EntryRow(val name: String, val username: String, val tags: List<String>, val weak: Boolean, val kind: EntryKind, val siblings: Int)

internal sealed interface ProtectionChange {
    class Keys(val remove: Int, val touchOnly: Boolean) : ProtectionChange
    class Cost(val strength: Strength) : ProtectionChange
    class Password(val newPassword: ByteArray) : ProtectionChange
}

class VaultViewModel internal constructor(
    application: Application,
    val storage: VaultStorage,
    private val connectBucket: (BucketProfile) -> VaultRemote,
) : AndroidViewModel(application) {
    constructor(application: Application) : this(application, VaultStorage(application), { S3Remote(it) })

    private val preferences = application.getSharedPreferences("vault_lock", Context.MODE_PRIVATE)
    var lockOnScreenOff by mutableStateOf(preferences.getBoolean("screen_off", true)); private set
    private val screenLocks = MutableLiveData<Long>()
    internal val screenLockEvents: LiveData<Long> get() = screenLocks

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) lockForScreenOff()
        }
    }

    init {
        ContextCompat.registerReceiver(application, screenReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    fun useScreenLock(enabled: Boolean) {
        lockOnScreenOff = enabled
        preferences.edit().putBoolean("screen_off", enabled).apply()
    }

    private fun lockForScreenOff() {
        if (!lockOnScreenOff) return
        lock()
        screenLocks.value = (screenLocks.value ?: 0L) + 1
    }

    internal fun checkDeviceLock() {
        val app = getApplication<Application>()
        if (!app.getSystemService(PowerManager::class.java).isInteractive ||
            app.getSystemService(KeyguardManager::class.java).isDeviceLocked) lockForScreenOff()
    }

    var configured by mutableStateOf(storage.configured()); private set
    var unlocked by mutableStateOf(false); private set
    var busy by mutableStateOf(false); private set
    var status by mutableStateOf(""); private set
    private var vaultName by mutableStateOf("main")
    var dbName: String
        get() = vaultName
        set(value) { if (vaultName != value) { clearBucketChoices(); vaultName = value } }
    var query by mutableStateOf("")
    var selectedTag by mutableStateOf<String?>(null)
    var weakOnly by mutableStateOf(false)
    var fields by mutableStateOf(List(13) { "" }); private set
    internal val entryKind get() = EntryKind.fromWire(fields[9])
    val isBitcoin get() = entryKind == EntryKind.Bitcoin
    var checklist by mutableStateOf<ChecklistView?>(null); private set
    internal val checklistNeedsSave get() = currentEntryName in pendingNames
    var olderSecretFields by mutableStateOf(emptyList<Int>()); private set
    var revealed by mutableStateOf(setOf<Int>()); private set
    var dirty by mutableStateOf(false); private set
    var healthRows by mutableStateOf<Array<String>?>(null); private set
    var inspection by mutableStateOf<BitcoinInspection?>(null); private set
    private var inspectRequest = 0L
    internal var generator by mutableStateOf(GeneratorOptions())
    var keyProtection by mutableStateOf<String?>(null); private set
    private var sessionSync: CloudSession? = null
    private var mergeProfiles = false
    private var buckets: BucketSync? = null
    internal var bucketRows by mutableStateOf(emptyList<BucketRow>()); private set
    internal var bucketChoices by mutableStateOf(emptyList<BucketChoice>()); private set
    private var choiceVault: String? = null
    private var failedDisplacement: Pair<BucketStamp, BucketStamp>? = null
    internal fun clearBucketChoices() {
        if (bucketChoices.isNotEmpty()) status = ""
        choiceVault = null
        failedDisplacement = null
        bucketChoices = emptyList()
    }
    internal var displacedCopy by mutableStateOf<BucketStamp?>(null); private set
    internal var canMergeDisplaced by mutableStateOf(false); private set
    internal var canMergeAcrossDisplaced by mutableStateOf(false); private set
    internal var crossMerge by mutableStateOf<CrossMergeDialog?>(null); private set
    private var crossMergeProfiles by mutableStateOf(false)
    private var mergeProtection by mutableStateOf<String?>(null)
    private var mergeInputs by mutableStateOf(emptySet<String>())
    private data class StorageMergeStatus(val stamp: BucketStamp?, val protection: String?,
        val profilePath: Boolean, val inputs: Set<String>)
    internal var storagePanel by mutableStateOf(false); private set
    internal var editingBucket by mutableStateOf<BucketDraft?>(null)
    internal var setupBucket by mutableStateOf(BucketDraft())
        private set
    private fun showBuckets(sync: BucketSync) { buckets = sync; bucketRows = sync.rows }
    internal fun closeStorage() { cancelCrossMerge(); editingBucket = null; storagePanel = false; if (!unlocked) { buckets = null; bucketRows = emptyList() } }
    internal fun openStorage(authenticate: suspend (Cipher) -> Cipher) = task { started ->
        if (buckets == null) {
            val sync = withContext(Dispatchers.IO) {
                val settings = storage.settings(authenticate)
                try { BucketSync(dbName, settings, storage, connectBucket) } finally { settings.pepper.fill(0) }
            }
            if (started != generation) return@task
            showBuckets(sync)
        }
        val local = heldFile
        val (stamp, protection, profilePath, inputs) = withContext(Dispatchers.IO) {
            val stamp = local?.let(BucketStamp::of)
            StorageMergeStatus(stamp, local?.let { runCatching { Core.protection(it) }.getOrNull() },
                mergeProfiles && storage.markers(dbName).isEmpty(),
                stamp?.let { storage.mergeEvidence(dbName, it).evidence?.inputs }.orEmpty())
        }
        if (started != generation) return@task
        localBucketStamp = stamp
        mergeProtection = protection
        crossMergeProfiles = profilePath
        mergeInputs = inputs
        storagePanel = true
        displacedCopy = null
        canMergeDisplaced = false
        canMergeAcrossDisplaced = false
        if (unlocked) refreshDisplaced(dbName, started)
    }
    private suspend fun refreshDisplaced(name: String, started: Long) {
        val base = heldFile
        val allowMerge = mergeProfiles
        val (stamp, sameProtection, differentProtection) = withContext(Dispatchers.IO) {
            val stamp = storage.displacedStamp(name)
            val same = if (stamp != null && base != null && allowMerge && storage.markers(name).isEmpty()) runCatching {
                Core.protection(storage.displacedForMerge(name, stamp.digest)) == Core.protection(base)
            }.getOrNull() else null
            Triple(stamp, same == true, same == false)
        }
        if (started == generation && dbName == name) {
            displacedCopy = stamp
            canMergeDisplaced = sameProtection
            canMergeAcrossDisplaced = differentProtection
        }
    }

    internal fun mergeChoice(row: BucketRow): BucketChoice? {
        val ours = mergeProtection ?: return null
        val theirs = row.protection ?: return null
        val stamp = row.stamp ?: return null
        return if (crossMergeProfiles && unlocked && row.enabled && ours != theirs && stamp.digest !in mergeInputs)
            BucketChoice(row.profile, stamp) else null
    }

    private fun checkCrossMerge(attempt: CrossMergeAttempt) {
        check(!attempt.canceled.get() && attempt.generation == generation && unlocked && handle == attempt.handle &&
            attempt.base.bytes === heldFile && heldRevision == attempt.base.revision && !dirty && !editing &&
            !changingPassword && recordedStrength == null && mergeProfiles && buckets === attempt.group && attempt.group.current()) {
            "Not merged: the vault changed while merging. Try again."
        }
        check(attempt.displaced || attempt.group.targets.any { it.name == attempt.target.profile }) { "Storage changed. Reopen the vault." }
    }

    internal fun startCrossMerge(target: BucketChoice) = task { started ->
        val group = checkNotNull(buckets)
        val attempt = CrossMergeAttempt(target, group, MergeBase.Save(checkNotNull(heldFile), heldRevision), handle, started)
        checkCrossMerge(attempt)
        check(crossMerge == null && storagePanel && crossMergeProfiles) { "Reopen the vault before merging." }
        check(Core.hasVaultId(handle)) { "This vault does not show its vault id, so it cannot merge with a copy under another password." }
        crossMerge = CrossMergeDialog.Fetching(attempt)
        try {
            val peer = withContext(Dispatchers.IO) {
                check(storage.markers(group.name).isEmpty()) { "Finish the pending password change before merging." }
                val evidence = storage.mergeEvidence(group.name, BucketStamp.of(attempt.base.bytes))
                check(!evidence.damaged) { DAMAGED_MERGE_EVIDENCE }
                check(attempt.displaced || target.stamp.digest !in evidence.evidence?.inputs.orEmpty()) {
                    "This copy is already merged. Save to upload it."
                }
                val bytes = if (attempt.displaced) storage.displacedForMerge(group.name, target.stamp.digest)
                    else group.candidate(target, null, "That copy changed since it was shown. Look again.")
                check(Core.protection(bytes) != Core.protection(attempt.base.bytes)) { "That copy uses this device's protection." }
                bytes
            }
            if (!attempt.canceled.get()) {
                checkCrossMerge(attempt)
                crossMerge = CrossMergeDialog.Password(attempt, peer)
                status = ""
            }
        } finally { if ((crossMerge as? CrossMergeDialog.Fetching)?.attempt === attempt) crossMerge = null }
    }

    internal fun openCrossMerge(password: ByteArray, authenticate: suspend (Cipher) -> Cipher, securityKey: () -> AndroidSecurityKey) = task(password) {
        val dialog = crossMerge as? CrossMergeDialog.Password ?: return@task
        val attempt = dialog.attempt
        checkCrossMerge(attempt)
        val key = securityKey()
        activeKey = key
        crossMerge = CrossMergeDialog.Opening(attempt)
        var copy = 0L
        var settings: Settings? = null
        try {
            val authorized = withContext(Dispatchers.IO) { storage.settings { cipher ->
                key.awaitingDeviceCredential = true
                try { authenticate(cipher) } finally { key.awaitingDeviceCredential = false }
            } }
            settings = authorized
            if (attempt.canceled.get()) return@task
            checkCrossMerge(attempt)
            // Take ownership before returning to the main dispatcher, even if the activity stopped.
            val descriptions = withContext(Dispatchers.IO + NonCancellable) {
                try {
                    copy = Core.openCopy(dialog.bytes, password, authorized.pepper, key)
                } finally {
                    password.fill(0)
                    authorized.pepper.fill(0)
                }
                if (attempt.canceled.get() || attempt.generation != generation) return@withContext null
                check(Core.sameVault(attempt.handle, copy)) { "Not merged: These copies do not show that they are one vault." }
                MergeProtection.read(Core.protectionOf(attempt.handle)) to MergeProtection.read(Core.protectionOf(copy))
            }
            if (descriptions != null && !attempt.canceled.get()) {
                checkCrossMerge(attempt)
                crossMerge = CrossMergeDialog.Choose(attempt, copy, descriptions.first, descriptions.second)
                copy = 0L
                status = ""
            }
        } catch (e: Exception) {
            if (!attempt.canceled.get() && attempt.generation == generation) throw e
        } finally {
            if (copy != 0L) Core.close(copy)
            if ((crossMerge as? CrossMergeDialog.Opening)?.attempt === attempt) crossMerge = null
            if (activeKey === key) activeKey = null
            settings?.pepper?.fill(0)
            password.fill(0)
            withContext(Dispatchers.IO + NonCancellable) { key.close() }
        }
    }

    internal fun chooseCrossMerge(keepOther: Boolean? = null) = task {
        val dialog = crossMerge as? CrossMergeDialog.Choose ?: return@task
        val attempt = dialog.attempt
        try {
            checkCrossMerge(attempt)
            val keep = keepOther ?: dialog.confirm ?: return@task
            if (dialog.confirm == null) {
                val losses = Core.drops(attempt.handle, dialog.copy, keep).toList()
                if (losses.isNotEmpty()) {
                    crossMerge = dialog.copy(confirm = keep, losses = losses)
                    return@task
                }
            } else if (keepOther != null) return@task
            crossMerge = CrossMergeDialog.Saving(attempt)
            val group = attempt.group
            val merged = pinnedSave(attempt.handle) {
                storage.mergeAcrossAndCommit(group.name, attempt.handle, dialog.copy, keep, attempt.base,
                    attempt.target.stamp, attempt.target.stamp.digest.takeIf { attempt.displaced }, admit = {
                        check(!attempt.canceled.get() && attempt.generation == generation && group.current()) { "Merge canceled" }
                        check(attempt.displaced || group.targets.any { it.name == attempt.target.profile }) { "Storage changed. Reopen the vault." }
                    }, recordPeers = group::recordProtectionMerge)
            }
            if (attempt.generation != generation || attempt.canceled.get()) return@task
            if (merged.bytes != null) {
                acceptMergedSave(merged.bytes)
                if (slots != null) slots = Core.keySlots(handle)
                recordedStrength = null
                mergeProtection = Core.protection(merged.bytes)
                val inputs = withContext(Dispatchers.IO) {
                    group.refreshAfterProtectionMerge(merged.bytes)
                    storage.mergeEvidence(group.name, BucketStamp.of(merged.bytes)).evidence?.inputs.orEmpty()
                }
                if (attempt.generation != generation || attempt.canceled.get()) return@task
                mergeInputs = inputs
                showBuckets(group)
                refreshDisplaced(group.name, attempt.generation)
            }
            val keys = if ((if (keep) dialog.there else dialog.here).slots.isEmpty()) "" else " and security keys"
            val kept = if (keep) "The vault now opens with that copy's password$keys." else "The vault keeps this device's password$keys."
            status = merged.message(listOf(attempt.target.displayName)) + if (merged.bytes != null) " $kept Save to upload it." else ""
        } finally {
            val current = crossMerge
            if (current === dialog || (current as? CrossMergeDialog.Choose)?.copy != dialog.copy) {
                Core.close(dialog.copy)
            }
            if (current === dialog || (current as? CrossMergeDialog.Saving)?.attempt === attempt) {
                crossMerge = null
            }
        }
    }

    internal fun cancelCrossMerge(background: Boolean = false) {
        val dialog = crossMerge ?: return
        if (background && (activeKey?.awaitingDeviceCredential == true || activeKey?.awaitingPermission == true)) return
        if (dialog is CrossMergeDialog.Saving && !background) return
        dialog.attempt.canceled.set(true)
        crossMerge = null
        if (dialog is CrossMergeDialog.Choose) Core.close(dialog.copy)
        if (dialog is CrossMergeDialog.Opening) activeKey?.cancel()
        if (dialog is CrossMergeDialog.Saving) lock() else status = "Merge canceled"
    }

    internal fun mergeDisplaced(digest: String) = task { started ->
        val group = checkNotNull(buckets)
        val name = dbName
        val base = MergeBase.Save(checkNotNull(heldFile), heldRevision)
        val openHandle = handle
        check(canMergeDisplaced && unlocked && storagePanel && !dirty && !editing &&
            Core.revision(openHandle).toULong() == base.revision) { "Save or discard edits before merging." }
        val merged = pinnedSave(openHandle) {
            val peer = storage.displacedForMerge(name, digest)
            check(Core.protection(peer) == Core.protection(base.bytes)) { "The copies use different vault protection." }
            storage.mergeAndCommit(name, openHandle, listOf(peer), 0, base, digest, admit = {
                check(started == generation && group.current()) { "Storage changed. Reopen the vault." }
            })
        }
        if (started == generation) {
            merged.bytes?.let { acceptMergedSave(it) }
            status = merged.message(listOf("the displaced copy"))
            refreshDisplaced(name, started)
        }
    }

    internal fun keepDisplaced(digest: String, fresh: String, authenticate: suspend (Cipher) -> Cipher) = task { started ->
        check(unlocked && storagePanel)
        val sync = checkNotNull(buckets)
        try {
            withContext(Dispatchers.IO) {
                check(sync.current()) { "Storage setup changed. Reopen the vault." }
                storage.keepDisplaced(sync.name, digest, fresh, authenticate, sync::update) { started == generation }
            }
            if (started == generation) { showBuckets(sync); status = "Kept as $fresh. Bucket sync is off." }
        } finally { refreshDisplaced(sync.name, started) }
    }
    internal fun discardDisplaced(digest: String) = task { started ->
        check(unlocked && storagePanel)
        val name = dbName
        try {
            withContext(Dispatchers.IO) {
                check(started == generation) { "Vault locked." }
                storage.discardDisplaced(name, digest)
            }
            if (started == generation) status = "Displaced copy discarded."
        } finally { refreshDisplaced(name, started) }
    }
    internal fun addProfile(profile: BucketProfile, authenticate: suspend (Cipher) -> Cipher) = task { started ->
        val sync = checkNotNull(buckets)
        val saved = withContext(Dispatchers.IO) { storage.updateSettings(authenticate) {
            check(started == generation) { "Setup canceled" }
            it.withProfile(profile)
        } }
        if (started == generation) {
            sync.update(saved); showBuckets(sync)
            status = "Saved ${profile.displayName}"
        }
    }
    internal fun switchBucket(profile: BucketProfile, on: Boolean, authenticate: suspend (Cipher) -> Cipher) = task { started ->
        check(!dirty && !editing) { "Save or discard edits before changing storage." }
        val sync = checkNotNull(buckets)
        val file = heldFile
        val saved = withContext(Dispatchers.IO) { storage.updateSettings(authenticate) { prior ->
            check(started == generation && prior.profiles.contains(profile)) { "Storage setup changed. Reopen the vault." }
            val enabled = prior.enabled(sync.name)
            prior.copy(selections = prior.selections + (sync.name to if (on) enabled + profile.name else enabled - profile.name))
        } }
        if (started != generation) return@task
        sync.update(saved)
        sessionSync = null
        confirmEmptyBucket = false
        showBuckets(sync)
        if (on && file != null) withContext(Dispatchers.IO) { sync.enable(profile, file) { started == generation } }
        if (started == generation) { showBuckets(sync); status = if (on) "Sync enabled for ${profile.displayName}" else "Sync disabled for ${profile.displayName}" }
    }
    internal fun reviewChoice(profile: BucketProfile): BucketChoice? =
        buckets?.takeIf { it.canReviewMerge(profile) }?.observed?.get(profile.name)?.stamp?.let { BucketChoice(profile, it) }

    internal fun openBucketCopy(choice: BucketChoice) {
        if (busy || dirty || editing || !unlocked) return
        val name = dbName
        lock()
        choiceVault = name
        bucketChoices = listOf(choice)
        status = "Enter the master password, then choose the bucket copy to open."
    }

    internal val savedRevision get() = heldRevision
    internal fun canReplaceBucket(profile: BucketProfile): Boolean {
        val sync = buckets ?: return false
        val local = localBucketStamp ?: return false
        return sync.canReplace(profile, local)
    }
    internal fun replaceBucket(profile: BucketProfile, expected: String) = task { started ->
        val sync = checkNotNull(buckets)
        val local = checkNotNull(heldFile)
        check(unlocked && !dirty && !editing) { "Save or discard edits first" }
        withContext(Dispatchers.IO) { sync.replace(profile, local, expected) { started == generation } }
        if (started == generation) showBuckets(sync)
    }
    internal fun recoverBucket(profile: BucketProfile) = task { started ->
        check(unlocked && !dirty && !editing) { "Save or discard edits before uploading." }
        val sync = checkNotNull(buckets)
        val bytes = checkNotNull(heldFile)
        withContext(Dispatchers.IO) { sync.recover(profile, bytes) { started == generation } }
        if (started == generation) {
            showBuckets(sync)
            val row = bucketRows.first { it.profile == profile }
            status = "${profile.displayName} · ${row.message}"
        }
    }
    internal fun retryBuckets() = task { started ->
        check(unlocked && !dirty && !editing) { "Save or discard edits before retrying." }
        val group = checkNotNull(buckets)
        val bytes = checkNotNull(heldFile)
        withContext(Dispatchers.IO) {
            group.publishAll(bytes, pendingOnly = true) { started == generation }
            group.settleMerge(bytes) { started == generation }
        }
        if (started == generation) {
            showBuckets(group)
            if (!group.current()) status = "Storage settings changed. Reopen the vault to retry."
        }
    }
    private var localBucketStamp: BucketStamp? = null
    private var heldFile: ByteArray? = null
    var changingPassword by mutableStateOf(false); private set
    internal var recordedStrength by mutableStateOf<IntArray?>(null); private set
    var slots by mutableStateOf<Array<String>?>(null); private set
    var adoptName by mutableStateOf<String?>(null); private set
    var confirmEmptyBucket by mutableStateOf(false); private set
    private var heldRevision = 0uL
    private var handle = 0L
    var editing by mutableStateOf(false); private set
    var inEntry by mutableStateOf(false); private set
    var pendingNames by mutableStateOf(emptySet<String>()); private set
    val syncLabel get() = sessionSync?.label ?: bucketRows.filter { it.enabled }.joinToString { it.profile.displayName }.ifEmpty { "Local" }
    internal var entryRowsVersion by mutableIntStateOf(0); private set
    internal var siblings by mutableStateOf(emptyList<EntryVersion>()); private set
    internal var siblingProblem by mutableStateOf<String?>(null); private set
    internal var shownSibling by mutableStateOf<Long?>(null); private set
    internal var revealedSibling by mutableStateOf<Pair<Int, ByteArray>?>(null); private set
    internal var historyPanel by mutableStateOf(false); private set
    internal var historySetting by mutableStateOf<HistorySetting?>(null); private set
    internal var changeLog by mutableStateOf<List<HistoryLine>?>(null); private set
    internal var historyConfirmation by mutableStateOf<HistoryAction?>(null); private set
    internal var entryHasHistory by mutableStateOf(false); private set
    internal var entryHistoryName by mutableStateOf<String?>(null); private set
    internal var entryHistory by mutableStateOf<EntryHistory?>(null); private set
    internal var shownHistory by mutableStateOf<Long?>(null); private set
    internal var revealedHistory by mutableStateOf<Pair<Int, ByteArray>?>(null); private set

    internal suspend fun rows(): List<EntryRow> {
        val opened = handle
        return withContext(Dispatchers.Default) {
            Core.listRows(opened).asList().chunked(6) { row ->
                val (name, user, rawTags, weak, kind) = row
                EntryRow(name, user, rawTags.split(',').map(String::trim).filter(String::isNotEmpty), weak == "1",
                    EntryKind.fromWire(kind), row[5].toInt())
            }
        }
    }
    internal suspend fun findNames(text: String): Set<String> {
        val opened = handle
        return withContext(Dispatchers.Default) { Core.findNames(opened, text).toSet() }
    }
    internal suspend fun localKeyHint(name: String) = withContext(Dispatchers.IO) {
        validVaultName(name) && runCatching { storage.read(name)?.let(Core::hasKeySlots) == true }.getOrDefault(false)
    }

    private var currentEntryName by mutableStateOf("")
    val deletableName: String? get() = currentEntryName.takeIf { unlocked && !busy && !editing && it.isNotEmpty() }
    internal val canRenameEntry get() = currentEntryName.isNotEmpty() && entryKind != EntryKind.Unknown
    @Volatile private var generation = 0L
    // A save owns this handle until the local atomic write returns, even if the UI locks.
    private var savingHandle = 0L
    private fun task(vararg owned: ByteArray?, block: suspend (Long) -> Unit) {
        if (busy) { owned.forEach { it?.fill(0) }; return }
        val started = generation
        busy = true
        viewModelScope.launch {
            try {
                block(started)
            } catch (e: Exception) {
                if (started == generation) {
                    if (e is UnverifiedVaultSave) lock()
                    status = e.message ?: "Operation failed"
                }
            } finally {
                busy = false
            }
        }.invokeOnCompletion { owned.forEach { it?.fill(0) } }
    }
    suspend fun refreshKeyProtection() {
        keyProtection = withContext(Dispatchers.IO) {
            try { storage.keyProtection() } catch (_: Exception) { "Settings key protection unavailable." }
        }
    }
    fun changeSetup() { if (!busy && !unlocked) { configured = false; status = "Leave both pepper fields empty to keep the saved pepper" } }
    fun setup(seed: ByteArray, pepperHex: ByteArray, keyIdInput: String, appKeyInput: String, authenticate: suspend (Cipher) -> Cipher,
              provider: String, bucket: String, location: String) = task(seed, pepperHex) { started ->
        // Backblaze keys never contain whitespace; keyboards and pastes often add some.
        val keyId = keyIdInput.trim(); val appKey = appKeyInput.trim()
        require((keyId.isBlank() && appKey.isBlank()) || (keyId.isNotBlank() && appKey.isNotBlank())) { "Enter both access keys or leave both empty" }
        val pepper = withContext(Dispatchers.IO) {
            if (pepperHex.any { !it.toInt().toChar().isWhitespace() }) {
                require(pepperHex.size == 64 && pepperHex.all { it.toInt().toChar().digitToIntOrNull(16) != null }) { "Pepper must be exactly 64 hexadecimal characters" }
                ByteArray(32) { ((pepperHex[it * 2].toInt().toChar().digitToInt(16) shl 4) or
                    pepperHex[it * 2 + 1].toInt().toChar().digitToInt(16)).toByte() }
            } else if (seed.isEmpty() && storage.configured()) {
                null
            } else {
                require(seed.isNotEmpty()) { "Enter the original pepper seed or pepper value" }
                Core.derivePepper(seed, PRODUCTION_MEMORY_KIB)
            }
        }
        try {
            withContext(Dispatchers.IO) {
                storage.configureSettings(pepper != null, authenticate) { old ->
                    check(started == generation) { "Setup canceled" }
                    val key = pepper ?: checkNotNull(old).pepper
                    when {
                        provider == "r2" -> Settings(key, keyId, appKey, provider, account = location.trim(), bucket = bucket.trim())
                        keyId.isEmpty() && bucket.isBlank() && location.isBlank() -> Settings(key)
                        else -> Settings(key, keyId, appKey, "backblaze", bucket = bucket.trim(), region = Settings.backblazeRegion(location))
                    }
                }
            }
            setupBucket = BucketDraft()
            configured = true
            refreshKeyProtection()
            if (started == generation) status = "Setup saved"
        } finally {
            pepper?.fill(0)
        }
    }
    fun importR2(authenticate: suspend (Cipher) -> Cipher) = task { started ->
        check(!unlocked)
        val name = dbName
        status = "Waiting for the USB setup helper on Linux…"
        val cache = getApplication<Application>().cacheDir
        val (token, received) = withContext(Dispatchers.IO) { UsbSetup.receive(cache) }
        try {
            val found = withContext(Dispatchers.IO) { S3Remote(received).fetch(name).bytes != null }
            check(started == generation) { "Setup canceled" }
            withContext(Dispatchers.IO) { storage.configureSettings(true, authenticate) { received } }
            withContext(Dispatchers.IO) { UsbSetup.receipt(cache, token, if (found) "found" else "empty") }
            if (started == generation) {
                setupBucket = BucketDraft()
                configured = true
                refreshKeyProtection()
                status = if (found) "R2 setup saved. Found $name.keptino." else "R2 setup saved. No $name.keptino in the bucket."
            }
        } catch (e: Exception) {
            UsbSetup.receipt(cache, token, "failed")
            throw e
        } finally { received.pepper.fill(0) }
    }
    private var activeKey by mutableStateOf<AndroidSecurityKey?>(null)
    val keyInstruction get() = activeKey?.instruction.orEmpty()
    val opening get() = activeKey != null
    internal fun cancelKeyOperation(background: Boolean = false) {
        val key = activeKey ?: return
        if (background && (key.awaitingDeviceCredential || key.awaitingPermission)) return
        if (!key.cancelPending()) return
        generation++
        status = if (unlocked) "Key change canceled" else "Unlock canceled"
    }
    private class DisplacementFailed(cause: Exception) : Exception(cause)

    internal fun unlock(password: ByteArray, offline: Boolean, authenticate: suspend (Cipher) -> Cipher, key: AndroidSecurityKey, adopt: Boolean = false, choice: BucketChoice? = null) = task(password) { started ->
        val name = dbName
        var selected: ByteArray? = null
        var emptyBucket = false
        var repairNote: String? = null
        val damageHelp = "The vault file is damaged beyond its repair data. Switch on a bucket that holds this vault, or open it on another device."
        if (choice == null || choiceVault != name) clearBucketChoices()
        if (adopt) check(adoptName == name && !offline) { "Reopen both copies before adopting." }
        activeKey = key
        var settings: Settings? = null
        var pendingHandle = 0L
        try {
            val openedSettings = withContext(Dispatchers.IO) { storage.settings { cipher ->
                key.awaitingDeviceCredential = true
                try { authenticate(cipher) } finally { key.awaitingDeviceCredential = false }
            } }
            settings = openedSettings
            if (started != generation) return@task
            refreshKeyProtection()
            val group = withContext(Dispatchers.IO) { BucketSync(name, openedSettings, storage, connectBucket) }
            // Existing SHA-256 password-change journals still finish through their original protocol.
            val useProfiles = name in openedSettings.selections || withContext(Dispatchers.IO) {
                storage.hasMergeFile(name) || !adopt && !openedSettings.legacyB2 && storage.markers(name).isEmpty()
            }
            if (useProfiles) {
                var message = ""
                var damagedEvidence = false
                var mergedOrHeld = false
                var archiveFailure: Pair<BucketStamp, BucketStamp>? = null
                val result = withContext(Dispatchers.IO + NonCancellable) {
                    val observed = storage.observed(name)
                    val local = observed?.candidate
                    damagedEvidence = storage.mergeEvidence(name, local?.let { runCatching { BucketStamp.of(it) }.getOrNull() }).damaged
                    val decision = group.inspect(local, storage.revisionFloor(name), offline) { started == generation }
                    val offered = decision.offered
                    val autoMerge = choice == null && !adopt && decision.mergeCandidates.isNotEmpty() && storage.markers(name).isEmpty()
                    if (decision.fork && choice == null && !autoMerge) return@withContext Pair(offered, null)
                    val candidates = if (autoMerge) decision.mergeCandidates else if (choice != null) {
                        require(choiceVault == name && choice in offered) { "The copies changed. Unlock to check again." }
                        listOf(choice)
                    } else decision.choices
                    check(candidates.isNotEmpty()) {
                        val problems = group.rows.filter { it.enabled && it.status in setOf(BucketStatus.Pending, BucketStatus.Conflict) }
                        if (damagedEvidence) DAMAGED_MERGE_EVIDENCE
                        else if (observed?.damaged == true) damageHelp
                        else if (problems.isEmpty()) "No database found. Check the name, import a vault, or choose Create vault."
                        else problems.joinToString("\n") { "${it.profile.displayName} · ${it.message}" }
                    }
                    val fetched = if (autoMerge) candidates.map { candidate ->
                        check(started == generation) { "Unlock canceled" }
                        group.candidate(candidate, local)
                    }.also {
                        group.recheckAliases(candidates) { started == generation }
                    } else null
                    var selectedIndex = -1
                    var readError: Exception? = null
                    val reader = CandidateReader { index ->
                        check(started == generation && group.current()) { "Unlock canceled" }
                        selectedIndex = index
                        val candidate = candidates[index]
                        readError = null
                        selected = try {
                            fetched?.get(index) ?: group.candidate(candidate, local)
                        } catch (e: Exception) { readError = e; null }
                        selected
                    }
                    pendingHandle = try {
                        Core.openCandidates(name, password, openedSettings.pepper, candidates.size,
                            candidates.indexOfFirst { it.profile == null }, PRODUCTION_MEMORY_KIB, reader, key)
                    } catch (e: UnreadableCopy) { throw readError ?: e }
                    val candidate = candidates[selectedIndex]
                    val bytes = checkNotNull(selected)
                    var failedInputs = emptyList<BucketChoice>()
                    if (fetched != null) {
                        val order = listOf(selectedIndex) + candidates.indices.filter { it != selectedIndex }
                        val inputs = order.map(candidates::get)
                        val here = inputs.indexOfFirst { it.profile == null }.coerceAtLeast(0)
                        val merged = storage.mergeAndCommit(name, pendingHandle, order.drop(1).map(fetched::get), here,
                            MergeBase.Unlock(observed), admit = {
                                check(started == generation && group.current()) { "Unlock canceled" }
                                key.beginCommit()
                            }, recordPeers = group::recordMerged)
                        failedInputs = inputs.filterIndexed { index, _ -> merged.outcomes[index] == "unopened" }
                        if (merged.bytes != null || merged.hold != null) {
                            val base = inputs[merged.here]
                            val baseBytes = fetched[order[merged.here]]
                            mergedOrHeld = true
                            if (merged.hold != null) {
                                storage.acceptRevision(name, Core.revision(pendingHandle).toULong()) {
                                    check(started == generation && group.current()) { "Unlock canceled" }
                                    key.beginCommit()
                                    repairNote = storage.finishRepair(name, observed, baseBytes, base.profile == null)
                                    if (observed?.damaged != true && base.profile != null && !baseBytes.contentEquals(local)) {
                                        storage.adopt(name, local, baseBytes)
                                    }
                                }
                            }
                            val settled = inputs.filter { merged.bytes != null || it != base }.map { it.stamp.digest }.toSet()
                            group.opened(base, decision, false, offline, settled, resolvedFork = decision.fork && merged.bytes != null)
                            for ((input, outcome) in inputs.zip(merged.outcomes)) {
                                when {
                                    outcome == "unopened" -> group.holdMerge(input.stamp.digest, false, "This copy could not be opened.")
                                    outcome == "held" && input != base -> group.holdMerge(input.stamp.digest, true, checkNotNull(merged.hold))
                                }
                            }
                            selected = merged.bytes ?: baseBytes
                            val reported = inputs.filterIndexed { index, input ->
                                merged.reports(index) && (input != base || merged.bytes != null)
                            }.map { it.stamp.digest }.toSet()
                            val names = group.targets.filter { group.observed[it.name]?.stamp?.digest in reported }
                                .map { it.displayName }.ifEmpty { listOf("the other copy") }
                            message = merged.message(names)
                            return@withContext Pair(emptyList<BucketChoice>(), base)
                        }
                    }
                    val displaced = decision.choices.firstOrNull { it.profile == null && it.stamp != candidate.stamp }
                        ?.takeIf { decision.newest && candidate in decision.choices &&
                            (choice == null || failedDisplacement != (it.stamp to candidate.stamp)) }
                    try {
                        storage.acceptRevision(name, Core.revision(pendingHandle).toULong()) {
                            check(started == generation && group.current()) { "Unlock canceled" }
                            key.beginCommit()
                            repairNote = storage.finishRepair(name, observed, bytes, candidate.profile == null)
                            if (displaced != null) {
                                try { storage.adoptRanked(name, checkNotNull(local), bytes) }
                                catch (e: Exception) { throw DisplacementFailed(e) }
                            } else {
                                if (observed?.damaged != true && candidate.profile != null && !bytes.contentEquals(local)) {
                                    storage.adopt(name, local, bytes)
                                }
                            }
                        }
                    } catch (e: DisplacementFailed) {
                        archiveFailure = checkNotNull(displaced).stamp to candidate.stamp
                        message = e.cause?.message ?: "Could not keep the displaced copy."
                        return@withContext Pair(offered, null)
                    }
                    val fallback = Core.uploadsPaused(pendingHandle)
                    group.opened(candidate, decision, fallback, offline, failedInputs.map { it.stamp.digest }.toSet())
                    failedInputs.forEach { group.holdMerge(it.stamp.digest, false, "This copy could not be opened.") }
                    val retained = if (displaced == null) "" else
                        " This device’s previous copy, revision ${displaced.stamp.revision}, is kept. Open Storage to keep it as a new vault."
                    message = when {
                        fallback -> "Opened revision ${candidate.stamp.revision} from ${candidate.displayName}. Another copy could not be opened. Uploads paused.$retained"
                        decision.newest && choice == null -> {
                            val other = decision.choices.filter { it != candidate }.joinToString(". ") {
                                val where = if (it.profile == null) "This device’s previous copy" else it.displayName
                                "$where, revision ${it.stamp.revision}, saved ${it.stamp.displayTime}, is kept"
                            }
                            "Opened the newest copy, revision ${candidate.stamp.revision} from ${candidate.displayName}, saved ${candidate.stamp.displayTime}. $other." +
                                if (displaced != null) " Open Storage to keep the device’s previous copy as a new vault." else ""
                        }
                        displaced != null -> "Opened revision ${candidate.stamp.revision} from ${candidate.displayName}.$retained"
                        candidate.profile == null -> "Opened local database"
                        else -> "Opened remote database"
                    }
                    Pair(emptyList<BucketChoice>(), candidate)
                }
                if (started != generation) return@task
                if (result.second == null) {
                    failedDisplacement = archiveFailure
                    choiceVault = name; bucketChoices = result.first
                    val salts = result.first.map { it.stamp.salt }.distinct()
                    val mergeHelp = if (salts.size > 1 && !adopt) "A bucket holds this vault under another password. To keep the edits of both, open this device's copy, then choose Merge with this copy in Storage." else ""
                    val evidenceHelp = DAMAGED_MERGE_EVIDENCE.takeIf { damagedEvidence }.orEmpty()
                    status = listOf(message, evidenceHelp, "Enter the master password and choose a copy below.", mergeHelp)
                        .filter(String::isNotEmpty).joinToString(" ")
                    return@task
                }
                heldFile = selected
                heldRevision = Core.revision(pendingHandle).toULong()
                handle = pendingHandle; pendingHandle = 0L
                sessionSync = null
                mergeProfiles = !adopt
                unlocked = true; dirty = false; editing = false; pendingNames = emptySet()
                clearBucketChoices(); adoptName = null; confirmEmptyBucket = false
                showBuckets(group)
                Core.clear(handle); refresh()
                val (mergeEvidencePending, evidenceNote) = withContext(Dispatchers.IO) {
                    val bytes = checkNotNull(selected)
                    val note = storage.reconcileMerge(name, bytes)
                    val evidence = storage.mergeEvidence(name, BucketStamp.of(bytes))
                    if (!offline) group.settleMerge(bytes) { generation == started }
                    (evidence.damaged || evidence.evidence != null) to
                        (note ?: RECOVERED_MERGE_EVIDENCE.takeIf { damagedEvidence && evidence.evidence?.guard == true })
                }
                if (started != generation) return@task
                status = listOfNotNull(message, repairNote, evidenceNote).joinToString(" ")
                if (!mergeEvidencePending && !mergedOrHeld && !offline && !group.uploadsPaused && group.rows.any { it.enabled && it.status == BucketStatus.Pending } && choice == null) {
                    withContext(Dispatchers.IO) { group.publishAll(checkNotNull(selected), pendingOnly = true, reachableOnly = true) { generation == started } }
                    if (generation == started) showBuckets(group)
                }
                return@task
            }
            val legacyOffline = offline && openedSettings.provider == "legacy-b2"
            val sync = if (legacyOffline) null else openedSettings.remote()
            val cloudSession = withContext(Dispatchers.IO + NonCancellable) {
                val observed = storage.observed(name)
                val local = observed?.candidate
                val remote = if (offline) null else sync?.fetch(name)?.bytes
                require(local != null || remote != null) { if (observed?.damaged == true) damageHelp else "No database found. Check the name and sync settings, import a vault, or choose Create vault." }
                val markers = storage.markers(name)
                val marker = if (local == null || markers.isEmpty()) null else {
                    val stamp = runCatching { Core.fileStamp(local) }.getOrNull()
                    markers.lastOrNull { stamp != null && it.covers(stamp) }
                }
                val matches = marker != null && !offline && marker.predecessor == fingerprint(remote)
                val identical = !offline && remote != null && remote.contentEquals(local)
                val unknown = marker?.predecessor == "?" && !identical
                if (adopt) require(local != null && remote != null) { "Adoption needs a local and a bucket copy." }
                pendingHandle = Core.open(name, password, openedSettings.pepper,
                    if (adopt) null else local, if (matches && !adopt) null else remote, PRODUCTION_MEMORY_KIB, key)
                selected = if (Core.source(pendingHandle) == 2) remote else local
                check(started == generation) { "Unlock canceled" }
                storage.acceptRevision(name, Core.revision(pendingHandle).toULong()) {
                    check(started == generation) { "Unlock canceled" }
                    key.beginCommit()
                    repairNote = storage.finishRepair(name, observed, checkNotNull(selected), Core.source(pendingHandle) != 2)
                    if (observed?.damaged != true && Core.source(pendingHandle) == 2 && !selected.contentEquals(local)) {
                        storage.adopt(name, local, checkNotNull(remote))
                    }
                }
                openedSettings.default?.let { profile ->
                    group.initializeLegacy(profile, remote, selected, !offline && !Core.uploadsPaused(pendingHandle) && !unknown)
                }
                if (identical && marker != null) storage.clearMarker(name, remote)
                emptyBucket = !adopt && unknown && !offline && remote == null && !Core.uploadsPaused(pendingHandle)
                sync?.let {
                    val pending = if (!adopt && !identical && (offline || matches || unknown)) marker?.predecessor else null
                    CloudSession(it, name, if (offline) local else remote, offline,
                        Core.uploadsPaused(pendingHandle) || (!adopt && unknown), pending)
                }
            }
            if (started != generation) return@task
            heldFile = selected
            confirmEmptyBucket = emptyBucket
            adoptName = null
            heldRevision = Core.revision(pendingHandle).toULong()
            showBuckets(group)
            sessionSync = cloudSession
            mergeProfiles = false
            handle = pendingHandle; pendingHandle = 0L; unlocked = true; dirty = false; editing = false; pendingNames = emptySet()
            status = if (Core.source(handle) == 2) "Opened remote database" else "Opened local database"
            repairNote?.let { status += ". $it" }
            if (legacyOffline) status += ". " + Settings.LEGACY_MESSAGE
            if (sessionSync?.paused == true) status += ". The local and remote copies need reconciliation. Uploads paused."
            Core.clear(handle); refresh()
        } catch (error: DifferentVault) {
            if (started == generation) adoptName = name
            throw error
        } finally {
            if (pendingHandle != 0L) Core.close(pendingHandle)
            settings?.pepper?.fill(0)
            activeKey = null
            withContext(Dispatchers.IO + NonCancellable) { key.close() }
        }
    }
    internal fun create(name: String, password: ByteArray, offline: Boolean,
                        authenticate: suspend (Cipher) -> Cipher, key: AndroidSecurityKey, strength: Strength = Strength.standard) = task(password) { started ->
        check(configured && !unlocked)
        require(validVaultName(name)) { "Enter a vault name without a slash or NUL." }
        require(password.isNotEmpty()) { "Enter the master password." }
        activeKey = key
        var settings: Settings? = null
        var pending: CreatedVault? = null
        try {
            val authorized = withContext(Dispatchers.IO) { storage.settings { cipher ->
                key.awaitingDeviceCredential = true
                try { authenticate(cipher) } finally { key.awaitingDeviceCredential = false }
            } }
            settings = authorized
            val enabled = authorized.enabled(name)
            check(enabled.size <= 1) { "Create locally or in one bucket, then enable the other buckets." }
            val remote = if (name in authorized.selections) authorized.profiles.find { it.name in enabled }?.let { S3Remote(it) } else authorized.remote()
            check(remote == null || !offline) { "Go online to check the bucket before creating a vault." }
            withContext(Dispatchers.IO + NonCancellable) {
                val active = { check(started == generation) { "Creation canceled." } }
                active()
                pending = createVault(storage, name, password, authorized.pepper, remote, key, strength, checkActive = active)
            }
            if (started != generation) return@task
            val result = checkNotNull(pending)
            dbName = name
            adoptName = null
            heldRevision = Core.revision(result.handle).toULong()
            heldFile = result.file
            val group = withContext(Dispatchers.IO) {
                BucketSync(name, authorized, storage, connectBucket).also { group ->
                    if (Core.source(result.handle) == 2) storage.acceptRevision(name, heldRevision) {
                        val local = storage.read(name)
                        check(local == null || local.contentEquals(result.file)) { "Vault changed. Reopen before saving." }
                        if (local == null) storage.write(name, result.file)
                    }
                    group.targets.singleOrNull()?.let { group.enable(it, result.file) { started == generation } }
                }
            }
            check(started == generation) { "Creation canceled" }
            showBuckets(group)
            sessionSync = null
            mergeProfiles = true
            handle = result.handle
            pending = null
            unlocked = true
            refresh()
            status = when {
                Core.source(handle) == 2 -> "Another device created this vault. Opened the ${remote?.label} copy."
                remote != null && group.rows.any { it.enabled && it.status != BucketStatus.Synced } ->
                    "Vault created locally. Check Storage for the bucket status."
                remote != null -> "Vault created locally and in ${remote.label}."
                else -> "Vault created locally."
            }
        } finally {
            pending?.let { Core.close(it.handle) }
            settings?.pepper?.fill(0)
            activeKey = null
            withContext(Dispatchers.IO + NonCancellable) { key.close() }
        }
    }
    private fun refresh() {
        closeInspect()
        currentEntryName = read(1)
        revealed = emptySet()
        val rawKind = read(10)
        val kind = EntryKind.fromWire(rawKind)
        fields = (1..13).map {
            when {
                it == 10 -> rawKind
                kind == EntryKind.Unknown && it != 1 && it != 7 -> ""
                it in 3..5 || it == 11 -> ""
                else -> read(it)
            }
        }
        checklist = if (kind == EntryKind.Checklist) Core.checklist(handle) else null
        olderSecretFields = if (kind == EntryKind.Note || kind == EntryKind.Checklist)
            listOf(3, 4).filter { Core.hasField(handle, it) } else emptyList()
        refreshSiblings()
        refreshHistory()
    }
    private fun refreshSiblings() {
        maskSibling()
        shownSibling = null
        siblingProblem = null
        siblings = if (currentEntryName.isNotEmpty() && entryKind != EntryKind.Unknown) {
            try {
                EntryVersion.read(Core.siblings(handle, currentEntryName, storage.writerStamp(dbName)))
            } catch (e: Exception) {
                siblingProblem = if (currentEntryName in pendingNames) "Save to review the other versions."
                    else e.message ?: "Could not read the other versions."
                emptyList()
            }
        } else emptyList()
    }

    internal fun openHistory() {
        if (!unlocked || inEntry || historyPanel) return
        historyPanel = true
        refreshHistory()
    }

    internal fun closeHistory() {
        dismissHistoryConfirmation()
        historyPanel = false
        historySetting = null
        changeLog = null
    }

    internal fun openEntryHistory() = action {
        if (!entryHasHistory || !inEntry) return@action
        maskRevealedFields()
        shownSibling = null
        entryHistoryName = currentEntryName
        refreshHistory()
    }

    internal fun closeEntryHistory() {
        dismissHistoryConfirmation()
        maskHistory()
        entryHistoryName = null
        entryHistory = null
        shownHistory = null
    }

    private fun maskHistory() {
        revealedHistory?.second?.fill(0)
        revealedHistory = null
    }

    private fun refreshHistory() {
        dismissHistoryConfirmation()
        maskHistory()
        entryHasHistory = currentEntryName.isNotEmpty() && Core.hasHistory(handle, currentEntryName)
        if (historyPanel) {
            val writer = storage.writerStamp(dbName)
            historySetting = HistorySetting.read(Core.historySetting(handle))
            changeLog = HistoryLine.read(Core.historyLog(handle, writer))
        }
        val name = entryHistoryName ?: return
        if (name != currentEntryName || !entryHasHistory) {
            closeEntryHistory()
            return
        }
        val listing = EntryHistory.read(Core.entryHistory(handle, name, storage.writerStamp(dbName)))
        entryHistory = listing
        shownHistory = shownHistory?.takeIf { selected -> listing.cards.any { it.selector == selected } }
    }

    internal fun selectHistory(selector: Long) = action {
        maskHistory()
        shownHistory = selector.takeUnless { it == shownHistory }
    }

    private fun historyCardAction(selector: Long, block: (String) -> Unit) = action {
        val name = entryHistoryName ?: return@action
        if (shownHistory != selector) return@action
        try {
            block(name)
        } catch (e: Exception) {
            if (e.message == "That entry history is no longer available.") refreshHistory()
            throw e
        }
    }

    internal fun revealHistory(selector: Long, field: Int) = historyCardAction(selector) { name ->
        val wasRevealed = revealedHistory?.first == field
        maskHistory()
        if (!wasRevealed) revealedHistory = field to Core.historyField(handle, name, selector, field)
    }

    internal fun restoreHistory(selector: Long) = historyCardAction(selector) { name ->
        check(!editing) { "Set or revert your changes before restoring." }
        val time = Core.restoreHistory(handle, name, selector)
        closeEntryHistory()
        pendingNames = pendingNames + name
        dirty = true
        entryRowsVersion++
        refresh()
        status = "Restored the content of ${versionDate(time)} to '$name'. Save to keep it."
    }

    internal fun requestHistorySetting(choice: HistorySetting) {
        val shown = historySetting
        if (historyPanel && choice != shown) historyConfirmation = HistoryAction.Setting(shown, choice, heldRevision)
    }

    internal fun requestClearAllHistory() {
        if (historyPanel && historySetting != HistorySetting.Off) historyConfirmation = HistoryAction.ClearAll(heldRevision)
    }

    internal fun requestClearChangeLog() {
        if (historyPanel) historyConfirmation = HistoryAction.ClearLog(heldRevision)
    }

    internal fun requestClearEntryHistory() {
        val name = entryHistoryName ?: return
        val token = entryHistory?.token ?: return
        historyConfirmation = HistoryAction.ClearEntry(name, token)
    }

    internal fun dismissHistoryConfirmation() { historyConfirmation = null }

    internal fun confirmHistory(confirmed: HistoryAction) {
        if (historyConfirmation !== confirmed || !unlocked) {
            status = HISTORY_CHANGED
            return
        }
        dismissHistoryConfirmation()
        if (confirmed is HistoryAction.ClearEntry && editing) {
            status = "Set or revert your changes before clearing entry history."
            return
        }
        if (dirty || busy || changingPassword || recordedStrength != null || activeKey != null || slots != null) {
            status = confirmed.blocked
            return
        }
        task { started -> saveCurrent(started, confirmed) }
    }

    private fun maskSibling() {
        revealedSibling?.second?.fill(0)
        revealedSibling = null
    }

    internal fun showSibling(selector: Long) = action {
        maskSibling()
        shownSibling = selector.takeUnless { it == shownSibling }
    }

    internal fun revealSibling(selector: Long, id: Int) = action {
        check(shownSibling == selector)
        val alreadyVisible = revealedSibling?.first == id
        maskSibling()
        if (!alreadyVisible) revealedSibling = id to Core.siblingField(handle, currentEntryName, selector, id)
    }

    internal fun settleSibling(selector: Long, newName: String?) = action {
        check(!editing) { "Set or discard the working entry changes first." }
        val original = currentEntryName
        if (newName == null) Core.keepOne(handle, original, selector)
        else Core.keepBoth(handle, original, selector, newName)
        val selected = read(1)
        pendingNames = pendingNames - original + listOfNotNull(selected, newName)
        dirty = true
        refresh()
        status = "Entry version set. Save to keep it."
    }

    private fun read(id: Int): String { val bytes = Core.getField(handle, id); return try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) } }
    private fun action(block: () -> Unit) {
        if (busy || !unlocked) return
        try { block() } catch (e: Exception) { status = e.message ?: "Operation failed" }
    }
    fun openEntry(name: String) = action {
        check(Core.query(handle, name)) { "Entry no longer exists" }
        refresh()
        editing = false
        inEntry = true
    }
    internal fun newEntry(kind: EntryKind) = action {
        val wire = requireNotNull(kind.wire)
        Core.clear(handle)
        Core.setField(handle, 10, wire.toByteArray())
        refresh()
        if (kind == EntryKind.Note) revealed = setOf(5)
        editing = false
        inEntry = true
        status = "New entry"
    }
    internal fun editChecklist(change: ChecklistAction, index: Int = 0, label: String = "", onChanged: () -> Unit = {}) = action {
        if (!Core.editChecklist(handle, change.code, index, label)) return@action
        dirty = true
        if (currentEntryName.isEmpty()) {
            editing = true
            status = "Unset edits"
        } else {
            pendingNames = pendingNames + currentEntryName
            status = if (editing) "Items set. Name or tags have unset edits." else "Items set."
        }
        checklist = Core.checklist(handle)
        if (currentEntryName.isNotEmpty() && siblings.isNotEmpty()) refreshSiblings()
        onChanged()
    }

    fun leaveEntry() = action {
        val discarded = editing
        maskSibling()
        Core.clear(handle)
        refresh()
        editing = false
        inEntry = false
        dirty = pendingNames.isNotEmpty()
        if (discarded) status = "Unset edits were discarded."
    }
    fun showHealth() = task { started ->
        check(unlocked) { "Unlock first" }
        val openHandle = handle
        val rows = withContext(Dispatchers.Default) { Core.healthReport(openHandle) }
        if (started == generation) healthRows = rows
    }
    fun closeHealth() { healthRows = null }
    fun edit(id: Int, text: String) = action {
        if (isBitcoin) require(id in listOf(1, 7, 12, 13))
        val bytes = text.toByteArray(); try { Core.setField(handle, id, bytes) } finally { bytes.fill(0) }
        fields = fields.toMutableList().also { it[id - 1] = text }; editing = true; dirty = true
        status = "Unset edits"
    }
    fun replaceSecret(id: Int, bytes: ByteArray) {
        try {
            action {
                require(id == 3 || id == 4 || (isBitcoin && (id == 5 || id == 11)))
                Core.setField(handle, id, bytes)
                status = "Unset edits"
                revealed = revealed - id
                fields = fields.toMutableList().also { it[id - 1] = "" }
                editing = true
                dirty = true
            }
        } finally { bytes.fill(0) }
    }
    internal fun preview(): Int {
        val options = generator
        return Core.generatePreview(handle, if (options.passphrase) 1 else 0, requireNotNull(options.count), options.classes)
    }
    internal fun previewText(): String {
        val bytes = Core.readPreview(handle)
        return try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) }
    }
    internal fun finishPreview(use: Boolean) {
        if (handle == 0L) return
        Core.finishPreview(handle, use)
        if (use) {
            status = "Unset edits"
            editing = true
            dirty = true
            if (3 in revealed) fields = fields.toMutableList().also { it[2] = read(3) }
        }
    }
    fun deleteEntry(confirmedName: String) = action {
        if (deletableName != confirmedName || !Core.deleteSelected(handle, confirmedName)) return@action
        pendingNames = pendingNames + confirmedName
        maskSibling()
        inEntry = false
        dirty = true
        refresh()
        status = "Entry '$confirmedName' deleted. Save to persist changes."
    }
    internal fun requestRename(open: () -> Unit) = action {
        check(!editing) { "Set or revert your changes before renaming." }
        if (canRenameEntry) open()
    }

    internal fun renameEntry(name: String, result: (String?) -> Unit) = action {
        check(!editing) { "Set or revert your changes before renaming." }
        val old = currentEntryName
        val refusal = Core.rename(handle, old, name)
        if (refusal != null) {
            result(refusal)
            return@action
        }
        pendingNames = pendingNames - old + name
        dirty = true
        entryRowsVersion++
        if (query.trim() == old) query = name
        refresh()
        status = "Renamed '$old' to '$name'. Save to keep it."
        result(null)
    }
    fun chooseRecoveryLength(open: (Boolean) -> Unit) = action {
        if (isBitcoin && inEntry) open(Core.holdsBackup(handle))
    }

    fun generateRecoveryPhrase(words: Int, reveal: () -> Unit) = action {
        val fresh = Core.generateRecoveryPhrase(handle, words, editing)
        if (fresh) refresh()
        editing = true
        dirty = true
        status = if (fresh) "Generated $words words in a new entry. Set entry to keep them."
                 else "Generated $words words. Set entry to keep them."
        reveal()
    }

    fun showInspect() {
        if (busy || !unlocked || !inEntry || !isBitcoin) return
        val request = ++inspectRequest
        val opened = handle
        task { started ->
            val result = withContext(Dispatchers.Default) { Core.inspectBitcoin(opened) }
            if (started == generation && request == inspectRequest) inspection = result
        }
    }

    fun closeInspect() {
        inspectRequest++
        inspection = null
    }

    fun fillFromInspection(id: Int) = action {
        val view = inspection ?: return@action
        val value = when (id) {
            11 -> view.descriptor
            12 -> view.fingerprint
            13 -> view.path
            else -> error("Unknown Inspect field")
        }
        Core.fillBitcoinField(handle, id, value)
        if (id != 11) fields = fields.toMutableList().also { it[id - 1] = value }
        inspection = when (id) {
            11 -> view.copy(descriptorState = "match")
            12 -> view.copy(fingerprintState = "match")
            else -> view.copy(assumedPath = false)
        }
        editing = true
        dirty = true
        status = "Field filled. Set entry to keep it."
    }

    fun backupCheck(id: Int) = Core.bitcoinCheck(handle, id)

    fun backupBytes(id: Int): ByteArray {
        check(unlocked && !busy && isBitcoin && (id in 3..5 || id == 11))
        return Core.getField(handle, id)
    }

    internal fun maskRevealedFields() {
        maskSibling()
        maskHistory()
        dismissHistoryConfirmation()
        if (revealed.isEmpty()) return
        fields = fields.toMutableList().also { display -> revealed.forEach { display[it - 1] = "" } }
        revealed = emptySet()
    }

    fun reveal(id: Int) = action {
        if (entryKind != EntryKind.Login && !(entryKind == EntryKind.Note && id == 5)) return@action
        if (id in revealed) { revealed = revealed - id; fields = fields.toMutableList().also { it[id - 1] = "" } }
        else { fields = fields.toMutableList().also { it[id - 1] = read(id) }; revealed = revealed + id }
    }
    fun revert() = action {
        if (currentEntryName.isEmpty()) {
            val wire = requireNotNull(entryKind.wire)
            Core.clear(handle)
            Core.setField(handle, 10, wire.toByteArray())
        } else Core.query(handle, currentEntryName)
        editing = false; dirty = pendingNames.isNotEmpty(); refresh(); status = "Working entry edits discarded"
    }
    fun secret(id: Int): String {
        if (!unlocked || busy) return ""
        val allowed = when (entryKind) {
            EntryKind.Login -> id in 2..4
            EntryKind.Note -> id == 5 || id in olderSecretFields
            EntryKind.Checklist -> id in olderSecretFields
            else -> false
        }
        return if (allowed) read(id) else ""
    }
    fun commit(confirmedName: String?, askReplace: (String) -> Unit) = action {
        val old = currentEntryName
        val name = fields[0]
        val outcome = if (confirmedName == null) Core.commit(handle) else Core.replaceEntry(handle, confirmedName)
        when (outcome) {
            0 -> { status = "Enter an entry name"; return@action }
            1, 2 -> Unit
            3 -> { status = "That name belongs to another entry kind. Choose a different name."; return@action }
            4 -> { askReplace(fields[0]); return@action }
            5 -> { status = "The destination changed. Set the entry again."; return@action }
            6 -> { status = "That name is used by the vault’s merge record. Choose another name."; return@action }
            else -> error("Unexpected Set entry result")
        }
        pendingNames = pendingNames + fields[0]
        editing = false
        dirty = true
        leaveEntry()
        status = if (old.isNotEmpty() && old != name) "Stored a copy as '$name'; '$old' is unchanged. Use Rename to rename an entry."
                 else "Entry set. Save to keep it."

    }
    fun showKeys() = action {
        check(!dirty && !editing) { "Save or discard entry changes before managing keys." }
        slots = Core.keySlots(handle)
    }

    fun closeKeys() { if (!busy) slots = null }

    fun showStrength() = action {
        check(!inEntry && !dirty && !editing) { "Save or discard entry changes before changing protection strength." }
        recordedStrength = Core.currentStrength(handle)
    }

    fun closeStrength() { if (!busy) recordedStrength = null }

    fun showPasswordChange() = action {
        check(!inEntry && !dirty && !editing) { "Save or discard entry changes before changing the master password." }
        changingPassword = true
        status = ""
    }

    fun closePasswordChange() { if (!busy) changingPassword = false }

    internal fun changeProtection(password: ByteArray, authenticate: suspend (Cipher) -> Cipher, key: AndroidSecurityKey,
                                  change: ProtectionChange) = task(password, (change as? ProtectionChange.Password)?.newPassword) { started ->
        require(password.isNotEmpty()) { "Enter the master password." }
        check(unlocked && !dirty && !editing && !inEntry) { "Save or discard entry changes first." }
        val rekey = when (change) {
            is ProtectionChange.Keys -> {
                val rows = checkNotNull(slots)
                check(change.remove != 0 || rows.size < 4)
                rows.isEmpty() || change.remove != 0
            }
            is ProtectionChange.Cost -> { checkNotNull(recordedStrength); true }
            is ProtectionChange.Password -> {
                check(changingPassword)
                require(change.newPassword.isNotEmpty() && !password.contentEquals(change.newPassword)) {
                    "Enter a different, nonempty new password."
                }
                true
            }
        }
        val original = checkNotNull(heldFile)
        val name = dbName
        val old = handle
        val previous = heldRevision
        val sync = sessionSync
        activeKey = key
        var prepared = 0L
        var settings: Settings? = null
        try {
            val authorized = withContext(Dispatchers.IO) { storage.settings { cipher ->
                key.awaitingDeviceCredential = true
                try { authenticate(cipher) } finally { key.awaitingDeviceCredential = false }
            } }
            settings = authorized
            check(started == generation) { "Key change canceled" }
            val encoded = withContext(Dispatchers.IO + NonCancellable) {
                prepared = when (change) {
                    is ProtectionChange.Keys -> Core.prepareKeys(old, original, password, authorized.pepper,
                        change.remove, change.touchOnly, key)
                    is ProtectionChange.Cost -> Core.prepareStrength(old, original, password, authorized.pepper,
                        change.strength.mib, change.strength.passes, key)
                    is ProtectionChange.Password -> Core.preparePassword(old, original, password, authorized.pepper,
                        change.newPassword, key)
                }
                password.fill(0)
                if (change is ProtectionChange.Password) change.newPassword.fill(0)
                authorized.pepper.fill(0)
                storage.save(name, prepared, previous, rekey = rekey, expected = original) { bytes ->
                    check(started == generation) { "Key change canceled" }
                    key.beginCommit()
                    if (rekey && sync == null &&
                        storage.mergeEvidence(name, BucketStamp.of(original)) == MergeEvidenceRead()) {
                        buckets?.prepareRekey(original, bytes)
                    }
                    if (rekey && sync != null) storage.stageRekey(name, storage.read(name), bytes,
                        if (sync.paused) "?" else sync.predecessor)
                }
            }
            if (started != generation) return@task
            handle = prepared
            prepared = 0
            Core.close(old)
            heldRevision = Core.revision(handle).toULong()
            heldFile = encoded
            when (change) {
                is ProtectionChange.Keys -> slots = Core.keySlots(handle)
                is ProtectionChange.Cost -> recordedStrength = null
                is ProtectionChange.Password -> changingPassword = false
            }
            refresh()
            if (rekey) sync?.rekeyCommitted()
            uploadSaved(name, encoded, started)
        } finally {
            if (prepared != 0L) Core.close(prepared)
            if (started == generation) dismissHistoryConfirmation()
            settings?.pepper?.fill(0)
            activeKey = null
            withContext(Dispatchers.IO + NonCancellable) { key.close() }
        }
    }

    fun publishToEmptyBucket() = task { started ->
        check(confirmEmptyBucket && unlocked && !dirty)
        sessionSync?.allowEmpty()
        confirmEmptyBucket = false
        uploadSaved(dbName, checkNotNull(heldFile), started)
    }

    fun save() = task { started -> saveCurrent(started) }

    private suspend fun saveCurrent(started: Long, history: HistoryAction? = null) {
        check(unlocked) { "Unlock first" }
        val name = dbName
        val previous = heldRevision
        val saving = handle
        val base = heldFile
        try {
            val encoded = pinnedSave(saving) {
                if (history == null) storage.save(name, saving, previous, expected = base)
                else storage.saveHistory(name, saving, previous, base, history)
            }
            if (started != generation) return
            if (encoded == null) {
                val choice = (history as HistoryAction.Setting).choice
                status = "Entry history is already ${choice.description}."
                return
            }
            heldRevision = Core.revision(handle).toULong()
            heldFile = encoded
            dirty = editing; pendingNames = emptySet()
            refreshHistory()
            if (history != null) status = history.saved
            val group = buckets
            try {
                if (mergeProfiles && group != null && withContext(Dispatchers.IO) { storage.markers(name).isEmpty() }) {
                    if (started == generation) publishSave(group, MergeBase.Save(encoded, heldRevision), saving, started)
                } else if (started == generation) uploadSaved(name, encoded, started)
            } catch (e: Exception) {
                if (history == null || e is UnverifiedVaultSave || e is CancellationException) throw e
                if (started == generation) status = "Saved locally. ${e.message ?: "Could not sync the vault."}"
            }
            if (history != null && started == generation) status = "${history.saved} $status"
        } finally {
            if (started == generation) refreshHistory()
        }
    }

    private suspend fun <T> pinnedSave(saving: Long, apply: () -> T): T {
        savingHandle = saving
        return try {
            withContext(Dispatchers.IO + NonCancellable) { apply() }
        } finally {
            savingHandle = 0L
            if (saving != handle) Core.close(saving)
        }
    }

    private fun acceptMergedSave(encoded: ByteArray) {
        heldRevision = Core.revision(handle).toULong()
        heldFile = encoded
        localBucketStamp = BucketStamp.of(encoded)
        entryRowsVersion++
        if (inEntry && !Core.query(handle, currentEntryName)) {
            maskSibling()
            inEntry = false
            Core.clear(handle)
        }
        refresh()
    }

    private suspend fun publishSave(group: BucketSync, base: MergeBase.Save, saving: Long, started: Long) {
        if (started != generation) return
        status = "Saved locally"
        val probed = withContext(Dispatchers.IO) { group.probeSave(base.bytes) { started == generation } }
        if (started != generation) return
        val wanted = probed.filter { it.needsMerge }
        if (wanted.isNotEmpty() && (handle != saving || dirty || editing ||
                changingPassword || recordedStrength != null || Core.revision(handle).toULong() != base.revision)) {
            val names = ListFormatter.getInstance(Locale.getDefault()).format(wanted.map { it.profile.displayName })
            status = "Saved. Not merged yet: save again to merge with $names."
            return
        }
        val peers = group.mergeChoices(wanted)
        var bytes = base.bytes
        var note: String? = null
        if (peers.isNotEmpty()) {
            val inputs = peers.distinctBy { it.observed.stamp?.digest }
            val merged = pinnedSave(saving) {
                storage.mergeAndCommit(group.name, saving, inputs.map { checkNotNull(it.objectBeforeSave.bytes) }, 0,
                    base, admit = {
                        check(started == generation && group.current() && peers.all { it.profile in group.targets }) {
                            "Storage changed. Reopen the vault before merging."
                        }
                    }, recordPeers = group::recordMerged)
            }
            if (started != generation) return
            withContext(Dispatchers.IO) {
                for ((copy, outcome) in inputs.zip(merged.outcomes.drop(1))) {
                    if (started != generation) break
                    val digest = checkNotNull(copy.observed.stamp).digest
                    when (outcome) {
                        "unopened" -> group.holdMerge(digest, false, "This copy could not be opened.")
                        "held" -> group.holdMerge(digest, true, checkNotNull(merged.hold))
                    }
                }
            }
            if (started != generation) return
            if (merged.bytes != null) {
                bytes = merged.bytes
                acceptMergedSave(bytes)
            }
            val reported = inputs.filterIndexed { index, _ -> merged.reports(index + 1) }
                .map { it.observed.stamp?.digest }.toSet()
            note = merged.message(peers.filter { it.observed.stamp?.digest in reported }.map { it.profile.displayName })
        }
        withContext(Dispatchers.IO) {
            group.publishProbed(bytes, probed) { started == generation }
            group.settleMerge(bytes) { started == generation }
        }
        if (started == generation) {
            showBuckets(group)
            status = listOfNotNull(note, bucketSaveStatus(group)).joinToString(" ")
        }
    }

    private fun bucketSaveStatus(group: BucketSync): String {
        if (group.uploadsPaused) return "Saved locally. Uploads paused until you reopen the vault."
        if (!group.current()) return "Saved locally. Storage settings changed. Reopen the vault before syncing."
        val active = bucketRows.filter { it.enabled }
        if (active.isEmpty()) return "Saved locally"
        val synced = active.count { it.status == BucketStatus.Synced }
        if (synced < active.size) return "Saved locally · $synced of ${active.size} buckets synced"
        if (active.size == 1) return "Saved locally and to ${active.single().profile.displayName}"
        val names = ListFormatter.getInstance(Locale.getDefault()).format(active.map { it.profile.displayName })
        return "Saved locally. Synced to $names."
    }

    private suspend fun uploadSaved(name: String, encoded: ByteArray, started: Long) {
        status = "Saved locally"
        val group = buckets
        if (group != null && sessionSync == null) {
            withContext(Dispatchers.IO) {
                group.publishAll(encoded) { started == generation }
                group.settleMerge(encoded) { started == generation }
            }
            if (started == generation) {
                showBuckets(group)
                status = bucketSaveStatus(group)
            }
            return
        }
        if (sessionSync?.paused == true) {
            status = "Saved locally. Uploads paused until the copies are reconciled and reopened."
            return
        }
        sessionSync?.let { sync ->
            val result = try {
                if (sync.upload(encoded) { started == generation && group?.current() != false }) {
                    withContext(Dispatchers.IO) {
                        storage.clearMarker(name, encoded)
                        group?.targets?.singleOrNull()?.let { group.recordVerified(it, encoded) }
                    }
                    if (group != null && started == generation) showBuckets(group)
                    "Saved locally and to ${sync.label}"
                }
                else "Saved locally. The remote copy changed. Uploads paused. Reopen to reconcile."
            } catch (e: Exception) {
                "Saved locally; remote upload failed. Retry Save when connected."
            }
            if (started == generation) status = result
        }
    }
    fun importVault(bytes: ByteArray, authenticate: suspend (Cipher) -> Cipher) = task { started ->
        check(!unlocked) { "Lock before importing" }
        require(bytes.size <= MAX_VAULT_BYTES) { "Vault is too large" }
        val name = dbName
        withContext(Dispatchers.IO) { storage.importNew(name, bytes, authenticate) { started == generation } }
        if (started == generation) status = "Imported encrypted vault"
    }
    fun report(message: String) { status = message }
    fun lock() {
        activeKey?.cancel()
        crossMerge?.let { dialog ->
            dialog.attempt.canceled.set(true)
            if (dialog is CrossMergeDialog.Choose) Core.close(dialog.copy)
        }
        crossMerge = null
        inEntry = false
        closeHistory()
        closeEntryHistory()
        entryHasHistory = false
        selectedTag = null
        weakOnly = false
        generation++
        closeHealth()
        closeInspect()
        generator = GeneratorOptions()
        if (handle != 0L && handle != savingHandle) Core.close(handle)
        sessionSync = null
        mergeProfiles = false
        editingBucket = null
        setupBucket = BucketDraft()
        displacedCopy = null
        canMergeDisplaced = false
        canMergeAcrossDisplaced = false
        crossMergeProfiles = false
        mergeProtection = null
        mergeInputs = emptySet()
        buckets = null; bucketRows = emptyList(); clearBucketChoices(); storagePanel = false
        localBucketStamp = null; heldFile = null; slots = null; recordedStrength = null; changingPassword = false; confirmEmptyBucket = false; adoptName = null
        checklist = null; olderSecretFields = emptyList()
        maskSibling(); siblings = emptyList(); siblingProblem = null; shownSibling = null
        handle = 0; unlocked = false; fields = List(13) { "" }; revealed = emptySet(); query = ""; dirty = false; editing = false; pendingNames = emptySet(); currentEntryName = ""
        status = "Locked"
    }
    override fun onCleared() {
        getApplication<Application>().unregisterReceiver(screenReceiver)
        lock()
    }
}
