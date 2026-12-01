package com.keptino.app

import android.app.Application
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import androidx.core.content.ContextCompat
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import javax.crypto.Cipher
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

internal data class EntryRow(val name: String, val username: String, val tags: List<String>, val weak: Boolean, val kind: EntryKind)

internal sealed interface ProtectionChange {
    class Keys(val remove: Int, val touchOnly: Boolean) : ProtectionChange
    class Cost(val strength: Strength) : ProtectionChange
    class Password(val newPassword: ByteArray) : ProtectionChange
}

class VaultViewModel(application: Application) : AndroidViewModel(application) {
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

    val storage = VaultStorage(application)
    var configured by mutableStateOf(storage.configured()); private set
    var unlocked by mutableStateOf(false); private set
    var busy by mutableStateOf(false); private set
    var status by mutableStateOf(""); private set
    var dbName by mutableStateOf("main")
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
    val syncLabel get() = sessionSync?.label ?: "Local"
    internal suspend fun rows(): List<EntryRow> {
        val opened = handle
        return withContext(Dispatchers.Default) {
            Core.listRows(opened).asList().chunked(5) { (name, user, rawTags, weak, kind) ->
                EntryRow(name, user, rawTags.split(',').map(String::trim).filter(String::isNotEmpty), weak == "1", EntryKind.fromWire(kind))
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
                if (started == generation) status = e.message ?: "Operation failed"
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
    fun setup(seed: ByteArray, pepperHex: ByteArray, keyIdInput: String, appKeyInput: String, authUrl: String, authenticate: suspend (Cipher) -> Cipher,
              provider: String = "b2", account: String = "", bucket: String = "") = task(seed, pepperHex) { started ->
        // Backblaze keys never contain whitespace; keyboards and pastes often add some.
        val keyId = keyIdInput.trim(); val appKey = appKeyInput.trim()
        require((keyId.isBlank() && appKey.isBlank()) || (keyId.isNotBlank() && appKey.isNotBlank())) { "Enter both access keys or leave both empty" }
        val pepper = withContext(Dispatchers.IO) {
            if (pepperHex.any { !it.toInt().toChar().isWhitespace() }) {
                require(pepperHex.size == 64 && pepperHex.all { it.toInt().toChar().digitToIntOrNull(16) != null }) { "Pepper must be exactly 64 hexadecimal characters" }
                ByteArray(32) { ((pepperHex[it * 2].toInt().toChar().digitToInt(16) shl 4) or
                    pepperHex[it * 2 + 1].toInt().toChar().digitToInt(16)).toByte() }
            } else if (seed.isEmpty() && storage.configured()) {
                storage.settings(authenticate).pepper // Changing Backblaze credentials only; keep the saved pepper.
            } else {
                require(seed.isNotEmpty()) { "Enter the original pepper seed or pepper value" }
                Core.derivePepper(seed, PRODUCTION_MEMORY_KIB)
            }
        }
        try {
            withContext(Dispatchers.IO) { storage.writeSettings(Settings(pepper, keyId, appKey, authUrl, provider, account.trim(), bucket.trim()), authenticate) }
            configured = true
            refreshKeyProtection()
            if (started == generation) status = "Setup saved"
        } finally {
            pepper.fill(0)
        }
    }
    fun importR2(authenticate: suspend (Cipher) -> Cipher) = task { started ->
        check(!unlocked)
        val name = dbName
        status = "Waiting for the USB setup helper on Linux…"
        val cache = getApplication<Application>().cacheDir
        val (token, received) = withContext(Dispatchers.IO) { UsbSetup.receive(cache) }
        try {
            val found = withContext(Dispatchers.IO) { R2(received).fetch(name).bytes != null }
            check(started == generation) { "Setup canceled" }
            withContext(Dispatchers.IO) { storage.writeSettings(received, authenticate) }
            withContext(Dispatchers.IO) { UsbSetup.receipt(cache, token, if (found) "found" else "empty") }
            if (started == generation) {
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
    internal fun unlock(password: ByteArray, offline: Boolean, authenticate: suspend (Cipher) -> Cipher, key: AndroidSecurityKey, adopt: Boolean = false) = task(password) { started ->
        val name = dbName
        var selected: ByteArray? = null
        var emptyBucket = false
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
            val sync = openedSettings.remote()
            val cloudSession = withContext(Dispatchers.IO + NonCancellable) {
                val local = storage.read(name)
                val remote = if (offline) null else sync?.fetch(name)?.bytes
                require(local != null || remote != null) { "No database found. Check the name and sync settings, import a vault, or choose Create vault." }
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
                    if (adopt) {
                        key.beginCommit()
                        storage.adopt(name, checkNotNull(local), checkNotNull(remote))
                    }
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
            sessionSync = cloudSession
            handle = pendingHandle; pendingHandle = 0L; unlocked = true; dirty = false; editing = false; pendingNames = emptySet()
            status = if (Core.source(handle) == 2) "Opened remote database" else "Opened local database"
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
            val remote = authorized.remote()
            check(remote == null || !offline) { "Go online to check the bucket before creating a vault." }
            check(remote == null || remote is R2) { "Backblaze cannot safely reserve a new vault name. Use R2 or local-only settings." }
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
            sessionSync = remote?.let { CloudSession(it, name, result.file, false, false) }
            handle = result.handle
            pending = null
            unlocked = true
            refresh()
            status = when {
                Core.source(handle) == 2 -> "Another device created this vault. Opened the R2 copy."
                remote != null -> "Vault created locally and in Cloudflare R2."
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
        onChanged()
    }

    fun leaveEntry() = action {
        val discarded = editing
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
        inEntry = false
        dirty = true
        refresh()
        status = "Entry '$confirmedName' deleted. Save to persist changes."
    }
    val canConvertEntry get() = unlocked && !busy && inEntry && currentEntryName.isNotEmpty() &&
        fields[0] == currentEntryName && (fields[9].isEmpty() || isBitcoin)

    fun convertEntry() = action {
        check(canConvertEntry) { "Open the stored entry under its own name to convert it." }
        Core.setField(handle, 10, if (isBitcoin) byteArrayOf() else "bitcoin".toByteArray())
        refresh()
        editing = true
        dirty = true
        status = "Unset edits"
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
        val outcome = if (confirmedName == null) Core.commit(handle) else Core.replaceEntry(handle, confirmedName)
        when (outcome) {
            0 -> { status = "Enter an entry name"; return@action }
            1, 2 -> Unit
            3 -> { status = "That name belongs to another entry kind. Choose a different name."; return@action }
            4 -> { askReplace(fields[0]); return@action }
            5 -> { status = "The destination changed. Set the entry again."; return@action }
            else -> error("Unexpected Set entry result")
        }
        pendingNames = pendingNames + fields[0]
        editing = false
        dirty = true
        leaveEntry()
        status = "Entry set. Save to keep it."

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
                val bytes = Core.save(prepared)
                storage.acceptRevision(name, Core.revision(prepared).toULong(), previous) {
                    check(started == generation) { "Key change canceled" }
                    key.beginCommit()
                    if (rekey && sync != null) storage.writeRekey(name, storage.read(name), bytes,
                        if (sync.paused) "?" else sync.predecessor)
                    else storage.write(name, bytes)
                }
                bytes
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

    fun save() = task { started ->
        check(unlocked) { "Unlock first" }

        val name = dbName
        val previous = heldRevision
        val saving = handle
        savingHandle = saving
        val encoded = try {
            withContext(Dispatchers.IO) {
                Core.save(saving).also { bytes ->
                    storage.acceptRevision(name, Core.revision(saving).toULong(), previous) { storage.write(name, bytes) }
                }
            }
        } finally {
            savingHandle = 0L
            if (saving != handle) Core.close(saving)
        }
        if (started != generation) return@task
        heldRevision = Core.revision(handle).toULong()
        heldFile = encoded
        dirty = editing; pendingNames = emptySet()
        uploadSaved(name, encoded, started)
    }

    private suspend fun uploadSaved(name: String, encoded: ByteArray, started: Long) {
        status = "Saved locally"
        if (sessionSync?.paused == true) {
            status = "Saved locally. Uploads paused until the copies are reconciled and reopened."
            return
        }
        sessionSync?.let { sync ->
            val result = try {
                if (sync.upload(encoded) { started == generation }) {
                    withContext(Dispatchers.IO) { storage.clearMarker(name, encoded) }
                    "Saved locally and to ${sync.label}"
                }
                else "Saved locally. The remote copy changed. Uploads paused. Reopen to reconcile."
            } catch (e: Exception) {
                "Saved locally; remote upload failed. Retry Save when connected."
            }
            if (started == generation) status = result
        }
    }
    fun importVault(bytes: ByteArray) = task { started ->
        check(!unlocked) { "Lock before importing" }
        require(bytes.size <= MAX_VAULT_BYTES) { "Vault is too large" }
        val name = dbName
        withContext(Dispatchers.IO) { storage.importNew(name, bytes) }
        if (started == generation) status = "Imported encrypted vault"
    }
    fun report(message: String) { status = message }
    fun lock() {
        activeKey?.cancel()
        inEntry = false
        selectedTag = null
        weakOnly = false
        generation++
        closeHealth()
        closeInspect()
        generator = GeneratorOptions()
        if (handle != 0L && handle != savingHandle) Core.close(handle)
        sessionSync = null
        heldFile = null; slots = null; recordedStrength = null; changingPassword = false; confirmEmptyBucket = false; adoptName = null
        checklist = null; olderSecretFields = emptyList()
        handle = 0; unlocked = false; fields = List(13) { "" }; revealed = emptySet(); query = ""; dirty = false; editing = false; pendingNames = emptySet(); currentEntryName = ""
        status = "Locked"
    }
    override fun onCleared() {
        getApplication<Application>().unregisterReceiver(screenReceiver)
        lock()
    }
}
