package com.keptino.app

import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MergeTransactionTest {
    @JvmField @Rule val compose = createEmptyComposeRule()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val credential = DeviceCredential.fromArguments()
    private val name = "merge-" + UUID.randomUUID()
    private val password = "merge transaction".toByteArray()
    private val pepper = ByteArray(32)
    private val profile = BucketProfile("test-r2", "r2", "merge-test", "a".repeat(32), "test-key", "test-secret")
    private val settings = Settings(pepper, listOf(profile), profile.name, mapOf(name to setOf(profile.name)))
    @Volatile private var checkpoint: (MergeCheckpoint) -> Unit = {}
    private val storage = VaultStorage(context) { checkpoint(it) }
    private val primary get() = storage.file(name)
    private val previous get() = File(primary.path + ".1")
    private val remote = MemoryRemote()

    private class MemoryRemote : VaultRemote {
        override val label = "Test R2"
        @Volatile var bytes: ByteArray? = null
        @Volatile var beforeFetch: () -> Unit = {}
        val puts = AtomicInteger()
        override fun fetch(name: String): RemoteObject {
            beforeFetch()
            return RemoteObject(bytes, "\"fixture\"")
        }
        override fun put(name: String, bytes: ByteArray, previous: RemoteObject): Boolean {
            puts.incrementAndGet()
            if (!this.bytes.contentEquals(previous.bytes)) return false
            this.bytes = bytes
            return true
        }
    }

    private fun edit(base: ByteArray?, entry: String): ByteArray {
        val handle = Core.open(name, password, pepper, base, null, 4096)
        try {
            Core.setField(handle, 1, entry.toByteArray())
            assertEquals(2, Core.commit(handle))
            return Core.save(handle)
        } finally { Core.close(handle) }
    }

    private fun names(bytes: ByteArray): List<String> {
        val handle = Core.open(name, password, pepper, bytes, null, 4096)
        try { return Core.listRows(handle).asList().chunked(6).map { it.first() } }
        finally { Core.close(handle) }
    }

    private fun install(local: ByteArray, verified: ByteArray, remoteCopy: ByteArray = verified) {
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        storage.writeBucketRecord(name, profile.name,
            BucketRecord(BucketStamp.of(verified).digest, BucketStatus.Synced, "fixture"))
        remote.bytes = remoteCopy
    }

    private fun withModel(check: (VaultViewModel) -> Unit) {
        LegacySettings.write(context, settings)
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                lateinit var vm: VaultViewModel
                scenario.onActivity { activity ->
                    val factory = object : ViewModelProvider.Factory {
                        override fun <T : ViewModel> create(modelClass: Class<T>): T {
                            return checkNotNull(modelClass.cast(VaultViewModel(activity.application, storage) { remote }))
                        }
                    }
                    vm = ViewModelProvider(activity, factory)["merge-transactions", VaultViewModel::class.java]
                    vm.dbName = name
                    vm.unlock(password.copyOf(), false, activity::authenticate, AndroidSecurityKey(activity))
                }
                credential.enterPin()
                finished(vm)
                check(vm)
            }
        } finally { LegacySettings.clear(context) }
    }

    private fun finished(vm: VaultViewModel) = compose.waitUntil(45_000) {
        var done = false
        instrumentation.runOnMainSync { done = !vm.busy }
        done
    }

    @Test fun ordinarySaveAndIndependentAdoptionKeepSeparatePoliciesOnBothSidesOfTheInstall() {
        val base = edit(null, "base")
        val otherPassword = "other password".toByteArray()
        val peer = rekeyFixturePassword(name, edit(base, "peer"), password, otherPassword, pepper)
        install(base, base)
        val metadata = File(primary.path + ".merge")
        metadata.writeText("malformed")
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(name, base))
        val handle = Core.open(name, password, pepper, base, null, 4096)
        val copy = Core.openCopy(peer, otherPassword, pepper, null)
        val merged = try {
            checkNotNull(storage.mergeAcrossAndCommit(name, handle, copy, false, MergeBase.Save(base, BucketStamp.of(base).revision),
                BucketStamp.of(peer), null, {}).bytes)
        } finally { Core.close(copy); Core.close(handle) }
        assertThrows(org.json.JSONException::class.java) { org.json.JSONArray(metadata.readText()) }
        val input = BucketStamp.of(peer).digest
        val restarted = VaultStorage(context)
        fun policy(bytes: ByteArray) = checkNotNull(restarted.mergeEvidence(name, BucketStamp.of(bytes)).evidence)
        assertTrue(policy(merged).guard)
        assertTrue(input in policy(merged).inputs)
        fun save(): ByteArray {
            val h = Core.open(name, password, pepper, merged, null, 4096)
            try { return storage.save(name, h, BucketStamp.of(merged).revision) }
            finally { Core.close(h) }
        }
        checkpoint = { if (it == MergeCheckpoint.BeforeInstall) error("stopped before install") }
        assertThrows(IllegalStateException::class.java) { save() }
        assertArrayEquals(merged, storage.read(name))
        assertTrue(input in policy(merged).inputs)
        checkpoint = { if (it == MergeCheckpoint.BeforeReadback) error("stopped after install") }
        assertThrows(UnverifiedVaultSave::class.java) { save() }
        val saved = checkNotNull(restarted.read(name))
        assertTrue(input in policy(saved).inputs)
        assertTrue(policy(saved).guard)

        var independent = base
        while (BucketStamp.of(independent).revision < BucketStamp.of(saved).revision) {
            independent = edit(independent, "independent-${BucketStamp.of(independent).revision}")
        }
        assertEquals(BucketStamp.of(saved).salt, BucketStamp.of(independent).salt)
        assertEquals(BucketStamp.of(saved).revision, BucketStamp.of(independent).revision)
        checkpoint = { if (it == MergeCheckpoint.BeforeInstall) error("stopped before install") }
        assertThrows(IllegalStateException::class.java) { storage.adopt(name, saved, independent) }
        assertArrayEquals(saved, restarted.read(name))
        assertTrue(input in policy(saved).inputs)
        checkpoint = { if (it == MergeCheckpoint.BeforeReadback) error("stopped after install") }
        assertThrows(IllegalStateException::class.java) { storage.adopt(name, saved, independent) }
        assertArrayEquals(independent, restarted.read(name))
        assertTrue(policy(independent).guard)
        assertTrue(policy(independent).inputs.isEmpty())
    }

    @Test fun aLegacyArrayRequiresAnExactBindingAndACorruptFileThatCannotBeWrittenStaysGuarded() {
        val base = edit(null, "base")
        val local = edit(base, "local")
        val independent = edit(base, "independent")
        val stamp = BucketStamp.of(local)
        val input = BucketStamp.of(base).digest
        install(local, local)
        val metadata = File(primary.path + ".merge")
        val old = MergeEvidence(stamp.salt, stamp.revision - 1uL, setOf(input), setOf(stamp.salt), emptyMap())
        metadata.writeText(org.json.JSONArray(listOf(old.copy(installedDigest = stamp.digest).json())).toString())
        assertNull(storage.reconcileMerge(name, local))
        assertEquals(setOf(input), storage.mergeEvidence(name, stamp).evidence?.inputs)
        assertEquals(2, org.json.JSONObject(metadata.readText()).getInt("version"))

        metadata.writeText(org.json.JSONArray(listOf(old.json())).toString())
        primary.writeBytes(independent)
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(name, independent))
        assertTrue(checkNotNull(storage.mergeEvidence(name, BucketStamp.of(independent)).evidence).inputs.isEmpty())
        metadata.writeText("malformed")
        val blockedWrite = File(metadata.path + ".new")
        assertTrue(blockedWrite.mkdir())
        val contents = File(blockedWrite, "keep")
        contents.writeText("prevents AtomicFile from deleting this directory")
        assertEquals(DAMAGED_MERGE_EVIDENCE, storage.reconcileMerge(name, independent))
        assertTrue(storage.mergeEvidence(name, BucketStamp.of(independent)).damaged)
        val peerPassword = "other password".toByteArray()
        val peer = rekeyFixturePassword(name, independent, password, peerPassword, pepper)
        val refusal = assertThrows(IllegalStateException::class.java) { storage.stageMergeRekey(name, independent, peer) }
        assertEquals(DAMAGED_MERGE_EVIDENCE, refusal.message)
        val handle = Core.open(name, password, pepper, independent, null, 4096)
        val copy = Core.openCopy(peer, peerPassword, pepper, null)
        try {
            assertThrows(IllegalStateException::class.java) {
                storage.mergeAcrossAndCommit(name, handle, copy, false, MergeBase.Save(independent, stamp.revision), BucketStamp.of(peer), null, {})
            }
        } finally { Core.close(copy); Core.close(handle) }
        assertArrayEquals(independent, storage.read(name))
        assertTrue(contents.delete())
        assertTrue(blockedWrite.delete())
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(name, independent))
    }

    @Test fun stagedMergeEvidenceSelectsOnlyTheInstalledFileOnBothSidesOfTheInstall() {
        val base = edit(null, "base")
        val first = "different password".toByteArray()
        val remote = rekeyFixturePassword(name, edit(base, "bucket edit"), password, first, pepper)
        install(base, base)
        fun commit(local: ByteArray, peer: ByteArray, peerPassword: ByteArray, keepOther: Boolean): ByteArray? {
            val h = Core.open(name, password, pepper, local, null, 4096)
            val copy = Core.openCopy(peer, peerPassword, pepper, null)
            return try {
                storage.mergeAcrossAndCommit(name, h, copy, keepOther, MergeBase.Save(local, BucketStamp.of(local).revision),
                    BucketStamp.of(peer), null, {}).bytes
            } finally { Core.close(h); Core.close(copy) }
        }
        checkpoint = { if (it == MergeCheckpoint.BeforeInstall) error("stopped during first merge") }
        assertThrows(IllegalStateException::class.java) { commit(base, remote, first, false) }
        assertEquals(MergeEvidenceRead(), storage.mergeEvidence(name, BucketStamp.of(base)))
        assertNull(storage.reconcileMerge(name, base))
        checkpoint = {}
        val installed = checkNotNull(commit(base, remote, first, false))
        val evidence = storage.mergeEvidence(name, BucketStamp.of(installed)).evidence
        assertNotNull(evidence)
        val second = "third password".toByteArray()
        val other = rekeyFixturePassword(name, edit(base, "next edit"), password, second, pepper)
        checkpoint = { if (it == MergeCheckpoint.BeforeInstall) error("stopped after staging") }
        assertThrows(IllegalStateException::class.java) { commit(installed, other, second, true) }
        val restarted = VaultStorage(context)
        assertArrayEquals(installed, restarted.read(name))
        assertEquals(evidence, restarted.mergeEvidence(name, BucketStamp.of(installed)).evidence)
        checkpoint = { if (it == MergeCheckpoint.BeforeReadback) error("stopped after install") }
        assertThrows(UnverifiedVaultSave::class.java) { commit(installed, other, second, true) }
        val after = BucketStamp.of(checkNotNull(restarted.read(name)))
        val active = restarted.mergeEvidence(name, after).evidence!!
        assertEquals(BucketStamp.of(other).salt, after.salt)
        assertTrue(active.inputs.containsAll(evidence!!.inputs))
        assertTrue(active.guardedSalts.containsAll(evidence.guardedSalts))
        assertTrue(BucketStamp.of(other).digest in active.inputs)
    }

    @Test fun aFirstMergeInterruptedBeforeInstallAllowsTheNextSaveAndPasswordChange() {
        val base = edit(null, "base")
        val peerPassword = "other password".toByteArray()
        val remote = rekeyFixturePassword(name, edit(base, "bucket edit"), password, peerPassword, pepper)
        install(base, base)
        val group = BucketSync(name, settings, storage)
        var current = base
        for (rekey in listOf(false, true)) {
            val stamp = BucketStamp.of(current)
            group.recordVerified(profile, current)
            val h = Core.open(name, password, pepper, current, null, 4096)
            val copy = Core.openCopy(remote, peerPassword, pepper, null)
            try {
                checkpoint = { if (it == MergeCheckpoint.BeforeInstall) error("stopped after staging") }
                assertThrows(IllegalStateException::class.java) {
                    storage.mergeAcrossAndCommit(name, h, copy, false, MergeBase.Save(current, stamp.revision),
                        BucketStamp.of(remote), null, {})
                }
                assertArrayEquals(current, storage.read(name))
                assertTrue(storage.hasMergeFile(name))
                assertEquals(MergeEvidenceRead(), storage.mergeEvidence(name, stamp))
                checkpoint = {}
                val next = if (rekey) prepareFixturePassword(h, current, password, "new password".toByteArray(), pepper) else h
                try {
                    current = storage.save(name, next, stamp.revision, rekey = rekey, expected = current) { created ->
                        if (rekey && storage.mergeEvidence(name, stamp) == MergeEvidenceRead()) {
                            group.prepareRekey(current, created)
                        }
                    }
                } finally { if (next != h) Core.close(next) }
                assertFalse(storage.hasMergeFile(name))
                assertNull(storage.reconcileMerge(name, current))
                if (rekey) {
                    val record = storage.bucketRecords(name).getValue(profile.name)
                    assertEquals(stamp.digest, record.predecessor)
                    assertEquals(BucketStamp.of(current).salt, record.rekeySalt)
                }
            } finally { Core.close(copy); Core.close(h) }
        }
    }

    @Test fun heldUnlockRechecksTheFloorBeforeRetainingThePhoneCopy() {
        val base = edit(null, "base")
        val phone = edit(base, "same name")
        val bucket = edit(edit(base, "same name"), "newer")
        install(phone, base, bucket)
        val reads = AtomicInteger()
        remote.beforeFetch = {
            if (reads.incrementAndGet() == 2) storage.acceptRevision(name, BucketStamp.of(bucket).revision)
        }
        withModel { vm ->
            assertEquals(2, reads.get())
            assertFalse(vm.unlocked)
            assertTrue(vm.status, vm.status.contains("This copy is revision 2"))
            assertTrue(vm.status, vm.status.contains("This device has seen 3"))
            assertArrayEquals(phone, primary.readBytes())
            assertFalse(previous.exists())
            assertEquals(0, remote.puts.get())
        }
    }

    @Test fun unsetEditorEditsDropTheBatchAndNameTheBucket() {
        val base = edit(null, "base")
        val bucket = edit(base, "bucket edit")
        install(base, base)
        withModel { vm ->
            assertTrue(vm.unlocked)
            remote.bytes = bucket
            instrumentation.runOnMainSync {
                vm.openEntry("base")
                vm.edit(2, "working draft")
                assertTrue(vm.editing && vm.dirty)
                vm.save()
            }
            finished(vm)
            assertTrue(vm.status, vm.status.contains("save again to merge with ${profile.displayName}"))
            assertTrue(vm.editing && vm.dirty)
            assertEquals(listOf("base"), names(primary.readBytes()))
            assertEquals(2uL, storage.revisionFloor(name))
            assertFalse(previous.exists())
            assertEquals(0, remote.puts.get())
        }
    }

    @Test fun lockDuringTheProbeLeavesOnlyTheFirstSave() {
        val base = edit(null, "base")
        val bucket = edit(base, "bucket edit")
        install(base, base)
        withModel { vm ->
            assertTrue(vm.unlocked)
            remote.bytes = bucket
            remote.beforeFetch = { instrumentation.runOnMainSync { vm.lock() } }
            instrumentation.runOnMainSync { vm.save() }
            finished(vm)
            assertFalse(vm.unlocked)
            assertEquals("Locked", vm.status)
            assertEquals(listOf("base"), names(primary.readBytes()))
            assertEquals(2uL, storage.revisionFloor(name))
            assertFalse(previous.exists())
            assertEquals(0, remote.puts.get())
        }
    }

    @Test fun lockAfterAdmissionLeavesTheMergeDurableAndSuppressesTheUpload() {
        val base = edit(null, "base")
        val bucket = edit(base, "bucket edit")
        install(base, base)
        withModel { vm ->
            assertTrue(vm.unlocked)
            remote.bytes = bucket
            checkpoint = { if (it == MergeCheckpoint.Admitted) instrumentation.runOnMainSync { vm.lock() } }
            instrumentation.runOnMainSync { vm.save() }
            finished(vm)
            assertFalse(vm.unlocked)
            assertEquals("Locked", vm.status)
            assertEquals(listOf("base", "bucket edit"), names(primary.readBytes()))
            assertEquals(3uL, storage.revisionFloor(name))
            assertEquals(2uL, BucketStamp.of(previous.readBytes()).revision)
            assertArrayEquals(bucket, remote.bytes)
            assertEquals(0, remote.puts.get())
        }
    }

    @Test fun heldSaveKeepsTheFirstLocalCommit() {
        val base = edit(null, "base")
        val phone = edit(base, "same name")
        val bucket = edit(edit(base, "same name"), "only in bucket")
        install(phone, base)
        withModel { vm ->
            assertTrue(vm.unlocked)
            val before = storage.revisionFloor(name)
            remote.puts.set(0)
            remote.bytes = bucket
            instrumentation.runOnMainSync { vm.save() }
            finished(vm)
            assertTrue(vm.unlocked)
            assertTrue(vm.status, vm.status.contains("Not merged with ${profile.displayName}"))
            assertTrue(vm.status, vm.status.contains("Saved locally"))
            assertEquals(listOf("base", "same name"), names(primary.readBytes()))
            assertEquals(before + 1uL, storage.revisionFloor(name))
            assertFalse(previous.exists())
            assertArrayEquals(bucket, remote.bytes)
            assertEquals(0, remote.puts.get())
        }
    }

    @Test fun pendingHistoryDialogClosesWhenSaveMergesDifferentSetting() {
        val base = edit(null, "base")
        install(base, base)
        val peer = Core.open(name, password, pepper, base, null, 4096)
        try {
            val wallets = Core.saveHistorySetting(peer, 0, 2, Core.revision(peer), null) { _, _, _ -> }
            withModel { vm ->
                assertTrue(vm.unlocked)
                remote.bytes = checkNotNull(wallets)
                lateinit var stale: HistoryAction
                val probed = AtomicInteger()
                remote.beforeFetch = {
                    if (probed.getAndIncrement() == 0) instrumentation.runOnMainSync {
                        vm.openHistory()
                        assertEquals(HistorySetting.Off, vm.historySetting)
                        vm.requestHistorySetting(HistorySetting.On)
                        vm.confirmHistory(checkNotNull(vm.historyConfirmation))
                        assertEquals("Save or discard your changes before changing entry history.", vm.status)
                        vm.requestHistorySetting(HistorySetting.On)
                        stale = checkNotNull(vm.historyConfirmation)
                    }
                }
                instrumentation.runOnMainSync { vm.save() }
                finished(vm)
                val after = primary.readBytes()
                assertEquals(HistorySetting.Wallets, vm.historySetting)
                assertNull(vm.historyConfirmation)
                val puts = remote.puts.get()
                instrumentation.runOnMainSync { vm.confirmHistory(stale) }
                assertEquals(HISTORY_CHANGED, vm.status)
                assertEquals(puts, remote.puts.get())
                assertArrayEquals(after, primary.readBytes())
            }
        } finally { Core.close(peer) }
    }

    @Test fun historyConfirmationReportsAnActivePasswordChange() {
        val base = edit(null, "base")
        install(base, base)
        withModel { vm ->
            instrumentation.runOnMainSync {
                vm.openHistory()
                vm.requestHistorySetting(HistorySetting.On)
                vm.showPasswordChange()
                vm.confirmHistory(checkNotNull(vm.historyConfirmation))
                assertEquals("Save or discard your changes before changing entry history.", vm.status)
                vm.closePasswordChange()
            }
            assertArrayEquals(base, primary.readBytes())
            assertEquals(0, remote.puts.get())
        }
    }

    @Test fun unchangedHistorySettingSkipsTheInstallAndRevisionFloor() {
        val base = edit(null, "base")
        install(base, base)
        val revision = BucketStamp.of(base).revision
        val handle = Core.open(name, password, pepper, base, null, 4096)
        val reached = AtomicInteger()
        checkpoint = { reached.incrementAndGet() }
        try {
            assertNull(storage.saveHistory(name, handle, revision, base,
                HistoryAction.Setting(HistorySetting.Off, HistorySetting.Off, revision)))
            assertEquals(0, reached.get())
            assertEquals(revision, storage.revisionFloor(name))
            assertArrayEquals(base, primary.readBytes())
            assertEquals(0, remote.puts.get())
        } finally { Core.close(handle) }
    }

    @Test fun historySaveWithAFailedRevisionFloorLocksAndDoesNotUpload() {
        val base = edit(null, "base")
        install(base, base)
        withModel { vm ->
            checkpoint = {
                if (it == MergeCheckpoint.BeforeInstall) {
                    File(primary.parentFile, "$name.revision").writeBytes(byteArrayOf(1))
                }
            }
            instrumentation.runOnMainSync {
                vm.openHistory()
                vm.requestHistorySetting(HistorySetting.On)
                vm.confirmHistory(checkNotNull(vm.historyConfirmation))
            }
            finished(vm)
            assertFalse(vm.unlocked)
            assertFalse(vm.historyPanel)
            assertEquals("The saved vault could not be verified. Unlock again.", vm.status)
            assertEquals(0, remote.puts.get())
            assertArrayEquals(base, remote.bytes)
            val handle = Core.open(name, password, pepper, primary.readBytes(), null, 4096)
            try { assertEquals(HistorySetting.On.code, Core.historySetting(handle)) }
            finally { Core.close(handle) }
        }
    }

    @Test fun readbackMismatchLocksWithoutUploading() =
        checkUnverified(MergeCheckpoint.BeforeReadback) {
            val bytes = primary.readBytes()
            bytes[bytes.lastIndex] = (bytes.last().toInt() xor 1).toByte()
            primary.writeBytes(bytes)
        }

    @Test fun revisionAcceptanceFailureLocksWithoutUploading() =
        checkUnverified(MergeCheckpoint.BeforeAcceptRevision) {
            File(primary.parentFile, "$name.revision").writeBytes(byteArrayOf(1))
        }

    private fun checkUnverified(at: MergeCheckpoint, sabotage: () -> Unit) {
        val base = edit(null, "base")
        val bucket = edit(base, "bucket edit")
        install(base, base)
        withModel { vm ->
            assertTrue(vm.unlocked)
            remote.bytes = bucket
            val reached = AtomicInteger()
            checkpoint = {
                if (it == at) {
                    reached.incrementAndGet()
                    sabotage()
                }
            }
            instrumentation.runOnMainSync { vm.save() }
            finished(vm)
            assertEquals(1, reached.get())
            assertFalse(vm.unlocked)
            assertEquals("The saved vault could not be verified. Unlock again.", vm.status)
            assertEquals(2uL, BucketStamp.of(previous.readBytes()).revision)
            assertEquals(BucketStamp.of(base).digest, storage.bucketRecords(name).getValue(profile.name).verified)
            assertArrayEquals(bucket, remote.bytes)
            assertEquals(0, remote.puts.get())
        }
    }
}
