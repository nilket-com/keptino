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
