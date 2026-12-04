package com.keptino.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BucketSyncTest {
    private val storage = VaultStorage(InstrumentationRegistry.getInstrumentation().targetContext)
    private val vault = "sync-" + UUID.randomUUID()
    private val password = "sync test".toByteArray()
    private val pepper = ByteArray(32)
    private val b2 = BucketProfile("home", "backblaze", "fixture-one", "us-west-004", "fixture", "secret")
    private val r2 = BucketProfile("backup", "r2", "fixture-two", "a".repeat(32), "fixture", "secret")
    private val aws = BucketProfile("aws", "aws", "fixture-aws", "us-east-1", "fixture", "secret")
    private val gcs = BucketProfile("gcs", "gcs", "fixture-gcs", "auto", "fixture", "secret")
    private val settings = Settings(pepper, listOf(b2, r2, aws, gcs), b2.name, mapOf(vault to setOf(b2.name, r2.name)))

    private class MemoryBucket : VaultRemote {
        override val label = "fixture"
        var bytes: ByteArray? = null
        var reads = 0
        var writes = 0
        var online = true
        var beforePut: () -> Unit = {}
        override fun fetch(name: String): RemoteObject {
            reads++
            check(online) { "Disconnected" }
            return RemoteObject(bytes, "\"$writes\"")
        }
        override fun put(name: String, bytes: ByteArray, previous: RemoteObject): Boolean {
            beforePut()
            if (!this.bytes.contentEquals(previous.bytes)) return false
            writes++
            this.bytes = bytes
            return true
        }
    }

    private val remotes = settings.profiles.associateWith { MemoryBucket() }
    private fun session(current: Settings = settings) = BucketSync(vault, current, storage) { remotes.getValue(it) }
    private fun edit(base: ByteArray? = null, master: ByteArray = password): ByteArray {
        val h = Core.open(vault, master, pepper, base, null, 4096)
        try { return Core.save(h) } finally { Core.close(h) }
    }
    private fun changePassword(file: ByteArray, old: ByteArray, replacement: ByteArray): ByteArray {
        val noKey = object : SecurityKeyIo {
            override fun begin() = error("Password-only vault asked for a key")
            override fun read() = error("Unexpected key read")
            override fun write(packet: ByteArray) = error("Unexpected key write")
            override fun apdu(request: ByteArray) = error("Unexpected key command")
            override fun pin() = error("Unexpected key PIN")
        }
        val h = Core.open(vault, old, pepper, file, null, 4096)
        try {
            val next = Core.preparePassword(h, file, old, pepper, replacement, noKey)
            try { return Core.save(next) } finally { Core.close(next) }
        } finally { Core.close(h) }
    }
    private suspend fun open(sync: BucketSync, local: ByteArray) {
        val decision = sync.inspect(local, BucketStamp.of(local).revision, false) { true }
        assertFalse(decision.fork)
        sync.opened(decision.choices.first(), decision, false, false)
    }

    @Test fun repairedFileStaysSyncedAndTheNextSaveReachesTheBucket() = kotlinx.coroutines.runBlocking {
        val original = edit()
        val group = session()
        group.enable(r2, original) { true }
        val raw = original.clone().also { it[0] = (it[0].toInt() xor 1).toByte() }
        storage.write(vault, raw)
        val observed = storage.observed(vault)!!
        val canonical = checkNotNull(observed.candidate)
        val decision = group.inspect(canonical, storage.revisionFloor(vault), false) { true }
        assertFalse(decision.fork)
        val choice = decision.choices.first()
        storage.finishRepair(vault, observed, canonical, true)
        group.opened(choice, decision, false, false)
        assertArrayEquals(original, storage.file(vault).readBytes())
        assertEquals(BucketStatus.Synced, group.rows.single { it.profile == r2 }.status)
        val updated = edit(canonical)
        group.publishAll(updated) { true }
        assertArrayEquals(updated, remotes.getValue(r2).bytes)
    }

    @Test fun switchesSurviveReloadAndRetryOnlyThePendingBucket() = kotlinx.coroutines.runBlocking {
        val original = edit()
        val local = edit(original)
        val s = session()
        val home = remotes.getValue(b2)
        val backup = remotes.getValue(r2)
        s.enable(b2, original) { true }
        s.enable(r2, original) { true }
        assertEquals(2, home.reads)
        s.enable(r2, original) { true }
        assertEquals(1, backup.writes)
        backup.online = false
        s.publishAll(local) { true }
        assertArrayEquals(local, home.bytes)
        assertArrayEquals(original, backup.bytes)
        assertTrue(session().rows.single { it.profile == r2 }.status == BucketStatus.Pending)
        val off = Settings.parse(settings.copy(selections = mapOf(vault to emptySet())).encode())
        val quiet = session(off)
        assertEquals(setOf(b2.name), off.enabled("another vault"))
        val before = remotes.values.sumOf { it.reads }
        open(quiet, local)
        quiet.publishAll(local) { true }
        assertEquals(before, remotes.values.sumOf { it.reads })
        backup.online = true
        val retry = session()
        val homeReads = home.reads
        retry.publishAll(local, pendingOnly = true) { true }
        assertEquals(homeReads, home.reads)
        assertArrayEquals(local, backup.bytes)
        assertEquals(0, remotes.getValue(aws).reads + remotes.getValue(gcs).reads)
    }

    @Test fun aFailedRecoveryKeepsTheVerifiedDigestAndOnlyAnExplicitRetryUploads() = kotlinx.coroutines.runBlocking {
        val prior = edit()
        val local = edit(prior)
        val sync = session()
        val bucket = remotes.getValue(r2)
        sync.enable(r2, prior) { true }
        bucket.bytes = null
        sync.enable(r2, local) { true }
        val held = storage.bucketRecords(vault).getValue(r2.name)
        assertEquals(BucketStatus.Missing, held.status)
        assertEquals("One was synced here.", held.detail)
        bucket.beforePut = { error("Upload failed") }
        assertThrows(IllegalStateException::class.java) { sync.recover(r2, local) { true } }
        assertEquals(held, storage.bucketRecords(vault).getValue(r2.name))
        val reads = bucket.reads
        bucket.beforePut = {}
        sync.publishAll(local, pendingOnly = true) { true }
        assertEquals(reads, bucket.reads)
        assertNull(bucket.bytes)
        sync.update(settings.copy(selections = mapOf(vault to emptySet())))
        assertThrows(IllegalStateException::class.java) { sync.recover(r2, local) { true } }
        assertEquals(reads, bucket.reads)
        sync.update(settings)
        sync.recover(r2, local) { true }
        assertArrayEquals(local, bucket.bytes)
        assertEquals(BucketStatus.Synced, storage.bucketRecords(vault).getValue(r2.name).status)
    }

    @Test fun losingTheConditionalRecoveryReadsAndPreservesTheCompetingCopy() = kotlinx.coroutines.runBlocking {
        val prior = edit()
        val local = edit(prior)
        val other = edit(prior)
        val sync = session()
        val bucket = remotes.getValue(r2)
        sync.enable(r2, prior) { true }
        bucket.bytes = null
        open(sync, prior)
        assertEquals("Revision ${BucketStamp.of(prior).revision} was synced here.", sync.rows.single { it.profile == r2 }.detail)
        val reads = bucket.reads
        bucket.beforePut = { bucket.bytes = other }
        sync.recover(r2, local) { true }
        assertEquals(reads + 2, bucket.reads)
        assertEquals(1, bucket.writes)
        assertArrayEquals(other, bucket.bytes)
        assertEquals(BucketStamp.of(other), sync.observed[r2.name]?.stamp)
        val record = storage.bucketRecords(vault).getValue(r2.name)
        assertEquals(BucketStatus.Conflict, record.status)
        assertEquals(BucketStamp.of(prior).digest, record.verified)
    }

    @Test fun independentEditsAndFirstEnableNeverOverwriteEitherSide() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val ours = edit(base)
        val theirs = edit(base)
        val sync = session()
        sync.enable(b2, base) { true }
        sync.enable(r2, base) { true }
        val backup = remotes.getValue(r2)
        backup.bytes = theirs
        val decision = sync.inspect(ours, BucketStamp.of(ours).revision, false) { true }
        assertTrue(decision.newest && !decision.fork)
        assertEquals(setOf(null, r2.name), decision.choices.map { it.profile }.toSet())
        for (choice in decision.choices) assertEquals(choice.stamp, BucketStamp.of(sync.candidate(choice, ours)))
        sync.opened(decision.choices.first { it.profile == null }, decision, true, false)
        assertFalse(sync.canReplace(r2, BucketStamp.of(ours)))
        sync.publishAll(ours) { true }
        assertArrayEquals(theirs, backup.bytes)
        val otherVault = edit()
        backup.bytes = otherVault
        sync.enable(r2, ours) { true }
        assertFalse(sync.canReplace(r2, BucketStamp.of(ours)))
        assertArrayEquals(otherVault, backup.bytes)
    }

    @Test fun aVerifiedBucketStillCannotBeReplacedByDifferentBytesAtTheSameRevision() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val ours = edit(base)
        val theirs = edit(base)
        val sync = session()
        sync.enable(r2, theirs) { true }
        val result = sync.inspect(ours, BucketStamp.of(ours).revision, false) { true }
        assertTrue(result.newest && !result.fork)
        assertEquals(setOf(null, r2.name), result.choices.map { it.profile }.toSet())
        sync.enable(r2, ours) { true }
        assertEquals(BucketStatus.Conflict, sync.rows.single { it.profile == r2 }.status)
        assertFalse(sync.canReplace(r2, BucketStamp.of(ours)))
        assertEquals("new", storage.bucketRecords(vault).getValue(r2.name).verified)
        assertArrayEquals(theirs, remotes.getValue(r2).bytes)
    }

    @Test fun rankedLoserStaysHeldAfterSwitchingAndRestarting() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val theirs = edit(base)
        val ours = edit(base)
        val current = session()
        current.enable(r2, base) { true }
        val remote = remotes.getValue(r2)
        remote.bytes = theirs
        val decision = current.inspect(ours, BucketStamp.of(ours).revision, false) { true }
        assertTrue(decision.newest)
        val local = decision.choices.first { it.profile == null }
        current.opened(local, decision, false, false)
        val reopened = session()
        reopened.enable(r2, ours) { true }
        assertEquals(BucketStamp.of(base).digest, storage.bucketRecords(vault).getValue(r2.name).verified)
        reopened.publishAll(edit(ours)) { true }
        assertArrayEquals(theirs, remote.bytes)
        remote.bytes = null
        reopened.publishAll(edit(ours)) { true }
        assertEquals(BucketStatus.Missing, storage.bucketRecords(vault).getValue(r2.name).status)
        assertNull(remote.bytes)
    }

    @Test fun fallbackCannotOverwriteTheUnreadableBucketAfterALocalSaveAndRestart() = kotlinx.coroutines.runBlocking {
        val local = edit()
        val remote = edit(local)
        val group = session()
        group.enable(r2, remote) { true }
        val decision = group.inspect(local, BucketStamp.of(local).revision, false) { true }
        assertTrue(decision.newest)
        assertEquals(r2.name, decision.choices.first().profile)
        group.opened(decision.choices.single { it.profile == null }, decision, true, false)
        assertTrue(group.uploadsPaused)
        assertEquals("new", storage.bucketRecords(vault).getValue(r2.name).verified)
        val saved = edit(edit(local))
        group.publishAll(saved) { true }
        val reopened = session()
        open(reopened, saved)
        reopened.publishAll(saved) { true }
        assertArrayEquals(remote, remotes.getValue(r2).bytes)
    }

    @Test fun displacedInstallationIsPinnedAndNeverClobbers() {
        val base = edit()
        val local = edit(base)
        val winner = edit(local)
        storage.write(vault, local)
        storage.adoptRanked(vault, local, winner)
        val stamp = BucketStamp.of(local)
        assertEquals(stamp, storage.displacedStamp(vault))
        storage.write(vault, local)
        storage.adoptRanked(vault, local, winner)
        assertThrows(Exception::class.java) { storage.adoptRanked(vault, winner, base) }
        assertThrows(Exception::class.java) { storage.discardDisplaced(vault, BucketStamp.of(winner).digest) }
        assertArrayEquals(winner, storage.read(vault))
        assertEquals(stamp, storage.displacedStamp(vault))
        storage.discardDisplaced(vault, stamp.digest)
        assertNull(storage.displacedStamp(vault))
    }

    @Test fun replaceRequiresTheExactConfirmedCopyAndLeavesTheOtherBucketAlone() {
        val original = edit()
        val local = edit(original)
        val sync = session()
        val backup = remotes.getValue(r2)
        backup.bytes = original
        sync.enable(r2, local) { true }
        assertEquals(BucketStatus.Conflict, sync.rows.single { it.profile == r2 }.status)
        assertEquals(0, backup.writes)
        assertTrue(sync.canReplace(r2, BucketStamp.of(local)))
        val expected = BucketStamp.of(original).digest
        backup.bytes = edit(local)
        assertThrows(IllegalStateException::class.java) { sync.replace(r2, local, expected) { true } }
        assertEquals(0, backup.writes)
        val stillThere = BucketStamp.of(backup.bytes!!).digest
        sync.replace(r2, local, stillThere) { true }
        assertArrayEquals(local, backup.bytes)
        assertEquals(0, remotes.getValue(b2).reads)
    }

    @Test fun rekeyWhileOneBucketIsBehindSurvivesRestartAndAChangedRemote() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val local = edit(base)
        val sync = session()
        sync.enable(b2, base) { true }
        sync.enable(r2, base) { true }
        val backup = remotes.getValue(r2)
        backup.online = false
        sync.publishAll(local) { true }
        val newPassword = "changed fixture password".toByteArray()
        val successor = changePassword(local, password, newPassword)
        assertNotEquals(BucketStamp.of(local).salt, BucketStamp.of(successor).salt)
        sync.prepareRekey(local, successor)
        sync.publishAll(successor) { true }
        assertArrayEquals(successor, remotes.getValue(b2).bytes)
        backup.online = true
        val resumed = session()
        open(resumed, successor)
        resumed.publishAll(successor, pendingOnly = true) { true }
        assertArrayEquals(successor, backup.bytes)
        val newer = changePassword(successor, newPassword, password)
        resumed.prepareRekey(successor, newer)
        backup.bytes = edit(successor, newPassword)
        resumed.publishAll(newer) { true }
        assertFalse(newer.contentEquals(backup.bytes))
        assertTrue(resumed.rows.single { it.profile == r2 }.status == BucketStatus.Conflict)
    }

    @Test fun rekeyCatchesUpADisabledBucketOnlyWhenItsBytesBelongToTheOriginalVault() = kotlinx.coroutines.runBlocking {
        val original = edit()
        val foreign = edit()
        val all = session()
        all.enable(b2, original) { true }
        all.enable(r2, foreign) { true }
        val quiet = session(settings.copy(selections = mapOf(vault to emptySet())))
        val successor = changePassword(original, password, "new fixture password".toByteArray())
        quiet.prepareRekey(original, successor)
        val reopened = session()
        reopened.enable(b2, successor) { true }
        reopened.enable(r2, successor) { true }
        assertArrayEquals(successor, remotes.getValue(b2).bytes)
        assertArrayEquals(foreign, remotes.getValue(r2).bytes)
        assertFalse(reopened.canReplace(r2, BucketStamp.of(successor)))
    }

    @Test fun failedFirstUnlockLeavesTheNameAvailableForImportOrCreation() = kotlinx.coroutines.runBlocking {
        remotes.values.forEach { it.online = false }
        val sync = session()
        assertTrue(sync.inspect(null, 0uL, false) { true }.choices.isEmpty())
        assertTrue(sync.rows.filter { it.enabled }.all { it.status == BucketStatus.Pending })
        assertTrue(storage.bucketRecords(vault).isEmpty())
        storage.requireUnusedName(vault)
    }

    @Test fun bucketHistoryFitsTheLongestExistingVaultName() {
        val name = vault.padEnd(255 - ".keptino.rekey.new".length, 'x')
        storage.requireUnusedName(name)
        val row = BucketRecord("-", BucketStatus.Pending, "behind")
        storage.writeBucketRecord(name, b2.name, row)
        assertEquals(row, storage.bucketRecords(name)[b2.name])
        assertThrows(IllegalStateException::class.java) { storage.requireUnusedName(name) }
    }

    @Test fun displayNamesDistinguishProviderDefaultsFromNamedBuckets() {
        assertEquals("Backblaze B2", b2.copy(name = "backblaze").displayName)
        assertEquals("Cloudflare R2", r2.copy(name = "r2").displayName)
        assertEquals("Amazon S3", aws.displayName)
        assertEquals("Google Cloud Storage", gcs.displayName)
        assertEquals("Custom S3", aws.copy(name = "s3", provider = "s3", endpoint = "https://storage.example.org").displayName)
        assertEquals("home", b2.displayName)
        assertEquals("r2", b2.copy(name = "r2").displayName)
        val stamp = BucketStamp.of(edit())
        assertEquals("Cloudflare R2", BucketChoice(r2.copy(name = "r2"), stamp).displayName)
        assertEquals("backup", BucketChoice(r2, stamp).displayName)
    }

    @Test fun setupKeepsProfilesAndExplicitSelectionsWhenTheDefaultChanges() {
        val replacement = Settings(pepper, "new-id", "new-key", "backblaze", bucket = "another-bucket", region = "us-west-004")
        val merged = Settings.parse(settings.changeDefault(replacement).encode())
        assertEquals(5, merged.profiles.size)
        assertEquals(setOf(b2.name, r2.name), merged.enabled(vault))
        assertEquals("another-bucket", merged.default?.bucket)
        assertEquals("new-key", merged.default?.appKey)
        assertTrue(Settings.parse(settings.copy(legacyB2 = true).encode()).legacyB2)
        assertThrows(IllegalArgumentException::class.java) { settings.withProfile(b2.copy(bucket = "a-different-bucket")) }
    }
}
