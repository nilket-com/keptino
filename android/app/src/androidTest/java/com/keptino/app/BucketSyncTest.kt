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
        var beforeFetch: () -> Unit = {}
        override fun fetch(name: String): RemoteObject {
            beforeFetch()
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
    private fun changePassword(file: ByteArray, old: ByteArray, replacement: ByteArray): ByteArray =
        rekeyFixturePassword(vault, file, old, replacement, pepper)

    private fun mergeUnderAnotherPassword(name: String, local: ByteArray, peer: ByteArray, peerPassword: ByteArray,
        keepPeer: Boolean = false, recordPeers: (List<MergeInput>) -> List<String> = { emptyList() }): ByteArray {
        val handle = Core.open(name, password, pepper, local, null, 4096)
        try {
            val copy = Core.openCopy(peer, peerPassword, pepper, null)
            try {
                return checkNotNull(storage.mergeAcrossAndCommit(name, handle, copy, keepPeer,
                    MergeBase.Save(local, BucketStamp.of(local).revision), BucketStamp.of(peer), null, {}, recordPeers).bytes)
            } finally { Core.close(copy) }
        } finally { Core.close(handle) }
    }

    private suspend fun open(sync: BucketSync, local: ByteArray) {
        val decision = sync.inspect(local, BucketStamp.of(local).revision, false) { true }
        assertFalse(decision.fork)
        sync.opened(decision.choices.first(), decision, false, false)
    }

    @Test fun mergedInputAliasesCatchUpAfterReopenAndAnOffBucketKeepsTheEvidence() = kotlinx.coroutines.runBlocking {
        for (keepOther in listOf(false, true)) {
            val name = "$vault-$keepOther"
            val replacement = "other password".toByteArray()
            val local = edit()
            val remote = rekeyFixturePassword(name, edit(local), password, replacement, pepper)
            storage.write(name, local)
            val old = BucketStamp.of(local)
            val peer = BucketStamp.of(remote)
            storage.writeBucketRecord(name, r2.name, BucketRecord(peer.digest, BucketStatus.Conflict, "stale hold",
                mergeHold = BucketMergeHold(peer.digest, false)))
            val h = Core.open(name, password, pepper, local, null, 4096)
            val copy = Core.openCopy(remote, replacement, pepper, null)
            assertTrue(Core.sameVault(h, copy))
            assertThrows(RuntimeException::class.java) { Core.revision(copy) }
            val merged = try {
                storage.mergeAcrossAndCommit(name, h, copy, keepOther, MergeBase.Save(local, old.revision), peer, null, {})
            } finally { Core.close(copy); Core.close(h) }
            assertThrows(RuntimeException::class.java) { Core.protectionOf(copy) }
            val bytes = checkNotNull(merged.bytes)
            val first = remotes.getValue(b2)
            val alias = remotes.getValue(r2)
            first.bytes = remote; alias.bytes = remote
            val initial = settings.copy(selections = mapOf(name to setOf(b2.name)))
            val group = BucketSync(name, initial, storage) { remotes.getValue(it) }
            open(group, bytes)
            assertEquals(BucketStatus.Pending, group.rows.first { it.profile == b2 }.status)
            group.publishProbed(bytes, group.probeSave(bytes) { true }) { true }
            group.settleMerge(bytes) { true }
            assertNotNull(storage.mergeEvidence(name, BucketStamp.of(bytes)).evidence)
            assertArrayEquals(bytes, first.bytes)
            assertArrayEquals(remote, alias.bytes)
            val reopened = BucketSync(name, initial.copy(selections = mapOf(name to setOf(b2.name, r2.name))), storage) { remotes.getValue(it) }
            open(reopened, bytes)
            assertEquals(BucketStatus.Pending, reopened.rows.first { it.profile == r2 }.status)
            reopened.enable(r2, bytes) { true }
            assertArrayEquals(remote, alias.bytes)
            reopened.publishProbed(bytes, reopened.probeSave(bytes) { true }) { true }
            reopened.settleMerge(bytes) { true }
            assertArrayEquals(bytes, alias.bytes)
            assertNull(storage.mergeEvidence(name, BucketStamp.of(bytes)).evidence)
        }
    }

    @Test fun laterRekeyCannotTurnAnUnmergedVerifiedCopyIntoAPredecessor() = kotlinx.coroutines.runBlocking {
        val local = edit()
        val replacement = "other password".toByteArray()
        val remote = rekeyFixturePassword(vault, edit(local), password, replacement, pepper)
        val third = edit(remote, replacement)
        val genuine = edit(remote, replacement)
        val two = settings.copy(selections = mapOf(vault to setOf(b2.name)))
        val old = BucketStamp.of(local)
        val oldPeer = BucketStamp.of(remote)
        val prior = BucketStamp.of(genuine)
        storage.write(vault, local)
        storage.writeBucketRecord(vault, r2.name, BucketRecord(BucketStamp.of(third).digest, BucketStatus.Synced, ""))
        storage.writeBucketRecord(vault, b2.name, BucketRecord(prior.digest, BucketStatus.Pending, "behind",
            rekeySalt = old.salt, predecessor = prior.digest, predecessorSalt = prior.salt))
        val h = Core.open(vault, password, pepper, local, null, 4096)
        val copy = Core.openCopy(remote, replacement, pepper, null)
        val merged = try {
            storage.mergeAcrossAndCommit(vault, h, copy, false, MergeBase.Save(local, old.revision), oldPeer, null, {})
        } finally { Core.close(copy); Core.close(h) }
        val before = checkNotNull(merged.bytes)
        val after = rekeyFixturePassword(vault, before, password, "third password".toByteArray(), pepper)
        assertTrue(storage.stageMergeRekey(vault, before, after))
        val staged = checkNotNull(storage.mergeEvidence(vault, BucketStamp.of(after)).evidence)
        assertEquals(prior.digest, staged.predecessors[b2.name]?.digest)
        assertNull(staged.predecessors[r2.name])
        storage.write(vault, after)
        storage.reconcileMerge(vault, after)
        remotes.getValue(b2).bytes = genuine
        remotes.getValue(r2).bytes = third
        val reopened = session(two.copy(selections = mapOf(vault to setOf(b2.name, r2.name))))
        open(reopened, after)
        assertEquals(BucketStatus.Conflict, reopened.rows.first { it.profile == r2 }.status)
        reopened.publishProbed(after, reopened.probeSave(after) { true }) { true }
        assertArrayEquals(third, remotes.getValue(r2).bytes)
        assertArrayEquals(after, remotes.getValue(b2).bytes)
    }

    @Test fun adoptingADifferentCopyUnderTheSameSaltKeepsOnlyAGuard() = kotlinx.coroutines.runBlocking {
        val local = edit()
        storage.write(vault, local)
        val peerPassword = "other password".toByteArray()
        val peer = changePassword(edit(local), password, peerPassword)
        val merged = mergeUnderAnotherPassword(vault, local, peer, peerPassword)
        val replacement = edit(edit(edit(edit(local))))
        val replacementStamp = BucketStamp.of(replacement)
        val mergedStamp = BucketStamp.of(merged)
        assertEquals(mergedStamp.salt, replacementStamp.salt)
        assertTrue(replacementStamp.revision >= mergedStamp.revision)
        val disabled = remotes.getValue(aws)
        disabled.bytes = local
        storage.writeBucketRecord(vault, aws.name, BucketRecord(BucketStamp.of(local).digest, BucketStatus.Pending, "behind"))
        val peerBucket = remotes.getValue(b2)
        peerBucket.bytes = peer
        remotes.getValue(r2).bytes = replacement
        val group = session()
        val decision = group.inspect(merged, mergedStamp.revision, false) { true }
        assertTrue(BucketStamp.of(peer).digest in decision.inputs)
        val chosen = decision.offered.single { it.stamp == replacementStamp }
        storage.adoptRanked(vault, merged, replacement)
        group.opened(chosen, decision, false, false)
        assertArrayEquals(merged, storage.displacedForMerge(vault, mergedStamp.digest))
        val guard = checkNotNull(storage.mergeEvidence(vault, replacementStamp).evidence)
        assertTrue(guard.guard)
        assertTrue(guard.inputs.isEmpty())
        assertEquals(BucketStatus.Conflict, group.rows.first { it.profile == b2 }.status)
        assertEquals("new", storage.bucketRecords(vault).getValue(b2.name).verified)
        group.publishAll(replacement) { true }
        assertArrayEquals(peer, peerBucket.bytes)
        assertEquals(0, peerBucket.writes)
        group.update(settings.copy(selections = mapOf(vault to setOf(b2.name, r2.name, aws.name))))
        group.enable(aws, replacement) { true }
        assertEquals(BucketStatus.Conflict, group.rows.first { it.profile == aws }.status)
        assertArrayEquals(local, disabled.bytes)
        assertEquals(0, disabled.writes)
    }

    @Test fun damagedEvidenceHoldsUnjustifiedPredecessorsThroughSaveRekeyAndRecovery() = kotlinx.coroutines.runBlocking {
        val local = edit()
        val other = changePassword(edit(local), password, "other password".toByteArray())
        val otherStamp = BucketStamp.of(other)
        val stamp = BucketStamp.of(local)
        val metadata = java.io.File(storage.file(vault).path + ".merge")
        storage.write(vault, local)
        metadata.writeText("broken")
        storage.writeBucketRecord(vault, b2.name, BucketRecord(otherStamp.digest, BucketStatus.Synced, "",
            rekeySalt = stamp.salt, predecessor = otherStamp.digest, predecessorSalt = otherStamp.salt))
        val bucket = remotes.getValue(b2)
        bucket.bytes = other
        remotes.getValue(r2).bytes = local
        val group = session()
        val decision = group.inspect(local, stamp.revision, false) { true }
        assertEquals(listOf(stamp), decision.choices.map(BucketChoice::stamp))
        group.opened(decision.choices.first(), decision, false, false)
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(vault, local))
        assertNull(storage.reconcileMerge(vault, local))
        val next = changePassword(local, password, "new password".toByteArray())
        assertTrue(storage.stageMergeRekey(vault, local, next))
        storage.write(vault, next)
        storage.reconcileMerge(vault, next)
        val evidence = checkNotNull(storage.mergeEvidence(vault, BucketStamp.of(next)).evidence)
        assertTrue(evidence.guard)
        assertNull(evidence.predecessors[b2.name])
        assertThrows(org.json.JSONException::class.java) { org.json.JSONArray(metadata.readText()) }
        group.publishAll(next) { true }
        assertArrayEquals(other, bucket.bytes)
        assertEquals(0, bucket.writes)

        bucket.bytes = null
        group.publishAll(next) { true }
        assertEquals(BucketStatus.Missing, group.rows.first { it.profile == b2 }.status)
        group.recover(b2, next) { true }
        assertArrayEquals(next, bucket.bytes)
        assertNull(storage.mergeEvidence(vault, BucketStamp.of(next)).evidence)
    }

    @Test fun retirementReadsEveryEnabledBucketAgainAndSkipsOffBuckets() {
        val bytes = edit()
        val stamp = BucketStamp.of(bytes)
        storage.write(vault, bytes)
        java.io.File(storage.file(vault).path + ".merge").writeText("broken")
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(vault, bytes))
        storage.writeBucketRecord(vault, b2.name, BucketRecord(stamp.digest, BucketStatus.Synced, ""))
        val first = remotes.getValue(b2)
        val second = remotes.getValue(r2)
        first.bytes = bytes
        second.bytes = bytes
        val group = session(settings.copy(selections = mapOf(vault to emptySet())))
        group.settleMerge(bytes) { true }
        assertEquals(0, first.reads)
        group.update(settings.copy(selections = mapOf(vault to setOf(r2.name))))
        group.settleMerge(bytes) { true }
        assertEquals(0, first.reads)
        assertEquals(0, second.reads)
        group.update(settings)
        second.online = false
        group.settleMerge(bytes) { true }
        assertNotNull(storage.mergeEvidence(vault, stamp).evidence)
        second.online = true
        second.bytes = edit(bytes)
        group.settleMerge(bytes) { true }
        assertNotNull(storage.mergeEvidence(vault, stamp).evidence)
        first.bytes = edit(bytes)
        second.bytes = bytes
        group.settleMerge(bytes) { true }
        assertNotNull(storage.mergeEvidence(vault, stamp).evidence)
        first.bytes = bytes
        val stale = BucketStamp.of(edit(bytes))
        storage.writeBucketRecord(vault, b2.name, BucketRecord(stale.digest, BucketStatus.Synced, "",
            rekeySalt = stamp.salt, predecessor = stale.digest, predecessorSalt = stale.salt))
        group.settleMerge(bytes) { true }
        assertNull(storage.mergeEvidence(vault, stamp).evidence)
        assertEquals(stamp.digest, storage.bucketRecords(vault).getValue(b2.name).verified)
        assertNull(storage.bucketRecords(vault).getValue(b2.name).predecessor)
    }

    @Test fun damagedEvidenceWithoutAReadableLocalFileRequiresAnExplicitCopy() = kotlinx.coroutines.runBlocking {
        val first = edit()
        val second = edit(first)
        remotes.getValue(b2).bytes = first
        remotes.getValue(r2).bytes = second
        val metadata = java.io.File(storage.file(vault).path + ".merge")
        metadata.writeText("broken")
        val group = session()
        val decision = group.inspect(null, 0uL, false) { true }
        assertTrue(decision.fork)
        assertTrue(decision.choices.isEmpty())
        assertTrue(decision.mergeCandidates.isEmpty())
        assertEquals(setOf(BucketStamp.of(first), BucketStamp.of(second)), decision.offered.map(BucketChoice::stamp).toSet())
        assertNull(storage.read(vault))
        storage.adopt(vault, null, first)
        assertTrue(checkNotNull(storage.mergeEvidence(vault, BucketStamp.of(first)).evidence).guard)
    }

    @Test fun recordingMergedPeersAndLaterFailuresPreserveRemappedPredecessors() = kotlinx.coroutines.runBlocking {
        val local = edit()
        storage.write(vault, local)
        val peerPassword = "other password".toByteArray()
        val peer = changePassword(edit(local), password, peerPassword)
        val original = BucketStamp.of(local)
        val predecessor = BucketStamp.of(edit(local))
        storage.writeBucketRecord(vault, r2.name, BucketRecord(predecessor.digest, BucketStatus.Pending, "behind",
            rekeySalt = original.salt, predecessor = predecessor.digest, predecessorSalt = predecessor.salt))
        val peerBucket = remotes.getValue(r2)
        peerBucket.bytes = peer
        val group = session()
        group.inspect(local, original.revision, false) { true }
        val merged = mergeUnderAnotherPassword(vault, local, peer, peerPassword, true, group::recordProtectionMerge)
        val stamp = BucketStamp.of(merged)
        fun checkRemap() {
            val record = storage.bucketRecords(vault).getValue(r2.name)
            assertEquals(stamp.salt, record.rekeySalt)
            assertEquals(predecessor.digest, record.predecessor)
            assertEquals(predecessor.salt, record.predecessorSalt)
        }
        assertEquals(BucketStamp.of(peer).digest, storage.bucketRecords(vault).getValue(r2.name).verified)
        checkRemap()
        group.refreshAfterProtectionMerge(merged)
        peerBucket.online = false
        group.probeSave(merged) { true }
        checkRemap()
    }

    @Test fun singleBucketActionsSettleTheLastMergeRecord() = kotlinx.coroutines.runBlocking {
        for (action in listOf("enable", "recover", "replace")) {
            val name = "$vault-$action"
            val local = edit()
            storage.write(name, local)
            val peerPassword = "other password".toByteArray()
            val peer = rekeyFixturePassword(name, edit(local), password, peerPassword, pepper)
            val merged = mergeUnderAnotherPassword(name, local, peer, peerPassword)
            val status = when (action) {
                "recover" -> BucketStatus.Missing
                "replace" -> BucketStatus.Conflict
                else -> BucketStatus.Pending
            }
            val original = BucketStamp.of(local)
            val stamp = BucketStamp.of(merged)
            storage.writeBucketRecord(name, r2.name, BucketRecord(original.digest, status, ""))
            val bucket = MemoryBucket().also { it.bytes = when (action) {
                "enable" -> merged
                "replace" -> local
                else -> null
            } }
            val group = BucketSync(name, settings.copy(selections = mapOf(name to setOf(r2.name))), storage) { bucket }
            assertNotNull(storage.mergeEvidence(name, stamp).evidence)
            when (action) {
                "enable" -> group.enable(r2, merged) { true }
                "recover" -> group.recover(r2, merged) { true }
                else -> {
                    group.inspect(merged, stamp.revision, false) { true }
                    group.replace(r2, merged, original.digest) { true }
                }
            }
            assertArrayEquals(action, merged, bucket.bytes)
            assertEquals(action, BucketStatus.Synced, group.rows.single { it.enabled }.status)
            assertNull(action, storage.mergeEvidence(name, stamp).evidence)
            assertEquals(action, if (action == "enable") 0 else 1, bucket.writes)
        }
    }

    @Test fun saveKeepsTheFirstGenerationAndUploadsWithTheProbedPreconditions() = kotlinx.coroutines.runBlocking {
        val group = session()
        val base = edit()
        group.enable(r2, base) { true }
        group.enable(b2, base) { true }
        val other = edit(base)
        val backblaze = remotes.getValue(b2)
        val conditional = remotes.getValue(r2)
        conditional.bytes = other
        val handle = Core.open(vault, password, pepper, base, null, 4096)
        try {
            val local = storage.save(vault, handle, 1uL)
            val probed = group.probeSave(local) { true }
            assertEquals(listOf(r2), group.mergeChoices(probed).map { it.profile })
            val merged = storage.mergeAndCommit(vault, handle, listOf(other), 0, MergeBase.Save(local, 2uL),
                admit = {}, recordPeers = group::recordMerged)
            val bytes = checkNotNull(merged.bytes)
            assertArrayEquals(local, java.io.File(storage.file(vault).path + ".1").readBytes())
            assertEquals(3uL, storage.revisionFloor(vault))
            assertEquals(BucketStamp.of(other).digest, storage.bucketRecords(vault).getValue(r2.name).verified)
            // Backblaze changes while the other target is being considered.
            val competing = edit(other)
            backblaze.bytes = competing
            group.publishProbed(bytes, probed) { true }
            assertArrayEquals(competing, backblaze.bytes)
            assertEquals(BucketStatus.Conflict, group.rows.first { it.profile == b2 }.status)
            assertArrayEquals(bytes, conditional.bytes)
            assertEquals(BucketStatus.Synced, group.rows.first { it.profile == r2 }.status)
        } finally { Core.close(handle) }
    }

    @Test fun ordinaryBackblazeSaveRechecksAfterWaitingForAnotherBucket() = kotlinx.coroutines.runBlocking {
        val group = session()
        val base = edit()
        val next = edit(base)
        group.enable(b2, base) { true }
        group.enable(r2, base) { true }
        val b2Remote = remotes.getValue(b2)
        val competing = edit(base)
        val b2Fetched = java.util.concurrent.CountDownLatch(1)
        b2Remote.beforeFetch = { b2Fetched.countDown() }
        remotes.getValue(r2).beforeFetch = {
            check(b2Fetched.await(5, java.util.concurrent.TimeUnit.SECONDS))
        }
        val probed = group.probeSave(next) { true }
        assertTrue(group.mergeChoices(probed).isEmpty())
        b2Remote.bytes = competing
        group.publishProbed(next, probed) { true }
        assertArrayEquals(competing, b2Remote.bytes)
        assertEquals(1, b2Remote.writes)
        assertArrayEquals(next, remotes.getValue(r2).bytes)
    }

    @Test fun reopeningDoesNotOfferAnUnopenedMergeInputForReplacement() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val remote = edit(base)
        val local = edit(edit(base))
        val group = session()
        group.enable(r2, base) { true }
        remotes.getValue(r2).bytes = remote
        group.probeSave(local) { true }
        group.holdMerge(BucketStamp.of(remote).digest, false, "This copy could not be opened.")
        val reopened = session()
        val decision = reopened.inspect(local, BucketStamp.of(local).revision, false) { true }
        reopened.opened(decision.choices.first(), decision, false, false)
        assertFalse(reopened.canReviewMerge(r2))
        assertFalse(reopened.canReplace(r2, BucketStamp.of(local)))
    }

    @Test fun aNewBucketCopyDoesNotInheritAnOlderMergeHold() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val local = edit(base)
        val group = session()
        group.enable(r2, base) { true }
        val inaccessible = edit(base)
        val bucket = remotes.getValue(r2)
        bucket.bytes = inaccessible
        group.probeSave(local) { true }
        group.holdMerge(BucketStamp.of(inaccessible).digest, false, "This copy could not be opened.")
        assertFalse(group.canReviewMerge(r2))
        assertNotNull(storage.bucketRecords(vault).getValue(r2.name).mergeHold)

        val replacement = edit(edit(base))
        bucket.bytes = replacement
        group.publishAll(local) { true }
        assertEquals(BucketStatus.Conflict, group.rows.single { it.profile == r2 }.status)
        assertTrue(group.canReviewMerge(r2))
        assertTrue(group.canReplace(r2, BucketStamp.of(local)))
        assertNull(storage.bucketRecords(vault).getValue(r2.name).mergeHold)
        assertArrayEquals(replacement, bucket.bytes)
    }

    @Test fun resolvedForkLeavesAnUninvolvedBehindBucketEligibleForTheNextSave() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val local = edit(base)
        val peer = edit(edit(base))
        val group = session()
        group.enable(b2, base) { true }
        group.enable(r2, base) { true }
        remotes.getValue(b2).bytes = peer
        val decision = group.inspect(local, BucketStamp.of(local).revision, false) { true }
        val phone = decision.mergeCandidates.single { it.profile == null }
        assertTrue(decision.settled(phone.stamp)[1].startsWith("behind:"))
        group.opened(phone, decision.copy(fork = true), false, false,
            setOf(BucketStamp.of(peer).digest), resolvedFork = true)
        assertEquals(BucketStatus.Pending, group.rows.single { it.profile == r2 }.status)
        val saved = edit(local)
        group.publishAll(saved, pendingOnly = true) { true }
        assertArrayEquals(saved, remotes.getValue(r2).bytes)
        assertArrayEquals(peer, remotes.getValue(b2).bytes)
    }

    @Test fun aBucketChangedSinceTheProbeIsRefusedBeforeUnlockCanMerge() = kotlinx.coroutines.runBlocking {
        val base = edit()
        val local = edit(base)
        val group = session()
        group.enable(r2, base) { true }
        remotes.getValue(r2).bytes = edit(edit(base))
        val decision = group.inspect(local, BucketStamp.of(local).revision, false) { true }
        val choice = decision.mergeCandidates.single { it.profile == r2.name }
        remotes.getValue(r2).bytes = edit(edit(base))
        val failure = assertThrows(IllegalStateException::class.java) { group.candidate(choice, local) }
        assertTrue(failure.message.orEmpty().contains("vault changed while opening"))
    }

    @Test fun switchOffBeforeMergeDropsTheProbedCopy() = kotlinx.coroutines.runBlocking {
        val group = session()
        val base = edit()
        group.enable(r2, base) { true }
        remotes.getValue(r2).bytes = edit(base)
        val probed = group.probeSave(edit(base)) { true }
        assertEquals(listOf(r2), group.mergeChoices(probed).map { it.profile })
        group.update(settings.copy(selections = mapOf(vault to setOf(b2.name))))
        assertTrue(group.mergeChoices(probed).isEmpty())
    }

    @Test fun canceledCommitWritesNothingAndDoesNotSwapTheHandle() {
        val base = edit()
        val local = edit(base)
        val peer = edit(base)
        storage.write(vault, local)
        val handle = Core.open(vault, password, pepper, local, null, 4096)
        try {
            val canceled = IllegalStateException("locked before admission")
            val result = runCatching {
                storage.mergeAndCommit(vault, handle, listOf(peer), 0, MergeBase.Save(local, 2uL),
                    admit = { throw canceled })
            }
            assertSame(canceled, result.exceptionOrNull())
            assertArrayEquals(local, storage.read(vault))
            assertEquals(2L, Core.revision(handle))
            val merged = storage.mergeAndCommit(vault, handle, listOf(peer), 0, MergeBase.Save(local, 2uL),
                admit = {}, recordPeers = { listOf("could not update a bucket record") })
            assertArrayEquals(merged.bytes, storage.read(vault))
            assertEquals(listOf("could not update a bucket record"), merged.problems)
            assertEquals(3L, Core.revision(handle))
        } finally { Core.close(handle) }
    }

    @Test fun mergeInstallsWhenLocalFileIsAbsentOrPreservesDamagedBytes() {
        val base = edit()
        val first = edit(base)
        val second = edit(base)
        for (damaged in listOf(false, true)) {
            val name = "$vault-$damaged"
            val invalid = ByteArray(32) { 42 }
            if (damaged) storage.write(name, invalid)
            val observed = storage.observed(name)
            val handle = Core.open(name, password, pepper, first, null, 4096)
            try {
                val merged = storage.mergeAndCommit(name, handle, listOf(second), 0, MergeBase.Unlock(observed), admit = {})
                assertArrayEquals(merged.bytes, storage.read(name))
                assertFalse(java.io.File(storage.file(name).path + ".1").exists())
                val savedDamage = java.io.File(storage.file(name).path + ".damaged")
                if (damaged) assertArrayEquals(invalid, savedDamage.readBytes())
                else assertFalse(savedDamage.exists())
            } finally { Core.close(handle) }
        }
    }

    @Test fun displacedMergePinsTheInputAndRemovesItOnlyAfterInstalling() {
        val base = edit()
        val local = edit(base)
        val peer = edit(base)
        val digest = BucketStamp.of(peer).digest
        storage.write(vault, local)
        val displaced = java.io.File(storage.file(vault).path + ".displaced")
        displaced.writeBytes(edit(base))
        val handle = Core.open(vault, password, pepper, local, null, 4096)
        try {
            val committed = MergeBase.Save(local, 2uL)
            assertThrows(IllegalStateException::class.java) {
                storage.mergeAndCommit(vault, handle, listOf(peer), 0, committed, digest, admit = {})
            }
            assertArrayEquals(local, storage.read(vault))
            displaced.writeBytes(peer)
            val merged = storage.mergeAndCommit(vault, handle, listOf(peer), 0, committed, digest, admit = {})
            assertArrayEquals(merged.bytes, storage.read(vault))
            assertFalse(displaced.exists())
        } finally { Core.close(handle) }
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
        assertEquals(3, home.reads)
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

internal fun prepareFixturePassword(handle: Long, file: ByteArray, old: ByteArray, replacement: ByteArray, pepper: ByteArray): Long {
    val noKey = object : SecurityKeyIo {
        override fun begin() = error("Password-only vault asked for a key")
        override fun read() = error("Unexpected key read")
        override fun write(packet: ByteArray) = error("Unexpected key write")
        override fun apdu(request: ByteArray) = error("Unexpected key command")
        override fun pin() = error("Unexpected key PIN")
    }
    return Core.preparePassword(handle, file, old, pepper, replacement, noKey)
}

internal fun rekeyFixturePassword(name: String, file: ByteArray, old: ByteArray, replacement: ByteArray, pepper: ByteArray): ByteArray {
    val h = Core.open(name, old, pepper, file, null, 4096)
    try {
        val next = prepareFixturePassword(h, file, old, replacement, pepper)
        try { return Core.save(next) } finally { Core.close(next) }
    } finally { Core.close(h) }
}
