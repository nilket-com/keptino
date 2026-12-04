package com.keptino.app

import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

/** The native stamp contains the digest of the full ciphertext, salt, revision and modification time. */
internal data class BucketStamp(val wire: String) {
    private val fields = wire.split(':')
    val digest get() = fields[0]
    val salt get() = fields[1]
    val recordedRevision get() = fields[2].toULongOrNull()
    val revision get() = recordedRevision ?: 0uL
    val modified get() = fields[3]
    val displayTime get() = runCatching { java.time.Instant.ofEpochSecond(modified.toLong()).toString() }.getOrDefault("unknown time")
    init { require(fields.size == 4 && digest.length == 64 && salt.length == 64) }
    companion object {
        fun of(bytes: ByteArray) = BucketStamp(Core.syncStamp(bytes))
    }
}

internal enum class BucketStatus(val label: String) {
    New("Not yet synced"), Synced("Synced"), Pending("Pending"), Conflict("Conflict"), Missing("No copy of this vault now.")
}

internal data class BucketMergeHold(val digest: String, val authenticated: Boolean)

internal data class BucketRecord(val verified: String, val status: BucketStatus, val detail: String,
                                 val etag: String? = null, val rekeySalt: String? = null, val predecessor: String? = null,
                                 val predecessorSalt: String? = null, val mergeHold: BucketMergeHold? = null) {
    fun json() = JSONObject().put("verified", verified).put("status", status.name).put("detail", detail)
        .put("etag", etag).put("rekeySalt", rekeySalt).put("predecessor", predecessor).put("predecessorSalt", predecessorSalt)
        .put("mergeDigest", mergeHold?.digest).put("mergeAuthenticated", mergeHold?.authenticated)
    companion object {
        fun from(json: JSONObject) = BucketRecord(json.getString("verified"), BucketStatus.valueOf(json.getString("status")),
            json.getString("detail"), json.optional("etag"), json.optional("rekeySalt"), json.optional("predecessor"), json.optional("predecessorSalt"),
            json.optional("mergeDigest")?.let { BucketMergeHold(it, json.optBoolean("mergeAuthenticated")) })
        private fun JSONObject.optional(key: String) = if (isNull(key)) null else getString(key)
    }
}

internal data class BucketRow(val profile: BucketProfile, val enabled: Boolean, val status: BucketStatus, val detail: String,
                             val stamp: BucketStamp? = null, val protection: String? = null) {
    val message get() = when {
        detail.isEmpty() -> status.label
        status == BucketStatus.Missing -> "${status.label} $detail"
        else -> "${status.label} · $detail"
    }
}
internal data class BucketChoice(val profile: String?, val stamp: BucketStamp, val displayName: String) {
    constructor(profile: BucketProfile?, stamp: BucketStamp) : this(profile?.name, stamp, profile?.displayName ?: "local copy")
}
internal data class BucketDecision(val fork: Boolean, val choices: List<BucketChoice>, val offered: List<BucketChoice>,
    val newest: Boolean, val mergeCandidates: List<BucketChoice>, val local: BucketStamp?, val hasMergeEvidence: Boolean, val inputs: Set<String>,
    val guarded: Map<String, String>, val settled: (BucketStamp) -> List<String>)
internal data class BucketObservation(val stamp: BucketStamp?, val reachable: Boolean, val etag: String?, val protection: String? = null) {
    val wire get() = if (reachable) stamp?.wire ?: "-" else "?"
}

internal data class BucketSaveCopy(
    val profile: BucketProfile, val remote: VaultRemote, val objectBeforeSave: RemoteObject,
    val observed: BucketObservation, val needsMerge: Boolean
)

/** All I/O runs on the caller's IO dispatcher. The shared Rust policy selects candidates and authorizes writes. */
internal class BucketSync(val name: String, settings: Settings, private val storage: VaultStorage,
                          private val connect: (BucketProfile) -> VaultRemote = { S3Remote(it) }) {
    private var settings = settings.copy(pepper = byteArrayOf())
    private val records = ConcurrentHashMap(storage.bucketRecords(name))
    private val unwritten = ConcurrentHashMap.newKeySet<String>()
    fun current() = settings.settingsVersion == VaultStorage.settingsVersion
    private val enabled get() = settings.enabled(name)
    val targets get() = settings.profiles.filter { it.name in enabled }
    val rows get() = settings.profiles.map { p ->
        val found = observed[p.name]
        BucketRow(p, p.name in enabled, records[p.name]?.status ?: BucketStatus.New, records[p.name]?.detail.orEmpty(), found?.stamp, found?.protection)
    }
    val observed = ConcurrentHashMap<String, BucketObservation>()
    private val paused = ConcurrentHashMap.newKeySet<String>().apply {
        addAll(records.filterValues { it.status == BucketStatus.Conflict || it.status == BucketStatus.Missing }.keys)
    }
    var uploadsPaused = false
        private set
    fun update(settings: Settings) { this.settings = settings.copy(pepper = byteArrayOf()) }

    private fun verified(profile: BucketProfile) = records[profile.name]?.verified ?:
        if (name !in settings.selections && profile.name == settings.defaultProfile) "legacy" else "new"

    private fun currentMergeHold(profile: BucketProfile): BucketMergeHold? =
        records[profile.name]?.mergeHold?.takeIf { hold ->
            val latest = observed[profile.name]
            latest?.reachable != true || latest.stamp?.digest == hold.digest
        }

    private fun record(profile: BucketProfile, status: BucketStatus, detail: String, digest: String = verified(profile),
                       etag: String? = records[profile.name]?.etag, persist: Boolean = true,
                       mergeHold: BucketMergeHold? = currentMergeHold(profile)) {
        val old = records[profile.name]
        val next = if (status == BucketStatus.Synced) BucketRecord(digest, status, detail, etag)
            else BucketRecord(digest, status, detail, etag, old?.rekeySalt, old?.predecessor, old?.predecessorSalt, mergeHold)
        if (!current() || next == old && (!persist || profile.name !in unwritten)) return
        if (persist) {
            storage.writeBucketRecord(name, profile.name, next)
            unwritten.remove(profile.name)
        } else unwritten.add(profile.name)
        records[profile.name] = next
    }

    private fun observe(profile: BucketProfile, remote: RemoteObject, persist: Boolean = true): BucketObservation {
        val stamp = try { remote.bytes?.let(BucketStamp::of) } catch (_: Exception) {
            paused.add(profile.name)
            record(profile, BucketStatus.Conflict, "unreadable vault in bucket", persist = persist)
            return BucketObservation(null, false, remote.etag)
        }
        val protection = remote.bytes?.let { runCatching { Core.protection(it) }.getOrNull() }
        return BucketObservation(stamp, true, remote.etag, protection)
    }

    private fun unavailable(profile: BucketProfile, error: Exception, persist: Boolean = true) {
        if (records[profile.name]?.status == BucketStatus.Missing) return
        val status = if (profile.name in paused) BucketStatus.Conflict else BucketStatus.Pending
        record(profile, status, error.message ?: "Bucket unavailable", persist = persist)
    }

    private fun fetch(profile: BucketProfile, persist: Boolean = true): BucketObservation {
        check(current() && profile.name in enabled) { "Storage setup changed. Reopen the vault." }
        val found = try {
            observe(profile, connect(profile).fetch(name), persist)
        } catch (e: Exception) {
            unavailable(profile, e, persist)
            BucketObservation(null, false, null)
        }
        observed[profile.name] = found
        return found
    }

    private inner class MergePolicy(val local: BucketStamp?, val protection: String?, read: MergeEvidenceRead) {
        private val evidence = read.evidence
        val damaged = read.damaged
        val hasEvidence get() = damaged || evidence != null
        val guard get() = damaged || evidence?.guard == true
        val inputs get() = evidence?.inputs.orEmpty()

        fun predecessor(profile: BucketProfile, found: BucketStamp?): String? {
            if (found == null || damaged) return null
            val remapped = evidence?.predecessors?.get(profile.name)
            if (remapped?.matches(found) == true) return found.digest
            if (evidence?.guard == true) return null
            return this@BucketSync.predecessor(profile, local, found)
        }

        fun exact(profile: BucketProfile, found: BucketStamp?): Boolean = found != null &&
            (found.digest in inputs || hasEvidence && predecessor(profile, found) != null)

        fun hold(profile: BucketProfile, found: BucketObservation): String? {
            val other = found.stamp ?: return null
            if (other == local || protection != null && found.protection == protection) return null
            if (damaged) return DAMAGED_MERGE_EVIDENCE
            if (evidence?.guard != true && other.salt !in evidence?.guardedSalts.orEmpty() || exact(profile, other)) return null
            return if (other.salt == local?.salt) "different vault protection" else "different vault"
        }
    }

    private fun mergePolicy(bytes: ByteArray?, stamp: BucketStamp? = bytes?.let { runCatching { BucketStamp.of(it) }.getOrNull() }): MergePolicy =
        MergePolicy(stamp, bytes?.let { runCatching { Core.protection(it) }.getOrNull() }, storage.mergeEvidence(name, stamp))

    private fun heldLine(profile: BucketProfile, digest: String, guard: Boolean = false): String =
        verified(profile).let { if (it == "legacy" || !guard && it == digest) "new" else it }

    suspend fun inspect(local: ByteArray?, floor: ULong, offline: Boolean, active: () -> Boolean): BucketDecision {
        val policy = mergePolicy(local)
        val localStamp = policy.local
        val profiles = targets
        val found = coroutineScope {
            val io = Dispatchers.IO.limitedParallelism(2)
            profiles.map { profile -> async(io) {
                check(active()) { "Unlock canceled" }
                if (offline) BucketObservation(null, false, null) else fetch(profile, persist = false)
            } }.awaitAll()
        }
        if (localStamp == null && policy.damaged) {
            val offered = profiles.mapIndexedNotNull { index, profile ->
                found[index].stamp?.takeIf { it.revision >= floor }?.let { BucketChoice(profile, it) }
            }.distinctBy { it.stamp.digest }
            val guarded = profiles.mapIndexedNotNull { index, profile ->
                found[index].stamp?.let { profile.name to DAMAGED_MERGE_EVIDENCE }
            }.toMap()
            return BucketDecision(offered.isNotEmpty(), emptyList(), offered, false, emptyList(),
                null, true, emptySet(), guarded) { profiles.map { "pending:" } }
        }
        val lines = profiles.map(::verified).toTypedArray()
        val guarded = profiles.mapIndexedNotNull { index, profile -> policy.hold(profile, found[index])?.let { profile.name to it } }.toMap()
        val observations = found.mapIndexed { index, observation -> if (profiles[index].name in guarded) "?" else observation.wire }.toTypedArray()
        val previousDigest = if (policy.hasEvidence) null else profiles.firstNotNullOfOrNull { policy.predecessor(it, observed[it.name]?.stamp) }
        val inputs = policy.inputs + profiles.mapIndexedNotNull { index, profile ->
            found[index].stamp?.takeIf { policy.exact(profile, it) }?.digest
        }
        fun decide(opened: String?) = Core.syncDecide(localStamp?.wire, floor.toString(), lines, observations, previousDigest, opened, inputs.toTypedArray())
        val answer = decide(null)
        require(answer[0] != "rollback") { "Revision $floor was already opened here. To recover an older copy, import it under a fresh name." }
        val choices = answer[1].split(',').filter(String::isNotEmpty).map { token ->
            val index = token.toInt()
            if (index < 0) BucketChoice(null, checkNotNull(localStamp))
            else BucketChoice(profiles[index], checkNotNull(found[index].stamp))
        }
        fun states(answer: Array<String>) = answer.drop(2).mapIndexed { index, state ->
            val other = found[index].stamp
            if (profiles[index].name in guarded && other != null) "conflict:${heldLine(profiles[index], other.digest, policy.guard)}"
            else if (localStamp != null && other != null && localStamp.salt != other.salt &&
                !policy.exact(profiles[index], other) && policy.predecessor(profiles[index], other) == null) "other:" else state
        }
        val initial = states(answer)
        val newest = answer[0] == "newest"
        val conflicts = profiles.mapIndexedNotNull { index, profile ->
            if (profile.name in guarded) return@mapIndexedNotNull null
            val stamp = found[index].stamp ?: return@mapIndexedNotNull null
            if (initial[index].substringBefore(':') in listOf("conflict", "other") && stamp.revision >= floor && stamp != localStamp)
                BucketChoice(profile, stamp) else null
        }
        val localSide = if (conflicts.isNotEmpty() && localStamp != null && localStamp.revision >= floor)
            listOf(BucketChoice(null, localStamp)) else emptyList()
        val offered = (choices + localSide + conflicts).distinctBy { it.stamp.digest }
        val referenceSalt = localStamp?.salt ?: choices.firstOrNull()?.stamp?.salt
        val unverified = profiles.indices.filter { lines[it] == "new" }.map { profiles[it].name }.toSet()
        val needsChoice = conflicts.any { choices.isEmpty() || it.profile !in unverified }
        val fork = answer[0] == "fork" || (!newest && needsChoice) ||
            referenceSalt != null && conflicts.any { it.stamp.salt != referenceSalt } ||
            local != null && localStamp == null && offered.isNotEmpty()
        val candidates = (if (fork) offered else if (newest) choices else emptyList()).distinctBy { it.stamp.digest }
        val protection = candidates.map { candidate ->
            if (candidate.profile == null) local?.let { runCatching { Core.protection(it) }.getOrNull() }
            else observed[candidate.profile]?.protection
        }
        val mergeCandidates = candidates.takeIf {
            it.size > 1 && protection.firstOrNull() != null && protection.all { value -> value == protection.first() }
        }.orEmpty()
        return BucketDecision(fork, choices, offered, newest, mergeCandidates, localStamp, policy.hasEvidence, inputs, guarded) {
            opened -> if (newest) states(decide(opened.wire)) else initial
        }
    }

    fun candidate(choice: BucketChoice, local: ByteArray?, changed: String = "The vault changed while opening. Unlock again."): ByteArray {
        check(current()) { "Storage setup changed. Reopen the vault." }
        val bytes = if (choice.profile == null) local else connect(targets.first { it.name == choice.profile }).fetch(name).bytes
        check(bytes != null && runCatching { BucketStamp.of(bytes) == choice.stamp }.getOrDefault(false)) { changed }
        return bytes
    }

    fun recheckAliases(candidates: List<BucketChoice>, active: () -> Boolean) {
        val byDigest = candidates.associateBy { it.stamp.digest }
        for (profile in targets) {
            val stamp = observed[profile.name]?.stamp ?: continue
            val input = byDigest[stamp.digest] ?: continue
            if (input.profile == profile.name) continue
            check(active()) { "Unlock canceled" }
            candidate(BucketChoice(profile, stamp), null)
        }
    }

    fun opened(choice: BucketChoice, decision: BucketDecision, fallback: Boolean, offline: Boolean,
               skipDigests: Set<String> = emptySet(), resolvedFork: Boolean = false) {
        val states = decision.settled(choice.stamp)
        val keepsLocalEvidence = choice.stamp == decision.local
        val detached = if (!keepsLocalEvidence && decision.hasMergeEvidence) storage.bucketRecords(name).filterValues {
            it.status == BucketStatus.Conflict && it.verified == "new"
        } else emptyMap()
        detached.forEach { (profile, record) ->
            records[profile] = record
            paused.add(profile)
            unwritten.remove(profile)
        }
        uploadsPaused = fallback
        targets.forEachIndexed { index, profile ->
            val found = observed[profile.name]
            if (found?.stamp?.digest in skipDigests) return@forEachIndexed
            val state = states[index].substringBefore(':')
            val line = states[index].substringAfter(':')
            val accepted = line.ifEmpty { verified(profile) }
            when {
                offline -> if (profile.name !in paused) record(profile, BucketStatus.Pending, "opened locally") else Unit
                found?.reachable != true -> records[profile.name]?.let {
                    record(profile, it.status, it.detail, persist = !fallback)
                }
                found.stamp == choice.stamp -> {
                    paused.remove(profile.name)
                    record(profile, BucketStatus.Synced, "revision ${choice.stamp.revision}", if (fallback) verified(profile) else choice.stamp.digest, found.etag, persist = !fallback)
                }
                state == "missing" -> missing(profile, choice.stamp, persist = !fallback)
                !keepsLocalEvidence && found.stamp != null &&
                    (found.stamp.digest in decision.inputs || profile.name in decision.guarded || profile.name in detached) -> {
                    paused.add(profile.name)
                    val held = heldLine(profile, found.stamp.digest)
                    record(profile, BucketStatus.Conflict, "choose a copy", held,
                        persist = !fallback || held == "new")
                }
                profile.name in decision.guarded -> {
                    paused.add(profile.name)
                    record(profile, BucketStatus.Conflict, decision.guarded.getValue(profile.name), accepted, persist = !fallback)
                }
                found.stamp?.digest in decision.inputs -> {
                    paused.remove(profile.name)
                    record(profile, BucketStatus.Pending, "behind", if (fallback) verified(profile) else accepted,
                        found.etag, persist = !fallback, mergeHold = null)
                }
                state == "behind" && resolvedFork && currentMergeHold(profile) == null -> {
                    paused.remove(profile.name)
                    record(profile, BucketStatus.Pending, "behind", accepted, found.etag)
                }
                state in listOf("conflict", "other") || decision.fork && !resolvedFork ||
                    profile.name in paused && found.stamp != null -> {
                    paused.add(profile.name)
                    record(profile, BucketStatus.Conflict, if (state == "other") "different vault" else "choose a copy",
                        accepted, persist = !fallback || line == "new")
                }
                state == "behind" -> {
                    record(profile, BucketStatus.Pending, "behind", if (fallback) verified(profile) else accepted, found.etag, persist = !fallback)
                }
            }
        }
    }

    fun initializeLegacy(profile: BucketProfile, value: ByteArray?, selected: ByteArray?, trusted: Boolean) {
        if (trusted && verified(profile) == "legacy") {
            val stamp = value?.let(BucketStamp::of)
            if (stamp != null && value.contentEquals(selected)) recordVerified(profile, value)
            else record(profile, BucketStatus.Pending, "behind", stamp?.digest ?: "-")
        }
    }

    private fun predecessor(profile: BucketProfile, local: BucketStamp?, found: BucketStamp?): String? {
        val saved = records[profile.name] ?: return null
        return saved.predecessor?.takeIf {
            local != null && local.salt == saved.rekeySalt && found != null &&
                found.salt == saved.predecessorSalt && found.digest == it
        }
    }

    fun prepareRekey(original: ByteArray, successor: ByteArray) {
        val oldSalt = BucketStamp.of(original).salt
        val salt = BucketStamp.of(successor).salt
        for (profile in settings.profiles) {
            val previous = records[profile.name] ?: continue
            val digest = previous.verified.takeIf { it.length == 64 } ?: continue
            val before = if (previous.rekeySalt == oldSalt && previous.predecessor == digest)
                previous.predecessorSalt ?: oldSalt else oldSalt
            val next = previous.copy(rekeySalt = salt, predecessor = digest, predecessorSalt = before)
            storage.writeBucketRecord(name, profile.name, next)
            records[profile.name] = next
        }
    }

    fun recordVerified(profile: BucketProfile, bytes: ByteArray) {
        val stamp = BucketStamp.of(bytes)
        record(profile, BucketStatus.Synced, "revision ${stamp.revision}", stamp.digest)
    }

    fun enable(profile: BucketProfile, bytes: ByteArray, active: () -> Boolean) {
        // An explicit first enable can only seed an empty bucket or recognize matching bytes.
        if (!records.containsKey(profile.name)) record(profile, BucketStatus.New, "", "new", null)
        publish(profile, bytes, BucketStamp.of(bytes), active, deferMergeInput = true)
        settleMerge(bytes, active)
    }

    suspend fun probeSave(bytes: ByteArray, active: () -> Boolean): List<BucketSaveCopy> = coroutineScope {
        if (uploadsPaused || !active() || !current()) return@coroutineScope emptyList()
        val stamp = BucketStamp.of(bytes)
        val policy = mergePolicy(bytes, stamp)
        val io = Dispatchers.IO.limitedParallelism(2)
        targets.map { profile ->
            async(io) {
                if (!active() || !current()) return@async null
                try {
                    val remote = connect(profile)
                    val previous = remote.fetch(name)
                    if (!active() || !current()) return@async null
                    val found = observe(profile, previous)
                    observed[profile.name] = found
                    if (!found.reachable) return@async null
                    val needsMerge = found.stamp != null && found.stamp != stamp &&
                        found.stamp.digest != verified(profile) && !policy.exact(profile, found.stamp) &&
                        policy.protection != null && found.protection == policy.protection
                    BucketSaveCopy(profile, remote, previous, found, needsMerge)
                } catch (e: Exception) {
                    if (active() && current()) unavailable(profile, e)
                    null
                }
            }
        }.awaitAll().filterNotNull()
    }

    fun mergeChoices(copies: List<BucketSaveCopy>) = copies.filter { it.needsMerge && current() && it.profile in targets }

    fun recordMerged(inputs: List<MergeInput>): List<String> {
        val digests = inputs.map { it.digest }.toSet()
        return targets.mapNotNull { profile ->
            val found = observed[profile.name] ?: return@mapNotNull null
            val stamp = found.stamp?.takeIf { it.digest in digests } ?: return@mapNotNull null
            try {
                record(profile, BucketStatus.Pending, "behind", stamp.digest, found.etag, mergeHold = null)
                paused.remove(profile.name)
                null
            } catch (e: Exception) {
                val reason = "Cannot record what ${profile.displayName} holds: ${e.message.orEmpty()}"
                holdProfile(profile, true, reason, persist = false)
                reason
            }
        }
    }

    private fun reloadPredecessors() {
        storage.bucketRecords(name).forEach { (profile, saved) ->
            records.computeIfPresent(profile) { _, cached ->
                cached.copy(rekeySalt = saved.rekeySalt, predecessor = saved.predecessor, predecessorSalt = saved.predecessorSalt)
            }
        }
    }

    fun recordProtectionMerge(inputs: List<MergeInput>): List<String> {
        reloadPredecessors()
        return recordMerged(inputs)
    }

    private fun holdProfile(profile: BucketProfile, authenticated: Boolean, reason: String, persist: Boolean) {
        val stamp = observed[profile.name]?.stamp ?: return
        val hold = BucketMergeHold(stamp.digest, authenticated)
        paused.add(profile.name)
        try { record(profile, BucketStatus.Conflict, reason, persist = persist, mergeHold = hold) }
        catch (_: Exception) { record(profile, BucketStatus.Conflict, reason, persist = false, mergeHold = hold) }
    }

    fun holdMerge(digest: String, authenticated: Boolean, reason: String) {
        for (profile in targets) {
            if (observed[profile.name]?.stamp?.digest == digest) holdProfile(profile, authenticated, reason, persist = true)
        }
    }

    fun canReviewMerge(profile: BucketProfile) = currentMergeHold(profile)?.authenticated != false

    suspend fun publishProbed(bytes: ByteArray, copies: List<BucketSaveCopy>, active: () -> Boolean) = coroutineScope {
        val stamp = BucketStamp.of(bytes)
        val policy = mergePolicy(bytes, stamp)
        val io = Dispatchers.IO.limitedParallelism(2)
        for (copy in copies) {
            if (copy.profile !in targets) continue
            if (records[copy.profile.name]?.mergeHold?.let { it.digest == copy.observed.stamp?.digest } == true &&
                !policy.exact(copy.profile, copy.observed.stamp) && policy.hold(copy.profile, copy.observed) == null) continue
            launch(io) { publish(copy.profile, bytes, stamp, active, snapshot = copy, policy = policy) }
        }
    }

    suspend fun publishAll(bytes: ByteArray, pendingOnly: Boolean = false, reachableOnly: Boolean = false,
                           active: () -> Boolean) = coroutineScope {
        val stamp = BucketStamp.of(bytes)
        val policy = mergePolicy(bytes, stamp)
        // Two transfers keep an unresponsive bucket from holding up the other, with a bound on response memory.
        val io = Dispatchers.IO.limitedParallelism(2)
        for (profile in targets) {
            if (!active() || !current()) break
            if (pendingOnly && records[profile.name]?.status != BucketStatus.Pending) continue
            if (reachableOnly && observed[profile.name]?.reachable != true) continue
            launch(io) { publish(profile, bytes, stamp, active, policy = policy) }
        }
    }

    private fun publish(profile: BucketProfile, bytes: ByteArray, stamp: BucketStamp, active: () -> Boolean,
                        confirmed: String? = null, snapshot: BucketSaveCopy? = null, policy: MergePolicy = mergePolicy(bytes, stamp),
                        deferMergeInput: Boolean = false) {
        if (uploadsPaused || profile.name !in enabled || !active() || !current()) return
        try {
            val remote = snapshot?.remote ?: connect(profile)
            val previous = snapshot?.objectBeforeSave ?: remote.fetch(name)
            val found = snapshot?.observed ?: observe(profile, previous)
            if (!active() || !current()) return
            observed[profile.name] = found
            if (!found.reachable) return
            val prior = found.stamp
            if (!active() || !current()) return
            if (prior == stamp) {
                paused.remove(profile.name)
                record(profile, BucketStatus.Synced, "revision ${stamp.revision}", stamp.digest, previous.etag)
                return
            }
            val held = policy.hold(profile, found)
            if (held != null && prior != null) {
                paused.add(profile.name)
                record(profile, BucketStatus.Conflict, held, heldLine(profile, prior.digest, policy.guard))
                return
            }
            val predecessor = policy.predecessor(profile, prior)
            val exact = policy.exact(profile, prior)
            if (exact && deferMergeInput) {
                paused.remove(profile.name)
                record(profile, BucketStatus.Pending, "behind", checkNotNull(prior).digest, found.etag, mergeHold = null)
                return
            }
            if (confirmed != null && prior?.digest != confirmed) {
                record(profile, BucketStatus.Conflict, "bucket changed after confirmation")
                return
            }
            val decision = Core.syncWriteDecision(confirmed ?: verified(profile), found.wire, predecessor,
                if (confirmed == null) stamp.wire else null, if (exact) arrayOf(checkNotNull(prior).digest) else emptyArray())
            if (decision == "missing") {
                missing(profile, stamp)
                return
            }
            if (prior != null && !exact && (confirmed == null && profile.name in paused || prior.salt != stamp.salt && prior.digest != predecessor) ||
                decision !in listOf("ifAbsent", "ifMatches")) {
                paused.add(profile.name)
                record(profile, BucketStatus.Conflict, "remote copy changed",
                    if (decision == "diverged:new") "new" else verified(profile))
                return
            }
            if (!active() || !current()) return
            if (storage.revisionFloor(name) > stamp.revision) {
                record(profile, BucketStatus.Pending, "another session saved a newer revision")
                return
            }
            if (!active() || !current()) return
            if (profile.provider == "backblaze") {
                val refreshed = remote.fetch(name)
                val checked = observe(profile, refreshed)
                observed[profile.name] = checked
                if (!active() || !current()) return
                if (!checked.reachable || checked.stamp != prior) {
                    paused.add(profile.name)
                    record(profile, BucketStatus.Conflict, "remote copy changed")
                    return
                }
            }
            if (!remote.put(name, bytes, previous)) {
                paused.add(profile.name)
                record(profile, BucketStatus.Conflict, "remote copy changed")
                return
            }
            if (!active() || !current()) return
            val check = remote.fetch(name)
            if (!bytes.contentEquals(check.bytes)) {
                paused.add(profile.name)
                record(profile, BucketStatus.Conflict, "upload could not be verified")
                return
            }
            observed[profile.name] = BucketObservation(stamp, true, check.etag, policy.protection)
            paused.remove(profile.name)
            record(profile, BucketStatus.Synced, "revision ${stamp.revision}", stamp.digest, check.etag)
        } catch (e: Exception) {
            unavailable(profile, e)
        }
    }

    private fun missing(profile: BucketProfile, local: BucketStamp, persist: Boolean = true) {
        paused.add(profile.name)
        val revision = local.recordedRevision?.takeIf { local.digest == verified(profile) }
        record(profile, BucketStatus.Missing, revision?.let { "Revision $it was synced here." } ?: "One was synced here.", persist = persist)
    }

    // A recovery reads the selected bucket again. Finding any object ends the action without a PUT.
    private fun observeRecovery(profile: BucketProfile, remote: RemoteObject, local: BucketStamp, policy: MergePolicy): BucketObservation {
        val found = observe(profile, remote)
        observed[profile.name] = found
        val other = found.stamp ?: return found
        if (other == local) {
            paused.remove(profile.name)
            record(profile, BucketStatus.Synced, "revision ${local.revision}", local.digest, remote.etag)
        } else if (policy.exact(profile, other)) {
            paused.remove(profile.name)
            record(profile, BucketStatus.Pending, "behind", other.digest, found.etag, mergeHold = null)
        } else {
            paused.add(profile.name)
            val held = policy.hold(profile, found)
            val foreign = local.salt != other.salt && policy.predecessor(profile, other) == null
            record(profile, BucketStatus.Conflict, held ?: if (foreign) "different vault" else "remote copy changed",
                if (held == null) verified(profile) else heldLine(profile, other.digest, policy.guard))
        }
        return found
    }

    fun recover(profile: BucketProfile, bytes: ByteArray, active: () -> Boolean) {
        fun checkSession() = check(!uploadsPaused && active() && current() && profile in targets) { "Storage changed. Reopen the vault." }
        checkSession()
        check(records[profile.name]?.status == BucketStatus.Missing) { "Check the bucket again before uploading." }
        val local = BucketStamp.of(bytes)
        val policy = mergePolicy(bytes, local)
        val remote = connect(profile)
        val previous = remote.fetch(name)
        checkSession()
        val found = observeRecovery(profile, previous, local, policy)
        if (!found.reachable || found.stamp != null) {
            settleMerge(bytes, active)
            return
        }
        // Treat the fresh absence as verified only for this request. Keep the old digest on disk.
        check(Core.syncWriteDecision("-", found.wire, null) == "ifAbsent")
        check(storage.revisionFloor(name) <= local.revision) { "Another session saved a newer revision. Reopen the vault." }
        checkSession()
        val uploaded = remote.put(name, bytes, previous)
        checkSession()
        val after = remote.fetch(name)
        checkSession()
        val result = observeRecovery(profile, after, local, policy)
        if (result.reachable && result.stamp == null) {
            missing(profile, local)
            error(if (uploaded) "The upload could not be verified." else "The bucket changed during upload. Check it again.")
        }
        settleMerge(bytes, active)
    }

    fun settleMerge(bytes: ByteArray, active: () -> Boolean) {
        val selection = settings
        fun currentAttempt() = active() && current() && !uploadsPaused && settings === selection
        if (!currentAttempt() || !storage.hasMergeFile(name)) return
        val stamp = BucketStamp.of(bytes)
        val enabled = selection.enabled(name)
        if (!storage.canSettleMerge(name, stamp, enabled)) return
        val selected = selection.profiles.filter { it.name in enabled }
        if (selected.size != enabled.size) return
        val freshEtags = mutableMapOf<String, String?>()
        for (profile in selected) {
            if (!currentAttempt()) return
            val fetched = runCatching { connect(profile).fetch(name) }.getOrNull() ?: return
            if (!fetched.bytes.contentEquals(bytes)) return
            freshEtags[profile.name] = fetched.etag
        }
        storage.settleMerge(name, bytes, freshEtags, ::currentAttempt) { synced ->
            records.putAll(synced)
            unwritten.removeAll(synced.keys)
            paused.removeAll(synced.keys)
        }
    }

    fun refreshAfterProtectionMerge(bytes: ByteArray) {
        reloadPredecessors()
        val policy = mergePolicy(bytes)
        for (profile in targets) {
            val found = observed[profile.name] ?: continue
            val stamp = found.stamp ?: continue
            val held = policy.hold(profile, found)
            when {
                held != null -> {
                    paused.add(profile.name)
                    record(profile, BucketStatus.Conflict, held, heldLine(profile, stamp.digest, policy.guard), persist = false)
                }
                policy.exact(profile, stamp) -> {
                    paused.remove(profile.name)
                    record(profile, BucketStatus.Pending, "behind", stamp.digest, found.etag, persist = false, mergeHold = null)
                }
                found.protection == policy.protection && records[profile.name]?.detail == "different vault" ->
                    record(profile, BucketStatus.Conflict, "remote copy changed", persist = false)
            }
        }
    }

    fun canReplace(profile: BucketProfile, local: BucketStamp): Boolean {
        val other = observed[profile.name]?.stamp ?: return false
        return !uploadsPaused && profile.name in enabled && records[profile.name]?.status == BucketStatus.Conflict &&
            local.salt == other.salt && when (val hold = currentMergeHold(profile)) {
                null -> local.revision != other.revision
                else -> hold.authenticated && local.digest != other.digest
            }
    }

    fun replace(profile: BucketProfile, bytes: ByteArray, expected: String, active: () -> Boolean) {
        val local = BucketStamp.of(bytes)
        require(canReplace(profile, local))
        val current = fetch(profile)
        check(current.stamp?.digest == expected && active()) { "Bucket changed again. Review the copies." }
        publish(profile, bytes, local, active, confirmed = expected)
        settleMerge(bytes, active)
    }
}
