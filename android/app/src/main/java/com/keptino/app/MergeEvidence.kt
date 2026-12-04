package com.keptino.app

import org.json.JSONArray
import org.json.JSONObject

internal const val DAMAGED_MERGE_EVIDENCE = "This vault's merge evidence is damaged."
internal const val RECOVERED_MERGE_EVIDENCE =
    "This vault's merge evidence was damaged. Copies under other protection stay held until every bucket holds this copy."

private fun String.hexDigest() = also { value ->
    require(value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' })
}

internal data class MergePredecessor(val digest: String, val salt: String) {
    fun matches(stamp: BucketStamp) = digest == stamp.digest && salt == stamp.salt
}

/** Authorization for the installed vault. A remapped predecessor is scoped to its original bucket. */
internal data class MergeEvidence(
    val salt: String,
    val revision: ULong,
    val inputs: Set<String>,
    val guardedSalts: Set<String>,
    val predecessors: Map<String, MergePredecessor>,
    val installedDigest: String? = null,
    val guard: Boolean = false,
) {
    val empty get() = inputs.isEmpty() && !guard

    fun covers(stamp: BucketStamp) = installedDigest == stamp.digest

    fun boundTo(stamp: BucketStamp) = copy(salt = stamp.salt, revision = stamp.revision, installedDigest = stamp.digest)

    fun json() = JSONObject().put("salt", salt).put("revision", revision.toString())
        .put("inputs", JSONArray(inputs.toList())).put("salts", JSONArray(guardedSalts.toList()))
        .put("installedDigest", installedDigest)
        .apply { if (guard) put("guard", true) }
        .put("predecessors", JSONObject().apply {
            predecessors.forEach { (name, copy) -> put(name, JSONObject().put("digest", copy.digest).put("salt", copy.salt)) }
        })

    companion object {
        fun forCopy(stamp: BucketStamp, guard: Boolean = false) =
            MergeEvidence(stamp.salt, stamp.revision, emptySet(), emptySet(), emptyMap(), stamp.digest, guard)

        fun parse(json: JSONObject, legacy: Boolean): MergeEvidence {
            fun list(key: String) = json.getJSONArray(key).let { values ->
                (0 until values.length()).map { values.getString(it).hexDigest() }.toSet()
            }
            val records = json.getJSONObject("predecessors")
            val guard = !legacy && json.has("guard") && (json.get("guard") as Boolean)
            return MergeEvidence(json.getString("salt").hexDigest(), json.getString("revision").toULong(),
                list("inputs"), list("salts"), records.keys().asSequence().associateWith { name ->
                    val copy = records.getJSONObject(name)
                    MergePredecessor(copy.getString("digest").hexDigest(), copy.getString("salt").hexDigest())
                }, if (legacy && json.isNull("installedDigest")) null else json.getString("installedDigest").hexDigest(), guard)
                .also {
                    require(it.inputs.isEmpty() == it.guardedSalts.isEmpty())
                    require(!it.empty || !legacy && it.predecessors.isEmpty())
                }
        }
    }
}

internal data class MergeEvidenceRead(val evidence: MergeEvidence? = null, val damaged: Boolean = false)
