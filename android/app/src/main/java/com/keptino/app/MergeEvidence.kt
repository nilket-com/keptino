package com.keptino.app

import org.json.JSONArray
import org.json.JSONObject

internal const val DAMAGED_MERGE_EVIDENCE = "This vault's merge record is damaged."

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
) {
    fun covers(stamp: BucketStamp) = stamp.salt == salt && stamp.revision >= revision &&
        (installedDigest == null || stamp.digest == installedDigest)

    fun json() = JSONObject().put("salt", salt).put("revision", revision.toString())
        .put("inputs", JSONArray(inputs.toList())).put("salts", JSONArray(guardedSalts.toList()))
        .put("installedDigest", installedDigest)
        .put("predecessors", JSONObject().apply {
            predecessors.forEach { (name, copy) -> put(name, JSONObject().put("digest", copy.digest).put("salt", copy.salt)) }
        })

    companion object {
        fun parse(json: JSONObject): MergeEvidence {
            fun list(key: String) = json.getJSONArray(key).let { values ->
                (0 until values.length()).map { values.getString(it).hexDigest() }.toSet().also { require(it.isNotEmpty()) }
            }
            val records = json.getJSONObject("predecessors")
            return MergeEvidence(json.getString("salt").hexDigest(), json.getString("revision").toULong(),
                list("inputs"), list("salts"), records.keys().asSequence().associateWith { name ->
                    val copy = records.getJSONObject(name)
                    MergePredecessor(copy.getString("digest").hexDigest(), copy.getString("salt").hexDigest())
                }, if (json.isNull("installedDigest")) null else json.getString("installedDigest").hexDigest())
        }
    }
}

internal data class MergeEvidenceRead(val evidence: MergeEvidence? = null, val damaged: Boolean = false)
