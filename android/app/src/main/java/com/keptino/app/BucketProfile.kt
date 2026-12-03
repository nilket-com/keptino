package com.keptino.app

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI

internal const val BACKBLAZE_B2 = "Backblaze B2"
internal val providerNames = mapOf("backblaze" to BACKBLAZE_B2, "r2" to "Cloudflare R2",
    "aws" to "Amazon S3", "gcs" to "Google Cloud Storage", "s3" to "Custom S3")

data class BucketProfile(val name: String, val provider: String, val bucket: String, val location: String,
                         val keyId: String, val appKey: String, val endpoint: String = "") {
    override fun toString() = "$name ($provider)"
    internal val label get() = providerNames.getValue(provider)
    internal val displayName get() = if (name == provider) label else name
    init {
        require(name.isNotBlank() && name.length <= 64 && name.none(Char::isISOControl)) { "Enter a profile name of up to 64 characters" }
        require(provider in providerNames) { "Unknown storage provider" }
        require(keyId.isNotBlank() && appKey.isNotBlank()) { "Enter both access keys" }
        val pattern = when (provider) {
            "r2" -> "[a-z0-9][a-z0-9-]{1,61}[a-z0-9]"
            "backblaze" -> "[a-z0-9][a-z0-9.-]{4,61}[a-z0-9]"
            "gcs" -> "[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]"
            "s3" -> "[a-z0-9._-]{1,222}"
            else -> "[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]"
        }
        require(bucket.matches(Regex(pattern)) && ".." !in bucket && bucket.split('.').all { it.length <= 63 } && bucket != ".") { "Invalid bucket name" }
        if (provider == "r2") require(location.matches(Regex("[a-fA-F0-9]{32}"))) { "Enter the 32-character R2 account ID" }
        else require(dnsLabel.matches(location)) { "Enter a valid signing region" }
        if (provider == "s3") {
            val uri = runCatching { URI(endpoint) }.getOrNull()
            require(uri != null && uri.scheme == "https" && uri.host != null && uri.rawUserInfo == null &&
                uri.rawQuery == null && uri.rawFragment == null && uri.rawPath.orEmpty() in listOf("", "/") &&
                (uri.port == -1 || uri.port in 1..65535)) { "Enter an HTTPS S3 endpoint without a path" }
        } else require(endpoint.isEmpty())
    }
    internal fun sameTarget(other: BucketProfile) = provider == other.provider && bucket == other.bucket &&
        location == other.location && endpoint == other.endpoint
    internal fun json() = JSONObject().put("name", name).put("provider", provider).put("bucket", bucket)
        .put("location", location).put("id", keyId).put("secret", appKey).put("endpoint", endpoint)
    companion object {
        internal val dnsLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
        internal fun from(json: JSONObject) = BucketProfile(json.getString("name"), json.getString("provider"),
            json.getString("bucket"), json.getString("location"), json.getString("id"), json.getString("secret"), json.getString("endpoint"))
    }
}

data class Settings(val pepper: ByteArray, val profiles: List<BucketProfile> = emptyList(),
                    val defaultProfile: String? = null, val selections: Map<String, Set<String>> = emptyMap(),
                    val legacyB2: Boolean = false, internal val settingsVersion: Long = VaultStorage.settingsVersion) {
    constructor(pepper: ByteArray, keyId: String, appKey: String, provider: String, account: String = "",
                bucket: String = "", region: String = "") : this(pepper,
        listOf(BucketProfile(provider, provider, bucket, if (provider == "r2") account else region, keyId, appKey)), provider)
    override fun toString() = "Keptino settings"
    internal val default get() = profiles.find { it.name == defaultProfile }
    internal val provider get() = if (legacyB2) "legacy-b2" else default?.provider ?: "local"
    init {
        val names = profiles.map { it.name }.toSet()
        require(names.size == profiles.size && (defaultProfile == null || defaultProfile in names))
        require(selections.all { (vault, targets) -> validVaultName(vault) && names.containsAll(targets) })
    }
    internal fun enabled(name: String) = selections[name] ?: setOfNotNull(defaultProfile)
    internal fun withProfile(profile: BucketProfile): Settings {
        val previous = profiles.find { it.name == profile.name }
        require(previous == null || previous.sameTarget(profile)) { "That profile names a different bucket. Use a new profile name." }
        require(profiles.none { it.name != profile.name && it.sameTarget(profile) }) { "This bucket already has a saved profile" }
        return copy(profiles = profiles.filter { it.name != profile.name } + profile)
    }
    internal fun changeDefault(incoming: Settings): Settings {
        val target = incoming.default ?: return copy(pepper = incoming.pepper, defaultProfile = null, legacyB2 = false)
        val existing = profiles.firstOrNull { it.sameTarget(target) }
        val used = profiles.map { it.name }.toSet()
        val name = existing?.name ?: generateSequence(1) { it + 1 }
            .map { if (it == 1) target.provider else "${target.provider}-$it" }.first { it !in used }
        return withProfile(target.copy(name = name)).copy(pepper = incoming.pepper, defaultProfile = name, legacyB2 = false)
    }
    internal fun encode(): ByteArray {
        val json = JSONObject().put("pepper", Base64.encodeToString(pepper, Base64.NO_WRAP))
            .put("keyId", "").put("appKey", "").put("authUrl", "")
        // Old readers can still open a single compatible default. Refuse a downgrade that would ignore the switches.
        val single = default?.takeIf { profiles.size == 1 && selections.isEmpty() }
        val oldKind = when {
            legacyB2 && profiles.isEmpty() && selections.isEmpty() -> "legacy-b2"
            legacyB2 -> "profiles"
            single?.provider in listOf("r2", "backblaze") -> single!!.provider
            profiles.isEmpty() && selections.isEmpty() -> "b2"
            else -> "profiles"
        }
        json.put("provider", oldKind)
        if (oldKind == "r2") json.put("r2Access", single!!.keyId).put("r2Secret", single.appKey)
            .put("bucket", single.bucket).put("account", single.location)
        if (oldKind == "backblaze") json.put("b2Access", single!!.keyId).put("b2Secret", single.appKey)
            .put("bucket", single.bucket).put("region", single.location)
        if (oldKind == "profiles" || single != null && single.name != single.provider) {
            json.put("legacyB2", legacyB2).put("profiles", JSONArray().apply { profiles.forEach { put(it.json()) } }).put("default", defaultProfile)
            json.put("vaults", JSONObject().apply { selections.forEach { (vault, names) -> put(vault, JSONArray(names)) } })
        }
        return json.toString().toByteArray()
    }
    internal fun remote(): S3Remote? {
        check(!legacyB2) { LEGACY_MESSAGE }
        return default?.let { S3Remote(it) }
    }

    companion object {
        internal const val LEGACY_MESSAGE = "$BACKBLAZE_B2 setup has changed. Use Change setup to enter the bucket, S3 region, and new application key. Leave the pepper fields empty to keep the saved pepper."
        internal fun backblazeRegion(input: String): String {
            val value = input.trim().lowercase().removeSuffix("/")
            val endpoint = Regex("(?:https://)?s3\\.([a-z0-9-]+)\\.backblazeb2\\.com").matchEntire(value)
            return (endpoint?.groupValues?.get(1) ?: value).also {
                require(BucketProfile.dnsLabel.matches(it)) { "Enter the $BACKBLAZE_B2 S3 region or endpoint from the bucket page" }
            }
        }
        internal fun parse(plain: ByteArray): Settings {
            val json = JSONObject(String(plain, Charsets.UTF_8))
            val pepper = Base64.decode(json.getString("pepper"), Base64.DEFAULT)
            try {
                if (json.has("profiles")) {
                    val list = json.getJSONArray("profiles")
                    val vaults = json.getJSONObject("vaults")
                    return Settings(pepper, (0 until list.length()).map { BucketProfile.from(list.getJSONObject(it)) },
                        if (json.isNull("default")) null else json.getString("default"), vaults.keys().asSequence().associateWith { name ->
                            val names = vaults.getJSONArray(name)
                            (0 until names.length()).map { names.getString(it) }.toSet()
                        }, json.optBoolean("legacyB2", false))
                }
                return when (val kind = json.optString("provider", "b2")) {
                    "r2" -> Settings(pepper, json.getString("r2Access"), json.getString("r2Secret"), kind,
                        account = json.getString("account"), bucket = json.getString("bucket"))
                    "backblaze" -> Settings(pepper, json.getString("b2Access"), json.getString("b2Secret"), kind,
                        bucket = json.getString("bucket"), region = json.getString("region"))
                    "b2" -> Settings(pepper, legacyB2 = json.getString("keyId").isNotEmpty() || json.getString("appKey").isNotEmpty())
                    "legacy-b2" -> Settings(pepper, legacyB2 = true)
                    else -> error("Unknown sync provider")
                }
            } catch (e: Exception) { pepper.fill(0); throw e }
        }
    }
}
