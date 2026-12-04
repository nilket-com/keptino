package com.keptino.app

/** The caller owns the returned handle. Only confirmed remote creation commits a local candidate. */
internal data class CreatedVault(val handle: Long, val file: ByteArray)

private class CreateCollision : Exception()

internal fun createVault(storage: VaultStorage, name: String, password: ByteArray, pepper: ByteArray,
                         remote: S3Remote?, key: AndroidSecurityKey?,
                         strength: Strength = Strength.standard,
                         newHandle: () -> Long = { Core.create(name, password, pepper, strength.mib, strength.passes) },
                         checkActive: () -> Unit): CreatedVault {
    val service = remote?.label
    require(password.isNotEmpty()) { "Enter a master password." }
    check(remote == null || remote.conditional) { "$BACKBLAZE_B2 cannot safely reserve a new vault name. Create locally, then enable $BACKBLAZE_B2 in Storage." }
    storage.requireUnusedName(name)
    if (remote != null) check(remote.fetch(name).bytes == null) { "This vault already exists in $service. Use Unlock." }
    checkActive()
    var handle = newHandle()
    try {
        var reservedInBucket = false
        val encoded = try {
            storage.save(name, handle, 0uL, create = true) { bytes ->
                check(BucketStamp.of(bytes).revision == 1uL) { "Unexpected initial vault revision." }
                checkActive()
                key?.beginCommit()
                if (remote != null) {
                    if (!remote.put(name, bytes, RemoteObject(null))) throw CreateCollision()
                    reservedInBucket = true
                }
            }
        } catch (_: CreateCollision) {
            key?.endCommit()
            Core.close(handle)
            handle = 0
            val winner = checkNotNull(remote?.fetch(name)?.bytes) { "$service creation conflicted. Reopen to check the bucket." }
            checkActive()
            handle = Core.open(name, password, pepper, null, winner, PRODUCTION_MEMORY_KIB, key)
            checkActive()
            storage.acceptNewName(name, Core.revision(handle).toULong())
            return CreatedVault(handle, winner).also { handle = 0 }
        } catch (error: Exception) {
            if (reservedInBucket) throw IllegalStateException("Vault created in $service. Local save failed. Use Unlock to reopen it.", error)
            throw error
        }
        return CreatedVault(handle, encoded).also { handle = 0 }
    } finally {
        if (handle != 0L) Core.close(handle)
    }
}
