package com.keptino.app

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.Closeable
import java.io.File
import javax.crypto.Cipher

@RunWith(AndroidJUnit4::class)
class VaultIntegrationTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val args = InstrumentationRegistry.getArguments()
    private fun pepper(): ByteArray {
        val hex = args.getString("pepperHex") ?: "42".repeat(32)
        return ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
    private fun text(h: Long, id: Int): String { val bytes = Core.getField(h, id); return try { bytes.toString(Charsets.UTF_8) } finally { bytes.fill(0) } }
    private fun set(h: Long, id: Int, value: String) { val bytes = value.toByteArray(); try { Core.setField(h, id, bytes) } finally { bytes.fill(0) } }
    private fun settingsFiles(): List<File> = context.filesDir.listFiles { f -> f.name.startsWith("settings") }!!.sortedBy { it.name }
    private fun assertCancelled(e: Exception) = assertTrue("Expected a cancellation, got: ${e.message}", (e.message ?: "").contains("cancel", ignoreCase = true))

    /** The real activity and its BiometricPrompt as the authenticator for storage calls. */
    private class Prompter(private val scenario: ActivityScenario<MainActivity>) : Closeable {
        private lateinit var activity: MainActivity
        init { scenario.onActivity { activity = it } }
        val authenticate: suspend (Cipher) -> Cipher = { cipher -> withContext(Dispatchers.Main) { activity.authenticate(cipher) } }
        fun <T> run(credential: DeviceCredential, answer: DeviceCredential.() -> Unit, block: suspend (suspend (Cipher) -> Cipher) -> T): T =
            credential.answering(answer) { runBlocking { withTimeout(60_000) { block(authenticate) } } }
        override fun close() = scenario.close()
    }
    private fun prompter() = Prompter(ActivityScenario.launch(MainActivity::class.java))

    /** Run in separate processes on either side of a disposable in-place signer change. */
    @Test fun signingUpdateKeepsVaultAndSettings() {
        val phase = args.getString("signingPhase")
        org.junit.Assume.assumeTrue("Requires a disposable signing rehearsal", phase in listOf("seed", "upgrade", "reopen"))
        val credential = DeviceCredential.fromArguments()
        val storage = VaultStorage(context)
        val name = "vaultdebug-unmarked"
        val fixture = instrumentation.context.assets.open("linux-debug-unmarked.keptino").use { it.readBytes() }
        val expected = Settings("3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1".hexToByteArray(),
            "fixture-id", "fixture-secret", provider = "r2", account = "a".repeat(32), bucket = "fixture")
        prompter().use { prompt ->
            if (phase == "seed") {
                check(!storage.configured() && storage.read(name) == null) { "Expected an empty test installation" }
                prompt.run(credential, { enterPin() }) { auth -> storage.writeSettings(expected, auth) }
                storage.acceptRevision(name, 1uL) { storage.write(name, fixture) }
            }
            assertTrue(storage.configured())
            val saved = prompt.run(credential, { enterPin() }) { auth -> storage.settings(auth) }
            assertTrue(saved.remote()?.conditional == true)
            assertArrayEquals(expected.pepper, saved.pepper)
            assertEquals(expected.default?.appKey, saved.default?.appKey)
            val remote = S3Remote(saved) { url ->
                assertEquals("https://${expected.default?.location}.r2.cloudflarestorage.com/fixture/$name.keptino", url.toString())
                object : java.net.HttpURLConnection(url) {
                    override fun getResponseCode(): Int {
                        assertTrue(getRequestProperty("Authorization").contains("Credential=fixture-id/"))
                        return 200
                    }
                    override fun getInputStream() = java.util.Base64.getEncoder().encode(fixture).inputStream()
                    override fun connect() {}
                    override fun disconnect() {}
                    override fun usingProxy() = false
                }
            }
            assertArrayEquals(fixture, remote.fetch(name).bytes)
            val handle = Core.open(name, "correct horse battery staple".toByteArray(), saved.pepper, storage.read(name), null, 4096)
            try {
                val revision = Core.revision(handle).toULong()
                assertEquals(if (phase == "reopen") 2uL else 1uL, revision)
                assertThrows(IllegalStateException::class.java) { storage.acceptRevision(name, revision - 1uL) }
                assertTrue(Core.query(handle, "bank"))
                if (phase == "upgrade") {
                    set(handle, 2, "after signing update")
                    Core.commit(handle)
                    val edited = Core.save(handle)
                    storage.acceptRevision(name, Core.revision(handle).toULong(), revision) { storage.write(name, edited) }
                }
                if (phase == "reopen") assertEquals("after signing update", text(handle, 2))
            } finally { Core.close(handle) }
        }
    }

    @Test fun nativeErrorsDoNotAbortAndSavedVaultReopens() {
        val pepper = pepper()
        val password = "synthetic-test-password".toByteArray()
        val h = Core.open("android-test", password, pepper, null, null, 4096)
        val encoded: ByteArray
        try {
            Core.clear(h); set(h, 1, "emulator-entry"); set(h, 2, "alice"); set(h, 3, "password 🔑"); set(h, 4, "1234"); set(h, 5, "private note\nsecond line")
            assertEquals(2, Core.commit(h)); encoded = Core.save(h)
            assertFalse(String(encoded, Charsets.ISO_8859_1).contains("private note"))
        } finally { Core.close(h) }
        try { Core.getField(h, 1); fail("Stale handle accepted") } catch (_: RuntimeException) {}
        try { Core.open("android-test", "wrong".toByteArray(), pepper, encoded, null, 4096); fail("Wrong password accepted") } catch (_: RuntimeException) {}
        val reopened = Core.open("android-test", password, pepper, encoded, null, 4096)
        try { assertTrue(Core.query(reopened, "emulator-entry")); assertEquals("password 🔑", text(reopened, 3)); assertEquals("private note\nsecond line", text(reopened, 5)) }
        finally { Core.close(reopened); password.fill(0); pepper.fill(0) }
    }

    @Test fun nativePreflightPassesAndIsRepeatable() {
        val warnings = Core.preflight()
        warnings.forEach { assertTrue("Warnings are sentences for the user: $it", it.endsWith(".")) }
        // Hardening is already applied by then; a second run reports the same state.
        assertArrayEquals(warnings, Core.preflight())
    }

    @Test fun rememberedRevisionRejectsOlderAndLegacyVaultsAfterReopen() {
        val name = "revision-" + java.util.UUID.randomUUID()
        val storage = VaultStorage(context)
        storage.acceptRevision(name, 0uL)
        storage.acceptRevision(name, 1uL)
        val reopened = VaultStorage(context)
        reopened.acceptRevision(name, ULong.MAX_VALUE)
        reopened.acceptRevision(name, ULong.MAX_VALUE)
        assertThrows(IllegalStateException::class.java) {
            reopened.acceptRevision(name, ULong.MAX_VALUE, previous = 1uL) { fail("Replaced a concurrent save") }
        }
        for (older in listOf(0uL, 1uL, ULong.MAX_VALUE - 1uL)) {
            assertThrows(IllegalStateException::class.java) {
                reopened.acceptRevision(name, older) { fail("Replaced a vault below the remembered revision") }
            }
        }
    }

    @Test fun atomicVaultStorageAndSafeFileNames() {
        val storage = VaultStorage(context)
        try { storage.file("../outside"); fail("Unsafe file name accepted") } catch (_: IllegalArgumentException) {}
        storage.write("atomic-test", byteArrayOf(1, 2, 3)); storage.write("atomic-test", byteArrayOf(4, 5))
        assertArrayEquals(byteArrayOf(4, 5), storage.read("atomic-test"))
        try {
            storage.write("atomic-test", ByteArray(MAX_VAULT_BYTES + 1))
            fail("Saved a vault larger than the reader accepts")
        } catch (_: IllegalArgumentException) {}
        assertArrayEquals(byteArrayOf(4, 5), storage.read("atomic-test"))
        storage.file("atomic-test").delete()
    }

    @Test fun migratesLegacyVaultAndPreservesBothFilesOnCollision() {
        val dir = context.filesDir
        val old = File(dir, "migration-test.digisafe")
        val backup = File(dir, "migration-test.digisafe.bak")
        val current = File(dir, "migration-test.keptino")
        val original = byteArrayOf(1, 2, 3)
        val other = byteArrayOf(4, 5)
        try {
            current.delete()
            old.writeBytes(other)
            backup.writeBytes(original)
            val storage = VaultStorage(context)
            assertTrue(current.isFile)
            assertFalse(old.exists())
            assertFalse(backup.exists())
            assertArrayEquals(original, storage.read("migration-test"))

            old.writeBytes(other)
            assertArrayEquals(original, VaultStorage(context).read("migration-test"))
            assertArrayEquals(other, old.readBytes())
        } finally {
            listOf(old, backup, current).forEach { it.delete() }
        }
    }

    @Test fun settingsNeedTheDeviceCredentialForEveryOperation() {
        val credential = DeviceCredential.fromArguments()
        val storage = VaultStorage(context)
        LegacySettings.clear(context)
        val pepper = pepper()
        val written = Settings(pepper, "fake-id", "fake-key", "backblaze", bucket = "fixture", region = "us-west-004")
        prompter().use { prompt ->
            prompt.run(credential, { enterPinOnce() }) { auth -> storage.writeSettings(written, auth) }
            assertTrue(storage.configured())
            assertFalse("New settings must not use the legacy format", LegacySettings.stillLegacy(context))
            val files = settingsFiles()
            assertTrue(files.isNotEmpty())
            for (file in files) assertFalse(file.name, String(file.readBytes(), Charsets.ISO_8859_1).contains("fake-key"))

            // Reading is its own operation: a dismissed prompt releases nothing.
            try { prompt.run(credential, { cancel() }) { auth -> storage.settings(auth) }; fail("Cancelled prompt released settings") }
            catch (e: Exception) { assertCancelled(e) }
            val read = prompt.run(credential, { enterPinOnce() }) { auth -> storage.settings(auth) }
            assertArrayEquals(pepper, read.pepper); assertEquals("fake-id", read.default?.keyId); assertEquals("fake-key", read.default?.appKey); assertEquals("us-west-004", read.default?.location)

            // A cancelled write changes nothing on disk.
            val before = files.associate { it.name to it.readBytes() }
            try { prompt.run(credential, { cancel() }) { auth -> storage.writeSettings(written.withProfile(written.default!!.copy(keyId = "other-id", appKey = "other-key")), auth) }; fail("Cancelled prompt wrote settings") }
            catch (e: Exception) { assertCancelled(e) }
            val after = settingsFiles().associate { it.name to it.readBytes() }
            assertEquals(before.keys, after.keys)
            before.forEach { (name, bytes) -> assertArrayEquals(name, bytes, after[name]) }
            val reread = prompt.run(credential, { enterPinOnce() }) { auth -> storage.settings(auth) }
            assertEquals("fake-id", reread.default?.keyId)
            read.pepper.fill(0); reread.pepper.fill(0)
        }
        pepper.fill(0)
        LegacySettings.clear(context)
    }

    @Test fun legacySettingsMigrateOnFirstReadWithOnePrompt() {
        val credential = DeviceCredential.fromArguments()
        val storage = VaultStorage(context)
        LegacySettings.clear(context)
        val pepper = pepper()
        val legacyBytes = LegacySettings.writeNative(context, pepper)
        assertTrue(LegacySettings.stillLegacy(context)); assertTrue(storage.configured())
        prompter().use { prompt ->
            val migrated = prompt.run(credential, { enterPinOnce() }) { auth -> storage.settings(auth) }
            assertArrayEquals(pepper, migrated.pepper)
            assertEquals("legacy-b2", migrated.provider)
            assertEquals(Settings.LEGACY_MESSAGE, assertThrows(IllegalStateException::class.java) { migrated.remote() }.message)
            assertFalse("The legacy file must not stay readable after migration", LegacySettings.stillLegacy(context))
            assertTrue(storage.configured())
            for (file in settingsFiles()) assertFalse(file.name, file.readBytes().contentEquals(legacyBytes))
            // The migrated setup opens again with one prompt and the same values.
            val again = prompt.run(credential, { enterPinOnce() }) { auth -> storage.settings(auth) }
            assertArrayEquals(pepper, again.pepper); assertEquals("legacy-b2", again.provider); assertNull(again.default)
            migrated.pepper.fill(0); again.pepper.fill(0)

            // Cancelling the migration prompt leaves the legacy setup intact and usable.
            LegacySettings.clear(context); LegacySettings.writeNative(context, pepper)
            try { prompt.run(credential, { cancel() }) { auth -> storage.settings(auth) }; fail("Cancelled migration released settings") }
            catch (e: Exception) { assertCancelled(e) }
            assertTrue("A cancelled migration must keep the legacy settings", LegacySettings.stillLegacy(context))
            assertTrue(storage.configured())
        }
        pepper.fill(0)
        LegacySettings.clear(context)
    }

    @Test fun linuxFixtureEditAndExport() {
        org.junit.Assume.assumeTrue("Pass fixture arguments to exercise Linux interoperability", args.containsKey("fixture"))
        val fixtureName = args.getString("fixture")!!
        val encoded = instrumentation.context.assets.open(fixtureName).use { it.readBytes() }
        val password = (args.getString("password") ?: error("Fixture password is required")).toByteArray()
        val mem = args.getString("memoryKib")?.toInt() ?: 4096
        val name = args.getString("dbName") ?: "interop"
        val entry = args.getString("entry") ?: "example"
        val pepper = pepper()
        val remote = if (args.containsKey("s3ProxyPort")) S3Remote(S3Fixture.settings(ByteArray(0))) else null
        val downloaded = remote?.let { checkNotNull(it.fetch(name).bytes) }
        if (remote != null) assertArrayEquals(encoded, downloaded)
        val h = Core.open(name, password, pepper, if (remote == null) encoded else null, downloaded, mem)
        try {
            assertTrue("Linux entry not found", Core.query(h, entry))
            val oldUsername = text(h, 2)
            set(h, 3, "android-edited-password 🔑"); assertEquals(1, Core.commit(h))
            val saved = Core.save(h)
            VaultStorage(context).write("android-roundtrip", saved)
            if (remote != null) {
                val session = CloudSession(remote, name, downloaded, offline = false, initiallyPaused = false)
                assertTrue(runBlocking { session.upload(saved) { true } })
            }
            val reopened = Core.open(name, password, pepper, saved, null, mem)
            try { assertTrue(Core.query(reopened, entry)); assertEquals("android-edited-password 🔑", text(reopened, 3)); assertEquals(oldUsername, text(reopened, 2)) }
            finally { Core.close(reopened) }
        } finally { Core.close(h); password.fill(0); pepper.fill(0) }
    }

    @Test fun twoBucketEdit() = kotlinx.coroutines.runBlocking {
        org.junit.Assume.assumeTrue("Pass both TLS fixtures", args.containsKey("r2ProxyPort"))
        val name = args.getString("dbName")!!
        val settings = S3Fixture.settings(pepper())
        val home = settings.default!!
        val backup = settings.profiles.single { it.provider == "r2" }
        val original = S3Remote(home).fetch(name).bytes!!
        val storage = VaultStorage(context)
        val group = BucketSync(name, settings.copy(selections = mapOf(name to setOf(home.name, backup.name))), storage)
        val handle = Core.open(name, args.getString("password")!!.toByteArray(), settings.pepper, null, original, 4096)
        try {
            group.enable(home, original) { true }
            group.enable(backup, original) { true }
            assertTrue(Core.query(handle, "bank"))
            set(handle, 3, "android-edited-password 🔑")
            Core.commit(handle)
            val saved = Core.save(handle)
            storage.acceptRevision(name, Core.revision(handle).toULong()) { storage.write(name, saved) }
            group.publishAll(saved) { true }
            assertTrue(group.rows.all { it.status == BucketStatus.Synced })
            for (profile in group.targets) assertArrayEquals(saved, S3Remote(profile).fetch(name).bytes)
        } finally { Core.close(handle); settings.pepper.fill(0) }
    }

    // The host changes only its disposable RustFS bucket between instrumentation runs.
    @Test fun recoverMissingBucket() = runBlocking {
        val phase = args.getString("recoveryPhase")
        org.junit.Assume.assumeNotNull(phase)
        val name = args.getString("dbName")!!
        val storage = VaultStorage(context)
        val settings = S3Fixture.settings(pepper())
        val profile = settings.default!!
        val on = settings.copy(selections = mapOf(name to setOf(profile.name)))
        val sync = BucketSync(name, on, storage)
        val remote = S3Remote(profile)
        val original = instrumentation.context.assets.open("linux-debug-unmarked.keptino").use { it.readBytes() }
        fun record() = storage.bucketRecords(name).getValue(profile.name)
        suspend fun reopen(local: ByteArray) {
            val decision = sync.inspect(local, storage.revisionFloor(name), false) { true }
            assertFalse(decision.fork)
            sync.opened(decision.choices.first(), decision.states, false, false)
        }
        when (phase) {
            "seed" -> {
                sync.enable(profile, original) { true }
                storage.write(name, original)
                assertEquals(BucketStatus.Synced, record().status)
            }
            "missing" -> {
                reopen(original)
                assertEquals(BucketStatus.Missing, record().status)
                assertEquals("Revision ${BucketStamp.of(original).revision} was synced here.", record().detail)
                val handle = Core.open(name, args.getString("password")!!.toByteArray(), settings.pepper, original, null, 4096)
                val newer = try { Core.save(handle) } finally { Core.close(handle) }
                storage.acceptRevision(name, BucketStamp.of(newer).revision) { storage.write(name, newer) }
                sync.publishAll(newer) { true }
                sync.update(on.copy(selections = mapOf(name to emptySet())))
                sync.update(on)
                sync.enable(profile, newer) { true }
                sync.publishAll(newer, pendingOnly = true) { true }
                assertNull(remote.fetch(name).bytes)
                assertEquals(BucketStatus.Missing, record().status)
                assertEquals(BucketStamp.of(original).digest, record().verified)
            }
            "unavailable" -> {
                val before = record()
                assertThrows(IllegalStateException::class.java) { sync.recover(profile, storage.read(name)!!) { true } }
                assertEquals(BucketStatus.Missing, before.status)
                assertEquals(before, record())
            }
            "reappeared" -> {
                sync.recover(profile, storage.read(name)!!) { true }
                assertArrayEquals(original, remote.fetch(name).bytes)
                assertEquals(BucketStatus.Conflict, record().status)
                assertEquals(BucketStamp.of(original).digest, record().verified)
            }
            "recover" -> {
                val local = storage.read(name)!!
                reopen(local)
                assertEquals(BucketStatus.Missing, record().status)
                sync.recover(profile, local) { true }
                assertArrayEquals(local, remote.fetch(name).bytes)
                assertEquals(BucketStatus.Synced, record().status)
                assertEquals(BucketStamp.of(local).digest, record().verified)
            }
            else -> error("Unexpected recovery phase")
        }
    }

    @Test fun cloudSessionPreservesRemoteChangesAcrossRetries() = runBlocking {
        org.junit.Assume.assumeTrue("Pass s3ProxyPort to exercise B2 sync", args.containsKey("s3ProxyPort"))
        val client = S3Remote(S3Fixture.settings(ByteArray(0)))
        val name = "conflict-" + java.util.UUID.randomUUID()
        val original = byteArrayOf(1)
        val edit = byteArrayOf(2)
        val concurrent = byteArrayOf(3)
        val session = CloudSession(client, name, original, offline = true, initiallyPaused = false)
        assertTrue(session.upload(original) { true }) // First upload from an offline vault to an empty bucket.
        assertFalse(session.upload(edit) { false }) // Lock during the remote check.
        assertArrayEquals(original, client.fetch(name).bytes)
        assertTrue(session.upload(edit) { true })
        client.put(name, concurrent, RemoteObject(null))
        repeat(2) {
            assertFalse(session.upload(edit) { true })
            assertTrue(session.paused)
            assertArrayEquals(concurrent, client.fetch(name).bytes)
        }
        val fallback = CloudSession(client, name, concurrent, offline = false, initiallyPaused = true)
        assertFalse(fallback.upload(edit) { true })
        assertArrayEquals(concurrent, client.fetch(name).bytes)
    }

    @Test fun backblazeMockRoundTrip() {
        org.junit.Assume.assumeTrue("Pass s3ProxyPort to exercise B2 sync", args.containsKey("s3ProxyPort"))
        val settings = S3Fixture.settings(pepper())
        val b2 = S3Remote(settings)
        val bytes = ByteArray(50000) { (it % 251).toByte() }
        b2.put("android-mock-test", bytes, RemoteObject(null))
        assertArrayEquals(bytes, b2.fetch("android-mock-test").bytes)
        assertNull(b2.fetch("missing-android-mock-test").bytes)
        settings.pepper.fill(0)
    }
}
