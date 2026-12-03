package com.keptino.app

import android.os.Bundle
import android.os.SystemClock
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class CreateVaultTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val storage = VaultStorage(context)
    private val password = "correct horse battery staple".toByteArray()
    private val pepper = "3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1".hexToByteArray()
    private fun name() = "phone-" + UUID.randomUUID()
    private fun create(name: String, remote: S3Remote? = null) =
        createVault(storage, name, password, pepper, remote, null) {}

    private class Reply(url: URL, val status: Int, val data: ByteArray) : HttpURLConnection(url) {
        val written = ByteArrayOutputStream()
        override fun getOutputStream() = written
        override fun getInputStream() = data.inputStream()
        override fun getErrorStream() = data.inputStream()
        override fun getResponseCode() = status
        override fun connect() {}
        override fun disconnect() {}
        override fun usingProxy() = false
    }

    private val missing = "<Error><Code>NoSuchKey</Code></Error>".toByteArray()
    @Test fun backblazeCreateRefusesBeforeTouchingEitherCopy() {
        val settings = Settings(pepper, "fixture-id", "fixture-key", "backblaze", bucket = "fixture", region = "us-west-004")
        val remote = S3Remote(settings) { error("Unexpected network access") }
        val name = "refuse-b2-" + java.util.UUID.randomUUID()
        val refusal = assertThrows(IllegalStateException::class.java) { create(name, remote) }
        assertEquals("Backblaze B2 cannot safely reserve a new vault name. Create locally, then enable Backblaze B2 in Storage.", refusal.message)
        assertNull(storage.read(name))
    }

    private fun remote(responses: List<Pair<Int, ByteArray>>, requests: MutableList<Reply> = mutableListOf()): S3Remote {
        val settings = Settings(pepper, "fixture-id", "fixture-key", provider = "r2", account = "a".repeat(32), bucket = "fixture")
        val replies = responses.iterator()
        return S3Remote(settings) {
            val (code, body) = replies.next()
            Reply(it, code, body).also(requests::add)
        }
    }

    @Test fun localCreationIsDurableAndLinuxCanOpenTheExport() {
        val name = name() + " café"
        val start = SystemClock.elapsedRealtime()
        val result = create(name)
        val createMs = SystemClock.elapsedRealtime() - start
        try {
            assertEquals(1L, Core.revision(result.handle))
            assertArrayEquals(result.file, storage.read(name))
            assertThrows(IllegalStateException::class.java) { storage.acceptRevision(name, 0uL) }
            assertThrows(IllegalStateException::class.java) { create(name, remote(emptyList())) }
            Core.setField(result.handle, 1, "from-phone".toByteArray())
            Core.setField(result.handle, 2, "android".toByteArray())
            Core.commit(result.handle)
            val second = Core.save(result.handle)
            storage.acceptRevision(name, 2uL, 1uL) { storage.write(name, second) }
            val reopenStart = SystemClock.elapsedRealtime()
            val reopened = Core.open(name, password, pepper, storage.read(name), null, PRODUCTION_MEMORY_KIB)
            val reopenMs = SystemClock.elapsedRealtime() - reopenStart
            try { assertTrue(Core.query(reopened, "from-phone")) } finally { Core.close(reopened) }
            val metrics = Bundle().apply {
                putString("vaultName", name)
                putLong("createMs", createMs)
                putLong("reopenMs", reopenMs)
                putString("processPeakRss", File("/proc/self/status").useLines { lines ->
                    lines.first { it.startsWith("VmHWM:") }.substringAfter(':').trim()
                })
            }
            InstrumentationRegistry.getInstrumentation().sendStatus(2, metrics)
            File(context.cacheDir, "phone-created.keptino").writeBytes(second)
        } finally { Core.close(result.handle) }
    }

    @Test fun createRecordsSelectedStrengthAndRefusesOversizedArena() {
        val name = name()
        val chosen = Strength(65, 2)
        val result = createVault(storage, name, password, pepper, null, null, chosen) {}
        try {
            val opened = Core.open(name, password, pepper, result.file, null, PRODUCTION_MEMORY_KIB)
            try { assertArrayEquals(intArrayOf(65 * 1024, 2, 1), Core.currentStrength(opened)) }
            finally { Core.close(opened) }
        } finally { Core.close(result.handle) }
        val unavailable = name()
        if (KeptinoApplication.availableArenaBytes() < (64L shl 30)) {
            val error = assertThrows(RuntimeException::class.java) {
                createVault(storage, unavailable, password, pepper, null, null, Strength(65536, 1)) {}
            }
            assertTrue(error.message.orEmpty().contains("65536 MiB"))
            storage.requireUnusedName(unavailable)
            val fixture = InstrumentationRegistry.getInstrumentation().context.assets.open("linux-debug.keptino").use { it.readBytes() }
            // This fixture records no cost, so unlock takes its supplied memory default.
            val refused = assertThrows(RuntimeException::class.java) {
                Core.open("vaultdebug", password, pepper, fixture, null, 64 shl 20)
            }
            assertTrue(refused.message.orEmpty().contains("This phone can provide"))
        }
    }

    @Test fun insufficientMemoryLeavesNameFree() {
        val unused = name()
        val error = assertThrows(RuntimeException::class.java) {
            createVault(storage, unused, password, pepper, null, null,
                newHandle = { Core.open(unused, password, pepper, null, null, Int.MAX_VALUE) }) {}
        }
        assertTrue(error.message.orEmpty().contains("available memory"))
        storage.requireUnusedName(unused)
    }

    @Test fun r2PublishesBeforeLocalCommitAndRejectsRemoteErrors() {
        val name = name()
        val requests = mutableListOf<Reply>()
        val created = create(name, remote(listOf(404 to missing, 200 to byteArrayOf()), requests))
        try {
            assertEquals(listOf("GET", "PUT"), requests.map { it.requestMethod })
            assertEquals("*", requests.last().getRequestProperty("If-None-Match"))
            assertArrayEquals(java.util.Base64.getEncoder().encode(created.file), requests.last().written.toByteArray())
            assertArrayEquals(created.file, storage.read(name))
        } finally { Core.close(created.handle) }
        for (replies in listOf(listOf(403 to missing), listOf(404 to "<Error/>".toByteArray()),
                listOf(404 to "<Error><!--<Code>NoSuchKey</Code>--><Code>NoSuchBucket</Code></Error>".toByteArray()),
                listOf(200 to "AAAA".toByteArray()), listOf(404 to missing, 503 to missing),
                listOf(404 to missing, 412 to missing, 404 to missing))) {
            val unused = name()
            assertThrows(Exception::class.java) { create(unused, remote(replies)) }
            storage.requireUnusedName(unused)
        }
    }

    @Test fun collisionDiscardsCandidateAndAuthenticatesWinner() {
        for (canOpen in listOf(true, false)) {
            val name = name()
            val other = Core.open(name, if (canOpen) password else "other".toByteArray(), pepper, null, null, 4096)
            val winner = try { Core.save(other) } finally { Core.close(other) }
            val r2 = remote(listOf(404 to missing, 412 to missing, 200 to java.util.Base64.getEncoder().encode(winner)))
            if (canOpen) {
                val opened = create(name, r2)
                try {
                    assertEquals(2, Core.source(opened.handle))
                    assertArrayEquals(winner, opened.file)
                    assertNull(storage.read(name))
                } finally { Core.close(opened.handle) }
            } else {
                assertThrows(RuntimeException::class.java) { create(name, r2) }
                storage.requireUnusedName(name)
            }
        }
    }
}
