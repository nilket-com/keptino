package com.keptino.app

import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class VaultWriterTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val storage = VaultStorage(instrumentation.targetContext)

    @Test fun saveAndReopenMergeFixture() {
        val args = InstrumentationRegistry.getArguments()
        val password = checkNotNull(args.getString("password")).toByteArray()
        val pepper = checkNotNull(args.getString("pepperHex")).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val fixture = instrumentation.context.assets.open("linux-debug-merge.keptino").use { it.readBytes() }
        val name = "writer-" + UUID.randomUUID()
        val file = storage.file(name)
        val writer = File(file.parentFile, "$name.writer")
        val handle = Core.open(name, password, pepper, fixture, null, 4096)
        try {
            storage.write(name, fixture)
            assertEquals(listOf("bank", "mail", "unstamped", "wifi"), Core.listRows(handle).toList().chunked(5).map { it.first() })
            assertTrue(Core.query(handle, "bank"))
            Core.setField(handle, 3, "changed".toByteArray())
            assertEquals(1, Core.commit(handle))
            val baseline = Core.revision(handle)
            assertThrows(IOException::class.java) { storage.save(name, handle, baseline.toULong()) { throw IOException("precommit failure") } }
            assertEquals(baseline, Core.revision(handle))
            assertArrayEquals(fixture, file.readBytes())
            assertFalse(writer.exists())

            storage.save(name, handle, baseline.toULong())
            val first = writer.readBytes()
            assertEquals(16, first.size)
            storage.save(name, handle, Core.revision(handle).toULong())
            assertArrayEquals(first, writer.readBytes())
            assertTrue(Core.query(handle, "bank"))
            Core.setField(handle, 3, "fixture content".toByteArray())
            assertEquals(1, Core.commit(handle))
            val last = storage.save(name, handle, Core.revision(handle).toULong())
            val continued = writer.readBytes()
            assertArrayEquals(first.copyOf(8), continued.copyOf(8))
            assertFalse(first.contentEquals(continued))
            assertArrayEquals(last, file.readBytes())
            var prior = continued
            for ((i, replacement) in listOf(
                first,
                byteArrayOf(1, 2, 3),
                null,
                continued.clone().also { it[0] = (it[0].toInt() xor 0x80).toByte() }
            ).withIndex()) {
                if (replacement == null) assertTrue(writer.delete()) else writer.writeBytes(replacement)
                assertTrue(Core.query(handle, "mail"))
                Core.setField(handle, 3, "edit $i".toByteArray())
                assertEquals(1, Core.commit(handle))
                storage.save(name, handle, Core.revision(handle).toULong())
                val next = writer.readBytes()
                assertEquals(16, next.size)
                assertFalse(prior.copyOf(8).contentEquals(next.copyOf(8)))
                prior = next
            }

            val reopened = Core.open(name, password, pepper, file.readBytes(), null, 4096)
            try {
                assertTrue(Core.query(reopened, "bank"))
                assertEquals("fixture content", Core.getField(reopened, 3).decodeToString())
            } finally { Core.close(reopened) }
        } finally { Core.close(handle); password.fill(0); pepper.fill(0) }
    }

    @Test fun directorySyncRetryRequiresExactReadback() {
        val directory = java.nio.file.Files.createTempDirectory(instrumentation.targetContext.cacheDir.toPath(), "sync-writer").toFile()
        val primary = File(directory, "sample.keptino")
        val bytes = byteArrayOf(13, 14, 15)
        try {
            val transaction = VaultRepair(primary)
            var syncs = 0
            transaction.writeDurably(bytes, sync = {
                if (++syncs == 1) throw IOException("first sync refused")
            })
            assertEquals(2, syncs)
            assertArrayEquals(bytes, primary.readBytes())
            assertThrows(UnverifiedVaultSave::class.java) {
                transaction.writeDurably(bytes, sync = { throw IOException("sync refused") },
                    readBack = { throw IOException("read refused") })
            }
            assertThrows(UnverifiedVaultSave::class.java) {
                transaction.writeDurably(bytes, sync = { throw IOException("sync refused") },
                    readBack = { byteArrayOf(1) })
            }
        } finally { directory.deleteRecursively() }
    }
}
