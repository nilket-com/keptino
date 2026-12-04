package com.keptino.app

import android.os.Process
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class VaultRepairTest {
    private val instrument = InstrumentationRegistry.getInstrumentation()
    private val storage = VaultStorage(instrument.targetContext)
    private val fixture get() = instrument.context.assets.open("linux-debug-unmarked.keptino").use { it.readBytes() }
    private val crashName get() = checkNotNull(InstrumentationRegistry.getArguments().getString("repairName"))

    @Test fun canonicalReadGuardAndRepeatedDamage() {
        val name = "repair-" + UUID.randomUUID()
        val path = storage.file(name)
        val original = fixture
        val damaged = original.clone().also { it[0] = (it[0].toInt() xor 1).toByte() }
        storage.write(name, damaged)
        val first = storage.observed(name)!!
        assertTrue(first.repaired)
        assertArrayEquals(original, first.candidate)
        assertArrayEquals(damaged, path.readBytes())
        // A same-revision replacement has another inode.
        storage.write(name, damaged)
        assertThrows(IllegalStateException::class.java) { storage.finishRepair(name, first, original, true) }
        storage.finishRepair(name, storage.observed(name), original, true)
        assertArrayEquals(original, path.readBytes())
        assertFalse(File(path.path + ".1").exists())
        for (i in 1..2) {
            val bad = ByteArray(365) { i.toByte() }
            storage.write(name, bad)
            val observed = storage.observed(name)!!
            assertTrue(observed.damaged)
            storage.finishRepair(name, observed, original, false)
            assertArrayEquals(bad, File(path.path + if (i == 1) ".damaged" else ".damaged.2").readBytes())
            assertArrayEquals(original, path.readBytes())
        }
        assertArrayEquals(ByteArray(365) { 1 }, File(path.path + ".damaged").readBytes())
        // A failure before the rename leaves the original file intact.
        val dir = java.nio.file.Files.createTempDirectory(path.parentFile!!.toPath(), "repair").toFile()
        val primary = File(dir, "local.keptino")
        primary.writeBytes(damaged)
        val repair = VaultRepair(primary)
        val saved = repair.snapshot()!!
        try {
            android.system.Os.chmod(dir.path, 320) // 0500
            assertTrue(repair.repair(saved).contains("recovered in memory"))
            assertArrayEquals(damaged, primary.readBytes())
        } finally { android.system.Os.chmod(dir.path, 448) } // 0700
        val uncertain = assertThrows(java.io.IOException::class.java) {
            repair.repair(saved) { throw java.io.IOException("read-back failed") }
        }
        assertTrue(uncertain.message!!.contains("Unlock again"))
        assertArrayEquals(original, primary.readBytes())
        assertTrue(dir.deleteRecursively())
        assertEquals(0uL, storage.revisionFloor(name))
    }

    // The host expects this instrumentation process to die. No second fetch
    // or test callback runs between the durable rename and process death.
    @Test fun killAfterMovingPrimary() {
        val name = crashName
        storage.write(name, "saved edits".toByteArray())
        val path = storage.file(name)
        val original = storage.observed(name)!!
        VaultRepair(path).keepDamaged(original, fixture) { Process.killProcess(Process.myPid()) }
        fail("test process survived the archive rename")
    }

    @Test fun finishInterruptedInstallOffline() {
        val name = crashName
        val path = storage.file(name)
        assertFalse(path.exists())
        assertThrows(IllegalStateException::class.java) { storage.requireUnusedName(name) }
        assertArrayEquals("saved edits".toByteArray(), File(path.path + ".damaged").readBytes())
        val reopened = storage.observed(name)!!
        assertArrayEquals(fixture, reopened.bytes)
        assertArrayEquals(fixture, path.readBytes())
        assertFalse(File(path.path + ".install").exists())
        assertTrue(storage.bucketRecords(name).isEmpty())
        assertEquals(0uL, storage.revisionFloor(name))
    }

    @Test fun frameworkBackupReadRefusalsAndLostStage() {
        val dir = java.nio.file.Files.createTempDirectory(instrument.targetContext.cacheDir.toPath(), "recover").toFile()
        val primary = File(dir, "main.keptino")
        val repair = VaultRepair(primary)
        val original = fixture
        try {
            // AtomicFile restores .bak and discards an interrupted .new.
            primary.writeText("interrupted")
            File(primary.path + ".bak").writeBytes(original)
            File(primary.path + ".new").writeText("uncommitted")
            assertArrayEquals(original, repair.snapshot()!!.candidate)
            assertFalse(File(primary.path + ".bak").exists())
            assertFalse(File(primary.path + ".new").exists())
            android.system.Os.chmod(primary.path, 0)
            try {
                assertThrows(java.io.IOException::class.java) { repair.snapshot() }
            } finally { android.system.Os.chmod(primary.path, 384) } // 0600
            assertArrayEquals(original, primary.readBytes())
            assertTrue(primary.delete())
            assertTrue(primary.mkdir())
            assertThrows(IllegalStateException::class.java) { repair.snapshot() }
            assertTrue(primary.delete())

            // Storage lost the staged copy after the damaged file moved.
            val edits = "saved edits".toByteArray()
            primary.writeBytes(edits)
            assertThrows(java.io.IOException::class.java) {
                repair.keepDamaged(repair.snapshot()!!, original) { throw java.io.IOException("interrupted") }
            }
            assertTrue(File(primary.path + ".install.data").delete())
            val refusal = assertThrows(java.io.IOException::class.java) { VaultRepair(primary).resume() }
            assertTrue(refusal.message!!.contains("needs the bucket"))
            assertArrayEquals(edits, primary.readBytes())
        } finally { dir.deleteRecursively() }
    }
}
