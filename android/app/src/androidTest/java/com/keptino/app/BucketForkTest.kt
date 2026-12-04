package com.keptino.app

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.closeSoftKeyboard
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID
import java.util.zip.ZipInputStream

@RunWith(AndroidJUnit4::class)
class BucketForkTest {
    @JvmField @Rule val compose = createEmptyComposeRule()
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val storage = VaultStorage(context)
    private val name = "fork-" + UUID.randomUUID()
    private val password = "bucket test"
    private val pepper = ByteArray(32)
    private val credential = DeviceCredential.fromArguments()

    private fun save(base: ByteArray?, entry: String): ByteArray {
        val handle = Core.open(name, password.toByteArray(), pepper, base, null, 4096)
        try {
            Core.setField(handle, 1, entry.toByteArray())
            Core.commit(handle)
            return Core.save(handle)
        } finally { Core.close(handle) }
    }
    private fun input(label: String, value: String) {
        compose.onNodeWithText(label).scrollIfNeeded().performTextReplacement(value)
        closeSoftKeyboard()
    }
    private fun SemanticsNodeInteraction.scrollIfNeeded(): SemanticsNodeInteraction {
        if (!isDisplayed()) performScrollTo()
        return this
    }
    private fun click(label: String) = compose.onNodeWithText(label).scrollIfNeeded().performClick()
    private fun waitFor(text: String) = compose.waitUntil(45_000) {
        compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes(atLeastOneRootRequired = false).isNotEmpty()
    }

    @Test fun rustFsKeepsTheRecoveredGuardUntilTheSavedCopyIsReadFresh() = kotlinx.coroutines.runBlocking {
        val settings = S3Fixture.settings(pepper)
        val profile = checkNotNull(settings.default)
        val remote = S3Remote(profile)
        val local = save(null, "local")
        val other = rekeyFixturePassword(name, save(local, "bucket"), password.toByteArray(), "different password".toByteArray(), pepper)
        assertTrue(remote.put(name, other, remote.fetch(name)))
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        val evidenceFile = File(storage.file(name).path + ".merge")
        evidenceFile.writeText("damaged")
        val offline = settings.copy(selections = mapOf(name to emptySet()))
        val group = BucketSync(name, offline, storage)
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(name, local))
        group.settleMerge(local) { true }
        assertTrue(evidenceFile.exists())

        group.update(settings.copy(selections = mapOf(name to setOf(profile.name))))
        val decision = group.inspect(local, BucketStamp.of(local).revision, false) { true }
        assertEquals(listOf(BucketStamp.of(local)), decision.choices.map(BucketChoice::stamp))
        group.opened(decision.choices.single(), decision, false, false)
        group.publishAll(local) { true }
        assertArrayEquals(other, remote.fetch(name).bytes)
        group.settleMerge(local) { true }
        assertTrue(evidenceFile.exists())

        // Simulate restoring the bucket from the device copy before continuing.
        assertTrue(remote.put(name, local, remote.fetch(name)))
        group.enable(profile, local) { true }
        assertFalse(evidenceFile.exists())
        evidenceFile.writeText("damaged again")
        assertEquals(RECOVERED_MERGE_EVIDENCE, storage.reconcileMerge(name, local))
        val handle = Core.open(name, password.toByteArray(), pepper, local, null, 4096)
        val successor = try { storage.save(name, handle, BucketStamp.of(local).revision) }
            finally { Core.close(handle) }
        group.publishAll(successor) { true }
        assertArrayEquals(successor, remote.fetch(name).bytes)
        assertTrue(evidenceFile.exists())
        group.settleMerge(successor) { true }
        assertFalse(evidenceFile.exists())
    }
    private fun fork(foreign: Boolean, secondVault: Boolean = false, nameClash: Boolean = false,
                     check: (ByteArray, BucketProfile, ByteArray, VaultViewModel) -> Unit) {
        val settings = S3Fixture.settings(pepper)
        val profile = settings.default!!
        val remote = S3Remote(profile)
        val base = save(null, "base")
        val local = save(base, if (nameClash) "same name" else "device-only entry")
        val winner = save(save(if (foreign) null else base, if (nameClash) "same name" else "bucket-only entry"), "another entry")
        val targets = mutableSetOf(profile.name)
        if (secondVault || nameClash) {
            val other = settings.profiles.single { it.provider == "r2" }
            targets.add(other.name)
            val bucket = S3Remote(other)
            val copy = if (nameClash) local else save(save(null, "separate vault"), "different salt")
            assertTrue(bucket.put(name, copy, bucket.fetch(name)))
        }
        val enabled = settings.copy(selections = mapOf(name to targets))
        BucketSync(name, enabled, storage).enable(profile, base) { true }
        assertTrue(remote.put(name, winner, remote.fetch(name)))
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        withSession(enabled) { _, vm -> check(local, profile, winner, vm) }
    }

    private fun withSession(settings: Settings, check: (ActivityScenario<MainActivity>, VaultViewModel) -> Unit) {
        LegacySettings.write(context, settings)
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                lateinit var vm: VaultViewModel
                scenario.onActivity { vm = ViewModelProvider(it)[VaultViewModel::class.java] }
                waitFor("Vault name")
                input("Vault name", name)
                input("Master password", password)
                click("Unlock")
                credential.enterPin()
                check(scenario, vm)
            }
        } finally { LegacySettings.clear(context) }
    }

    private fun icon(label: String) = compose.onNodeWithContentDescription(label).scrollIfNeeded().performClick()

    private fun showStorage() {
        icon("Vault actions")
        compose.onNodeWithText("Storage").performClick()
        waitFor("Storage")
    }

    private fun finishSave() = compose.waitUntil(45_000) {
        compose.onAllNodesWithText("Saved locally", substring = true)
            .fetchSemanticsNodes(atLeastOneRootRequired = false).isNotEmpty()
    }

    @Test fun unlockMergesBothCopiesWithoutWritingTheBucket() = fork(false) { local, profile, winner, _ ->
        waitFor("Merged with")
        compose.onNodeWithText("device-only entry").assertExists()
        compose.onNodeWithText("bucket-only entry").assertExists()
        assertArrayEquals(local, java.io.File(storage.file(name).path + ".1").readBytes())
        assertArrayEquals(winner, S3Remote(profile).fetch(name).bytes)
        assertNull(storage.displacedStamp(name))
        val combined = storage.read(name)!!
        val record = storage.bucketRecords(name).getValue(profile.name)
        assertEquals(BucketStamp.of(winner).digest, record.verified)
        assertEquals(BucketStamp.of(winner).revision + 1uL, storage.revisionFloor(name))
        compose.onNodeWithContentDescription("Lock").performClick()
        input("Master password", password)
        click("Unlock")
        credential.enterPin()
        waitFor("device-only entry")
        assertArrayEquals(combined, storage.read(name))
        assertNull(storage.displacedStamp(name))
    }

    @Test fun storageMergesACopyUnderAnotherPasswordAndKeepsTheChosenProtection() = crossPasswordMerge(keepPeer = true)

    @Test fun storageHidesMergeForTheSameInputAfterKeepingDeviceProtection() = crossPasswordMerge(keepPeer = false)

    private fun crossPasswordMerge(keepPeer: Boolean) {
        val settings = S3Fixture.settings(pepper)
        val profile = settings.default!!
        val remote = S3Remote(profile)
        val base = save(null, "base")
        val local = save(base, "device-only entry")
        val changed = "changed bucket password"
        val peer = rekeyFixturePassword(name, save(base, "bucket-only entry"), password.toByteArray(), changed.toByteArray(), pepper)
        val enabled = settings.copy(selections = mapOf(name to setOf(profile.name)))
        BucketSync(name, enabled, storage).enable(profile, base) { true }
        assertTrue(remote.put(name, peer, remote.fetch(name)))
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        withSession(enabled) { scenario, vm ->
            waitFor("Cancel choice")
            input("Master password", password)
            compose.onNodeWithText("Open local copy ·", substring = true).performScrollTo().performClick()
            credential.enterPin()
            waitFor("device-only entry")
            showStorage()
            fun openMerge() {
                click("Merge with this copy")
                waitFor("Password for this copy")
                input("Password for this copy", changed)
                click("Open")
                credential.enterPin()
                waitFor("Keep this copy's")
            }
            openMerge()
            if (keepPeer) {
                val canceled = compose.runOnIdle { (vm.crossMerge as CrossMergeDialog.Choose).copy }
                scenario.moveToState(Lifecycle.State.CREATED)
                assertThrows(RuntimeException::class.java) { Core.protectionOf(canceled) }
                assertArrayEquals(local, storage.read(name))
                scenario.moveToState(Lifecycle.State.RESUMED)
                if (!compose.runOnIdle { vm.storagePanel }) showStorage()
                openMerge()
            }
            click(if (keepPeer) "Keep this copy's" else "Keep this device's")
            waitFor("Save to upload it")
            compose.onNodeWithText("Merge with this copy").assertDoesNotExist()
            if (!keepPeer) {
                compose.onNodeWithContentDescription("Back").performClick()
                showStorage()
                compose.onNodeWithText("Merge with this copy").assertDoesNotExist()
            }
            assertArrayEquals(peer, remote.fetch(name).bytes)
            assertArrayEquals(local, File(storage.file(name).path + ".1").readBytes())
            val combined = checkNotNull(storage.read(name))
            assertEquals(BucketStamp.of(if (keepPeer) peer else local).salt, BucketStamp.of(combined).salt)
            val h = Core.open(name, (if (keepPeer) changed else password).toByteArray(), pepper, combined, null, 4096)
            try {
                assertTrue(Core.listRows(h).asList().containsAll(listOf("device-only entry", "bucket-only entry")))
            } finally { Core.close(h) }
            if (!keepPeer) {
                val nextPeer = rekeyFixturePassword(name, save(base, "new bucket entry"), password.toByteArray(), changed.toByteArray(), pepper)
                assertTrue(remote.put(name, nextPeer, remote.fetch(name)))
                click("Retry pending buckets")
                waitFor("Merge with this copy")
                assertArrayEquals(nextPeer, remote.fetch(name).bytes)
            }
        }
    }

    @Test fun holdKeepsThePhoneEvenWhenTheBucketRanksFirst() = fork(false, nameClash = true) { local, profile, winner, vm ->
        waitFor("Rename one, then save.")
        compose.onNodeWithText("same name").assertExists()
        compose.onNodeWithText("another entry").assertDoesNotExist()
        assertArrayEquals(local, storage.read(name))
        assertArrayEquals(winner, S3Remote(profile).fetch(name).bytes)
        assertNull(storage.displacedStamp(name))
        showStorage()
        assertTrue(compose.onAllNodesWithText("More than one entry", substring = true).fetchSemanticsNodes().isNotEmpty())
        compose.onNodeWithText("Open bucket copy").assertExists()
        compose.onNodeWithText("Replace bucket copy").assertExists()
        val alias = compose.runOnIdle {
            val held = vm.bucketRows.single { it.profile == profile }
            assertEquals(BucketStatus.Conflict, held.status)
            assertTrue(held.detail.contains("same name"))
            val alias = vm.bucketRows.single { it.profile.provider == "r2" }
            assertEquals(BucketStatus.Synced, alias.status)
            assertFalse(vm.canReplaceBucket(alias.profile))
            alias.profile
        }
        assertArrayEquals(local, S3Remote(alias).fetch(name).bytes)
        icon("Back")
        click("same name")
        click("Rename")
        input("New entry name", "phone copy")
        click("Confirm")
        waitFor("phone copy")
        assertArrayEquals(local, storage.read(name))
        icon("Back to vault")
        compose.onNodeWithText("same name").assertDoesNotExist()
        click("Save")
        finishSave()
        waitFor("Merged with")
        compose.onNodeWithText("phone copy").assertExists()
        compose.onNodeWithText("same name").assertExists()
        compose.onNodeWithText("another entry").assertExists()
        assertArrayEquals(storage.read(name), S3Remote(profile).fetch(name).bytes)
    }

    @Test fun choosingTheRankedWinnerBesideAnotherVaultRetainsTheDeviceCopy() = fork(false, secondVault = true) { local, profile, winner, _ ->
        waitFor("Cancel choice")
        input("Master password", password)
        compose.onNodeWithText("Open ${profile.displayName} ·", substring = true).performScrollTo().performClick()
        credential.enterPin()
        waitFor("bucket-only entry")
        assertArrayEquals(winner, storage.read(name))
        assertEquals(BucketStamp.of(local), storage.displacedStamp(name))
    }

    @Test fun differentVaultShowsTheChoiceInPlaceOfUnlock() = fork(true) { local, profile, winner, _ ->
        waitFor("Cancel choice")
        compose.onNodeWithText("Unlock").assertDoesNotExist()
        assertArrayEquals(local, storage.read(name))
        input("Master password", password)
        compose.onNodeWithText("Open ${profile.displayName} ·", substring = true).performScrollTo().performClick()
        credential.enterPin()
        waitFor("bucket-only entry")
        assertArrayEquals(winner, storage.read(name))
        assertNull(storage.displacedStamp(name))
    }

    private fun fallbackFixture(): Map<String, ByteArray> {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        return ZipInputStream(instrumentation.context.assets.open("adr-0097-fallback.zip")).use { zip ->
            buildMap {
                while (true) {
                    val entry = zip.nextEntry ?: break
                    put(entry.name, zip.readBytes())
                    zip.closeEntry()
                }
            }
        }
    }

    private fun putFixture(profile: BucketProfile, bytes: ByteArray) {
        val remote = S3Remote(profile)
        assertTrue(remote.put(name, bytes, remote.fetch(name)))
    }

    @Test fun partialUnlockNamesOnlyTheBucketThatMerged() = partialMergeReport(atUnlock = true)

    @Test fun partialSaveNamesOnlyTheBucketThatMerged() = partialMergeReport(atUnlock = false)

    private fun partialMergeReport(atUnlock: Boolean) {
        val copies = fallbackFixture()
        val base = copies.getValue("base")
        val first = copies.getValue("first")
        val winner = copies.getValue("winner")
        val settings = S3Fixture.settings(pepper)
        val b2 = settings.default!!
        val r2 = settings.profiles.single { it.provider == "r2" }
        val enabled = settings.copy(selections = mapOf(name to setOf(b2.name, r2.name)))
        val group = BucketSync(name, enabled, storage)
        for (profile in listOf(b2, r2)) group.enable(profile, base) { true }
        val local = if (atUnlock) save(base, "phone side") else base
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        if (atUnlock) {
            putFixture(b2, first)
            putFixture(r2, winner)
        }
        withSession(enabled) { _, vm ->
            if (!atUnlock) {
                waitFor("Opened local database")
                putFixture(b2, first)
                putFixture(r2, winner)
                click("Save")
                finishSave()
            }
            compose.waitUntil(45_000) { compose.runOnIdle { !vm.busy } }
            compose.runOnIdle {
                assertTrue(vm.status, vm.status.startsWith("Merged with ${r2.displayName}"))
                assertFalse(vm.status, vm.status.contains(b2.displayName))
                assertNull(vm.reviewChoice(b2))
            }
            compose.onNodeWithText("authenticated fallback").assertExists()
            assertArrayEquals(first, S3Remote(b2).fetch(name).bytes)
            assertArrayEquals(if (atUnlock) winner else storage.read(name), S3Remote(r2).fetch(name).bytes)
        }
    }

    @Test fun soleAuthenticatedCopyDisplacesThePhoneAndPausesUploads() {
        val copies = fallbackFixture()
        val local = copies.getValue("local")
        val first = copies.getValue("first")
        val winner = copies.getValue("winner")
        val settings = S3Fixture.settings(pepper)
        val b2 = settings.default!!
        val r2 = settings.profiles.single { it.provider == "r2" }
        val enabled = settings.copy(selections = mapOf(name to setOf(b2.name, r2.name)))
        val group = BucketSync(name, enabled, storage)
        for (profile in listOf(b2, r2)) group.enable(profile, copies.getValue("base")) { true }
        assertEquals(Core.protection(local), Core.protection(winner))
        assertEquals(Core.protection(first), Core.protection(winner))
        assertThrows(UnreadableCopy::class.java) { Core.open(name, password.toByteArray(), pepper, local, null, 4096) }
        assertThrows(UnreadableCopy::class.java) { Core.open(name, password.toByteArray(), pepper, first, null, 4096) }
        putFixture(b2, first)
        putFixture(r2, winner)
        storage.acceptRevision(name, 2uL) { storage.write(name, local) }
        withSession(enabled) { _, vm ->
            waitFor("Uploads paused")
            compose.onNodeWithText("authenticated fallback").assertExists()
            assertArrayEquals(winner, storage.read(name))
            assertEquals(BucketStamp.of(local), storage.displacedStamp(name))
            compose.runOnIdle {
                assertNull(vm.reviewChoice(b2))
                assertFalse(vm.canReplaceBucket(b2))
            }
            click("Save")
            waitFor("Saved locally. Uploads paused")
            assertArrayEquals(first, S3Remote(b2).fetch(name).bytes)
            assertArrayEquals(winner, S3Remote(r2).fetch(name).bytes)
        }
    }

    @Test fun storagePanelMergesAndRemovesThePinnedDisplacedCopy() {
        val base = save(null, "base")
        val local = save(base, "phone edit")
        val displaced = save(base, "displaced edit")
        val settings = S3Fixture.settings(pepper).copy(selections = mapOf(name to emptySet()))
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        File(storage.file(name).path + ".displaced").writeBytes(displaced)
        withSession(settings) { _, _ ->
            waitFor("phone edit")
            showStorage()
            waitFor("Displaced copy")
            click("Merge into this vault")
            waitFor("Merged with the displaced copy")
            compose.onNodeWithText("Displaced copy").assertDoesNotExist()
            assertNull(storage.displacedStamp(name))
            assertArrayEquals(local, File(storage.file(name).path + ".1").readBytes())
            icon("Back")
            waitFor("displaced edit")
            compose.onNodeWithText("phone edit").assertExists()
        }
    }

    @Test fun siblingCardsWipeOnSwitchStopAndCloseAndSettlementIsDirty() {
        fun version(base: ByteArray?, secret: String, local: Boolean): ByteArray {
            val handle = Core.open(name, password.toByteArray(), pepper, base, null, 4096)
            try {
                if (base == null) Core.setField(handle, 1, "shared login".toByteArray())
                else assertTrue(Core.query(handle, "shared login"))
                Core.setField(handle, 3, secret.toByteArray())
                Core.setField(handle, 4, ("pin for " + secret).toByteArray())
                assertEquals(if (base == null) 2 else 1, Core.commit(handle))
                return if (local) storage.save(name, handle, Core.revision(handle).toULong()) else Core.save(handle)
            } finally { Core.close(handle) }
        }

        val base = version(null, "base password", false)
        val settings = S3Fixture.settings(pepper)
        val bucket = settings.default!!
        val enabled = settings.copy(selections = mapOf(name to setOf(bucket.name)))
        val remote = S3Remote(bucket)
        BucketSync(name, enabled, storage).enable(bucket, base) { true }
        val local = version(base, "phone password", true)
        val peer = version(base, "bucket password", false)
        assertTrue(remote.put(name, peer, remote.fetch(name)))
        assertArrayEquals(local, storage.read(name))
        withSession(enabled) { scenario, vm ->
            waitFor("Merged with")
            click("shared login")
            val cards = compose.runOnIdle {
                assertFalse(vm.dirty)
                assertNull(vm.revealedSibling)
                vm.siblings.associate { it.thisDevice to if (it.thisDevice) "${it.date} · this device" else it.date }
            }
            val deviceCard = cards.getValue(true)
            val bucketCard = cards.getValue(false)
            fun reveal(expected: String): ByteArray {
                click("Reveal Password")
                compose.onNodeWithText(expected).assertDoesNotExist()
                return compose.runOnIdle {
                    val (field, bytes) = checkNotNull(vm.revealedSibling)
                    assertEquals(3, field)
                    assertArrayEquals(expected.toByteArray(), bytes)
                    bytes
                }
            }
            fun assertWiped(bytes: ByteArray) = compose.runOnIdle {
                assertTrue(bytes.all { it == 0.toByte() })
                assertNull(vm.revealedSibling)
            }
            click(deviceCard)
            val switched = reveal("phone password")
            click(bucketCard)
            assertWiped(switched)
            val stopped = reveal("bucket password")
            scenario.moveToState(Lifecycle.State.CREATED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            assertWiped(stopped)
            val closed = reveal("bucket password")
            icon("Back to vault")
            assertWiped(closed)
            click("shared login")
            icon("Delete entry")
            compose.onNodeWithText("This deletes its other versions too.", substring = true).assertExists()
            click("Cancel")
            click(deviceCard)
            click("Keep as a new entry")
            input("New entry name", "phone version")
            click("Keep")
            waitFor("Entry version set")
            compose.runOnIdle { assertTrue(vm.dirty); assertTrue(vm.siblings.isEmpty()) }
            icon("Back to vault")
            compose.onNodeWithText("phone version").assertExists()
            compose.onNodeWithText("shared login").assertExists()
        }
    }

}
