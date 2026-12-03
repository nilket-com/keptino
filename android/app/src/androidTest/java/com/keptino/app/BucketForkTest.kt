package com.keptino.app

import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso.closeSoftKeyboard
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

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
        compose.onNodeWithText(label).performScrollTo().performTextReplacement(value)
        closeSoftKeyboard()
    }
    private fun click(label: String) = compose.onNodeWithText(label).performScrollTo().performClick()
    private fun waitFor(text: String) = compose.waitUntil(45_000) {
        compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes(atLeastOneRootRequired = false).isNotEmpty()
    }
    private fun fork(foreign: Boolean, secondVault: Boolean = false, check: (ByteArray, BucketProfile, ByteArray) -> Unit) {
        val settings = S3Fixture.settings(pepper)
        val profile = settings.default!!
        val remote = S3Remote(profile)
        val base = save(null, "base")
        val local = save(base, "device-only entry")
        val winner = save(save(if (foreign) null else base, "bucket-only entry"), "another entry")
        val targets = mutableSetOf(profile.name)
        if (secondVault) {
            val other = settings.profiles.single { it.provider == "r2" }
            targets.add(other.name)
            val bucket = S3Remote(other)
            assertTrue(bucket.put(name, save(save(null, "separate vault"), "different salt"), bucket.fetch(name)))
        }
        val enabled = settings.copy(selections = mapOf(name to targets))
        BucketSync(name, enabled, storage).enable(profile, base) { true }
        assertTrue(remote.put(name, winner, remote.fetch(name)))
        storage.acceptRevision(name, BucketStamp.of(local).revision) { storage.write(name, local) }
        LegacySettings.write(context, enabled)
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                waitFor("Vault name")
                input("Vault name", name)
                input("Master password", password)
                click("Unlock")
                credential.enterPin()
                check(local, profile, winner)
            }
        } finally { LegacySettings.clear(context) }
    }

    @Test fun oneUnlockKeepsTheDisplacedCopyUntilItHasANewName() = fork(false) { local, profile, winner ->
        waitFor("Opened the newest copy")
        compose.onNodeWithText("bucket-only entry").assertExists()
        assertArrayEquals(winner, storage.read(name))
        val stamp = BucketStamp.of(local)
        assertEquals(stamp, storage.displacedStamp(name))
        compose.onNodeWithContentDescription("Vault actions").performClick()
        compose.onNodeWithText("Storage").performClick()
        waitFor("Displaced copy")
        compose.onNodeWithText(stamp.digest).assertExists()
        fun keep(fresh: String) {
            click("Keep as a new vault")
            compose.onNodeWithText("New vault name").performTextReplacement(fresh)
            closeSoftKeyboard()
            compose.onNodeWithText("Keep").performClick()
            credential.enterPin()
        }
        keep(name)
        waitFor("Storage switches already exist")
        assertEquals(stamp, storage.displacedStamp(name))
        assertArrayEquals(winner, storage.read(name))
        val fresh = "$name-kept"
        keep(fresh)
        credential.enterPin()
        waitFor("Kept as $fresh")
        assertNull(storage.displacedStamp(name))
        assertArrayEquals(local, storage.read(fresh))
        assertArrayEquals(winner, storage.read(name))
        assertEquals(BucketStamp.of(winner).revision, storage.revisionFloor(name))
        assertNull(S3Remote(profile).fetch(fresh).bytes)
        compose.onNodeWithContentDescription("Back").performScrollTo().performClick()
        compose.onNodeWithContentDescription("Lock").performClick()
        input("Vault name", fresh)
        input("Master password", password)
        click("Unlock")
        credential.enterPin()
        waitFor("device-only entry")
        compose.onNodeWithContentDescription("Vault actions").performClick()
        compose.onNodeWithText("Storage").performClick()
        compose.onNodeWithContentDescription("Sync ${profile.displayName}").performScrollTo().assertIsOff()
    }

    @Test fun choosingTheRankedWinnerBesideAnotherVaultRetainsTheDeviceCopy() = fork(false, secondVault = true) { local, profile, winner ->
        waitFor("Cancel choice")
        input("Master password", password)
        compose.onNodeWithText("Open ${profile.displayName} ·", substring = true).performScrollTo().performClick()
        credential.enterPin()
        waitFor("bucket-only entry")
        assertArrayEquals(winner, storage.read(name))
        assertEquals(BucketStamp.of(local), storage.displacedStamp(name))
    }

    @Test fun differentVaultShowsTheChoiceInPlaceOfUnlock() = fork(true) { local, profile, winner ->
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
}
