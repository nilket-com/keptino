package com.keptino.app

import android.view.WindowManager
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.espresso.Espresso
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import java.security.KeyStore
import java.util.UUID
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class EntryHistoryTest {
    @JvmField @Rule val compose = createEmptyComposeRule()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val storage = VaultStorage(context)
    private val name = "history-" + UUID.randomUUID().toString().take(8)
    private val password = "history fixture"
    private val pepper = ByteArray(32) { 42 }
    private val screenshots = InstrumentationRegistry.getArguments().getString("historyScreenshots") == "true"

    private fun fixture(withHistory: Boolean): ByteArray {
        val handle = Core.open(name, password.toByteArray(), pepper, null, null, 4096)
        try {
            fun write(user: String, secret: String): ByteArray {
                Core.query(handle, "mail")
                Core.setField(handle, 1, "mail".toByteArray())
                Core.setField(handle, 2, user.toByteArray())
                Core.setField(handle, 3, secret.toByteArray())
                assertTrue(Core.commit(handle) in 1..2)
                return Core.save(handle)
            }
            val first = write("first", "earliest password")
            if (!withHistory) return first
            assertNotNull(Core.saveHistorySetting(handle, 0, 1, Core.revision(handle), null) { _, _, _ -> })
            write("second", "earlier password")
            return write("latest", "current password")
        } finally { Core.close(handle) }
    }

    private fun open(initial: ByteArray, master: String = password, seed: ByteArray = pepper,
                     check: (ActivityScenario<MainActivity>, VaultViewModel) -> Unit) {
        val credential = DeviceCredential.fromArguments()
        storage.requireUnusedName(name)
        try {
            storage.write(name, initial)
            LegacySettings.write(context, Settings(seed))
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                lateinit var vm: VaultViewModel
                scenario.onActivity {
                    vm = ViewModelProvider(it)[VaultViewModel::class.java]
                    if (screenshots) it.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                input("Vault name", name)
                input("Master password", master)
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(30_000) { vm.unlocked && !vm.busy }
                compose.waitForIdle()
                try { check(scenario, vm) }
                finally {
                    if (screenshots) scenario.onActivity { it.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE) }
                }
            }
        } finally {
            LegacySettings.clear(context)
            context.filesDir.listFiles { file -> file.name.startsWith("$name.") }?.forEach { it.delete() }
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry("keptino-revision-$name") }
        }
    }

    private fun input(label: String, value: String) {
        compose.onNodeWithText(label).performTextReplacement(value)
        Espresso.closeSoftKeyboard()
    }
    private fun click(label: String) = compose.onNodeWithText(label).performClick()
    private fun icon(label: String) = compose.onNodeWithContentDescription(label).performClick()
    private fun confirm(label: String) =
        compose.onNode(hasText(label) and hasAnyAncestor(isDialog())).performClick()

    private fun waitFor(text: String, substring: Boolean = false) = compose.waitUntil(30_000) {
        compose.onAllNodesWithText(text, substring).fetchSemanticsNodes().isNotEmpty()
    }

    private fun history() {
        icon("Vault actions")
        click("History")
    }

    private fun screenshot(name: String) {
        if (!screenshots) return
        compose.waitForIdle()
        val file = java.io.File(context.getExternalFilesDir(null), "$name.png")
        assertTrue(UiDevice.getInstance(instrumentation).takeScreenshot(file))
    }

    @Test fun allSixSettingChangesConfirmTheirConsequencesAndSave() = open(fixture(false)) { _, _ ->
        history()
        waitFor("History · $name")
        screenshot("history-screen")
        var current = HistorySetting.Off
        for (choice in listOf(HistorySetting.On, HistorySetting.Wallets, HistorySetting.On,
            HistorySetting.Off, HistorySetting.Wallets, HistorySetting.Off)) {
            click(choice.label)
            click("Change")
            val warning = HistoryAction.Setting(current, choice, 0u).details
            compose.onNodeWithText(warning).assertIsDisplayed()
            if (current == HistorySetting.On && choice == HistorySetting.Wallets) screenshot("history-setting-dialog")
            confirm("Change")
            waitFor("${choice.label} (current)")
            waitFor("Entry history is now ${choice.description}. Saving the vault. Saved locally")
            current = choice
        }
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Clear change log"))
        click("Clear change log")
        compose.onNodeWithText("Clear the change log?").assertIsDisplayed()
        screenshot("change-log-clear-dialog")
        confirm("Clear change log")
        waitFor("Cleared the change log. Saving the vault. Saved locally")
        compose.onNode(hasScrollAction()).performScrollToNode(hasText("Cleared the change log"))
        compose.onNodeWithText("Cleared the change log").assertExists()
        compose.onNodeWithText("Turned entry history off").assertDoesNotExist()
        Espresso.pressBack()
        compose.onNodeWithText("mail").assertIsDisplayed()
    }

    @Test fun entryCardsMaskSecretsRefuseDraftsAndStageARestoration() = open(fixture(true)) { scenario, vm ->
        click("mail")
        icon("Delete entry")
        compose.onNodeWithText("This deletes its history too.", substring = true).assertIsDisplayed()
        click("Cancel")

        val original = storage.read(name)
        input("Username", "unset")
        click("History")
        click("Clear history")
        confirm("Clear history")
        waitFor("Set or revert your changes before clearing entry history.")
        assertArrayEquals(original, storage.read(name))

        lateinit var cards: List<HistoryCard>
        compose.runOnIdle { cards = vm.entryHistory!!.cards }
        assertEquals(listOf("second", "first"), cards.map { card -> card.fields.first { it.first == 2 }.second })
        fun select(card: HistoryCard) = click("${versionDate(card.time)} · ${card.who}")

        select(cards.first())
        click("Restore")
        waitFor("Set or revert your changes before restoring.")
        Espresso.pressBack()
        click("Revert")
        click("History")
        screenshot("entry-history-screen")
        select(cards.first())
        click("Reveal Password")
        lateinit var revealed: ByteArray
        compose.runOnIdle {
            revealed = vm.revealedHistory!!.second
            assertArrayEquals("earlier password".toByteArray(), revealed)
        }
        select(cards.last())
        assertTrue(revealed.all { it == 0.toByte() })
        click("Reveal Password")
        compose.runOnIdle { revealed = vm.revealedHistory!!.second }
        scenario.moveToState(Lifecycle.State.CREATED)
        scenario.moveToState(Lifecycle.State.RESUMED)
        assertTrue(revealed.all { it == 0.toByte() })
        compose.onNodeWithText("Hide Password").assertDoesNotExist()
        click("Reveal Password")
        compose.runOnIdle { revealed = vm.revealedHistory!!.second }
        Espresso.pressBack()
        assertTrue(revealed.all { it == 0.toByte() })

        click("History")
        select(cards.first())
        click("Restore")
        waitFor("Restored the content of", substring = true)
        compose.onNodeWithText("Username").assertTextContains("second")
        assertArrayEquals(original, storage.read(name))
        icon("Back to vault")
        compose.onNodeWithText("1 set, not saved").assertExists()
        click("Save")
        waitFor("Saved locally")

        click("mail")
        click("History")
        click("Clear history")
        screenshot("entry-history-clear-dialog")
        confirm("Clear history")
        waitFor("Cleared the history of 'mail'. Saving the vault. Saved locally")
        compose.onNodeWithText("History").assertDoesNotExist()
    }

    @Test fun clearAllCommitsAndAChangeIsRefusedOverUnsavedEdits() = open(fixture(true)) { _, _ ->
        click("mail")
        input("Username", "set")
        click("Set entry")
        history()
        click("Off")
        click("Change")
        confirm("Change")
        waitFor("Save or discard your changes before changing entry history.")
        icon("Back")
        click("Save")
        waitFor("Saved locally")
        history()
        click("Clear all history")
        compose.onNodeWithText("Clear the history of every entry?").assertIsDisplayed()
        screenshot("all-history-clear-dialog")
        confirm("Clear all history")
        waitFor("Cleared all entry history. Saving the vault. Saved locally")
        icon("Back")
        click("mail")
        compose.onNodeWithText("History").assertDoesNotExist()
    }

    @Test fun restoreRefusesUnsettledVersionsAndOpeningHistoryMasksTheVersion() {
        val base = fixture(true)
        fun branch(): Long = Core.open(name, password.toByteArray(), pepper, base, null, 4096)
        fun edit(handle: Long, value: String): ByteArray {
            assertTrue(Core.query(handle, "mail"))
            Core.setField(handle, 3, value.toByteArray())
            assertEquals(1, Core.commit(handle))
            return Core.save(handle)
        }
        val local = branch()
        val remote = branch()
        lateinit var merged: ByteArray
        try {
            edit(local, "local password")
            val other = edit(remote, "peer password")
            Core.mergeAndSave(local, arrayOf(other), 0, null) { bytes, _, _, _ -> merged = bytes }
        } finally {
            Core.close(local)
            Core.close(remote)
        }
        open(merged) { _, vm ->
            click("mail")
            lateinit var version: EntryVersion
            compose.runOnIdle { version = vm.siblings.first() }
            val label = if (version.thisDevice) "${version.date} · this device" else version.date
            compose.onAllNodesWithText(label).onFirst().performClick()
            click("Reveal Password")
            lateinit var revealed: ByteArray
            compose.runOnIdle { revealed = vm.revealedSibling!!.second }
            click("History")
            assertTrue(revealed.all { it == 0.toByte() })
            lateinit var card: HistoryCard
            compose.runOnIdle { card = vm.entryHistory!!.cards.first() }
            click("${versionDate(card.time)} · ${card.who}")
            click("Restore")
            waitFor("Settle the versions of 'mail' before restoring.")
            assertArrayEquals(merged, storage.read(name))
        }
    }

    @Test fun damagedLogSettingAndEntryShowTheirOwnRefusals() {
        // Generated by android-vault damage-history-fixture from linux-debug-history.keptino.
        val bytes = instrumentation.context.assets.open("android-debug-damaged-history.keptino").use { it.readBytes() }
        val seed = "3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        open(bytes, "correct horse battery staple", seed) { _, _ ->
            history()
            compose.onNodeWithText(DAMAGED_HISTORY_SETTING).assertIsDisplayed()
            compose.onNode(hasScrollAction()).performScrollToNode(hasText("This vault's change log is from a later Keptino or damaged."))
            compose.onNodeWithText("This vault's change log is from a later Keptino or damaged.").assertIsDisplayed()
            icon("Back")
            click("login")
            click("History")
            compose.onNodeWithText("This entry's history is from a later Keptino or damaged.").assertIsDisplayed()
            compose.onNodeWithText("Clear history").assertIsDisplayed()
            icon("Back")
            icon("Back to vault")
            click("wallet")
            click("History")
            compose.onNodeWithText("$DAMAGED_HISTORY_SETTING Change it in History.").assertIsDisplayed()
            compose.onNodeWithText("Clear history").assertDoesNotExist()
        }
    }
}
