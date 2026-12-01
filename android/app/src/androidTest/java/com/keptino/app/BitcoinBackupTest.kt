package com.keptino.app

import android.content.ClipData
import android.content.ClipboardManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test

class BitcoinBackupTest {
    @JvmField @Rule val compose = createEmptyComposeRule()

    @Test fun busyBackupRowsDisableEditAndReveal() {
        val busy = mutableStateOf(true)
        val calls = mutableListOf<String>()
        ActivityScenario.launch(ComponentActivity::class.java).use { scenario ->
            scenario.onActivity { activity -> activity.setContent {
                Column {
                    for (field in BackupSecret.entries) BackupRow(field, !busy.value,
                        { calls += "Edit ${it.label}" }, { calls += "Reveal ${it.label}" })
                }
            } }
            for (field in BackupSecret.entries) for (action in listOf("Edit", "Reveal")) {
                val icon = compose.onNodeWithContentDescription("$action ${field.label}")
                icon.assertIsNotEnabled().performTouchInput { click() }
            }
            compose.runOnIdle { assertTrue(calls.isEmpty()); busy.value = false }
            for (field in BackupSecret.entries) for (action in listOf("Edit", "Reveal")) {
                val label = "$action ${field.label}"
                compose.onNodeWithContentDescription(label).assertIsEnabled().performClick()
                compose.runOnIdle { assertEquals(label, calls.last()) }
            }
        }
    }

    @Test fun generateAndInspectUseTheSealedWorkingEntry() {
        val phrase = List(11) { "abandon" }.plus("about").joinToString(" ")
        val h = Core.open("inspect", byteArrayOf(1), ByteArray(32), null, null, 4096)
        try {
            assertThrows(RuntimeException::class.java) { Core.generateRecoveryPhrase(h, 12, false) }
            assertThrows(RuntimeException::class.java) { Core.inspectBitcoin(h) }
            Core.setField(h, 10, "bitcoin".toByteArray())
            assertThrows(RuntimeException::class.java) { Core.inspectBitcoin(h) }
            assertThrows(RuntimeException::class.java) { Core.generateRecoveryPhrase(h, 15, false) }
            for (id in listOf(3, 11, 12)) {
                Core.setField(h, id, "original".toByteArray())
                assertTrue(Core.holdsBackup(h))
                assertThrows(RuntimeException::class.java) { Core.generateRecoveryPhrase(h, 12, true) }
                assertArrayEquals("original".toByteArray(), Core.getField(h, id))
                Core.setField(h, id, byteArrayOf())
            }
            Core.setField(h, 1, "Original".toByteArray())
            Core.setField(h, 3, phrase.toByteArray())
            Core.setField(h, 4, "  Café  ".toByteArray())
            Core.setField(h, 11, "raw(deadbeef)".toByteArray())
            Core.setField(h, 12, "deadbeef".toByteArray())
            Core.setField(h, 13, "m/86'/1'/2'".toByteArray())
            assertEquals(2, Core.commit(h))
            val tap = Core.inspectBitcoin(h)
            assertEquals("Taproot (BIP86), testnet, account 2", tap.account)
            assertTrue(tap.withPassphrase)
            assertFalse(tap.assumedPath)
            assertTrue(tap.receive.all { it.startsWith("tb1p") })
            assertEquals("mismatch", tap.fingerprintState)
            assertEquals("unsupported", tap.descriptorState)
            assertThrows(RuntimeException::class.java) { Core.fillBitcoinField(h, 12, tap.fingerprint) }
            Core.setField(h, 13, "m/44'/0'/0'".toByteArray())
            assertThrows(RuntimeException::class.java) { Core.inspectBitcoin(h) }
            Core.setField(h, 3, "badword".toByteArray())
            val failure = assertThrows(RuntimeException::class.java) { Core.inspectBitcoin(h) }
            assertFalse(failure.message.orEmpty().contains("badword"))
            assertTrue(Core.query(h, "Original"))
            for (count in listOf(12, 24)) {
                assertTrue(Core.generateRecoveryPhrase(h, count, false))
                assertEquals("$count words, checksum correct", Core.bitcoinCheck(h, 3)?.message)
                for (id in listOf(1, 4, 11, 12, 13)) assertEquals(0, Core.getField(h, id).size)
                assertTrue(Core.query(h, "Original"))
                assertArrayEquals(phrase.toByteArray(), Core.getField(h, 3))
                assertArrayEquals("raw(deadbeef)".toByteArray(), Core.getField(h, 11))
                assertArrayEquals("deadbeef".toByteArray(), Core.getField(h, 12))
            }
        } finally { Core.close(h) }
    }

    @Test fun inspectFillAndGenerateThroughTheEditor() {
        val credential = DeviceCredential.fromArguments()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val storage = VaultStorage(context)
        val name = "inspect-" + java.util.UUID.randomUUID()
        val password = "inspect test".toByteArray()
        val pepper = ByteArray(32) { 17 }
        val phrase = List(11) { "abandon" }.plus("about").joinToString(" ")
        val address = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        val h = Core.open(name, password, pepper, null, null, 4096)
        try {
            Core.setField(h, 1, "Vector".toByteArray())
            Core.setField(h, 10, "bitcoin".toByteArray())
            Core.setField(h, 3, phrase.toByteArray())
            assertEquals(2, Core.commit(h))
            storage.write(name, Core.save(h))
        } finally { Core.close(h) }
        try {
            LegacySettings.write(context, Settings(pepper))
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                fun click(text: String) = compose.onNodeWithText(text).performClick()
                fun scrollClick(text: String) = compose.onNodeWithText(text).performScrollTo().performClick()
                fun icon(text: String) = compose.onNodeWithContentDescription(text).performScrollTo().performClick()
                fun waitFor(text: String) = compose.waitUntil(30_000) {
                    compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
                }
                fun inspect() { scrollClick("Inspect"); waitFor("Receive addresses") }
                fun fill() {
                    icon("Fill Path")
                    icon("Fill Fingerprint")
                    scrollClick("Details")
                    icon("Fill Descriptor")
                    compose.onNodeWithText("Matches the entry’s descriptor").assertExists()
                }
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement("inspect test")
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                scrollClick("Unlock")
                credential.enterPin()
                waitFor("Vector")
                click("Vector")
                inspect()
                compose.onNodeWithText("Assumed because the entry stores no path").assertExists()
                compose.onNodeWithText("73c5da0a").assertExists()
                compose.onNodeWithText(address.chunked(4).joinToString(" ")).assertExists()
                compose.onNodeWithText(phrase).assertDoesNotExist()
                icon("Copy receive address 0")
                compose.runOnIdle {
                    assertEquals(address, context.getSystemService(ClipboardManager::class.java)
                        .primaryClip?.getItemAt(0)?.text?.toString())
                }
                fill()
                compose.onNodeWithContentDescription("Back to entry").performClick()
                click("Revert")
                inspect()
                compose.onNodeWithContentDescription("Fill Fingerprint").assertExists()
                scrollClick("Details")
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
                compose.onNodeWithText("Receive addresses").assertDoesNotExist()
                inspect()
                fill()
                compose.onNodeWithContentDescription("Back to entry").performClick()
                icon("Generate recovery phrase")
                compose.onNodeWithText("12 words").assertIsNotEnabled()
                click("Cancel")
                click("Set entry")
                click("Save")
                waitFor("Saved locally")
                click("Vector")
                icon("Generate recovery phrase")
                click("24 words")
                compose.onNodeWithText("24 words, checksum correct").assertExists()
                click("Hide")
                compose.onNodeWithText("New entry").assertExists()
                compose.onNodeWithContentDescription("Back to vault").performClick()
                compose.onNodeWithContentDescription("New entry").performClick()
                compose.onNode(hasText("Bitcoin backup") and hasAnyAncestor(isPopup())).performClick()
                compose.onNodeWithText("Name").performTextInput("Draft")
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                icon("Generate recovery phrase")
                click("12 words")
                compose.onNodeWithText("12 words, checksum correct").assertExists()
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
                compose.onNodeWithText("Hide").assertDoesNotExist()
                compose.onNodeWithText("Name").assertTextContains("Draft")
            }
            val saved = Core.open(name, password, pepper, storage.read(name), null, 4096)
            try {
                assertTrue(Core.query(saved, "Vector"))
                val view = Core.inspectBitcoin(saved)
                assertEquals(address, view.receive.first())
                assertFalse(view.assumedPath)
                assertEquals("match", view.descriptorState)
                assertEquals("match", view.fingerprintState)
                assertFalse(Core.query(saved, "Draft"))
            } finally { Core.close(saved) }
        } finally {
            LegacySettings.clear(context)
            password.fill(0)
            pepper.fill(0)
        }
    }

    @Test fun revealBoundsMalformedPhrasesAndWipesInput() {
        val input = ("x".repeat(1000) + " act".repeat(999)).toByteArray()
        val preview = displayChars(input, numberWords = true)
        try {
            val lines = String(preview).lines()
            assertEquals(25, lines.size)
            assertEquals("1. " + "x".repeat(32) + "…", lines.first())
            assertEquals("24. act", lines[23])
            assertEquals("976 more words", lines.last())
            assertTrue(input.all { it == 0.toByte() })
        } finally { preview.fill('\u0000') }
    }

    @Test fun replacingAnotherBackupNeedsTheNamedConfirmation() {
        val credential = DeviceCredential.fromArguments()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val storage = VaultStorage(context)
        val name = "replace-" + java.util.UUID.randomUUID()
        val pepper = ByteArray(32) { 42 }
        val password = "replacement test".toByteArray()
        val handle = Core.open(name, password, pepper, null, null, 4096)
        try {
            for ((entry, fingerprint) in listOf("source wallet" to "abcdef01", "target wallet" to "12345678")) {
                Core.clear(handle)
                Core.setField(handle, 1, entry.toByteArray())
                Core.setField(handle, 10, "bitcoin".toByteArray())
                Core.setField(handle, 12, fingerprint.toByteArray())
                Core.setField(handle, 4, entry.toByteArray())
                assertEquals(2, Core.commit(handle))
            }
            storage.write(name, Core.save(handle))
        } finally { Core.close(handle) }
        try {
            LegacySettings.write(context, Settings(pepper))
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                fun click(text: String) = compose.onNodeWithText(text).performClick()
                fun rename() {
                    click("source wallet")
                    compose.onNodeWithText("Name").performTextReplacement("target wallet")
                    androidx.test.espresso.Espresso.closeSoftKeyboard()
                    click("Set entry")
                    compose.onNodeWithText("Replace 'target wallet'?").assertExists()
                }
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement("replacement test")
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(30_000) { compose.onAllNodesWithText("source wallet").fetchSemanticsNodes().isNotEmpty() }
                rename()
                click("Cancel")
                compose.onNodeWithText("Name").assertTextContains("target wallet")
                compose.onNodeWithText("Fingerprint").assertTextContains("abcdef01")
                compose.onNodeWithContentDescription("Back to vault").performClick()
                click("target wallet")
                compose.onNodeWithText("Fingerprint").assertTextContains("12345678")
                compose.onNodeWithContentDescription("Back to vault").performClick()
                rename()
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
                compose.onNodeWithText("Replace 'target wallet'?").assertDoesNotExist()
                click("Set entry")
                click("Replace")
                click("Save")
                compose.waitUntil(30_000) { compose.onAllNodesWithText("Saved locally").fetchSemanticsNodes().isNotEmpty() }
            }
            val reopened = Core.open(name, password, pepper, storage.read(name), null, 4096)
            try {
                for (entry in listOf("source wallet", "target wallet")) {
                    assertTrue(Core.query(reopened, entry))
                    assertArrayEquals("abcdef01".toByteArray(), Core.getField(reopened, 12))
                    assertArrayEquals("source wallet".toByteArray(), Core.getField(reopened, 4))
                }
            } finally { Core.close(reopened) }
        } finally {
            password.fill(0); pepper.fill(0)
            LegacySettings.clear(context)
        }
    }

    @Test fun importCheckSetSaveAndReopen() {
        assertEquals(-1, Core.bitcoinWord("ac".toByteArray()))
        assertEquals(0, Core.bitcoinWord("aban".toByteArray()))
        assertEquals(2047, Core.bitcoinWord("zoo".toByteArray()))
        assertArrayEquals("zoo".toByteArray(), Core.bitcoinWordBytes(2047))
        val credential = DeviceCredential.fromArguments()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val name = "backup-" + java.util.UUID.randomUUID()
        val pepper = ByteArray(32) { 42 }
        val password = "test master".toByteArray()
        val phrase = List(11) { "abandon" }.plus("about").joinToString(" ")
        val passphrase = "  Café 雪  "
        val storage = VaultStorage(context)
        val handle = Core.open(name, password, pepper, null, null, 4096)
        try { storage.write(name, Core.save(handle)) } finally { Core.close(handle) }
        val prefs = context.keypadPreferences()
        val initial = prefs.getBoolean("keypad", false)
        try {
            prefs.edit().putBoolean("keypad", false).commit()
            LegacySettings.write(context, Settings(pepper))
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                fun click(label: String) = compose.onNodeWithText(label).performClick()
                fun edit(label: String) = compose.onNodeWithContentDescription("Edit $label").performScrollTo().performClick()
                fun apply(value: String) {
                    val dialog = hasAnyAncestor(isDialog())
                    val field = compose.onNode(dialog and hasSetTextAction())
                    field.performTextInput(value)
                    for (action in listOf(SemanticsActions.CopyText, SemanticsActions.CutText)) {
                        compose.onAllNodes(dialog and SemanticsMatcher.keyIsDefined(action)).assertCountEquals(0)
                    }
                    val clipboard = context.getSystemService(ClipboardManager::class.java)
                    val marker = "synthetic clipboard marker"
                    compose.runOnIdle { clipboard.setPrimaryClip(ClipData.newPlainText("test", marker)) }
                    for (key in listOf(Key.C, Key.X)) {
                        field.performKeyInput {
                            keyDown(Key.CtrlLeft)
                            pressKey(Key.A)
                            pressKey(key)
                            keyUp(Key.CtrlLeft)
                        }
                        compose.runOnIdle { assertEquals(marker, clipboard.primaryClip?.getItemAt(0)?.text) }
                    }
                    click("Apply")
                }
                fun waitFor(text: String) = compose.waitUntil(30_000) {
                    compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
                }
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement("test master")
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                waitFor("No entries yet")
                compose.onNodeWithContentDescription("New entry").performClick()
                compose.onNode(hasText("Bitcoin backup") and hasAnyAncestor(isPopup())).performClick()
                compose.onNodeWithText("Name").performTextInput("sample backup")
                compose.onNodeWithText("Pick recovery words").performScrollTo().performClick()
                fun letters(prefix: String) {
                    for (c in prefix) compose.onNode(hasText(c.toString()) and hasAnyAncestor(isDialog()), useUnmergedTree = true)
                        .performTouchInput { click() }
                }
                fun addWord() = compose.onNodeWithContentDescription("Add word").performClick()
                letters("ac")
                compose.onNodeWithContentDescription("Add word").assertIsNotEnabled()
                letters("t")
                addWord()
                click("Remove last word")
                repeat(11) { letters("aban"); addWord() }
                letters("abou"); addWord()
                click("Use phrase")
                compose.onNodeWithText("12 words, checksum correct").assertDoesNotExist()
                compose.onNodeWithText(phrase).assertDoesNotExist()
                compose.onNodeWithContentDescription("Reveal Recovery phrase").performScrollTo().performClick()
                compose.onNodeWithText("12 words, checksum correct").assertExists()
                androidx.test.espresso.Espresso.onView(androidx.test.espresso.matcher.ViewMatchers.withText(
                    org.hamcrest.Matchers.startsWith("1. abandon\n2. abandon"))).check { view, error ->
                    if (error != null) throw error
                    assertFalse((view as android.widget.TextView).isTextSelectable)
                }
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
                compose.onNodeWithText("Hide").assertDoesNotExist()
                edit("BIP39 passphrase")
                click("Cancel")
                edit("BIP39 passphrase")
                click("Continue")
                apply(passphrase)
                edit("Descriptor")
                apply("raw(deadbeef)")
                compose.onNodeWithText("descriptor has no checksum").assertDoesNotExist()
                compose.onNodeWithContentDescription("Reveal Descriptor").performScrollTo().performClick()
                compose.onNodeWithText("descriptor has no checksum").assertExists()
                click("Hide")
                for (label in listOf("Copy Password", "Copy PIN", "Copy Descriptor", "Generate password"))
                    compose.onNodeWithContentDescription(label).assertDoesNotExist()
                scenario.onActivity {
                    val vm = androidx.lifecycle.ViewModelProvider(it)[VaultViewModel::class.java]
                    for (id in listOf(3, 4, 11)) assertEquals("", vm.secret(id))
                }
                click("Set entry")
                click("Save")
                waitFor("Saved locally")
                compose.onNodeWithContentDescription("Vault actions").performClick()
                click("Health")
                waitFor("Bitcoin backups")
                compose.onNodeWithText("1 entry").assertExists()
                compose.onNodeWithText("sample backup: descriptor has no checksum").assertExists()
                compose.onNodeWithText(phrase).assertDoesNotExist()
                compose.onNodeWithText(passphrase).assertDoesNotExist()
                click("Back to vault")
                click("sample backup")
                compose.onNodeWithContentDescription("Entry actions").assertDoesNotExist()
                compose.onNodeWithContentDescription("Copy Password").assertDoesNotExist()
                compose.onNodeWithContentDescription("Reveal Descriptor").assertExists()
                click("Set entry")
                compose.onNodeWithContentDescription("New entry").performClick()
                compose.onNode(hasText("Login") and hasAnyAncestor(isPopup())).performClick()
                compose.onNodeWithText("Name").performTextInput("sample login")
                click("Set entry")
                click("sample login")
                compose.onNodeWithContentDescription("Copy Password").assertExists()
                compose.onNodeWithContentDescription("Entry actions").assertDoesNotExist()
                compose.onNodeWithContentDescription("Back to vault").performClick()
                click("Save")
                waitFor("Saved locally")
            }
            val reopened = Core.open(name, password, pepper, storage.read(name), null, 4096)
            try {
                assertTrue(Core.query(reopened, "sample login"))
                assertEquals(0, Core.getField(reopened, 10).size)
                assertTrue(Core.query(reopened, "sample backup"))
                for ((id, expected) in mapOf(3 to phrase, 4 to passphrase, 10 to "bitcoin", 11 to "raw(deadbeef)"))
                    assertArrayEquals(expected.toByteArray(), Core.getField(reopened, id))
            } finally { Core.close(reopened) }
        } finally {
            prefs.edit().putBoolean("keypad", initial).commit()
            password.fill(0); pepper.fill(0)
            LegacySettings.clear(context)
        }
    }
}
