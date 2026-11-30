package com.keptino.app

import android.content.ClipData
import android.content.ClipboardManager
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
                compose.onNodeWithContentDescription("Vault actions").performClick()
                click("New Bitcoin backup")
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
                fun convert(target: String, confirm: String) {
                    compose.onNodeWithContentDescription("Entry actions").performClick()
                    click("Convert to $target")
                    click(confirm)
                }
                convert("login", "Cancel")
                compose.onNodeWithContentDescription("Reveal Descriptor").assertExists()
                convert("login", "Convert")
                click("Revert")
                compose.onNodeWithContentDescription("Reveal Descriptor").assertExists()
                convert("login", "Convert")
                click("Set entry")
                click("sample backup")
                convert("Bitcoin backup", "Convert")
                click("Set entry")
                click("Save")
                waitFor("Saved locally")
            }
            val reopened = Core.open(name, password, pepper, storage.read(name), null, 4096)
            try {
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
