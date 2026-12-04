package com.keptino.app

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.text.TextRange
import androidx.lifecycle.Lifecycle
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import java.security.KeyStore

class EntryKindsTest {
    @JvmField @Rule val compose = createEmptyComposeRule()

    @Test fun oldVaultThroughTheFourKindEditor() {
        val credential = DeviceCredential.fromArguments()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        val storage = VaultStorage(context)
        val name = "kinds"
        val fixture = instrumentation.context.assets.open("android-v040-kinds.keptino").use { it.readBytes() }
        val password = "correct horse battery staple"
        val pepper = "3cd9546c0999a233094b17ca466b70e94cb3dc10cdf9a718d35ad025c4da2ae1"
            .chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        storage.requireUnusedName(name)
        try {
            storage.write(name, fixture)
            LegacySettings.write(context, Settings(pepper))
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                fun click(text: String) = compose.onNodeWithText(text).performClick()
                fun icon(label: String) = compose.onNodeWithContentDescription(label).performClick()
                fun waitFor(text: String) = compose.waitUntil(30_000) {
                    compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
                }
                fun input(label: String, value: String) {
                    compose.onNodeWithText(label).performTextReplacement(value)
                    androidx.test.espresso.Espresso.closeSoftKeyboard()
                }
                input("Vault name", name)
                input("Master password", password)
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                waitFor("future")
                click("future")
                compose.onNodeWithText("Read-only").assertExists()
                compose.onNodeWithText("later-kind", substring = true).assertExists()
                compose.onNodeWithText("Set entry").assertIsNotEnabled()
                compose.onNodeWithText("Rename").assertDoesNotExist()
                compose.onNodeWithText("opaque future content").assertDoesNotExist()
                icon("Back to vault")
                click("memo")
                compose.onNodeWithText("Line one", substring = true).assertDoesNotExist()
                icon("Reveal Note")
                compose.onNodeWithText("Line one", substring = true).assertExists()
                icon("Copy Note")
                compose.runOnIdle {
                    val clip = context.getSystemService(ClipboardManager::class.java).primaryClip
                    assertEquals("Line one\nLine two", clip?.getItemAt(0)?.text.toString())
                    assertTrue(clip!!.description.extras.getBoolean("android.content.extra.IS_SENSITIVE"))
                }
                input("Note", "draft body")
                click("Rename")
                compose.onNodeWithText("Set or revert your changes before renaming.").assertExists()
                scenario.moveToState(Lifecycle.State.CREATED)
                scenario.moveToState(Lifecycle.State.RESUMED)
                compose.onNodeWithText("draft body").assertDoesNotExist()
                icon("Reveal Note")
                compose.onNodeWithText("Note").assertTextContains("draft body")
                click("Revert")
                icon("Reveal Note")
                click("Rename")
                click("Confirm")
                compose.onNodeWithText("Enter a new name.").assertExists()
                input("New entry name", "memo")
                click("Confirm")
                compose.onNodeWithText("Choose a different name.").assertExists()
                input("New entry name", "shopping")
                click("Confirm")
                compose.onNodeWithText("'shopping' is already a checklist entry. Choose another name.").assertExists()
                input("New entry name", "Keptino merge record")
                click("Confirm")
                compose.onNodeWithText("That name is used by the vault’s merge record. Choose another name.").assertExists()
                input("New entry name", "renamed memo")
                click("Confirm")
                compose.onNodeWithText("Renamed 'memo' to 'renamed memo'. Save to keep it.").assertExists()
                compose.onNodeWithText("Line one", substring = true).assertDoesNotExist()
                assertArrayEquals(fixture, storage.read(name))
                icon("Back to vault")
                compose.onNodeWithText("renamed memo").assertExists()
                compose.onNodeWithText("memo").assertDoesNotExist()
                click("shopping")
                compose.onNodeWithText("Milk").assertIsOff()
                input("Name", "draft name")
                click("Milk")
                compose.onNodeWithText("Save before locking to keep these changes.", substring = true).assertExists()
                click("Revert")
                compose.onNodeWithText("Name").assertTextContains("shopping")
                compose.onNodeWithText("Milk").assertIsOn()
                click("Clear checked")
                click("Cancel")
                icon("Back to vault")
                compose.onNodeWithText("2 set, not saved").assertExists()
                click("shopping")
                compose.onNodeWithText("Milk").assertIsOn()
                input("Add item", "Bread")
                icon("Add to checklist")
                compose.onNodeWithText("Bread").assertIsOff()
                click("Clear checked")
                click("Clear")
                compose.onNodeWithText("Eggs").assertDoesNotExist()
                icon("Back to vault")
                icon("New entry")
                for (kind in listOf("Login", "Bitcoin backup", "Note", "Checklist"))
                    compose.onNode(hasText(kind) and hasAnyAncestor(isPopup())).assertExists()
                compose.onNode(hasText("Checklist") and hasAnyAncestor(isPopup())).performClick()
                input("Name", "packing")
                input("Add item", "Tent")
                icon("Add to checklist")
                click("Set entry")
                waitFor("packing")
                assertArrayEquals(fixture, storage.read(name))
                click("Save")
                waitFor("Saved locally")
                val saved = Core.open(name, password.toByteArray(), pepper, storage.read(name), null, 4096)
                try {
                    assertTrue(Core.query(saved, "shopping"))
                    assertEquals(listOf("Bread"), Core.checklist(saved).items.map { it.label })
                    assertTrue(Core.query(saved, "packing"))
                    assertEquals("Tent", Core.checklist(saved).items.single().label)
                    assertFalse(Core.query(saved, "draft name"))
                    assertFalse(Core.query(saved, "memo"))
                    assertTrue(Core.query(saved, "renamed memo"))
                } finally { Core.close(saved) }
            }
        } finally {
            LegacySettings.clear(context)
            context.filesDir.listFiles { f -> f.name == "$name.revision" || f.name.startsWith("$name.keptino") }
                ?.forEach { it.delete() }
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry("keptino-revision-$name") }
        }
    }

    @Test fun checklistLimitThroughTheAddField() {
        val credential = DeviceCredential.fromArguments()
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val storage = VaultStorage(context)
        val name = "limits-" + java.util.UUID.randomUUID()
        val master = "checklist fixture".toByteArray()
        val pepper = ByteArray(32) { 42 }
        val prefix = (1..4998).joinToString("\n") { "item $it" }
        val oversized = "$prefix\r\n[x] last checked\r\nplain item\r\nhidden tail\r\n"
        val handle = Core.open(name, master, pepper, null, null, 4096)
        try {
            for ((entry, body) in listOf("inventory" to prefix, "archive" to oversized)) {
                Core.clear(handle)
                Core.setField(handle, 1, entry.toByteArray())
                Core.setField(handle, 5, body.toByteArray())
                Core.setField(handle, 10, "checklist".toByteArray())
                Core.commit(handle)
            }
            storage.write(name, Core.save(handle))
        } finally { Core.close(handle) }
        try {
            LegacySettings.write(context, Settings(pepper))
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                val clip = context.getSystemService(ClipboardManager::class.java)
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement(String(master))
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(30_000) { compose.onAllNodesWithText("archive").fetchSemanticsNodes().isNotEmpty() }
                compose.onNodeWithText("archive").performClick()
                compose.onNodeWithText("Read-only checklist.", substring = true).assertExists()
                compose.onNodeWithText("item 1").assertHasNoClickAction()
                compose.onNodeWithText("Add item").assertDoesNotExist()
                compose.onNodeWithText("Clear checked").assertDoesNotExist()
                compose.onNodeWithContentDescription("Remove item 1").assertDoesNotExist()
                compose.onNodeWithContentDescription("Back to vault").performClick()
                compose.onNodeWithText("inventory").performClick()
                val field = compose.onNodeWithText("Add item")
                fun paste(value: String, selection: TextRange) {
                    field.performScrollTo().performClick()
                    field.performTextInputSelection(selection)
                    scenario.onActivity { clip.setPrimaryClip(ClipData.newPlainText("fixture", value)) }
                    field.performSemanticsAction(SemanticsActions.PasteText)
                    androidx.test.espresso.Espresso.closeSoftKeyboard()
                }
                field.performTextReplacement("Tea")
                paste("\nMilk\nEggs", TextRange(3))
                field.assertTextContains("Tea\nMilk\nEggs")
                compose.onNodeWithContentDescription("Add to checklist").performClick()
                compose.onNodeWithText("Nothing added.", substring = true).assertExists()
                field.assertTextContains("Tea\nMilk\nEggs")
                paste("Bread\nJam", TextRange(0, "Tea\nMilk\nEggs".length))
                field.assertTextContains("Bread\nJam")
                compose.onNodeWithContentDescription("Add to checklist").performClick()
                compose.onNodeWithText("0 / 5000 checked").assertExists()
                compose.onNodeWithText("item 1").performClick()
                compose.onNodeWithContentDescription("Back to vault").performClick()
                compose.onNodeWithText("Save").performClick()
                compose.waitUntil(30_000) { compose.onAllNodesWithText("Saved locally").fetchSemanticsNodes().isNotEmpty() }
                val saved = Core.open(name, master, pepper, storage.read(name), null, 4096)
                try {
                    assertTrue(Core.query(saved, "archive"))
                    assertTrue(Core.checklist(saved).oversized)
                    assertArrayEquals(oversized.toByteArray(), Core.getField(saved, 5))
                    assertTrue(Core.query(saved, "inventory"))
                    val full = Core.checklist(saved)
                    assertFalse(full.oversized)
                    assertEquals(5000, full.items.size)
                    assertTrue(full.items.first().checked)
                    assertEquals(listOf("Bread", "Jam"), full.items.takeLast(2).map { it.label })
                } finally { Core.close(saved) }
            }
        } finally {
            LegacySettings.clear(context)
            context.filesDir.listFiles { f -> f.name == "$name.revision" || f.name.startsWith("$name.keptino") }
                ?.forEach { it.delete() }
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry("keptino-revision-$name") }
        }
    }
}
