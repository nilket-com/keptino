package com.keptino.app

import android.content.ClipboardManager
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
            ActivityScenario.launch(MainActivity::class.java).use {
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
                icon("Back to vault")
                click("shopping")
                compose.onNodeWithText("Milk").assertIsOff()
                input("Name", "draft name")
                click("Milk")
                click("Revert")
                compose.onNodeWithText("Name").assertTextContains("shopping")
                compose.onNodeWithText("Milk").assertIsOn()
                click("Clear checked")
                click("Cancel")
                icon("Back to vault")
                compose.onNodeWithText("1 set, not saved").assertExists()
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
                    assertEquals(listOf("Bread"), Core.checklistItems(saved).map { it.label })
                    assertTrue(Core.query(saved, "packing"))
                    assertEquals("Tent", Core.checklistItems(saved).single().label)
                    assertFalse(Core.query(saved, "draft name"))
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
