package com.keptino.app

import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import kotlinx.coroutines.async
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test

class SecretKeypadTest {
    @JvmField @Rule val compose = createEmptyComposeRule()

    @Test fun layoutAndBufferCoverPrintableAscii() {
        assertEquals((' '..'~').toSet(), KeyLayer.entries.flatMap { it.keys.toList() }.toSet())
        KeyLayer.entries.forEach { assertEquals(it.keys.toList().sorted(), it.shuffled().sorted()) }
        val draft = SecretDraft(true)
        (' '..'~').forEach(draft::append)
        draft.backspace()
        val submitted = draft.take()
        assertArrayEquals((' '..'}').joinToString("").toByteArray(), submitted)
        assertFalse(draft.filled)
        draft.append('a')
        draft.switch(false)
        assertFalse(draft.filled)
        draft.ordinary = "雪 café"
        assertArrayEquals("雪 café".toByteArray(), draft.take())
        submitted.fill(0)
    }

    @Test fun securityKeyPinClearsOnCancelSwitchAndStop() {
        val scope = kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.Main)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            fun request(): kotlinx.coroutines.Deferred<ByteArray?> {
                lateinit var reply: kotlinx.coroutines.Deferred<ByteArray?>
                scenario.onActivity { activity -> reply = scope.async { activity.randomizedPin() } }
                return reply
            }
            val dialog = hasAnyAncestor(isDialog())
            fun tap() = compose.onNode(hasText("7") and dialog, useUnmergedTree = true)
                .performTouchInput { click() }
            val canceled = request()
            fun layer(label: String) = compose.onNode(hasText(label) and dialog)
            layer("123").assertIsSelected()
            layer("#+=").performClick().assertIsSelected()
            layer("abc").assertIsNotSelected()
            layer("123").assertIsNotSelected().performClick().assertIsSelected()
            tap()
            compose.onNodeWithText("Cancel").performClick()
            compose.waitUntil(5_000) { canceled.isCancelled }
            val switched = request()
            tap()
            compose.onNode(hasText("Use system keyboard") and dialog).performClick()
            assertNull(kotlinx.coroutines.runBlocking { switched.await() })
            val stopped = request()
            tap()
            scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
            compose.waitUntil(5_000) { stopped.isCancelled }
            scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
            val accepted = request()
            tap()
            compose.onNodeWithText("Done").performClick()
            assertArrayEquals("7".toByteArray(), kotlinx.coroutines.runBlocking { accepted.await() })
        }
    }

    @Test fun unlockByTouchBypassesTheSelectedIme() {
        val credential = DeviceCredential.fromArguments()
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        val inst = InstrumentationRegistry.getInstrumentation()
        val context = inst.targetContext
        val device = UiDevice.getInstance(inst)
        val ime = "${inst.context.packageName}/com.keptino.app.CountingIme"
        fun shell(command: String) = device.executeShellCommand(command).trim()
        fun count() = Regex("Keptino editors=([0-9]+)").find(shell("dumpsys activity service $ime"))
            ?.groupValues?.get(1)?.toInt() ?: -1
        val previous = shell("settings get secure default_input_method")
        val prefs = context.keypadPreferences()
        val original = prefs.getBoolean("keypad", false)
        val name = "keypad-" + java.util.UUID.randomUUID()
        val pepper = ByteArray(32) { 42 }
        val handle = Core.open(name, "az".toByteArray(), pepper, null, null, 4096)
        try {
            Core.setField(handle, 1, "keypad opened".toByteArray())
            Core.commit(handle)
            VaultStorage(context).write(name, Core.save(handle))
            LegacySettings.write(context, Settings(pepper))
        } finally { pepper.fill(0); Core.close(handle) }
        try {
            prefs.edit().putBoolean("keypad", false).commit()
            shell("ime enable $ime")
            shell("ime set $ime")
            assertEquals(ime, shell("settings get secure default_input_method"))
            ActivityScenario.launch(MainActivity::class.java).use {
                val nameField = compose.onNodeWithText("Vault name")
                nameField.performClick()
                nameField.performTextReplacement(name)
                compose.waitUntil(10_000) { count() > 0 }
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                val before = count()
                compose.onNodeWithText("Use randomized keypad").performScrollTo().performClick()
                val dialog = hasAnyAncestor(isDialog())
                compose.onAllNodes(dialog and hasSetTextAction()).assertCountEquals(0)
                compose.onAllNodes(dialog and SemanticsMatcher.keyIsDefined(SemanticsProperties.ContentType)).assertCountEquals(0)
                fun tap(key: String) = compose.onNode(hasText(key) and dialog, useUnmergedTree = true)
                    .performTouchInput { click() }
                tap("x")
                compose.onNodeWithText("Delete").performClick()
                tap("a")
                tap("z")
                compose.onNodeWithText("Done").performClick()
                assertEquals(before, count())
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(30_000) {
                    compose.onAllNodesWithText("keypad opened").fetchSemanticsNodes().isNotEmpty()
                }
            }
        } finally {
            shell("ime set $previous")
            shell("ime disable $ime")
            prefs.edit().putBoolean("keypad", original).commit()
            LegacySettings.clear(context)
        }
    }
}
