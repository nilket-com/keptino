package com.keptino.app

import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Until
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class VaultUiTest {
    @JvmField @Rule val compose = createEmptyComposeRule()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val args = InstrumentationRegistry.getArguments()
    private fun pepper(): ByteArray {
        val hex = args.getString("pepperHex") ?: "42".repeat(32)
        return ByteArray(32) { hex.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    }
    private fun shown(text: String) = compose.onAllNodesWithText(text, substring = false).fetchSemanticsNodes().isNotEmpty()

    @Test fun uploadDeviceCopyFromStorage() {
        val credential = DeviceCredential.fromArguments()
        val name = requireNotNull(args.getString("dbName"))
        val settings = S3Fixture.settings(pepper())
        val storage = VaultStorage(context)
        val local = requireNotNull(storage.read(name))
        LegacySettings.write(context, settings.copy(selections = mapOf(name to setOf(settings.default!!.name))))
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                compose.waitUntil(30_000) {
                    compose.onAllNodesWithText("Vault name").fetchSemanticsNodes(atLeastOneRootRequired = false).isNotEmpty()
                }
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement(args.getString("password")!!)
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(60_000) { shown("Find by name or tag") }
                compose.onNodeWithContentDescription("Vault actions").performClick()
                compose.onNodeWithText("Storage").performClick()
                val upload = "Upload this device's copy"
                compose.onNodeWithText("No copy of this vault now.", substring = true).assertExists()
                compose.onNodeWithText(upload).performScrollTo().assertIsEnabled().performClick()
                compose.waitUntil(30_000) { shown("Synced · revision ${BucketStamp.of(local).revision}") }
                compose.onNodeWithText(upload).assertDoesNotExist()
                org.junit.Assert.assertArrayEquals(local, S3Remote(settings).fetch(name).bytes)
            }
        } finally {
            LegacySettings.clear(context)
            settings.pepper.fill(0)
        }
    }

    @Test fun unlockWithStaleShardsPreservesContradictoryEvidence() {
        val credential = DeviceCredential.fromArguments()
        credential.dismissEmulatorLock()
        val name = "shards-" + java.util.UUID.randomUUID()
        val master = args.getString("password")!!
        val pepper = pepper()
        val base = instrumentation.context.assets.open("linux-debug-unmarked.keptino").use { it.readBytes() }
        val storage = VaultStorage(context)
        fun makeSave(label: String): ByteArray {
            val h = Core.open(name, master.toByteArray(), pepper, base, null, 4096)
            return try {
                Core.setField(h, 1, label.toByteArray())
                Core.commit(h)
                Core.save(h)
            } finally { Core.close(h) }
        }
        // Two independent edits of the same revision, each fitting in shard 0.
        val saves = mutableMapOf<Long, ByteArray>()
        val (newer, older) = (0..31).firstNotNullOf { i ->
            val bytes = makeSave("edit %02d".format(i))
            val length = java.nio.ByteBuffer.wrap(bytes).order(java.nio.ByteOrder.LITTLE_ENDIAN).long
            check(length in 1..4096)
            saves.put(length, bytes)?.let { bytes to it }
        }
        fun stale(shard: Int): ByteArray {
            val pitch = newer.size / 12
            val start = shard * pitch + 8
            return newer.clone().also { older.copyInto(it, start, start, (shard + 1) * pitch) }
        }
        val contradictory = stale(0)
        // The old envelope passes authenticated decryption and the mirror check.
        Core.close(Core.open(name, master.toByteArray(), pepper, contradictory, null, 4096))
        LegacySettings.clear(context)
        LegacySettings.write(context, Settings(pepper))
        try {
            fun unlock(file: ByteArray, expectDamage: Boolean) {
                storage.write(name, file)
                ActivityScenario.launch(MainActivity::class.java).use {
                    compose.waitUntil(30_000) {
                        compose.onAllNodesWithText("Vault name").fetchSemanticsNodes(atLeastOneRootRequired = false).isNotEmpty()
                    }
                    compose.onNodeWithText("Vault name").performTextReplacement(name)
                    compose.onNodeWithText("Master password").performTextReplacement(master)
                    compose.onNodeWithText("Unlock").assertIsEnabled().performSemanticsAction(SemanticsActions.OnClick)
                    credential.enterPin()
                    val text = if (expectDamage) "damaged beyond" else "The vault file was repaired."
                    compose.waitUntil(60_000) { compose.onAllNodesWithText(text, substring = true).fetchSemanticsNodes().isNotEmpty() }
                    assertTrue(expectDamage != shown("Find by name or tag"))
                }
            }
            unlock(contradictory, true)
            org.junit.Assert.assertArrayEquals(contradictory, storage.file(name).readBytes())
            assertTrue(storage.revisionFloor(name) == 0uL && storage.bucketRecords(name).isEmpty())
            unlock(stale(8), false)
            org.junit.Assert.assertArrayEquals(newer, storage.file(name).readBytes())
        } finally { LegacySettings.clear(context); pepper.fill(0) }
    }

    @Test fun changeStrengthAuthenticatesAndSaves() {
        val credential = DeviceCredential.fromArguments()
        val name = "strength-" + java.util.UUID.randomUUID()
        val storage = VaultStorage(context)
        val master = "strength-test-master"
        val pepper = pepper()
        val h = Core.open(name, master.toByteArray(), pepper, null, null, 4096)
        val original = try {
            Core.setField(h, 1, "kept entry".toByteArray())
            Core.commit(h)
            Core.save(h)
        } finally { Core.close(h) }
        LegacySettings.write(context, Settings(pepper))
        storage.write(name, original)
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement(master)
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(30_000) { shown("kept entry") }
                compose.onNodeWithContentDescription("Vault actions").performClick()
                compose.onNodeWithText("Protection strength").performClick()
                compose.onNodeWithText("Memory (MiB)").performScrollTo().performTextReplacement("65")
                compose.onNodeWithText("Passes").performScrollTo().performTextReplacement("2")
                fun submit(password: String) {
                    compose.onNodeWithText("Master password").performScrollTo().performTextReplacement(password)
                    androidx.test.espresso.Espresso.closeSoftKeyboard()
                    compose.onNodeWithText("Save strength").performClick()
                    credential.enterPin()
                }
                submit("wrong password")
                compose.waitUntil(30_000) { shown("Decryption failure.") }
                org.junit.Assert.assertArrayEquals(original, storage.read(name))
                submit(master)
                compose.waitUntil(30_000) { !shown("Change protection strength") && shown("Saved locally") }
                val saved = storage.read(name)!!
                val opened = Core.open(name, master.toByteArray(), pepper, saved, null, PRODUCTION_MEMORY_KIB)
                try {
                    assertTrue(Core.query(opened, "kept entry"))
                    org.junit.Assert.assertArrayEquals(intArrayOf(65 * 1024, 2, 1), Core.currentStrength(opened))
                } finally { Core.close(opened) }
            }
        } finally {
            pepper.fill(0)
            LegacySettings.clear(context)
        }
    }

    @Test fun rotateLinuxPasswordAndRefuseStaleUpload() {
        val credential = DeviceCredential.fromArguments()
        assumeTrue("Pass the rotated Linux fixture and mock bucket", args.containsKey("linuxPassword"))
        val name = args.getString("dbName")!!
        val current = args.getString("linuxPassword")!!
        val replacement = args.getString("newPassword")!!
        val pepper = pepper()
        val storage = VaultStorage(context)
        val settings = S3Fixture.settings(pepper)
        val client = S3Remote(settings)
        val original = checkNotNull(client.fetch(name).bytes)
        val stale = CloudSession(client, name, original, offline = false, initiallyPaused = false)
        LegacySettings.clear(context)
        LegacySettings.write(context, settings)
        try {
            ActivityScenario.launch(MainActivity::class.java).use {
                fun input(label: String, value: String) {
                    compose.onNodeWithText(label).performScrollTo().performTextReplacement(value)
                }
                input("Vault name", name)
                input("Master password", current)
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(90_000) { shown("Opened remote database") }
                compose.onNodeWithContentDescription("Vault actions").performClick()
                compose.onNodeWithText("Change master password").performClick()
                val save = compose.onNodeWithText("Save password change")
                save.assertIsNotEnabled()
                input("Current master password", current)
                input("New master password", current)
                input("Confirm new master password", current)
                save.assertIsNotEnabled()
                input("New master password", replacement)
                save.assertIsNotEnabled()
                fun submit(old: String) {
                    input("Current master password", old)
                    input("New master password", replacement)
                    input("Confirm new master password", replacement)
                    androidx.test.espresso.Espresso.closeSoftKeyboard()
                    save.assertIsEnabled().performClick()
                    credential.enterPin()
                }
                val before = storage.read(name)
                submit("incorrect")
                compose.waitUntil(90_000) { shown("Decryption failure.") }
                org.junit.Assert.assertArrayEquals(before, storage.read(name))
                org.junit.Assert.assertArrayEquals(original, client.fetch(name).bytes)
                submit(current)
                compose.waitUntil(90_000) { !shown("Save password change") && shown("Saved locally and to Backblaze B2") }
            }
            val successor = checkNotNull(storage.read(name))
            assertFalse(original.contentEquals(successor))
            assertFalse(kotlinx.coroutines.runBlocking { stale.upload(original) { true } })
            assertTrue(stale.paused)
            org.junit.Assert.assertArrayEquals(successor, client.fetch(name).bytes)
            fun opens(file: ByteArray, password: String) {
                val h = Core.open(name, password.toByteArray(), pepper, file, null, PRODUCTION_MEMORY_KIB)
                try { assertTrue(Core.query(h, "bank")) } finally { Core.close(h) }
            }
            opens(original, current)
            opens(successor, replacement)
            org.junit.Assert.assertThrows(RuntimeException::class.java) { opens(successor, current) }
        } finally {
            pepper.fill(0)
            LegacySettings.clear(context)
        }
    }

    @Test fun healthReportUsesSetEntriesAndClosesOnLock() {
        val credential = DeviceCredential.fromArguments()
        val name = "health-" + java.util.UUID.randomUUID()
        val storage = VaultStorage(context)
        val pepper = pepper()
        val master = "synthetic-health-master"
        val handle = Core.open(name, master.toByteArray(), pepper, null, null, 4096)
        try {
            LegacySettings.write(context, Settings(pepper))
            org.junit.Assert.assertArrayEquals(arrayOf("0 entries. No reused, weak, stale or empty passwords."), Core.healthReport(handle))
            for ((entry, password) in listOf("bank, joint" to "123456", "mail" to "123456", "blank" to "")) {
                Core.clear(handle)
                Core.setField(handle, 1, entry.toByteArray())
                Core.setField(handle, 3, password.toByteArray())
                Core.commit(handle)
            }
            val expected = arrayOf("3 entries", "Reused password 1", "bank, joint", "mail",
                "Weak passwords, estimated under 50 bits", "bank, joint: 19 bits", "mail: 19 bits",
                "No password", "blank")
            org.junit.Assert.assertArrayEquals(expected, Core.healthReport(handle))
            storage.write(name, Core.save(handle))
        } finally { Core.close(handle); pepper.fill(0) }
        ActivityScenario.launch(MainActivity::class.java).use {
            fun openReport() {
                compose.onNodeWithContentDescription("Vault actions").performClick()
                compose.onNodeWithText("Health").performClick()
                compose.waitUntil(10_000) { shown("Password health report") }
                compose.onNodeWithText("Find by name or tag").assertDoesNotExist()
                compose.onNodeWithText("bank, joint: 19 bits").assertExists()
            }
            compose.onNodeWithText("Vault name").performTextReplacement(name)
            compose.onNodeWithText("Master password").performTextReplacement(master)
            androidx.test.espresso.Espresso.closeSoftKeyboard()
            compose.onNodeWithText("Unlock").performScrollTo().performClick()
            credential.enterPin()
            compose.waitUntil(30_000) { shown("2 weak") }
            compose.onNodeWithText("2 weak").performClick()
            compose.onNodeWithText("blank").assertDoesNotExist()
            compose.onNodeWithText("mail").performClick()
            compose.onNodeWithText("Username").performTextReplacement("set-user")
            compose.onNodeWithText("Set entry").performClick()
            compose.waitUntil(10_000) { shown("1 set, not saved") && shown("bank, joint") }
            compose.onNodeWithText("bank, joint").performClick()
            compose.onNodeWithText("Username").performTextReplacement("unset-user")
            compose.onNodeWithContentDescription("Back to vault").performClick()
            compose.onNodeWithText("Unset edits were discarded.").assertExists()
            compose.onNodeWithText("Save").performClick()
            compose.waitUntil(10_000) { shown("Saved locally") }
            compose.onNodeWithText("set-user").assertExists()
            compose.onNodeWithText("unset-user").assertDoesNotExist()
            openReport()
            compose.onNodeWithText("Back to vault").performClick()
            openReport()
            androidx.test.espresso.Espresso.pressBack()
            compose.onNodeWithText("Find by name or tag").assertExists()
            openReport()
            compose.onNodeWithText("Lock").performClick()
            compose.onNodeWithText("Master password").assertExists()
            compose.onNodeWithText("Password health report").assertDoesNotExist()
        }
    }

    @Test fun screenOffLocksVaultUnlessDisabled() {
        val credential = DeviceCredential.fromArguments()
        assumeTrue(android.os.Build.HARDWARE in setOf("ranchu", "goldfish"))
        val device = androidx.test.uiautomator.UiDevice.getInstance(instrumentation)
        val keyguard = context.getSystemService(android.app.KeyguardManager::class.java)
        val name = "screen-" + java.util.UUID.randomUUID()
        val master = "screen-test-password"
        val pepper = pepper()
        val storage = VaultStorage(context)
        val handle = Core.open(name, master.toByteArray(), pepper, null, null, 4096)
        try {
            LegacySettings.write(context, Settings(pepper))
            Core.setField(handle, 1, "screen-test-entry".toByteArray())
            Core.setField(handle, 3, "screen-test-secret".toByteArray())
            Core.commit(handle)
            storage.write(name, Core.save(handle))
        } finally { Core.close(handle); pepper.fill(0) }

        fun unlock() {
            compose.onNodeWithText("Vault name").performTextReplacement(name)
            compose.onNodeWithText("Master password").performTextReplacement(master)
            androidx.test.espresso.Espresso.closeSoftKeyboard()
            compose.onNodeWithText("Unlock").performScrollTo().performClick()
            credential.enterPin()
            compose.waitUntil(30_000) { shown("screen-test-entry") }
        }

        fun wake() {
            device.wakeUp()
            device.executeShellCommand("wm dismiss-keyguard")
            if (keyguard.isDeviceLocked) {
                device.swipe(device.displayWidth / 2, device.displayHeight * 3 / 4,
                    device.displayWidth / 2, device.displayHeight / 4, 16)
                fun press(id: String) {
                    val button = device.wait(Until.findObject(By.res("com.android.systemui", id)), 10_000)
                    checkNotNull(button) { "The emulator lock screen did not show $id" }.click()
                }
                for (digit in args.getString("devicePin")!!) press("key$digit")
                press("key_enter")
            }
            compose.waitUntil(15_000) { !keyguard.isDeviceLocked }
        }

        val preferences = context.getSharedPreferences("vault_lock", android.content.Context.MODE_PRIVATE)
        val before = preferences.all["screen_off"] as? Boolean
        preferences.edit().remove("screen_off").commit()
        try {
            wake()
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                lateinit var vm: VaultViewModel
                scenario.onActivity { vm = androidx.lifecycle.ViewModelProvider(it)[VaultViewModel::class.java] }
                unlock()
                compose.onNodeWithText("screen-test-entry").performClick()
                compose.onNodeWithContentDescription("Reveal Password").performScrollTo().performClick()
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
                scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
                scenario.onActivity {
                    assertTrue(vm.unlocked && vm.revealed.isEmpty() && vm.fields[2].isEmpty())
                }
                compose.onNodeWithText("Password").assertTextContains("••••••••")
                compose.onNodeWithContentDescription("Reveal Password").performScrollTo().performClick()
                compose.onNodeWithText("Password").assertTextContains("screen-test-secret")
                device.sleep()
                try {
                    // Compose is stopped while the display is off. Poll the retained model on main.
                    val deadline = android.os.SystemClock.elapsedRealtime() + 8_000
                    var locked = false
                    while (!locked && android.os.SystemClock.elapsedRealtime() < deadline) {
                        instrumentation.runOnMainSync { locked = !vm.unlocked && vm.revealed.isEmpty() && vm.fields.all(String::isEmpty) }
                        if (!locked) android.os.SystemClock.sleep(100)
                    }
                    assertTrue("Screen off must revoke the session before wake", locked)
                } finally { wake() }
                compose.onNodeWithText("Master password").assertExists()
                compose.onNodeWithContentDescription("Settings").performClick()
                compose.onNodeWithContentDescription("Lock when screen turns off").performScrollTo().assertIsOn().performClick()
            }
            ActivityScenario.launch(MainActivity::class.java).use {
                compose.onNodeWithContentDescription("Settings").performClick()
                compose.onNodeWithContentDescription("Lock when screen turns off").performScrollTo().assertIsOff()
                compose.onNodeWithContentDescription("Back to unlock").performClick()
                unlock()
                device.sleep()
                wake()
                compose.onNodeWithText("screen-test-entry").assertExists()
            }
        } finally {
            val edit = preferences.edit()
            if (before == null) edit.remove("screen_off") else edit.putBoolean("screen_off", before)
            edit.commit()
            LegacySettings.clear(context)
            storage.file(name).delete()
        }
    }

    @Test fun cancelledCredentialPromptKeepsVaultLocked() {
        val credential = DeviceCredential.fromArguments()
        LegacySettings.clear(context)
        val pepper = pepper()
        LegacySettings.write(context, Settings(pepper)); pepper.fill(0)
        ActivityScenario.launch(MainActivity::class.java).use {
            compose.onNodeWithText("Vault name").performTextReplacement("cancel-test")
            compose.onNodeWithText("Master password").performTextReplacement("synthetic-test-password")
            androidx.test.espresso.Espresso.closeSoftKeyboard()
            compose.onNodeWithText("Unlock", substring = false).performScrollTo().assertIsDisplayed().performClick()
            compose.waitForIdle()
            credential.cancel()
            compose.waitUntil(30_000) { compose.onAllNodes(hasText("cancel", substring = true, ignoreCase = true)).fetchSemanticsNodes().isNotEmpty() }
            compose.onNodeWithText("Master password").assertExists()
            compose.onAllNodesWithText("Find by name or tag").assertCountEquals(0)
        }
        assertTrue("A canceled prompt must leave the saved setup untouched", LegacySettings.stillLegacy(context))
        LegacySettings.clear(context)
    }

    @Test fun generateRevertAndConfirmDelete() {
        val credential = DeviceCredential.fromArguments()
        assumeTrue(args.containsKey("password") && args.containsKey("pepperHex"))
        val name = "generator-delete-" + java.util.UUID.randomUUID()
        val storage = VaultStorage(context)
        val pepper = pepper()
        try { LegacySettings.write(context, Settings(pepper)) } finally { pepper.fill(0) }
        storage.write(name, instrumentation.context.assets.open("linux-debug-unmarked.keptino").use { it.readBytes() })
        ActivityScenario.launch(MainActivity::class.java).use {
            fun click(text: String) = compose.onNodeWithText(text).performClick()
            fun icon(text: String) = compose.onNodeWithContentDescription(text).performClick()
            fun unlock() {
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement(args.getString("password")!!)
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock").performScrollTo().performClick()
                credential.enterPin()
                compose.waitUntil(120_000) { shown("mail") }
            }
            fun find(entry: String) {
                compose.onNodeWithText("Find by name or tag").performTextReplacement(entry)
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.waitUntil(10_000) { compose.onAllNodes(hasText(entry, ignoreCase = true) and hasClickAction() and !hasSetTextAction()).fetchSemanticsNodes().isNotEmpty() || shown("No matching entry") }
            }
            fun openBank() = compose.onNode(hasText("bank") and hasClickAction() and !hasSetTextAction()).performClick()
            unlock()
            find("BANK")
            openBank()
            icon("Generate password")
            compose.onNodeWithText("152 bits").assertExists()
            icon("Reveal preview")
            androidx.test.espresso.Espresso.pressBack()
            icon("Reveal Password")
            val password = compose.onNodeWithText("Password")
            password.assertTextContains("hunter2 ünïcödé 🔑")
            icon("Generate password")
            click("Words")
            compose.waitUntil(5_000) { shown("77 bits") }
            click("Use this password")
            val generated = password.fetchSemanticsNode().config[androidx.compose.ui.semantics.SemanticsProperties.EditableText].text
            assertTrue(generated.count { it == '-' } >= 5 && generated.all { it in 'a'..'z' || it == '-' })
            click("Revert")
            icon("Reveal Password")
            password.assertTextContains("hunter2 ünïcödé 🔑")
            icon("Generate password")
            click("Characters")
            for (label in listOf("A–Z", "a–z", "#%&", "0–9")) click(label)
            compose.onNodeWithText("Use this password").assertIsNotEnabled()
            click("0–9")
            click("Use this password")
            val digits = password.fetchSemanticsNode().config[androidx.compose.ui.semantics.SemanticsProperties.EditableText].text
            assertTrue(digits.length == 24 && digits.all { it in '0'..'9' })
            click("Set entry")
            click("Save")
            compose.waitUntil(30_000) { shown("Saved locally") }
            openBank()
            icon("Delete entry")
            click("Cancel")
            icon("Delete entry")
            click("Delete")
            compose.waitUntil(10_000) { shown("No matching entry") }
            icon("Lock")
            click("Discard and lock")
            unlock()
            openBank()
            icon("Delete entry")
            click("Delete")
            click("Save")
            compose.waitUntil(30_000) { shown("Saved locally") }
            icon("Lock")
            unlock()
            find("bank")
            compose.waitUntil(10_000) { shown("No matching entry") }
            find("mail")
            compose.onNode(hasText("mail") and hasClickAction() and !hasSetTextAction()).performClick()
            compose.onNodeWithContentDescription("Delete entry").assertExists()

        }
    }

    @Test fun productionLinuxVaultCanBeEditedAndSavedThroughUi() {
        val credential = DeviceCredential.fromArguments()
        assumeTrue("Pass uiFixture and production fixture credentials", args.containsKey("uiFixture"))
        val fixture = instrumentation.context.assets.open(args.getString("uiFixture")!!).use { it.readBytes() }
        val pepper = pepper()
        val name = args.getString("dbName") ?: "interop"
        val storage = VaultStorage(context)
        val mock = args.getString("s3ProxyPort")
        val twoBuckets = args.containsKey("r2ProxyPort")
        val savedText = if (twoBuckets) "Saved locally. Synced to Backblaze B2 and R2 backup." else if (mock == null) "Saved locally" else "Saved locally and to Backblaze B2"
        // An installation upgraded from the previous release: the first unlock migrates its setup.
        LegacySettings.clear(context)
        LegacySettings.write(context, if (mock == null) Settings(pepper) else S3Fixture.settings(pepper)); pepper.fill(0)
        if (mock == null) storage.write(name, fixture) else {
            storage.file(name).delete()
            java.io.File(storage.file(name).path + ".bak").delete()
            java.io.File(storage.file(name).path + ".new").delete()
        }
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            fun unlock() {
                compose.onNodeWithText("Vault name").performTextReplacement(name)
                compose.onNodeWithText("Master password").performTextReplacement(args.getString("password")!!)
                androidx.test.espresso.Espresso.closeSoftKeyboard()
                compose.onNodeWithText("Unlock", substring = false).performScrollTo().assertIsDisplayed().performClick()
                compose.waitForIdle()
                credential.enterPin()
                compose.waitUntil(180_000) { credential.promptShowing() || shown("Find by name or tag") }
                assertFalse("Unlock must authenticate exactly once", credential.promptShowing())
                compose.onNodeWithText("Find by name or tag").assertExists()
            }
            unlock()
            assertFalse("The first unlock must migrate the legacy setup", LegacySettings.stillLegacy(context))
            if (mock != null) compose.onNodeWithText("Opened remote database").assertExists()
            fun openStorage() {
                compose.onNodeWithContentDescription("Vault actions").performClick()
                compose.onNodeWithText("Storage").performClick()
            }
            fun toggle(profile: String, on: Boolean) {
                val control = compose.onNodeWithContentDescription("Sync $profile")
                if (on) control.assertIsOff() else control.assertIsOn()
                control.performScrollTo().performClick()
                credential.enterPin()
                credential.enterPin()
                val action = if (on) "enabled" else "disabled"
                compose.waitUntil(30_000) { shown("Sync $action for $profile") }
                if (on) control.assertIsOn() else control.assertIsOff()
            }
            if (twoBuckets) {
                openStorage()
                compose.onNodeWithContentDescription("Sync Backblaze B2").assertIsOn()
                toggle("R2 backup", true)
                compose.onNodeWithContentDescription("Back").performScrollTo().performClick()
            }
            compose.onNodeWithText("Find by name or tag").performTextReplacement(args.getString("entry") ?: "example")
            androidx.test.espresso.Espresso.closeSoftKeyboard()
            val entry = args.getString("entry") ?: "example"
            val entryRow = hasText(entry) and hasClickAction() and !hasSetTextAction()
            compose.waitUntil(10_000) { compose.onAllNodes(entryRow).fetchSemanticsNodes().isNotEmpty() }
            compose.onNode(entryRow).performClick()
            val passwordField = compose.onNodeWithText("Password")
            val originalPassword = "hunter2 ünïcödé 🔑"
            compose.onNodeWithContentDescription("Reveal Password").performScrollTo().performClick()
            passwordField.performScrollTo().performClick()
            passwordField.performTextInputSelection(androidx.compose.ui.text.TextRange(0, originalPassword.length))
            passwordField.performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.CopyText)
            fun checkClip(): String {
                val clip = requireNotNull(context.getSystemService(android.content.ClipboardManager::class.java).primaryClip)
                org.junit.Assert.assertEquals(originalPassword, clip.getItemAt(0).text.toString())
                assertTrue(clip.description.extras.getBoolean("android.content.extra.IS_SENSITIVE"))
                return clip.description.label.toString().also { assertTrue(it.startsWith("Keptino ")) }
            }
            val copyToken = compose.runOnIdle { checkClip() }
            passwordField.performTextInputSelection(androidx.compose.ui.text.TextRange(0, originalPassword.length))
            passwordField.performSemanticsAction(androidx.compose.ui.semantics.SemanticsActions.CutText)
            compose.runOnIdle { assertTrue(copyToken != checkClip()) }
            passwordField.performTextReplacement("unsaved password")
            androidx.test.espresso.Espresso.closeSoftKeyboard()
            compose.onNodeWithContentDescription("Reveal PIN").performScrollTo().performClick()
            scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
            scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
            compose.waitForIdle()
            compose.onNodeWithContentDescription("Reveal Password").assertExists()
            compose.onNodeWithContentDescription("Reveal PIN").assertExists()
            passwordField.assertTextContains("••••••••")
            scenario.onActivity { activity ->
                val clip = activity.getSystemService(android.content.ClipboardManager::class.java).primaryClip
                org.junit.Assert.assertEquals("hunter2 ünïcödé 🔑", clip?.getItemAt(0)?.text?.toString())
            }
            compose.onNodeWithContentDescription("Reveal Password").performScrollTo().performClick()
            passwordField.assertTextContains("unsaved password")
            compose.onNodeWithText("Password", substring = false).performTextReplacement("accidental edit")
            compose.onNodeWithText("Revert").performClick()
            compose.onNodeWithContentDescription("Reveal Password").performScrollTo().performClick()
            compose.onNodeWithText("Password", substring = false).assertTextContains("hunter2 ünïcödé 🔑")
            compose.onNodeWithText("Password", substring = false).performTextReplacement("android-edited-password 🔑")
            compose.onNodeWithText("Set entry", substring = false).performClick()
            compose.onNodeWithText("Save", substring = false).performClick()
            // Save reuses the session's sync configuration: no prompt may appear.
            compose.waitUntil(30_000) { credential.promptShowing() || shown(savedText) }
            assertFalse("Save must not ask for the device credential again", credential.promptShowing())
            compose.onNodeWithText(savedText, substring = false).assertExists()
            // A fixed output name lets the host reopen the exact UI-saved bytes with Linux.
            storage.write("android-ui-roundtrip", storage.read(name)!!)
            compose.onNode(entryRow).performClick()
            compose.onNodeWithContentDescription("Copy Password").performScrollTo().performClick()
            compose.onNodeWithContentDescription("Back to vault").performClick()
            compose.onNodeWithContentDescription("Lock").performClick()
            compose.onNodeWithText("Master password").assertExists()
            scenario.onActivity { activity ->
                val clipboard = activity.getSystemService(android.content.ClipboardManager::class.java)
                assertFalse("Explicit lock must clear our copied password", clipboard.hasPrimaryClip())
            }
            // The migrated setup unlocks again with one prompt and the same pepper and sync settings.
            unlock()
            if (twoBuckets) {
                openStorage()
                toggle("R2 backup", false)
                toggle("Backblaze B2", false)
                compose.onNodeWithContentDescription("Back").performScrollTo().performClick()
                compose.onNodeWithContentDescription("Lock").performClick()
                unlock()
                openStorage()
                compose.onNodeWithContentDescription("Sync R2 backup").assertIsOff()
                compose.onNodeWithContentDescription("Sync Backblaze B2").assertIsOff()
                compose.onNodeWithContentDescription("Back").performScrollTo().performClick()
            }
            // Both calls run on the main thread before the save can publish its result.
            lateinit var vm: VaultViewModel
            scenario.onActivity { activity ->
                vm = androidx.lifecycle.ViewModelProvider(activity)[VaultViewModel::class.java]
                vm.openEntry(args.getString("entry") ?: "example")
                vm.reveal(3)
                org.junit.Assert.assertEquals("android-edited-password 🔑", vm.fields[2])
                vm.save()
                assertTrue(vm.busy)
                vm.lock()
                assertFalse(vm.unlocked)
                assertTrue(vm.revealed.isEmpty() && vm.fields.all { it.isEmpty() })
            }
            compose.waitUntil(30_000) { !vm.busy }
            assertFalse(vm.unlocked)
            org.junit.Assert.assertEquals("Locked", vm.status)
            compose.onNodeWithText("Master password").assertExists()
        }
    }
}
