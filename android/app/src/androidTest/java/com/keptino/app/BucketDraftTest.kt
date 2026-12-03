package com.keptino.app

import android.content.Intent
import android.provider.Settings.ACTION_SETTINGS
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.v2.createEmptyComposeRule
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BucketDraftTest {
    @JvmField @Rule val compose = createEmptyComposeRule()
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val device = UiDevice.getInstance(instrumentation)
    private val account = "ab".repeat(16)

    // Visit another app in the same task, then use Back just as after copying a key.
    private fun switchApps(scenario: ActivityScenario<MainActivity>) {
        scenario.onActivity { it.startActivity(Intent(ACTION_SETTINGS)) }
        compose.waitUntil(10_000) { scenario.state == Lifecycle.State.CREATED }
        device.pressBack()
        compose.waitUntil(10_000) { scenario.state == Lifecycle.State.RESUMED }
    }

    private fun fill(label: String, value: String) {
        compose.onNodeWithText(label).performScrollTo().performTextReplacement(value)
    }

    @Test fun setupKeepsBucketFieldsAcrossAppSwitchAndRecreation() {
        LegacySettings.clear(context)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            compose.onNode(isToggleable()).performScrollTo().performClick()
            fill("R2 account ID", account)
            fill("R2 secret access key", "setup-secret")
            switchApps(scenario)
            fill("R2 bucket name", "setup-bucket")
            switchApps(scenario)
            fill("R2 access key ID", "setup-id")
            scenario.recreate()
            compose.onNodeWithText("R2 bucket name").assertTextContains("setup-bucket")
            compose.onNodeWithText("R2 account ID").assertTextContains(account)
            compose.onNodeWithText("R2 access key ID").assertTextContains("setup-id")
            scenario.onActivity {
                val vm = ViewModelProvider(it)[VaultViewModel::class.java]
                assertEquals("setup-secret", vm.setupBucket.secret)
                vm.lock()
            }
            compose.onNodeWithText("Application key ID").assertExists()
        }
    }

    @Test fun addAndChangeKeysSurviveAppSwitchesAndDiscardCanceledOrLockedDrafts() {
        val credential = DeviceCredential.fromArguments()
        LegacySettings.write(context, Settings(ByteArray(32)))
        try {
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                compose.onNodeWithContentDescription("Settings").performClick()
                compose.onNodeWithText("Storage").performScrollTo().performClick()
                credential.enterPin()
                compose.onNodeWithText("Add bucket").performScrollTo().performClick()
                fill("Profile name", "email backup")
                compose.onNodeWithText(BACKBLAZE_B2).performScrollTo().performClick()
                compose.onNodeWithText("Cloudflare R2").performClick()
                fill("R2 account ID", account)
                switchApps(scenario)
                fill("Bucket name", "draft-bucket")
                fill("Secret access key", "first-secret")
                switchApps(scenario)
                scenario.recreate()
                fill("Access key ID", "first-id")
                compose.onNodeWithText("Save profile").performClick()
                credential.enterPin()
                credential.enterPin()
                compose.waitUntil(15_000) {
                    compose.onAllNodesWithText("Saved email backup").fetchSemanticsNodes().isNotEmpty()
                }
                scenario.onActivity {
                    val saved = ViewModelProvider(it)[VaultViewModel::class.java].bucketRows.single().profile
                    assertEquals(BucketProfile("email backup", "r2", "draft-bucket", account, "first-id", "first-secret"), saved)
                }
                fun changeKeys() {
                    compose.onNodeWithText("Change keys").performScrollTo().performClick()
                }
                changeKeys()
                fill("Access key ID", "new-id")
                fill("Secret access key", "new-secret")
                switchApps(scenario)
                compose.onNodeWithText("Change keys for email backup").assertExists()
                compose.onNodeWithText("Access key ID").assertTextContains("new-id")
                scenario.onActivity {
                    assertEquals("new-secret", ViewModelProvider(it)[VaultViewModel::class.java].editingBucket?.secret)
                }
                compose.onNodeWithText("Cancel").performClick()
                changeKeys()
                compose.onNodeWithText("Access key ID").assertTextContains("first-id")
                scenario.onActivity {
                    val vm = ViewModelProvider(it)[VaultViewModel::class.java]
                    assertEquals("", vm.editingBucket?.secret)
                    vm.lock()
                    assertNull(vm.editingBucket)
                }
                compose.onNodeWithText("Save profile").assertDoesNotExist()
            }
        } finally {
            LegacySettings.clear(context)
        }
    }
}
