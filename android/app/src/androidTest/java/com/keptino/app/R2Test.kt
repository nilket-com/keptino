package com.keptino.app

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class R2Test {
    private val account = "0123456789abcdef0123456789abcdef"
    private val settings = Settings(ByteArray(32), "fixture-id", "fixture-secret", provider = "r2", account = account, bucket = "keptino-test")

    private class Reply(url: URL, val code: Int, val data: ByteArray, val tag: String? = null) : HttpURLConnection(url) {
        val sent = ByteArrayOutputStream()
        override fun getOutputStream() = sent
        override fun getInputStream() = data.inputStream()
        override fun getErrorStream() = data.inputStream()
        override fun getResponseCode() = code
        override fun getHeaderField(name: String) = if (name == "ETag") tag else null
        override fun connect() {}
        override fun disconnect() {}
        override fun usingProxy() = false
    }

    @Test fun signedReadAndConditionalWriteUseLinuxObjectBytes() {
        val vault = InstrumentationRegistry.getInstrumentation().context.assets.open("linux-debug.keptino").use { it.readBytes() }
        val body = java.util.Base64.getEncoder().encode(vault)
        var code = 200
        lateinit var last: Reply
        val r2 = S3Remote(settings) { url -> Reply(url, code, body, "\"old\"").also { last = it } }
        val objectRead = r2.fetch("vaultdebug")
        assertArrayEquals(vault, objectRead.bytes)
        assertEquals("https://$account.r2.cloudflarestorage.com/keptino-test/vaultdebug.keptino", last.url.toString())
        assertTrue(last.getRequestProperty("Authorization").contains("/auto/s3/aws4_request"))
        assertFalse(last.instanceFollowRedirects)
        assertTrue(r2.put("vaultdebug", vault, objectRead))
        assertEquals("\"old\"", last.getRequestProperty("If-Match"))
        assertArrayEquals(body, last.sent.toByteArray())
        assertEquals(java.security.MessageDigest.getInstance("SHA-256").digest(body).toHexString(),
            last.getRequestProperty("x-amz-content-sha256"))
        code = 412
        assertFalse(r2.put("vaultdebug", vault, RemoteObject(null)))
        assertEquals("*", last.getRequestProperty("If-None-Match"))
        for (invalid in listOf(null, "W/\"old\"", "\"\"", "\"*\"")) {
            assertThrows(IllegalArgumentException::class.java) { r2.put("vaultdebug", vault, RemoteObject(vault, invalid)) }
        }
    }

    @Test fun awsGoogleAndCustomBucketsUseTheirOwnHostRegionAndConditionalWrites() {
        val cases = listOf(
            Triple("aws", "us-east-2", "s3.us-east-2.amazonaws.com"),
            Triple("aws", "cn-north-1", "s3.cn-north-1.amazonaws.com.cn"),
            Triple("gcs", "auto", "storage.googleapis.com"),
            Triple("s3", "test-region", "bucket.example:9443")
        )
        for ((kind, region, host) in cases) {
            val profile = BucketProfile(kind, kind, "fixture", region, "id", "secret", if (kind == "s3") "https://$host" else "")
            lateinit var request: Reply
            val client = S3Remote(profile) { Reply(it, 200, "AQ==".toByteArray(), "\"etag\"").also { result -> request = result } }
            val previous = client.fetch("my vault")
            assertTrue(client.put("my vault", byteArrayOf(2), previous))
            assertEquals("https://$host/fixture/my%20vault.keptino", request.url.toString())
            assertTrue(request.getRequestProperty("Authorization").contains("/$region/s3/aws4_request"))
            assertEquals("\"etag\"", request.getRequestProperty("If-Match"))
        }
    }

    @Test fun backblazeUsesRegionalScopeAndUnconditionalPut() {
        val b2 = Settings(ByteArray(32), "fixture-id", "fixture-secret", "backblaze", bucket = "fixture", region = "us-west-004")
        lateinit var last: Reply
        val client = S3Remote(Settings.parse(b2.encode())) { Reply(it, 200, "AQ==".toByteArray()).also { reply -> last = reply } }
        val saved = client.fetch("my vault")
        assertArrayEquals(byteArrayOf(1), saved.bytes)
        assertEquals("https://s3.us-west-004.backblazeb2.com/fixture/my%20vault.keptino", last.url.toString())
        assertTrue(last.getRequestProperty("Authorization").contains("/us-west-004/s3/aws4_request"))
        assertFalse(last.instanceFollowRedirects)
        assertTrue(client.put("my vault", byteArrayOf(2), saved))
        assertNull(last.getRequestProperty("If-Match"))
        assertNull(last.getRequestProperty("If-None-Match"))
        assertArrayEquals("Ag==".toByteArray(), last.sent.toByteArray())
        assertEquals("us-west-004", Settings.backblazeRegion("https://s3.us-west-004.backblazeb2.com/"))
        assertThrows(IllegalArgumentException::class.java) { Settings.backblazeRegion("https://elsewhere.invalid") }
    }

    @Test fun missingDeniedAndOversizeAreDistinct() {
        fun remote(code: Int, xml: String) = S3Remote(settings) { Reply(it, code, xml.toByteArray()) }
        assertNull(remote(404, "<Error><Code>NoSuchKey</Code></Error>").fetch("main").bytes)
        for ((code, body) in listOf(404 to "<Error><Code>NoSuchBucket</Code></Error>", 403 to "", 302 to "")) {
            assertThrows(IllegalStateException::class.java) { remote(code, body).fetch("main") }
        }
        val oversize = S3Remote(settings) { object : HttpURLConnection(it) {
            override fun getResponseCode() = 200
            override fun getContentLengthLong() = MAX_VAULT_BODY_BYTES.toLong() + 1
            override fun getInputStream() = error("body was read")
            override fun connect() {}
            override fun disconnect() {}
            override fun usingProxy() = false
        } }
        assertEquals("Cloudflare R2 vault is too large", assertThrows(IllegalStateException::class.java) { oversize.fetch("main") }.message)
    }

    @Test fun settingsRemainSafeAcrossUpgradesAndDowngrades() {
        val legacy = JSONObject(Settings(ByteArray(32)).encode().decodeToString())
        legacy.remove("provider")
        assertNull(Settings.parse(legacy.toString().toByteArray()).remote())
        legacy.put("keyId", "old-id").put("appKey", "old-secret")
        val retired = Settings.parse(legacy.toString().toByteArray())
        assertEquals(Settings.LEGACY_MESSAGE, assertThrows(IllegalStateException::class.java) { retired.remote() }.message)
        assertFalse(retired.encode().decodeToString().contains("old-secret"))
        val encoded = settings.encode()
        val previousReader = JSONObject(encoded.decodeToString())
        assertEquals("", previousReader.getString("keyId"))
        assertEquals("", previousReader.getString("appKey"))
        val restored = Settings.parse(encoded)
        assertEquals("fixture-secret", restored.default?.appKey)
        assertTrue(restored.remote()?.conditional == true)
    }

    @Test fun streamFromAppPrivateFifo() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val dir = java.nio.file.Files.createTempDirectory(context.cacheDir.toPath(), "fixture").toFile()
        val pipe = File(dir, "r2-setup.pipe")
        val token = "1".repeat(32)
        try {
            val receiver = async(Dispatchers.IO) { UsbSetup.receive(dir) }
            kotlinx.coroutines.withTimeout(5000) { while (!pipe.exists()) delay(10) }
            val message = listOf("KPR2", "03".repeat(32), "keptino-test", account, "fixture-id", "fixture-secret", token, "")
                .joinToString("\u0000").toByteArray()
            val frame = ByteBuffer.allocate(message.size + 4).putInt(message.size).put(message).array()
            pipe.outputStream().use { it.write(frame) }
            val result = receiver.await()
            assertEquals(token, result.token)
            assertArrayEquals(ByteArray(32) { 3 }, result.settings.pepper)
            assertEquals(settings.default?.location, result.settings.default?.location)
            assertFalse(pipe.exists())
        } finally { dir.deleteRecursively() }
        Unit
    }
}
