package com.keptino.app

import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ProxySelector
import java.net.URI
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** Only the instrumentation process routes this fixture region through adb reverse. */
internal object S3Fixture {
    fun settings(pepper: ByteArray): Settings {
        val args = InstrumentationRegistry.getArguments()
        val keys = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null, null) }
        fun route(prefix: String): Proxy {
            val port = requireNotNull(args.getString(prefix + "ProxyPort")).toInt()
            val cert = java.util.Base64.getDecoder().decode(args.getString(prefix + "Ca"))
            keys.setCertificateEntry(prefix, CertificateFactory.getInstance("X.509").generateCertificate(cert.inputStream()))
            return Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
        }
        val routes = mutableMapOf("s3.keptino-test.backblazeb2.com" to route("s3"))
        val account = "a".repeat(32)
        if (args.containsKey("r2ProxyPort")) routes["$account.r2.cloudflarestorage.com"] = route("r2")
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(keys) }
        HttpsURLConnection.setDefaultSSLSocketFactory(SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory)
        val previous = ProxySelector.getDefault()
        ProxySelector.setDefault(object : ProxySelector() {
            override fun select(uri: URI): List<Proxy> =
                routes[uri.host]?.let { listOf(it) } ?: previous.select(uri)
            override fun connectFailed(uri: URI, address: java.net.SocketAddress, error: java.io.IOException) =
                previous.connectFailed(uri, address, error)
        })
        val settings = Settings(pepper, "test-key-id", "test-app-key", provider = "backblaze", bucket = "mobile-interop-bucket", region = "keptino-test")
        return if (args.containsKey("r2ProxyPort")) settings.withProfile(BucketProfile("R2 backup", "r2",
            "mobile-interop-bucket", account, "test-key-id", "test-app-key")) else settings
    }
}
