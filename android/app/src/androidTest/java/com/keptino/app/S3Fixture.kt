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
        val port = requireNotNull(args.getString("s3ProxyPort")).toInt()
        val certificate = java.util.Base64.getDecoder().decode(args.getString("s3Ca"))
        val keys = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("fixture", CertificateFactory.getInstance("X.509").generateCertificate(certificate.inputStream()))
        }
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(keys) }
        HttpsURLConnection.setDefaultSSLSocketFactory(SSLContext.getInstance("TLS").apply { init(null, trust.trustManagers, null) }.socketFactory)
        val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", port))
        val previous = ProxySelector.getDefault()
        ProxySelector.setDefault(object : ProxySelector() {
            override fun select(uri: URI): List<Proxy> =
                if (uri.host == "s3.keptino-test.backblazeb2.com") listOf(proxy) else previous.select(uri)
            override fun connectFailed(uri: URI, address: java.net.SocketAddress, error: java.io.IOException) =
                previous.connectFailed(uri, address, error)
        })
        return Settings(pepper, "test-key-id", "test-app-key", provider = "backblaze", bucket = "mobile-interop-bucket", region = "keptino-test")
    }
}
