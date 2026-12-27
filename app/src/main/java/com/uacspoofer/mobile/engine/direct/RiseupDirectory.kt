// SCD-COR Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import android.content.Context
import android.util.AtomicFile
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.vpn.ClockFault
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManagerFactory
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject

internal object RiseupDirectory {
    private const val ORIGIN = "https://api.black.riseup.net"
    private const val DAY = 86_400_000L
    private val initialCountries = listOf("ca", "fr", "nl", "us")
    val countries = MutableStateFlow(initialCountries)
    internal fun prefs(ctx: Context) = ctx.getSharedPreferences("direct_riseup", Context.MODE_PRIVATE)

    fun loadCountries(ctx: Context) {
        countries.value = prefs(ctx).getStringSet("countries", null)?.takeIf { it.isNotEmpty() }?.sorted() ?: initialCountries
    }

    private val hostname = Regex("""([a-z0-9][a-z0-9-]{0,62})\.riseup\.net""")
    private val code = Regex("[A-Z]{2}")
    private fun publicIpv4(address: String): Boolean {
        val parts = address.split('.').map { part ->
            if (!part.matches(Regex("0|[1-9][0-9]{0,2}"))) return false
            part.toInt().takeIf { it <= 255 } ?: return false
        }
        if (parts.size != 4) return false
        val (a, b) = parts
        return a in 1..223 && a != 10 && a != 127 && !(a == 169 && b == 254) &&
            !(a == 172 && b in 16..31) && !(a == 192 && b == 168) && !(a == 100 && b in 64..127) &&
            !(a == 198 && b in 18..19)
    }

    internal fun parse(json: String): List<GateRelay> {
        val doc = JSONObject(json)
        val locations = doc.getJSONObject("locations")
        val defaults = doc.getJSONObject("openvpn_configuration")
        require(defaults.getString("auth") == "SHA512" && defaults.getString("data-ciphers") == "AES-256-GCM" &&
            defaults.getString("tls-cipher") == "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384" &&
            defaults.getString("tls-version-min") == "1.2") { "Unsupported Riseup OpenVPN profile" }
        val gateways = doc.getJSONArray("gateways")
        return buildList {
            for (i in 0 until minOf(128, gateways.length())) {
                val gateway = gateways.getJSONObject(i)
                val ip = gateway.optString("ip_address")
                val name = hostname.matchEntire(gateway.optString("host"))?.groupValues?.get(1) ?: continue
                val country = locations.optJSONObject(gateway.optString("location"))?.optString("country_code") ?: continue
                if (!code.matches(country) || !publicIpv4(ip)) continue
                val transports = gateway.optJSONObject("capabilities")?.optJSONArray("transport") ?: continue
                for (j in 0 until transports.length()) {
                    val t = transports.getJSONObject(j)
                    val protocols = t.optJSONArray("protocols") ?: continue
                    if (t.optString("type") != "openvpn" || (0 until protocols.length()).none { protocols.optString(it) == "tcp" }) continue
                    val ports = t.optJSONArray("ports") ?: continue
                    for (k in 0 until ports.length()) {
                        val port = ports.optString(k).toIntOrNull()?.takeIf { it in 1..65535 } ?: continue
                        val priority = when (port) { 443 -> 4L; 1194 -> 3L; 80 -> 2L; else -> 1L }
                        add(GateRelay(ip, port, country.lowercase(java.util.Locale.ROOT), priority, "", name))
                    }
                }
            }
        }.distinctBy { it.id }.also { check(it.isNotEmpty()) { "Riseup published no compatible TCP gateways" } }
    }

    private suspend fun fetch(url: String, proxy: Proxy, limit: Int, timeoutMs: Int, sockets: SSLSocketFactory? = null): String =
        withDirectHttps(URL(url), proxy) { c ->
            sockets?.let { c.sslSocketFactory = it }
            c.connectTimeout = timeoutMs
            c.readTimeout = timeoutMs + 1_000
            c.instanceFollowRedirects = false
            c.useCaches = false
            check(c.responseCode == 200) { "Riseup API returned HTTP " + c.responseCode }
            c.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buffer = ByteArray(4096)
                while (true) {
                    val n = input.read(buffer)
                    if (n < 0) break
                    check(out.size() + n <= limit) { "Riseup API response too large" }
                    out.write(buffer, 0, n)
                }
                out.toString("UTF-8")
            }
        }

    private fun apiTrust(ca: String): SSLSocketFactory {
        val root = CertificateFactory.getInstance("X.509").generateCertificate(ca.byteInputStream()) as X509Certificate
        root.checkValidity()
        val anchors = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("riseup", root)
        }
        val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(anchors) }
        return SSLContext.getInstance("TLS").apply { init(null, tm.trustManagers, null) }.socketFactory
    }

    private val keyBlock = Regex("""-----BEGIN ((?:RSA |EC )?PRIVATE KEY)-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END \1-----""")
    private val certBlock = Regex("""-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----""")

    suspend fun candidates(
        ctx: Context, base: Int, country: String, previous: String?, preferred: String?,
        download: suspend (limitMs: Int) -> String = { fetch("$ORIGIN/3/config/eip-service.json", loopback(base), 256 * 1024, it) },
    ): List<GateRelay> {
        val p = prefs(ctx)
        val now = System.currentTimeMillis()
        fun cached() = p.getString("directory", null)?.let { runCatching { parse(it) }.getOrNull() }.orEmpty()
        fun inCountry(rows: List<GateRelay>) = rows.filter { country.isEmpty() || it.country.equals(country, true) }
        suspend fun load(): List<GateRelay> = try {
            withGrowingLimits(7_000, 14_000) { limit ->
                val json = download(limit)
                parse(json).also { relays ->
                    val codes = relays.map { it.country }.toSet()
                    p.edit().putString("directory", json).putLong("updated", System.currentTimeMillis()).putStringSet("countries", codes).apply()
                    countries.value = codes.sorted()
                }
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            AppLogRepository.warning(LogSource.XRAY, "Riseup directory was not refreshed: ${e.message}")
            emptyList()
        }
        val saved = cached()
        val current = saved.isNotEmpty() && now - p.getLong("updated", 0) in 0..6 * 3_600_000L
        var selected = inCountry(saved).ifEmpty { inCountry(builtIn(ctx)) }
        if (!current) {
            if (selected.isNotEmpty()) listRefresh.start { load() } else selected = inCountry(load())
        }
        check(selected.isNotEmpty()) { "No Riseup TCP gateway for $country" }
        return orderExitRelays(GateDirectory.ranked(selected, p, now), previous, preferred)
    }

    internal val listRefresh = BackgroundRefresh()
    internal val certificateRefresh = BackgroundRefresh()

    internal fun builtIn(ctx: Context): List<GateRelay> =
        parse(ctx.assets.open("direct/riseup-eip.json").bufferedReader().use { it.readText() })

    private fun loopback(port: Int) = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))

    private fun authority(ctx: Context) = ctx.assets.open("direct/riseup-ca.pem").bufferedReader().use { it.readText() }.trim()

    internal class Certificate(bundle: String, val saved: Boolean) {
        val key = keyBlock.find(bundle)?.value ?: error("Invalid Riseup private key")
        val cert = certBlock.find(bundle)?.value ?: error("Invalid Riseup certificate")
        private val dates = CertificateFactory.getInstance("X.509").generateCertificate(cert.byteInputStream()) as X509Certificate
        private val lifetime = dates.notAfter.time - dates.notBefore.time

        fun check(now: Long) = dates.checkValidity(java.util.Date(now))
        fun isValid(now: Long) = runCatching { check(now) }.isSuccess
        fun isFresh(now: Long) = isValid(now) && now < dates.notAfter.time - minOf(DAY, lifetime / 10)
    }

    internal suspend fun certificate(
        ctx: Context, base: Int, renew: Boolean = false, now: Long = System.currentTimeMillis(),
        download: suspend (limitMs: Int) -> String = {
            fetch("$ORIGIN:4430/3/cert", loopback(base), 32 * 1024, it, apiTrust(authority(ctx)))
        },
    ): Certificate {
        val file = AtomicFile(File(ctx.noBackupFilesDir, "direct-riseup.pem"))
        val saved = if (renew) null
            else runCatching { Certificate(file.openRead().use { it.readBytes() }.toString(Charsets.US_ASCII), saved = true) }.getOrNull()
        if (saved?.isFresh(now) == true) return saved
        suspend fun load() = withGrowingLimits(7_000, 14_000) { limit ->
            Certificate(download(limit), saved = false).also {
                it.check(now)
                save(file, it)
            }
        }
        if (saved?.isValid(now) == true) {
            certificateRefresh.start {
                try {
                    load()
                } catch (e: Exception) {
                    AppLogRepository.warning(LogSource.XRAY, "Riseup certificate was not renewed: ${e.javaClass.simpleName}")
                }
            }
            return saved
        }
        return try {
            load()
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            throw if (ClockFault.inCauses(e) || (e is javax.net.ssl.SSLException && ClockFault.behind(now)))
                ClockFault.error("the Riseup certificate is not valid at the time of this device") else e
        }
    }

    private fun save(file: AtomicFile, certificate: Certificate) {
        try {
            val out = file.startWrite()
            try {
                out.write((certificate.key + "\n" + certificate.cert + "\n").toByteArray(Charsets.US_ASCII))
                file.finishWrite(out)
            } catch (e: Exception) { file.failWrite(out); throw e }
        } catch (e: java.io.IOException) {
            AppLogRepository.warning(LogSource.XRAY, "Riseup certificate was not saved: ${e.javaClass.simpleName}")
        }
    }

    internal fun refusesCertificate(message: String?): Boolean =
        message != null && !message.startsWith("OpenVPN timed out") &&
            listOf("alert", "certificate", "TLS Error", "TLS_ERROR", "AUTH_FAILED").any { message.contains(it, ignoreCase = true) }

    internal fun withProfile(ctx: Context, r: GateRelay, certificate: Certificate): GateRelay {
        val ca = authority(ctx)
        val profile = """client
            |dev tun
            |proto tcp-client
            |remote ${r.ip} ${r.port}
            |remote-cert-tls server
            |tls-version-min 1.2
            |tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384
            |data-ciphers AES-256-GCM
            |auth SHA512
            |nobind
            |persist-key
            |auth-nocache
            |connect-retry-max 1
            |connect-timeout 7
            |verb 3
            |<ca>
            |$ca
            |</ca>
            |<cert>
            |${certificate.cert}
            |</cert>
            |<key>
            |${certificate.key}
            |</key>
            |""".trimMargin()
        return r.copy(config = profile)
    }
}
