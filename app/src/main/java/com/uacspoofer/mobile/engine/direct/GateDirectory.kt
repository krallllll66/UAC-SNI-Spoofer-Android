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
import java.io.File
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.util.zip.GZIPInputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

internal data class GateRelay(val ip: String, val port: Int, val country: String, val score: Long, val config: String, val serverName: String = "opengw.net") {
    val id get() = "$ip:$port"
    override fun toString() = "$id/$country"
}

internal class GateList(val relays: List<GateRelay>, val old: Boolean)

internal class BackgroundRefresh {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile var job: Job? = null
        private set

    @Synchronized fun start(work: suspend () -> Unit) {
        if (job?.isActive == true) return
        job = scope.launch { work() }
    }
}

internal object GateDirectory {
    private const val MAX_BYTES = 4 * 1024 * 1024
    private const val WEEK = 7 * 24 * 3_600_000L
    val countries = MutableStateFlow<List<String>>(emptyList())
    private fun prefs(ctx: Context) = ctx.getSharedPreferences("direct_gate_directory", Context.MODE_PRIVATE)
    fun loadCountries(ctx: Context) {
        countries.value = prefs(ctx).getStringSet("countries", null)?.takeIf { it.isNotEmpty() }?.sorted() ?: SEED_COUNTRIES
    }

    internal val refresh = BackgroundRefresh()

    suspend fun candidates(
        ctx: Context, basePort: Int, country: String, hours: Int, now: Long = System.currentTimeMillis(),
        download: suspend (limitMs: Int) -> ByteArray = { fetch(basePort, it) },
    ): GateList = withContext(Dispatchers.IO) {
        val directory = AtomicFile(File(ctx.noBackupFilesDir, "direct-gate.csv"))
        val p = prefs(ctx)
        val age = now - p.getLong("updated", 0)
        fun cached() = runCatching { directory.openRead().use { parse(it.readBytes()) } }.getOrDefault(emptyList())
        fun inCountry(rows: List<GateRelay>) = rows.filter { country.isBlank() || it.country.equals(country, true) }
        val saved = cached()
        val current = saved.isNotEmpty() && age in 0..hours * 3_600_000L
        if (current) inCountry(saved).takeIf { it.isNotEmpty() }?.let { return@withContext GateList(ranked(it, p, now), old = false) }
        val here = inCountry(saved)
        val builtIn = if (here.isEmpty()) inCountry(seed(ctx)) else emptyList()
        val known = here.ifEmpty { builtIn }
        var failure: Exception? = null
        var old = known
        if (!current) {
            val knownAge = if (here.isNotEmpty()) age else now - seedTime
            if (known.isNotEmpty() && knownAge in 0..AT_ONCE_MS) {
                refresh.start {
                    try {
                        load(directory, p, now, download)
                    } catch (e: Exception) {
                        AppLogRepository.warning(LogSource.XRAY, "VPN Gate directory was not refreshed: ${e.message}")
                    }
                }
                return@withContext GateList(ranked(known, p, now), old = true)
            }
            try {
                val rows = inCountry(load(directory, p, now, download))
                if (rows.isNotEmpty()) return@withContext GateList(ranked(rows, p, now), old = false)
                old = builtIn.ifEmpty { inCountry(seed(ctx)) }
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                AppLogRepository.warning(LogSource.XRAY, "VPN Gate directory was not refreshed: ${e.message}")
                failure = e
            }
        }
        if (old.isEmpty()) throw IllegalStateException("No VPN Gate TCP relay for $country" + failure?.let { ": " + it.message }.orEmpty(), failure)
        GateList(ranked(old, p, now), old = true)
    }

    private const val AT_ONCE_MS = 24 * 3_600_000L
    private val seedTime: Long by lazy {
        java.text.SimpleDateFormat("yyyy-MM-dd", java.util.Locale.US).apply { timeZone = java.util.TimeZone.getTimeZone("UTC") }.parse(SEED_DAY)!!.time
    }

    private suspend fun load(directory: AtomicFile, p: android.content.SharedPreferences, now: Long, download: suspend (limitMs: Int) -> ByteArray): List<GateRelay> {
        val (bytes, rows) = withTimeout(DOWNLOAD_LIMIT_MS) {
            withGrowingLimits(6_000, 12_000) { limit ->
                val bytes = download(limit)
                bytes to parse(bytes).also { check(it.isNotEmpty()) { "VPN Gate directory contained no supported TCP relays" } }
            }
        }
        val file = directory.startWrite()
        try { file.write(bytes); directory.finishWrite(file) } catch (e: Exception) { directory.failWrite(file); throw e }
        val codes = rows.map { it.country }.toSet()
        p.edit().putLong("updated", now).putStringSet("countries", codes).apply()
        countries.value = codes.sorted()
        return rows
    }

    private suspend fun fetch(basePort: Int, limitMs: Int): ByteArray =
        withDirectHttps(URL("https://www.vpngate.net/api/iphone/"), Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", basePort))) { conn ->
            conn.connectTimeout = limitMs
            conn.readTimeout = limitMs + 4_000
            conn.instanceFollowRedirects = false
            check(conn.responseCode == 200) { "VPN Gate directory HTTP " + conn.responseCode }
            conn.inputStream.use { input ->
                val out = java.io.ByteArrayOutputStream()
                val buf = ByteArray(16_384)
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    check(out.size() + n <= MAX_BYTES) { "VPN Gate directory too large" }
                    out.write(buf, 0, n)
                }
                out.toByteArray()
            }
        }

    internal fun seed(ctx: Context): List<GateRelay> =
        ctx.assets.open("direct/gate-seed.csv.gz").use { src -> GZIPInputStream(src).use { parse(it.readBytes()) } }
    internal fun ranked(candidates: List<GateRelay>, p: android.content.SharedPreferences, now: Long) =
        candidates.sortedWith(compareBy<GateRelay> { now - p.getLong("failed/" + it.id, 0) in 0..900_000L }
            .thenByDescending { now - p.getLong("good/" + it.id, 0) in 0..WEEK }
            .thenByDescending { p.getLong("rate/" + it.id, 0) }.thenByDescending { it.score })

    fun record(ctx: Context, provider: DirectExitProvider, relay: GateRelay, rate: Long?) {
        val p = if (provider == DirectExitProvider.RISEUP) RiseupDirectory.prefs(ctx) else prefs(ctx)
        val edit = p.edit()
        val now = System.currentTimeMillis()
        for ((key, timestamp) in p.all) {
            if ((key.startsWith("failed/") || key.startsWith("good/")) && timestamp is Long && now - timestamp !in 0..WEEK) {
                edit.remove(key)
                if (key.startsWith("good/")) edit.remove("rate/" + key.substringAfter('/'))
            }
        }
        if (rate == null) edit.putLong("failed/" + relay.id, now)
        else {
            val old = p.getLong("rate/" + relay.id, rate)
            edit.putLong("good/" + relay.id, now).putLong("rate/" + relay.id, (old + rate) / 2).remove("failed/" + relay.id)
        }
        edit.apply()
    }

    private val ipv4 = Regex("""(?:[0-9]{1,3}\.){3}[0-9]{1,3}""")
    private val whitespace = Regex("\\s+")
    private val countryCode = Regex("[A-Z]{2}")
    private val blocks = listOf("ca", "cert", "key").associateWith { name ->
        Regex("(?ms)^<$name>\\s*(-----BEGIN [A-Z ]+-----[A-Za-z0-9+/=\\s-]+-----END [A-Z ]+-----)\\s*</$name>")
    }

    @OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)
    internal fun parse(data: ByteArray): List<GateRelay> {
        if (data.size > MAX_BYTES) return emptyList()
        val lines = data.toString(Charsets.UTF_8).lineSequence()
        return lines.filter { it.isNotEmpty() && it[0] !in "#*" && it.length <= 65_536 }.mapNotNull { line ->
            val head = line.split(',', limit = 8)
            if (head.size != 8) return@mapNotNull null
            val ip = head[1]
            val code = head[6]
            if (!ipv4.matches(ip) || !countryCode.matches(code)) return@mapNotNull null
            val octets = ip.split('.').map { it.toInt() }
            if (octets.any { it > 255 } || octets[0] in listOf(0, 10, 127) || octets[0] >= 224 ||
                (octets[0] == 169 && octets[1] == 254) || (octets[0] == 172 && octets[1] in 16..31) ||
                (octets[0] == 192 && octets[1] == 168) || (octets[0] == 100 && octets[1] in 64..127)) return@mapNotNull null
            val config = runCatching { kotlin.io.encoding.Base64.decode(line.substringAfterLast(',').trim()).toString(Charsets.UTF_8) }.getOrNull() ?: return@mapNotNull null
            val fields = config.lineSequence().map { it.trim() }.filter { it.startsWith("proto ") || it.startsWith("remote ") }.map { it.split(whitespace) }.toList()
            if (fields.singleOrNull { it.first() == "proto" }?.getOrNull(1) !in listOf("tcp", "tcp-client", "tcp4-client")) return@mapNotNull null
            val remote = fields.singleOrNull { it.first() == "remote" } ?: return@mapNotNull null
            val port = remote.getOrNull(2)?.toIntOrNull()?.takeIf { it in 1..65535 } ?: return@mapNotNull null
            if (remote.getOrNull(1) != ip) return@mapNotNull null
            val profile = StringBuilder("client\ndev tun\nproto tcp-client\nremote $ip $port\nremote-cert-tls server\nverify-x509-name opengw.net name\ntls-version-min 1.2\ndata-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC\ndata-ciphers-fallback AES-128-CBC\nauth SHA1\nnobind\nauth-nocache\nconnect-retry-max 1\nconnect-timeout 7\nverb 3\n")
            for ((name, pattern) in blocks) {
                val pem = pattern.find(config)?.groupValues?.get(1) ?: return@mapNotNull null
                profile.append("<$name>\n$pem\n</$name>\n")
            }
            GateRelay(ip, port, code.lowercase(java.util.Locale.US), head[2].toLongOrNull() ?: 0, profile.toString())
        }.distinctBy { it.id }.take(256).toList()
    }

    private const val DOWNLOAD_LIMIT_MS = 75_000L
    internal const val SEED_DAY = "2026-12-22"
    internal val SEED_COUNTRIES = listOf("hr", "hu", "id", "ir", "jp", "kr", "lt", "ru", "th", "us", "vn")
}
