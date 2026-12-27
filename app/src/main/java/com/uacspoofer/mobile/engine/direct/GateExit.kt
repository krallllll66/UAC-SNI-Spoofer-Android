// SCD-COR Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import android.content.Context
import android.os.SystemClock
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

internal class GateExit(private val context: Context, private val provider: DirectExitProvider) {
    private val label = if (provider == DirectExitProvider.RISEUP) "RiseupVPN" else "VPN Gate"
    @Volatile private var connection: GateProcess? = null

    var activeRelay: String? = null
        private set

    suspend fun start(base: Int, port: Int, country: String, hours: Int, previous: String?, preferred: String?): String = withContext(Dispatchers.IO) {
        val own = async { runCatching { withGrowingLimits(6_000, 12_000) { trace(base, it) } }.getOrNull() }
        try {
            val riseup = provider == DirectExitProvider.RISEUP
            var count = 3
            var budget = EXIT_RELAY_BUDGET_MS
            val rows = if (riseup) RiseupDirectory.candidates(context, base, country, previous, preferred)
            else GateDirectory.candidates(context, base, country, hours).let { list ->
                if (list.old) { count = 8; budget = OLD_LIST_BUDGET_MS }
                orderExitRelays(list.relays, previous, preferred)
            }
            var certificate = if (riseup) RiseupDirectory.certificate(context, base) else null
            val quickLine = withTimeoutOrNull(QUICK_LINE_MS) { own.await() }?.let { it.elapsedMs < QUICK_LINE_MS } == true
            var renewed = false
            firstExitRelay(rows, count, label, budget, failed = { relay, e ->
                if (e is OpenVpnLocalOptionsException) throw IOException("$label: ${e.message}", e)
                AppLogRepository.warning(LogSource.XRAY, "$label relay failed (" + relay.country + "): " + e.message)
                GateDirectory.record(context, provider, relay, null)
            }) { index, relay ->
                if (previous != null && index > 0) kotlinx.coroutines.delay(1_000L * minOf(index, 2))
                suspend fun attempt(): String {
                    val profiled = certificate?.let { RiseupDirectory.withProfile(context, relay, it) } ?: relay
                    return connect(if (quickLine) profiled else forWeakLine(profiled), base, port, own)
                }
                try {
                    attempt()
                } catch (e: IOException) {
                    if (renewed || certificate?.saved != true || !RiseupDirectory.refusesCertificate(e.message)) throw e
                    AppLogRepository.info(LogSource.XRAY, "$label refused the saved certificate; asking for a new one")
                    renewed = true
                    certificate = RiseupDirectory.certificate(context, base, renew = true)
                    attempt()
                }
            }
        } finally {
            own.cancel()
        }
    }

    private suspend fun connect(relay: GateRelay, base: Int, port: Int, own: Deferred<Trace?>): String {
        val candidate = GateProcess(context)
        connection = candidate
        try {
            candidate.start(relay, base, port)
            val exit = withGrowingLimits(6_000, 12_000) { trace(port, it) }
            val differs = own.await()?.let { it.ip != exit.ip } ?: true
            check(differs && exit.country.equals(relay.country, true)) { "Exit IP or country did not match " + relay.country }
            val rate = withGrowingLimits(6_000, 12_000) { downloadRate(port, it) }
            GateDirectory.record(context, provider, relay, rate)
            if (provider == DirectExitProvider.RISEUP) android.util.Log.i("UAC-Riseup", "Verified ${exit.country} changed_ip=$differs")
            AppLogRepository.info(LogSource.XRAY, "$label verified country=${exit.country} HTTPS bytes=$CHECK_BYTES")
            activeRelay = relay.id
            return exit.country
        } catch (e: Exception) {
            candidate.stop()
            connection = null
            throw e
        }
    }

    private suspend fun downloadRate(port: Int, limitMs: Int): Long {
        val began = SystemClock.elapsedRealtime()
        val bytes = withDirectHttps(URL("https://speed.cloudflare.com/__down?bytes=$CHECK_BYTES"), proxy(port)) { c ->
            c.connectTimeout = limitMs; c.readTimeout = limitMs; c.useCaches = false
            c.instanceFollowRedirects = false
            check(c.responseCode == 200)
            c.inputStream.use { input ->
                val buffer = ByteArray(4096)
                var size = 0
                while (size < CHECK_BYTES) { val n = input.read(buffer); if (n < 0) break; size += n }
                size
            }
        }
        check(bytes == CHECK_BYTES) { "$label HTTPS payload truncated" }
        return bytes * 1000L / (SystemClock.elapsedRealtime() - began).coerceAtLeast(1)
    }

    private class Trace(val ip: String, val country: String, val elapsedMs: Long)

    private fun proxy(port: Int) = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
    private suspend fun trace(port: Int, limitMs: Int): Trace {
        val began = SystemClock.elapsedRealtime()
        return withDirectHttps(URL("https://www.cloudflare.com/cdn-cgi/trace"), proxy(port)) { c ->
            c.connectTimeout = limitMs; c.readTimeout = limitMs; c.useCaches = false; c.instanceFollowRedirects = false
            check(c.responseCode == 200) { "Exit lookup HTTP " + c.responseCode }
            val values = c.inputStream.bufferedReader().useLines { rows -> rows.take(48).associate { it.substringBefore('=') to it.substringAfter('=') } }
            val ip = values["ip"].orEmpty()
            val country = values["loc"].orEmpty()
            check(ip.matches(Regex("[0-9a-fA-F:.]{3,45}")) && country.matches(Regex("[A-Z]{2}"))) { "Invalid exit lookup" }
            Trace(ip, country, SystemClock.elapsedRealtime() - began)
        }
    }
    fun isRunning() = connection?.isRunning() == true
    fun processAlive() = connection?.processAlive() == true
    fun stop() { connection?.stop(); connection = null }
}

internal suspend fun <T> firstExitRelay(
    rows: List<GateRelay>, count: Int, label: String, budgetMs: Long = EXIT_RELAY_BUDGET_MS,
    failed: suspend (GateRelay, Exception) -> Unit = { _, _ -> },
    attempt: suspend (index: Int, relay: GateRelay) -> T,
): T {
    var counted = 0
    var last: Exception? = null
    var found: Result<T>? = null
    val ended = withTimeoutOrNull(budgetMs) {
        for ((index, relay) in rows.take(maxOf(count, EXIT_RELAY_MAX)).withIndex()) {
            if (counted >= count) break
            try {
                found = Result.success(attempt(index, relay))
                break
            } catch (e: Exception) {
                currentCoroutineContext().ensureActive()
                failed(relay, e)
                last = e
                if (!refusesLogin(e.message)) counted++
            }
        }
    }
    found?.let { return it.getOrThrow() }
    if (ended == null) throw IOException("$label: no relay connected in ${budgetMs / 1000} s" + last?.let { ", the last said: " + it.message }.orEmpty(), last)
    throw IOException("$label: " + last?.message, last)
}

internal fun refusesLogin(message: String?): Boolean =
    message != null && listOf("AUTH_FAILED", "auth-failure", "Verification Failed").any { message.contains(it, ignoreCase = true) }

internal const val EXIT_RELAY_MAX = 6
internal const val EXIT_RELAY_BUDGET_MS = 40_000L
internal const val OLD_LIST_BUDGET_MS = 60_000L

internal fun orderExitRelays(rows: List<GateRelay>, previous: String?, preferred: String?): List<GateRelay> =
    rows.sortedWith(compareBy<GateRelay> { it.id == previous }.thenByDescending { it.id == preferred })

internal const val OPENVPN_START_LIMIT_MS = 35_000L

private const val QUICK_LINE_MS = 2_500L

private const val CHECK_BYTES = 16_384

internal fun forWeakLine(relay: GateRelay): GateRelay =
    relay.copy(config = relay.config.replace("connect-timeout 7\n", "connect-timeout 15\n"))
