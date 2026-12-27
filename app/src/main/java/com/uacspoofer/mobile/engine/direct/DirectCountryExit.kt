// SCD-COR Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import android.net.VpnService
import com.uacspoofer.mobile.engine.pow.PowPsiphonClient
import com.uacspoofer.mobile.engine.pow.PowPsiphonProtocols
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.InetAddress
import java.net.URL

class DirectPsiphonService : com.uacspoofer.mobile.engine.pow.PowPsiphonService()

internal class DirectCountryExit(private val service: VpnService) {
    private var client: PowPsiphonClient? = null
    @Volatile private var running = false
    @Volatile private var exited = false

    fun allocatePort(): Int = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

    suspend fun start(wireGuardPort: Int, region: String, port: Int): String {
        val dataDir = service.getDir("uac-direct-exit", 0).absolutePath
        var lastFailure: Exception? = null
        for (strategy in PowPsiphonProtocols.ladder(direct = false)) {
            val connected = CompletableDeferred<Unit>()
            val portReady = CompletableDeferred<Int>()
            val callbacks = object : PowPsiphonClient.Callbacks {
                override fun onConnecting() { running = false }
                override fun onConnected() {
                    running = true
                    connected.complete(Unit)
                }
                override fun onExiting() {
                    running = false
                    exited = true
                    onStartFailed("Psiphon stopped on the way to $region")
                }
                override fun onListeningSocksProxyPort(port: Int) { portReady.complete(port) }
                override fun onStartFailed(message: String) {
                    connected.completeExceptionally(IllegalStateException(message))
                }
                override fun onDiagnosticMessage(message: String) = Unit
                override fun onBytesTransferred(sent: Long, received: Long) = Unit
                override fun onClientRegion(region: String) = Unit
                override fun onConnectedServerRegion(region: String) = Unit
                override fun onAvailableEgressRegions(regions: List<String>) = Unit
                override fun onClientAddress(address: String) = Unit
            }
            val next = PowPsiphonClient(service, callbacks, DirectPsiphonService::class.java.name)
            client = next
            exited = false
            val config = JSONObject(PowPsiphonProtocols.buildConfig(
                socksPort = port, dataDirectory = dataDir, preferredRegion = region, strategy = strategy,
                regionTimeoutSeconds = maxOf(PowPsiphonProtocols.REGION_PHASE_TIMEOUT_SECONDS, strategy.timeoutSeconds),
            )).put("UpstreamProxyURL", "socks5://127.0.0.1:$wireGuardPort")
            try {
                next.start(config.toString())
                val boundPort = withTimeoutOrNull(psiphonStartLimitMs(config)) {
                    connected.await()
                    portReady.await()
                } ?: error("Psiphon did not connect to $region")
                check(boundPort == port) { "Psiphon bound an unexpected SOCKS port" }
                val observed = withGrowingLimits(5_000, 8_000, 12_000) { verifyCountry(boundPort, it) }
                check(region.isEmpty() || observed == region) { "Requested exit $region, verified $observed" }
                return observed
            } catch (cancelled: CancellationException) {
                withContext(NonCancellable) { stop() }
                throw cancelled
            } catch (error: Exception) {
                lastFailure = error
                stop()
            }
        }
        throw IllegalStateException("Could not verify the selected exit $region. ${lastFailure?.message.orEmpty()}", lastFailure)
    }

    fun isRunning() = running

    fun isAlive() = client != null && !exited

    suspend fun stop() {
        val stopping = client ?: return
        client = null
        try {
            stopping.stop()
        } finally {
            stopping.close()
            running = false
        }
    }

    private suspend fun verifyCountry(port: Int, limitMs: Int): String {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
        return withDirectHttps(URL("https://www.cloudflare.com/cdn-cgi/trace"), proxy) { request ->
            request.connectTimeout = limitMs
            request.readTimeout = limitMs
            request.instanceFollowRedirects = false
            request.useCaches = false
            check(request.responseCode == 200) { "Exit country check returned HTTP ${request.responseCode}" }
            request.inputStream.bufferedReader().useLines { lines ->
                lines.firstOrNull { it.startsWith("loc=") }?.substringAfter("=")
                    ?: error("Exit country check did not return a country")
            }
        }
    }
}

internal fun psiphonStartLimitMs(config: JSONObject): Long =
    maxOf(30_000L, (config.getInt("EstablishTunnelTimeoutSeconds") + 8) * 1_000L)
