package com.uacspoofer.mobile.engine.tor

import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.security.SecureRandom
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withTimeoutOrNull

internal class TorPreScanGate(private val now: () -> Long) {
    private val missed = HashMap<String, Pair<Int, Long>>()

    @Synchronized
    fun runs(networkKey: String): Boolean {
        val (misses, at) = missed[networkKey] ?: return true
        return runs(misses, at, now())
    }

    @Synchronized
    fun scanned(networkKey: String, live: Int, outOfTime: Boolean) {
        if (!outOfTime || live > 0) {
            missed.remove(networkKey)
            return
        }
        val time = now()
        val before = missed[networkKey]?.takeIf { time - it.second in 0 until RETRY_MS }?.first ?: 0
        missed[networkKey] = before + 1 to time
    }

    @Synchronized
    fun connected(networkKey: String, handshakeMs: Int?) {
        if (handshakeMs != null && handshakeMs in 1 until QUICK_MS) missed.remove(networkKey)
    }

    companion object {
        const val RETRY_MS = 30 * 60_000L
        const val MISSES = 2
        const val QUICK_MS = 2_000

        fun runs(misses: Int, missedAt: Long, now: Long): Boolean = misses < MISSES || now - missedAt !in 0 until RETRY_MS
    }
}

internal object WebTunnelHandshake {
    const val PROBE_TIMEOUT_MS = 3_000
    const val SCAN_BUDGET_MS = 4_000L

    const val ENOUGH_LIVE = 12
    const val WORKERS = 16
    const val MAX_PROBE = 96

    fun isSwitchingProtocols(statusLine: String): Boolean {
        val parts = statusLine.trim().split(Regex("\\s+"))
        return parts.size >= 2 &&
            parts[0].startsWith("HTTP/", ignoreCase = true) &&
            parts[1] == "101"
    }

    suspend fun rankLive(bridges: List<WebTunnelBridge>): List<WebTunnelBridge> =
        scanLive(bridges).keys.toList().ifEmpty { bridges }

    class Scan(val live: Map<WebTunnelBridge, Int>, val outOfTime: Boolean)

    suspend fun scanLive(bridges: List<WebTunnelBridge>): Map<WebTunnelBridge, Int> = scan(bridges).live

    suspend fun scan(bridges: List<WebTunnelBridge>): Scan {
        if (bridges.size < 2) return Scan(emptyMap(), outOfTime = false)
        val slice = bridges.take(MAX_PROBE)
        val collected = java.util.Collections.synchronizedList(mutableListOf<Pair<WebTunnelBridge, Int>>())
        val probes = CoroutineScope(Dispatchers.IO + SupervisorJob())
        val limiter = Semaphore(WORKERS)
        val jobs = slice.map { bridge ->
            probes.launch {
                limiter.withPermit {
                    val started = System.currentTimeMillis()
                    val liveBridge = runCatching { probeOnce(bridge, PROBE_TIMEOUT_MS) }.getOrDefault(false)
                    if (liveBridge) collected += bridge to (System.currentTimeMillis() - started).toInt()
                }
            }
        }
        val inTime = try {
            withTimeoutOrNull(SCAN_BUDGET_MS) {
                while (collected.size < ENOUGH_LIVE && jobs.any { it.isActive }) delay(40)
                true
            } == true
        } finally {
            probes.cancel()
        }
        val live = synchronized(collected) { collected.sortedBy { it.second } }
        return Scan(
            LinkedHashMap<WebTunnelBridge, Int>().apply { live.forEach { (b, ms) -> put(b, ms) } },
            outOfTime = !inTime && live.isEmpty(),
        )
    }

    internal fun probeOnce(bridge: WebTunnelBridge, timeoutMs: Int): Boolean {
        val uri = runCatching { URI(bridge.url) }.getOrNull() ?: return false
        val host = uri.host?.takeIf { it.isNotBlank() } ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        if (scheme != "https" && scheme != "http") return false
        val port = when {
            uri.port > 0 -> uri.port
            scheme == "https" -> 443
            else -> 80
        }
        val path = buildString {
            append(uri.rawPath.ifBlank { "/" })
            if (!uri.rawQuery.isNullOrBlank()) append('?').append(uri.rawQuery)
        }
        val socket = Socket()
        socket.soTimeout = timeoutMs
        socket.tcpNoDelay = true
        try {
            socket.connect(InetSocketAddress(ipv4Preferred(host), port), timeoutMs)
            val streamSocket = if (scheme == "https") wrapTls(socket, host) else socket
            val key = websocketKey()
            val request = "GET $path HTTP/1.1\r\n" +
                "Host: $host\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: Upgrade\r\n" +
                "Upgrade: websocket\r\n" +
                "Sec-WebSocket-Key: $key\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                "\r\n"
            val output = streamSocket.getOutputStream()
            output.write(request.toByteArray(Charsets.US_ASCII))
            output.flush()
            val status = readStatusLine(streamSocket.getInputStream(), timeoutMs)
            return isSwitchingProtocols(status)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun wrapTls(plain: Socket, host: String): SSLSocket {
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val ssl = factory.createSocket(plain, host, plain.port, true) as SSLSocket
        ssl.soTimeout = plain.soTimeout
        val params = ssl.sslParameters
        runCatching { params.serverNames = listOf(SNIHostName(host)) }
        params.endpointIdentificationAlgorithm = "HTTPS"
        ssl.sslParameters = params
        ssl.startHandshake()
        return ssl
    }

    private fun readStatusLine(input: java.io.InputStream, timeoutMs: Int): String {
        val buffer = ByteArrayOutputStream()
        val started = System.currentTimeMillis()
        while (buffer.size() < 512 && System.currentTimeMillis() - started < timeoutMs) {
            val next = input.read()
            if (next < 0) break
            buffer.write(next)
            val text = buffer.toString(Charsets.US_ASCII.name())
            if (text.contains("\r\n")) return text.substringBefore("\r\n")
        }
        return buffer.toString(Charsets.US_ASCII.name())
    }

    private fun websocketKey(): String {
        val table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val raw = ByteArray(16).also { SecureRandom().nextBytes(it) }
        val out = StringBuilder(24)
        var index = 0
        while (index < raw.size) {
            val b0 = raw[index].toInt() and 0xff
            val b1 = if (index + 1 < raw.size) raw[index + 1].toInt() and 0xff else 0
            val b2 = if (index + 2 < raw.size) raw[index + 2].toInt() and 0xff else 0
            out.append(table[b0 shr 2])
            out.append(table[((b0 and 3) shl 4) or (b1 shr 4)])
            out.append(if (index + 1 < raw.size) table[((b1 and 15) shl 2) or (b2 shr 6)] else '=')
            out.append(if (index + 2 < raw.size) table[b2 and 63] else '=')
            index += 3
        }
        return out.toString()
    }

    private fun ipv4Preferred(host: String): InetAddress {
        val all = InetAddress.getAllByName(host)
        return all.firstOrNull { it is Inet4Address } ?: all.first()
    }
}
