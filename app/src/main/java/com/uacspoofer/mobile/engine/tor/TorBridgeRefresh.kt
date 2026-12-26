package com.uacspoofer.mobile.engine.tor

import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

interface TorBridgeMemory {
    var lastRefreshAt: Long
    var refreshedBridges: String
}

internal object TorBridgeRefresh {
    const val INTERVAL_MS = 24 * 60 * 60_000L
    const val RETRY_MS = 60 * 60_000L
    const val MOAT_SETTINGS = "https://bridges.torproject.org/moat/circumvention/settings"
    private const val TIMEOUT_MS = 45_000
    private val BRIDGE_STRING = Regex(""""((?:webtunnel|obfs4) (?:[^"\\]|\\.)+)"""")

    @Volatile private var lastFailureAt = 0L

    fun due(lastAt: Long, now: Long, failedAt: Long = 0L): Boolean =
        now - lastAt !in 0 until INTERVAL_MS && now - failedAt !in 0 until RETRY_MS

    fun run(store: TorEngineStore, settings: TorEngineSettings, stillUp: () -> Boolean): Int =
        through(store, settings, settings.socksPort, stillUp)

    fun throughEngine(store: TorEngineStore, socksPort: Int, stillUp: () -> Boolean): Int {
        val settings = store.snapshot()
        return if (settings.bridgeRefresh && socksPort in 1..65535) through(store, settings, socksPort, stillUp) else 0
    }

    private fun through(
        store: TorBridgeMemory,
        settings: TorEngineSettings,
        socksPort: Int,
        stillUp: () -> Boolean,
    ): Int = refresh(store, stillUp = stillUp) {
        val custom = settings.bridgeRefreshUrl
        if (custom.isNotBlank()) {
            fetch(custom, socksPort, method = "GET", payload = null)
        } else {
            fetch(
                MOAT_SETTINGS,
                socksPort,
                method = "POST",
                payload = """{"country":"ir","transports":["webtunnel","obfs4"]}""",
            )
        }
    }

    @Synchronized
    internal fun refresh(
        store: TorBridgeMemory,
        now: Long = System.currentTimeMillis(),
        stillUp: () -> Boolean = { true },
        download: () -> String,
    ): Int {
        val failedBefore = lastFailureAt
        if (!due(store.lastRefreshAt, now, failedBefore)) return 0
        // Taken back below when bridges came.
        lastFailureAt = now
        val body = runCatching(download).onFailure {
            if (!stillUp()) {
                lastFailureAt = failedBefore
                return 0
            }
            AppLogRepository.warning(LogSource.TOR, "Bridge refresh failed, next try in an hour: ${it.message.orEmpty()}")
        }.getOrNull() ?: return 0
        val lines = extract(body)
        if (lines.isEmpty()) {
            AppLogRepository.info(LogSource.TOR, "Bridge refresh returned no usable bridge lines")
            return 0
        }
        val merged = (lines + WebTunnelBridgeParser.parseAll(store.refreshedBridges).map { it.raw })
            .distinctBy { it.lowercase() }
            .take(MAX_KEPT)
        store.refreshedBridges = merged.joinToString("\n")
        store.lastRefreshAt = now
        lastFailureAt = 0L
        AppLogRepository.info(LogSource.TOR, "Bridge refresh added ${lines.size} bridge(s); kept ${merged.size}")
        return lines.size
    }

    fun extract(body: String): List<String> {
        val fromJson = BRIDGE_STRING.findAll(body).map { it.groupValues[1].replace("\\/", "/") }.toList()
        val candidates = fromJson.ifEmpty { body.lines() }
        return candidates.mapNotNull { WebTunnelBridgeParser.parseLine(it) }
            .filter { it.kind != TorTransport.SNOWFLAKE }
            .map { it.raw }
            .distinct()
    }

    private fun fetch(url: String, socksPort: Int, method: String, payload: String?): String {
        val uri = URI(url)
        val host = requireNotNull(uri.host) { "bad refresh URL" }
        require(uri.scheme.equals("https", ignoreCase = true)) { "refresh URL must be https" }
        val port = if (uri.port > 0) uri.port else 443
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))
        val raw = Socket(proxy)
        raw.soTimeout = TIMEOUT_MS
        raw.connect(InetSocketAddress.createUnresolved(host, port), TIMEOUT_MS)
        val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory)
            .createSocket(raw, host, port, true) as SSLSocket
        tls.use { socket ->
            socket.startHandshake()
            val path = (uri.rawPath.ifBlank { "/" }) + (uri.rawQuery?.let { "?$it" } ?: "")
            val bytes = payload?.toByteArray(Charsets.UTF_8)
            val request = buildString {
                append("$method $path HTTP/1.0\r\n")
                append("Host: $host\r\n")
                append("User-Agent: Mozilla/5.0\r\n")
                append("Accept: */*\r\n")
                if (bytes != null) {
                    append("Content-Type: application/vnd.api+json\r\n")
                    append("Content-Length: ${bytes.size}\r\n")
                }
                append("Connection: close\r\n\r\n")
            }
            val out = socket.getOutputStream()
            out.write(request.toByteArray(Charsets.US_ASCII))
            if (bytes != null) out.write(bytes)
            out.flush()
            val response = socket.getInputStream().readBytes().toString(Charsets.UTF_8)
            val status = response.substringBefore("\r\n")
            check(status.contains(" 200")) { "HTTP ${status.take(60)}" }
            return response.substringAfter("\r\n\r\n")
        }
    }

    private const val MAX_KEPT = 60
}