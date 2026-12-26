package com.uacspoofer.mobile.engine.tor

enum class TorTransport(val id: String, val title: String, val badge: String) {
    WEBTUNNEL("webtunnel", "WebTunnel", "WT"),
    SNOWFLAKE("snowflake", "Snowflake", "SF"),
    OBFS4("obfs4", "obfs4", "O4");

    companion object {
        fun fromId(id: String): TorTransport? = entries.firstOrNull { it.id.equals(id.trim(), ignoreCase = true) }
    }
}

data class WebTunnelBridge(
    val raw: String,
    val address: String,
    val port: Int,
    val url: String,
    val transport: String = TorTransport.WEBTUNNEL.id,
) {
    val endpoint: String get() = "$address:$port"

    val kind: TorTransport get() = TorTransport.fromId(transport) ?: TorTransport.WEBTUNNEL

    val fingerprint: String
        get() = raw.split(Regex("\\s+")).drop(2)
            .firstOrNull { it.length == 40 && it.all { c -> c.isDigit() || c.lowercaseChar() in 'a'..'f' } }
            ?.uppercase()
            .orEmpty()

    private val urlHost: String? get() = runCatching { java.net.URI(url).host }.getOrNull()?.takeIf { it.isNotBlank() }

    val reportKey: String
        get() = if (kind == TorTransport.WEBTUNNEL) urlHost ?: torrcEndpoint() else endpoint

    val label: String
        get() = when (kind) {
            TorTransport.WEBTUNNEL -> urlHost ?: endpoint
            TorTransport.SNOWFLAKE -> if (raw.contains("ampcache=", ignoreCase = true)) "AMP cache" else urlHost ?: endpoint
            TorTransport.OBFS4 -> endpoint
        }

    fun torrcLine(): String =
        "Bridge ${WebTunnelBridgeParser.ipv4PlaceholderLine(raw.removePrefix("Bridge ").trim())}"

    private fun torrcEndpoint(): String = torrcLine().split(Regex("\\s+")).getOrNull(2).orEmpty()
}

object WebTunnelBridgeParser {
    fun parseAll(raw: String): List<WebTunnelBridge> =
        raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .mapNotNull(::parseLine)
            .toList()

    fun parseLine(raw: String): WebTunnelBridge? {
        val line = raw.trim().removePrefix("Bridge ").trim()
        if (line.isEmpty()) return null
        val parts = line.split(Regex("\\s+"))
        val kind = TorTransport.fromId(parts[0]) ?: return null
        val hostPort = parts.getOrNull(1) ?: return null
        val host = hostPort.substringBeforeLast(':').trim().trim('[', ']')
        val port = hostPort.substringAfterLast(':').toIntOrNull() ?: return null
        if (host.isBlank() || port !in 1..65_535) return null
        fun arg(name: String): String = parts.drop(2)
            .firstOrNull { it.startsWith("$name=", ignoreCase = true) }
            ?.substringAfter('=')
            .orEmpty()
        val url = arg("url")
        val usable = when (kind) {
            TorTransport.WEBTUNNEL, TorTransport.SNOWFLAKE -> url.isNotBlank()
            TorTransport.OBFS4 -> arg("cert").isNotBlank()
        }
        if (!usable) return null
        return WebTunnelBridge(
            raw = line,
            address = host,
            port = port,
            url = url,
            transport = kind.id,
        )
    }

    fun ipv4PlaceholderLine(line: String): String {
        val match = ENDPOINT.matchEntire(line) ?: return line
        val host = match.groupValues[2].trim().trim('[', ']')
        if (!isDocumentationIpv6(host)) return line
        val port = match.groupValues[3]
        val rest = match.groupValues[4]
        return "webtunnel ${documentationIpv4(host + rest)}:$port $rest"
    }

    internal fun isDocumentationIpv6(host: String): Boolean =
        host.startsWith("2001:db8:", ignoreCase = true) ||
            host.equals("2001:db8::", ignoreCase = true) ||
            host.startsWith("2001:db8::", ignoreCase = true)

    internal fun documentationIpv4(seed: String): String {
        var hash = 0
        seed.lowercase().forEach { hash = hash * 31 + it.code }
        val octet = (hash.and(0x7fffffff) % 254) + 1
        return "192.0.2.$octet"
    }

    private val ENDPOINT = Regex(
        """^(webtunnel)\s+(\[[0-9a-fA-F:]+\]|[^:\s]+):(\d+)\s+(.*)$""",
        RegexOption.IGNORE_CASE,
    )
}
