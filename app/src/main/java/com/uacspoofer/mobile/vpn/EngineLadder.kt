package com.uacspoofer.mobile.vpn

import com.uacspoofer.mobile.engine.EngineMode

internal object EngineLadder {
    enum class Cause {
        ENGINE,

        NO_NEW_KEY,
        NO_NETWORK,
        CANCELLED,
        NO_VPN_PERMISSION,
        LOCAL_PORT_BUSY,
    }

    const val REFUSE_WINDOW_MS = 5_000L

    const val MEMORY_NETWORKS = 16

    fun order(chosen: EngineMode): List<EngineMode> = when (chosen) {
        EngineMode.UAC_POW -> listOf(EngineMode.UAC_DIRECT, EngineMode.TOR_WEBTUNNEL)
        EngineMode.UAC_DIRECT -> listOf(EngineMode.UAC_POW, EngineMode.TOR_WEBTUNNEL)
        EngineMode.XRAY_CF -> listOf(EngineMode.UAC_POW, EngineMode.UAC_DIRECT, EngineMode.TOR_WEBTUNNEL)
        EngineMode.TOR_WEBTUNNEL -> emptyList()
        EngineMode.FOXY, EngineMode.URNETWORK, EngineMode.AMNEZIA, EngineMode.WARP -> emptyList()
    }

    fun order(chosen: EngineMode, remembered: EngineMode?): List<EngineMode> {
        val usual = order(chosen)
        if (remembered == null || remembered !in usual) return usual
        return listOf(remembered) + (usual - remembered)
    }

    fun needsCloudflareKey(engine: EngineMode): Boolean = engine.isPow || engine.isDirect

    fun noNewKey(message: String): Boolean =
        message.contains("too many registrations", ignoreCase = true) ||
            message.contains("429 Too Many", ignoreCase = true)

    fun cause(
        message: String,
        noNetwork: Boolean,
        cancelled: Boolean = false,
        noVpnPermission: Boolean = false,
        localPortBusy: Boolean = false,
    ): Cause = when {
        cancelled -> Cause.CANCELLED
        noVpnPermission -> Cause.NO_VPN_PERMISSION
        localPortBusy -> Cause.LOCAL_PORT_BUSY
        noNetwork || message.startsWith(ConnectFailure.NO_NETWORK) -> Cause.NO_NETWORK
        noNewKey(message) -> Cause.NO_NEW_KEY
        else -> Cause.ENGINE
    }

    fun refuseWindowMs(watched: Boolean): Long = if (watched) REFUSE_WINDOW_MS else 0L

    class Pass(val chosen: EngineMode, remembered: EngineMode? = null) {
        private val left = order(chosen, remembered).toMutableList()
        private var closed = false

        var current: EngineMode = chosen
            private set

        val switched: Boolean get() = current != chosen

        @Synchronized
        fun next(cause: Cause): EngineMode? {
            if (closed) return null
            if (cause != Cause.ENGINE && cause != Cause.NO_NEW_KEY) return close()
            if (cause == Cause.NO_NEW_KEY) left.removeAll { needsCloudflareKey(it) }
            if (left.isEmpty()) return close()
            val next = left.removeAt(0)
            current = next
            return next
        }

        @Synchronized
        fun refuse() {
            close()
        }

        private fun close(): EngineMode? {
            closed = true
            current = chosen
            return null
        }
    }

    fun remember(stored: String?, network: String?, engine: EngineMode): String {
        val kept = lines(stored).filter { it.first != network }
        if (network.isNullOrBlank() || '=' in network || '\n' in network) return write(kept)
        return write((kept + (network to engine.id)).takeLast(MEMORY_NETWORKS))
    }

    fun recall(stored: String?, network: String?): EngineMode? {
        if (network.isNullOrBlank()) return null
        val id = lines(stored).lastOrNull { it.first == network }?.second ?: return null
        return EngineMode.entries.firstOrNull { it.id == id }
    }

    fun forget(stored: String?, network: String?): String = write(lines(stored).filter { it.first != network })

    private fun lines(stored: String?): List<Pair<String, String>> = stored.orEmpty().lineSequence()
        .mapNotNull { line ->
            val cut = line.indexOf('=')
            if (cut <= 0 || cut == line.lastIndex) null else line.substring(0, cut) to line.substring(cut + 1).trim()
        }
        .toList()

    private fun write(lines: List<Pair<String, String>>): String = lines.joinToString("\n") { "${it.first}=${it.second}" }

    fun label(engine: EngineMode): String = when (engine) {
        EngineMode.XRAY_CF -> "Xray"
        EngineMode.TOR_WEBTUNNEL -> "Tor"
        EngineMode.UAC_POW -> "PoW"
        EngineMode.UAC_DIRECT -> "Direct"
        EngineMode.FOXY -> "Foxy"
        EngineMode.URNETWORK -> "URnetwork"
        EngineMode.AMNEZIA -> "Amnezia"
        EngineMode.WARP -> "WARP"
    }

    fun switchingText(persian: Boolean, from: EngineMode, to: EngineMode): String =
        if (persian) "با ${label(from)} وصل نشد. الان با ${label(to)} امتحان می‌کنم…"
        else "${label(from)} did not connect. Trying ${label(to)} now…"

    fun refuseText(persian: Boolean): String = if (persian) "نه، همین بماند" else "No, keep this one"

    fun reasonText(persian: Boolean, from: EngineMode, to: EngineMode): String =
        if (persian) "با ${label(from)} وصل نشد؛ برای همین الان با ${label(to)} وصل هستید."
        else "${label(from)} did not connect, so you are connected with ${label(to)} now."
}
