package com.uacspoofer.mobile.engine.tor

import java.io.File

internal object TorRcWriter {
    fun render(
        settings: TorEngineSettings,
        dataDirectory: File,
        webtunnelPlugin: File?,
        bridges: List<WebTunnelBridge>,
        pluginExecTokens: List<String>? = null,
        noticeLog: File? = null,
        geoIpFile: File? = null,
        geoIp6File: File? = null,
        hashedControlPassword: String = "",
        slowLine: Boolean = false,
    ): String {
        val validated = settings.validated()
        val execTokens = pluginExecTokens
            ?: listOfNotNull(webtunnelPlugin?.absolutePath).filter { it.isNotBlank() }
        if (bridges.isNotEmpty() && execTokens.any { it.isEmpty() || it.any(Char::isWhitespace) }) {
            error("WebTunnel plugin path cannot contain spaces: ${execTokens.joinToString(" ")}")
        }
        return buildString {
            appendLine("DataDirectory ${dataDirectory.absolutePath}")
            appendLine("RunAsDaemon 0")
            appendLine("ClientOnly 1")
            appendLine("AvoidDiskWrites 0")
            if (geoIpFile != null) {
                appendLine("GeoIPFile ${geoIpFile.absolutePath}")
            }
            if (geoIp6File != null) {
                appendLine("GeoIPv6File ${geoIp6File.absolutePath}")
            }
            appendLine("SocksPort 127.0.0.1:${validated.daemonSocksPort}" + if (validated.multiCircuit) " IsolateDestAddr" else "")
            appendLine("ControlPort 127.0.0.1:${validated.controlPort}")
            appendLine("CookieAuthentication 0")
            if (hashedControlPassword.isNotBlank()) {
                appendLine("HashedControlPassword $hashedControlPassword")
            }
            appendLine("SafeLogging 1")
            if (noticeLog != null) {
                appendLine("Log notice file ${noticeLog.absolutePath}")
            }
            appendLine("DormantCanceledByStartup 1")
            appendLine("DormantClientTimeout $DORMANT_MINUTES minutes")
            appendLine("LearnCircuitBuildTimeout 1")
            appendLine("CircuitBuildTimeout ${if (slowLine) 30 else 12}")
            appendLine("KeepalivePeriod 60")
            appendLine("ConfluxEnabled 1")
            if (validated.reducedPadding) {
                appendLine("ReducedConnectionPadding 1")
            }
            appendLine("FetchDirInfoEarly 1")
            appendLine("FetchDirInfoExtraEarly 1")
            appendLine("FetchUselessDescriptors 0")
            appendLine("DownloadExtraInfo 0")
            appendLine("__ReloadTorrcOnSIGHUP 0")
            exitLines(validated).forEach(::appendLine)
            if (bridges.isNotEmpty()) {
                val plugin = webtunnelPlugin
                    ?: error("WebTunnel plugin is required for configured bridges")
                val tokens = execTokens.ifEmpty { listOf(plugin.absolutePath) }
                appendLine("UseBridges 1")
                appendLine("UpdateBridgesFromAuthority 0")
                appendLine("AssumeReachable 1")
                appendLine("ClientUseIPv6 0")
                if (validated.dualGuards && bridges.size >= 2) {
                    appendLine("NumEntryGuards 2")
                    appendLine("NumPrimaryGuards 2")
                    appendLine("ConfluxClientUX throughput")
                }
                appendLine(
                    "ClientTransportPlugin ${TorTransport.entries.joinToString(",") { it.id }} exec " +
                        (tokens + pluginFlags(validated)).joinToString(" "),
                )
                bridges.forEach { bridge ->
                    appendLine(bridge.torrcLine())
                }
            }
        }
    }

    fun pluginFlags(settings: TorEngineSettings): List<String> = listOf(
        "-frag=${settings.fragmentMode}",
        "-fraglen=${settings.fragmentLength}",
        "-fragdelay=${settings.fragmentDelayMs}",
    )

    fun exitLines(settings: TorEngineSettings): List<String> {
        val exitCountry = settings.exitCountryCode
        return when {
            exitCountry.isNotEmpty() -> listOf(
                "ExitNodes {$exitCountry}",
                "StrictNodes ${if (settings.exitStrict) 1 else 0}",
            )
            settings.fastExit -> listOf(
                "ExitNodes ${TorExitCountry.FAST_EXIT_NODES}",
                "StrictNodes 0",
            )
            else -> emptyList()
        }
    }

    const val DORMANT_MINUTES = 20
}