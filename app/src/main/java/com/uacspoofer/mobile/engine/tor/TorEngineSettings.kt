package com.uacspoofer.mobile.engine.tor

import com.uacspoofer.mobile.platform.TorPlatform

data class TorEngineSettings(
    val bridgeLines: String = "",
    val transportMode: String = TRANSPORT_AUTO,
    val socksPort: Int = SOCKS_PORT,
    val controlPort: Int = CONTROL_PORT,
    val fragmentMode: String = FRAGMENT_AUTO,
    val fragmentPacket: String = "tlshello",
    val fragmentLength: Int = 5,
    val fragmentDelayMs: Int = 0,
    val exitCountryCode: String = TorExitCountry.AUTOMATIC,
    val exitStrict: Boolean = false,
    val fastExit: Boolean = false,
    val blockUdp: Boolean = true,
    val reducedPadding: Boolean = true,
    val singleProcess: Boolean = true,
    val stageTimeouts: Boolean = true,
    val watchdog: Boolean = true,
    val bridgeRefresh: Boolean = true,
    val bridgeRefreshUrl: String = "",
    val logcatMirror: Boolean = true,
    val dualGuards: Boolean = true,
    val throughputScoring: Boolean = true,
    val riseupExit: Boolean = false,
    val bigBuffers: Boolean = true,
    val fastRelays: Boolean = true,
    val multiCircuit: Boolean = true,
    val slowCircuitSwap: Boolean = true,
    val tunMtu: Int = 0,
) {
    fun effectiveMtu(appMtu: Int): Int = if (tunMtu in MTU_CHOICES) tunMtu else appMtu
    internal val preferredDaemonSocksPort: Int get() = (socksPort + SOCKS_SPLIT_OFFSET).coerceAtMost(65_535)
    val daemonSocksPort: Int get() = TorPlatform.daemonSocksPort(preferredDaemonSocksPort)
    val fragmentEnabled: Boolean get() = fragmentMode != FRAGMENT_OFF

    fun uses(kind: TorTransport): Boolean = kind != TorTransport.SNOWFLAKE && (transportMode !in TRANSPORT_MODES || transportMode == TRANSPORT_AUTO || transportMode == kind.id)

    fun validated(): TorEngineSettings = copy(
        bridgeLines = bridgeLines.trim(),
        transportMode = transportMode.trim().lowercase().takeIf { it in TRANSPORT_MODES } ?: TRANSPORT_AUTO,
        socksPort = socksPort.coerceIn(1024, 65_535),
        controlPort = controlPort.coerceIn(1024, 65_535).let { port ->
            if (port == socksPort) (socksPort + 1).coerceAtMost(65_535) else port
        },
        fragmentMode = fragmentMode.trim().lowercase().takeIf { it in FRAGMENT_MODES } ?: FRAGMENT_AUTO,
        fragmentPacket = fragmentPacket.trim().ifBlank { "tlshello" },
        fragmentLength = fragmentLength.coerceIn(1, 256),
        fragmentDelayMs = fragmentDelayMs.coerceIn(0, 1_000),
        exitCountryCode = TorExitCountry.normalize(exitCountryCode),
        bridgeRefreshUrl = bridgeRefreshUrl.trim(),
        tunMtu = if (tunMtu in MTU_CHOICES) tunMtu else 0,
    )

    companion object {
        const val SOCKS_PORT = 19_050
        const val SOCKS_SPLIT_OFFSET = 10
        const val CONTROL_PORT = 19_051
        const val FRAGMENT_AUTO = "auto"
        const val FRAGMENT_ON = "on"
        const val FRAGMENT_OFF = "off"
        val FRAGMENT_MODES = setOf(FRAGMENT_AUTO, FRAGMENT_ON, FRAGMENT_OFF)
        const val TRANSPORT_AUTO = "auto"
        val TRANSPORT_MODES = setOf(TRANSPORT_AUTO) + TorTransport.entries.filter { it != TorTransport.SNOWFLAKE }.map { it.id }
        val DEFAULT = TorEngineSettings()
        val MTU_CHOICES = setOf(1280, 1350, 1400)
    }
}