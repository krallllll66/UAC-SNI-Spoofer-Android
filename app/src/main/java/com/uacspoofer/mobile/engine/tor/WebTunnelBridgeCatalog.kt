package com.uacspoofer.mobile.engine.tor

import android.content.Context

internal object WebTunnelBridgeCatalog {
    const val ASSET_PATH = "tor/bridges-webtunnel.txt"
    val ASSET_PATHS = listOf(ASSET_PATH, "tor/bridges-snowflake.txt", "tor/bridges-obfs4.txt")

    fun loadBundled(context: Context): List<WebTunnelBridge> = ASSET_PATHS.flatMap { path ->
        val text = runCatching {
            context.assets.open(path).bufferedReader().use { it.readText() }
        }.getOrDefault("")
        WebTunnelBridgeParser.parseAll(text)
    }

    fun merge(
        userLines: String,
        lastGoodRaw: String,
        bundled: List<WebTunnelBridge>,
        refreshed: List<WebTunnelBridge> = emptyList(),
    ): List<WebTunnelBridge> {
        val configured = WebTunnelBridgeParser.parseAll(userLines)
        val lastGood = WebTunnelBridgeParser.parseLine(lastGoodRaw)
        return buildList {
            if (lastGood != null) add(lastGood)
            addAll(configured)
            addAll(refreshed.shuffled())
            addAll(bundled.filter { it.kind != TorTransport.SNOWFLAKE }.shuffled())
            addAll(bundled.filter { it.kind == TorTransport.SNOWFLAKE })
        }.distinctBy { it.raw.lowercase() }
    }
}