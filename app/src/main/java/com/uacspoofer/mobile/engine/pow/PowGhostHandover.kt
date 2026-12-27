package com.uacspoofer.mobile.engine.pow

import android.os.SystemClock
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.platform.LocalPorts
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull

internal object PowGhostHandover {
    val SHADOW_CHAIN_PORT: Int get() = LocalPorts.of(1821)
    val SHADOW_SOCKS_PORT: Int get() = LocalPorts.of(1822)

    data class WarmResult(val outerLabel: String, val socksPort: Int, val probeMs: Long)

    suspend fun warmShadowPath(
        appContext: android.content.Context,
        currentSettings: PowEngineSettings,
        lastOuter: String,
        establish: suspend (protocol: String, discovery: String, scanMode: String, chainPort: Int) -> String?,
        startPsiphonOnShadow: suspend (socksPort: Int) -> Boolean,
    ): WarmResult? {
        val ladder = PowCoreConfig.candidates(currentSettings)
        val ordered = PowQualityPolicy.outerOrder(ladder, lastOuter)
        for (protocol in ordered) {
            val label = PowCoreConfig.outerLabel(protocol)
            val outer = withTimeoutOrNull(PowQualityPolicy.GHOST_HANDOVER_TIMEOUT_MS) {
                AppLogRepository.info(LogSource.POW, "Ghost handover probing $label on :$SHADOW_CHAIN_PORT")
                val ok = establish(protocol, PowCoreConfig.DISCOVERY_FRESH, "turbo", SHADOW_CHAIN_PORT)
                ok
            }
            if (outer == null) {
                AppLogRepository.debug(LogSource.POW, "Ghost shadow $label no outer in time")
                continue
            }
            val psiphonOk = withTimeoutOrNull(PowQualityPolicy.INNER_RETUNE_TIMEOUT_MS) {
                startPsiphonOnShadow(SHADOW_SOCKS_PORT)
            } ?: false
            if (!psiphonOk) {
                AppLogRepository.warning(LogSource.POW, "Ghost shadow $label psiphon did not connect")
                continue
            }
            delay(800)
            val probe = PowPathProbe.measureMs(SHADOW_SOCKS_PORT, PowQualityPolicy.QUALITY_PROBE_TIMEOUT_MS)
            if (probe <= 0L) {
                AppLogRepository.warning(LogSource.POW, "Ghost shadow $label probe failed")
                continue
            }
            AppLogRepository.success(LogSource.POW, "Ghost shadow $label ready ${probe}ms")
            return WarmResult(label, SHADOW_SOCKS_PORT, probe)
        }
        return null
    }

    suspend fun verifiedHandback(
        primaryPort: Int,
        isCurrent: () -> Boolean,
        probe: suspend (Int) -> Long,
        beforeRetry: suspend () -> Unit = { delay(750L) },
        switch: (Int, Long) -> Unit,
    ): Boolean {
        if (primaryPort <= 0) return false
        repeat(2) { attempt ->
            if (!isCurrent()) return false
            val sample = probe(primaryPort)
            if (!isCurrent()) return false
            if (sample > 0L) {
                switch(primaryPort, sample)
                return true
            }
            if (attempt == 0) beforeRetry()
        }
        return false
    }

    fun shadowChainJson(
        appContext: android.content.Context,
        protocol: String,
        settings: PowEngineSettings,
        chainPort: Int,
        mci: Boolean = false,
    ): String {
        val base = PowCoreConfig.chainOuterJson(
            appContext,
            protocol,
            settings,
            discovery = PowCoreConfig.DISCOVERY_FRESH,
            scanMode = PowCoreConfig.SCAN_TURBO,
            mci = mci,
        )
        return runCatching {
            val obj = org.json.JSONObject(base)
            obj.put("listen", "127.0.0.1:$chainPort")
            if (protocol == "masque") obj.remove("wireguard_config_path")
            obj.toString()
        }.getOrDefault(base)
    }
}
