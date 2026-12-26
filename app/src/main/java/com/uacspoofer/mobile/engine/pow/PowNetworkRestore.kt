package com.uacspoofer.mobile.engine.pow

internal object PowNetworkRestore {
    val BACKOFF_MS = longArrayOf(5_000L, 15_000L, 30_000L, 60_000L, 120_000L)

    const val SIM_SWITCH_DEBOUNCE_MS = 2_000L

    fun delayMs(attemptIndex: Int): Long {
        val index = attemptIndex.coerceAtLeast(0).coerceAtMost(BACKOFF_MS.lastIndex)
        return BACKOFF_MS[index]
    }

    const val ZERO_TUNNEL_MS = 30_000L

    fun lookAgainMs(reason: String, immediate: Boolean): Long = when {
        immediate -> 2_000L
        reason.startsWith("network") -> 0L
        else -> 3_000L
    }

    fun warpLimitsMs(reason: String, askedAlready: Boolean = false): List<Long> =
        if (askedAlready || reason.startsWith("network")) PowQualityPolicy.PATH_LIMITS_MS.take(1)
        else PowQualityPolicy.PATH_LIMITS_MS

    const val LOOK_TURN_MS = 12_000L

    fun shouldActOnLost(): Boolean = false

    fun shouldVerifyOnLost(
        sessionLive: Boolean,
        retuning: Boolean,
        stopRequested: Boolean,
        paused: Boolean = false,
    ): Boolean = sessionLive && !retuning && !stopRequested && !paused

    fun shouldRetryOnAvailable(
        waiting: Boolean,
        stopRequested: Boolean,
        pathReady: Boolean,
    ): Boolean = waiting && !stopRequested && !pathReady

    fun statusDetail(reason: String): String {
        val clean = reason.trim().ifBlank { "the connection dropped" }
        return "Reconnecting after $clean."
    }

    fun simSwitchDetail(): String = "SIM changed - reconnecting."
}
