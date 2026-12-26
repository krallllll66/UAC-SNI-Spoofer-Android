package com.uacspoofer.mobile.engine.pow

internal class PowStartupMiss(val routeLost: Boolean, message: String) : IllegalStateException(message)

internal class PowStartupRescue(private val mayGoAlone: Boolean) {
    enum class Step { RESTART_WARP, PSIPHON_ALONE, GIVE_UP }

    private var restarted = false
    private var alone = false

    fun next(routeLost: Boolean): Step = when {
        !restarted && (routeLost || alone) -> Step.RESTART_WARP.also { restarted = true }
        mayGoAlone && !alone -> Step.PSIPHON_ALONE.also { alone = true }
        else -> Step.GIVE_UP
    }
}

internal class PowCountryRetry(private var left: Int = 8) {
    private var previous: Any? = null

    fun onRoute(route: Any?): Boolean {
        val replaced = previous != null && previous !== route
        previous = route
        if (!replaced || left == 0) return false
        left -= 1
        return true
    }
}

internal fun powNextRouteWaitMs(sinceFirstLossMs: Long?, mayGoAlone: Boolean, fullWaitMs: Long): Long =
    if (sinceFirstLossMs == null || !mayGoAlone) fullWaitMs
    else (DYING_ROUTES_LIMIT_MS - sinceFirstLossMs).coerceIn(0L, fullWaitMs)

private const val DYING_ROUTES_LIMIT_MS = 120_000L

internal fun powKeepsExit(chosen: String?, current: String, direct: Boolean, misses: Int = 0): Boolean {
    if (chosen == null) return false
    val wasInUse = current.equals(chosen, ignoreCase = true)
    return if (wasInUse) misses < 2 else !direct && misses == 0
}
