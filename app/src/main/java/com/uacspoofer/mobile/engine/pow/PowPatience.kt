package com.uacspoofer.mobile.engine.pow

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

private const val STILL_UP_POLL_MS = 250L
private const val REFUSED_PAUSE_MS = 1_000L

internal suspend fun powAskAgain(
    limitsMs: List<Long>,
    stillUp: () -> Boolean,
    ask: suspend (timeoutMs: Int) -> Long,
): Long = coroutineScope {
    val first = CompletableDeferred<Long>()
    val open = AtomicInteger(0)
    for ((index, limitMs) in limitsMs.withIndex()) {
        if (!stillUp()) break
        open.incrementAndGet()
        launch {
            val sample = ask(limitsMs.drop(index).sum().toInt())
            if (sample > 0L) first.complete(sample)
            open.decrementAndGet()
        }
        withTimeoutOrNull(limitMs) {
            while (stillUp() && !first.isCompleted && open.get() > 0) {
                withTimeoutOrNull(STILL_UP_POLL_MS) { first.await() }
            }
            if (stillUp() && !first.isCompleted && index < limitsMs.lastIndex) delay(REFUSED_PAUSE_MS)
        }
        if (first.isCompleted) break
    }
    coroutineContext.cancelChildren()
    if (first.isCompleted) first.await() else -1L
}

internal enum class PowPathSign { ANSWERS, RECEIVES, SILENT }

internal suspend fun powPathSign(
    limitsMs: List<Long>,
    stillUp: () -> Boolean,
    receivedBytes: () -> Long,
    enoughBytes: Long,
    since: Long = receivedBytes(),
    toTheEnd: Boolean = false,
    ask: suspend (timeoutMs: Int) -> Long,
): PowPathSign {
    val receives = { receivedBytes() - since >= enoughBytes }
    return when {
        powAskAgain(limitsMs, { stillUp() && (toTheEnd || !receives()) }, ask) > 0L -> PowPathSign.ANSWERS
        stillUp() && receives() -> PowPathSign.RECEIVES
        else -> PowPathSign.SILENT
    }
}

internal class PowRebuild {
    private val psiphonMisses = AtomicInteger(0)
    private val warpMisses = AtomicInteger(0)

    val psiphonLimitMs: Long
        get() = PowQualityPolicy.PSIPHON_REBUILD_LIMITS_MS.let { it[psiphonMisses.get().coerceAtMost(it.lastIndex)] }

    val forgetsWarp: Boolean get() = psiphonMisses.get() + warpMisses.get() >= 2

    val leavesPsiphon: Boolean get() = psiphonMisses.get() >= 3

    fun keepsExit(chosen: String?, current: String, direct: Boolean): Boolean =
        powKeepsExit(chosen, current, direct, psiphonMisses.get())

    fun psiphonMissed() {
        psiphonMisses.incrementAndGet()
    }

    fun warpMissed() {
        warpMisses.incrementAndGet()
    }

    fun done() {
        psiphonMisses.set(0)
        warpMisses.set(0)
    }
}

private const val PSIPHON_ROUTE_WAIT_MS = 25_000L

internal fun powPsiphonRouteWaitMs(routesLeft: Int): Long = PSIPHON_ROUTE_WAIT_MS shl routesLeft.coerceIn(0, 2)

internal fun powPsiphonRouteWaitMs(routesLeft: Int, capLeftMs: Long?, routesToTry: Int): Long {
    val wait = powPsiphonRouteWaitMs(routesLeft)
    if (capLeftMs == null) return wait
    val share = capLeftMs.coerceAtLeast(0L) / routesToTry.coerceAtLeast(1)
    return wait.coerceAtMost(share.coerceAtLeast(PSIPHON_ROUTE_WAIT_MS))
}

internal fun powPsiphonRouteLeftMs(routeWaitMs: Long, onRouteMs: Long): Long =
    (routeWaitMs - onRouteMs.coerceAtLeast(0L)).coerceAtLeast(PSIPHON_ROUTE_WAIT_MS)

internal fun powPsiphonStaysOnRoute(routesLeft: Int, routeWaitMs: Long, onRouteMs: Long, methodsLeft: Int): Boolean =
    routesLeft > 0 && methodsLeft > 0 && onRouteMs + PSIPHON_ROUTE_WAIT_MS <= routeWaitMs

internal const val POW_WARP_INSTEAD = "WARP only: Psiphon did not connect"