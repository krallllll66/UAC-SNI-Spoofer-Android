package com.uacspoofer.mobile.vpn

import com.uacspoofer.mobile.core.ReconnectWait
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope

internal class ReconnectLoop<N : Any>(
    private val network: () -> N?,
    private val same: (N, N) -> Boolean,
    private val screenOn: () -> Boolean,
    private val waiting: (ReconnectWait?) -> Unit,
    private val onMiss: (Throwable, nextInMs: Long) -> Unit = { _, _ -> },
    private val sleep: suspend (Long) -> Unit = { delay(it) },
    private val clock: () -> Long = { System.nanoTime() / 1_000_000L },
) {
    suspend fun bringBack(
        isFinal: (Throwable) -> Boolean = { false },
        spareBattery: Boolean = false,
        connect: suspend () -> Unit,
    ) {
        var misses = 0
        var failingSince = -1L
        while (true) {
            val place = awaitNetwork(LONGEST_WAIT_FOR_NETWORK_MS)
            val miss = attempt(place, connect) ?: return
            if (miss is NetworkChanged) {
                misses = 0
                onMiss(miss, 0L)
                continue
            }
            if (isFinal(miss)) throw miss
            if (failingSince < 0L) failingSince = clock()
            val usual = PAUSES_MS[misses.coerceAtMost(PAUSES_MS.lastIndex)]
            // The rest below ends as soon as the screen comes on.
            val pause = if (spareBattery) ConnectRetry.screenOffPauseMs(usual, clock() - failingSince, screenOn()) else usual
            misses++
            onMiss(miss, pause)
            if (rest(pause, place)) misses = 0
        }
    }

    suspend fun firstConnect(connect: suspend () -> Unit) {
        var again = FIRST_CONNECT_CHANGES
        while (true) {
            val place = awaitNetwork(FIRST_WAIT_FOR_NETWORK_MS)
            val miss = attempt(place, connect) ?: return
            if ((miss !is NetworkChanged && !changedFrom(place)) || again-- == 0) throw miss
            onMiss(miss, 0L)
        }
    }

    private suspend fun attempt(place: N?, connect: suspend () -> Unit): Throwable? = supervisorScope {
        waiting(null)
        var changed = false
        val work = async { connect() }
        val watch = launch {
            var others = 0
            while (true) {
                sleep(POLL_MS)
                if (changedFrom(place)) others++ else others = 0
                if (others >= CONFIRMATIONS) {
                    changed = true
                    work.cancel()
                    return@launch
                }
            }
        }
        try {
            work.await()
            null
        } catch (limit: TimeoutCancellationException) {
            currentCoroutineContext().ensureActive()
            java.io.IOException("a step of the connection took too long", limit)
        } catch (cancelled: CancellationException) {
            currentCoroutineContext().ensureActive()
            if (!changed) throw cancelled
            NetworkChanged()
        } catch (error: Throwable) {
            error
        } finally {
            watch.cancel()
        }
    }

    private fun changedFrom(place: N?): Boolean {
        val now = network() ?: return false
        return place == null || !same(now, place)
    }

    private suspend fun awaitNetwork(limitMs: Long): N? {
        var waited = 0L
        while (true) {
            network()?.let { return it }
            if (waited >= limitMs) return null
            waiting(ReconnectWait.NO_NETWORK)
            sleep(POLL_MS)
            waited += POLL_MS
        }
    }

    private suspend fun rest(ms: Long, place: N?): Boolean {
        waiting(ReconnectWait.NEXT_TRY)
        var waited = 0L
        var lit = screenOn()
        while (waited < ms) {
            sleep(POLL_MS)
            waited += POLL_MS
            val turnedOn = !lit && screenOn()
            lit = lit && screenOn()
            if (waited >= SHORTEST_PAUSE_MS && (turnedOn || network() == null || changedFrom(place))) return true
        }
        return false
    }

    private class NetworkChanged : Exception("the network was changed")

    companion object {
        private const val POLL_MS = 2_000L
        private const val CONFIRMATIONS = 3
        private const val SHORTEST_PAUSE_MS = 4_000L
        private const val FIRST_WAIT_FOR_NETWORK_MS = 6_000L
        private const val LONGEST_WAIT_FOR_NETWORK_MS = 120_000L
        private const val FIRST_CONNECT_CHANGES = 2
        internal val PAUSES_MS = longArrayOf(5_000L, 15_000L, 30_000L, 60_000L, 120_000L)

        fun isNetworkChange(error: Throwable): Boolean = error is NetworkChanged
    }
}

internal object ConnectRetry {
    data class Start(val persistent: Boolean, val byUser: Boolean)

    fun startFor(action: String?, unattended: Boolean, hasConsent: () -> Boolean): Start =
        if (action == null || action == VPN_SERVICE_ACTION || unattended) {
            Start(persistent = hasConsent(), byUser = false)
        } else {
            Start(persistent = false, byUser = true)
        }

    fun autoReconnectPauseMs(attempt: Int): Long =
        if (attempt < AUTO_RECONNECT_STEPS) AUTO_RECONNECT_FIRST_MS shl attempt.coerceAtLeast(0) else AUTO_RECONNECT_STEADY_MS

    fun statusMessage(
        error: Throwable,
        noNetwork: Boolean,
        clockBehind: Boolean = ClockFault.behind(),
    ): String {
        val raw = error.message.orEmpty()
        return when {
            noNetwork -> ConnectFailure.NO_NETWORK
            raw.startsWith(ClockFault.MARK) -> raw
            clockBehind || ClockFault.inCauses(error) -> {
                val detail = raw.lineSequence().firstOrNull().orEmpty().trim().take(DETAIL_LENGTH)
                ClockFault.error(detail.ifBlank { error.javaClass.simpleName }).message.orEmpty()
            }
            else -> raw
        }
    }

    fun profileAfterFailedSwitch(
        previousId: String?,
        failedId: String,
        selectedNowId: String,
        exists: (String) -> Boolean,
    ): String? = previousId?.takeIf { selectedNowId == failedId && it != failedId && exists(it) }

    fun screenOffPauseMs(pauseMs: Long, failingForMs: Long, screenOn: Boolean): Long =
        if (!screenOn && failingForMs > LONG_OUTAGE_MS) pauseMs.coerceAtLeast(SCREEN_OFF_PAUSE_MS) else pauseMs

    fun restartsWithoutEnd(pending: PendingConnect): Boolean =
        pending == PendingConnect.UNATTENDED || pending == PendingConnect.RECOVERY

    const val LONG_OUTAGE_MS = 600_000L
    const val SCREEN_OFF_PAUSE_MS = 300_000L
    const val VPN_SERVICE_ACTION = "android.net.VpnService"
    private const val AUTO_RECONNECT_FIRST_MS = 3_000L
    private const val AUTO_RECONNECT_STEPS = 5
    private const val AUTO_RECONNECT_STEADY_MS = 90_000L
    private const val DETAIL_LENGTH = 80
}

internal enum class PendingConnect { BY_HAND, UNATTENDED, SWITCH, RECOVERY }

internal class RestartPacer(private val quietMs: Long = 180_000L) {
    private var asked = 0
    private var lastMs = 0L

    @Synchronized
    fun nextPauseMs(nowMs: Long): Long {
        if (asked > 0 && nowMs - lastMs > quietMs) asked = 0
        lastMs = nowMs
        val pauses = ReconnectLoop.PAUSES_MS
        val pause = if (asked == 0) 0L else pauses[(asked - 1).coerceAtMost(pauses.lastIndex)]
        if (asked <= pauses.size) asked++
        return pause
    }
}
