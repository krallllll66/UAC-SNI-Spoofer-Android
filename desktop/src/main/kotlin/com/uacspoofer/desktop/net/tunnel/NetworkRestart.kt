package com.uacspoofer.desktop.net.tunnel

import com.uacspoofer.mobile.core.ConnectionState
import java.net.InetAddress
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

internal fun waitUpTo(limitMs: Long, stepMs: Long = 100, done: () -> Boolean): Boolean {
    val end = System.nanoTime() + limitMs * 1_000_000
    while (!done()) {
        if (System.nanoTime() >= end) return false
        Thread.sleep(stepMs)
    }
    return true
}

internal data class NetworkPlace(val adapter: Long, val address: InetAddress, val network: Long)

internal class NetworkRestart(
    private val place: () -> NetworkPlace?,
    private val healsItself: (before: NetworkPlace, now: NetworkPlace) -> Boolean,
    private val hold: () -> AutoCloseable?,
    private val restart: () -> Unit,
    private val log: (String) -> Unit,
    private val times: Times = Times(),
    private val hasNetwork: () -> Boolean = { true },
) : AutoCloseable {
    data class Times(
        val settleMs: Long = 2_000,
        val firstPauseMs: Long = 15_000,
        val longestPauseMs: Long = 300_000,
        val calmMs: Long = 600_000,
        val answerMs: Long = 10_000,
        val longestHoldMs: Long = 60_000,
        val wakeWaitMs: Long = 120_000,
    )

    private val worker = ScheduledThreadPoolExecutor(1) { Thread(it, "uac-network-restart").apply { isDaemon = true } }
        .apply { executeExistingDelayedTasksAfterShutdownPolicy = false }

    // Only the worker's.
    private var state = ConnectionState.DISCONNECTED
    private var paused = false
    private var startedAt: NetworkPlace? = null
    private var look: ScheduledFuture<*>? = null
    private var held: AutoCloseable? = null
    private var began = false
    private var restarts = 0
    private var lastRestart = 0L

    private var engineBegan = false

    private var blind = false

    private var woke = false
    private var wokeAt = 0L

    fun connectionChanged(next: ConnectionState) {
        val here = if (next == ConnectionState.CONNECTING || next == ConnectionState.CONNECTED) place() else null
        soon {
            state = next
            when (next) {
                ConnectionState.CONNECTING -> {
                    startedAt = here
                    began = true
                    engineBegan = false
                    blind = false
                    woke = false
                }
                ConnectionState.CONNECTED -> {
                    if (startedAt == null) startedAt = here
                    // It has connected, so it found its way.
                    blind = false
                    letGo()
                    lookAfter(times.settleMs)
                }
                else -> {
                    startedAt = null
                    woke = false
                    look?.cancel(false)
                    letGo()
                }
            }
        }
    }

    fun engineStarts() {
        val here = place()
        soon {
            if (state != ConnectionState.CONNECTING) return@soon
            engineBegan = true
            blind = here == null
            if (here != null) startedAt = here
        }
    }

    fun networkChanged() = soon { lookAfter(times.settleMs) }

    fun woken() {
        soon {
            if (!active()) return@soon
            woke = true
            wokeAt = System.nanoTime() / 1_000_000
            lookAfter(times.settleMs)
        }
    }

    private fun active() = state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING

    fun pauseChanged(paused: Boolean) = soon {
        this.paused = paused
        if (paused) return@soon
        // Nobody has looked for the network until now.
        if (woke) wokeAt = System.nanoTime() / 1_000_000
        lookAfter(times.settleMs)
    }

    private fun lookAfter(ms: Long) {
        look?.cancel(false)
        if (!active() || paused) return
        look = soon(ms, ::look)
    }

    private fun look() {
        if (!active() || paused) return
        if (state == ConnectionState.CONNECTING && !engineBegan) {
            woke = false
            return
        }
        val time = System.nanoTime() / 1_000_000
        val now = place()
        if (woke) {
            if (!hasNetwork()) {
                if (time - wokeAt < times.wakeWaitMs) lookAfter(times.settleMs) else woke = false
                return
            }
        } else {
            if (now == null) return
            val before = startedAt
            if (!blind) {
                if (before == null || (before.adapter == now.adapter && before.address == now.address) || healsItself(before, now)) {
                    startedAt = now
                    return
                }
            }
        }
        val before = startedAt
        if (restarts > 0 && time - lastRestart > times.calmMs) restarts = 0
        val pause = if (restarts == 0) 0 else (times.firstPauseMs shl (restarts - 1).coerceAtMost(10)).coerceAtMost(times.longestPauseMs)
        val wait = lastRestart + pause - time
        if (restarts > 0 && wait > 0) {
            log("the network keeps changing, the connection is started again in ${wait / 1_000} s")
            lookAfter(wait)
            return
        }
        restarts++
        lastRestart = time
        val what = when {
            woke -> "the PC has slept"
            blind || before == null -> "the engine was started without a network"
            before.adapter == now?.adapter -> "this PC has a new address"
            else -> "the PC uses another adapter"
        }
        woke = false
        blind = false
        if (now != null) startedAt = now
        began = state == ConnectionState.CONNECTING
        letGo()
        val mine = hold()
        held = mine
        log("$what: the connection is started again")
        restart()
        soon(times.answerMs) { if (!began && held === mine) letGo() }
        soon(times.longestHoldMs) { if (held === mine) letGo() }
    }

    private fun letGo() {
        held?.close()
        held = null
    }

    private fun soon(afterMs: Long = 0, task: () -> Unit): ScheduledFuture<*>? = try {
        worker.schedule({
            try {
                task()
            } catch (error: Exception) {
                // An executor would swallow it.
                log("the change of the network could not be handled: ${error.stackTraceToString()}")
                letGo()
            }
        }, afterMs, TimeUnit.MILLISECONDS)
    } catch (_: RejectedExecutionException) {
        null
    }

    override fun close() {
        worker.shutdownNow()
    }
}
