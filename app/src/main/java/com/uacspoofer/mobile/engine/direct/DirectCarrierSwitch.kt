// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

internal const val CARRIER_SWITCH_LIMIT_MS = 15_000L

private const val SWITCH_LINE = "Direct route switch: "

private const val STAYS_LINE = SWITCH_LINE + "no steadier route than "
private val MOVED_LINE = Regex(SWITCH_LINE + "route moved from \\S+ \\S+ to (\\S+) (\\S+) rtt_ms=(\\d+),.*")

private val KEPT_LINES = listOf("WireGuard C6 kept alive: ", "MASQUE H3 kept alive: ", STAYS_LINE)

internal data class DirectCarrierSwitch(val looking: Boolean = false, val swaps: Int = 0, val newCarrier: String? = null)

internal data class DirectMovedRoute(val transport: DirectTransport, val address: String, val pingMs: Long) {
    val plain: Boolean get() = transport != DirectTransport.WIREGUARD_C6
}

internal fun directMovedRoute(log: String): DirectMovedRoute? = log.lineSequence()
    .mapNotNull { MOVED_LINE.matchEntire(it)?.destructured }
    .lastOrNull()
    ?.let { (lane, address, ms) -> DirectTransport.fromId(lane)?.let { DirectMovedRoute(it, address, ms.toLongOrNull() ?: 0L) } }

internal fun directCarrierSwitch(log: String): DirectCarrierSwitch {
    var looking = false
    var swaps = 0
    var carrier: String? = null
    for (line in log.lineSequence()) {
        val at = line.indexOf(SWITCH_LINE)
        if (at < 0) continue
        val text = line.substring(at + SWITCH_LINE.length)
        when {
            text.contains("looking for a fresh carrier") -> looking = true
            text.startsWith("carrier swapped from ") -> {
                looking = false
                swaps++
                carrier = text.substringAfterLast(" to ", "").substringBefore(',').trim()
                    .substringAfterLast(' ').takeIf { it.isNotEmpty() }
            }
            text.startsWith("no fresh carrier") -> looking = false
        }
    }
    return DirectCarrierSwitch(looking, swaps, carrier)
}

internal class DirectCarrierSwitchWatch(private val limitMs: Long = CARRIER_SWITCH_LIMIT_MS) {
    private var since = -1L

    @Synchronized
    fun holds(looking: Boolean, nowMs: Long): Boolean {
        if (!looking) {
            since = -1L
            return false
        }
        if (since < 0L) since = nowMs
        return nowMs - since < limitMs
    }

    @Synchronized
    fun reset() {
        since = -1L
    }
}

internal class DirectCarrierSwitchReader(
    private val cacheMs: Long = 1_000L,
    private val watch: DirectCarrierSwitchWatch = DirectCarrierSwitchWatch(),
) {
    private var asked = false
    private var askedAt = 0L
    private var answer = false
    private var logLength = -1
    private var lastLog = ""
    private var state = DirectCarrierSwitch()

    @Synchronized
    fun switching(
        nowMs: Long,
        readLog: () -> String,
        onKept: (String) -> Unit = {},
        onRoute: (DirectMovedRoute) -> Unit = {},
        onSwap: (String) -> Unit = {},
    ): Boolean {
        if (asked && nowMs - askedAt in 0 until cacheMs) return answer
        val log = readLog()
        if (log.length != logLength) {
            val read = directCarrierSwitch(log)
            val moved = logLength >= 0 && read.swaps > state.swaps
            val fresh = if (logLength >= 0) linesSince(lastLog, log) else null
            fresh?.lineSequence()?.filter { line -> KEPT_LINES.any(line::startsWith) }?.forEach(onKept)
            val route = directMovedRoute(fresh ?: log)
            logLength = log.length
            lastLog = log
            state = read
            if (moved) read.newCarrier?.let(onSwap)
            route?.let(onRoute)
        }
        asked = true
        askedAt = nowMs
        answer = watch.holds(state.looking, nowMs)
        return answer
    }

    @Synchronized
    fun reset() {
        asked = false
        answer = false
        logLength = -1
        lastLog = ""
        state = DirectCarrierSwitch()
        watch.reset()
    }
}
