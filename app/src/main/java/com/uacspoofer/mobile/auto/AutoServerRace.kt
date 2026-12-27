package com.uacspoofer.mobile.auto

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

internal data class AutoTestLimits(
    val quickMs: Long,
    val graceMs: Long,
    val totalMs: Long,
) {
    companion object {
        val FIRST = AutoTestLimits(quickMs = 7_000L, graceMs = 2_000L, totalMs = 18_000L)

        val MORE = AutoTestLimits(quickMs = 7_000L, graceMs = 0L, totalMs = 7_000L)

        val FEW = AutoTestLimits(quickMs = 0L, graceMs = 2_000L, totalMs = 45_000L)
    }
}

internal data class AutoRaceResult(val delays: Map<Int, Long>, val late: Boolean)

private sealed interface AutoRaceEvent {
    class Passed(val server: Int, val delayMs: Long) : AutoRaceEvent
    class Done(val server: Int) : AutoRaceEvent
    object Quick : AutoRaceEvent
    object Stop : AutoRaceEvent
}

internal suspend fun raceAutoServers(
    servers: Int,
    together: Int,
    enough: Int,
    limits: AutoTestLimits,
    probe: suspend (server: Int, passed: (Long) -> Unit) -> Unit,
    onTested: () -> Unit = {},
): AutoRaceResult {
    val events = Channel<AutoRaceEvent>(Channel.UNLIMITED)
    val scope = CoroutineScope(currentCoroutineContext().minusKey(Job) + SupervisorJob())
    val delays = LinkedHashMap<Int, Long>()
    var next = 0
    var done = 0
    var quickOver = false
    var late = false

    fun startNext() {
        if (next >= servers) return
        val server = next++
        scope.launch {
            try {
                probe(server) { events.trySend(AutoRaceEvent.Passed(server, it)) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
            } finally {
                events.trySend(AutoRaceEvent.Done(server))
            }
        }
    }

    try {
        repeat(together.coerceAtLeast(1)) { startNext() }
        scope.launch { delay(limits.quickMs); events.trySend(AutoRaceEvent.Quick) }
        scope.launch { delay(limits.totalMs); events.trySend(AutoRaceEvent.Stop) }
        while (done < servers) {
            when (val event = events.receive()) {
                is AutoRaceEvent.Passed -> {
                    val new = delays.put(event.server, event.delayMs) == null
                    if (quickOver && new) {
                        if (delays.size >= enough) break
                        if (!late) {
                            late = true
                            scope.launch { delay(limits.graceMs); events.trySend(AutoRaceEvent.Stop) }
                        }
                    }
                }
                is AutoRaceEvent.Done -> {
                    done++
                    onTested()
                    startNext()
                }
                AutoRaceEvent.Quick -> {
                    if (delays.isNotEmpty()) break
                    quickOver = true
                }
                AutoRaceEvent.Stop -> break
            }
        }
    } finally {
        scope.cancel()
    }
    return AutoRaceResult(delays, late)
}
