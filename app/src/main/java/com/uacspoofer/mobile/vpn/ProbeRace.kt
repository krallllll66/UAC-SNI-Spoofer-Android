package com.uacspoofer.mobile.vpn

import com.uacspoofer.mobile.mci.MciConfig
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

internal data class ProbeLimits(
    val besideMs: Long,
    val answerMs: Int,
    val silentMs: Long,
    val totalMs: Long,
) {
    companion object {
        val QUICK = ProbeLimits(besideMs = 4_000L, answerMs = 12_000, silentMs = 6_000L, totalMs = 25_000L)

        val PATIENT = ProbeLimits(besideMs = 4_000L, answerMs = 12_000, silentMs = 25_000L, totalMs = 25_000L)
    }
}

internal data class TargetOutcome(
    val name: String,
    val bytes: Int,
    val latencyMs: Long,
    val failure: String?,
) {
    val passed: Boolean get() = bytes >= MciConfig.PROBE_MIN_BYTES_PER_TARGET
}

internal data class ProbeRaceResult(val outcomes: List<TargetOutcome>, val dns: DnsProbeResult?)

private sealed interface ProbeEvent {
    class Target(val index: Int, val outcome: TargetOutcome) : ProbeEvent
    class Dns(val result: DnsProbeResult) : ProbeEvent
    object Alive : ProbeEvent
    object Beside : ProbeEvent
    object Silent : ProbeEvent
    object Deadline : ProbeEvent
}

internal suspend fun raceProbes(
    targets: Int,
    together: Int,
    limits: ProbeLimits,
    fetch: suspend (index: Int, alive: () -> Unit) -> TargetOutcome,
    dns: (suspend () -> DnsProbeResult)? = null,
): ProbeRaceResult {
    val events = Channel<ProbeEvent>(Channel.UNLIMITED)
    val scope = CoroutineScope(currentCoroutineContext().minusKey(Job) + SupervisorJob())
    val best = arrayOfNulls<TargetOutcome>(targets)
    var next = 0
    var started = 0
    var running = 0
    var dnsResult: DnsProbeResult? = null
    var dnsStarted = 0
    var dnsRunning = 0
    var alive = false

    fun proven() = best.count { it?.passed == true }
    fun enough() = proven().let { it >= 2 || it == 1 && (dns == null || dnsResult?.success == true) }
    fun startTarget() {
        if (started >= targets * REQUESTS_PER_TARGET) return
        repeat(targets) {
            val index = next++ % targets
            if (best[index]?.passed != true) {
                started++
                running++
                scope.launch {
                    events.trySend(ProbeEvent.Target(index, fetch(index) { events.trySend(ProbeEvent.Alive) }))
                }
                return
            }
        }
    }
    fun startDns() {
        if (dns == null || dnsResult?.success == true || dnsStarted >= DNS_REQUESTS) return
        dnsStarted++
        dnsRunning++
        scope.launch { events.trySend(ProbeEvent.Dns(dns())) }
    }

    try {
        repeat(together.coerceIn(1, targets)) { startTarget() }
        startDns()
        scope.launch { delay(limits.totalMs); events.trySend(ProbeEvent.Deadline) }
        if (limits.silentMs < limits.totalMs) {
            scope.launch { delay(limits.silentMs); events.trySend(ProbeEvent.Silent) }
        }
        scope.launch {
            while (true) {
                delay(limits.besideMs)
                events.trySend(ProbeEvent.Beside)
            }
        }
        while (!enough()) {
            if (running == 0 && next >= targets && (proven() == 0 || dnsRunning == 0)) break
            when (val event = events.receive()) {
                is ProbeEvent.Target -> {
                    running--
                    if (best[event.index]?.passed != true) best[event.index] = event.outcome
                    if (event.outcome.passed) alive = true
                }
                is ProbeEvent.Dns -> {
                    dnsRunning--
                    if (dnsResult?.success != true) dnsResult = event.result
                    if (event.result.success) alive = true
                }
                ProbeEvent.Alive -> alive = true
                ProbeEvent.Beside -> {
                    startTarget()
                    startDns()
                }
                ProbeEvent.Silent -> if (!alive) break
                ProbeEvent.Deadline -> break
            }
            if (enough()) break
            if (proven() > 0 && dnsRunning == 0) startDns()
            if (running == 0 && next < targets && (proven() == 0 || dnsRunning == 0)) startTarget()
        }
    } finally {
        scope.cancel()
    }
    return ProbeRaceResult(best.filterNotNull(), dnsResult)
}

private const val REQUESTS_PER_TARGET = 2
private const val DNS_REQUESTS = 3
