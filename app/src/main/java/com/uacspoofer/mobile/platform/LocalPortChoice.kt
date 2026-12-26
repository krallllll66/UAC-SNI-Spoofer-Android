package com.uacspoofer.mobile.platform

import java.net.ConnectException
import java.net.SocketTimeoutException

internal class LocalPortBudget(
    private val limitMs: Long,
    private val nowMs: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private val startedAt = nowMs()

    fun isOver(): Boolean = nowMs() - startedAt >= limitMs
}

internal fun portAnswers(connect: () -> Unit): Boolean = try {
    connect()
    true
} catch (_: ConnectException) {
    false
} catch (_: SocketTimeoutException) {
    false
}

internal fun chooseLocalPorts(
    usual: IntArray,
    userPort: Int?,
    before: Map<Int, Int>,
    budget: LocalPortBudget,
    free: (Int) -> Boolean,
): LinkedHashMap<Int, Int> {
    val ports = LinkedHashMap<Int, Int>()
    if (userPort != null && usual.isNotEmpty()) ports[usual.first()] = userPort
    for (port in usual) {
        if (port in ports) continue
        if (budget.isOver()) {
            ports[port] = port
            continue
        }
        val avoided = usual.toSet() + ports.values + listOfNotNull(userPort)
        ports[port] = if (port != userPort && free(port)) port else {
            val near = (1..NEAR_STEPS).asSequence().map { port + it * NEAR_STEP }.filter { it <= 65_535 }
            val any = generateSequence { (20_000..60_000).random() }.take(ANY_TRIES)
            (sequenceOf(before[port] ?: port) + near + any)
                .filter { it != port && it !in avoided }
                .takeWhile { !budget.isOver() }
                .firstOrNull(free) ?: port
        }
    }
    return ports
}

private const val NEAR_STEP = 100
private const val NEAR_STEPS = 20
private const val ANY_TRIES = 200
