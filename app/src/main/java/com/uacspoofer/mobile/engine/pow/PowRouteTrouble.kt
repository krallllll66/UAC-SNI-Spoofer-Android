package com.uacspoofer.mobile.engine.pow

internal class PowRouteTrouble {
    data class Ask(val moves: Int, val ends: Int) {
        val reason: String
            get() = listOfNotNull(
                "$moves moves to a new port".takeIf { moves > 0 },
                "$ends ends of the Psiphon tunnel".takeIf { ends > 0 },
            ).joinToString(" and ") + " within ${WINDOW_MS / 60_000} min"
    }

    private val moves = ArrayDeque<Long>()
    private val ends = ArrayDeque<Long>()
    private var restUntilMs: Long? = null
    private var restMs = FIRST_REST_MS
    private var missedRestMs = FIRST_REST_MS
    private var beforeAsk: Pair<Long?, Long>? = null

    @Synchronized
    fun portMoved(nowMs: Long): Ask? = note(moves, nowMs)

    @Synchronized
    fun psiphonEnded(nowMs: Long): Ask? = note(ends, nowMs)

    @Synchronized
    fun clear() {
        moves.clear()
        ends.clear()
    }

    @Synchronized
    fun networkChanged(nowMs: Long) {
        clear()
        restUntilMs = restUntilMs?.coerceAtMost(nowMs + FIRST_REST_MS)
        restMs = FIRST_REST_MS
        beforeAsk = null
    }

    @Synchronized
    fun moved(nowMs: Long) {
        clear()
        missedRestMs = restMs
        restMs = FIRST_REST_MS
        restUntilMs = nowMs + restMs
    }

    @Synchronized
    fun movedBack(nowMs: Long) {
        clear()
        restMs = missedRestMs
        rest(nowMs)
    }

    @Synchronized
    fun notSent() {
        val (until, rest) = beforeAsk ?: return
        restUntilMs = until
        restMs = rest
        beforeAsk = null
    }

    private fun note(events: ArrayDeque<Long>, nowMs: Long): Ask? {
        events.addLast(nowMs)
        for (counted in listOf(moves, ends)) {
            while (counted.isNotEmpty() && nowMs - counted.first() >= WINDOW_MS) counted.removeFirst()
        }
        if (moves.size < MOVES && ends.size < ENDS) return null
        if (restUntilMs?.let { nowMs < it } == true) return null
        val ask = Ask(moves.size, ends.size)
        clear()
        beforeAsk = restUntilMs to restMs
        rest(nowMs)
        return ask
    }

    private fun rest(nowMs: Long) {
        restUntilMs = nowMs + restMs
        restMs = (restMs * 2).coerceAtMost(LONGEST_REST_MS)
    }

    companion object {
        private const val WINDOW_MS = 5 * 60_000L
        private const val MOVES = 6
        private const val ENDS = 3
        private const val FIRST_REST_MS = 10 * 60_000L
        private const val LONGEST_REST_MS = 60 * 60_000L

        fun isPortMove(line: String): Boolean =
            line.startsWith("WireGuard C6 kept alive: ") && line.endsWith("goes on from a new port")
    }
}
