package com.uacspoofer.mobile.engine.tor

import com.uacspoofer.mobile.vpn.ClockFault

internal object TorBootstrapWatch {
    const val STALL_MS = 18_000L

    const val CIRCUIT_STALL_MS = 45_000L
    const val CIRCUIT_PERCENT = 75
    const val SLOW_HANDSHAKE_MS = 2_000
    const val DIRECTORY_STALL_MS = 75_000L
    const val DIRECTORY_STALL_WARM_MS = 20_000L
    const val HANDSHAKE_DEADLINE_WARM_MS = 15_000L
    const val HANDSHAKE_DEADLINE_COLD_MS = 25_000L

    const val PATIENT_STALL_MS = 36_000L

    const val ANSWERED_DEADLINE_MS = 40_000L

    const val CONSENSUS_USABLE_MS = 24 * 60 * 60_000L

    fun isCold(consensusAt: Long?, now: Long): Boolean = consensusAt == null || now - consensusAt > CONSENSUS_USABLE_MS

    fun wavePatienceMs(patienceMs: Long, answered: Boolean): Long =
        if (answered) maxOf(patienceMs, ANSWERED_DEADLINE_MS) else patienceMs

    fun stallBudgetMs(
        percent: Int,
        reachedHandshake: Boolean,
        coldStart: Boolean = true,
        patient: Boolean = false,
        fewExits: Boolean = false,
    ): Long {
        val normal = when {
            reachedHandshake && percent in 45..74 -> if (coldStart) DIRECTORY_STALL_MS else DIRECTORY_STALL_WARM_MS
            reachedHandshake && percent >= CIRCUIT_PERCENT && !fewExits -> CIRCUIT_STALL_MS
            else -> STALL_MS
        }
        return if (patient) maxOf(normal, PATIENT_STALL_MS) else normal
    }

    fun keepsBridges(reachedHandshake: Boolean, carried: Boolean, percent: Int): Boolean =
        reachedHandshake && (carried || percent >= CIRCUIT_PERCENT)

    fun slowHandshake(millis: Int?): Boolean = millis != null && millis > SLOW_HANDSHAKE_MS

    fun clockIsWrong(line: String): Boolean {
        val lower = line.lowercase()
        return lower.contains("time published in the consensus") && (lower.contains(" hour") || lower.contains(" day"))
    }

    fun clockVerdict(lastWaveFailed: Boolean, doubt: String, expiredBridges: Int, anyAnswered: Boolean): String? = when {
        !lastWaveFailed -> null
        doubt.isNotEmpty() -> doubt
        expiredBridges >= EXPIRED_BRIDGES && !anyAnswered -> "the certificates of $expiredBridges bridges count as expired"
        else -> null
    }

    const val EXPIRED_BRIDGES = 3

    const val NOT_STARTED = "Tor did not start"

    fun notStarted(detail: String): String =
        "$NOT_STARTED: " + detail.lineSequence().firstOrNull().orEmpty().trim().take(200).ifBlank { "no reason given" }

    fun notStartedText(persian: Boolean, tor: String = "Tor"): String =
        if (persian) "$tor روی این دستگاه راه نیفتاد. برنامه رو ببند و دوباره باز کن، یا یه موتور دیگه انتخاب کن."
        else "Tor could not start on this device. Close the app and open it again, or choose another engine."

    fun isClockFault(error: Throwable?): Boolean {
        var current = error
        var depth = 0
        while (current != null && depth < 12) {
            if (current.message?.startsWith(ClockFault.MARK) == true) return true
            current = current.cause.takeIf { it !== current }
            depth++
        }
        return false
    }

    fun clockInDoubt(line: String): Boolean {
        if (line.contains("uac-pt ")) return false
        val lower = line.lowercase()
        return CLOCK_PHRASES.any { lower.contains(it) }
    }

    private val CLOCK_PHRASES = listOf("clock_skew", "clock skew", "our clock is", "check your time")

    fun handshakeDeadlineMs(coldStart: Boolean): Long =
        if (coldStart) HANDSHAKE_DEADLINE_COLD_MS else HANDSHAKE_DEADLINE_WARM_MS

    fun handshakeMissed(
        elapsedMs: Long,
        reachedHandshake: Boolean,
        coldStart: Boolean,
        enabled: Boolean,
        patienceMs: Long = 0L,
    ): Boolean = when {
        reachedHandshake -> false
        patienceMs > 0L -> elapsedMs >= patienceMs
        else -> enabled && elapsedMs >= handshakeDeadlineMs(coldStart)
    }

    fun stallApplies(reachedHandshake: Boolean, patienceMs: Long): Boolean = reachedHandshake || patienceMs <= 0L

    fun marksHandshake(percent: Int, inherited: Int = 0): Boolean = percent >= 15 && percent > inherited

    fun downloads(percent: Int): Boolean = percent in 25..74

    fun isDroppedRequest(line: String): Boolean = line.contains("ignoring directory request", ignoreCase = true)

    fun isProxyRefusal(line: String): Boolean {
        val lower = line.lowercase()
        return lower.contains("did not configure the specified outgoing proxy") ||
            lower.contains("proxy-error") ||
            (lower.contains("outgoing proxy") && lower.contains("not support"))
    }

    fun isProgressLine(line: String): Boolean {
        val lower = line.lowercase()
        if (lower.contains("new control connection")) return false
        if (lower.contains("ignoring directory request")) return false
        if (lower.contains("no lists of tls groups")) return false
        if (lower.contains("problem bootstrapping") || lower.contains("stuck at")) return false
        return lower.contains("bootstrapped") ||
            lower.contains("new bridge descriptor") ||
            lower.contains("enough_dirinfo") ||
            lower.contains("loading relay descriptors") ||
            lower.contains("asking for relay descriptors") ||
            lower.contains("asking for networkstatus") ||
            lower.contains("handshake with a relay done") ||
            lower.contains("connected to a relay") ||
            lower.contains("connected to pluggable transport") ||
            lower.contains("establishing an encrypted directory") ||
            lower.contains("onehop_create") ||
            lower.contains("requesting_status") ||
            lower.contains("requesting_descriptors")
    }
}

internal class TorBootstrapClock(
    private val startedAt: Long,
    private val limitMs: Long,
    private val maxMs: Long = maxOf(limitMs, MAX_WAVE_MS),
) {
    private var lastChangeAt = startedAt
    private var lastUsefulAt = startedAt
    private var bestPercent = 0
    private var counted = -1L
    private var pieceFrom = -1L
    private var pieceAt = startedAt
    private var polledAt = startedAt
    private var lastTotal = -1L
    private var bestRate = 0L
    private var listFrom: Pair<Long, Long>? = null
    private var listChanges = 0
    private var judgedFrom = startedAt
    private var askedAt = startedAt
    private val polls = ArrayDeque<Pair<Long, Long>>()

    var carried = false
        private set

    var flows = false
        private set

    fun line(now: Long) { lastChangeAt = now }

    fun percent(now: Long, percent: Int) {
        lastChangeAt = now
        pieceAt = now
        judgedFrom = now
        if (percent > bestPercent) {
            bestPercent = percent
            lastUsefulAt = now
        }
    }

    fun asked(now: Long) {
        askedAt = now
        judgedFrom = now
        listFrom = null
    }

    fun bytes(now: Long, total: Long) {
        if (total < lastTotal) polls.clear()
        lastTotal = total
        polls.addLast(now to total)
        if (listFrom == null && bestPercent >= 30) listFrom = now to total
        polls.lastOrNull { now - it.first >= RATE_MS }?.let { (at, then) -> bestRate = maxOf(bestRate, (total - then) * 1_000 / (now - at)) }
        while (polls.size > 2 && now - polls[1].first >= CRAWL_MS) polls.removeFirst()
        polledAt = now
        if (pieceFrom < 0 || total < pieceFrom) {
            pieceFrom = total
        } else if (total - pieceFrom >= PIECE_BYTES) {
            pieceFrom = total
            pieceAt = now
            flows = true
        }
        if (counted < 0 || total < counted) {
            counted = total
        } else if (total - counted >= USEFUL_BYTES) {
            counted = total
            lastChangeAt = now
            lastUsefulAt = now
            carried = true
        }
    }

    fun idleMs(now: Long): Long = now - lastChangeAt

    fun moving(now: Long): Boolean = now - lastUsefulAt < USEFUL_WINDOW_MS

    fun quietMs(now: Long): Long = if (now - polledAt < POLL_FRESH_MS) now - pieceAt else 0L

    fun silent(now: Long): Boolean = minOf(quietMs(now), now - askedAt) >= if (bestPercent >= 45) SILENT_MS else SILENT_LIST_MS

    fun crawls(now: Long, slowLine: Boolean = false): Boolean {
        val (since, before) = polls.firstOrNull() ?: return false
        if (now - polledAt >= POLL_FRESH_MS) return false
        if (bestPercent < 45) return listCrawls(slowLine)
        if (polledAt - maxOf(since, judgedFrom) < CRAWL_MS) return false
        return (lastTotal - before) * 1_000 / (polledAt - since) < minOf(bestRate / CRAWL_SHARE, CRAWL_BYTES)
    }

    private fun listCrawls(slowLine: Boolean): Boolean {
        val (since, before) = listFrom ?: return false
        val tookMs = polledAt - since
        val (patienceMs, enough) = when (listChanges) {
            0 -> if (slowLine) LIST_CRAWL_MS to LIST_CRAWL_BYTES else LIST_SLOW_MS to LIST_SLOW_BYTES
            1 -> LIST_CRAWL_MS to LIST_CRAWL_BYTES
            else -> return false
        }
        return tookMs >= patienceMs && (lastTotal - before) * 1_000 / tookMs < enough
    }

    fun overMax(now: Long): Boolean = now - startedAt >= maxMs

    fun expired(now: Long): Boolean = overMax(now) || (now - startedAt >= limitMs && !moving(now))

    fun restart(now: Long) {
        lastChangeAt = now
        lastUsefulAt = now
        pieceAt = now
        judgedFrom = now
        polls.clear()
        bestRate = 0L
        listFrom = null
        if (bestPercent < 45) listChanges++
    }

    companion object {
        const val MAX_WAVE_MS = 900_000L
        const val USEFUL_BYTES = 24L * 1024
        const val USEFUL_WINDOW_MS = 20_000L
        const val PIECE_BYTES = 8L * 1024
        const val SILENT_MS = 12_000L
        const val SILENT_LIST_MS = 15_000L
        const val DEAD_MS = 30_000L
        const val CRAWL_MS = 7_000L
        const val CRAWL_BYTES = 4L * 1024
        const val CRAWL_SHARE = 20
        const val LIST_SLOW_MS = 6_000L
        const val LIST_SLOW_BYTES = 32L * 1024
        const val LIST_CRAWL_MS = 120_000L
        const val LIST_CRAWL_BYTES = 3L * 1024
        const val RATE_MS = 3_000L
        const val POLL_FRESH_MS = 4_000L
    }
}

internal class TorPtProxyRefusedException(message: String) : IllegalStateException(message)

internal class TorPtCrashLoopException(message: String) : IllegalStateException(message)

internal class PtCrashCounter(private val limit: Int = LIMIT, private val windowMs: Long = WINDOW_MS) {
    private val times = ArrayDeque<Long>()

    fun record(line: String, now: Long): Boolean {
        if (!isPtTermination(line)) return false
        times.addLast(now)
        while (times.isNotEmpty() && now - times.first() > windowMs) times.removeFirst()
        return times.size >= limit
    }

    companion object {
        const val LIMIT = 3
        const val WINDOW_MS = 10_000L

        fun isPtTermination(line: String): Boolean {
            val lower = line.lowercase()
            return lower.contains("managed proxy") && lower.contains("terminated")
        }
    }
}