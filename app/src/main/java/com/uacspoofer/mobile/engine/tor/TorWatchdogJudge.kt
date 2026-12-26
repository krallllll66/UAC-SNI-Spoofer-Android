package com.uacspoofer.mobile.engine.tor

internal class TorWatchdogJudge {
    enum class Verdict { OK, IGNORED, MISSED, GIVE_UP }

    var failures = 0
        private set

    var misses = 0
        private set

    fun reset() {
        failures = 0
        misses = 0
    }

    fun judge(probeOk: Boolean, inGrace: Boolean, readBytes: Long?, overMs: Long = MINUTE_MS): Verdict {
        if (probeOk) {
            reset()
            return Verdict.OK
        }
        if (inGrace) return Verdict.IGNORED
        misses++
        if (readBytes != null && readBytes >= aliveBytes(overMs)) {
            failures = 0
            return Verdict.IGNORED
        }
        failures++
        return if (failures >= MAX_FAILURES) Verdict.GIVE_UP else Verdict.MISSED
    }

    fun blamesExit(readBytes: Long?, exitsInCountry: Int?, overMs: Long = MINUTE_MS): Boolean {
        if (misses < EXIT_MISSES || readBytes == null || readBytes < TOUCH_BYTES) return false
        return readBytes < aliveBytes(overMs) || (exitsInCountry != null && exitsInCountry < TorExitCensus.FEW_EXITS)
    }

    private fun aliveBytes(overMs: Long): Long = ALIVE_BYTES * overMs.coerceIn(MINUTE_MS / 4, MINUTE_MS) / MINUTE_MS

    fun probeTimeoutMs(): Int = if (misses == 0) FIRST_TIMEOUT_MS else NEXT_TIMEOUT_MS

    companion object {
        const val MAX_FAILURES = 5
        const val EXIT_MISSES = 3
        const val ALIVE_BYTES = 32L * 1024
        const val MINUTE_MS = 60_000L
        const val TOUCH_BYTES = 1_024L
        const val FIRST_TIMEOUT_MS = 15_000
        const val NEXT_TIMEOUT_MS = 45_000
    }
}

internal class TorWatchdogPace {
    private var leftMs = 0L

    @Synchronized
    fun reset() {
        leftMs = 0L
    }

    @Synchronized
    fun due(waitedMs: Long): Boolean {
        leftMs -= waitedMs.coerceAtLeast(0L)
        return leftMs <= 0L
    }

    @Synchronized
    fun again(intervalMs: Long, stepMs: Long): Long {
        leftMs = intervalMs
        return step(stepMs)
    }

    @Synchronized
    fun step(stepMs: Long): Long = minOf(leftMs, stepMs).coerceAtLeast(MIN_STEP_MS)

    companion object {
        const val MIN_STEP_MS = 1_000L

        fun looksCloser(pending: Boolean, hasNetwork: Boolean, vpn: Boolean, same: Boolean): Boolean =
            pending || (hasNetwork && !vpn && !same)

        fun changeLooks(before: Int, beforeHandle: Long, handle: Long, same: Boolean): Int = when {
            same || handle < 0L -> 0
            before > 0 && handle == beforeHandle -> before + 1
            else -> 1
        }

        fun changeConfirmed(looks: Int): Boolean = looks >= CHANGE_LOOKS

        const val CHANGE_LOOKS = 3
    }
}

internal class TorSlowCircuit {
    private var bestKbps = 0
    private var slowTicks = 0
    private var swapped = false
    private var swappedAt = 0L

    @Synchronized
    fun reset() {
        bestKbps = 0
        slowTicks = 0
        swapped = false
    }

    @Synchronized
    fun tick(bytes: Long, millis: Long, now: Long, storedKbps: Int = 0): Boolean {
        val kbps = kbps(bytes, millis)
        val reference = if (swapped) bestKbps else maxOf(bestKbps, storedKbps)
        bestKbps = maxOf(bestKbps, kbps)
        val slowUnderLoad = bytes >= LOAD_BYTES && kbps < SLOW_KBPS && kbps * 2 < reference
        slowTicks = if (slowUnderLoad) slowTicks + 1 else 0
        if (slowTicks < 2 || (swapped && now - swappedAt in 0 until MIN_INTERVAL_MS)) return false
        slowTicks = 0
        swapped = true
        swappedAt = now
        bestKbps = kbps
        return true
    }

    companion object {
        const val LOAD_BYTES = 3L * 1024 * 1024
        const val SLOW_KBPS = 150
        const val MIN_INTERVAL_MS = 120_000L

        fun kbps(bytes: Long, millis: Long): Int = ((bytes / 1024.0) / (maxOf(millis, 1L) / 1000.0)).toInt()
    }
}
