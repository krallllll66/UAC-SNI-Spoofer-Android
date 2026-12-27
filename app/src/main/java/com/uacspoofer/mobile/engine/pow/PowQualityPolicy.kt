package com.uacspoofer.mobile.engine.pow

import java.io.File

internal object PowQualityPolicy {
    const val CACHE_TTL_MS = 12L * 60_000L
    const val SETTLE_MS = 5_000L
    const val SAMPLE_INTERVAL_MS = 7_000L
    const val SAMPLE_INTERVAL_IDLE_MS = 25_000L
    const val SAMPLE_INTERVAL_SCREEN_OFF_MS = 30_000L
    const val RETUNE_COOLDOWN_MS = 22_000L
    const val RETUNE_COOLDOWN_NETWORK_MS = 12_000L
    const val MAX_QUALITY_RETUNES = 5
    const val MAX_CRASH_RECOVERS = 4
    const val BAD_STREAK = 2
    const val BAD_STREAK_JITTER = 3
    const val JITTER_THRESHOLD_MS = 120L
    const val FAIL_FAST_MS = 1_200
    const val INNER_RETUNE_TIMEOUT_MS = 20_000L
    val PSIPHON_REBUILD_LIMITS_MS = listOf(INNER_RETUNE_TIMEOUT_MS, 45_000L, 90_000L, 188_000L)
    val PAYLOAD_LIMITS_MS = listOf(5_000L, 8_000L, 12_000L)
    val PATH_LIMITS_MS = listOf(2_000L, 4_000L, 6_000L)
    const val RELAY_ALIVE_BYTES = 8L * 1024L
    const val TUN_ALIVE_BYTES = 64L * 1024L
    const val MAX_BYTES_ONLY_STAYS = 2
    const val RETUNES_FORGOTTEN_MS = 10L * 60_000L
    const val GHOST_HANDOVER_TIMEOUT_MS = 38_000L
    const val PROBE_TIMEOUT_MS = 1_800
    const val QUALITY_PROBE_TIMEOUT_MS = 6_000
    const val DNS_WARM_TIMEOUT_MS = 1_200

    const val PASSIVE_INTERVAL_MS = 15_000L
    const val PASSIVE_INTERVAL_IDLE_MS = 60_000L
    const val PASSIVE_SAMPLE_MAX_AGE_MS = 30_000L
    const val RECENT_ACTIVITY_MS = 45_000L
    const val PASSIVE_MAX_RETUNES = 3
    const val PASSIVE_BAD_STREAK = 4

    const val BUSY_BYTES_PER_SEC = 200L * 1024L
    const val BUSY_ACTIVE_STREAMS = 16
    const val BUSY_ACTIVE_STREAMS_MIN_BYTES = 32L * 1024L
    const val BUSY_SPOT_WINDOW_MS = 2_000L

    fun slowPathStays(sign: PowPathSign, bytesOnlyBefore: Int, coreRenews: Boolean = false): Boolean = when (sign) {
        PowPathSign.ANSWERS -> true
        PowPathSign.RECEIVES -> bytesOnlyBefore < MAX_BYTES_ONLY_STAYS
        PowPathSign.SILENT -> coreRenews && bytesOnlyBefore == 0
    }

    fun countedRetunes(count: Int, sinceLastMs: Long): Int = if (sinceLastMs > RETUNES_FORGOTTEN_MS) 0 else count

    fun bytesPerSecond(deltaBytes: Long, elapsedMs: Long): Long =
        if (deltaBytes <= 0L || elapsedMs <= 0L) 0L else deltaBytes * 1000L / elapsedMs

    fun isBusy(bytesPerSec: Long, activeStreams: Int): Boolean =
        bytesPerSec >= BUSY_BYTES_PER_SEC ||
            (activeStreams >= BUSY_ACTIVE_STREAMS && bytesPerSec >= BUSY_ACTIVE_STREAMS_MIN_BYTES)

    fun allowsOptionalWork(
        screenOn: Boolean,
        powerSave: Boolean,
        recentlyActive: Boolean,
        bytesPerSec: Long,
        activeStreams: Int,
    ): Boolean = screenOn && !powerSave && recentlyActive && !isBusy(bytesPerSec, activeStreams)

    fun percentile(samples: List<Long>, pct: Int): Long {
        val clean = samples.filter { it > 0L }.sorted()
        if (clean.isEmpty()) return 0L
        val p = pct.coerceIn(0, 100)
        val rank = ((p * clean.size + 99) / 100).coerceIn(1, clean.size)
        return clean[rank - 1]
    }

    fun p25(samples: List<Long>): Long = percentile(samples, 25)

    fun isDegraded(baselineMs: Long, sampleMs: Long): Boolean {
        if (sampleMs <= 0L) return true
        if (baselineMs <= 0L) return false
        val scaled = (baselineMs * 155L) / 100L
        val padded = baselineMs + 160L
        return sampleMs >= maxOf(scaled, padded)
    }

    fun isJitterHigh(recentMs: List<Long>): Boolean {
        if (recentMs.size < 2) return false
        val clean = recentMs.filter { it > 0L }
        if (clean.size < 2) return false
        val max = clean.maxOrNull() ?: return false
        val min = clean.minOrNull() ?: return false
        return (max - min) >= JITTER_THRESHOLD_MS && max >= (min * 13L / 10L)
    }

    fun requiredBadStreak(recentMs: List<Long>): Int =
        if (isJitterHigh(recentMs)) BAD_STREAK_JITTER else BAD_STREAK

    fun median(samples: List<Long>): Long {
        val clean = samples.filter { it > 0L }.sorted()
        if (clean.isEmpty()) return 0L
        return clean[clean.size / 2]
    }

    fun adaptiveIntervalMs(screenOn: Boolean, powerSave: Boolean): Long = when {
        !screenOn -> SAMPLE_INTERVAL_SCREEN_OFF_MS
        powerSave -> SAMPLE_INTERVAL_IDLE_MS
        else -> SAMPLE_INTERVAL_MS
    }

    fun expireFileIfStale(file: File, nowMs: Long, ttlMs: Long = CACHE_TTL_MS): Boolean {
        if (!file.isFile) return false
        if (nowMs - file.lastModified() <= ttlMs) return false
        return file.delete()
    }

    fun outerOrder(ladder: List<String>, current: String): List<String> {
        val hit = current.trim().lowercase()
        if (hit.isEmpty() || hit !in ladder) return ladder
        return listOf(hit) + ladder.filter { it != hit }
    }
}
