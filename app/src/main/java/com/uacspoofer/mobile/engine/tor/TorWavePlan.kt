package com.uacspoofer.mobile.engine.tor

internal object TorWavePlan {
    val WEBTUNNEL_PER_WAVE = listOf(8, 12, 16, 16, 16, 16, 16)
    val OBFS4_PER_WAVE = listOf(3, 4, 4, 4, 4, 4, 4)
    const val SNOWFLAKE_AT_ONCE = 2

    const val SNOWFLAKE_LAST_WAVE_MS = 45_000L

    const val LATER_WAVE_MS = 25_000L
    const val LAST_WAVE_MS = 40_000L
    const val KEEP_CARRYING = 2

    fun withKept(kept: List<WebTunnelBridge>, wave: List<WebTunnelBridge>): List<WebTunnelBridge> =
        (kept.take(KEEP_CARRYING) + wave).distinctBy { it.fingerprint.ifBlank { it.raw } }

    fun stillDialing(
        index: Int,
        wave: List<WebTunnelBridge>,
        failed: Set<String>,
        answered: List<WebTunnelBridge> = emptyList(),
        torRan: Boolean = true,
        reachedHandshake: Boolean = false,
    ): List<WebTunnelBridge> {
        if (index != 0 || !torRan || reachedHandshake) return emptyList()
        val open = wave.filter { it.kind != TorTransport.SNOWFLAKE && "${it.transport}:${it.reportKey}" !in failed }
        return (answered.filter { it in open } + open).distinctBy { it.fingerprint.ifBlank { it.raw } }.take(KEEP_CARRYING)
    }

    fun carrying(kept: List<WebTunnelBridge>, late: List<WebTunnelBridge>): List<WebTunnelBridge> =
        (kept.take(KEEP_CARRYING) + late).distinctBy { it.fingerprint.ifBlank { it.raw } }

    fun deadWaves(before: Int, torRan: Boolean): Int = if (torRan) 0 else before + 1

    fun givesUp(deadWaves: Int): Boolean = deadWaves >= DEAD_WAVES

    const val DEAD_WAVES = 3

    fun pauseBeforeMs(deadWaves: Int): Long = if (deadWaves > 0) DEAD_PAUSE_MS else 0L

    const val DEAD_PAUSE_MS = 2_500L

    fun freshIn(wave: List<WebTunnelBridge>, late: List<WebTunnelBridge>): List<WebTunnelBridge> = wave - late.toSet()

    fun fastestGuards(quickest: List<WebTunnelBridge>, kept: List<WebTunnelBridge>): List<WebTunnelBridge> =
        (quickest + kept.take(KEEP_CARRYING)).distinctBy { it.fingerprint.ifBlank { it.raw } }

    fun withoutSilent(
        inUse: List<WebTunnelBridge>,
        answered: List<WebTunnelBridge>,
        silent: Set<String>,
        before: Set<String>,
    ): List<WebTunnelBridge> {
        val others = answered.filter { it.fingerprint.isNotEmpty() && it.fingerprint !in silent }
        val steady = others.filter { it.fingerprint !in before }
        return steady.filter { it in inUse }.ifEmpty { steady }.ifEmpty { others }.take(SILENT_REST)
    }

    private const val SILENT_REST = 3

    fun build(pool: List<WebTunnelBridge>): List<List<WebTunnelBridge>> {
        val webtunnel = pool.filter { it.kind == TorTransport.WEBTUNNEL }
        val obfs4 = pool.filter { it.kind == TorTransport.OBFS4 }
        val allSnowflake = pool.filter { it.kind == TorTransport.SNOWFLAKE }
        val snowflake = allSnowflake.distinctBy { it.fingerprint.ifBlank { it.raw } }.take(SNOWFLAKE_AT_ONCE)
        val alternates = allSnowflake.filterNot { it in snowflake }

        val waves = mutableListOf<List<WebTunnelBridge>>()
        var webtunnelAt = 0
        var obfs4At = 0
        for (index in WEBTUNNEL_PER_WAVE.indices) {
            val fresh = webtunnel.drop(webtunnelAt).take(WEBTUNNEL_PER_WAVE[index]) +
                obfs4.drop(obfs4At).take(OBFS4_PER_WAVE[index])
            webtunnelAt += WEBTUNNEL_PER_WAVE[index]
            obfs4At += OBFS4_PER_WAVE[index]
            if (fresh.isEmpty() && index > 0) break
            if (fresh.isEmpty() && snowflake.isEmpty()) break
            waves += fresh + snowflake
        }
        if (waves.size > 1 && alternates.isNotEmpty()) {
            waves[waves.lastIndex] = withAlternates(waves.last(), alternates)
        } else if (waves.size == 1 && alternates.isNotEmpty() && waves[0].all { it.kind == TorTransport.SNOWFLAKE }) {
            waves += withAlternates(waves[0], alternates)
        }
        return waves
    }

    private fun withAlternates(wave: List<WebTunnelBridge>, alternates: List<WebTunnelBridge>): List<WebTunnelBridge> {
        val used = mutableSetOf<String>()
        return wave.map { bridge ->
            if (bridge.kind != TorTransport.SNOWFLAKE) return@map bridge
            alternates.firstOrNull { it.fingerprint == bridge.fingerprint && used.add(it.raw) } ?: bridge
        }
    }

    fun patienceMs(waves: List<List<WebTunnelBridge>>, index: Int): Long {
        val wave = waves[index]
        val snowflakeOnly = wave.isNotEmpty() && wave.all { it.kind == TorTransport.SNOWFLAKE }
        val lastWithSnowflake = index == waves.lastIndex && wave.any { it.kind == TorTransport.SNOWFLAKE }
        return when {
            snowflakeOnly || lastWithSnowflake -> SNOWFLAKE_LAST_WAVE_MS
            index == waves.lastIndex -> LAST_WAVE_MS
            index > 0 -> LATER_WAVE_MS
            else -> 0L
        }
    }
}
