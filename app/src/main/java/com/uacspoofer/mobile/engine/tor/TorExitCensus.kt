package com.uacspoofer.mobile.engine.tor

import android.content.Context
import java.io.File

internal object TorExitCensus {
    const val FEW_EXITS = 10
    const val FRESH_MS = 24 * 60 * 60_000L

    private data class Known(val stamp: Long, val size: Long, val counts: Map<String, Int>?)

    @Volatile private var known: Known? = null

    @Synchronized
    fun load(context: Context, maxAgeMs: Long = Long.MAX_VALUE): Map<String, Int>? {
        val dir = File(context.applicationContext.filesDir, "tor")
        val consensus = consensusFile(File(dir, "cache"), File(dir, "data")) ?: return null
        val geoip = File(dir, "geoip").takeIf { it.isFile } ?: return null
        val stamp = consensus.lastModified()
        if (System.currentTimeMillis() - stamp > maxAgeMs) return null
        known?.takeIf { it.stamp == stamp && it.size == consensus.length() }?.let { return it.counts }
        val counts = runCatching {
            val exits = consensus.useLines(block = ::exitAddresses)
            if (exits.isEmpty()) null else geoip.useLines { countByCountry(exits, it) }
        }.getOrNull()
        known = Known(stamp, consensus.length(), counts)
        return counts
    }

    fun consensusFile(vararg dirs: File): File? =
        dirs.map { File(it, "cached-microdesc-consensus") }.filter { it.isFile }.maxByOrNull { it.lastModified() }

    fun exitAddresses(lines: Sequence<String>): LongArray {
        val found = ArrayList<Long>()
        var address = -1L
        for (line in lines) {
            if (line.startsWith("r ")) {
                address = line.split(' ').let { it.getOrNull(it.size - 3) }?.let(::ipv4) ?: -1L
            } else if (line.startsWith("s ") && address >= 0) {
                val flags = line.split(' ')
                if ("Exit" in flags && "Running" in flags && "BadExit" !in flags) found += address
                address = -1L
            }
        }
        return found.toLongArray().also { it.sort() }
    }

    fun countByCountry(sorted: LongArray, geoip: Sequence<String>): Map<String, Int> {
        val counts = HashMap<String, Int>()
        var at = 0
        for (line in geoip) {
            if (at >= sorted.size) break
            if (line.isEmpty() || line[0] == '#') continue
            val first = line.indexOf(',')
            val second = line.indexOf(',', first + 1)
            if (first < 0 || second < 0) continue
            val low = line.substring(0, first).toLongOrNull() ?: continue
            val high = line.substring(first + 1, second).toLongOrNull() ?: continue
            while (at < sorted.size && sorted[at] < low) at++
            val start = at
            while (at < sorted.size && sorted[at] <= high) at++
            if (at > start) counts.merge(line.substring(second + 1).trim().lowercase(), at - start, Int::plus)
        }
        return counts
    }

    private fun ipv4(text: String): Long? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        return parts.fold(0L) { sum, part ->
            val value = part.toIntOrNull()?.takeIf { it in 0..255 } ?: return null
            sum * 256 + value
        }
    }
}
