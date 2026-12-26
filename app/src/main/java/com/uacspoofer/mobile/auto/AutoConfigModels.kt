package com.uacspoofer.mobile.auto

import com.uacspoofer.mobile.profiles.ProfileLink
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

enum class DpiType { SNI, IP, UNKNOWN }

enum class AutoVariant { ECH, FM, IPV6, OTHER }

data class AutoCandidate(
    val uri: String,
    val variant: AutoVariant,
    val address: String,
    val nodeKey: String,
    val cleanIp: Boolean = false,
)

object AutoConfigFeed {
    const val ID = "freeport-alive-v1"
    const val RAW_URL = "https://raw.githubusercontent.com/mhammaddawudi/freeport/configs/alive.txt"
    const val API_URL = "https://api.github.com/repos/mhammaddawudi/freeport/contents/alive.txt?ref=configs"
    val MIRRORS = listOf(
        RAW_URL,
        "https://cdn.jsdelivr.net/gh/mhammaddawudi/freeport@configs/alive.txt",
        "https://fastly.jsdelivr.net/gh/mhammaddawudi/freeport@configs/alive.txt",
        API_URL,
    )
}

object PatternihaList {
    const val RAW_URL = "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt"
    const val JSDELIVR_URL = "https://cdn.jsdelivr.net/gh/patterniha/Free-Configs@main/configs.txt"
    const val API_URL = "https://api.github.com/repos/patterniha/Free-Configs/contents/configs.txt"
    val MIRRORS = listOf(RAW_URL, JSDELIVR_URL, API_URL)

    private val ECH_KEYS = setOf("ech", "echcl", "echconfiglist")

    fun mirrorsFor(url: String): List<String> {
        val clean = url.trim()
        if (!clean.contains("patterniha/Free-Configs", ignoreCase = true)) return listOf(clean)
        return (listOf(clean) + MIRRORS).distinct()
    }

    fun parse(text: String): List<AutoCandidate> = text.lineSequence()
        .map(String::trim)
        .filter { it.startsWith("vless://", ignoreCase = true) || it.startsWith("trojan://", ignoreCase = true) }
        .distinctBy { it.substringBefore('#') }
        .mapNotNull(::classify)
        .toList()

    fun classify(uri: String): AutoCandidate? {
        val address = addressOf(uri)?.takeIf(String::isNotBlank) ?: return null
        val query = queryOf(uri)
        val variant = when {
            address.contains(':') -> AutoVariant.IPV6
            ECH_KEYS.any { !query[it].isNullOrBlank() } -> AutoVariant.ECH
            !query["fm"].isNullOrBlank() || !query["cs"].isNullOrBlank() -> AutoVariant.FM
            else -> AutoVariant.OTHER
        }
        val userInfo = uri.substringAfter("://").substringBefore('?').substringBeforeLast('@', "")
        val sni = query["sni"].orEmpty().ifBlank { query["host"].orEmpty() }
        val nodeKey = listOf(uri.substringBefore("://").lowercase(), userInfo, sni.lowercase(), query["path"].orEmpty())
            .joinToString("|")
        return AutoCandidate(uri, variant, address, nodeKey)
    }

    fun echValue(uri: String): String {
        val query = queryOf(uri)
        return ECH_KEYS.firstNotNullOfOrNull { query[it]?.takeIf(String::isNotBlank) }.orEmpty().replace(' ', '+')
    }

    fun order(candidates: List<AutoCandidate>, dpi: DpiType, hasIpv6: Boolean, limit: Int): List<AutoCandidate> {
        val pool = candidates.filter { hasIpv6 || it.variant != AutoVariant.IPV6 }
        val groups = pool.groupBy(AutoCandidate::variant).mapValues { (_, list) -> diversify(list) }
        fun g(v: AutoVariant) = groups[v].orEmpty()
        val fm = g(AutoVariant.FM).sortedByDescending { if (dpi == DpiType.IP) it.cleanIp else false }
        val ordered = when (dpi) {
            DpiType.SNI -> interleave(g(AutoVariant.ECH), fm) + g(AutoVariant.OTHER) + g(AutoVariant.IPV6)
            DpiType.IP -> interleave(fm, g(AutoVariant.ECH)) + g(AutoVariant.OTHER) + g(AutoVariant.IPV6)
            DpiType.UNKNOWN -> interleave(g(AutoVariant.ECH), fm) + g(AutoVariant.OTHER) + g(AutoVariant.IPV6)
        }
        return ordered.distinctBy(AutoCandidate::uri).take(limit)
    }

    fun usesDpi(candidates: List<AutoCandidate>): Boolean = candidates.any { it.variant == AutoVariant.FM }

    internal fun diversify(list: List<AutoCandidate>): List<AutoCandidate> {
        val byServer = list.groupBy { it.nodeKey.split('|').getOrElse(2) { "" } }.values.map { ArrayDeque(it) }
        val out = ArrayList<AutoCandidate>(list.size)
        while (out.size < list.size) {
            byServer.forEach { queue -> queue.removeFirstOrNull()?.let(out::add) }
        }
        return out
    }

    internal fun <T> interleave(a: List<T>, b: List<T>): List<T> = buildList {
        val max = maxOf(a.size, b.size)
        for (i in 0 until max) {
            a.getOrNull(i)?.let(::add)
            b.getOrNull(i)?.let(::add)
        }
    }

    fun addressOf(uri: String): String? {
        val afterScheme = uri.substringAfter("://", "").takeIf(String::isNotBlank) ?: return null
        val authority = afterScheme.substringBefore('?').substringBefore('#').substringBefore('/')
        val hostPort = authority.substringAfterLast('@')
        return if (hostPort.startsWith("[")) {
            hostPort.substringAfter('[').substringBefore(']')
        } else {
            hostPort.substringBefore(':')
        }
    }

    fun withAddress(uri: String, address: String): String {
        val scheme = uri.substringBefore("://")
        val rest = uri.substringAfter("://")
        val authorityEnd = rest.indexOfFirst { it == '?' || it == '#' || it == '/' }.let { if (it < 0) rest.length else it }
        val authority = rest.substring(0, authorityEnd)
        val userInfo = authority.substringBeforeLast('@', "")
        val hostPort = authority.substringAfterLast('@')
        val port = if (hostPort.startsWith("[")) hostPort.substringAfter("]", "") else hostPort.substringAfter(':', "").let { if (it.isEmpty()) "" else ":$it" }
        val host = if (address.contains(':')) "[$address]" else address
        val prefix = if (userInfo.isEmpty()) "" else "$userInfo@"
        return "$scheme://$prefix$host$port${rest.substring(authorityEnd)}"
    }

    fun withEchKey(uri: String, key: String): String {
        val encoded = URLEncoder.encode(key, StandardCharsets.UTF_8.name())
        return Regex("([?&])(?i:ech|echcl|echconfiglist)=[^&#]*").replace(uri) { m -> "${m.groupValues[1]}ech=$encoded" }
    }

    fun queryOf(uri: String): Map<String, String> {
        val raw = uri.substringAfter('?', "").substringBefore('#')
        if (raw.isBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        raw.split('&').forEach { part ->
            if (part.isBlank()) return@forEach
            val key = decode(part.substringBefore('=')).trim().lowercase()
            val value = decode(part.substringAfter('=', ""))
            if (key.isNotEmpty() && out[key].isNullOrBlank()) out[key] = value
        }
        return out
    }

    fun displayName(uri: String): String =
        ProfileLink.shorten(ProfileLink.decodeName(uri.substringAfter('#', "")).ifBlank { addressOf(uri).orEmpty() }, 60)

    private fun decode(value: String): String =
        runCatching { URLDecoder.decode(value, StandardCharsets.UTF_8.name()) }.getOrDefault(value)
}

data class AutoRankedEntry(
    val uri: String,
    val delayMs: Long,
    val testedAt: Long,
    val failures: Int = 0,
    val kbps: Long = 0,
)

object AutoRanking {
    const val KEEP = 10
    const val STALE_MS = 24L * 60 * 60 * 1000
    const val MAX_FAILURES = 2

    fun healthy(entries: List<AutoRankedEntry>, now: Long): List<AutoRankedEntry> {
        val kept = entries.filter { now - it.testedAt in 0..STALE_MS && it.failures < MAX_FAILURES }
        val typical = typicalKbps(kept)
        return kept.sortedBy { score(it, typical) }
    }

    fun score(e: AutoRankedEntry, typicalKbps: Long = 0L): Long {
        val kbps = if (e.kbps > 0) e.kbps else typicalKbps
        return e.delayMs + if (kbps > 0) SPEED_SAMPLE_KBIT * 1000 / kbps else UNMEASURED_TRANSFER_MS
    }

    const val SPEED_SAMPLE_KBIT = 2048L
    const val UNMEASURED_TRANSFER_MS = 800L

    fun withSpeed(entries: List<AutoRankedEntry>, speeds: Map<String, Long>): List<AutoRankedEntry> =
        entries.map { e -> speeds[e.uri]?.takeIf { it > 0 }?.let { e.copy(kbps = it) } ?: e }

    fun needsBootstrap(entries: List<AutoRankedEntry>, now: Long): Boolean = healthy(entries, now).isEmpty()

    fun merge(old: List<AutoRankedEntry>, fresh: List<AutoRankedEntry>, now: Long): List<AutoRankedEntry> {
        val freshSorted = fresh.sortedBy(AutoRankedEntry::delayMs)
        val seen = freshSorted.mapTo(HashSet(), AutoRankedEntry::uri)
        val oldSpeed = old.associate { it.uri to if (it.kbps > FAILED_KBPS) it.kbps else 0L }
        val carried = freshSorted.map { if (it.kbps == 0L) it.copy(kbps = oldSpeed[it.uri] ?: 0L) else it }
        val kept = healthy(old, now).filter { it.uri !in seen }
        return (carried + kept).take(KEEP)
    }

    fun markFailure(entries: List<AutoRankedEntry>, uri: String): List<AutoRankedEntry> =
        entries.map { if (it.uri == uri) it.copy(failures = it.failures + 1) else it }

    fun markSuccess(entries: List<AutoRankedEntry>, uri: String, now: Long): List<AutoRankedEntry> =
        entries.map { if (it.uri == uri) it.copy(failures = 0, testedAt = now) else it }

    const val FAILED_KBPS = 1L

    fun speedResults(samples: Map<String, Long?>): Map<String, Long> {
        if (samples.values.none { it != null && it > 0 }) return emptyMap()
        return samples.mapValues { (_, kbps) -> kbps?.takeIf { it > 0 } ?: FAILED_KBPS }
    }

    fun typicalKbps(entries: List<AutoRankedEntry>): Long {
        val measured = entries.map(AutoRankedEntry::kbps).filter { it > FAILED_KBPS }.sorted()
        return if (measured.isEmpty()) 0L else measured[measured.size / 2]
    }

    fun combine(lists: List<List<AutoRankedEntry>>): List<AutoRankedEntry> {
        val latest = LinkedHashMap<String, AutoRankedEntry>()
        lists.flatten().forEach { entry ->
            val known = latest[entry.uri]
            val newer = known == null || entry.testedAt > known.testedAt ||
                entry.testedAt == known.testedAt && entry.failures > known.failures
            if (newer) latest[entry.uri] = entry
        }
        return latest.values.toList()
    }

    fun encode(entries: List<AutoRankedEntry>): String =
        entries.joinToString("\n") { "${it.delayMs}\t${it.testedAt}\t${it.failures}\t${it.kbps}\t${it.uri}" }

    fun decode(text: String?): List<AutoRankedEntry> = text.orEmpty().lineSequence().mapNotNull { line ->
        val v2 = line.split('\t', limit = 5).takeIf { it.size == 5 && it[3].toLongOrNull() != null && it[4].isNotBlank() }
        val parts = v2 ?: line.split('\t', limit = 4)
        if (parts.size < 4 || parts.last().isBlank()) return@mapNotNull null
        AutoRankedEntry(
            uri = parts.last(),
            kbps = if (v2 != null) parts[3].toLong() else 0L,
            delayMs = parts[0].toLongOrNull() ?: return@mapNotNull null,
            testedAt = parts[1].toLongOrNull() ?: return@mapNotNull null,
            failures = parts[2].toIntOrNull() ?: 0,
        )
    }.toList()
}

object DpiDecision {
    data class Result(val dpi: DpiType, val confidence: String, val by: String)

    fun classify(reachable: Int, fragOk: Int, carrierClass: String): Result {
        val r = reachable.coerceAtLeast(0)
        val ratio = if (r > 0) fragOk.toDouble() / r else 0.0
        if (r >= 2) {
            val dpi = if (ratio >= 0.34) DpiType.IP else DpiType.SNI
            val confidence = if (ratio >= 0.6 || ratio <= 0.1) "high" else "medium"
            return Result(dpi, confidence, "probe")
        }
        return Result(carrierHint(carrierClass), "low", "carrier")
    }

    fun carrierHint(carrierClass: String): DpiType = when (carrierClass.lowercase()) {
        "mci" -> DpiType.SNI
        "irancell", "rightel" -> DpiType.IP
        else -> DpiType.UNKNOWN
    }
}