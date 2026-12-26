// URnetwork engine for SCD-COR. Figures are URnetwork's own (/subscription/balance); ported from MLM VPN (GPL-3.0).
package com.uacspoofer.mobile.engine.urnetwork

import org.json.JSONArray
import org.json.JSONObject

/** The account's data as the server says it: never an amount of our own. */
data class UrnetworkUsage(
    val total: Long,
    val remaining: Long,
    val pending: Long,
    val used: Long,
    val pro: Boolean,
    val resetAt: Long?,
    val fetchedAt: Long,
) {
    val fraction: Float get() = if (total <= 0L) 0f else (used.toFloat() / total.toFloat()).coerceIn(0f, 1f)

    /** When new data comes: the free plan's next 00:00 UTC grant, or the end of Pro's month. */
    fun refreshAt(now: Long = System.currentTimeMillis()): Long? = if (pro) resetAt else nextFreeRefresh(now)

    companion object {
        private const val DAY = 86_400_000L

        fun nextFreeRefresh(now: Long): Long = Math.floorDiv(now, DAY) * DAY + DAY

        fun parse(json: JSONObject, fetchedAt: Long): UrnetworkUsage {
            val start = json.optLong("start_balance_byte_count")
            val available = json.optLong("balance_byte_count")
            val pending = json.optLong("open_transfer_byte_count")
            val pro = json.opt("current_subscription").let { it != null && it != JSONObject.NULL }
            val raw = json.opt("active_transfer_balances")
            val list = when (raw) {
                is JSONArray -> raw
                is JSONObject -> raw.optJSONArray("values") ?: raw.optJSONArray("list")
                else -> null
            }
            val now = System.currentTimeMillis()
            data class B(val end: Long?, val paid: Boolean)
            val balances = (0 until (list?.length() ?: 0)).mapNotNull { i ->
                list?.optJSONObject(i)?.let { b -> B(time(b.optString("end_time")), b.optBoolean("paid")) }
            }
            val live = balances.filter { (it.end ?: Long.MAX_VALUE) > now }
            val pick = (live.filter { !it.paid }.ifEmpty { live }).filter { it.end != null }.minByOrNull { it.end!! }
            return UrnetworkUsage(start, available, pending, (start - available - pending).coerceAtLeast(0L), pro, pick?.end, fetchedAt)
        }

        private val TIME = Regex("""^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?""")

        fun time(text: String?): Long? {
            val m = TIME.find(text?.trim().orEmpty()) ?: return null
            val g = m.groupValues
            return runCatching {
                val base = java.time.LocalDateTime.of(g[1].toInt(), g[2].toInt(), g[3].toInt(), g[4].toInt(), g[5].toInt(), g[6].toInt())
                val zone = g[8].let { z ->
                    if (z.isEmpty() || z == "Z" || z == "UTC") java.time.ZoneOffset.UTC
                    else java.time.ZoneOffset.of(if (z.contains(':')) z else z.substring(0, 3) + ":" + z.substring(3))
                }
                base.toInstant(zone).toEpochMilli()
            }.getOrNull()
        }
    }
}
