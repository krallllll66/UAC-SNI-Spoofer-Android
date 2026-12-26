package com.uacspoofer.mobile.engine.pow

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities

internal object PowNetworkScoreboard {
    private const val KEY_PREFIX_OUTER = "pow_net_outer_"
    private const val KEY_PREFIX_STRATEGY = "pow_net_strat_"
    private const val KEY_PREFIX_STRAT_SHAPE = "pow_net_strat_shape_"
    private const val KEY_PREFIX_RTT = "pow_net_rtt_"
    private const val KEY_PREFIX_REGION = "pow_verified_region_"
    private const val LEGACY_REGION_PREFIX = "pow_net_region_"
    private const val REGION_TTL_MS = 24 * 60 * 60 * 1_000L
    private const val KEY_PREFIX_STRAT_RTT = "pow_net_srtt_"

    fun networkKey(context: Context): String {
        return runCatching {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return "wifi:unknown"
            val net = cm.activeNetwork ?: return "other:unknown"
            val caps = cm.getNetworkCapabilities(net)
            val transport = when {
                caps == null -> "other"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cell"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "eth"
                else -> "other"
            }
            val id = when (transport) {
                "wifi" -> runCatching {
                    val wifi = context.applicationContext.getSystemService(android.net.wifi.WifiManager::class.java)
                    wifi?.connectionInfo?.ssid?.trim('"')?.takeIf { it.isNotBlank() && it != "<unknown ssid>" } ?: "unknown"
                }.getOrDefault("unknown")
                "cell" -> runCatching {
                    val tm = context.getSystemService(android.telephony.TelephonyManager::class.java)
                    tm?.networkOperatorName?.takeIf { it.isNotBlank() } ?: tm?.simOperatorName?.takeIf { it.isNotBlank() } ?: "unknown"
                }.getOrDefault("unknown")
                else -> "unknown"
            }
            val safe = id.lowercase().replace(Regex("[^a-z0-9_\\-]"), "_").take(32).ifBlank { "unknown" }
            "$transport:$safe"
        }.getOrDefault("other:unknown")
    }

    fun networkKind(context: Context): String {
        return runCatching {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return "other:unknown"
            val net = cm.activeNetwork ?: return "other:unknown"
            val caps = cm.getNetworkCapabilities(net)
            when {
                caps == null -> "other:unknown"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi:unknown"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cell:unknown"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "eth:unknown"
                else -> "other:unknown"
            }
        }.getOrDefault("other:unknown")
    }

    fun matchesCurrent(rowKey: String, currentKey: String): Boolean {
        val rowKind = rowKey.substringBefore(':')
        val currentKind = currentKey.substringBefore(':')
        return rowKind.isNotBlank() && rowKind == currentKind
    }

    fun saveOuter(prefs: android.content.SharedPreferences, netKey: String, protocol: String) {
        val clean = protocol.trim().lowercase().takeIf { it in PowCoreConfig.OUTER_LADDER } ?: return
        prefs.edit().putString(KEY_PREFIX_OUTER + netKey, clean).apply()
    }

    fun loadOuter(prefs: android.content.SharedPreferences, netKey: String): String? =
        prefs.getString(KEY_PREFIX_OUTER + netKey, null)?.takeIf { it in PowCoreConfig.OUTER_LADDER }

    fun saveStrategy(prefs: android.content.SharedPreferences, netKey: String, index: Int, shape: String, rttMs: Long = 0L) {
        prefs.edit()
            .putInt(KEY_PREFIX_STRATEGY + netKey, index)
            .putString(KEY_PREFIX_STRAT_SHAPE + netKey, shape)
            .apply()
        if (rttMs > 0) prefs.edit().putLong(KEY_PREFIX_RTT + netKey, rttMs).apply()
    }

    fun loadStrategy(prefs: android.content.SharedPreferences, netKey: String, shape: String, ladderSize: Int): Int? {
        if (prefs.getString(KEY_PREFIX_STRAT_SHAPE + netKey, null) != shape) return null
        if (!prefs.contains(KEY_PREFIX_STRATEGY + netKey)) return null
        return prefs.getInt(KEY_PREFIX_STRATEGY + netKey, 0).coerceIn(0, (ladderSize - 1).coerceAtLeast(0))
    }

    fun saveStrategyRtt(prefs: android.content.SharedPreferences, netKey: String, strategy: String, rttMs: Long) {
        if (rttMs <= 0L || strategy.isBlank()) return
        prefs.edit().putLong(KEY_PREFIX_STRAT_RTT + strategy + "_" + netKey, rttMs).apply()
    }

    fun loadStrategyRtts(
        prefs: android.content.SharedPreferences,
        netKey: String,
        strategies: List<String>,
    ): Map<String, Long> = strategies.mapNotNull { name ->
        val rtt = runCatching { prefs.getLong(KEY_PREFIX_STRAT_RTT + name + "_" + netKey, 0L) }.getOrDefault(0L)
        if (rtt > 0L) name to rtt else null
    }.toMap()

    fun saveRegion(prefs: android.content.SharedPreferences, netKey: String, region: String, nowMs: Long) {
        val clean = PowRegions.egressRegion(region) ?: return
        prefs.edit().putString(KEY_PREFIX_REGION + netKey, "$nowMs:$clean").apply()
    }

    fun loadRegion(prefs: android.content.SharedPreferences, netKey: String, nowMs: Long): String? =
        recentRegion(prefs.getString(KEY_PREFIX_REGION + netKey, null), nowMs)

    internal fun recentRegion(record: String?, nowMs: Long): String? {
        val timestamp = record?.substringBefore(':')?.toLongOrNull() ?: return null
        if (timestamp <= 0L || timestamp > nowMs || nowMs - timestamp >= REGION_TTL_MS) return null
        return PowRegions.egressRegion(record.substringAfter(':', ""))
    }

    fun loadRttMs(prefs: android.content.SharedPreferences, netKey: String): Long? =
        runCatching { prefs.getLong(KEY_PREFIX_RTT + netKey, 0L) }.getOrNull()?.takeIf { it > 0L }

    fun prefNetworkKey(prefKey: String): String? = when {
        prefKey.startsWith(KEY_PREFIX_STRAT_SHAPE) -> prefKey.removePrefix(KEY_PREFIX_STRAT_SHAPE)
        prefKey.startsWith(KEY_PREFIX_OUTER) -> prefKey.removePrefix(KEY_PREFIX_OUTER)
        prefKey.startsWith(KEY_PREFIX_STRATEGY) -> prefKey.removePrefix(KEY_PREFIX_STRATEGY)
        prefKey.startsWith(KEY_PREFIX_RTT) -> prefKey.removePrefix(KEY_PREFIX_RTT)
        else -> null
    }

    fun rows(prefs: android.content.SharedPreferences): List<PowScoreboardRow> {
        val keys = runCatching { prefs.all.keys }.getOrDefault(emptySet())
            .mapNotNull(::prefNetworkKey)
            .distinct()
            .sorted()
        return keys.map { netKey ->
            PowScoreboardRow(
                networkKey = netKey,
                outer = loadOuter(prefs, netKey),
                strategyIndex = runCatching {
                    if (prefs.contains(KEY_PREFIX_STRATEGY + netKey)) {
                        prefs.getInt(KEY_PREFIX_STRATEGY + netKey, 0)
                    } else {
                        null
                    }
                }.getOrNull(),
                rttMs = loadRttMs(prefs, netKey),
            )
        }
    }

    fun clearAll(prefs: android.content.SharedPreferences): Int {
        val keys = prefs.all.keys.filter { key ->
            key.startsWith(KEY_PREFIX_OUTER) ||
                key.startsWith(KEY_PREFIX_STRATEGY) ||
                key.startsWith(KEY_PREFIX_STRAT_SHAPE) ||
                key.startsWith(KEY_PREFIX_RTT) ||
                key.startsWith(KEY_PREFIX_REGION) ||
                key.startsWith(LEGACY_REGION_PREFIX) ||
                key.startsWith(KEY_PREFIX_STRAT_RTT)
        }
        if (keys.isEmpty()) return 0
        prefs.edit().also { editor -> keys.forEach(editor::remove) }.apply()
        return keys.size
    }
}

internal data class PowScoreboardRow(
    val networkKey: String,
    val outer: String?,
    val strategyIndex: Int?,
    val rttMs: Long?,
)
