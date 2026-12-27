package com.uacspoofer.mobile.ai

import android.content.Context
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.mci.MciEdge
import com.uacspoofer.mobile.profiles.ProfileStore
import com.uacspoofer.mobile.profiles.ProxyProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

class AiRouteController(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val profileStore = ProfileStore(appContext)

    var enabled: Boolean
        get() = prefs.getBoolean(KEY_ENABLED, true)
        set(value) {
            prefs.edit().putBoolean(KEY_ENABLED, value).apply()
            if (value) forgetVerdicts()
        }

    fun planFor(activeProfile: ProxyProfile, edge: MciEdge): AiRoutePlan? {
        if (!enabled) return null
        val candidates = candidates(activeProfile)
        if (candidates.isEmpty()) return null
        val chosen = candidates.firstOrNull { verdictOf(it.id) == VERDICT_GOOD }
            ?: candidates.firstOrNull { verdictOf(it.id) == VERDICT_UNTRIED }
            ?: return null
        return AiRoutePlan(chosen, edge).takeIf(AiRoutePlan::isUsable)
    }

    private fun candidates(activeProfile: ProxyProfile): List<ProxyProfile> =
        runCatching {
            profileStore.snapshot().allProfiles
                .filter { it.id != activeProfile.id && it.id.isNotBlank() }
                .filter { verdictOf(it.id) != VERDICT_BAD }
                .take(MAX_CANDIDATES)
        }.getOrDefault(emptyList())

    suspend fun verifyAfterConnect(plan: AiRoutePlan?, socksHost: String, socksPort: Int) {
        if (plan == null) {
            AppLogRepository.info(LogSource.ADAPTIVE, "AI exit not applied; AI domains use the main tunnel")
            return
        }
        val reachable = withContext(Dispatchers.IO) {
            withTimeoutOrNull(PROBE_BUDGET_MS) { probeThroughSocks(socksHost, socksPort) }
        }
        when (reachable) {
            true -> {
                recordVerdict(plan.profile.id, VERDICT_GOOD)
                AppLogRepository.success(
                    LogSource.ADAPTIVE,
                    "AI exit confirmed via ${plan.profile.name}; AI domains now use it",
                )
            }
            else -> {
                recordVerdict(plan.profile.id, VERDICT_BAD)
                AppLogRepository.warning(
                    LogSource.ADAPTIVE,
                    "AI exit ${plan.profile.name} refused; the next connect tries another profile",
                )
            }
        }
    }

    private fun probeThroughSocks(socksHost: String, socksPort: Int): Boolean {
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress.createUnresolved(socksHost, socksPort))
        return AiRouteDomains.REACHABILITY_PROBES.any { url ->
            runCatching { statusThrough(url, proxy) in 200..399 }.getOrDefault(false)
        }
    }

    private fun statusThrough(url: String, proxy: Proxy): Int {
        val connection = URL(url).openConnection(proxy) as HttpURLConnection
        return try {
            connection.connectTimeout = PROBE_CONNECT_TIMEOUT_MS
            connection.readTimeout = PROBE_READ_TIMEOUT_MS
            connection.instanceFollowRedirects = false
            connection.requestMethod = "GET"
            connection.responseCode
        } finally {
            runCatching { connection.disconnect() }
        }
    }

    private fun verdictOf(profileId: String): Int = prefs.getInt(KEY_VERDICT_PREFIX + profileId, VERDICT_UNTRIED)

    private fun recordVerdict(profileId: String, verdict: Int) {
        prefs.edit().putInt(KEY_VERDICT_PREFIX + profileId, verdict).apply()
    }

    private fun forgetVerdicts() {
        val editor = prefs.edit()
        prefs.all.keys.filter { it.startsWith(KEY_VERDICT_PREFIX) }.forEach(editor::remove)
        editor.apply()
    }

    private companion object {
        const val PREFS_NAME = "uac_ai_clean_hop"
        const val KEY_ENABLED = "enabled"
        const val KEY_VERDICT_PREFIX = "verdict:"
        const val VERDICT_UNTRIED = 0
        const val VERDICT_GOOD = 1
        const val VERDICT_BAD = 2
        const val MAX_CANDIDATES = 12
        const val PROBE_BUDGET_MS = 15_000L
        const val PROBE_CONNECT_TIMEOUT_MS = 5_000
        const val PROBE_READ_TIMEOUT_MS = 6_000
    }
}
