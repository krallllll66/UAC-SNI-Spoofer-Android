// SCD-COR Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import android.content.Context
import com.uacspoofer.mobile.engine.pow.PowCoreConfig
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.vpn.NetworkFingerprint
import com.uacspoofer.mobile.vpn.NetworkFingerprintResolver
import org.json.JSONObject

internal object DirectH2Profiles {
    private const val MAX_AGE_MS = 24 * 60 * 60 * 1_000L
    private const val SAVED_PEER = "Saved clean HTTP/2 address "
    private const val SCOUT_PROFILE = "direct-scout"
    private val h2Keys = listOf(
        "h2_fragmentation", "h2_fingerprint", "tls_curve_preset",
        "h2_large_windows", "h2_socket_tuning", "perf_profile",
    )

    data class Profile(
        val source: String,
        val peer: String,
        val settings: JSONObject,
        val networkKey: String,
        val verifiedAt: Long,
        val transport: DirectTransport = DirectTransport.H2_V4,
    ) {
        fun applyTo(config: JSONObject) {
            config.put("forced_peer", peer)
            config.put("masque_transport", transport.native)
            h2Keys.forEach { key -> settings.opt(key)?.let { config.put(key, it) } }
            if (transport == DirectTransport.XHOPE) settings.optString("direct_verified_sni").takeIf { it.isNotBlank() }
                ?.let { config.put("direct_h2_sni", it) }
        }
    }

    fun rememberPow(context: Context, original: NetworkFingerprint, config: String, log: String) {
        runCatching {
            val current = NetworkFingerprintResolver(context).capture()
            if (!original.isSameUnderlyingNetwork(current) || original.powStorageKey() != current.powStorageKey()) return
            val options = JSONObject(config)
            if (options.optString("masque_transport") != "h2") return
            val logged = log.lineSequence().lastOrNull { it.startsWith(SAVED_PEER) }
                ?.removePrefix(SAVED_PEER)?.trim() ?: return
            val peer = ipv4H2Peer(logged) ?: return
            save(context, current, "pow", peer, options)
            AppLogRepository.debug(LogSource.POW, "Verified HTTP/2 profile recorded for Direct: peer=$peer")
        }
    }

    @Synchronized
    fun save(context: Context, network: NetworkFingerprint, source: String, peer: String, options: JSONObject) {
        if (network.networkHandle < 0) return
        val transport = if (source != "direct") DirectTransport.H2_V4 else when (options.optString("masque_transport")) {
            PowCoreConfig.NATIVE_H3_STUN -> DirectTransport.H3_SCOUT
            PowCoreConfig.NATIVE_XHOPE -> DirectTransport.XHOPE
            else -> if (peer.startsWith("[")) DirectTransport.H2_V6 else DirectTransport.H2_V4
        }
        val normalized = savedPeer(transport, peer) ?: return
        val scope = network.powStorageKey() ?: return
        val entry = JSONObject()
            .put("network", scope)
            .put("at", System.currentTimeMillis())
            .put("peer", normalized)
            .put("transport", transport.id)
            .put("settings", JSONObject().apply {
                h2Keys.forEach { key -> options.opt(key)?.let { put(key, it) } }
                if (source == "direct") {
                    put("direct_android_identity", options.optBoolean("direct_android_identity"))
                    options.opt("direct_verified_sni")?.let { put("direct_verified_sni", it) }
                }
                if (source == "pow") options.opt("pow_h2_sni")?.let { put("pow_h2_sni", it) }
            })
        val preferences = prefs(context)
        val profileSource = if (transport != DirectTransport.H2_V4) SCOUT_PROFILE else source
        val key = "$profileSource/$scope"
        val edit = preferences.edit()
        if (!preferences.contains(key)) {
            val direct = preferences.all.filterKeys { it.startsWith("$profileSource/") }
            if (direct.size >= 16) {
                direct.minByOrNull { runCatching { JSONObject(it.value.toString()).getLong("at") }.getOrDefault(0L) }
                    ?.let { edit.remove(it.key) }
            }
        }
        edit.putString(key, entry.toString()).apply()
    }

    fun find(
        context: Context,
        network: NetworkFingerprint?,
        excludedIp: String?,
        pow: Boolean = false,
        allTransports: Boolean = false,
    ): Profile? {
        if (network == null || network.networkHandle < 0) return null
        val preferences = prefs(context)
        val scope = network.powStorageKey() ?: return null
        val keys = when {
            pow -> listOf("pow/$scope")
            allTransports -> listOf("direct/$scope", "$SCOUT_PROFILE/$scope", "direct")
            else -> listOf("direct/$scope", "direct")
        }
        return keys.mapNotNull { key ->
            val source = key.substringBefore('/').let { if (it == SCOUT_PROFILE) "direct" else it }
            val entry = runCatching { JSONObject(preferences.getString(key, null) ?: "") }
                .getOrNull() ?: return@mapNotNull null
            val verifiedAt = entry.optLong("at")
            val networkKey = entry.optString("network")
            val age = System.currentTimeMillis() - verifiedAt
            if (age !in 0..MAX_AGE_MS || networkKey != scope) return@mapNotNull null
            val transport = DirectTransport.fromId(entry.optString("transport")) ?: DirectTransport.H2_V4
            if (transport != DirectTransport.H2_V4 && !allTransports) return@mapNotNull null
            val peer = savedPeer(transport, entry.optString("peer"))
                ?.takeIf { network.hasIpv6 || !it.startsWith("[") } ?: return@mapNotNull null
            if (peer.substringBeforeLast(':').trim('[', ']') == excludedIp) return@mapNotNull null
            val settings = entry.optJSONObject("settings") ?: return@mapNotNull null
            Profile(source, peer, settings, networkKey, verifiedAt, transport)
        }.maxByOrNull { it.verifiedAt }
    }

    @Synchronized
    fun forgetDirect(context: Context, networkKey: String) {
        val p = prefs(context)
        val saved = runCatching { JSONObject(p.getString("direct", "") ?: "") }.getOrNull()
        val edit = p.edit().remove("direct/$networkKey").remove("$SCOUT_PROFILE/$networkKey")
        val current = runCatching { NetworkFingerprintResolver(context).capture() }.getOrNull()
        if (current?.exactStorageKey() == networkKey) {
            current.powStorageKey()?.let { edit.remove("direct/$it").remove("$SCOUT_PROFILE/$it") }
        }
        if (saved?.optString("network") == networkKey) edit.remove("direct")
        edit.apply()
        val retry = context.getSharedPreferences("direct_h2_startup", Context.MODE_PRIVATE)
        if (retry.getString("network", null) == networkKey) retry.edit().clear().apply()
    }

    private fun prefs(context: Context) = context.getSharedPreferences("direct_verified_h2_profiles", Context.MODE_PRIVATE)
}

internal fun ipv4H2Peer(value: String): String? {
    val ip = value.substringBefore(':')
    val octets = ip.split('.')
    if (octets.size != 4 || octets.any { part ->
            part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' } || part.toInt() > 255
        }
    ) return null
    val port = value.substringAfter(':', "443")
    if (port != "443" && port != "1701") return null
    return "${octets.joinToString(".") { it.toInt().toString() }}:443"
}

internal fun savedPeer(transport: DirectTransport, value: String): String? = when (transport) {
    DirectTransport.H2_V4 -> ipv4H2Peer(value)
    DirectTransport.H2_V6 -> ipv6Peer(value)?.takeIf { it.endsWith("]:443") }
    DirectTransport.H3_SCOUT, DirectTransport.XHOPE -> ipv4ScoutPeer(value) ?: ipv6Peer(value)
    DirectTransport.WIREGUARD_C6 -> null
}

private val GATEWAY_PORTS = setOf(443, 500, 1701, 4500, 4443, 8443, 8095)

private fun ipv6Peer(value: String): String? {
    val match = Regex("\\[([0-9a-fA-F:]{2,39})]:(\\d{1,5})").matchEntire(value) ?: return null
    val (host, port) = match.destructured
    if (port.toInt() !in GATEWAY_PORTS) return null
    val address = runCatching { java.net.InetAddress.getByName(host) }.getOrNull()
    return value.takeIf { address is java.net.Inet6Address }
}

internal fun ipv4ScoutPeer(value: String): String? {
    val port = value.substringAfter(':', "").toIntOrNull() ?: return null
    if (port !in GATEWAY_PORTS) return null
    val ip = ipv4H2Peer(value.substringBefore(':'))?.substringBefore(':') ?: return null
    return "$ip:$port"
}
