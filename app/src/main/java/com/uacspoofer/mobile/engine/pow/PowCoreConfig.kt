package com.uacspoofer.mobile.engine.pow

import android.content.Context
import com.uacspoofer.mobile.platform.LocalPorts
import com.uacspoofer.mobile.vpn.NetworkFingerprintResolver
import com.uacspoofer.mobile.settings.SniCatalog
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

object PowCoreConfig {
    internal val LOCAL_PORTS = intArrayOf(1819, 1818, 1820, 1821, 1822, 1823)
    val SOCKS_PORT: Int get() = LocalPorts.of(1819)
    val TUN_SOCKS_PORT: Int get() = LocalPorts.of(1818)
    val CHAIN_SOCKS_PORT: Int get() = LocalPorts.of(1820)
    val SIDECAR_SOCKS_PORT: Int get() = LocalPorts.of(1823)
    const val OUTER_AUTO = "auto"
    const val DISCOVERY_CACHE = "cache"
    const val DISCOVERY_FRESH = "fresh"
    internal const val NATIVE_H3_EXPERIMENTAL = "h3-experimental"
    internal const val NATIVE_H3_STUN = "h3-stun"
    internal const val NATIVE_H3_OVER_H2 = "h3-over-h2"
    internal const val NATIVE_XHOPE = "xhope"
    internal const val XHOPE_LABEL = "XHope"
    internal const val NATIVE_WIREGUARD_C6 = "wireguard-c6"
    internal const val WIREGUARD_C6_LABEL = "WireGuard C6"
    internal const val H3_NEW_METHOD_LABEL = "H3 New Method"
    internal const val H3_STUN_LABEL = "MASQUE H3 Scout"
    const val SCAN_TURBO = "turbo"
    const val SCAN_BALANCED = "balanced"
    const val SCAN_THOROUGH = "thorough"

    val OUTER_LADDER = listOf("masque", "gool", "wireguard")
    val SCAN_MODES = listOf(SCAN_TURBO, SCAN_BALANCED, SCAN_THOROUGH)

    fun normalizeScanMode(raw: String?): String {
        val value = raw?.trim()?.lowercase().orEmpty()
        return when (value) {
            "fast", SCAN_TURBO -> SCAN_TURBO
            "deep", SCAN_THOROUGH -> SCAN_THOROUGH
            SCAN_BALANCED -> SCAN_BALANCED
            else -> SCAN_BALANCED
        }
    }

    fun identityPath(context: Context): File = File(context.filesDir, "uac-pow.toml")

    fun wireGuardIdentityPath(context: Context): File = File(context.filesDir, "uac-pow-wireguard.toml")

    fun masqueCachePath(context: Context): File = File(context.filesDir, "uac-pow-masque-cache.json")

    fun lastconnPath(context: Context): File = File(context.filesDir, "uac-pow-lastconn.toml")
    fun h3StunLastconnPath(context: Context): File = File(context.filesDir, "uac-pow-lastconn-h3-stun.toml")
    fun xhopeLastconnPath(context: Context): File = File(context.filesDir, "uac-pow-lastconn-xhope.toml")

    fun goolLastconnPath(context: Context): File = File(context.filesDir, "uac-pow-gool-lastconn.toml")

    fun wireGuardLastconnPath(context: Context): File = File(context.filesDir, "uac-pow-wireguard-lastconn.toml")

    fun pathMemoryFiles(context: Context): List<File> = listOf(
        masqueCachePath(context),
        lastconnPath(context),
        h3StunLastconnPath(context),
        xhopeLastconnPath(context),
        goolLastconnPath(context),
        wireGuardLastconnPath(context),
        cleanH2File(context),
    )

    fun expireStalePathMemory(context: Context, nowMs: Long = System.currentTimeMillis()): Int =
        pathMemoryFiles(context).count { PowQualityPolicy.expireFileIfStale(it, nowMs) }

    fun forgetPathMemory(context: Context): Int =
        pathMemoryFiles(context).count { file -> file.isFile && file.delete() }

    fun cleanH2File(context: Context): File = File(context.filesDir, "uac-pow-clean-h2.json")

    internal fun historyFile(directory: File, network: String): File {
        require(network.length == 20 && network.all { it in '0'..'9' || it in 'a'..'f' })
        return File(directory, "pow-h2-networks/$network.json")
    }

    fun shapingMemory(context: Context, engine: String): File? =
        runCatching { NetworkFingerprintResolver(context).capture().powStorageKey() }.getOrNull()
            ?.let { shapingFile(context.filesDir, engine, it) }

    internal fun shapingFile(directory: File, engine: String, network: String): File {
        require(network.length == 20 && network.all { it in '0'..'9' || it in 'a'..'f' })
        return File(directory, "shaping/$engine-$network.txt")
    }

    fun forgetShaping(context: Context, engine: String): Int =
        File(context.filesDir, "shaping").listFiles().orEmpty()
            .count { it.name.startsWith("$engine-") && it.delete() }

    fun cleanH2Peers(context: Context): List<String> {
        val network = runCatching { NetworkFingerprintResolver(context).capture().powStorageKey() }
            .getOrNull() ?: return emptyList()
        return networkPeers(historyFile(context.filesDir, network))
    }

    internal fun networkPeers(file: File): List<String> {
        val peers = runCatching { JSONObject(file.readText()).optJSONArray("peers") }.getOrNull()
            ?: return emptyList()
        return (0 until peers.length()).map { peers.optString(it) }.filter { it.contains(':') }
    }

    fun chainOuterJson(
        context: Context,
        protocol: String,
        settings: PowEngineSettings,
        discovery: String = DISCOVERY_CACHE,
        scanMode: String = PowCoreConfig.SCAN_BALANCED,
        mci: Boolean = false,
    ): String = JSONObject().apply {
        put("config_path", identityPath(context).absolutePath)
        val automatic = protocol == "masque" && settings.linkRecipe == RECIPE_AUTO
        if (protocol == "wireguard" || automatic) {
            put("wireguard_config_path", wireGuardIdentityPath(context).absolutePath)
        }
        put("protocol", protocol)
        put("listen", "127.0.0.1:$CHAIN_SOCKS_PORT")
        put("scan_mode", scanMode)
        val plan = outerPlan(settings, mci)
        put("ip_scan", ipScanFor(settings, plan, protocol))
        put("ip_scan_strict", ipScanStrict(settings, protocol))
        put("endpoint_cache_path", masqueCachePath(context).absolutePath)
        put(
            "endpoint_discovery",
            if (settings.linkRecipe == RECIPE_MASQUE_H2_SAVED) "clean" else discovery,
        )
        put("masque_transport", when {
            protocol != "masque" -> "h3"
            settings.linkRecipe == RECIPE_MASQUE_H3_EXPERIMENTAL -> NATIVE_H3_EXPERIMENTAL
            else -> plan.masqueTransport
        })
        if (automatic) put("pow_masque_auto", true)
        if (protocol == "masque" && plan.masqueTransport in setOf("h2", NATIVE_XHOPE)) {
            val sni = settings.validated().masqueH2Sni
            put("pow_h2_sni", sni)
            if (sni == PowEngineSettings.MASQUE_SNI_AUTO) {
                put("pow_h2_candidates", JSONArray(SniCatalog.all))
            }
        }
        put("obfuscation_profile", obfuscationFor(settings, protocol, plan))
        put("retry_obfuscation_profiles", true)
        put("tls_curve_preset", "chrome")
        put("wireguard_data_check", true)
        put("log_level", "info")
        put("perf_profile", "high")
        put("h2_fragmentation", h2FragmentEffective(context, settings, protocol, plan))
        if (settings.adaptiveShaping && protocol == "masque") {
            put("adaptive_shaping", true)
            shapingMemory(context, "pow")?.let { put("shaping_memory_path", it.absolutePath) }
        }
        PowOpener.active(settings)?.let { put("opener_recipe", it) }
        put("quic_tuned", settings.quicTuned)
        put("h2_large_windows", settings.h2LargeWindows)
        put("h2_socket_tuning", settings.h2SocketTuning)
        put("h2_speed_pick", settings.h2SpeedPick)
        put("h2_fingerprint", settings.validated().h2Fingerprint)
        put("api_camo", settings.keyFetch)
        put("gateway", false)
    }.toString()

    fun ipScanFor(settings: PowEngineSettings, plan: PowOuterPlan, protocol: String): String =
        when {
            protocol == "masque" && plan.masqueTransport == NATIVE_H3_STUN -> "v4"
            ipScanStrict(settings, protocol) -> settings.validated().masqueIpVersion
            else -> plan.ipFor(protocol)
        }

    fun ipScanStrict(settings: PowEngineSettings, protocol: String): Boolean =
        protocol == "masque" && (settings.linkRecipe == RECIPE_MASQUE_H3_STUN ||
            settings.validated().masqueIpVersion != PowEngineSettings.MASQUE_IP_AUTO)

    fun h2FragmentEffective(context: Context, settings: PowEngineSettings, protocol: String, plan: PowOuterPlan): Boolean {
        val h2 = protocol == "masque" && plan.masqueTransport == "h2"
        val adaptive = PowAdaptiveObfuscation.adaptiveOn(context)
        val effective = h2 && when (settings.h2FragmentMode) {
            PowEngineSettings.H2_FRAG_ON -> true
            PowEngineSettings.H2_FRAG_OFF -> false
            else -> plan.fragment || adaptive
        }
        if (protocol == "masque") PowLiveExit.updatePath { it.copy(h2Fragment = effective) }
        if (protocol == "masque") {
            com.uacspoofer.mobile.logging.AppLogRepository.info(
                com.uacspoofer.mobile.logging.LogSource.POW,
                "H2 fragment: mode=${settings.h2FragmentMode} effective=$effective" +
                    " (recipe=${plan.fragment} adaptive=$adaptive transport=${plan.masqueTransport})",
            )
        }
        return effective
    }

    fun obfuscationFor(settings: PowEngineSettings, protocol: String, plan: PowOuterPlan): String {
        val h2 = protocol == "masque" && plan.masqueTransport == "h2"
        val override = settings.h2Obfuscation.trim().lowercase()
        return if (h2 && override in PowEngineSettings.H2_OBFS_CHOICES && override != PowEngineSettings.H2_OBFS_UNCHANGED) {
            override
        } else {
            settings.obfuscationProfile
        }
    }

    fun outerLabel(protocol: String): String = when (protocol) {
        "masque" -> "MASQUE"
        "wireguard" -> WIREGUARD_C6_LABEL
        "gool" -> "WoW"
        else -> protocol.uppercase()
    }

    internal fun routeLabel(protocol: String, transport: String): String = when {
        protocol != "masque" -> outerLabel(protocol)
        transport == NATIVE_XHOPE -> XHOPE_LABEL
        transport == NATIVE_WIREGUARD_C6 -> WIREGUARD_C6_LABEL
        else -> outerLabel(protocol)
    }

    fun outerBudgetMs(protocol: String, retune: Boolean = false, scanMode: String = SCAN_BALANCED): Long {
        if (retune) {
            return when (protocol) {
                "masque" -> 14_000L
                "wireguard" -> 11_000L
                else -> 16_000L
            }
        }
        val scan = normalizeScanMode(scanMode)
        val (masque, wireguard, gool) = when (scan) {
            SCAN_TURBO -> Triple(90_000L, 24_000L, 34_000L)
            SCAN_THOROUGH -> Triple(180_000L, 55_000L, 70_000L)
            else -> Triple(120_000L, 36_000L, 48_000L)
        }
        return when (protocol) {
            "masque" -> masque
            "wireguard" -> wireguard
            else -> gool
        }
    }

    fun candidates(settings: PowEngineSettings, mci: Boolean = false): List<String> {
        val mode = settings.outerTransport
        val ladder = if (mci) MCI_LADDER else OUTER_LADDER
        return when {
            mode.isEmpty() || mode == OUTER_AUTO -> ladder
            ladder.contains(mode) || OUTER_LADDER.contains(mode) -> listOf(mode)
            else -> ladder
        }
    }

    private val MCI_LADDER = listOf("wireguard", "gool", "masque")

    const val FIREWALL_AUTO = "auto"
    const val FIREWALL_IRANCELL = "irancell"
    const val FIREWALL_MCI = "mci"
    val FIREWALLS = setOf(FIREWALL_AUTO, FIREWALL_IRANCELL, FIREWALL_MCI)

    const val RECIPE_AUTO = "auto"
    const val RECIPE_WARP_V6 = "warp-v6"
    const val RECIPE_WARP_ANY = "warp-any"
    const val RECIPE_WOW_V6 = "wow-v6"
    const val RECIPE_WOW_ANY = "wow-any"
    const val RECIPE_MASQUE_H2 = "masque-h2"
    const val RECIPE_MASQUE_H3 = "masque-h3"
    const val RECIPE_MASQUE_H3_STUN = "masque-h3-stun"
    const val RECIPE_XHOPE = NATIVE_XHOPE
    const val RECIPE_MASQUE_H3_EXPERIMENTAL = "masque-h3-experimental"
    const val RECIPE_MASQUE_H3_OVER_H2 = "masque-h3-over-h2"
    const val RECIPE_MASQUE_H2_SPLIT = "masque-h2-split"
    const val RECIPE_MASQUE_H2_SAVED = "masque-h2-saved"
    val RECIPES = setOf(
        RECIPE_AUTO,
        RECIPE_WARP_V6,
        RECIPE_WARP_ANY,
        RECIPE_WOW_V6,
        RECIPE_WOW_ANY,
        RECIPE_MASQUE_H2,
        RECIPE_MASQUE_H3,
        RECIPE_MASQUE_H3_STUN,
        RECIPE_XHOPE,
        RECIPE_MASQUE_H3_EXPERIMENTAL,
        RECIPE_MASQUE_H3_OVER_H2,
        RECIPE_MASQUE_H2_SPLIT,
        RECIPE_MASQUE_H2_SAVED,
    )

    fun reachableRecipe(recipe: String): String = when (recipe) {
        RECIPE_WOW_V6, RECIPE_WOW_ANY, RECIPE_MASQUE_H3_OVER_H2 -> RECIPE_AUTO
        RECIPE_MASQUE_H3 -> RECIPE_MASQUE_H3_STUN
        else -> recipe
    }

    const val KEY_AUTO = "auto"
    const val KEY_ECH = "ech"
    const val KEY_FRAGMENT = "fragment"
    const val KEY_EXTERNAL = "external"
    const val KEY_OOB = "oob"
    val KEY_FETCHES = setOf(KEY_AUTO, KEY_OOB, KEY_ECH, KEY_FRAGMENT, KEY_EXTERNAL)

    fun keyProtocols(recipe: String): List<String> = when (recipe) {
        RECIPE_WOW_V6, RECIPE_WOW_ANY -> listOf("wireguard", "gool")
        RECIPE_MASQUE_H2, RECIPE_MASQUE_H3, RECIPE_MASQUE_H3_STUN, RECIPE_MASQUE_H3_EXPERIMENTAL,
        RECIPE_MASQUE_H2_SPLIT, RECIPE_MASQUE_H2_SAVED, RECIPE_MASQUE_H3_OVER_H2, RECIPE_XHOPE -> listOf("masque")
        RECIPE_WARP_V6, RECIPE_WARP_ANY -> listOf("wireguard")
        else -> listOf("wireguard", "gool", "masque")
    }

    fun usesWireGuardKey(recipe: String): Boolean = keyProtocols(recipe) == listOf("wireguard")

    fun keyRequestJson(context: Context, settings: PowEngineSettings, protocol: String): String {
        val json = JSONObject(
            chainOuterJson(
                context,
                protocol,
                settings,
                mci = usesMciFirewall(context, settings),
            ),
        )
        json.put("protocol", protocol)
        json.put("api_camo", settings.validated().keyFetch)
        return json.toString()
    }

    fun certRenewJson(context: Context, settings: PowEngineSettings): String {
        val json = JSONObject(keyRequestJson(context, settings, "masque"))
        if (settings.linkRecipe == RECIPE_XHOPE) json.remove("masque_transport")
        json.put("renew_masque", true)
        return json.toString()
    }

    fun usesMciFirewall(context: Context, settings: PowEngineSettings): Boolean = when (settings.firewallProfile) {
        FIREWALL_MCI -> true
        FIREWALL_IRANCELL -> false
        else -> PowCarrier.carrierClass(context) != "irancell"
    }

    fun outerPlan(settings: PowEngineSettings, mci: Boolean): PowOuterPlan {
        val recipe = settings.validated().linkRecipe
        return when (recipe) {
            RECIPE_WARP_V6 -> PowOuterPlan(listOf("wireguard"), "v6", "h3", false, true, "WARP IPv6")
            RECIPE_WARP_ANY -> PowOuterPlan(listOf("wireguard"), "both", "h3", false, true, "WARP any IP")
            RECIPE_WOW_V6 -> PowOuterPlan(listOf("gool"), "v6", "h3", false, true, "WARP-in-WARP IPv6")
            RECIPE_WOW_ANY -> PowOuterPlan(listOf("gool"), "both", "h3", false, true, "WARP-in-WARP any IP")
            RECIPE_MASQUE_H2 -> PowOuterPlan(listOf("masque"), "both", "h2", false, true, "MASQUE HTTP/2")
            RECIPE_MASQUE_H3 -> PowOuterPlan(listOf("masque"), "v4", "h3", false, true, "MASQUE HTTP/3")
            RECIPE_MASQUE_H3_STUN ->
                PowOuterPlan(listOf("masque"), "v4", NATIVE_H3_STUN, false, true, H3_STUN_LABEL)
            RECIPE_XHOPE -> PowOuterPlan(listOf("masque"), "both", NATIVE_XHOPE, false, true, XHOPE_LABEL)
            RECIPE_MASQUE_H3_EXPERIMENTAL ->
                PowOuterPlan(listOf("masque"), "v4", "h3", false, true, "MASQUE HTTP/3 experimental")
            RECIPE_MASQUE_H3_OVER_H2 ->
                PowOuterPlan(listOf("masque"), "v4", NATIVE_H3_OVER_H2, false, true, H3_NEW_METHOD_LABEL)
            RECIPE_MASQUE_H2_SPLIT -> PowOuterPlan(listOf("masque"), "v4", "h2", true, true, "MASQUE HTTP/2 split hello")
            RECIPE_MASQUE_H2_SAVED -> PowOuterPlan(listOf("masque"), "both", "h2", false, true, "MASQUE HTTP/2 saved IPs")
            RECIPE_AUTO -> PowOuterPlan(listOf("masque"), "both", "h2", false, true, "Automatic")
            else -> if (mci) {
                PowOuterPlan(
                    listOf("masque"),
                    "both",
                    "h2",
                    false,
                    true,
                    "MASQUE HTTP/2",
                )
            } else {
                PowOuterPlan(OUTER_LADDER, "v4", "h3", false, false, "Irancell ladder")
            }
        }
    }
}

class PowOuterPlan(
    val protocols: List<String>,
    val ipMode: String,
    val masqueTransport: String,
    val fragment: Boolean,
    val fixedOrder: Boolean,
    val summary: String,
) {
    fun ipFor(protocol: String): String = when (ipMode) {
        "v6-warp" -> if (protocol == "wireguard" || protocol == "gool") "v6" else "v4"
        "v6", "v4", "both" -> ipMode
        else -> "v4"
    }
}
