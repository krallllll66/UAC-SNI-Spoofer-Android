package com.uacspoofer.mobile.engine.pow

import org.json.JSONArray
import org.json.JSONObject

internal data class PowPsiphonStrategy(
    val name: String,
    val label: String,
    val timeoutSeconds: Int,
    val preferredProtocols: List<String>,
    val manual: Boolean = false,
    val configure: (JSONObject) -> Unit,
)

internal object PowPsiphonProtocols {
    internal const val LIST_SIGNATURE_KEY = "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="

    val FRONTED = listOf(
        "FRONTED-MEEK-OSSH",
        "FRONTED-MEEK-HTTP-OSSH",
        "FRONTED-MEEK-QUIC-OSSH",
    )

    val DIRECT = listOf(
        "TLS-OSSH",
        "OSSH",
        "SSH",
        "SHADOWSOCKS-OSSH",
        "UNFRONTED-MEEK-HTTPS-OSSH",
        "UNFRONTED-MEEK-OSSH",
        "QUIC-OSSH",
        "CONJURE-OSSH",
    )

    val FAST_DIRECT = listOf(
        "TLS-OSSH",
        "OSSH",
        "SSH",
        "SHADOWSOCKS-OSSH",
    )

    val CHAINABLE = listOf(
        "FRONTED-MEEK-OSSH",
        "FRONTED-MEEK-HTTP-OSSH",
        "TLS-OSSH",
        "UNFRONTED-MEEK-HTTPS-OSSH",
        "UNFRONTED-MEEK-OSSH",
        "SHADOWSOCKS-OSSH",
        "OSSH",
        "SSH",
    )

    val ALTERNATE_DNS = listOf(
        "208.67.222.222:5353",
        "9.9.9.9:9953",
        "208.67.220.220:5353",
    )

    private const val MEEK_FRONT_HOST = "cdnjs.cloudflare.com"

    const val REGION_PHASE_TIMEOUT_SECONDS = 25
    const val REMEMBERED_REGION_TIMEOUT_SECONDS = 10

    const val CHAINED_LIGHT_TIMEOUT_SECONDS = 20

    const val SERVER_AFFINITY_GRACE_MS = 1_500

    const val CHANNEL_WINDOW_BLOCKS = 8

    const val SIDECAR_ESTABLISH_TIMEOUT_SECONDS = 90
    const val SIDECAR_WORKER_POOL_SIZE = 6

    fun sidecarConfig(primaryConfig: String, dataRoot: String, socksPort: Int): String {
        val config = JSONObject(primaryConfig)
        config.put("DataRootDirectory", dataRoot)
        config.put("LocalSocksProxyPort", socksPort)
        config.put("EstablishTunnelTimeoutSeconds", SIDECAR_ESTABLISH_TIMEOUT_SECONDS)
        config.put(
            "ConnectionWorkerPoolSize",
            minOf(config.optInt("ConnectionWorkerPoolSize", SIDECAR_WORKER_POOL_SIZE), SIDECAR_WORKER_POOL_SIZE),
        )
        config.remove("TunnelPoolSize")
        return config.toString()
    }

    val SPLIT_TUNNEL_REGIONS = listOf("IR")

    val LADDER: List<PowPsiphonStrategy> = listOf(
        PowPsiphonStrategy(
            name = "A",
            label = "domain-fronted (CDN)",
            timeoutSeconds = 40,
            preferredProtocols = FRONTED,
        ) { config ->
            config.put("InitialLimitTunnelProtocols", JSONArray(FRONTED))
            config.put("InitialLimitTunnelProtocolsCandidateCount", 24)
            config.put("LimitTunnelProtocols", JSONArray(FRONTED))
            config.put("ConnectionWorkerPoolSize", 12)
            config.put("NetworkLatencyMultiplier", 1.5)
        },
        PowPsiphonStrategy(
            name = "F",
            label = "direct through WARP",
            timeoutSeconds = 28,
            preferredProtocols = FAST_DIRECT,
        ) { config ->
            config.put("LimitTunnelProtocols", JSONArray(FAST_DIRECT))
            config.put("InitialLimitTunnelProtocols", JSONArray(FAST_DIRECT))
            config.put("InitialLimitTunnelProtocolsCandidateCount", 16)
            config.put("ConnectionWorkerPoolSize", 6)
            config.put("NetworkLatencyMultiplier", 1.0)
        },
    )

    fun ladder(direct: Boolean): List<PowPsiphonStrategy> {
        if (direct) return LADDER
        val light = LADDER.first { it.name == "F" }.copy(timeoutSeconds = CHAINED_LIGHT_TIMEOUT_SECONDS)
        val heavy = LADDER.first { it.name == "A" }
        return listOf(light, heavy)
    }

    private val masqueNativeAuto = listOf(
        PowPsiphonStrategy(
            name = "native",
            label = "Psiphon protocol selection",
            timeoutSeconds = 180,
            preferredProtocols = emptyList(),
        ) { config ->
            config.put("ConnectionWorkerPoolSize", 12)
        },
    )

    fun selectedLadder(
        direct: Boolean,
        selection: String,
        masqueTransport: String = "",
    ): List<PowPsiphonStrategy> {
        if (!direct && selection == "auto" && usesNativeMasqueAuto(masqueTransport)) return masqueNativeAuto
        val existing = ladder(direct)
        val protocols = when (selection) {
            "A", "F" -> return listOf(existing.first { it.name == selection }.copy(manual = true))
            "U" -> listOf("UNFRONTED-MEEK-OSSH", "UNFRONTED-MEEK-HTTPS-OSSH", "UNFRONTED-MEEK-SESSION-TICKET-OSSH")
            "S" -> listOf("SHADOWSOCKS-OSSH")
            else -> return existing
        }
        val label = if (selection == "U") "Unfronted Meek" else "Shadowsocks"
        return listOf(PowPsiphonStrategy(selection, label, 40, protocols, manual = true) { config ->
            config.put("LimitTunnelProtocols", JSONArray(protocols))
        })
    }

    fun usesNativeMasqueAuto(transport: String): Boolean =
        transport == "h2" || transport == PowCoreConfig.NATIVE_H3_STUN ||
            transport == PowCoreConfig.NATIVE_XHOPE || transport == PowCoreConfig.NATIVE_WIREGUARD_C6

    fun signature(): String = LADDER.joinToString(",") { it.name }

    fun signature(direct: Boolean): String = ladder(direct).joinToString(",") { it.name }

    fun startIndex(
        ladder: List<PowPsiphonStrategy>,
        remembered: Int?,
        rttByName: Map<String, Long>,
    ): Int {
        val measured = ladder.indices.filter { (rttByName[ladder[it].name] ?: 0L) > 0L }
        if (measured.size >= 2) {
            return measured.minByOrNull { rttByName.getValue(ladder[it].name) } ?: 0
        }
        return remembered?.takeIf { it in ladder.indices } ?: 0
    }

    fun buildConfig(
        socksPort: Int,
        dataDirectory: String,
        preferredRegion: String?,
        strategy: PowPsiphonStrategy,
        optimizedMode: Boolean = true,
        direct: Boolean = false,
        regionBias: Boolean = false,
        warpChain: Boolean = false,
        regionTimeoutSeconds: Int? = null,
    ): String {
        val config = JSONObject().apply {
            put("PropagationChannelId", "FFFFFFFFFFFFFFFF")
            put("SponsorId", "1111111111111111")
            put("EgressRegion", "")
            put("EstablishTunnelTimeoutSeconds", strategy.timeoutSeconds)
            put("DataDirectory", dataDirectory)
            put("ClientVersion", "1")
            put("TunnelProtocol", "")
            put("RemoteServerListURL", "")
            put("LocalSocksProxyPort", socksPort)
            put(
                "RemoteServerListSignaturePublicKey",
                LIST_SIGNATURE_KEY,
            )
            put("ServerEntrySignaturePublicKey", "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=")
            put("ExchangeObfuscationKey", "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=")
            put("EmitBytesTransferred", true)
            put("DeviceRegion", "IR")
            put("ConnectionWorkerPoolSize", if (optimizedMode) 12 else 16)
            put("EmitDiagnosticNotices", true)
            put("DNSResolverPreferredAlternateServers", JSONArray(ALTERNATE_DNS))
            put("DNSResolverPreferAlternateServerProbability", if (optimizedMode) 1.0 else 0.35)
            put("DNSResolverAttemptsPerPreferredServer", if (optimizedMode) 2 else 1)
            if (!direct) {
                put("UpstreamProxyURL", "socks5://127.0.0.1:${PowCoreConfig.CHAIN_SOCKS_PORT}")
            }
            put("InproxyEnabled", false)
            put("InproxyAllowClient", false)
            put("EstablishTunnelServerAffinityGracePeriodMilliseconds", SERVER_AFFINITY_GRACE_MS)
            put("SSHChannelWindowSize", CHANNEL_WINDOW_BLOCKS)
            if (direct) {
                put("SplitTunnelRegions", JSONArray(SPLIT_TUNNEL_REGIONS))
            }
        }
        strategy.configure(config)
        if (strategy.name == "A") {
            if (warpChain && !direct) {
                val tcpFronts = JSONArray(FRONTED.filter(CHAINABLE::contains))
                config.put("LimitTunnelProtocols", tcpFronts)
                config.put("InitialLimitTunnelProtocols", tcpFronts)
            } else {
                config.useCloudflareMeekFront()
            }
        }
        config.put("EstablishTunnelTimeoutSeconds", strategy.timeoutSeconds)
        if (!preferredRegion.isNullOrBlank()) {
            config.put("EgressRegion", preferredRegion)
            val timeout = regionTimeoutSeconds ?: if (regionBias) null else REGION_PHASE_TIMEOUT_SECONDS
            if (timeout != null) config.put("EstablishTunnelTimeoutSeconds", timeout)
        }
        if (direct) {
            val meekOnly = strategy.preferredProtocols.all { it.startsWith("FRONTED-") }
            val protocols = if (strategy.name == "U" || strategy.name == "S") {
                strategy.preferredProtocols
            } else if (meekOnly) {
                listOf("FRONTED-MEEK-OSSH", "FRONTED-MEEK-HTTP-OSSH")
            } else {
                listOf("TLS-OSSH", "SHADOWSOCKS-OSSH")
            }
            val selected = JSONArray(protocols)
            config.put("LimitTunnelProtocols", selected)
            config.put("InitialLimitTunnelProtocols", selected)
            config.put("InitialLimitTunnelProtocolsCandidateCount", if (meekOnly) 16 else 8)
            config.put("EstablishTunnelTimeoutSeconds", if (meekOnly) 90 else 35)
            config.put("ConnectionWorkerPoolSize", if (meekOnly) 8 else 6)
            config.put("DNSResolverPreferAlternateServerProbability", 0)
            config.remove("DNSResolverPreferredAlternateServers")
            if (meekOnly) {
                config.useCloudflareMeekFront()
            }
        }
        val preference = config.optJSONArray("InitialLimitTunnelProtocols")
        if (preference != null) {
            val chainable = (0 until preference.length())
                .map(preference::getString)
                .filter(CHAINABLE::contains)
            if (chainable.isEmpty()) {
                config.remove("InitialLimitTunnelProtocols")
                config.remove("InitialLimitTunnelProtocolsCandidateCount")
            } else {
                config.put("InitialLimitTunnelProtocols", JSONArray(chainable))
            }
        }
        if (strategy.manual) config.put("DisableTactics", true)
        return config.toString()
    }

    private fun JSONObject.useCloudflareMeekFront() {
        put("MeekTransformedHostName", MEEK_FRONT_HOST)
        put("MeekSNIServerName", MEEK_FRONT_HOST)
    }
}
