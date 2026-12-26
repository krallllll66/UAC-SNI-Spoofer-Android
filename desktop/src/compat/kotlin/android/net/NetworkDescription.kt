package android.net

import java.net.InetAddress

class NetworkCapabilities internal constructor(
    private val transports: Set<Int>,
    private val capabilities: Set<Int>,
    val linkDownstreamBandwidthKbps: Int = 0,
    val linkUpstreamBandwidthKbps: Int = 0,
    val transportInfo: Any? = null,
) {
    val subscriptionIds: Set<Int> get() = emptySet()

    fun hasTransport(transport: Int): Boolean = transport in transports
    fun hasCapability(capability: Int): Boolean = capability in capabilities

    override fun equals(other: Any?): Boolean = other is NetworkCapabilities &&
        other.transports == transports && other.capabilities == capabilities &&
        other.linkDownstreamBandwidthKbps == linkDownstreamBandwidthKbps &&
        other.linkUpstreamBandwidthKbps == linkUpstreamBandwidthKbps

    override fun hashCode(): Int = transports.hashCode() * 31 + capabilities.hashCode()

    companion object {
        const val TRANSPORT_CELLULAR = 0
        const val TRANSPORT_WIFI = 1
        const val TRANSPORT_ETHERNET = 3
        const val TRANSPORT_VPN = 4

        const val NET_CAPABILITY_NOT_METERED = 11
        const val NET_CAPABILITY_INTERNET = 12
        const val NET_CAPABILITY_NOT_VPN = 15
        const val NET_CAPABILITY_VALIDATED = 16
        const val NET_CAPABILITY_CAPTIVE_PORTAL = 17
        const val NET_CAPABILITY_NOT_ROAMING = 18
        const val NET_CAPABILITY_NOT_SUSPENDED = 21
    }
}

data class LinkAddress(val address: InetAddress, val prefixLength: Int)

data class LinkProperties(
    val interfaceName: String?,
    val linkAddresses: List<LinkAddress>,
    val dnsServers: List<InetAddress>,
    val mtu: Int,
)

class NetworkRequest private constructor(
    private val transports: Set<Int>,
    private val capabilities: Set<Int>,
) {
    class Builder {
        private val transports = mutableSetOf<Int>()
        private val capabilities = mutableSetOf(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)

        fun addTransportType(transport: Int): Builder = apply { transports += transport }
        fun addCapability(capability: Int): Builder = apply { capabilities += capability }
        fun removeCapability(capability: Int): Builder = apply { capabilities -= capability }
        fun build(): NetworkRequest = NetworkRequest(transports.toSet(), capabilities.toSet())
    }

    fun canBeSatisfiedBy(network: NetworkCapabilities?): Boolean = network != null &&
        capabilities.all(network::hasCapability) &&
        (transports.isEmpty() || transports.any(network::hasTransport))
}

object TrafficStats {
    const val UNSUPPORTED = -1

    @JvmStatic
    fun getUidRxBytes(uid: Int): Long = UNSUPPORTED.toLong()

    @JvmStatic
    fun getUidTxBytes(uid: Int): Long = UNSUPPORTED.toLong()
}
