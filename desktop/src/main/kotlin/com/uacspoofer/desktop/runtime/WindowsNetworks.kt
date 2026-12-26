package com.uacspoofer.desktop.runtime

import android.net.ConnectivityManager.NetworkCallback
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiInfo
import android.os.Handler
import android.os.HandlerThread
import android.util.Log
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger

internal enum class LinkKind { WIFI, ETHERNET, CELLULAR }

internal data class LinkState(
    val adapter: Long,
    val name: String,
    val kind: LinkKind,
    val tunnel: Boolean = false,
    val gateway: InetAddress? = null,
    val gatewayMac: String? = null,
    val networkName: String? = null,
    val networkId: String? = null,
    val addresses: List<LinkAddress> = emptyList(),
    val dns: List<InetAddress> = emptyList(),
    val mtu: Int = 0,
    val downKbps: Int = 0,
    val upKbps: Int = 0,
    val internet: Boolean = true,
    val metered: Boolean = false,
    val roaming: Boolean = false,
    val index: Int = 0,
    val source4: Inet4Address? = null,
    val source6: Inet6Address? = null,
    val type: Int = 0,
    val otherVpn: Boolean = tunnel,
) {
    fun isSameNetworkAs(before: LinkState): Boolean {
        fun differ(a: Any?, b: Any?) = a != null && b != null && a != b
        if (adapter != before.adapter) return false
        if (differ(gateway, before.gateway) || differ(gatewayMac, before.gatewayMac)) return false
        if (differ(networkId, before.networkId)) return false
        if (tunnel && addresses.isNotEmpty() && before.addresses.isNotEmpty()) {
            return addresses.any { it in before.addresses }
        }
        return true
    }

    fun completedFrom(before: LinkState): LinkState = copy(
        gatewayMac = gatewayMac ?: before.gatewayMac,
        networkId = networkId ?: before.networkId,
        networkName = networkName ?: before.networkName,
    )

    fun netId(): Int {
        val identity = listOf(adapter, gateway?.hostAddress, gatewayMac, networkId, if (tunnel) addresses else null)
        val hash = MessageDigest.getInstance("SHA-256").digest(identity.joinToString("|").toByteArray())
        val number = hash.take(4).fold(0) { sum, byte -> (sum shl 8) or (byte.toInt() and 0xff) } and Int.MAX_VALUE
        return if (number > 0xffff) number else number + 0x10000
    }
}

internal interface LinkSource {
    fun fingerprint(): Any?
    fun read(): LinkState?
}

class WindowsNetworks internal constructor(
    private val source: LinkSource,
    private val ticks: () -> Long = TickClock::now,
    private val sleepMs: Long = 10_000L,
) {
    private class Known(val network: Network, val capabilities: NetworkCapabilities, val links: LinkProperties)
    private class Registration(val request: NetworkRequest?, val callback: NetworkCallback)

    private val lock = Any()
    private var state: LinkState? = null
    private var active: Known? = null
    private var vpn: Known? = null
    private val registrations = mutableListOf<Registration>()
    private val thread = HandlerThread("ConnectivityThread").apply { start() }
    private val handler = Handler(thread.looper)
    private val vpnListener: (Int?) -> Unit = ::onVpn

    private var fingerprint: Any? = null
    private var lastFullRead = 0L
    private val errors = RepeatedLog(ERROR_LOG_MS)

    @Volatile
    private var closed = false

    init {
        fingerprint = source.fingerprint()
        update(source.read())
        lastFullRead = System.nanoTime()
        VpnNetworkState.listen(vpnListener)
    }

    internal fun watch() {
        Thread({
            while (!closed) {
                val began = ticks()
                Thread.sleep(POLL_MS)
                look(ticks() - began)
            }
        }, "network-watch").apply { isDaemon = true }.start()
    }

    internal fun look(pausedMs: Long) {
        try {
            if (pausedMs > sleepMs) {
                Log.i(TAG, "The PC has slept, the network counts as new")
                update(null)
                lastFullRead = System.nanoTime() - (FULL_READ_MS + 1) * 1_000_000L
                try {
                    fingerprint = source.fingerprint()
                    update(source.read())
                    lastFullRead = System.nanoTime()
                } finally {
                    WakeSignal.listener()
                }
                return
            }
            val now = source.fingerprint()
            val old = (System.nanoTime() - lastFullRead) / 1_000_000L > FULL_READ_MS
            if (now == fingerprint && !old) return
            if (now != fingerprint) Thread.sleep(SETTLE_MS)
            fingerprint = source.fingerprint()
            update(source.read())
            lastFullRead = System.nanoTime()
        } catch (error: Exception) {
            if (errors.isNew(error.toString(), System.nanoTime() / 1_000_000L)) Log.w(TAG, "Network state could not be read", error)
        }
    }

    fun close() {
        closed = true
        VpnNetworkState.unlisten(vpnListener)
        thread.quit()
    }

    fun getActive(): Network? = synchronized(lock) { active?.network }

    fun all(): Array<Network> = synchronized(lock) { listOfNotNull(active, vpn).map { it.network }.toTypedArray() }

    fun capabilities(network: Network): NetworkCapabilities? = known(network)?.capabilities

    fun links(network: Network): LinkProperties? = known(network)?.links

    fun wifiInfo(): WifiInfo? = synchronized(lock) { active?.capabilities?.transportInfo as? WifiInfo }

    private fun known(network: Network): Known? =
        synchronized(lock) { listOfNotNull(active, vpn).firstOrNull { it.network == network } }

    fun register(request: NetworkRequest?, callback: NetworkCallback): Unit = synchronized(lock) {
        require(registrations.none { it.callback === callback }) { "NetworkCallback was already registered" }
        val registration = Registration(request, callback)
        registrations += registration
        listOfNotNull(active, vpn).filter { matches(registration, it) }.forEach { announce(registration, it) }
    }

    fun unregister(callback: NetworkCallback): Unit = synchronized(lock) {
        require(registrations.removeIf { it.callback === callback }) { "NetworkCallback was not registered" }
    }

    internal fun update(reading: LinkState?): Unit = synchronized(lock) {
        val before = state
        val old = active
        if (reading == null) {
            state = null
            active = null
            if (old != null) lost(old)
            return
        }
        if (before != null && old != null && reading.isSameNetworkAs(before)) {
            val next = reading.completedFrom(before)
            state = next
            val known = Known(old.network, capabilitiesOf(next), linksOf(next))
            active = known
            for (registration in registrations) {
                val did = matches(registration, old)
                val does = matches(registration, known)
                if (did && !does) post(registration) { it.onLost(known.network) }
                if (!did && does) announce(registration, known)
                if (!did || !does) continue
                if (known.capabilities != old.capabilities) {
                    post(registration) { it.onCapabilitiesChanged(known.network, known.capabilities) }
                }
                if (known.links != old.links) {
                    post(registration) { it.onLinkPropertiesChanged(known.network, known.links) }
                }
            }
            return
        }
        state = reading
        val network = Network(reading.netId()) { it == getActive() }
        val known = Known(network, capabilitiesOf(reading), linksOf(reading))
        active = known
        if (old != null) lost(old)
        registrations.filter { matches(it, known) }.forEach { announce(it, known) }
        Log.i(TAG, "Default network $network ${reading.kind} tunnel=${reading.tunnel} internet=${reading.internet}")
    }

    private fun onVpn(port: Int?): Unit = synchronized(lock) {
        vpn?.let { old ->
            vpn = null
            lost(old)
        }
        if (port == null) return
        val known = Known(
            Network(vpnIds.updateAndGet { if (it >= 0xffff) 1 else it + 1 }, port),
            NetworkCapabilities(
                transports = setOf(NetworkCapabilities.TRANSPORT_VPN),
                capabilities = setOf(
                    NetworkCapabilities.NET_CAPABILITY_INTERNET,
                    NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING,
                    NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED,
                ),
            ),
            LinkProperties(interfaceName = null, linkAddresses = emptyList(), dnsServers = emptyList(), mtu = 0),
        )
        vpn = known
        registrations.filter { matches(it, known) }.forEach { announce(it, known) }
    }

    private fun matches(registration: Registration, known: Known): Boolean =
        registration.request?.canBeSatisfiedBy(known.capabilities)
            ?: !known.capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)

    private fun announce(registration: Registration, known: Known) {
        post(registration) { it.onAvailable(known.network) }
        post(registration) { it.onCapabilitiesChanged(known.network, known.capabilities) }
        post(registration) { it.onLinkPropertiesChanged(known.network, known.links) }
    }

    private fun lost(old: Known) {
        registrations.filter { matches(it, old) }
            .forEach { registration -> post(registration) { it.onLost(old.network) } }
    }

    private fun post(registration: Registration, call: (NetworkCallback) -> Unit) {
        handler.post {
            if (synchronized(lock) { registration in registrations }) call(registration.callback)
        }
    }

    private fun capabilitiesOf(state: LinkState) = NetworkCapabilities(
        transports = setOf(
            when (state.kind) {
                LinkKind.WIFI -> NetworkCapabilities.TRANSPORT_WIFI
                LinkKind.ETHERNET -> NetworkCapabilities.TRANSPORT_ETHERNET
                LinkKind.CELLULAR -> NetworkCapabilities.TRANSPORT_CELLULAR
            },
        ),
        capabilities = buildSet {
            add(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            add(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            add(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
            if (!state.metered) add(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
            if (!state.roaming) add(NetworkCapabilities.NET_CAPABILITY_NOT_ROAMING)
            if (state.internet) add(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        },
        linkDownstreamBandwidthKbps = state.downKbps,
        linkUpstreamBandwidthKbps = state.upKbps,
        transportInfo = if (state.kind == LinkKind.WIFI) WifiInfo(state.networkName) else null,
    )

    private fun linksOf(state: LinkState) = LinkProperties(state.name, state.addresses, state.dns, state.mtu)

    private companion object {
        const val TAG = "Networks"
        const val POLL_MS = 1_000L
        const val SETTLE_MS = 500L
        const val FULL_READ_MS = 30_000L

        const val ERROR_LOG_MS = 60_000L
        val vpnIds = AtomicInteger(0)
    }
}

internal object TickClock {
    private interface Kernel : com.sun.jna.win32.StdCallLibrary {
        fun GetTickCount64(): Long
    }

    private val kernel = com.sun.jna.Native.load("kernel32", Kernel::class.java)

    fun now(): Long = kernel.GetTickCount64()
}

internal object WakeSignal {
    @Volatile
    var listener: () -> Unit = {}
}

internal class RepeatedLog(private val everyMs: Long) {
    private var last: String? = null
    private var lastMs = 0L

    @Synchronized
    fun isNew(text: String, nowMs: Long): Boolean {
        if (text == last && nowMs - lastMs < everyMs) return false
        last = text
        lastMs = nowMs
        return true
    }
}

object VpnNetworkState {
    private val lock = Any()
    private var port: Int? = null
    private val listeners = mutableListOf<(Int?) -> Unit>()

    fun up(proxyPort: Int): Unit = synchronized(lock) {
        require(proxyPort in 1..65535)
        port = proxyPort
        listeners.forEach { it(proxyPort) }
    }

    fun down(): Unit = synchronized(lock) {
        if (port == null) return
        port = null
        listeners.forEach { it(null) }
    }

    internal fun listen(listener: (Int?) -> Unit): Unit = synchronized(lock) {
        listeners += listener
        port?.let(listener)
    }

    internal fun unlisten(listener: (Int?) -> Unit): Unit = synchronized(lock) { listeners -= listener }
}
