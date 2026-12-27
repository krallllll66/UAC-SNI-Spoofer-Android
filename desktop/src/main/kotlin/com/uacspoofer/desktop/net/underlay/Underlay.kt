package com.uacspoofer.desktop.net.underlay

import com.sun.jna.platform.win32.Kernel32
import com.uacspoofer.desktop.runtime.IpHelperSource
import com.uacspoofer.desktop.runtime.LinkSource
import com.uacspoofer.desktop.runtime.LinkState
import com.uacspoofer.mobile.engine.CoreBinding
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.util.concurrent.CopyOnWriteArrayList

data class Adapter(
    val index: Int,
    val luid: Long,
    val name: String,
    val ipv4: Inet4Address?,
    val ipv6: Inet6Address?,
    val dnsServers: List<InetAddress>,
    val isVpn: Boolean,
    val type: Int = 0,
)

object Underlay {
    const val TUNNEL_NAME = "UAC Tunnel"

    private const val INDEX = "UAC_BIND_INDEX"
    private const val IP4 = "UAC_BIND_IP4"
    private const val IP6 = "UAC_BIND_IP6"
    private const val DNS = "UAC_BIND_DNS"

    private const val NO_ADAPTER = "none"

    private val lock = Any()
    private val listeners = CopyOnWriteArrayList<(Adapter?) -> Unit>()
    private val reader by lazy { IpHelperSource() }

    internal var tellCores: (Map<String, String>) -> Unit = CoreBinding::apply

    @Volatile private var bound = false
    @Volatile private var adapter: Adapter? = null

    val isBound: Boolean get() = bound

    fun current(): Adapter? = if (bound) adapter else adapterOf(reader.read())

    fun addListener(listener: (Adapter?) -> Unit): AutoCloseable {
        listeners += listener
        return AutoCloseable { listeners -= listener }
    }

    fun bind(): Adapter? = bind(reader)

    internal fun bind(source: LinkSource): Adapter? {
        val now = adapterOf(source.read())
        UnderlaySockets.install()
        synchronized(lock) {
            bound = true
            adapter = now
            try {
                publish()
            } catch (error: IllegalStateException) {
                release()
                throw error
            }
        }
        listeners.forEach { it(now) }
        return now
    }

    fun release(): Unit = synchronized(lock) {
        if (!bound) return
        bound = false
        adapter = null
        publishOrLog()
    }

    internal fun seen(link: LinkState?) {
        val next = adapterOf(link)
        synchronized(lock) {
            if (!bound || next == adapter) return
            adapter = next
            publishOrLog()
        }
        listeners.forEach { it(next) }
    }

    fun environment(): Map<String, String> = synchronized(lock) {
        val now = adapter
        when {
            !bound -> emptyMap()
            now == null -> mapOf(INDEX to NO_ADAPTER)
            else -> buildMap {
                put(INDEX, now.index.toString())
                now.ipv4?.let { put(IP4, it.hostAddress) }
                now.ipv6?.let { put(IP6, it.hostAddress.substringBefore('%')) }
                if (now.dnsServers.isNotEmpty()) put(DNS, now.dnsServers.joinToString(",") { it.hostAddress.substringBefore('%') })
            }
        }
    }

    fun isInternet(address: InetAddress): Boolean = !(
        address.isLoopbackAddress || address.isSiteLocalAddress || address.isLinkLocalAddress ||
            address.isAnyLocalAddress || address.isMulticastAddress ||
            (address is Inet6Address && address.address[0].toInt() and 0xfe == 0xfc)
        )

    private fun publish() {
        val now = environment()
        for (name in listOf(INDEX, IP4, IP6, DNS)) Kernel32.INSTANCE.SetEnvironmentVariable(name, now[name])
        tellCores(now)
    }

    private fun publishOrLog() = try {
        publish()
    } catch (error: IllegalStateException) {
        android.util.Log.w("UacUnderlay", "The engines did not take the change: ${error.message}")
        Unit
    }

    private fun adapterOf(link: LinkState?): Adapter? = link?.let {
        Adapter(
            index = it.index, luid = it.adapter, name = it.name, ipv4 = it.source4, ipv6 = it.source6,
            dnsServers = it.dns.filterNot { server -> server is Inet6Address && (server.isSiteLocalAddress || server.isLinkLocalAddress) },
            isVpn = it.otherVpn,
            type = it.type,
        )
    }
}

internal class UnderlaySource(private val source: LinkSource) : LinkSource {
    override fun fingerprint(): Any? = source.fingerprint()
    override fun read(): LinkState? = source.read().also(Underlay::seen)
}