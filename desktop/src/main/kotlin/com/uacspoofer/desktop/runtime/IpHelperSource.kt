package com.uacspoofer.desktop.runtime

import android.net.LinkAddress
import com.sun.jna.Library
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference
import com.uacspoofer.desktop.net.underlay.AdapterFacts
import com.uacspoofer.desktop.net.underlay.RouteChoice
import com.uacspoofer.desktop.net.underlay.RouteRow
import com.uacspoofer.desktop.net.underlay.Underlay
import java.lang.ref.Reference
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

internal class IpHelperSource : LinkSource {
    private interface IpHelper : Library {
        fun GetBestRoute2(
            luid: Pointer?, index: Int, source: Pointer?, destination: Pointer,
            sortOptions: Int, route: Pointer, bestSource: Pointer,
        ): Int

        fun GetIpNetEntry2(row: Pointer): Int

        fun GetIpForwardTable2(family: Short, table: PointerByReference): Int

        fun FreeMibTable(table: Pointer)

        fun ConvertInterfaceLuidToAlias(luid: Pointer, alias: Pointer, characters: Long): Int

        fun GetAdaptersAddresses(family: Int, flags: Int, reserved: Pointer?, buffer: Pointer?, size: IntByReference): Int
    }

    private data class Route(val adapter: Long, val index: Int, val gateway: InetAddress?, val source: InetAddress?)

    private data class Fingerprint(val route: Route, val gatewayMac: String?)

    private val helper by lazy { Native.load("iphlpapi", IpHelper::class.java) }

    override fun fingerprint(): Any? = route()?.let { Fingerprint(it, mac(it)) }

    override fun read(): LinkState? {
        val route = route() ?: return null
        val adapter = adapter(route.adapter) ?: return null
        val tunnel = !adapter.hasHardwareAddress || adapter.type !in setOf(IF_TYPE_ETHERNET, IF_TYPE_WIFI)
        val profile = NetworkProfiles.forAdapter(adapter.guid)
        return LinkState(
            adapter = route.adapter,
            name = adapter.name,
            kind = when (adapter.type) {
                IF_TYPE_WIFI -> LinkKind.WIFI
                IF_TYPE_MOBILE_GSM, IF_TYPE_MOBILE_CDMA -> LinkKind.CELLULAR
                else -> LinkKind.ETHERNET
            },
            tunnel = tunnel,
            gateway = route.gateway,
            gatewayMac = mac(route),
            networkName = profile?.name,
            networkId = profile?.id,
            addresses = adapter.addresses,
            dns = adapter.dns,
            mtu = adapter.mtu,
            downKbps = adapter.downKbps,
            upKbps = adapter.upKbps,
            internet = profile?.internet ?: true,
            metered = profile?.metered ?: false,
            roaming = profile?.roaming ?: false,
            index = route.index,
            source4 = route.source as? Inet4Address,
            source6 = route.source as? Inet6Address
                ?: route(DOCUMENTATION_V6)?.takeIf { it.adapter == route.adapter }?.source as? Inet6Address,
            type = adapter.type,
            otherVpn = isOtherVpn(adapter.type, tunnel) ||
                (adapter.type == IF_TYPE_ETHERNET && VpnAdapters.isVpn(adapter.description, adapter.name)),
        )
    }

    private fun route(): Route? = route(DOCUMENTATION_V4) ?: route(DOCUMENTATION_V6)

    private fun route(target: InetAddress): Route? =
        RouteChoice.real(route(target, null), { isOurs(it.adapter) }, { below(target)?.let { route(target, it) } })

    internal fun adapterBelowOurs(ipv4: Boolean): Long? = below(if (ipv4) DOCUMENTATION_V4 else DOCUMENTATION_V6)

    private fun below(target: InetAddress): Long? {
        val adapters = adapterRows().associate { row ->
            row.getLong(224) to AdapterFacts(
                up = row.getInt(104) == OPERATIONAL,
                ours = isOurName(row.getPointer(72).getWideString(0)),
                metric4 = row.getInt(216),
                metric6 = row.getInt(220),
            )
        }
        return RouteChoice.below(routeTable(target), adapters, target)
    }

    private fun routeTable(target: InetAddress): List<RouteRow> {
        val table = PointerByReference()
        val family = if (target is Inet4Address) AF_INET else AF_INET6
        if (helper.GetIpForwardTable2(family.toShort(), table) != 0) return emptyList()
        try {
            return (0 until table.value.getInt(0)).mapNotNull { number ->
                val row = table.value.share(8 + number * ROUTE_ROW)
                val prefix = address(row.share(12)) ?: return@mapNotNull null
                RouteRow(row.getLong(0), prefix, row.getByte(40).toInt() and 0xff, row.getInt(84))
            }
        } finally {
            helper.FreeMibTable(table.value)
        }
    }

    private fun isOurs(luid: Long): Boolean? {
        val alias = Memory(ALIAS_CHARACTERS * 2).apply { clear() }
        val number = Memory(8).apply { setLong(0, luid) }
        if (helper.ConvertInterfaceLuidToAlias(number, alias, ALIAS_CHARACTERS) != 0) return null
        return isOurName(alias.getWideString(0))
    }

    private fun isOurName(name: String) = name.startsWith(Underlay.TUNNEL_NAME)

    private fun route(target: InetAddress, adapter: Long?): Route? {
        val row = Memory(ROUTE_ROW).apply { clear() }
        val source = Memory(SOCKADDR_INET).apply { clear() }
        val only = adapter?.let { luid -> Memory(8).apply { setLong(0, luid) } }
        if (helper.GetBestRoute2(only, 0, null, socketAddress(target), 0, row, source) != 0) return null
        return Route(
            adapter = row.getLong(0),
            index = row.getInt(8),
            gateway = address(row.share(44))?.takeUnless { it.isAnyLocalAddress },
            source = address(source),
        )
    }

    private fun mac(route: Route): String? {
        val gateway = route.gateway ?: return null
        val row = Memory(88).apply { clear() }
        row.write(0, socketAddress(gateway).getByteArray(0, SOCKADDR_INET.toInt()), 0, SOCKADDR_INET.toInt())
        row.setInt(28, route.index)
        row.setLong(32, route.adapter)
        if (helper.GetIpNetEntry2(row) != 0) return null
        val length = row.getInt(72)
        if (length !in 1..32) return null
        val bytes = row.getByteArray(40, length)
        return if (bytes.all { it == 0.toByte() }) null else bytes.joinToString(":") { "%02x".format(it) }
    }

    private class Adapter(
        val guid: String,
        val name: String,
        val description: String,
        val type: Int,
        val hasHardwareAddress: Boolean,
        val mtu: Int,
        val downKbps: Int,
        val upKbps: Int,
        val addresses: List<LinkAddress>,
        val dns: List<InetAddress>,
    )

    private fun adapterRows(): List<Pointer> {
        val size = IntByReference(32 * 1024)
        var buffer = Memory(size.value.toLong())
        var result = helper.GetAdaptersAddresses(AF_UNSPEC, SKIP_ANYCAST_AND_MULTICAST, null, buffer, size)
        if (result == ERROR_BUFFER_OVERFLOW) {
            buffer = Memory(size.value.toLong() + 4096)
            size.value = buffer.size().toInt()
            result = helper.GetAdaptersAddresses(AF_UNSPEC, SKIP_ANYCAST_AND_MULTICAST, null, buffer, size)
        }
        return if (result != 0) emptyList() else list(buffer)
    }

    private fun adapter(luid: Long): Adapter? {
        val rows = adapterRows()
        try {
            return rows.firstOrNull { it.getLong(224) == luid }?.let(::describe)
        } finally {
            Reference.reachabilityFence(rows)
        }
    }

    private fun describe(row: Pointer): Adapter {
        return Adapter(
            guid = row.getPointer(16).getString(0),
            name = row.getPointer(72).getWideString(0),
            description = row.getPointer(64)?.getWideString(0).orEmpty(),
            type = row.getInt(100),
            hasHardwareAddress = row.getInt(88) > 0,
            // 0xffffffff on adapters without a limit
            mtu = row.getInt(96).coerceAtLeast(0),
            upKbps = kbps(row.getLong(184)),
            downKbps = kbps(row.getLong(192)),
            addresses = list(row.getPointer(24)).mapNotNull { entry ->
                val address = entry.getPointer(16)?.let(::address) ?: return@mapNotNull null
                LinkAddress(address, entry.getByte(56).toInt() and 0xff)
            },
            dns = list(row.getPointer(48)).mapNotNull { it.getPointer(16)?.let(::address) },
        )
    }

    private fun list(first: Pointer?): List<Pointer> = generateSequence(first) { it.getPointer(8) }.toList()

    private fun kbps(bitsPerSecond: Long): Int =
        if (bitsPerSecond <= 0L) 0 else (bitsPerSecond / 1000L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    private fun socketAddress(address: InetAddress) = Memory(SOCKADDR_INET).apply {
        clear()
        val bytes = address.address
        setShort(0, (if (address is Inet4Address) AF_INET else AF_INET6).toShort())
        write(if (address is Inet4Address) 4L else 8L, bytes, 0, bytes.size)
    }

    private fun address(pointer: Pointer): InetAddress? = when (pointer.getShort(0).toInt()) {
        AF_INET -> InetAddress.getByAddress(pointer.getByteArray(4, 4))
        AF_INET6 -> InetAddress.getByAddress(pointer.getByteArray(8, 16))
        else -> null
    }

    companion object {
        internal fun isOtherVpn(type: Int, tunnel: Boolean): Boolean =
            tunnel && type !in setOf(IF_TYPE_PPP, IF_TYPE_MOBILE_GSM, IF_TYPE_MOBILE_CDMA)

        private const val AF_UNSPEC = 0
        private const val AF_INET = 2
        private const val AF_INET6 = 23
        private const val SOCKADDR_INET = 28L
        private const val ROUTE_ROW = 104L
        private const val ALIAS_CHARACTERS = 257L
        private const val OPERATIONAL = 1
        private const val SKIP_ANYCAST_AND_MULTICAST = 0x0002 or 0x0004
        private const val ERROR_BUFFER_OVERFLOW = 111
        private const val IF_TYPE_ETHERNET = 6
        private const val IF_TYPE_PPP = 23
        private const val IF_TYPE_WIFI = 71
        private const val IF_TYPE_MOBILE_GSM = 243
        private const val IF_TYPE_MOBILE_CDMA = 244
        private val DOCUMENTATION_V4: InetAddress = InetAddress.getByAddress(byteArrayOf(192.toByte(), 0, 2, 1))
        private val DOCUMENTATION_V6: InetAddress = InetAddress.getByName("2001:db8::1")
    }
}
