package com.uacspoofer.desktop.net.underlay

import java.net.Inet4Address
import java.net.InetAddress

internal data class RouteRow(val adapter: Long, val prefix: InetAddress, val length: Int, val metric: Int)

internal data class AdapterFacts(val up: Boolean, val ours: Boolean, val metric4: Int, val metric6: Int)

internal object RouteChoice {
    fun <T : Any> real(best: T?, ours: (T) -> Boolean?, below: () -> T?): T? = when {
        best == null -> null
        ours(best) == false -> best
        else -> below()
    }

    fun below(routes: List<RouteRow>, adapters: Map<Long, AdapterFacts>, target: InetAddress): Long? = routes
        .filter { row -> covers(row, target) && adapters[row.adapter]?.let { it.up && !it.ours } == true }
        .minWithOrNull(compareByDescending<RouteRow> { it.length }.thenBy { it.metric.toLong() + metric(adapters.getValue(it.adapter), target) })
        ?.adapter

    private fun metric(adapter: AdapterFacts, target: InetAddress) = if (target is Inet4Address) adapter.metric4 else adapter.metric6

    private fun covers(row: RouteRow, target: InetAddress): Boolean {
        val prefix = row.prefix.address
        val address = target.address
        if (prefix.size != address.size) return false
        return (0 until row.length).all { bit ->
            val mask = 0x80 shr (bit % 8)
            (prefix[bit / 8].toInt() and mask) == (address[bit / 8].toInt() and mask)
        }
    }
}