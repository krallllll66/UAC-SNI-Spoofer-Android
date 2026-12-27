package com.uacspoofer.mobile.mci

import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit

internal class DomesticConnect(
    private val nameMs: Long = 5_000,
    private val connectMs: Int = 8_000,
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
    private val lookup: (String) -> Array<InetAddress> = InetAddress::getAllByName,
) {
    private class Found(val addresses: List<InetAddress>, val at: Long)

    private val found = ConcurrentHashMap<String, Found>()
    private val failedAt = ConcurrentHashMap<String, Long>()
    private val asking = ConcurrentHashMap<String, FutureTask<List<InetAddress>>>()

    fun forget() {
        found.clear()
        failedAt.clear()
    }

    fun open(host: String, port: Int): Socket? {
        val name = host.trim().trimEnd('.').lowercase()
        val door = "$name:$port"
        for (key in arrayOf(name, door)) failedAt[key]?.let { if (now() - it < FAILED_MS) return null }
        val addresses = resolve(name).take(ADDRESSES)
        val began = now()
        addresses.forEachIndexed { index, address ->
            val socket = Socket()
            try {
                socket.tcpNoDelay = true
                socket.keepAlive = true
                socket.connect(InetSocketAddress(address, port), if (index == addresses.lastIndex) connectMs else connectMs / 2)
                return socket
            } catch (_: Exception) {
                runCatching { socket.close() }
            }
        }
        found.remove(name)
        if (addresses.isEmpty() || now() - began >= QUICK_NO_MS) {
            if (failedAt.size >= REMEMBERED) failedAt.clear()
            failedAt[if (addresses.isEmpty()) name else door] = now()
        }
        return null
    }

    private fun resolve(name: String): List<InetAddress> {
        found[name]?.let { if (now() - it.at < FOUND_MS) return it.addresses }
        var mine = false
        val question = asking.getOrPut(name) {
            mine = true
            FutureTask { try { lookup(name).toList() } finally { asking.remove(name) } }
        }
        if (mine) runCatching {
            Thread(null, question, "domestic-name", STACK).apply { isDaemon = true; start() }
        }.onFailure { asking.remove(name, question) }
        val addresses = runCatching { question.get(nameMs, TimeUnit.MILLISECONDS) }.getOrNull().orEmpty()
        if (addresses.isNotEmpty()) {
            if (found.size >= REMEMBERED) found.clear()
            found[name] = Found(addresses, now())
        }
        return addresses
    }

    private companion object {
        const val FOUND_MS = 120_000L
        const val FAILED_MS = 45_000L
        const val QUICK_NO_MS = 1_000L
        const val REMEMBERED = 256
        const val ADDRESSES = 2
        const val STACK = 192L * 1024
    }
}
