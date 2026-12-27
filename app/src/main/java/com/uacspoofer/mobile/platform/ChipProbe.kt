package com.uacspoofer.mobile.platform

import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL

internal object ChipProbe {
    fun measure(url: String, socksHost: String, socksPort: Int, timeoutMs: Int): Long? {
        request(url, socksHost, socksPort, timeoutMs) ?: return null
        return request(url, socksHost, socksPort, timeoutMs)
    }

    private fun request(
        url: String,
        socksHost: String,
        socksPort: Int,
        timeoutMs: Int,
    ): Long? = runCatching {
        val started = System.nanoTime()
        val connection = URL(url).openConnection(
            Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort)),
        ) as HttpURLConnection
        try {
            connection.connectTimeout = timeoutMs
            connection.readTimeout = timeoutMs
            connection.requestMethod = "GET"
            connection.instanceFollowRedirects = false
            check(connection.responseCode in 200..399) { "HTTP ${connection.responseCode}" }
            ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
        } finally {
            connection.disconnect()
        }
    }.getOrNull()
}
