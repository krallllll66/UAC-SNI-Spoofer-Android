package com.uacspoofer.desktop.net.tunnel

import com.sun.jna.platform.win32.Advapi32Util
import com.sun.jna.platform.win32.WinReg.HKEY_CURRENT_USER
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket

internal object LocalProbes {
    private const val SETTINGS = """Software\Microsoft\Windows\CurrentVersion\Internet Settings"""
    private val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    fun udpWay(socksPort: Int): UdpWay = when {
        accepts(socksPort, 3) -> UdpWay.ASSOCIATE
        else -> UdpWay.OFF
    }

    private fun accepts(port: Int, command: Byte): Boolean = try {
        Socket(Proxy.NO_PROXY).use { socket ->
            socket.connect(InetSocketAddress(LOOPBACK, port), 1_000)
            socket.soTimeout = 1_000
            val input = socket.getInputStream()
            socket.getOutputStream().write(byteArrayOf(5, 1, 0))
            if (!input.readNBytes(2).contentEquals(byteArrayOf(5, 0))) return@use false
            socket.getOutputStream().write(byteArrayOf(5, command, 0, 1, 0, 0, 0, 0, 0, 0))
            val answer = input.readNBytes(4)
            answer.size == 4 && answer[0].toInt() == 5 && answer[1].toInt() == 0
        }
    } catch (_: IOException) {
        false
    }

    fun frontWorks(port: Int, host: String = "cp.cloudflare.com", limitMs: Int = 6_000): Boolean = try {
        Socket(Proxy.NO_PROXY).use { socket ->
            socket.connect(InetSocketAddress(LOOPBACK, port), 1_000)
            socket.soTimeout = limitMs
            socket.getOutputStream().write("GET http://$host/generate_204 HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n".toByteArray())
            val answer = String(socket.getInputStream().readNBytes(12), Charsets.ISO_8859_1)
            answer.startsWith("HTTP/1.") && answer.substring(9).toIntOrNull() in 200..399
        }
    } catch (_: IOException) {
        false
    }

    fun foreignProxy(key: String = SETTINGS): Boolean = try {
        val script = Advapi32Util.registryValueExists(HKEY_CURRENT_USER, key, "AutoConfigURL") &&
            Advapi32Util.registryGetStringValue(HKEY_CURRENT_USER, key, "AutoConfigURL").isNotBlank()
        val on = Advapi32Util.registryValueExists(HKEY_CURRENT_USER, key, "ProxyEnable") &&
            Advapi32Util.registryGetIntValue(HKEY_CURRENT_USER, key, "ProxyEnable") == 1
        script || on && Advapi32Util.registryValueExists(HKEY_CURRENT_USER, key, "ProxyServer") &&
            localPorts(Advapi32Util.registryGetStringValue(HKEY_CURRENT_USER, key, "ProxyServer")).isNotEmpty()
    } catch (_: RuntimeException) {
        // Also a value of an unexpected kind.
        false
    }

    fun localPorts(setting: String): List<Int> = setting.split(';', ' ').mapNotNull { entry ->
        val address = entry.substringAfter('=').substringAfter("://").trim().trimEnd('/')
        val host = address.substringBeforeLast(':').lowercase()
        val port = address.substringAfterLast(':').toIntOrNull()?.takeIf { it in 1..65_535 }
        port?.takeIf { host == "localhost" || host.startsWith("127.") || host == "[::1]" }
    }

    fun listens(port: Int): Boolean = try {
        Socket(Proxy.NO_PROXY).use { it.connect(InetSocketAddress(LOOPBACK, port), 1_000) }
        true
    } catch (_: IOException) {
        false
    }
}
