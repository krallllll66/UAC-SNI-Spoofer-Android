@file:Suppress("FunctionName")

package com.uacspoofer.mobile.engine.tor

import com.uacspoofer.desktop.net.DesktopTunnel
import java.io.File

object HevSocks5Tunnel {
    private val SOCKS_PORT = Regex("""(?m)^socks5:[ \t]*\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+port:[ \t]*(\d+)""")

    @JvmStatic
    fun TProxyStartService(configPath: String, @Suppress("UNUSED_PARAMETER") fd: Int): Boolean =
        startFront(checkNotNull(socksPort(File(configPath).readText())) { "No SOCKS port in $configPath" })

    fun startFront(socksPort: Int): Boolean = DesktopTunnel.relay(socksPort)

    @JvmStatic
    fun TProxyStopService(): Boolean {
        DesktopTunnel.stopRelay()
        return true
    }

    @JvmStatic
    fun TProxyIsRunning(): Boolean = DesktopTunnel.isRelaying

    @JvmStatic
    fun TProxyGetStats(): LongArray = DesktopTunnel.stats()

    internal fun socksPort(yaml: String): Int? = SOCKS_PORT.find(yaml)?.groupValues?.get(1)?.toIntOrNull()
}
