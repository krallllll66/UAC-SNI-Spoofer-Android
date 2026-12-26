package libv2ray

import com.uacspoofer.mobile.engine.tor.HevSocks5Tunnel

internal interface XrayFront {
    fun open(socksPort: Int): Boolean

    fun close()
}

internal object SystemFront : XrayFront {
    override fun open(socksPort: Int): Boolean = HevSocks5Tunnel.startFront(socksPort)

    override fun close() {
        HevSocks5Tunnel.TProxyStopService()
    }
}
