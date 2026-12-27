package android.net

import com.uacspoofer.desktop.net.underlay.UnderlaySockets
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketException
import java.net.URL
import java.net.URLConnection
import java.net.UnknownHostException
import javax.net.SocketFactory

class Network internal constructor(
    private val netId: Int,
    private val proxyPort: Int? = null,
    private val isCurrent: (Network) -> Boolean = { false },
) {
    val networkHandle: Long get() = (netId.toLong() shl 32) or HANDLE_MAGIC

    val socketFactory: SocketFactory = object : SocketFactory() {
        override fun createSocket(): Socket = Socket(proxy(Proxy.Type.SOCKS))

        override fun createSocket(host: String, port: Int): Socket = connected(
            if (proxyPort == null) InetSocketAddress(host, port) else InetSocketAddress.createUnresolved(host, port),
        )

        override fun createSocket(host: InetAddress, port: Int): Socket = connected(InetSocketAddress(host, port))

        override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket =
            throw SocketException("A local address cannot be chosen")

        override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket =
            throw SocketException("A local address cannot be chosen")

        private fun connected(address: InetSocketAddress): Socket = createSocket().also {
            try {
                it.connect(address)
            } catch (error: IOException) {
                it.close()
                throw error
            }
        }
    }

    fun openConnection(url: URL): URLConnection = url.openConnection(proxy(Proxy.Type.HTTP))

    fun openConnection(url: URL, proxy: Proxy): URLConnection {
        if (proxyPort == null) return url.openConnection(proxy)
        if (proxy != Proxy.NO_PROXY) throw IOException("The VPN network cannot use another proxy")
        return openConnection(url)
    }

    fun getAllByName(host: String): Array<InetAddress> {
        if (proxyPort != null) throw UnknownHostException("$host: the front resolves names itself")
        return InetAddress.getAllByName(host)
    }

    fun bindSocket(socket: Socket) {
        if (socket.isClosed) throw SocketException("Socket is closed")
        if (socket.isConnected) throw SocketException("Socket is connected")
        requireCurrent()
        UnderlaySockets.protect(socket)
    }

    fun bindSocket(socket: DatagramSocket) {
        if (socket.isClosed) throw SocketException("Socket is closed")
        if (socket.isConnected) throw SocketException("Socket is connected")
        requireCurrent()
    }

    private fun requireCurrent() {
        if (proxyPort != null || !isCurrent(this)) throw SocketException("Binding socket to network $netId failed")
    }

    private fun proxy(type: Proxy.Type): Proxy =
        if (proxyPort == null) Proxy.NO_PROXY else Proxy(type, InetSocketAddress("127.0.0.1", proxyPort))

    override fun equals(other: Any?): Boolean = other is Network && other.netId == netId
    override fun hashCode(): Int = netId * 11
    override fun toString(): String = netId.toString()

    companion object {
        private const val HANDLE_MAGIC = 0xcafed00dL

        @JvmStatic
        fun fromNetworkHandle(handle: Long): Network {
            require(handle > 0L && handle and 0xffffffffL == HANDLE_MAGIC) { "Not a network handle" }
            return Network((handle ushr 32).toInt())
        }
    }
}
