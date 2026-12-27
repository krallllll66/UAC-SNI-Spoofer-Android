package com.uacspoofer.desktop.net.underlay

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.DatagramSocketImpl
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketException
import java.net.SocketImpl
import java.net.SocketOption
import java.net.SocketOptions
import java.net.UnknownHostException
import java.nio.channels.ClosedChannelException
import java.nio.channels.DatagramChannel
import java.nio.channels.SocketChannel

internal object UnderlaySockets {
    private var installed = false

    @Synchronized
    fun install() {
        if (installed) return
        UnderlayNames.install()
        Socket.setSocketImplFactory { UnderlaySocketImpl() }
        @Suppress("DEPRECATION") // The only hook there is before the socket gets its address.
        DatagramSocket.setDatagramSocketImplFactory { UnderlayDatagramImpl() }
        installed = true
    }

    @Throws(IOException::class)
    fun source(remote: InetAddress): InetAddress? {
        if (!Underlay.isBound || !Underlay.isInternet(remote)) return null
        val adapter = Underlay.current() ?: throw SocketException("No network below the tunnel")
        return (if (remote is Inet4Address) adapter.ipv4 else adapter.ipv6)
            ?: throw SocketException("The network has no ${if (remote is Inet4Address) "IPv4" else "IPv6"}")
    }

    @Throws(IOException::class)
    fun protect(socket: Socket) {
        if (!Underlay.isBound || socket.channel == null || socket.isBound) return
        socket.bind(InetSocketAddress(anySource(), 0))
    }

    @Throws(IOException::class)
    fun anySource(): InetAddress =
        Underlay.current()?.let { it.ipv4 ?: it.ipv6 } ?: throw SocketException("No network below the tunnel")
}

private class UnderlaySocketImpl : SocketImpl() {
    private lateinit var channel: SocketChannel
    private val socket: Socket get() = channel.socket()

    override fun create(stream: Boolean) {
        if (!stream) throw SocketException("Only TCP")
        channel = SocketChannel.open()
    }

    override fun connect(host: String, port: Int) = connect(InetSocketAddress(host, port), 0)
    override fun connect(address: InetAddress, port: Int) = connect(InetSocketAddress(address, port), 0)

    override fun connect(address: SocketAddress, timeout: Int) {
        val remote = address as? InetSocketAddress ?: throw IllegalArgumentException("Unsupported address type")
        try {
            if (remote.isUnresolved) throw UnknownHostException(remote.hostString)
            val source = UnderlaySockets.source(remote.address)
            if (source != null) {
                if (!socket.isBound) {
                    socket.bind(InetSocketAddress(source, 0))
                } else if (socket.localAddress != source) {
                    throw SocketException("Bound to ${socket.localAddress.hostAddress}, which is not the network below the tunnel")
                }
            }
            socket.connect(remote, timeout)
        } catch (error: IOException) {
            close()
            throw asSocketError(error)
        }
        this.address = remote.address
        port = remote.port
        localport = socket.localPort
    }

    override fun bind(host: InetAddress, port: Int) {
        socket.bind(InetSocketAddress(host, port))
        localport = socket.localPort
    }

    private val input: InputStream by lazy {
        val from = socket.getInputStream()
        object : InputStream() {
            override fun read(): Int = guarded { from.read() }
            override fun read(b: ByteArray, off: Int, len: Int): Int = guarded { from.read(b, off, len) }
            override fun available(): Int = guarded { from.available() }
            override fun close() = this@UnderlaySocketImpl.close()
        }
    }

    private val output: OutputStream by lazy {
        val to = socket.getOutputStream()
        object : OutputStream() {
            override fun write(b: Int) = guarded { to.write(b) }
            override fun write(b: ByteArray, off: Int, len: Int) = guarded { to.write(b, off, len) }
            override fun close() = this@UnderlaySocketImpl.close()
        }
    }

    override fun getInputStream(): InputStream = input
    override fun getOutputStream(): OutputStream = output
    override fun available(): Int = input.available()
    override fun shutdownInput() = guarded { socket.shutdownInput() }
    override fun shutdownOutput() = guarded { socket.shutdownOutput() }
    override fun close() {
        if (::channel.isInitialized) channel.close()
    }

    override fun listen(backlog: Int) = throw SocketException("Not a server")
    override fun accept(s: SocketImpl) = throw SocketException("Not a server")
    override fun supportsUrgentData(): Boolean = true
    override fun sendUrgentData(data: Int) = guarded { socket.sendUrgentData(data) }

    override fun setOption(option: Int, value: Any) = guarded {
        when (option) {
            SocketOptions.TCP_NODELAY -> socket.tcpNoDelay = value as Boolean
            SocketOptions.SO_KEEPALIVE -> socket.keepAlive = value as Boolean
            SocketOptions.SO_REUSEADDR -> socket.reuseAddress = value as Boolean
            SocketOptions.SO_OOBINLINE -> socket.oobInline = value as Boolean
            SocketOptions.SO_TIMEOUT -> socket.soTimeout = value as Int
            SocketOptions.SO_SNDBUF -> socket.sendBufferSize = value as Int
            SocketOptions.SO_RCVBUF -> socket.receiveBufferSize = value as Int
            SocketOptions.IP_TOS -> socket.trafficClass = value as Int
            // "Off" arrives as a Boolean, "on" as the number of seconds.
            SocketOptions.SO_LINGER -> if (value is Int) socket.setSoLinger(true, value) else socket.setSoLinger(false, 0)
            else -> throw SocketException("Unsupported option $option")
        }
    }

    override fun getOption(option: Int): Any = guarded {
        when (option) {
            SocketOptions.TCP_NODELAY -> socket.tcpNoDelay
            SocketOptions.SO_KEEPALIVE -> socket.keepAlive
            SocketOptions.SO_REUSEADDR -> socket.reuseAddress
            SocketOptions.SO_OOBINLINE -> socket.oobInline
            SocketOptions.SO_TIMEOUT -> socket.soTimeout
            SocketOptions.SO_SNDBUF -> socket.sendBufferSize
            SocketOptions.SO_RCVBUF -> socket.receiveBufferSize
            SocketOptions.IP_TOS -> socket.trafficClass
            SocketOptions.SO_LINGER -> socket.soLinger
            SocketOptions.SO_BINDADDR -> socket.localAddress
            else -> throw SocketException("Unsupported option $option")
        }
    }

    override fun supportedOptions(): Set<SocketOption<*>> = channel.supportedOptions()
    override fun <T> setOption(name: SocketOption<T>, value: T) = guarded { channel.setOption(name, value); Unit }
    override fun <T> getOption(name: SocketOption<T>): T = guarded { channel.getOption(name) }

    private inline fun <T> guarded(block: () -> T): T = try {
        block()
    } catch (error: IOException) {
        throw asSocketError(error)
    }

    private fun asSocketError(error: IOException): IOException =
        if (error is ClosedChannelException) SocketException("Socket closed").apply { initCause(error) } else error
}

private class UnderlayDatagramImpl : DatagramSocketImpl() {
    private lateinit var channel: DatagramChannel
    private val socket: DatagramSocket get() = channel.socket()

    override fun create() {
        channel = DatagramChannel.open()
    }

    override fun bind(port: Int, address: InetAddress) {
        val local = if (Underlay.isBound && address.isAnyLocalAddress) UnderlaySockets.anySource() else address
        socket.bind(InetSocketAddress(local, port))
        localPort = socket.localPort
    }

    override fun connect(address: InetAddress, port: Int) = socket.connect(address, port)
    override fun disconnect() = socket.disconnect()
    override fun send(packet: DatagramPacket) = socket.send(packet)
    override fun receive(packet: DatagramPacket) = socket.receive(packet)
    override fun close() {
        if (::channel.isInitialized) channel.close()
    }

    override fun peek(address: InetAddress): Int = throw SocketException("Not supported")
    override fun peekData(packet: DatagramPacket): Int = throw SocketException("Not supported")
    override fun setTimeToLive(ttl: Int) = throw SocketException("Not supported")
    override fun getTimeToLive(): Int = throw SocketException("Not supported")

    @Deprecated("Deprecated in Java")
    override fun setTTL(ttl: Byte) = throw SocketException("Not supported")

    @Deprecated("Deprecated in Java")
    override fun getTTL(): Byte = throw SocketException("Not supported")
    override fun join(group: InetAddress) = throw SocketException("Not supported")
    override fun leave(group: InetAddress) = throw SocketException("Not supported")
    override fun joinGroup(group: SocketAddress, network: NetworkInterface?) = throw SocketException("Not supported")
    override fun leaveGroup(group: SocketAddress, network: NetworkInterface?) = throw SocketException("Not supported")

    override fun setOption(option: Int, value: Any) = when (option) {
        SocketOptions.SO_TIMEOUT -> socket.soTimeout = value as Int
        SocketOptions.SO_SNDBUF -> socket.sendBufferSize = value as Int
        SocketOptions.SO_RCVBUF -> socket.receiveBufferSize = value as Int
        SocketOptions.SO_REUSEADDR -> socket.reuseAddress = value as Boolean
        SocketOptions.SO_BROADCAST -> socket.broadcast = value as Boolean
        SocketOptions.IP_TOS -> socket.trafficClass = value as Int
        else -> throw SocketException("Unsupported option $option")
    }

    override fun getOption(option: Int): Any = when (option) {
        SocketOptions.SO_TIMEOUT -> socket.soTimeout
        SocketOptions.SO_SNDBUF -> socket.sendBufferSize
        SocketOptions.SO_RCVBUF -> socket.receiveBufferSize
        SocketOptions.SO_REUSEADDR -> socket.reuseAddress
        SocketOptions.SO_BROADCAST -> socket.broadcast
        SocketOptions.IP_TOS -> socket.trafficClass
        SocketOptions.SO_BINDADDR -> socket.localAddress
        else -> throw SocketException("Unsupported option $option")
    }
}
