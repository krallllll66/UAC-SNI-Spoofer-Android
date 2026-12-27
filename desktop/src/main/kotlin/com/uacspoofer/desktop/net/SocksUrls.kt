package com.uacspoofer.desktop.net

import java.io.BufferedInputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLConnection
import java.net.URLStreamHandler
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

internal object SocksUrls {
    private val java = listOf("http", "https").associateWith { URL("$it://localhost/") }
    private val doors = HashMap<Int, Door>()
    private var installed = false

    @Synchronized
    fun install() {
        if (installed) return
        URL.setURLStreamHandlerFactory { protocol -> java[protocol]?.let(::Handler) }
        installed = true
    }

    private class Handler(private val java: URL) : URLStreamHandler() {
        override fun getDefaultPort(): Int = java.defaultPort
        override fun openConnection(url: URL): URLConnection = original(url).openConnection()
        override fun openConnection(url: URL, proxy: Proxy): URLConnection = original(url).openConnection(throughDoor(proxy))

        private fun original(url: URL) = URL(java, url.toExternalForm())
    }

    private fun throughDoor(proxy: Proxy): Proxy {
        val address = proxy.address() as? InetSocketAddress
        if (proxy.type() != Proxy.Type.SOCKS || address == null || !isOwn(address.hostString)) return proxy
        val port = synchronized(doors) {
            val now = System.nanoTime()
            doors.values.filter { it.guests.get() == 0 && now - it.askedAt > UNUSED_NS }.forEach { doors.remove(it.enginePort)?.close() }
            doors.getOrPut(address.port) { Door(address.port) }.also { it.askedAt = now }.port
        }
        return Proxy(Proxy.Type.HTTP, InetSocketAddress(LOOPBACK, port))
    }

    private fun isOwn(host: String) = host.startsWith("127.") || host.equals("localhost", ignoreCase = true)

    private class Door(val enginePort: Int) {
        private val server = ServerSocket(0, 50, LOOPBACK)
        val port: Int = server.localPort
        val guests = AtomicInteger()
        var askedAt = 0L

        init {
            thread(isDaemon = true, name = "uac-requests-$enginePort") {
                while (true) {
                    val guest = try { server.accept() } catch (_: IOException) { break }
                    guests.incrementAndGet()
                    thread(isDaemon = true, name = "uac-request") {
                        try {
                            Visit(guest, enginePort).run()
                        } finally {
                            guests.decrementAndGet()
                        }
                    }
                }
            }
        }

        fun close() = server.close()
    }

    private class Visit(private val guest: Socket, private val enginePort: Int) {
        private val engine = Socket(Proxy.NO_PROXY)
        private val connected = CountDownLatch(1)

        fun run() {
            try {
                guest.tcpNoDelay = true
                val fromGuest = BufferedInputStream(guest.getInputStream())
                val head = HttpHead.parse(readHead(fromGuest))
                val fromEngine = try {
                    engine.connect(InetSocketAddress(LOOPBACK, enginePort), LOCAL_MS)
                    engine.tcpNoDelay = true
                    thread(isDaemon = true, name = "uac-request-up") { sendUp(fromGuest) }
                    ask(head.destination)
                } catch (error: IOException) {
                    if (head.connect) guest.getOutputStream().write("HTTP/1.1 502 ${error.message}\r\n\r\n".toByteArray())
                    return
                }
                if (head.connect) guest.getOutputStream().write(CONNECTED) else engine.getOutputStream().write(head.bytes)
                connected.countDown()
                fromEngine.copyTo(guest.getOutputStream())
            } catch (_: IOException) {
                // One side is gone, and the other one learns it below.
            } catch (_: BadRequest) {
                // Only Java itself comes here, and it writes proper requests.
            } finally {
                close()
            }
        }

        private fun sendUp(fromGuest: InputStream) {
            try {
                val buffer = ByteArray(16 * 1024)
                while (true) {
                    val count = fromGuest.read(buffer)
                    if (count < 0) break
                    connected.await()
                    engine.getOutputStream().write(buffer, 0, count)
                }
            } catch (_: IOException) {
            } finally {
                close()
            }
        }

        private fun ask(destination: Destination): InputStream {
            val input = DataInputStream(engine.getInputStream())
            val output = engine.getOutputStream()
            try {
                output.write(byteArrayOf(5, 1, 0))
                if (input.readByte().toInt() != 5 || input.readByte().toInt() != 0) throw IOException("The engine wants no SOCKS")
                output.write(destination.socksRequest())
                input.readByte()
                val reply = input.readUnsignedByte()
                if (reply != 0) throw IOException("The engine does not reach ${destination.host} (SOCKS $reply)")
                input.readByte()
                val address = when (input.readByte().toInt()) {
                    3 -> input.readUnsignedByte()
                    4 -> 16
                    else -> 4
                }
                input.readFully(ByteArray(address + 2))
            } catch (_: EOFException) {
                throw IOException("The engine hung up on ${destination.host}")
            }
            return input
        }

        private fun readHead(input: InputStream): String {
            val head = StringBuilder()
            while (!head.endsWith("\r\n\r\n")) {
                val next = input.read()
                if (next < 0 || head.length >= HttpHead.MAX_BYTES) throw EOFException()
                head.append(next.toChar())
            }
            return head.toString()
        }

        private fun close() {
            connected.countDown()
            runCatching { engine.close() }
            runCatching { guest.close() }
        }
    }

    private val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val CONNECTED = "HTTP/1.1 200 Connection established\r\n\r\n".toByteArray()

    private const val LOCAL_MS = 5_000
    private const val UNUSED_NS = 5 * 60_000_000_000L
}
