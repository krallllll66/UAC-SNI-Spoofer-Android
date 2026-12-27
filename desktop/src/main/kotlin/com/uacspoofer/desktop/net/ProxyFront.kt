package com.uacspoofer.desktop.net

import java.io.IOException
import java.net.BindException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.ServerSocketChannel
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentLinkedQueue

internal class ProxyFront(
    private val isBlocked: (String) -> Boolean,
    private val limits: Limits = Limits(),
    private val onError: (Throwable) -> Unit = {},
) : AutoCloseable {
    data class Limits(
        val requestMs: Long = 120_000,
        val holdMs: Long = 20_000,
        val connectMs: Long = 120_000,
        val idleMs: Long = 300_000,
        val halfClosedMs: Long = 60_000,
    )

    @Volatile
    var port = 0
        private set

    @Volatile
    var connections = 0
        private set

    private val sweepMs = limits.run { minOf(minOf(requestMs, holdMs, connectMs), minOf(idleMs, halfClosedMs, REFUSED_MS)) / 4 }
        .coerceAtLeast(20)

    // Written by the front thread only.
    @Volatile private var txPackets = 0L
    @Volatile private var txBytes = 0L
    @Volatile private var rxPackets = 0L
    @Volatile private var rxBytes = 0L

    private var loop: Loop? = null

    val isOpen: Boolean
        @Synchronized get() = loop?.thread?.isAlive == true

    @Synchronized
    fun open(wanted: Int): Int {
        if (isOpen) return port
        val server = listen(wanted)
        val next = Loop(server)
        port = (server.localAddress as InetSocketAddress).port
        loop = next
        next.thread.start()
        return port
    }

    private fun listen(wanted: Int): ServerSocketChannel {
        val candidates = (if (wanted == 0) emptyList() else (0 until 10).map { wanted + it }.filter { it <= 65_535 }) + 0
        var last: IOException? = null
        for (candidate in candidates) {
            val server = ServerSocketChannel.open()
            try {
                return server.bind(InetSocketAddress(LOOPBACK, candidate), 512)
            } catch (error: IOException) {
                server.close()
                last = error
            }
        }
        throw last ?: BindException("no local port")
    }

    @Synchronized
    fun attach(socksPort: Int) = command {
        txPackets = 0L
        txBytes = 0L
        rxPackets = 0L
        rxBytes = 0L
        useEngine(socksPort)
    }

    @Synchronized
    fun detach(hold: Boolean = true) = command {
        useEngine(0, hold)
        txPackets = 0L
        txBytes = 0L
        rxPackets = 0L
        rxBytes = 0L
    }

    private fun command(action: Loop.() -> Unit) {
        loop?.run(action)
    }

    fun stats(): LongArray = longArrayOf(txPackets, txBytes, rxPackets, rxBytes)

    fun heldBytes(): Long {
        var held = 0L
        command { held = links.sumOf { it.held() } }
        return held
    }

    @Synchronized
    override fun close() {
        val ending = loop ?: return
        loop = null
        port = 0
        ending.stop()
    }

    private fun countUp(bytes: Int) {
        val packets = (bytes + SEGMENT - 1) / SEGMENT
        val answers = (packets + 1) / 2
        txPackets += packets
        txBytes += bytes + packets * HEADER
        rxPackets += answers
        rxBytes += answers * HEADER
    }

    private fun countDown(bytes: Int) {
        val packets = (bytes + SEGMENT - 1) / SEGMENT
        val answers = (packets + 1) / 2
        rxPackets += packets
        rxBytes += bytes + packets * HEADER
        txPackets += answers
        txBytes += answers * HEADER
    }

    private inner class Loop(private val server: ServerSocketChannel) {
        val links = LinkedHashSet<Link>()
        val selector: Selector = Selector.open()
        val buffer: ByteBuffer = ByteBuffer.allocateDirect(128 * 1024)
        val thread = Thread(::serve, "uac-front").apply { isDaemon = true }
        private val commands = ConcurrentLinkedQueue<() -> Unit>()

        var enginePort = 0

        var hold = true

        @Volatile
        private var running = true

        init {
            server.configureBlocking(false)
            server.register(selector, SelectionKey.OP_ACCEPT)
        }

        fun run(action: Loop.() -> Unit) {
            val done = java.util.concurrent.CountDownLatch(1)
            commands += {
                try {
                    action()
                } finally {
                    done.countDown()
                }
            }
            selector.wakeup()
            while (!done.await(1, java.util.concurrent.TimeUnit.SECONDS)) if (!thread.isAlive) return
        }

        fun stop() {
            running = false
            selector.wakeup()
            if (Thread.currentThread() !== thread) thread.join(5_000)
        }

        fun useEngine(socksPort: Int, hold: Boolean = true) {
            links.toList().forEach { it.engineChanged() }
            enginePort = socksPort
            this.hold = hold
            links.toList().forEach { guarded(it) { it.callEngine() } }
        }

        private fun serve() {
            try {
                var sweepAt = 0L
                while (running) {
                    if (links.isEmpty()) {
                        selector.select()
                    } else {
                        selector.select(maxOf(1L, sweepAt - now()))
                    }
                    while (true) (commands.poll() ?: break)()
                    if (!running) break
                    val ready = selector.selectedKeys()
                    for (key in ready) {
                        if (!key.isValid) continue
                        val link = key.attachment() as Link?
                        if (link == null) accept() else guarded(link) { link.ready(key) }
                    }
                    ready.clear()
                    if (now() >= sweepAt) {
                        links.toList().forEach { guarded(it) { it.checkTime() } }
                        sweepAt = now() + sweepMs
                    }
                    connections = links.size
                }
            } catch (error: Throwable) {
                onError(error)
            } finally {
                links.toList().forEach { it.close(broken = true) }
                runCatching { server.close() }
                runCatching { selector.close() }
                connections = 0
                // Whoever waits for a command must not wait forever.
                while (true) (commands.poll() ?: break).let { runCatching(it) }
            }
        }

        private inline fun guarded(link: Link, action: () -> Unit) {
            try {
                action()
            } catch (_: IOException) {
                link.close(broken = true)
            } catch (error: Throwable) {
                onError(error)
                link.close(broken = true)
            }
        }

        private fun accept() {
            while (true) {
                val client = try {
                    server.accept()
                } catch (error: IOException) {
                    onError(error)
                    null
                } ?: return
                try {
                    client.configureBlocking(false)
                    client.setOption(StandardSocketOptions.TCP_NODELAY, true)
                    links += Link(this, client)
                } catch (error: IOException) {
                    client.close()
                }
            }
        }

        fun now(): Long = System.nanoTime() / 1_000_000
    }

    private enum class Phase { REQUEST, WAIT_ENGINE, CONNECT, GREETING, ANSWER, RELAY, REFUSED }

    private enum class Speech { HTTP_CONNECT, HTTP_PLAIN, SOCKS5, SOCKS4 }

    private inner class Link(private val loop: Loop, private val client: SocketChannel) {
        private val clientKey = client.register(loop.selector, SelectionKey.OP_READ, this)
        private var engine: SocketChannel? = null
        private var engineKey: SelectionKey? = null

        private var phase = Phase.REQUEST
        private var speech = Speech.HTTP_CONNECT
        private var destination = Destination("", 0)
        private var greeted = false

        private var command = CONNECT

        private val fromClient = Bytes()
        private val fromEngine = Bytes()
        private val toClient = Bytes()
        private val toEngine = Bytes()

        private var bodyLeft = 0L
        private var chunks: ChunkScanner? = null
        private var raw = false
        private var upgrade: UpgradeAnswer? = null

        private var clientDone = false
        private var engineDone = false
        private var clientTold = false
        private var engineTold = false
        private var open = true
        private var changedAt = loop.now()

        fun held(): Long = (toClient.size + toEngine.size + fromClient.size).toLong()

        fun ready(key: SelectionKey) {
            if (key === clientKey) {
                if (key.isWritable) flush(client, toClient)
                if (open && key.isValid && key.isReadable) readClient()
            } else if (key === engineKey) {
                if (key.isConnectable) connected()
                if (open && key.isValid && key.isWritable) flush(engine!!, toEngine)
                if (open && key.isValid && key.isReadable) readEngine()
            }
            settle()
        }

        // ---- the program's side

        private fun readClient() {
            val straight = phase == Phase.RELAY && speech != Speech.HTTP_PLAIN
            for (round in 0 until MAX_ROUNDS) {
                if (!open || !toEngine.isEmpty() && straight) return
                val buffer = loop.buffer
                buffer.clear()
                val n = client.read(buffer)
                if (n == 0) return
                changedAt = loop.now()
                if (n < 0) {
                    clientDone = true
                    val asked = when (phase) {
                        Phase.REQUEST -> false
                        Phase.WAIT_ENGINE, Phase.CONNECT, Phase.GREETING, Phase.ANSWER ->
                            speech == Speech.HTTP_PLAIN || !fromClient.isEmpty()
                        Phase.RELAY, Phase.REFUSED -> true
                    }
                    if (!asked) close(broken = false)
                    return
                }
                buffer.flip()
                when {
                    phase == Phase.REFUSED -> Unit
                    straight -> {
                        countUp(n)
                        send(engine!!, toEngine, buffer)
                    }
                    else -> {
                        fromClient.add(buffer)
                        if (phase == Phase.REQUEST || phase == Phase.RELAY) useClientBytes()
                        if (fromClient.size > HttpHead.MAX_BYTES * 2) return
                    }
                }
                if (n < buffer.capacity()) return
            }
        }

        private fun useClientBytes() {
            try {
                while (open && !fromClient.isEmpty()) {
                    if (phase == Phase.RELAY) {
                        if (!toEngine.isEmpty()) return
                        if (speech != Speech.HTTP_PLAIN || raw) {
                            pass(fromClient.size)
                            continue
                        }
                        if (bodyLeft > 0) {
                            pass(minOf(bodyLeft, fromClient.size.toLong()).toInt().also { bodyLeft -= it })
                            continue
                        }
                        val scanner = chunks
                        if (scanner != null) {
                            pass(scanner.scan(fromClient.data, fromClient.start, fromClient.size))
                            if (scanner.done) chunks = null
                        } else if (upgrade != null || !readHttp()) {
                            return
                        }
                        continue
                    }
                    if (phase != Phase.REQUEST) return
                    val understood = when (fromClient[0]) {
                        5 -> readSocks5()
                        4 -> readSocks4()
                        else -> readHttp()
                    }
                    if (!understood) return
                }
            } catch (error: BadRequest) {
                refuse(error.status)
            }
        }

        private fun pass(count: Int) {
            countUp(count)
            send(engine!!, toEngine, ByteBuffer.wrap(fromClient.data, fromClient.start, count))
            fromClient.drop(count)
        }

        private fun readHttp(): Boolean {
            while (!fromClient.isEmpty() && (fromClient[0] == 13 || fromClient[0] == 10)) {
                if (fromClient[0] == 13) {
                    if (fromClient.size < 2) return false
                    if (fromClient[1] != 10) break
                    fromClient.drop(1)
                }
                fromClient.drop(1)
            }
            if (fromClient.isEmpty()) return false
            val end = fromClient.endOfHead()
            if (end < 0) {
                if (fromClient.size > HttpHead.MAX_BYTES) throw BadRequest(431, "head too long")
                return false
            }
            val head = HttpHead.parse(String(fromClient.data, fromClient.start, end, Charsets.ISO_8859_1))
            fromClient.drop(end)
            speech = if (head.connect) Speech.HTTP_CONNECT else Speech.HTTP_PLAIN
            bodyLeft = head.length
            chunks = if (head.chunked) ChunkScanner() else null
            raw = false
            upgrade = if (head.upgrade) UpgradeAnswer() else null
            val same = phase == Phase.RELAY && !head.connect && head.destination == destination && !engineDone
            if (same) {
                countUp(head.bytes.size)
                send(engine!!, toEngine, ByteBuffer.wrap(head.bytes))
                return true
            }
            dropEngine()
            toEngine.add(ByteBuffer.wrap(head.bytes))
            go(head.destination)
            return true
        }

        private fun readSocks5(): Boolean {
            speech = Speech.SOCKS5
            if (!greeted) {
                if (fromClient.size < 2 || fromClient.size < 2 + fromClient[1]) return false
                val open = (0 until fromClient[1]).any { fromClient[2 + it] == 0 }
                fromClient.drop(2 + fromClient[1])
                greeted = true
                say(byteArrayOf(5, if (open) 0 else -1))
                if (!open) finish()
                return open
            }
            if (fromClient.size < 5) return false
            val address = when (fromClient[3]) {
                1 -> 4
                3 -> 1 + fromClient[4]
                4 -> 16
                else -> {
                    refuse(501, socks = 8)
                    return false
                }
            }
            if (fromClient.size < 6 + address) return false
            val at = fromClient.start + 4
            val host = when (fromClient[3]) {
                3 -> String(fromClient.data, at + 1, address - 1, Charsets.ISO_8859_1)
                else -> InetAddress.getByAddress(fromClient.data.copyOfRange(at, at + address)).hostAddress
            }
            val target = Destination(host, (fromClient[4 + address] shl 8) or fromClient[5 + address])
            command = fromClient[1]
            fromClient.drop(6 + address)
            when (command) {
                CONNECT -> go(target)
                UDP_ASSOCIATE, UDP_IN_TCP -> {
                    destination = target
                    phase = Phase.WAIT_ENGINE
                    callEngine()
                }
                else -> refuse(501, socks = 7)
            }
            return true
        }

        private fun readSocks4(): Boolean {
            speech = Speech.SOCKS4
            val user = fromClient.indexOf(0, from = 8)
            if (user < 0) {
                if (fromClient.size > 1_024) throw BadRequest(431, "user name")
                return false
            }
            val port = (fromClient[2] shl 8) or fromClient[3]
            val named = fromClient[4] == 0 && fromClient[5] == 0 && fromClient[6] == 0 && fromClient[7] != 0
            val end = if (named) fromClient.indexOf(0, from = user + 1) else user
            if (end < 0) {
                if (fromClient.size > 1_024) throw BadRequest(431, "host name")
                return false
            }
            val host = if (named) {
                String(fromClient.data, fromClient.start + user + 1, end - user - 1, Charsets.ISO_8859_1)
            } else {
                (4..7).joinToString(".") { fromClient[it].toString() }
            }
            val command = fromClient[1]
            fromClient.drop(end + 1)
            if (command != 1) refuse(501) else go(Destination(host, port))
            return true
        }

        private fun go(target: Destination) {
            destination = target
            val host = target.host.trimEnd('.').lowercase()
            if (host.isEmpty() || host.length > 255 || target.port == 0) return refuse(400)
            if (isBlocked(host)) return refuse(403)
            val own = host == "localhost" || host == "::1" || host == "0:0:0:0:0:0:0:1" || host.startsWith("127.")
            if (own && target.port == port) return refuse(403)
            phase = Phase.WAIT_ENGINE
            callEngine()
        }

        private fun refuse(status: Int, socks: Int = 0) {
            when (speech) {
                Speech.SOCKS5 -> say(byteArrayOf(5, (if (socks > 0) socks else SOCKS_ERRORS[status] ?: 1).toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
                Speech.SOCKS4 -> say(byteArrayOf(0, 0x5B, 0, 0, 0, 0, 0, 0))
                else -> say(
                    "HTTP/1.1 $status ${REASONS[status] ?: "Error"}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(),
                )
            }
            finish()
        }

        private fun finish() {
            dropEngine()
            fromClient.clear()
            phase = Phase.REFUSED
            changedAt = loop.now()
        }

        private fun say(reply: ByteArray) = send(client, toClient, ByteBuffer.wrap(reply))

        // ---- the engine's side

        fun callEngine() {
            if (phase != Phase.WAIT_ENGINE) return
            if (loop.enginePort == 0) {
                if (loop.hold) return
                refuse(503)
                return settle()
            }
            val channel = SocketChannel.open()
            engine = channel
            engineDone = false
            engineTold = false
            fromEngine.clear()
            channel.configureBlocking(false)
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true)
            phase = Phase.CONNECT
            changedAt = loop.now()
            val there = try {
                channel.connect(InetSocketAddress(LOOPBACK, loop.enginePort))
            } catch (_: IOException) {
                return refuse(502)
            }
            engineKey = channel.register(loop.selector, SelectionKey.OP_CONNECT, this)
            countUp(1)
            if (there) greetEngine()
            settle()
        }

        private fun connected() {
            val there = try {
                engine!!.finishConnect()
            } catch (_: IOException) {
                return refuse(502)
            }
            if (there) greetEngine()
        }

        private fun greetEngine() {
            phase = Phase.GREETING
            engine!!.write(ByteBuffer.wrap(byteArrayOf(5, 1, 0)))
        }

        private fun readEngine() {
            for (round in 0 until MAX_ROUNDS) {
                if (!open || !toClient.isEmpty()) return
                val channel = engine ?: return
                val buffer = loop.buffer
                buffer.clear()
                val n = channel.read(buffer)
                if (n == 0) return
                changedAt = loop.now()
                if (n < 0) {
                    if (phase != Phase.RELAY) return refuse(502)
                    engineDone = true
                    return
                }
                buffer.flip()
                if (phase == Phase.RELAY) {
                    countDown(n)
                    if (answerPassed(buffer)) return
                } else {
                    fromEngine.add(buffer)
                    readEngineAnswer()
                }
                if (n < buffer.capacity()) return
            }
        }

        private fun answerPassed(data: ByteBuffer): Boolean {
            val asked = upgrade
            asked?.read(data.duplicate())
            send(client, toClient, data)
            raw = asked?.accepted ?: return false
            upgrade = null
            useClientBytes()
            return true
        }

        private fun readEngineAnswer() {
            if (phase == Phase.GREETING) {
                if (fromEngine.size < 2) return
                if (fromEngine[0] != 5 || fromEngine[1] != 0) return refuse(502)
                fromEngine.drop(2)
                phase = Phase.ANSWER
                engine!!.write(ByteBuffer.wrap(destination.socksRequest(command)))
            }
            if (fromEngine.size < 5) return
            val length = when (fromEngine[3]) {
                1 -> 10
                3 -> 7 + fromEngine[4]
                4 -> 22
                else -> return refuse(502)
            }
            if (fromEngine[1] != 0) return refuse(502, socks = fromEngine[1])
            if (fromEngine.size < length) return
            val answer = fromEngine.data.copyOfRange(fromEngine.start, fromEngine.start + length)
            fromEngine.drop(length)
            phase = Phase.RELAY
            when (speech) {
                Speech.HTTP_CONNECT -> say(CONNECTED)
                Speech.SOCKS5 -> say(if (command == CONNECT) byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0) else answer)
                Speech.SOCKS4 -> say(byteArrayOf(0, 0x5A, 0, 0, 0, 0, 0, 0))
                Speech.HTTP_PLAIN -> Unit
            }
            if (!fromEngine.isEmpty()) {
                countDown(fromEngine.size)
                val early = ByteBuffer.wrap(fromEngine.data, fromEngine.start, fromEngine.size)
                fromEngine.clear()
                answerPassed(early)
            }
            if (!toEngine.isEmpty()) {
                countUp(toEngine.size)
                flush(engine!!, toEngine)
            }
            useClientBytes()
        }

        private fun dropEngine() {
            engineKey?.cancel()
            engineKey = null
            engine?.let { runCatching { it.close() } }
            engine = null
            toEngine.clear()
            fromEngine.clear()
        }

        fun engineChanged() {
            if (phase == Phase.REQUEST || phase == Phase.WAIT_ENGINE || phase == Phase.REFUSED) return
            close(broken = true)
        }

        // ---- both

        private fun send(channel: SocketChannel, waiting: Bytes, data: ByteBuffer) {
            if (waiting.isEmpty()) channel.write(data)
            if (data.hasRemaining()) waiting.add(data)
        }

        private fun flush(channel: SocketChannel, waiting: Bytes) {
            if (waiting.isEmpty()) return
            val sent = channel.write(ByteBuffer.wrap(waiting.data, waiting.start, waiting.size))
            waiting.drop(sent)
            if (sent > 0) changedAt = loop.now()
            if (waiting === toEngine && waiting.isEmpty() && phase == Phase.RELAY) useClientBytes()
        }

        private fun settle() {
            if (!open) return
            if (phase == Phase.REFUSED && toClient.isEmpty() && !clientTold) {
                clientTold = true
                client.shutdownOutput()
            }
            if (phase == Phase.REFUSED && clientTold && clientDone) return close(broken = false)
            if (phase == Phase.RELAY) {
                if (clientDone && !engineTold && toEngine.isEmpty() && fromClient.isEmpty()) {
                    engineTold = true
                    engine!!.shutdownOutput()
                }
                if (engineDone && toClient.isEmpty()) {
                    if (!clientTold) {
                        clientTold = true
                        client.shutdownOutput()
                    }
                    if (clientDone || speech == Speech.HTTP_PLAIN) return close(broken = false)
                }
            }
            var clientOps = 0
            val room = (phase != Phase.RELAY || toEngine.isEmpty()) && fromClient.size <= HttpHead.MAX_BYTES * 2
            if (!clientDone && room) clientOps = clientOps or SelectionKey.OP_READ
            if (!toClient.isEmpty()) clientOps = clientOps or SelectionKey.OP_WRITE
            clientKey.interestOps(clientOps)
            engineKey?.let { key ->
                var ops = 0
                if (phase == Phase.CONNECT) {
                    ops = SelectionKey.OP_CONNECT
                } else {
                    if (!engineDone && toClient.isEmpty()) ops = ops or SelectionKey.OP_READ
                    if (phase == Phase.RELAY && !toEngine.isEmpty()) ops = ops or SelectionKey.OP_WRITE
                }
                key.interestOps(ops)
            }
        }

        fun checkTime() {
            val silent = loop.now() - changedAt
            when (phase) {
                Phase.REQUEST -> if (silent > limits.requestMs) close(broken = false)
                Phase.WAIT_ENGINE -> if (silent > limits.holdMs) refuse(503)
                Phase.CONNECT, Phase.GREETING, Phase.ANSWER -> {
                    val limit = if (clientDone) minOf(limits.connectMs, limits.halfClosedMs) else limits.connectMs
                    if (silent > limit) refuse(504)
                }
                Phase.RELAY -> {
                    val limit = when {
                        clientDone || engineDone -> limits.halfClosedMs
                        command == UDP_ASSOCIATE -> Long.MAX_VALUE
                        else -> limits.idleMs
                    }
                    if (silent > limit) close(broken = false)
                }
                Phase.REFUSED -> if (silent > REFUSED_MS) close(broken = false)
            }
            settle()
        }

        fun close(broken: Boolean) {
            if (!open) return
            open = false
            dropEngine()
            if (broken) runCatching { client.setOption(StandardSocketOptions.SO_LINGER, 0) }
            clientKey.cancel()
            runCatching { client.close() }
            loop.links -= this
        }
    }

    private companion object {
        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        val CONNECTED = "HTTP/1.1 200 Connection established\r\n\r\n".toByteArray()
        const val CONNECT = 1
        const val UDP_ASSOCIATE = 3

        const val UDP_IN_TCP = 5
        const val REFUSED_MS = 5_000L
        const val SEGMENT = 1_360
        const val HEADER = 40

        const val MAX_ROUNDS = 4
        val REASONS = mapOf(
            400 to "Bad Request", 403 to "Forbidden", 431 to "Request Header Fields Too Large", 501 to "Not Implemented",
            502 to "Bad Gateway", 503 to "Service Unavailable", 504 to "Gateway Timeout", 505 to "HTTP Version Not Supported",
        )
        val SOCKS_ERRORS = mapOf(403 to 2, 502 to 5, 503 to 3, 504 to 4, 501 to 7)
    }
}

internal class Bytes {
    var data = NONE
        private set
    var start = 0
        private set
    private var end = 0
    val size get() = end - start

    fun isEmpty() = start == end

    operator fun get(index: Int): Int = data[start + index].toInt() and 0xff

    fun add(source: ByteBuffer) {
        val count = source.remaining()
        if (end + count > data.size) {
            val used = size
            val target = if (used + count > data.size) ByteArray(maxOf(used + count, minOf(data.size * 2, 256 * 1024), 512)) else data
            data.copyInto(target, 0, start, end)
            data = target
            start = 0
            end = used
        }
        source.get(data, end, count)
        end += count
    }

    fun drop(count: Int) {
        start += count
        if (start == end) clear()
    }

    fun clear() {
        data = NONE
        start = 0
        end = 0
    }

    fun indexOf(value: Int, from: Int): Int {
        for (index in from until size) if (this[index] == value) return index
        return -1
    }

    fun endOfHead(): Int {
        for (index in 3 until size) {
            if (this[index] == 10 && this[index - 1] == 13 && this[index - 2] == 10 && this[index - 3] == 13) return index + 1
        }
        return -1
    }

    private companion object {
        val NONE = ByteArray(0)
    }
}
