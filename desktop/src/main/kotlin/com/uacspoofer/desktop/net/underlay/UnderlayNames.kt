package com.uacspoofer.desktop.net.underlay

import java.io.DataInputStream
import java.io.IOException
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Proxy
import java.net.IDN
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.UnknownHostException
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.Selector
import java.nio.channels.SelectionKey
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

internal object UnderlayNames {
    fun install() {
        val service = Class.forName("java.net.InetAddress\$NameService")
        val field = InetAddress::class.java.getDeclaredField("nameService")
        val unsafe = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null) as sun.misc.Unsafe
        InetAddress.getLoopbackAddress() // The field is filled when the class is first used.
        @Suppress("DEPRECATION") val base = unsafe.staticFieldBase(field)
        @Suppress("DEPRECATION") val offset = unsafe.staticFieldOffset(field)
        val windows = checkNotNull(unsafe.getObject(base, offset)) { "Java has no name service" }
        val ours = Proxy.newProxyInstance(service.classLoader, arrayOf(service)) { proxy, method, arguments ->
            when {
                method.name == "lookupAllHostAddr" && Underlay.isBound && isInternetName(arguments[0] as String) ->
                    lookup(arguments[0] as String).toTypedArray()
                method.name == "lookupAllHostAddr" && isPublicName(arguments[0] as String) ->
                    lookupUnbound(arguments[0] as String) { (forward(windows, method.name, arguments) as Array<*>).map { it as InetAddress } }.toTypedArray()
                method.name == "getHostByAddr" && Underlay.isBound -> throw UnknownHostException()
                method.declaringClass == Any::class.java -> when (method.name) {
                    "hashCode" -> System.identityHashCode(proxy)
                    "equals" -> proxy === arguments[0]
                    else -> "UnderlayNames"
                }
                else -> forward(windows, method.name, arguments)
            }
        }
        unsafe.putObjectVolatile(base, offset, ours)
    }

    private fun forward(windows: Any, name: String, arguments: Array<Any?>): Any? {
        val target = when (name) {
            "lookupAllHostAddr" -> windowsLookup
            else -> windowsReverse
        }
        return try {
            target(windows, arguments[0])
        } catch (error: InvocationTargetException) {
            throw error.targetException
        }
    }

    private val trusted: java.lang.invoke.MethodHandles.Lookup by lazy {
        val unsafe = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe").apply { isAccessible = true }.get(null) as sun.misc.Unsafe
        val field = java.lang.invoke.MethodHandles.Lookup::class.java.getDeclaredField("IMPL_LOOKUP")
        @Suppress("DEPRECATION")
        unsafe.getObject(unsafe.staticFieldBase(field), unsafe.staticFieldOffset(field)) as java.lang.invoke.MethodHandles.Lookup
    }
    private val serviceClass = Class.forName("java.net.InetAddress\$NameService")
    private val windowsLookup: (Any, Any?) -> Any? by lazy {
        val handle = trusted.unreflect(serviceClass.getDeclaredMethod("lookupAllHostAddr", String::class.java))
        val call: (Any, Any?) -> Any? = { self, name -> handle.invokeWithArguments(self, name) }
        call
    }
    private val windowsReverse: (Any, Any?) -> Any? by lazy {
        val handle = trusted.unreflect(serviceClass.getDeclaredMethod("getHostByAddr", ByteArray::class.java))
        val call: (Any, Any?) -> Any? = { self, address -> handle.invokeWithArguments(self, address) }
        call
    }

    private fun isInternetName(host: String): Boolean = '.' in host.trimEnd('.') && !host.trimEnd('.').endsWith(".local", ignoreCase = true)

    private fun isPublicName(host: String): Boolean =
        isInternetName(host) && HOME_ENDINGS.none { host.trimEnd('.').endsWith(it, ignoreCase = true) }

    private const val A = 1
    private const val AAAA = 28
    private const val TIMEOUT_MS = 5_000L
    private val RESEND_MS = longArrayOf(1_000, 2_500)
    private val random = SecureRandom()
    private val HOME_ENDINGS = listOf(".localhost", ".localdomain", ".lan", ".home", ".corp", ".box", ".internal", ".home.arpa")

    private const val HEAD_START_MS = 1_500L

    private const val PUBLIC_MS = 4_000

    private const val LIMIT_MS = 12_000L
    private val MEMORY_S = 60L..86_400L
    private const val MEMORY_SIZE = 500

    private fun servers(vararg addresses: String) = addresses.map { InetSocketAddress(InetAddress.getByName(it), 53) }

    @Volatile internal var publicServers = servers("8.8.8.8", "1.1.1.1", "9.9.9.9")
    @Volatile internal var publicServers6 = servers("2001:4860:4860::8888", "2606:4700:4700::1111", "2620:fe::fe")

    private class Answer(val addresses: List<InetAddress>, val truncated: Boolean, val lifetimeS: Long)

    private class Reply(val usual: Boolean, val addresses: List<InetAddress>, val lifetimeS: Long, val problem: Exception?)

    private class Known(val addresses: List<InetAddress>, val until: Long)

    private val memory = ConcurrentHashMap<String, Known>()

    private val workers = Executors.newCachedThreadPool { Thread(it, "uac-names").apply { isDaemon = true } }

    @Throws(UnknownHostException::class)
    fun lookup(host: String): List<InetAddress> {
        val adapter = Underlay.current() ?: throw UnknownHostException("$host: no network below the tunnel")
        val types = listOfNotNull(A.takeIf { adapter.ipv4 != null }, AAAA.takeIf { adapter.ipv6 != null })
        val queries = types.associateWith { query(host, it) }
        val usual = {
            if (adapter.dnsServers.isEmpty()) throw IOException("the network has no DNS server")
            val found = ask(adapter, adapter.dnsServers.map { InetSocketAddress(it, 53) }, queries)
            types.flatMap { found[it].orEmpty() }
        }
        return answer(host, adapter, queries, { isPublicName(host) }, usual)
    }

    private fun lookupUnbound(host: String, windows: () -> List<InetAddress>): List<InetAddress> =
        answer(host, null, mapOf(A to query(host, A)), { Underlay.current()?.isVpn != true }, windows)

    private fun answer(host: String, adapter: Adapter?, queries: Map<Int, ByteArray>, mayAsk: () -> Boolean, usual: () -> List<InetAddress>): List<InetAddress> {
        val name = host.trimEnd('.').lowercase()
        memory[name]?.let { if (System.nanoTime() - it.until < 0) return it.addresses }
        val replies = LinkedBlockingQueue<Reply>()
        val tasks = mutableListOf<Future<*>>()
        fun start(isUsual: Boolean, work: () -> Pair<List<InetAddress>, Long>) {
            tasks += workers.submit {
                replies += try {
                    work().let { Reply(isUsual, it.first, it.second, null) }
                } catch (error: Exception) {
                    Reply(isUsual, emptyList(), 0, error)
                }
            }
        }
        var waiting = 0
        var asked = false
        fun askPublic() {
            if (asked) return
            asked = true
            if (!mayAsk()) return
            val servers = if (adapter != null && adapter.ipv4 == null) publicServers6 else publicServers
            waiting = servers.size
            servers.forEach { server -> start(false) { askPublic(adapter, server, queries) } }
        }

        val began = System.nanoTime()
        var first: Reply? = null
        try {
            start(true) { usual() to 0L }
            while (first == null || !asked || waiting > 0) {
                val left = (if (asked) LIMIT_MS else HEAD_START_MS) - (System.nanoTime() - began) / 1_000_000
                val reply = if (left > 0) replies.poll(left, TimeUnit.MILLISECONDS) else null
                val isTrue = reply != null && reply.addresses.isNotEmpty() && reply.addresses.all(::isPublic)
                when {
                    reply == null -> if (asked) break else askPublic()
                    reply.usual -> {
                        if (isTrue) return reply.addresses
                        first = reply
                        askPublic()
                    }
                    else -> {
                        waiting--
                        if (isTrue) {
                            if (memory.size >= MEMORY_SIZE) memory.clear()
                            memory[name] = Known(reply.addresses, System.nanoTime() + reply.lifetimeS.coerceIn(MEMORY_S) * 1_000_000_000)
                            return reply.addresses
                        }
                    }
                }
            }
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw UnknownHostException("$host: interrupted")
        } finally {
            tasks.forEach { it.cancel(true) }
        }
        first?.addresses?.ifEmpty { null }?.let { return it }
        val problem = first?.problem
        if (problem is UnknownHostException) throw problem
        throw UnknownHostException(if (problem == null) host else "$host: ${problem.message}").apply { problem?.let(::initCause) }
    }

    private fun askPublic(adapter: Adapter?, server: InetSocketAddress, queries: Map<Int, ByteArray>): Pair<List<InetAddress>, Long> {
        var problem: IOException? = null
        val answers = queries.mapNotNull { (type, query) ->
            try {
                overTcp(adapter, server, query, type, PUBLIC_MS)
            } catch (error: IOException) {
                problem = error
                null
            }
        }
        if (answers.isEmpty()) throw problem ?: IOException("nothing to ask")
        return answers.flatMap { it.addresses } to answers.minOf { it.lifetimeS }
    }

    internal fun isPublic(address: InetAddress): Boolean {
        val bytes = address.address.map { it.toInt() and 0xff }
        fun starts(vararg prefix: Int) = prefix.indices.all { bytes[it] == prefix[it] }
        if (address is Inet4Address) {
            val (a, b) = bytes
            return !(
                a == 0 || a == 10 || a == 127 || a >= 224 || (a == 100 && b in 64..127) || (a == 169 && b == 254) ||
                    (a == 172 && b in 16..31) || (a == 192 && b == 168) || (a == 198 && b in 18..19)
                )
        }
        if (starts(0x20, 0x01, 0x41, 0x88, 0x00, 0x02, 0x06, 0x00)) return false
        // Made by a network without IPv4 for IPv4 servers.
        return bytes[0] and 0xe0 == 0x20 || starts(0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0)
    }
    private fun query(host: String, type: Int): ByteArray {
        val labels = IDN.toASCII(host.trimEnd('.'), IDN.ALLOW_UNASSIGNED).split('.')
        if (labels.any { it.isEmpty() || it.length > 63 } || labels.sumOf { it.length + 1 } > 254) throw UnknownHostException(host)
        val out = ByteBuffer.allocate(512)
        out.putShort(random.nextInt(0x10000).toShort()).putShort(0x0100).putShort(1).putShort(0).putShort(0).putShort(0)
        for (label in labels) out.put(label.length.toByte()).put(label.toByteArray(Charsets.US_ASCII))
        out.put(0).putShort(type.toShort()).putShort(1)
        return out.array().copyOf(out.position())
    }

    private fun ask(adapter: Adapter, servers: List<InetSocketAddress>, queries: Map<Int, ByteArray>): Map<Int, List<InetAddress>> {
        val done = HashMap<Int, List<InetAddress>>()
        val started = System.nanoTime()
        fun elapsed() = (System.nanoTime() - started) / 1_000_000L
        var problem: IOException? = null
        Selector.open().use { selector ->
            val channels = servers.mapNotNull { server ->
                val channel = DatagramChannel.open()
                try {
                    if (!server.address.isLoopbackAddress) channel.bind(InetSocketAddress(sourceFor(adapter, server.address), 0))
                    channel.connect(server)
                    channel.configureBlocking(false)
                    channel.register(selector, SelectionKey.OP_READ, server)
                    channel
                } catch (error: IOException) {
                    channel.close()
                    problem = error
                    null
                }
            }
            try {
                fun send() = channels.forEach { channel ->
                    for ((type, query) in queries) if (type !in done) {
                        try {
                            channel.write(ByteBuffer.wrap(query))
                        } catch (error: IOException) {
                            problem = error
                        }
                    }
                }
                if (channels.isEmpty()) throw problem ?: IOException("no DNS server can be reached")
                send()
                var resends = 0
                val buffer = ByteBuffer.allocate(4096)
                while (done.size < queries.size && elapsed() < TIMEOUT_MS) {
                    val next = RESEND_MS.getOrNull(resends) ?: TIMEOUT_MS
                    selector.select((next - elapsed()).coerceAtLeast(1))
                    if (Thread.currentThread().isInterrupted) throw IOException("interrupted")
                    if (elapsed() >= next && resends < RESEND_MS.size) {
                        resends++
                        send()
                    }
                    for (key in selector.selectedKeys()) {
                        buffer.clear()
                        try {
                            if ((key.channel() as DatagramChannel).read(buffer) <= 0) continue
                        } catch (error: IOException) {
                            problem = error
                            continue
                        }
                        val packet = buffer.array().copyOf(buffer.position())
                        for ((type, query) in queries) {
                            if (type in done) continue
                            val answer = parse(packet, query, type) ?: continue
                            done[type] = if (!answer.truncated) answer.addresses else try {
                                overTcp(adapter, key.attachment() as InetSocketAddress, query, type, 3_000).addresses
                            } catch (_: IOException) {
                                emptyList() // The other type may have a good answer.
                            }
                        }
                    }
                    selector.selectedKeys().clear()
                }
            } finally {
                channels.forEach { it.close() }
            }
        }
        if (done.isEmpty()) throw problem ?: IOException("no DNS server answered")
        return done
    }

    private fun sourceFor(adapter: Adapter, server: InetAddress): InetAddress =
        (if (server is java.net.Inet4Address) adapter.ipv4 else adapter.ipv6) ?: throw IOException("no address towards ${server.hostAddress}")

    private fun overTcp(adapter: Adapter?, server: InetSocketAddress, query: ByteArray, type: Int, limitMs: Int): Answer = Socket().use { socket ->
        if (adapter != null && !server.address.isLoopbackAddress) socket.bind(InetSocketAddress(sourceFor(adapter, server.address), 0))
        socket.soTimeout = limitMs
        socket.connect(server, limitMs)
        socket.getOutputStream().write(byteArrayOf((query.size shr 8).toByte(), query.size.toByte()) + query)
        val input = DataInputStream(socket.getInputStream())
        val packet = ByteArray(input.readUnsignedShort()).also(input::readFully)
        parse(packet, query, type) ?: throw IOException("no usable DNS answer")
    }

    private fun parse(packet: ByteArray, query: ByteArray, type: Int): Answer? = try {
        val data = ByteBuffer.wrap(packet)
        val id = data.short
        val flags = data.short.toInt()
        val code = flags and 0x0f
        val questions = data.short.toInt()
        val answers = data.short.toInt() and 0xffff
        data.position(12)
        val sameQuestion = packet.size >= query.size && (12 until query.size).all { lower(packet[it]) == lower(query[it]) }
        when {
            id != ByteBuffer.wrap(query).short || flags and 0x8000 == 0 || questions != 1 || !sameQuestion -> null
            code != 0 && code != 3 -> null
            flags and 0x0200 != 0 -> Answer(emptyList(), truncated = true, lifetimeS = 0)
            else -> {
                data.position(query.size)
                var lifetimeS = MEMORY_S.last
                Answer(
                    (0 until answers).mapNotNull {
                        skipName(data)
                        val kind = data.short.toInt()
                        data.short
                        lifetimeS = minOf(lifetimeS, data.int.toLong() and 0xffffffffL)
                        val value = ByteArray(data.short.toInt() and 0xffff).also(data::get)
                        if (kind == type && value.size == (if (type == A) 4 else 16)) InetAddress.getByAddress(value) else null
                    },
                    truncated = false,
                    lifetimeS = lifetimeS,
                )
            }
        }
    } catch (_: java.nio.BufferUnderflowException) {
        null
    }

    private fun lower(byte: Byte): Int = if (byte in 'A'.code.toByte()..'Z'.code.toByte()) byte + 32 else byte.toInt()

    private fun skipName(data: ByteBuffer) {
        while (true) {
            val length = data.get().toInt() and 0xff
            if (length == 0) return
            if (length >= 0xc0) {
                data.get()
                return
            }
            if (data.remaining() < length) throw java.nio.BufferUnderflowException()
            data.position(data.position() + length)
        }
    }
}
