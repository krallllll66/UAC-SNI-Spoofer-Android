// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import java.io.InputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

internal const val DIRECT_RELAY_PORT = 10818

internal const val DIRECT_RELAY_STACK_BYTES = 192L * 1024

internal data class DirectExitWay(val socksPort: Int?, val blockUdpInXray: Boolean)

internal fun directExitWay(relayPort: Int?, exitPort: Int?, countryExit: Boolean): DirectExitWay =
    if (relayPort != null && exitPort != null) DirectExitWay(relayPort, false) else DirectExitWay(exitPort, countryExit)

internal fun directRestartNeeded(running: String?, wanted: String, coreRuns: Boolean): Boolean =
    !coreRuns || running == null || running != wanted

internal class DirectExitRelay(
    private val halfClosedMs: Long = HALF_CLOSED_MS,
    private val clientTakesMs: Long = CLIENT_TAKES_MS,
) {
    private class Target(val port: Int, val refuseUdp: Boolean)

    private class Run(val server: ServerSocket) {
        val sockets: MutableSet<Socket> = ConcurrentHashMap.newKeySet()
        val udp: MutableSet<Socket> = ConcurrentHashMap.newKeySet()
        @Volatile var open = true
        @Volatile var thread: Thread? = null
        private var sinkSocket: DatagramSocket? = null

        @Synchronized fun sink(): DatagramSocket? {
            if (!open) return null
            sinkSocket?.let { return it }
            val made = runCatching { DatagramSocket(InetSocketAddress(LOOPBACK, 0)) }.getOrNull() ?: return null
            runCatching { made.receiveBufferSize = 4 * 1024 }
            sinkSocket = made
            return made
        }

        @Synchronized fun closeSink() {
            runCatching { sinkSocket?.close() }
            sinkSocket = null
        }
    }

    private class UdpRequestWatch {
        private var position = 0
        private var greeting = 2
        private var done = false

        fun asksForUdp(data: ByteArray, size: Int): Boolean {
            if (done) return false
            for (index in 0 until size) {
                val value = data[index].toInt() and 0xff
                when {
                    position == 0 && value != 5 -> done = true
                    position == 1 -> greeting = 2 + value
                    position == greeting + 1 -> {
                        done = true
                        return value == CMD_UDP_ASSOCIATE
                    }
                }
                if (done) return false
                position++
            }
            return false
        }
    }

    @Volatile private var run: Run? = null
    @Volatile private var target = Target(0, false)

    val port: Int? get() = run?.server?.localPort

    @Synchronized
    fun start(listenPort: Int, targetPort: Int, refuseUdp: Boolean = false): Boolean {
        stop()
        if (listenPort < 0 || targetPort <= 0) return false
        val server = try {
            ServerSocket(listenPort, 256, LOOPBACK)
        } catch (_: Throwable) {
            return false
        }
        val current = Run(server)
        target = Target(targetPort, refuseUdp)
        val thread = Thread({ accept(current) }, "uac-direct-relay-accept")
        thread.isDaemon = true
        current.thread = thread
        try {
            thread.start()
        } catch (_: Throwable) {
            runCatching { server.close() }
            return false
        }
        run = current
        return true
    }

    fun setTarget(port: Int, refuseUdp: Boolean) {
        if (port <= 0) return
        val old = target
        target = Target(port, refuseUdp)
        if (old.port != port || refuseUdp != old.refuseUdp) {
            val current = run ?: return
            current.udp.toTypedArray().forEach { runCatching { it.close() } }
        }
    }

    @Synchronized
    fun stop() {
        val current = run ?: return
        run = null
        current.open = false
        runCatching { current.server.close() }
        current.closeSink()
        current.sockets.toTypedArray().forEach { runCatching { it.close() } }
        current.sockets.clear()
        current.udp.clear()
        val thread = current.thread
        if (thread != null && thread !== Thread.currentThread()) runCatching { thread.join(500L) }
    }

    private fun accept(current: Run) {
        var failures = 0
        while (current.open) {
            val client = try {
                current.server.accept()
            } catch (_: Throwable) {
                if (!current.open) break
                failures++
                runCatching { Thread.sleep(if (failures > ACCEPT_FAILURES) 1_000L else 50L) }
                continue
            }
            failures = 0
            val to = target
            runCatching {
                Thread(null, Runnable { handle(current, client, to) }, "uac-direct-relay", DIRECT_RELAY_STACK_BYTES).apply {
                    isDaemon = true
                    start()
                }
            }.onFailure { runCatching { client.close() } }
        }
    }

    private fun handle(current: Run, client: Socket, to: Target) {
        var backend: Socket? = null
        current.sockets.add(client)
        try {
            if (!current.open) return
            client.tcpNoDelay = true
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()
            val request = if (to.refuseUdp) (socksRequest(client, clientIn, clientOut) ?: return) else null
            if (request != null && (request[1].toInt() and 0xff) == CMD_UDP_ASSOCIATE) {
                swallowUdp(current, client, clientIn, clientOut, to)
                return
            }
            val remote = Socket()
            backend = remote
            current.sockets.add(remote)
            if (!current.open) return
            remote.tcpNoDelay = true
            remote.connect(InetSocketAddress(LOOPBACK, to.port), CONNECT_TIMEOUT_MS)
            val backendIn = remote.getInputStream()
            val backendOut = remote.getOutputStream()
            if (request != null) {
                remote.soTimeout = HANDSHAKE_TIMEOUT_MS
                backendOut.write(GREETING)
                backendOut.flush()
                val answer = readExact(backendIn, 2)
                if (answer[0] != SOCKS5 || answer[1] != NO_AUTH) return
                backendOut.write(request)
                backendOut.flush()
                remote.soTimeout = 0
                client.soTimeout = 0
            }
            splice(current, client, remote, clientIn, clientOut, backendIn, backendOut, to)
        } catch (_: Throwable) {
        } finally {
            current.sockets.remove(client)
            current.udp.remove(client)
            backend?.let {
                current.sockets.remove(it)
                current.udp.remove(it)
                runCatching { it.close() }
            }
            runCatching { client.close() }
        }
    }

    private fun swallowUdp(current: Run, client: Socket, input: InputStream, output: OutputStream, to: Target) {
        val sink = current.sink()
        if (sink == null) {
            output.write(COMMAND_NOT_SUPPORTED)
            output.flush()
            return
        }
        val port = sink.localPort
        output.write(byteArrayOf(SOCKS5, 0, 0, 1, 127, 0, 0, 1, (port shr 8).toByte(), port.toByte()))
        output.flush()
        current.udp.add(client)
        val now = target
        if (now.port != to.port || !now.refuseUdp) return
        client.soTimeout = 0
        val unused = ByteArray(64)
        while (input.read(unused) >= 0) Unit
    }

    private fun socksRequest(client: Socket, input: InputStream, output: OutputStream): ByteArray? {
        client.soTimeout = HANDSHAKE_TIMEOUT_MS
        val head = readExact(input, 2)
        if (head[0] != SOCKS5) return null
        val methods = readExact(input, head[1].toInt() and 0xff)
        if (NO_AUTH !in methods) {
            output.write(byteArrayOf(SOCKS5, 0xff.toByte()))
            output.flush()
            return null
        }
        output.write(byteArrayOf(SOCKS5, NO_AUTH))
        output.flush()
        val start = readExact(input, 4)
        val rest = when (start[3].toInt() and 0xff) {
            0x01 -> readExact(input, 6)
            0x04 -> readExact(input, 18)
            0x03 -> {
                val length = readExact(input, 1)
                length + readExact(input, (length[0].toInt() and 0xff) + 2)
            }
            else -> return null
        }
        return start + rest
    }

    private fun splice(
        current: Run, client: Socket, backend: Socket,
        clientIn: InputStream, clientOut: OutputStream, backendIn: InputStream, backendOut: OutputStream, to: Target,
    ) {
        val received = AtomicLong()
        val answered = CountDownLatch(1)
        val upload = Thread(null, Runnable {
            val watch = if (to.refuseUdp) null else UdpRequestWatch()
            var exitRefuses = false
            val clean = runCatching {
                val buffer = ByteArray(BUFFER_BYTES)
                while (true) {
                    val count = clientIn.read(buffer)
                    if (count < 0) break
                    if (count == 0) continue
                    if (watch != null && watch.asksForUdp(buffer, count)) {
                        current.udp.add(client)
                        current.udp.add(backend)
                        val now = target
                        if (now.port != to.port || now.refuseUdp) error("the target moved")
                    }
                    exitRefuses = true
                    backendOut.write(buffer, 0, count)
                    backendOut.flush()
                    exitRefuses = false
                }
            }.isSuccess
            if (exitRefuses && !runCatching { discard(client, clientIn, received, answered) }.getOrDefault(false)) {
                runCatching { client.close() }
                runCatching { backend.close() }
            }
            if (clean || exitRefuses) {
                if (clean) runCatching { backend.shutdownOutput() }
                var seen = received.get()
                while (!runCatching { answered.await(halfClosedMs, TimeUnit.MILLISECONDS) }.getOrDefault(true)) {
                    val now = received.get()
                    if (now == seen) {
                        runCatching { client.close() }
                        runCatching { backend.close() }
                        break
                    }
                    seen = now
                }
            } else {
                runCatching { backend.close() }
                runCatching { client.close() }
            }
        }, "uac-direct-relay-up", DIRECT_RELAY_STACK_BYTES)
        upload.isDaemon = true
        upload.start()
        var clientFails = false
        val whole = runCatching {
            val buffer = ByteArray(BUFFER_BYTES)
            while (true) {
                val count = backendIn.read(buffer)
                if (count < 0) break
                if (count == 0) continue
                clientFails = true
                clientOut.write(buffer, 0, count)
                clientOut.flush()
                clientFails = false
                received.addAndGet(count.toLong())
            }
        }.isSuccess
        val broken = !whole && !clientFails
        if (broken) {
            reset(client)
            runCatching { backend.close() }
        }
        answered.countDown()
        if (!broken) runCatching { client.shutdownOutput() }
        runCatching { upload.join(UPLOAD_GRACE_MS) }
    }

    private fun discard(client: Socket, input: InputStream, received: AtomicLong, answered: CountDownLatch): Boolean {
        val unused = ByteArray(BUFFER_BYTES)
        var over = false
        var seen = received.get()
        var since = System.nanoTime()
        client.soTimeout = DISCARD_STEP_MS
        while (true) {
            try {
                if (input.read(unused) < 0) return true
            } catch (_: SocketTimeoutException) {
            }
            val now = System.nanoTime()
            val count = received.get()
            if (!over && answered.count == 0L) {
                over = true
                since = now
            } else if (!over && count != seen) {
                seen = count
                since = now
            } else if (now - since >= TimeUnit.MILLISECONDS.toNanos(if (over) clientTakesMs else halfClosedMs)) {
                return over
            }
        }
    }

    private fun reset(socket: Socket) {
        runCatching { socket.setSoLinger(true, 0) }
        runCatching { socket.close() }
    }

    private fun readExact(input: InputStream, count: Int): ByteArray {
        val buffer = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(buffer, offset, count - offset)
            if (read <= 0) error("socks eof")
            offset += read
        }
        return buffer
    }

    private companion object {
        const val SOCKS5: Byte = 5
        const val NO_AUTH: Byte = 0
        const val CMD_UDP_ASSOCIATE = 0x03
        const val CONNECT_TIMEOUT_MS = 3_000
        const val HANDSHAKE_TIMEOUT_MS = 10_000
        const val UPLOAD_GRACE_MS = 30_000L
        const val HALF_CLOSED_MS = 60_000L
        const val CLIENT_TAKES_MS = 2_000L
        const val DISCARD_STEP_MS = 250
        const val BUFFER_BYTES = 16 * 1024
        const val ACCEPT_FAILURES = 5
        val GREETING = byteArrayOf(5, 1, 0)
        val COMMAND_NOT_SUPPORTED = byteArrayOf(5, 7, 0, 1, 0, 0, 0, 0, 0, 0)
        val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    }
}
