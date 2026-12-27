package com.uacspoofer.mobile.engine.pow

import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.coroutines.resume
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext

internal object PowPathProbe {
    private data class ProbeTarget(val host: String, val http: String)

    private val TARGETS = listOf(
        ProbeTarget(
            "www.gstatic.com",
            "GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: keep-alive\r\n\r\n",
        ),
        ProbeTarget(
            "cloudflare.com",
            "GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: keep-alive\r\n\r\n",
        ),
        ProbeTarget(
            "www.google.com",
            "GET /generate_204 HTTP/1.1\r\nHost: www.google.com\r\nConnection: keep-alive\r\n\r\n",
        ),
    )

    private val WITNESSES = listOf(
        TARGETS.first(),
        ProbeTarget(
            "www.msftconnecttest.com",
            "GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n",
        ),
    )

    fun verifyManualHttps(port: Int): String {
        val proxy = java.net.Proxy(java.net.Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
        return try {
            val connection = java.net.URL("https://speed.cloudflare.com/__down?bytes=1").openConnection(proxy)
                as javax.net.ssl.HttpsURLConnection
            try {
                connection.connectTimeout = 4000
                connection.readTimeout = 4000
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                val status = connection.responseCode
                if (status == 200 && connection.inputStream.use { it.read() } >= 0) "HTTP 200, body received"
                else "failed (HTTP $status or empty body)"
            } finally {
                connection.disconnect()
            }
        } catch (error: Exception) {
            "failed (${error.javaClass.simpleName}, cause=${error.cause?.javaClass?.simpleName ?: "unknown"})"
        }
    }

    private const val EXTRA_READ_BYTES = 4 * 1024

    suspend fun measureMs(
        socksPort: Int,
        timeoutMs: Int = PowQualityPolicy.PROBE_TIMEOUT_MS,
    ): Long = withContext(Dispatchers.IO) {
        val started = nowMs()
        val results = Channel<Long>(TARGETS.size)
        TARGETS.forEach { target ->
            launch { results.send(measureSingleTargetMs(socksPort, timeoutMs, target)) }
        }
        val successes = mutableListOf<Long>()
        for (attempt in TARGETS) {
            results.receive().takeIf { it > 0L }?.let(successes::add)
            if (successes.size == 2) break
        }
        coroutineContext.cancelChildren()
        if (successes.size < 2) return@withContext -1L
        successes.sort()
        val median = successes[successes.size / 2]
        val wall = (nowMs() - started).coerceAtLeast(1L)
        minOf(median, wall).coerceAtLeast(1L)
    }

    suspend fun measureMsLite(
        socksPort: Int,
        timeoutMs: Int = PowQualityPolicy.PROBE_TIMEOUT_MS,
    ): Long = withContext(Dispatchers.IO) {
        val sample = measureSingleTargetMs(socksPort, timeoutMs, TARGETS.first(), drainBody = false)
        if (sample > 0L) sample else -1L
    }

    suspend fun measureMsEither(socksPort: Int, timeoutMs: Int): Long = withContext(Dispatchers.IO) {
        val answers = Channel<Long>(WITNESSES.size)
        WITNESSES.forEach { site ->
            launch { answers.send(measureSingleTargetMs(socksPort, timeoutMs, site, drainBody = false)) }
        }
        var answer = -1L
        for (site in WITNESSES) {
            answer = answers.receive()
            if (answer > 0L) break
        }
        coroutineContext.cancelChildren()
        answer
    }

    suspend fun warmMapDns(socksPort: Int): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val jobs = TARGETS.take(2).map { target ->
                async { measureSingleTargetMs(socksPort, PowQualityPolicy.DNS_WARM_TIMEOUT_MS, target) }
            }
            val results = jobs.awaitAll()
            results.count { it > 0L } >= 1
        }.getOrDefault(false)
    }

    private suspend fun measureSingleTargetMs(
        socksPort: Int,
        timeoutMs: Int,
        target: ProbeTarget,
        drainBody: Boolean = true,
    ): Long = suspendCancellableCoroutine { waiting ->
        val socket = Socket()
        waiting.invokeOnCancellation { runCatching { socket.close() } }
        Dispatchers.IO.asExecutor().execute { waiting.resume(exchange(socket, socksPort, timeoutMs, target, drainBody)) }
    }

    private fun exchange(
        socket: Socket,
        socksPort: Int,
        timeoutMs: Int,
        target: ProbeTarget,
        drainBody: Boolean,
    ): Long {
        val started = nowMs()
        val ok = runCatching {
            socket.use { sock ->
                sock.tcpNoDelay = true
                sock.soTimeout = timeoutMs
                sock.connect(InetSocketAddress("127.0.0.1", socksPort), timeoutMs)
                val input = sock.getInputStream()
                val output = sock.getOutputStream()
                output.write(byteArrayOf(0x05, 0x01, 0x00))
                output.flush()
                val auth = readExact(input, 2)
                if (auth[0] != 0x05.toByte() || auth[1] != 0x00.toByte()) {
                    error("socks auth")
                }
                val host = target.host.toByteArray(Charsets.US_ASCII)
                val request = ByteArray(7 + host.size)
                request[0] = 0x05
                request[1] = 0x01
                request[2] = 0x00
                request[3] = 0x03
                request[4] = host.size.toByte()
                System.arraycopy(host, 0, request, 5, host.size)
                val portAt = 5 + host.size
                request[portAt] = 0x00
                request[portAt + 1] = 0x50
                output.write(request)
                output.flush()
                val head = readExact(input, 4)
                if (head[1] != 0x00.toByte()) error("socks connect")
                when (head[3].toInt() and 0xff) {
                    0x01 -> readExact(input, 6)
                    0x04 -> readExact(input, 18)
                    0x03 -> {
                        val len = readExact(input, 1)
                        readExact(input, (len[0].toInt() and 0xff) + 2)
                    }
                    else -> error("socks atyp")
                }
                output.write(target.http.toByteArray(Charsets.US_ASCII))
                output.flush()
                val buffer = ByteArray(96 + EXTRA_READ_BYTES)
                var totalRead = 0
                var firstChunkMs = -1L
                val deadline = nowMs() + timeoutMs
                while (totalRead < 96 && nowMs() < deadline) {
                    val n = input.read(buffer, totalRead, 96 - totalRead)
                    if (n <= 0) break
                    if (firstChunkMs < 0) firstChunkMs = nowMs() - started
                    totalRead += n
                    if (totalRead >= 12) {
                        val text = String(buffer, 0, totalRead, Charsets.US_ASCII)
                        if (text.contains(" 204") || text.contains(" 200")) break
                    }
                }
                if (totalRead < 12) error("http short")
                val text = String(buffer, 0, totalRead, Charsets.US_ASCII)
                if (!text.contains(" 204") && !text.contains(" 200")) error("http status")
                if (drainBody) {
                    runCatching {
                        sock.soTimeout = 300
                        val extra = ByteArray(EXTRA_READ_BYTES)
                        input.read(extra)
                    }
                }
                true
            }
        }.getOrDefault(false)
        if (!ok) return -1L
        return (nowMs() - started).coerceAtLeast(1L)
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

    private fun nowMs(): Long = System.nanoTime() / 1_000_000
}
