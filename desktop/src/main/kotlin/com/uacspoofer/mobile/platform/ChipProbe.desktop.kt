package com.uacspoofer.mobile.platform

import java.io.BufferedInputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

internal object ChipProbe {
    fun measure(url: String, socksHost: String, socksPort: Int, timeoutMs: Int): Long? = runCatching {
        val target = URL(url)
        val port = if (target.port > 0) target.port else target.defaultPort
        Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress(socksHost, socksPort))).use { plain ->
            plain.tcpNoDelay = true
            plain.soTimeout = timeoutMs
            plain.connect(InetSocketAddress.createUnresolved(target.host, port), timeoutMs)
            val socket = if (target.protocol == "https") secure(plain, target.host, port) else plain
            val input = BufferedInputStream(socket.getInputStream())
            val request = "GET ${target.file} HTTP/1.1\r\nHost: ${target.host}\r\nUser-Agent: Mozilla/5.0\r\n" +
                "Accept: */*\r\nConnection: keep-alive\r\n\r\n"
            fun answerTime(): Long {
                val started = System.nanoTime()
                socket.getOutputStream().run { write(request.toByteArray(Charsets.US_ASCII)); flush() }
                val status = line(input)
                val took = ((System.nanoTime() - started) / 1_000_000L).coerceAtLeast(1L)
                check(status.split(' ').getOrNull(1)?.toIntOrNull() in 200..399) { status }
                skipRest(input, hasBody = status.split(' ')[1] !in setOf("204", "304"))
                return took
            }
            answerTime()
            answerTime()
        }
    }.getOrNull()

    private fun secure(plain: Socket, host: String, port: Int): Socket {
        val socket = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(plain, host, port, true) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        socket.startHandshake()
        return socket
    }

    private fun skipRest(input: InputStream, hasBody: Boolean) {
        val headers = generateSequence { line(input).ifEmpty { null } }
            .associate { it.substringBefore(':').trim().lowercase() to it.substringAfter(':').trim() }
        if (!hasBody) return
        if (headers["transfer-encoding"].equals("chunked", ignoreCase = true)) {
            while (true) {
                val size = line(input).substringBefore(';').trim().toLong(16)
                if (size == 0L) break
                input.skipNBytes(size)
                line(input)
            }
            while (line(input).isNotEmpty()) Unit
        } else {
            input.skipNBytes(headers.getValue("content-length").toLong())
        }
    }

    private fun line(input: InputStream): String {
        val text = StringBuilder()
        while (true) {
            val byte = input.read()
            check(byte >= 0 && text.length < 8_192) { "no complete line" }
            if (byte == '\n'.code) return text.toString().removeSuffix("\r")
            text.append(byte.toChar())
        }
    }
}
