package com.uacspoofer.desktop.net

import java.net.InetAddress
import java.nio.ByteBuffer

internal data class Destination(val host: String, val port: Int) {
    fun socksRequest(command: Int = 1): ByteArray {
        val address = ipv4(host) ?: if (':' in host) InetAddress.getByName(host).address else null
        val target = when {
            address == null -> host.toByteArray(Charsets.ISO_8859_1).let { byteArrayOf(3, it.size.toByte()) + it }
            address.size == 4 -> byteArrayOf(1) + address
            else -> byteArrayOf(4) + address
        }
        return byteArrayOf(5, command.toByte(), 0) + target + byteArrayOf((port shr 8).toByte(), port.toByte())
    }

    companion object {
        private fun ipv4(host: String): ByteArray? {
            val parts = host.split('.')
            if (parts.size != 4 || parts.any { it.length !in 1..3 || !it.all { c -> c in '0'..'9' } || it.toInt() > 255 }) return null
            return ByteArray(4) { parts[it].toInt().toByte() }
        }
    }
}

internal class BadRequest(val status: Int, reason: String) : Exception(reason)

internal class HttpHead private constructor(
    val destination: Destination,
    val connect: Boolean,
    val bytes: ByteArray,
    val length: Long = 0L,
    val chunked: Boolean = false,
    val upgrade: Boolean = false,
) {
    companion object {
        const val MAX_BYTES = 64 * 1024

        fun parse(text: String): HttpHead {
            val lines = text.trimEnd('\r', '\n').split("\r\n")
            val first = lines[0].split(' ')
            if (first.size != 3) throw BadRequest(400, "request line")
            val (method, target, version) = first
            if (!version.startsWith("HTTP/")) throw BadRequest(400, "request line")
            if (!version.startsWith("HTTP/1.")) throw BadRequest(505, "version")
            if (method == "CONNECT") return HttpHead(destination(target, null), connect = true, bytes = ByteArray(0))

            if (target.startsWith('/') || target == "*") throw BadRequest(400, "not a proxy request")
            val scheme = target.substringBefore("://", "")
            if (!scheme.equals("http", true) && !scheme.equals("ws", true)) throw BadRequest(501, "scheme")
            val address = target.substring(scheme.length + 3)
            val end = address.indexOfAny(charArrayOf('/', '?', '#')).let { if (it < 0) address.length else it }
            val authority = address.substring(0, end).substringAfterLast('@')
            val path = address.substring(end).substringBefore('#').let { if (it.startsWith('/')) it else "/$it" }

            val headers = lines.drop(1).map { line ->
                val colon = line.indexOf(':')
                if (colon <= 0) throw BadRequest(400, "header")
                line.substring(0, colon).trim().lowercase() to line
            }
            fun values(name: String) = headers.filter { it.first == name }.map { it.second.substringAfter(':').trim() }

            val lengths = values("content-length").flatMap { it.split(',') }.map { it.trim() }
            val encodings = values("transfer-encoding")
            if (lengths.distinct().size > 1 || encodings.size > 1 || (lengths.isNotEmpty() && encodings.isNotEmpty())) {
                throw BadRequest(400, "body length")
            }
            if (encodings.isNotEmpty() && !encodings[0].equals("chunked", true)) throw BadRequest(501, "transfer encoding")
            val length = lengths.firstOrNull()?.let { value ->
                value.takeIf { it.isNotEmpty() && it.all { c -> c in '0'..'9' } }?.toLongOrNull() ?: throw BadRequest(400, "body length")
            } ?: 0L

            val websocket = values("upgrade").any { it.equals("websocket", true) }
            val dropped = buildSet {
                add("host")
                add("proxy-connection")
                add("proxy-authorization")
                if (lengths.size > 1) add("content-length")
                if (!websocket && values("upgrade").isNotEmpty()) addAll(listOf("connection", "upgrade", "http2-settings"))
            }
            val close = values("proxy-connection").any { it.equals("close", true) } && values("connection").isEmpty()
            val head = buildString {
                append(method).append(' ').append(path).append(' ').append(version).append("\r\n")
                append("Host: ").append(authority).append("\r\n")
                headers.forEach { (name, line) -> if (name !in dropped) append(line).append("\r\n") }
                if (lengths.size > 1) append("Content-Length: ").append(length).append("\r\n")
                if (close) append("Connection: close\r\n")
                append("\r\n")
            }
            return HttpHead(
                destination(authority, 80), connect = false, bytes = head.toByteArray(Charsets.ISO_8859_1),
                length = length, chunked = encodings.isNotEmpty(), upgrade = websocket,
            )
        }

        private fun destination(authority: String, defaultPort: Int?): Destination {
            val bracket = if (authority.startsWith('[')) authority.indexOf(']') else -1
            val host = if (bracket > 0) authority.substring(1, bracket) else authority.substringBefore(':')
            val rest = if (bracket > 0) authority.substring(bracket + 1) else authority.substring(host.length)
            val port = when {
                rest.isEmpty() -> defaultPort
                rest.startsWith(':') && rest.length in 2..6 && rest.drop(1).all { it in '0'..'9' } -> rest.drop(1).toInt()
                else -> null
            }
            if (port == null || port !in 1..65_535) throw BadRequest(400, "port")
            val valid = if (bracket > 0) {
                host.contains(':') && host.all { it in "0123456789abcdefABCDEF:." } && runCatching { InetAddress.getByName(host) }.isSuccess
            } else {
                host.length in 1..255 && host.all { it > ' ' && it.code < 0x7f && it !in "/\\[]\"<>" }
            }
            if (!valid) throw BadRequest(400, "host")
            return Destination(host, port)
        }
    }
}

internal class UpgradeAnswer {
    var accepted: Boolean? = null
        private set
    private val line = StringBuilder()
    private var interim = false

    fun read(data: ByteBuffer) {
        while (data.hasRemaining() && accepted == null) {
            val char = data.get().toInt().toChar()
            if (char != '\n') {
                if (line.length < MAX_LINE) line.append(char)
                continue
            }
            val text = line.toString().trimEnd('\r')
            line.setLength(0)
            if (interim) {
                if (text.isEmpty()) interim = false
                continue
            }
            val status = text.split(' ').getOrNull(1)?.toIntOrNull()
            if (status != null && status != 101 && status in 100..199) interim = true else accepted = status == 101
        }
    }

    private companion object {
        const val MAX_LINE = 1024
    }
}

internal class ChunkScanner {
    var done = false
        private set
    private val line = StringBuilder()
    private var left = 0L
    private var trailers = false

    fun scan(data: ByteArray, offset: Int, count: Int): Int {
        var at = offset
        val end = offset + count
        while (at < end && !done) {
            if (left > 0) {
                val step = minOf(left, (end - at).toLong()).toInt()
                left -= step
                at += step
                continue
            }
            val byte = data[at++].toInt().toChar()
            if (byte != '\n') {
                if (line.length >= MAX_LINE) throw BadRequest(400, "chunk")
                line.append(byte)
                continue
            }
            val text = line.toString().trimEnd('\r')
            line.setLength(0)
            if (trailers) {
                if (text.isEmpty()) done = true
            } else {
                val size = text.substringBefore(';').trim().takeIf { it.length in 1..15 }?.toLongOrNull(16)?.takeIf { it >= 0 }
                    ?: throw BadRequest(400, "chunk")
                if (size == 0L) trailers = true else left = size + 2
            }
        }
        return at - offset
    }

    private companion object {
        const val MAX_LINE = 8 * 1024
    }
}
