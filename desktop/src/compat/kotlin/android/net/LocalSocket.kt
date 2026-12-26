package android.net

import java.io.Closeable
import java.io.File
import java.io.FileDescriptor
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

class LocalSocket : Closeable {
    private val socket = Socket()
    private var remote: LocalSocketAddress? = null

    val inputStream: InputStream get() = socket.getInputStream()
    val outputStream: OutputStream get() = socket.getOutputStream()
    val isConnected: Boolean get() = socket.isConnected
    val isClosed: Boolean get() = socket.isClosed
    val isBound: Boolean get() = false
    val remoteSocketAddress: LocalSocketAddress? get() = remote

    var soTimeout: Int
        get() = socket.soTimeout
        set(value) { socket.soTimeout = value }

    val ancillaryFileDescriptors: Array<FileDescriptor>? get() = null

    val fileDescriptor: FileDescriptor get() = throw unsupported("fileDescriptor")
    val peerCredentials: Credentials get() = throw unsupported("peerCredentials")

    fun connect(endpoint: LocalSocketAddress) {
        if (endpoint.namespace != LocalSocketAddress.Namespace.FILESYSTEM) throw unsupported("connect to $endpoint")
        val port = readPort(File(endpoint.name))
        socket.connect(InetSocketAddress(InetAddress.getByAddress(LOOPBACK), port), CONNECT_TIMEOUT_MS)
        remote = endpoint
    }

    fun bind(endpoint: LocalSocketAddress): Unit = throw unsupported("bind to $endpoint")

    fun setFileDescriptorsForSend(descriptors: Array<FileDescriptor>?) {
        if (descriptors != null) throw unsupported("setFileDescriptorsForSend")
    }

    fun shutdownInput() = socket.shutdownInput()
    fun shutdownOutput() = socket.shutdownOutput()
    override fun close() = socket.close()

    internal companion object {
        private const val CONNECT_TIMEOUT_MS = 1_000
        private val LOOPBACK = byteArrayOf(127, 0, 0, 1)
        private val PORT_LINE = Regex("""PORT=127\.0\.0\.1:(\d{1,5})""")

        fun readPort(file: File): Int {
            val text = file.readText(Charsets.US_ASCII)
            return text.lineSequence()
                .mapNotNull { PORT_LINE.matchEntire(it.trim())?.groupValues?.get(1)?.toIntOrNull() }
                .firstOrNull { it in 1..65_535 }
                ?: throw IOException("No port in ${file.path}")
        }

        fun unsupported(what: String) = IOException("LocalSocket on Windows: $what is not supported")
    }
}
