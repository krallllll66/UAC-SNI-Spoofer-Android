package libv2ray

import com.uacspoofer.mobile.platform.NativePrograms
import go.Seq
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object Libv2ray {
    private const val LIB_VERSION = 39
    private const val DELAY_TIMEOUT_MS = 12_000
    private const val DEFAULT_DELAY_URL = "https://www.google.com/generate_204"

    @Volatile internal var envPath = ""
        private set
    @Volatile internal var xudpKey = ""
        private set

    @Volatile internal var program: () -> File = {
        NativePrograms.file(checkNotNull(Seq.context) { "Seq.setContext was not called" }, "libxray.so")
    }

    @Volatile private var coreVersion: String? = null

    @JvmStatic
    fun touch() = Unit

    @JvmStatic
    fun initCoreEnv(envPath: String, key: String) {
        if (envPath.isNotEmpty()) this.envPath = envPath
        if (key.isNotEmpty()) xudpKey = key
    }

    @JvmStatic
    fun newCoreController(handler: CoreCallbackHandler): CoreController = CoreController(handler, SystemFront)

    @JvmStatic
    fun checkVersionX(): String {
        val version = coreVersion ?: runCatching { readVersion() }.getOrNull()?.also { coreVersion = it }
        return "Lib v$LIB_VERSION, Xray-core " + (version?.let { "v$it" } ?: "version unknown")
    }

    @JvmStatic
    @Throws(Exception::class)
    fun measureOutboundDelay(config: String, url: String): Long {
        val port = LoopbackPorts.free()
        val process = XrayProcess.start(WindowsXrayConfig.forDelay(config, port)) { _, _ -> }
        try {
            process.awaitStarted()
            return measureDelay(URL(url.ifEmpty { DEFAULT_DELAY_URL }), port)
        } finally {
            process.stop()
        }
    }

    private fun measureDelay(url: URL, socksPort: Int): Long {
        val results = List(2) { runCatching { requestTime(url, socksPort) } }
        return results.mapNotNull { it.getOrNull() }.minOrNull() ?: throw results.last().exceptionOrNull()!!
    }

    private fun requestTime(url: URL, socksPort: Int): Long {
        val secure = url.protocol == "https"
        val port = if (url.port > 0) url.port else url.defaultPort
        val started = System.nanoTime()
        Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort))).use { plain ->
            plain.soTimeout = DELAY_TIMEOUT_MS
            plain.connect(InetSocketAddress.createUnresolved(url.host, port), DELAY_TIMEOUT_MS)
            val socket = if (!secure) plain else {
                val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                (factory.createSocket(plain, url.host, port, true) as SSLSocket).apply {
                    sslParameters = sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                }
            }
            socket.use {
                val path = url.file.ifEmpty { "/" }
                it.getOutputStream().write("GET $path HTTP/1.1\r\nHost: ${url.authority}\r\nConnection: close\r\n\r\n".toByteArray())
                val status = it.getInputStream().bufferedReader(Charsets.ISO_8859_1).readLine()
                    ?: throw IOException("the server closed the connection")
                if (status.split(' ').getOrNull(1) !in listOf("200", "204")) throw IOException("invalid status: $status")
            }
        }
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
    }
    private fun readVersion(): String {
        val process = ProcessBuilder(program().absolutePath, "version").redirectErrorStream(true).start()
        try {
            process.outputStream.close()
            val line = process.inputStream.bufferedReader().readLine().orEmpty()
            return checkNotNull(Regex("""^Xray (\S+) """).find(line)) { "Unexpected version line: $line" }.groupValues[1]
        } finally {
            process.destroyForcibly()
        }
    }
}