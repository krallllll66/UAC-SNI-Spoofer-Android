package ca.psiphon

import android.content.Context
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.util.Locale
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArraySet
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import org.json.JSONException
import org.json.JSONObject

class PsiphonTunnel internal constructor(
    private val hostService: HostService,
    private val program: (Context) -> List<String>,
) {
    interface HostLogger {
        fun onDiagnosticMessage(message: String?) {}
    }

    interface HostLibraryLoader {
        fun loadLibrary(name: String?) {}
    }

    interface HostService : HostLogger, HostLibraryLoader {
        fun getContext(): Context
        fun getPsiphonConfig(): String

        fun bindToDevice(fd: Long) {}

        fun onAvailableEgressRegions(regions: MutableList<String>?) {}
        fun onSocksProxyPortInUse(port: Int) {}
        fun onHttpProxyPortInUse(port: Int) {}
        fun onListeningSocksProxyPort(port: Int) {}
        fun onListeningHttpProxyPort(port: Int) {}
        fun onUpstreamProxyError(message: String?) {}
        fun onConnecting() {}
        fun onConnected() {}
        fun onHomepage(homepage: String?) {}
        fun onClientRegion(region: String?) {}
        fun onClientAddress(address: String?) {}
        fun onSplitTunnelRegions(regions: MutableList<String>?) {}
        fun onUntunneledAddress(address: String?) {}

        fun onBytesTransferred(sent: Long, received: Long) {}
        fun onStartedWaitingForNetworkConnectivity() {}
        fun onStoppedWaitingForNetworkConnectivity() {}
        fun onConnectedServerRegion(region: String?) {}

        fun onExiting() {}
    }

    class Exception : kotlin.Exception {
        constructor(message: String) : super(message)
        constructor(message: String, cause: Throwable) : super("$message: ${cause.message}", cause)
    }

    @Volatile private var session: Session? = null
    @Volatile private var localSocksProxyPort = 0

    fun setVpnMode(@Suppress("UNUSED_PARAMETER") isVpnMode: Boolean) = Unit

    fun getLocalSocksProxyPort(): Int = localSocksProxyPort

    @Synchronized
    @Throws(Exception::class)
    fun startTunneling(embeddedServerEntries: String) = startPsiphon(embeddedServerEntries)

    fun stop() {
        val running = session
        running?.requestStop()
        if (running?.isReaderThread() == true) return
        synchronized(this) {
            stopPsiphon()
            localSocksProxyPort = 0
        }
    }

    @Synchronized
    @Throws(Exception::class)
    fun restartPsiphon() {
        stopPsiphon()
        startPsiphon("")
    }

    fun reconnectPsiphon() {
        session?.send("reconnect")
    }

    private fun startPsiphon(embeddedServerEntries: String) {
        stopPsiphon()
        hostService.onDiagnosticMessage("starting Psiphon library")
        try {
            val context = hostService.getContext()
            val config = buildPsiphonConfig(context)
            val next = Session(File(config.getString("DataRootDirectory")))
            next.awaitDataRoot()
            replaceBusySocksPort(config)
            session = next
            next.start(program(context), config.toString(), embeddedServerEntries)
        } catch (e: kotlin.Exception) {
            throw Exception("failed to start Psiphon library", e)
        }
        hostService.onDiagnosticMessage("Psiphon library started")
    }

    private fun stopPsiphon() {
        hostService.onDiagnosticMessage("stopping Psiphon library")
        session?.end()
        session = null
        hostService.onDiagnosticMessage("Psiphon library stopped")
    }

    private fun buildPsiphonConfig(context: Context): JSONObject {
        val json = JSONObject(hostService.getPsiphonConfig())
        if (!json.has("DataRootDirectory")) {
            json.put("DataRootDirectory", File(context.filesDir, DEFAULT_DATA_ROOT).absolutePath)
        }
        val dataRoot = File(json.getString("DataRootDirectory"))
        if (!dataRoot.isDirectory && !dataRoot.mkdirs()) {
            throw IOException("failed to create data root directory: ${dataRoot.path}")
        }
        // Continue to run indefinitely until connected.
        if (!json.has("EstablishTunnelTimeoutSeconds")) json.put("EstablishTunnelTimeoutSeconds", 0)
        // A restart keeps the port that the app already uses.
        if (localSocksProxyPort != 0 && json.optInt("LocalSocksProxyPort") == 0) {
            json.put("LocalSocksProxyPort", localSocksProxyPort)
        }
        if (json.optString("DeviceRegion").isEmpty()) {
            json.put("DeviceRegion", Locale.getDefault().country.uppercase(Locale.US))
        }
        val platform = "Win_${System.getProperty("os.version")}_${context.packageName}"
        json.put("ClientPlatform", platform.replace(Regex("[^\\w\\-.]"), "_"))
        return json
    }

    private fun replaceBusySocksPort(config: JSONObject) {
        val port = config.optInt("LocalSocksProxyPort")
        if (port == 0) return
        try {
            ServerSocket().use { it.bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 1) }
        } catch (_: IOException) {
            config.put("LocalSocksProxyPort", 0)
            hostService.onSocksProxyPortInUse(port)
            hostService.onDiagnosticMessage("SocksProxyPortInUse: {\"port\":$port}")
        }
    }

    private inner class Session(private val dataRoot: File) {
        private val started = CompletableFuture<Unit>()
        private val ended = CountDownLatch(1)

        @Volatile private var process: Process? = null
        @Volatile private var reader: Thread? = null
        @Volatile private var stopRequested = false
        @Volatile private var exitingReported = false
        private var failure: String? = null

        val host: HostService get() = hostService
        val owner: PsiphonTunnel get() = this@PsiphonTunnel

        fun isReaderThread(): Boolean = Thread.currentThread() === reader

        fun awaitDataRoot() {
            live.filter { it.dataRoot.canonicalFile == dataRoot.canonicalFile && (it.stopRequested || it.exitingReported) }
                .forEach { it.ended.await(STOP_SECONDS + KILL_SECONDS, TimeUnit.SECONDS) }
        }

        fun start(command: List<String>, config: String, serverEntries: String) {
            val configFile = File(dataRoot, CONFIG_FILE)
            val serversFile = File(dataRoot, SERVERS_FILE)
            configFile.writeText(config)
            serversFile.writeText(serverEntries)
            val process = try {
                ProcessBuilder(command + listOf("-config", CONFIG_FILE, "-serverList", SERVERS_FILE))
                    .directory(dataRoot)
                    .redirectError(File(dataRoot, ERROR_FILE))
                    .start()
            } catch (e: IOException) {
                configFile.delete()
                serversFile.delete()
                throw e
            }
            this.process = process
            live += this
            reader = Thread({ readOutput(process) }, "uac-psiphon-notices").apply {
                isDaemon = true
                start()
            }
            // Asked to stop before there was a program to tell.
            if (stopRequested) send("stop")
            try {
                started.get()
            } catch (e: ExecutionException) {
                throw e.cause ?: e
            } catch (e: InterruptedException) {
                requestStop()
                Thread.currentThread().interrupt()
                throw e
            }
        }

        fun requestStop() {
            stopRequested = true
            send("stop")
        }

        fun send(command: String) {
            val input = process?.outputStream ?: return
            try {
                synchronized(input) {
                    input.write("$command\n".toByteArray())
                    input.flush()
                }
            } catch (_: IOException) {
            }
        }

        fun end() {
            requestStop()
            val process = process ?: return
            if (ended.await(STOP_SECONDS, TimeUnit.SECONDS)) return
            hostService.onDiagnosticMessage("Psiphon program did not stop in ${STOP_SECONDS}s; ending it")
            process.destroyForcibly()
            ended.await(KILL_SECONDS, TimeUnit.SECONDS)
        }

        private fun readOutput(process: Process) {
            try {
                process.inputStream.bufferedReader(Charsets.UTF_8).forEachLine(::onLine)
            } catch (_: IOException) {
            }
            if (!process.waitFor(KILL_SECONDS, TimeUnit.SECONDS)) process.destroyForcibly().waitFor()
            val exitCode = process.exitValue()
            live -= this
            if (!started.isDone) {
                started.completeExceptionally(
                    IOException(failure ?: if (stopRequested) "stopped" else "program ended with code $exitCode"),
                )
            } else if (!exitingReported) {
                if (!stopRequested) {
                    guarded { hostService.onDiagnosticMessage("Psiphon program ended unexpectedly (code $exitCode)") }
                }
                reportExiting()
            }
            ended.countDown()
        }

        private fun onLine(line: String) {
            when {
                line.startsWith("{") -> guarded { onNotice(line) }
                line == "@started" -> started.complete(Unit)
                line.startsWith("@failed ") -> failure = line.removePrefix("@failed ")
                line.startsWith("@info ") -> guarded { hostService.onDiagnosticMessage(line.removePrefix("@info ")) }
                line == "@waiting" -> guarded { hostService.onStartedWaitingForNetworkConnectivity() }
                line == "@online" -> guarded { hostService.onStoppedWaitingForNetworkConnectivity() }
            }
        }

        private fun reportExiting() {
            if (exitingReported) return
            exitingReported = true
            guarded { hostService.onExiting() }
        }

        private fun guarded(callback: () -> Unit) {
            try {
                callback()
            } catch (e: kotlin.Exception) {
                runCatching { hostService.onDiagnosticMessage("Error handling notice: $e") }
            }
        }

        private fun onNotice(line: String) {
            try {
                val notice = JSONObject(line)
                val type = notice.getString("noticeType")
                val data = notice.getJSONObject("data")
                var diagnostic = true
                when (type) {
                    "Tunnels" -> when (data.getInt("count")) {
                        0 -> hostService.onConnecting()
                        1 -> hostService.onConnected()
                    }
                    "AvailableEgressRegions" -> hostService.onAvailableEgressRegions(data.strings("regions"))
                    "SocksProxyPortInUse" -> hostService.onSocksProxyPortInUse(data.getInt("port"))
                    "HttpProxyPortInUse" -> hostService.onHttpProxyPortInUse(data.getInt("port"))
                    "ListeningSocksProxyPort" -> {
                        val port = data.getInt("port")
                        localSocksProxyPort = port
                        hostService.onListeningSocksProxyPort(port)
                    }
                    "ListeningHttpProxyPort" -> hostService.onListeningHttpProxyPort(data.getInt("port"))
                    "UpstreamProxyError" -> {
                        diagnostic = false
                        hostService.onUpstreamProxyError(data.getString("message"))
                    }
                    "Homepage" -> {
                        val url = data.getString("url")
                        hostService.onHomepage(url)
                        data.put("url", url.substringBefore('?'))
                    }
                    "ClientRegion" -> hostService.onClientRegion(data.getString("region"))
                    "ClientAddress" -> {
                        diagnostic = false
                        hostService.onClientAddress(data.getString("address"))
                    }
                    "SplitTunnelRegions" -> hostService.onSplitTunnelRegions(data.strings("regions"))
                    "Untunneled" -> {
                        diagnostic = false
                        hostService.onUntunneledAddress(data.getString("address"))
                    }
                    "BytesTransferred" -> {
                        diagnostic = false
                        hostService.onBytesTransferred(data.getLong("sent"), data.getLong("received"))
                    }
                    "Exiting" -> reportExiting()
                    "ConnectedServerRegion" -> hostService.onConnectedServerRegion(data.getString("serverRegion"))
                }
                if (diagnostic) hostService.onDiagnosticMessage("$type: $data")
            } catch (_: JSONException) {
                // Ignore notice, as the original does.
            }
        }
    }

    companion object {
        private const val PROGRAM = "uac-psiphon.exe"
        private const val DEFAULT_DATA_ROOT = "ca.psiphon.PsiphonTunnel.tunnel-core"
        private const val CONFIG_FILE = "uac-psiphon-config.json"
        private const val SERVERS_FILE = "uac-psiphon-servers.txt"
        private const val ERROR_FILE = "uac-psiphon-stderr.txt"

        private const val STOP_SECONDS = 5L
        private const val KILL_SECONDS = 2L

        private val live = CopyOnWriteArraySet<Session>()

        @JvmStatic
        fun newPsiphonTunnel(hostService: HostService): PsiphonTunnel =
            newPsiphonTunnel(hostService) { context ->
                listOf(File(context.applicationInfo.nativeLibraryDir, PROGRAM).absolutePath)
            }

        internal fun newPsiphonTunnel(hostService: HostService, program: (Context) -> List<String>): PsiphonTunnel {
            live.filter { it.host === hostService }.forEach { it.owner.stop() }
            return PsiphonTunnel(hostService, program)
        }

        private fun JSONObject.strings(name: String): MutableList<String> {
            val array = getJSONArray(name)
            return (0 until array.length()).mapTo(ArrayList(), array::getString)
        }
    }
}
