package com.uacspoofer.mobile.engine.tor

import android.content.Context
import android.os.Build
import android.system.Os
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.platform.NativePrograms
import com.uacspoofer.mobile.platform.TorPlatform
import com.uacspoofer.mobile.vpn.ClockFault
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.RandomAccessFile
import java.net.InetSocketAddress
import java.net.Socket
import com.uacspoofer.mobile.engine.ProcessOutput
import com.uacspoofer.mobile.engine.endsWithin
import com.uacspoofer.mobile.engine.kill
import com.uacspoofer.mobile.engine.runs
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.torproject.jni.TorService
import kotlin.coroutines.coroutineContext

class TorDaemon(context: Context) {
    private val appContext = context.applicationContext
    @Volatile private var process: Process? = null
    @Volatile private var verifying: Process? = null
    @Volatile private var torThread: Thread? = null
    @Volatile private var lastControlPort: Int = TorEngineSettings.CONTROL_PORT
    @Volatile private var lastControlSocket: File? = null
    private val running = AtomicBoolean(false)
    private val noticePumpRunning = AtomicBoolean(false)
    @Volatile private var noticeLines: ConcurrentLinkedQueue<String>? = null
    @Volatile private var lastSettings: TorEngineSettings = TorEngineSettings.DEFAULT
    @Volatile private var verifyNext = true
    @Volatile var lastStartWasCold: Boolean = true
        private set

    @Volatile var exitFallback: String = ""
        private set

    @Volatile var lastWaveCarried: Boolean = false
        private set
    @Volatile private var lastWaveStalled = false

    @Volatile var lastWaveRan: Boolean = false
        private set

    @Volatile var lastWaveHandshake: Boolean = false
        private set

    @Volatile var clockDoubt: String = ""

    @Volatile var slowLine: Boolean = false

    @Volatile private var bridgesInUse: List<WebTunnelBridge> = emptyList()

    @Volatile var silentBridges: Set<String> = emptySet()
        private set

    fun requestVerify() { verifyNext = true }

    fun isRunning(): Boolean {
        if (!running.get()) return false
        if (torThread?.isAlive == true) return true
        return process?.runs() == true
    }

    fun applyExitCountry(settings: TorEngineSettings): Boolean {
        if (!isRunning()) return false
        val validated = settings.validated()
        val applied = TorControlClient.setExitCountry(
            lastControlPort,
            lastControlSocket,
            validated.exitCountryCode,
            validated.exitStrict,
            validated.fastExit,
        )
        if (applied) {
            exitFallback = ""
            lastSettings = lastSettings.copy(
                exitCountryCode = validated.exitCountryCode,
                exitStrict = validated.exitStrict,
                fastExit = validated.fastExit,
            )
        }
        return applied
    }

    val pinnedCountry: String get() = if (exitFallback.isEmpty()) lastSettings.exitCountryCode else ""

    fun useAutomaticExit(): Boolean {
        val code = pinnedCountry
        if (code.isEmpty() || !isRunning()) return false
        if (!TorControlClient.setExitCountry(lastControlPort, lastControlSocket, "", false, lastSettings.fastExit)) return false
        exitFallback = code
        TorStatusStore.setExitFallback(code)
        AppLogRepository.warning(LogSource.TOR, TorExitCountry.fallbackNotice(code, persian = false))
        return true
    }

    fun pinnedExitCount(): Int? {
        val code = pinnedCountry.ifEmpty { return null }
        return TorExitCensus.load(appContext, TorExitCensus.FRESH_MS)?.let { it[code] ?: 0 }
    }

    fun trafficRead(): Long? = controlInfo("traffic/read")?.let(TorControlClient::parseTrafficRead)

    fun signal(name: String): Boolean =
        isRunning() && TorControlClient.signal(lastControlPort, lastControlSocket, name)

    fun setConf(assignment: String): Boolean =
        isRunning() && TorControlClient.setConf(lastControlPort, lastControlSocket, assignment)

    fun narrowBridges(bridges: List<WebTunnelBridge>): Boolean {
        val applied = isRunning() && TorControlClient.setBridges(
            lastControlPort, lastControlSocket, bridges.map { it.torrcLine().removePrefix("Bridge ").trim() },
        )
        if (applied) bridgesInUse = bridges
        return applied
    }

    private fun leaveSilentBridge(wave: List<WebTunnelBridge>): Boolean {
        val silent = TorControlClient.parseBusyHops(
            controlInfo("stream-status").orEmpty(), controlInfo("circuit-status").orEmpty(),
        )
        val rest = TorWavePlan.withoutSilent(bridgesInUse, TorLanes.fastestAnswered(wave, wave.size), silent, silentBridges)
        if (silent.isEmpty() || rest.isEmpty() || !narrowBridges(rest)) return false
        silentBridges = silentBridges + silent
        AppLogRepository.info(
            LogSource.TOR,
            "The download has all but stopped over " + wave.filter { it.fingerprint in silent }.joinToString { it.label } +
                "; going on over " + rest.joinToString { it.label },
        )
        TorControlClient.closeBuiltCircuits(lastControlPort, lastControlSocket, "a silent bridge", silent)
        return true
    }

    fun controlBigInfo(keyword: String): String? =
        if (isRunning()) TorControlClient.bigInfo(lastControlPort, lastControlSocket, keyword) else null

    fun controlInfo(keyword: String): String? =
        if (isRunning()) TorControlClient.info(lastControlPort, lastControlSocket, keyword) else null

    fun usedBridgeFingerprints(): List<String> {
        val guards = controlInfo("entry-guards")?.let(TorControlClient::parseUpGuardFingerprints).orEmpty()
        val hops = controlInfo("circuit-status")?.let(TorControlClient::parseFirstHops).orEmpty()
        return (hops + guards).distinct()
    }

    suspend fun swapBridges(
        bridges: List<WebTunnelBridge>,
        timeoutMs: Long = BRIDGE_BOOTSTRAP_TIMEOUT_MS,
        patienceMs: Long = 0L,
        lastChance: Boolean = false,
        late: List<WebTunnelBridge> = emptyList(),
    ): Boolean = withContext(Dispatchers.IO) {
        val lines = noticeLines
        if (!isRunning() || lines == null) return@withContext false
        if (!narrowBridges(bridges)) return@withContext false
        AppLogRepository.info(LogSource.TOR, "Swapped in ${bridges.size} bridge(s) via control port (no restart)")
        if (lastWaveStalled) {
            TorControlClient.closeBuiltCircuits(lastControlPort, lastControlSocket, "a stalled wave")
        }
        lines.clear()
        try {
            awaitBootstrap(
                lastSettings, timeoutMs, lines, process,
                daemonAlive = { isRunning() }, patienceMs = patienceMs, bridges = bridges, lastChance = lastChance,
                swapped = true, late = late,
            )
            noticePumpRunning.set(false)
        } catch (error: Throwable) {
            if (error is TorPtProxyRefusedException || error is TorPtCrashLoopException) stop()
            throw error
        }
        true
    }

    fun locateTorBinary(): File? = installedOrNative("tor", "libtor.so")

    fun locateWebTunnelPlugin(): File? = installedOrNative("webtunnel", "libwebtunnel.so")

    suspend fun start(
        settings: TorEngineSettings,
        bridges: List<WebTunnelBridge>,
        timeoutMs: Long = if (bridges.isEmpty()) DIRECT_BOOTSTRAP_TIMEOUT_MS else BRIDGE_BOOTSTRAP_TIMEOUT_MS,
        keepOnFailure: Boolean = false,
        patienceMs: Long = 0L,
        lastChance: Boolean = false,
        late: List<WebTunnelBridge> = emptyList(),
    ) = withContext(Dispatchers.IO) {
        stop()
        lastWaveRan = false
        lastWaveHandshake = false
        exitFallback = ""
        bridgesInUse = bridges
        silentBridges = emptySet()
        lastSettings = settings.validated()
        TorPlatform.chooseDaemonSocksPort(lastSettings.preferredDaemonSocksPort)
        if (bridges.isNotEmpty()) {
            TorLiveFlow.start(TorFlowStageId.ARCH)
            try {
                checkNativeBridgeAbi()
            } catch (error: Throwable) {
                TorLiveFlow.fail(TorFlowStageId.ARCH, error.message.orEmpty())
                throw error
            }
            TorLiveFlow.done(
                TorFlowStageId.ARCH,
                Build.SUPPORTED_ABIS.firstOrNull().orEmpty(),
                listOf("abi" to Build.SUPPORTED_ABIS.joinToString(), "libs" to File(appContext.applicationInfo.nativeLibraryDir.orEmpty()).name),
            )
        }
        val password = TorControlAuth.newPassword()
        TorControlClient.controlPassword = ""
        val runtime = TorNativeRuntime.install(appContext)
        val plugin = runtime.webtunnel.takeIf { it.isFile }
        if (bridges.isNotEmpty()) {
            check(plugin != null && plugin.isFile && plugin.length() > 0L) {
                "Tor transport plugin is missing for ${Build.SUPPORTED_ABIS.joinToString()}"
            }
        }
        val dataDir = preparePrivateDir(File(appContext.filesDir, "tor/data"))
        val cacheDir = preparePrivateDir(File(appContext.filesDir, "tor/cache"))
        lastStartWasCold = TorBootstrapWatch.isCold(
            TorExitCensus.consensusFile(cacheDir, dataDir)?.lastModified(),
            System.currentTimeMillis(),
        )
        val rcFile = File(appContext.filesDir, "tor/torrc")
        val defaultsFile = File(appContext.filesDir, "tor/torrc-defaults")
        val noticeLog = File(appContext.filesDir, "tor/notice.log")
        val controlSocket = File(dataDir, TorLaunchArgs.CONTROL_SOCKET_NAME)
        val countryPinned = settings.validated().exitCountryCode.isNotEmpty()
        val geoIp = try {
            TorGeoIp.install(appContext)
        } catch (error: Throwable) {
            if (countryPinned) throw error
            AppLogRepository.warning(
                LogSource.TOR,
                "GeoIP unavailable; Automatic Tor will continue without country pinning",
                error,
            )
            null
        }
        rcFile.parentFile?.mkdirs()
        val rendered = TorRcWriter.render(
            settings = settings,
            dataDirectory = dataDir,
            webtunnelPlugin = plugin,
            bridges = bridges,
            pluginExecTokens = plugin?.let(TorPlatform::pluginTokens),
            noticeLog = noticeLog,
            geoIpFile = geoIp?.geoip,
            geoIp6File = geoIp?.geoip6,
            hashedControlPassword = TorControlAuth.hash(password),
            slowLine = slowLine,
        )
        rcFile.writeText(TorPlatform.torrc(rendered, File(appContext.filesDir, "tor")))
        TorControlClient.controlPassword = TorPlatform.controlSecret(password, dataDir)
        defaultsFile.writeText("# UAC Tor defaults; SocksPort is in torrc\n")
        noticeLog.delete()
        lastControlPort = TorPlatform.controlPort(settings.validated().controlPort)
        lastControlSocket = controlSocket
        TorStatusStore.update(TorPhase.STARTING, 0, "Starting Tor")
        val verifyText = if (verifyNext) {
            runInterruptible {
                verifyConfig(
                    runtime.tor,
                    rcFile,
                    defaultsFile,
                    dataDir,
                    cacheDir,
                    controlSocket,
                    timeoutSec = if (geoIp != null) 45L else 15L,
                )
            }
        } else {
            AppLogRepository.debug(LogSource.TOR, "Skipping torrc --verify-config (last start was clean)")
            ""
        }
        if (verifyText.isNotBlank()) {
            verifyText.lineSequence().filter { it.isNotBlank() }.take(12).forEach { line ->
                AppLogRepository.debug(LogSource.TOR, line.take(400))
            }
        }
        val logLines = startNoticePump(noticeLog)
        noticeLines = logLines
        val launchedJni = if (!TorPlatform.IN_PROCESS_TOR) {
            false
        } else if (jniTainted) {
            AppLogRepository.warning(LogSource.TOR, "In-process Tor is unsafe after a PT crash; using a separate Tor process")
            false
        } else tryLaunchJni(
            settings = settings,
            torrc = rcFile,
            defaultsTorrc = defaultsFile,
            dataDir = dataDir,
            cacheDir = cacheDir,
            controlSocket = controlSocket,
            noticeLog = noticeLog,
            plugin = plugin,
            bridges = bridges.size,
        )
        if (!launchedJni) {
            TorControlClient.signalShutdown(lastControlPort, lastControlSocket)
            torThread?.let { leftover ->
                runCatching { leftover.join(1_000) }
                torThread = null
            }
            startExec(settings, rcFile, dataDir, cacheDir, plugin, bridges.size)
        }
        try {
            awaitBootstrap(
                settings = settings,
                timeoutMs = timeoutMs,
                logLines = logLines,
                processStdout = process,
                daemonAlive = { isRunning() },
                patienceMs = patienceMs,
                bridges = bridges,
                lastChance = lastChance,
                late = late,
            )
            verifyNext = false
            noticePumpRunning.set(false)
        } catch (error: Throwable) {
            verifyNext = true
            if (!keepOnFailure || error is TorPtProxyRefusedException || error is TorPtCrashLoopException || !isRunning()) stop()
            throw error
        }
    }

    fun abortCheck() {
        verifying?.let { runCatching { it.kill() } }
    }

    fun stop() {
        running.set(false)
        noticePumpRunning.set(false)
        noticeLines = null
        val thread = torThread
        val current = process
        process = null
        torThread = null
        val leaving = (current != null || thread?.isAlive == true) &&
            TorControlClient.signalShutdown(lastControlPort, lastControlSocket)
        if (thread != null && thread !== Thread.currentThread()) {
            runCatching { thread.join(4_000) }
            if (thread.isAlive) {
                AppLogRepository.warning(LogSource.TOR, "Tor JNI thread still running after shutdown")
            }
        }
        if (current != null) {
            if (leaving) TorPlatform.awaitExit(current)
            current.destroy()
            if (!current.endsWithin(EXIT_MS)) {
                current.kill()
                if (!current.endsWithin(EXIT_MS)) AppLogRepository.warning(LogSource.TOR, "Tor process does not end")
            }
        }
        if (current != null || thread != null) {
            AppLogRepository.info(LogSource.TOR, "Tor process stopped")
        }
        TorStatusStore.reset()
    }

    private fun tryLaunchJni(
        settings: TorEngineSettings,
        torrc: File,
        defaultsTorrc: File,
        dataDir: File,
        cacheDir: File,
        controlSocket: File,
        noticeLog: File,
        plugin: File?,
        bridges: Int,
    ): Boolean {
        val runArgs = TorLaunchArgs.commandLine(
            torrc = torrc,
            defaultsTorrc = defaultsTorrc,
            dataDir = dataDir,
            cacheDir = cacheDir,
            controlSocket = controlSocket,
        )
        AppLogRepository.info(
            LogSource.TOR,
            "Tor JNI argv ${runArgs.joinToString(" ")}",
        )
        val ready = CountDownLatch(1)
        val launchError = AtomicReference<Throwable?>(null)
        val thread = Thread({
            val native = try {
                TorService()
            } catch (error: Throwable) {
                launchError.set(error)
                ready.countDown()
                return@Thread
            }
            try {
                if (!native.createTorConfiguration()) {
                    error("createTorConfiguration failed")
                }
                if (!native.mainConfigurationSetCommandLine(runArgs)) {
                    error("Setting Tor command line failed")
                }
                if (!native.mainConfigurationSetupControlSocket()) {
                    error("Setting up Tor ControlSocket failed")
                }
                running.set(true)
                ready.countDown()
                val code = native.runMain()
                AppLogRepository.info(LogSource.TOR, "Tor runMain exited code=$code ${noticeTail(noticeLog)}")
                if (code != 0) {
                    launchError.compareAndSet(
                        null,
                        IllegalStateException("Tor runMain exited code=$code ${noticeTail(noticeLog)}"),
                    )
                }
            } catch (error: Throwable) {
                launchError.compareAndSet(null, error)
                ready.countDown()
                AppLogRepository.warning(
                    LogSource.TOR,
                    "Tor JNI: ${error.message.orEmpty()} ${noticeTail(noticeLog)}",
                )
            } finally {
                running.set(false)
                runCatching { native.mainConfigurationFree() }
            }
        }, "tor-main")
        torThread = thread
        thread.start()
        if (!ready.await(20, TimeUnit.SECONDS)) {
            AppLogRepository.warning(LogSource.TOR, "JNI Tor did not finish setup in 20s")
            return false
        }
        val error = launchError.get()
        if (error is UnsatisfiedLinkError || error is NoSuchFieldError) {
            AppLogRepository.warning(
                LogSource.TOR,
                "JNI Tor unavailable (${error.javaClass.simpleName}), falling back to exec",
            )
            torThread = null
            return false
        }
        if (error != null) {
            torThread = null
            throw error
        }
        if (!thread.isAlive) {
            val detail = noticeTail(noticeLog)
            AppLogRepository.warning(
                LogSource.TOR,
                "JNI Tor thread exited immediately ${detail.ifBlank { "notice.log empty" }}",
            )
            torThread = null
            running.set(false)
            throw IllegalStateException(
                "Tor JNI exited immediately ${detail.ifBlank { "see logcat tag UacTor" }}",
            )
        }
        AppLogRepository.info(
            LogSource.TOR,
            "Tor JNI started socks=127.0.0.1:${settings.socksPort} bridges=$bridges " +
                "plugin=${plugin?.absolutePath ?: "none"}",
        )
        return true
    }

    private fun startExec(
        settings: TorEngineSettings,
        rcFile: File,
        dataDir: File,
        cacheDir: File,
        plugin: File?,
        bridges: Int,
    ) {
        val args = listOf(
            "-f", rcFile.absolutePath,
            "--RunAsDaemon", "0",
            "--ignore-missing-torrc",
            "--DataDirectory", dataDir.absolutePath,
            "--CacheDirectory", cacheDir.absolutePath,
            "--TruncateLogFile", "1",
        )
        val tor = locateTorBinary() ?: error("libtor.so is missing")
        AppLogRepository.info(
            LogSource.TOR,
            "Launching Tor exec ${tor.absolutePath} ${args.joinToString(" ")}",
        )
        val started = startProcess(tor, args, dataDir)
        process = started
        running.set(true)
        AppLogRepository.info(
            LogSource.TOR,
            "Tor process started socks=127.0.0.1:${settings.socksPort} bridges=$bridges " +
                "plugin=${plugin?.absolutePath ?: "none"}",
        )
    }

    private fun verifyConfig(
        tor: File,
        torrc: File,
        defaultsTorrc: File,
        dataDir: File,
        cacheDir: File,
        controlSocket: File,
        timeoutSec: Long = 15L,
    ): String {
        val args = TorLaunchArgs.commandLine(
            torrc = torrc,
            defaultsTorrc = defaultsTorrc,
            dataDir = dataDir,
            cacheDir = cacheDir,
            controlSocket = controlSocket,
            verifyConfig = true,
        )
        val argv = listOf(tor.absolutePath) + args.drop(1)
        AppLogRepository.info(LogSource.TOR, "Verifying torrc")
        val started = processBuilder(argv, dataDir).start()
        verifying = started
        val said = ProcessOutput(started.inputStream)
        try {
            if (!started.endsWithin(TimeUnit.SECONDS.toMillis(timeoutSec))) error("torrc --verify-config timed out")
        } finally {
            verifying = null
            if (started.runs()) started.kill()
        }
        val output = said.take(OUTPUT_MS)
        val code = started.exitValue()
        AppLogRepository.info(LogSource.TOR, "torrc verify exit=$code")
        if (code != 0) {
            error(
                output.lineSequence().firstOrNull { it.contains("[warn]") || it.contains("[err]") }
                    ?: output.ifBlank { "torrc --verify-config exited $code" }.take(400),
            )
        }
        return output
    }

    private fun startProcess(binary: File, extraArgs: List<String>, directory: File): Process {
        val attempts = listOfNotNull(
            TorExec.argv(binary, extraArgs),
            TorExec.detectLinker()?.let { linker -> TorExec.argv(binary, extraArgs, linker = linker) },
        ).distinct()
        var lastError: Throwable? = null
        for (argv in attempts) {
            val started = runCatching { processBuilder(argv, directory).start() }
            if (started.isSuccess) {
                AppLogRepository.info(LogSource.TOR, "Exec ${argv.joinToString(" ")}")
                return started.getOrThrow()
            }
            lastError = started.exceptionOrNull()
            AppLogRepository.warning(
                LogSource.TOR,
                "Exec failed ${argv.joinToString(" ")}: ${lastError?.message.orEmpty()}",
            )
        }
        throw lastError ?: IllegalStateException("Could not start ${binary.absolutePath}")
    }

    private fun processBuilder(argv: List<String>, directory: File): ProcessBuilder =
        ProcessBuilder(*argv.toTypedArray())
            .directory(directory)
            .redirectErrorStream(true)
            .also { builder ->
                val env = builder.environment()
                env["LD_LIBRARY_PATH"] = appContext.applicationInfo.nativeLibraryDir
                env["HOME"] = appContext.filesDir.absolutePath
                env["TMPDIR"] = appContext.cacheDir.absolutePath
            }
            .let { TorPlatform.process(it, File(appContext.filesDir, "tor")) }

    private fun startNoticePump(file: File): ConcurrentLinkedQueue<String> {
        val lines = ConcurrentLinkedQueue<String>()
        noticePumpRunning.set(true)
        Thread({
            var position = 0L
            while (noticePumpRunning.get()) {
                runCatching {
                    if (file.isFile) {
                        RandomAccessFile(file, "r").use { raf ->
                            val length = raf.length()
                            if (length < position) position = 0L
                            raf.seek(position)
                            while (true) {
                                val line = raf.readLine() ?: break
                                lines.add(line)
                            }
                            position = raf.filePointer
                        }
                    }
                }
                Thread.sleep(120)
            }
        }, "tor-notice").apply {
            isDaemon = true
            start()
        }
        return lines
    }

    private suspend fun awaitBootstrap(
        settings: TorEngineSettings,
        timeoutMs: Long,
        logLines: ConcurrentLinkedQueue<String>,
        processStdout: Process?,
        daemonAlive: () -> Boolean,
        patienceMs: Long = 0L,
        bridges: List<WebTunnelBridge> = emptyList(),
        lastChance: Boolean = false,
        swapped: Boolean = false,
        late: List<WebTunnelBridge> = emptyList(),
    ) {
        withContext(Dispatchers.IO) {
            withTimeout(maxOf(timeoutMs, TorBootstrapClock.MAX_WAVE_MS) + 15_000L) {
                val stdout = processStdout?.let { BufferedReader(InputStreamReader(it.inputStream)) }
                val recent = ArrayDeque<String>()
                var lastPercent = 0
                var lastProblem = ""
                var reachedHandshake = false
                var controlWatch: TorControlWatch? = null
                val startedAt = tick()
                val clock = TorBootstrapClock(startedAt, timeoutMs)
                var trafficPolledAt = startedAt - TRAFFIC_POLL_MS
                var exitsInCountry: Int? = null
                lastWaveCarried = false
                lastWaveStalled = false
                val fresh = TorWavePlan.freshIn(bridges, late)
                var inherited = if (swapped) -1 else 0
                var silentLeft = SILENT_BRIDGES_PER_WAVE
                var silentAskedAt = startedAt - SILENT_ASK_AGAIN_MS
                var requestDropped = false
                var wasDropped = false
                var idlePolls = 0
                var askedAgainAt = startedAt - ASK_AGAIN_MS
                val coldStart = lastStartWasCold
                val ptCrashes = PtCrashCounter()
                var ptDeaths = 0
                TorLiveFlow.newAttempt()
                TorLiveFlow.start(TorFlowStageId.PT, "transport plugin", listOf("cache" to if (coldStart) "cold" else "warm"))
                TorLiveFlow.fact(TorFlowStageId.DIRECTORY, "cache", if (coldStart) "cold (download)" else "warm (on disk)")
                try {
                    while (true) {
                    coroutineContext.ensureActive()
                    var line = logLines.poll()
                    if (line == null && stdout?.ready() == true) {
                        line = stdout.readLine()
                    }
                    while (line != null) {
                        if (line.isNotBlank()) {
                            AppLogRepository.debug(LogSource.TOR, line.take(400))
                            recent.addLast(line.take(240))
                            while (recent.size > 24) recent.removeFirst()
                            TorLanes.onLogLine(line)
                        }
                        if (line.contains("helper program for dynamic executables", ignoreCase = true)) {
                            error("Android linker was started instead of Tor. Direct exec of libtor.so is required.")
                        }
                        if (PtCrashCounter.isPtTermination(line) && torThread != null) jniTainted = true
                        if (PtCrashCounter.isPtTermination(line)) {
                            ptDeaths++
                            TorLiveFlow.fact(TorFlowStageId.PT, "terminations", ptDeaths.toString())
                        }
                        if (ptCrashes.record(line, tick()) && !reachedHandshake) {
                            throw TorPtCrashLoopException(
                                "Tor transport plugin keeps crashing (${PtCrashCounter.LIMIT}x in " +
                                    "${PtCrashCounter.WINDOW_MS / 1000}s): ${sanitize(line)}",
                            )
                        }
                        if (TorBootstrapWatch.isProxyRefusal(line)) {
                            throw TorPtProxyRefusedException(sanitize(line))
                        }
                        if (isFatalLine(line)) {
                            lastProblem = sanitize(line)
                            AppLogRepository.warning(LogSource.TOR, lastProblem)
                        }
                        if (TorBootstrapWatch.clockIsWrong(line)) throw ClockFault.error(sanitize(line))
                        if (TorLanes.clockRefused()) {
                            throw ClockFault.error("the certificates of the bridges are from the future")
                        }
                        if (clockDoubt.isEmpty() && TorBootstrapWatch.clockInDoubt(line)) clockDoubt = sanitize(line)
                        if (TorBootstrapWatch.isProgressLine(line)) {
                            clock.line(tick())
                        }
                        if (TorBootstrapWatch.isDroppedRequest(line)) requestDropped = true
                        val percent = bootstrapPercent(line)
                        if (percent != null && percent != lastPercent) {
                            if (inherited < 0) inherited = percent
                            lastPercent = percent
                            clock.percent(tick(), percent)
                            if (TorBootstrapWatch.marksHandshake(percent, inherited)) reachedHandshake = true
                            TorLiveFlow.onBootstrap(percent, TorLiveFlow.phaseOf(line))
                            TorStatusStore.update(
                                phase = if (percent >= 100) TorPhase.CONNECTED else TorPhase.BOOTSTRAPPING,
                                bootstrapPercent = percent,
                                detail = if (percent >= 100) {
                                    "Tor circuit is ready · SOCKS 127.0.0.1:${settings.socksPort}"
                                } else {
                                    "Bootstrapping Tor $percent%"
                                },
                            )
                            if (percent >= 100) {
                                waitForSocks(settings.daemonSocksPort)
                                return@withTimeout
                            }
                        }
                        line = logLines.poll() ?: if (stdout?.ready() == true) stdout.readLine() else null
                    }
                    if (controlWatch == null) {
                        controlWatch = TorControlClient.openWatch(lastControlPort, lastControlSocket)
                    }
                    val controlPercent = controlWatch?.bootstrapPercent()
                    if (controlPercent == null && controlWatch != null) {
                        runCatching { controlWatch.close() }
                        controlWatch = null
                    }
                    if (controlPercent != null && controlPercent != lastPercent) {
                        if (inherited < 0) inherited = controlPercent
                        lastPercent = controlPercent
                        clock.percent(tick(), controlPercent)
                        if (TorBootstrapWatch.marksHandshake(controlPercent, inherited)) reachedHandshake = true
                        TorLiveFlow.onBootstrap(controlPercent, "")
                        TorStatusStore.update(
                            phase = if (controlPercent >= 100) TorPhase.CONNECTED else TorPhase.BOOTSTRAPPING,
                            bootstrapPercent = controlPercent,
                            detail = if (controlPercent >= 100) {
                                "Tor circuit is ready · SOCKS 127.0.0.1:${settings.socksPort}"
                            } else {
                                "Bootstrapping Tor $controlPercent%"
                            },
                        )
                        if (controlPercent >= 100) {
                            waitForSocks(settings.daemonSocksPort)
                            return@withTimeout
                        }
                    }
                    if (!daemonAlive() && lastPercent < 100) {
                        val extra = drainRemaining(logLines, stdout)
                        extra.forEach { leftover ->
                            if (leftover.isNotBlank()) {
                                AppLogRepository.debug(LogSource.TOR, leftover.take(400))
                                recent.addLast(leftover.take(240))
                            }
                        }
                        val exit = processStdout?.let { runCatching { it.exitValue() }.getOrNull() }
                        error(
                            lastProblem.ifBlank {
                                "Tor exited before bootstrap finished exit=$exit last=${recent.joinToString(" | ")}"
                            },
                        )
                    }
                    if (controlWatch != null && tick() - trafficPolledAt >= TRAFFIC_POLL_MS) {
                        trafficPolledAt = tick()
                        val read = controlWatch.trafficRead()
                        if (read != null) {
                            clock.bytes(trafficPolledAt, read)
                        } else {
                            // A late answer would be taken for the next one.
                            runCatching { controlWatch.close() }
                            controlWatch = null
                        }
                        if (inherited > 0 && clock.flows) reachedHandshake = true
                        if (TorBootstrapWatch.downloads(lastPercent)) {
                            val fetching = controlWatch?.isFetching()
                            if (fetching == null) {
                                runCatching { controlWatch?.close() }
                                controlWatch = null
                            }
                            idlePolls = if (fetching == false) idlePolls + 1 else 0
                            if (requestDropped) wasDropped = true
                            val idleEnough = idlePolls >= if (wasDropped) IDLE_POLLS_DROPPED else IDLE_POLLS
                            if ((requestDropped || idleEnough) && trafficPolledAt - askedAgainAt >= ASK_AGAIN_MS) {
                                askedAgainAt = trafficPolledAt
                                requestDropped = false
                                idlePolls = 0
                                AppLogRepository.info(LogSource.TOR, "Tor asks for nothing at $lastPercent%; told to ask again")
                                signal("RELOAD")
                                clock.asked(tick())
                            }
                        }
                    }
                    val slowBridges = TorBootstrapWatch.slowHandshake(TorLanes.quickestAnswerMs(bridgesInUse))
                    if (reachedHandshake && silentLeft > 0 && TorBootstrapWatch.downloads(lastPercent) &&
                        (clock.silent(tick()) || clock.crawls(tick(), slowLine = slowBridges)) &&
                        tick() - silentAskedAt >= SILENT_ASK_AGAIN_MS
                    ) {
                        silentAskedAt = tick()
                        if (leaveSilentBridge(bridges)) {
                            silentLeft--
                            clock.restart(tick())
                        }
                    }
                    if (reachedHandshake && exitsInCountry == null && pinnedCountry.isNotEmpty() &&
                        clock.idleMs(tick()) >= EXIT_CHECK_IDLE_MS
                    ) {
                        exitsInCountry = pinnedExitCount()
                        if (exitsInCountry == 0 && runInterruptible { useAutomaticExit() }) clock.restart(tick())
                    }
                    val answered = !reachedHandshake && TorLanes.fastestAnswered(fresh, 1).isNotEmpty()
                    val patience = TorBootstrapWatch.wavePatienceMs(patienceMs, answered)
                    if (TorBootstrapWatch.handshakeMissed(
                            elapsedMs = tick() - startedAt,
                            reachedHandshake = reachedHandshake,
                            coldStart = coldStart,
                            enabled = settings.stageTimeouts,
                            patienceMs = patience,
                        )
                    ) {
                        val waited = if (patience > 0L) patience else TorBootstrapWatch.handshakeDeadlineMs(coldStart)
                        error(
                            lastProblem.ifBlank {
                                "Tor handshake not done in ${waited / 1000}s " +
                                    "(stage timeout, at $lastPercent%)"
                            },
                        )
                    }
                    val now = tick()
                    val stalled = lastPercent in 1..99 &&
                        TorBootstrapWatch.stallApplies(reachedHandshake, patience) &&
                        clock.idleMs(now) >= TorBootstrapWatch.stallBudgetMs(
                            lastPercent, reachedHandshake, coldStart || !settings.stageTimeouts, patient = patienceMs > 0L,
                            fewExits = pinnedCountry.isNotEmpty() && exitsInCountry.let { it != null && it < TorExitCensus.FEW_EXITS },
                        ) ||
                        !lastChance && reachedHandshake && TorBootstrapWatch.downloads(lastPercent) &&
                        clock.quietMs(now) >= TorBootstrapClock.DEAD_MS && TorLanes.fastestAnswered(bridges, 1).isNotEmpty()
                    val expired = clock.expired(now)
                    if ((stalled || expired) && reachedHandshake && !clock.overMax(now) &&
                        (lastChance || exitsInCountry.let { it != null && it < TorExitCensus.FEW_EXITS }) &&
                        runInterruptible { useAutomaticExit() }
                    ) {
                        clock.restart(tick())
                        kotlinx.coroutines.delay(150)
                        continue
                    }
                    if (expired) {
                        error(lastProblem.ifBlank { "Tor not ready after ${(now - startedAt) / 1000}s (at $lastPercent%)" })
                    }
                    if (stalled) {
                        error(
                            lastProblem.ifBlank {
                                "Tor stuck at $lastPercent%. No bridge is completing the circuit."
                            },
                        )
                    }
                    kotlinx.coroutines.delay(150)
                    }
                } finally {
                    lastWaveCarried = TorBootstrapWatch.keepsBridges(reachedHandshake, clock.carried, lastPercent)
                    lastWaveStalled = reachedHandshake && clock.silent(tick())
                    lastWaveRan = runCatching { daemonAlive() }.getOrDefault(false)
                    lastWaveHandshake = reachedHandshake
                    runCatching { controlWatch?.close() }
                }
            }
        }
    }

    private fun tick(): Long = System.nanoTime() / 1_000_000L

    private fun drainRemaining(
        logLines: ConcurrentLinkedQueue<String>,
        stdout: BufferedReader?,
    ): List<String> {
        val extra = mutableListOf<String>()
        while (true) {
            val line = logLines.poll() ?: break
            extra += line
        }
        if (stdout != null) {
            runCatching {
                while (stdout.ready()) {
                    val line = stdout.readLine() ?: break
                    extra += line
                }
            }
        }
        return extra
    }

    private fun waitForSocks(port: Int) {
        repeat(25) {
            val ready = runCatching {
                Socket().use { socket ->
                    socket.connect(InetSocketAddress("127.0.0.1", port), 200)
                    true
                }
            }.getOrDefault(false)
            if (ready) return
            Thread.sleep(200)
        }
        AppLogRepository.warning(
            LogSource.TOR,
            "Tor reported 100% but SOCKS 127.0.0.1:$port was not accepting yet",
        )
    }

    private fun bootstrapPercent(line: String): Int? {
        val match = BOOTSTRAP_PATTERN.find(line) ?: return null
        return match.groupValues.getOrNull(1)?.toIntOrNull()
    }

    private fun isFatalLine(line: String): Boolean {
        val lower = line.lowercase()
        return lower.contains("no configured transport called") ||
            lower.contains("no such transport is supported") ||
            lower.contains("didn't launch any pluggable transport listeners") ||
            lower.contains("could not launch managed proxy") ||
            lower.contains("failed to bind") ||
            lower.contains("could not bind") ||
            lower.contains("address already in use") ||
            lower.contains("no such file or directory") ||
            lower.contains("permissions on directory") ||
            lower.contains("couldn't set permissions") ||
            lower.contains("failed to parse/validate config")
    }

    private fun sanitize(line: String): String = line
        .replace(Regex("""^\w+ \[[^\]]+\] """), "")
        .take(280)

    private fun noticeTail(file: File): String {
        if (!file.isFile || file.length() == 0L) return ""
        return runCatching {
            file.readLines().takeLast(16).joinToString(" | ").take(600)
        }.getOrDefault("")
    }

    private fun checkNativeBridgeAbi() {
        val libDir = appContext.applicationInfo.nativeLibraryDir.orEmpty()
        val osArch = System.getProperty("os.arch").orEmpty()
        val primaryAbi = Build.SUPPORTED_ABIS.firstOrNull().orEmpty()
        val hostX86 = primaryAbi.startsWith("x86") ||
            osArch.contains("x86") ||
            osArch.contains("amd64")
        val armLibs = libDir.contains("/arm64") ||
            libDir.endsWith("/arm") ||
            libDir.contains("/lib/arm")
        if (hostX86 && armLibs) {
            error(
                "This ARM build runs under x86 emulation; the WebTunnel plugin cannot start here. " +
                    "Install the x86_64 (or universal) APK on this emulator — not the arm64 split.",
            )
        }
    }

    private fun preparePrivateDir(dir: File): File {
        dir.mkdirs()
        dir.setReadable(true, true)
        dir.setWritable(true, true)
        dir.setExecutable(true, true)
        runCatching { Os.chmod(dir.absolutePath, MODE_0700) }
        File(dir, "lock").delete()
        File(dir, TorLaunchArgs.CONTROL_SOCKET_NAME).delete()
        return dir
    }

    private fun installedOrNative(installedName: String, nativeName: String): File? = firstExisting(
        File(appContext.filesDir, "tor/bin/$installedName"),
        NativePrograms.file(appContext, nativeName),
    )

    private fun firstExisting(vararg files: File): File? =
        files.firstOrNull { it.isFile && it.length() > 0L }

    companion object {
        private val BOOTSTRAP_PATTERN = Regex("Bootstrapped (\\d+)%")

        @Volatile private var jniTainted = false
        internal const val DIRECT_BOOTSTRAP_TIMEOUT_MS = 30_000L
        internal const val BRIDGE_BOOTSTRAP_TIMEOUT_MS = 90_000L
        private const val TRAFFIC_POLL_MS = 1_000L
        private const val EXIT_MS = 3_000L
        private const val OUTPUT_MS = 1_000L
        private const val EXIT_CHECK_IDLE_MS = 3_000L
        private const val SILENT_BRIDGES_PER_WAVE = 2
        private const val SILENT_ASK_AGAIN_MS = 5_000L
        private const val IDLE_POLLS = 3
        private const val IDLE_POLLS_DROPPED = 2
        private const val ASK_AGAIN_MS = 2_000L
        private const val MODE_0700 = 448
    }
}
