package com.uacspoofer.mobile.engine.tor

import android.net.VpnService
import com.uacspoofer.mobile.settings.TunBackend
import com.uacspoofer.mobile.vpn.SocksTunRelay
import android.os.ParcelFileDescriptor
import com.uacspoofer.mobile.engine.direct.DirectExitProvider
import com.uacspoofer.mobile.engine.direct.GateExit
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.mci.DomesticDirect
import com.uacspoofer.mobile.mci.DomesticSocksSplit
import com.uacspoofer.mobile.platform.LocalPorts
import com.uacspoofer.mobile.settings.NetworkGuardStore
import com.uacspoofer.mobile.settings.AdvancedSettingsData
import com.uacspoofer.mobile.settings.CONNECTION_MODE_PROXY
import com.uacspoofer.mobile.vpn.ClockFault
import com.uacspoofer.mobile.vpn.NetworkFingerprintResolver
import com.uacspoofer.mobile.vpn.TunStats
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runInterruptible
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.withContext

class TorConnectionCoordinator(
    private val service: VpnService,
    private val daemon: TorDaemon,
    private val engineStore: TorEngineStore,
    private val fingerprintResolver: NetworkFingerprintResolver,
) {
    private val appContext = service.applicationContext
    private val tunRelay = SocksTunRelay()
    private val scoreStore = TorBridgeScoreStore(appContext)
    @Volatile private var tunDescriptor: ParcelFileDescriptor? = null
    @Volatile private var lastBridges: List<WebTunnelBridge> = emptyList()
    @Volatile private var sessionNetworkKey: String = ""
    private val watchdog = TorWatchdogJudge()
    private val watchdogPace = TorWatchdogPace()
    private val preScan = TorPreScanGate(System::currentTimeMillis)
    @Volatile private var sessionBridge: WebTunnelBridge? = null
    @Volatile private var throughputMeasured = false
    @Volatile private var extras: Thread? = null
    @Volatile private var sessionFingerprint: com.uacspoofer.mobile.vpn.NetworkFingerprint? = null
    @Volatile private var netChangeLooks = 0
    @Volatile private var netChangeHandle = -1L
    @Volatile private var fastRelaysApplied = false
    @Volatile private var lastTrafficRead = 0L
    @Volatile private var lastTrafficAt = 0L
    private val slowCircuit = TorSlowCircuit()
    @Volatile private var connectedAt = 0L
    @Volatile private var sessionSocksPort = 0
    @Volatile private var riseupExit: GateExit? = null

    @Volatile private var exitFallback = ""

    private fun noteExitFallback() {
        val code = daemon.exitFallback
        if (code.isEmpty() || code == exitFallback) return
        exitFallback = code
        TorStatusStore.setExitFallback(code)
        TorLiveFlow.fact(TorFlowStageId.CIRCUITS, "exit", "auto (nothing reachable in ${code.uppercase()})")
    }

    private fun sessionExit(settings: TorEngineSettings): TorEngineSettings =
        if (exitFallback.isNotEmpty() && settings.exitCountryCode == exitFallback) {
            settings.copy(exitCountryCode = TorExitCountry.AUTOMATIC, exitStrict = false)
        } else {
            settings
        }

    fun publicSocksPort(): Int = sessionSocksPort

    private fun withSessionPort(settings: TorEngineSettings): TorEngineSettings {
        val port = sessionSocksPort
        if (port !in 1024..65535 || port == settings.socksPort) return settings
        return settings.copy(socksPort = port).validated()
    }

    suspend fun connect(
        settings: AdvancedSettingsData,
        backend: TunBackend,
        establishTun: (AdvancedSettingsData) -> ParcelFileDescriptor?,
    ) {
        TorLiveFlow.reset()
        TorLanes.reset()
        val stored = engineStore.snapshot()
        val userPort = settings.socksPort.takeIf { settings.connectionMode == CONNECTION_MODE_PROXY }
        LocalPorts.prepare(appContext, userPort, stored.socksPort)
        sessionSocksPort = userPort ?: LocalPorts.of(stored.socksPort)
        val torSettings = withSessionPort(stored)
        val networkKey = currentNetworkKey()
        sessionNetworkKey = networkKey
        sessionFingerprint = runCatching { fingerprintResolver.captureAdaptive() }.getOrNull()
        netChangeLooks = 0
        fastRelaysApplied = false
        lastTrafficRead = 0L
        lastTrafficAt = 0L
        slowCircuit.reset()
        watchdog.reset()
        watchdogPace.reset()
        connectedAt = 0L
        exitFallback = ""
        TorStatusStore.setExitFallback("")
        TorLiveFlow.start(TorFlowStageId.POOL)
        val bridges = orderedBridges(torSettings, networkKey, publish = true)
        if (bridges.isEmpty()) {
            error("No ${transportLabel(torSettings)} bridges available. Paste bridge lines in the Tor settings.")
        }
        val startedAt = System.currentTimeMillis()
        val winner = try {
            bootstrap(torSettings, bridges, networkKey)
        } catch (error: Throwable) {
            TorLiveFlow.failRunning(error.message.orEmpty())
            TorLiveFlow.finish("")
            throw error
        }
        val bootstrapMs = System.currentTimeMillis() - startedAt
        TorLiveFlow.done(
            TorFlowStageId.CIRCUITS,
            winner?.label ?: "unknown bridge",
            listOf(
                "guards" to if (torSettings.dualGuards && lastBridges.size >= 2) "2 (conflux throughput)" else "1",
                "conflux" to "on",
                "transport" to (winner?.kind?.title ?: "?"),
                "bridge" to (winner?.label ?: "?"),
                "exit" to exitLabel(sessionExit(torSettings)),
            ),
        )
        DomesticDirect.ensure(appContext)
        val iranDirect = NetworkGuardStore.get(appContext).snapshot().iranDirect
        DomesticDirect.applyEnabled(iranDirect)
        val upstream = if (torSettings.riseupExit) startRiseupExit(torSettings.daemonSocksPort) else torSettings.daemonSocksPort
        LocalPorts.userPortError(appContext)?.let { throw it }
        check(DomesticSocksSplit.start(torSettings.socksPort, upstream)) {
            "DomesticSocksSplit failed on ${torSettings.socksPort} -> $upstream"
        }
        if (settings.connectionMode != CONNECTION_MODE_PROXY) {
            TorStatusStore.update(TorPhase.BRIDGING, 100, "Routing device traffic through Tor")
            TorLiveFlow.start(TorFlowStageId.TUN)
            val mtu = torSettings.effectiveMtu(settings.tunMtu)
            val backendSettings = if (backend == TunBackend.ZEPTUN) {
                settings.copy(tunMtu = mtu)
            } else settings
            val tun = checkNotNull(establishTun(backendSettings)) { "Android could not establish the VPN interface" }
            tunDescriptor = tun
            try {
                tunRelay.start(
                    service, backend, tun,
                    SocksTunRelay.Config(
                        torSettings.socksPort, mtu, udp = false, fakeDns = TorTunRelayConfig.MAP_DNS,
                    ),
                ) {
                    "tor/hev.yml" to TorTunRelayConfig.yaml(
                        mtu = mtu,
                        socksPort = torSettings.socksPort,
                        tunIpv4 = settings.tunAddress,
                        blockUdp = torSettings.blockUdp,
                        bigBuffers = torSettings.bigBuffers,
                    )
                }
            } catch (error: Throwable) {
                tunDescriptor = null
                runCatching { tun.close() }
                throw error
            }
            TorLiveFlow.done(
                TorFlowStageId.TUN,
                backend.label,
                listOf(
                    "MTU" to torSettings.effectiveMtu(settings.tunMtu).toString(),
                    "buffers" to if (torSettings.bigBuffers) "256 KB" else "64 KB",
                    "UDP" to if (backend == TunBackend.ZEPTUN) "DNS only (Tor SOCKS is TCP)" else
                        if (torSettings.blockUdp) "blocked (1 s)" else "open",
                ),
            )
        } else {
            TorLiveFlow.skip(TorFlowStageId.TUN, "Proxy mode: SOCKS 127.0.0.1:${torSettings.socksPort}")
        }
        TorLiveFlow.finish(winner?.label.orEmpty())
        if (torSettings.throughputScoring) {
            TorLiveFlow.fact(TorFlowStageId.THROUGHPUT, "when", "first watchdog tick, screen on")
        } else {
            TorLiveFlow.skip(TorFlowStageId.THROUGHPUT, "off")
        }
        if (torSettings.watchdog) {
            TorLiveFlow.start(TorFlowStageId.WATCHDOG, "every 60 s, screen on")
        } else {
            TorLiveFlow.skip(TorFlowStageId.WATCHDOG, "off")
        }
        sessionBridge = winner
        throughputMeasured = false
        connectedAt = System.currentTimeMillis()
        if (winner != null) {
            TorLanes.quickestAnswerMs(listOf(winner))?.let { engineStore.saveLastHandshakeMs(networkKey, it) }
            preScan.connected(networkKey, TorLanes.quickestAnswerMs(lastBridges))
            engineStore.saveLastGoodBridge(networkKey, winner.raw)
            scoreStore.recordSuccess(networkKey, winner)
        }
        val fragmented = TorLanes.lanes.value.firstOrNull { it.state == TorLaneState.SELECTED }?.split == true
        engineStore.saveLastConnect(
            TorLastConnect(
                atMillis = System.currentTimeMillis(),
                bridgeEndpoint = winner?.label.orEmpty(),
                bootstrapMs = bootstrapMs,
                fragment = fragmented,
                warm = !daemon.lastStartWasCold,
            ),
        )
        val readyDetail = if (settings.connectionMode == CONNECTION_MODE_PROXY) {
            "Tor / WebTunnel ready · Proxy SOCKS 127.0.0.1:${torSettings.socksPort}"
        } else {
            "Tor / WebTunnel ready · Tunnel VPN through Tor"
        } + if (exitFallback.isEmpty()) "" else " · " + TorExitCountry.fallbackNotice(exitFallback, persian = false)
        TorStatusStore.update(TorPhase.CONNECTED, 100, readyDetail)
        AppLogRepository.info(
            LogSource.TOR,
            "Tor engine connected mode=${settings.connectionMode} bridge=${winner?.label ?: "unknown"} " +
                "transport=${winner?.transport ?: "unknown"} bootstrap=${bootstrapMs}ms " +
                "warm=${!daemon.lastStartWasCold} split-hello=$fragmented",
        )
    }

    private suspend fun startRiseupExit(torPort: Int): Int {
        TorStatusStore.update(TorPhase.BRIDGING, 100, "Starting the RiseupVPN exit behind Tor")
        val exit = GateExit(appContext, DirectExitProvider.RISEUP)
        riseupExit = exit
        return try {
            val port = java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress()).use { it.localPort }
            val country = exit.start(torPort, port, "", 6, null, null)
            AppLogRepository.info(LogSource.TOR, "Tor exit chained to RiseupVPN country=$country")
            port
        } catch (error: CancellationException) {
            exit.stop()
            riseupExit = null
            throw error
        } catch (error: Exception) {
            exit.stop()
            riseupExit = null
            AppLogRepository.warning(LogSource.TOR, "RiseupVPN did not start behind Tor; using the Tor exit: ${error.message}")
            torPort
        }
    }

    fun isDaemonRunning(): Boolean = daemon.isRunning()

    fun isRelayRunning(): Boolean = tunRelay.isRunning()

    fun tunStats(): TunStats = tunRelay.stats()

    suspend fun applyExitCountry(settings: TorEngineSettings) = withContext(Dispatchers.IO) {
        check(daemon.isRunning()) { "Tor is not running" }
        val validated = liveExitSettings(settings)
        val country = exitLabel(validated)
        exitFallback = ""
        TorStatusStore.setExitFallback("")
        watchdog.reset()
        if (runInterruptible { daemon.applyExitCountry(validated) }) {
            if (daemon.pinnedExitCount() == 0 && runInterruptible { daemon.useAutomaticExit() }) {
                noteExitFallback()
                return@withContext
            }
            AppLogRepository.info(
                LogSource.TOR,
                "Applied ExitNodes={$country} via control port (no restart)",
            )
            return@withContext
        }
        ensureActive()
        check(daemon.isRunning()) { "Tor ended during the change of the exit" }
        AppLogRepository.warning(
            LogSource.TOR,
            "Control-port ExitNodes={$country} failed; restarting Tor with pinned torrc",
        )
        restartDaemon(validated)
        AppLogRepository.info(LogSource.TOR, "Restarted Tor with ExitNodes={$country} strict=${validated.exitStrict}")
    }

    suspend fun rebuildForExitCountry(settings: TorEngineSettings) = withContext(Dispatchers.IO) {
        val validated = liveExitSettings(settings)
        AppLogRepository.warning(LogSource.TOR, "Rebuilding Tor circuits for ExitNodes={${exitLabel(validated)}}")
        restartDaemon(validated)
    }

    suspend fun watchdogTick(screenOn: Boolean): Boolean = withContext(Dispatchers.IO) {
        val settings = withSessionPort(engineStore.snapshot())
        val session = connectedAt
        riseupExit?.takeIf { !it.isRunning() }?.let { dead ->
            dead.stop()
            if (connectedAt != session) return@withContext true
            riseupExit = null
            DomesticSocksSplit.stop()
            DomesticSocksSplit.start(settings.socksPort, settings.daemonSocksPort)
            AppLogRepository.warning(LogSource.TOR, "RiseupVPN exit stopped; traffic is back on the Tor exit")
        }
        if (!settings.watchdog || !screenOn || !daemon.isRunning()) return@withContext true
        checkNetworkChange()
        val inGrace = connectedAt == 0L || System.currentTimeMillis() - connectedAt < WATCHDOG_GRACE_MS
        val traffic = sampleTraffic()
        val ok = socksCheck(settings.socksPort, watchdog.probeTimeoutMs())
        if (connectedAt != session) return@withContext true
        TorLiveFlow.fact(
            TorFlowStageId.WATCHDOG,
            "last check",
            java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date()) + if (ok) " ok" else " failed",
        )
        val overMs = traffic?.millis ?: TorWatchdogJudge.MINUTE_MS
        val verdict = watchdog.judge(ok, inGrace, traffic?.bytes, overMs)
        if (verdict == TorWatchdogJudge.Verdict.OK) {
            if (!inGrace) maybeApplyFastRelays(settings)
            if (!inGrace) maybeSwapSlowCircuit(settings, traffic)
            startExtras(settings, session)
            return@withContext true
        }
        if (daemon.pinnedCountry.isNotEmpty() && !inGrace &&
            watchdog.blamesExit(traffic?.bytes, daemon.pinnedExitCount(), overMs) && runInterruptible { daemon.useAutomaticExit() }
        ) {
            noteExitFallback()
            watchdog.reset()
            return@withContext true
        }
        if (verdict == TorWatchdogJudge.Verdict.IGNORED) {
            AppLogRepository.info(
                LogSource.TOR,
                "Tor watchdog probe failed but ignored (" +
                    (if (inGrace) "grace period" else "Tor read ${(traffic?.bytes ?: 0L) / 1024} KB") + ")",
            )
            return@withContext true
        }
        val failures = watchdog.failures
        AppLogRepository.warning(LogSource.TOR, "Tor watchdog SOCKS check failed ($failures/${TorWatchdogJudge.MAX_FAILURES})")
        if (failures == WATCHDOG_WIDEN_AFTER) widenBridges(settings)
        if (failures == WATCHDOG_NEWNYM_AFTER) daemon.signal("NEWNYM")
        verdict != TorWatchdogJudge.Verdict.GIVE_UP
    }

    fun watchdogDue(waitedMs: Long): Boolean = watchdogPace.due(waitedMs)

    fun watchdogAgainIn(intervalMs: Long, stepMs: Long): Long = watchdogPace.again(intervalMs, stepMs)

    fun watchdogStepMs(stepMs: Long): Long = watchdogPace.step(stepMs)

    suspend fun networkStep(screenOn: Boolean) = withContext(Dispatchers.IO) {
        if (!screenOn || connectedAt == 0L || !daemon.isRunning()) return@withContext
        if (!engineStore.snapshot().watchdog) return@withContext
        val base = sessionFingerprint ?: return@withContext
        val quick = runCatching { fingerprintResolver.capture() }.getOrNull() ?: return@withContext
        val closer = TorWatchdogPace.looksCloser(
            pending = netChangeLooks > 0,
            hasNetwork = quick.networkHandle >= 0L,
            vpn = quick.transport.contains("vpn", ignoreCase = true),
            same = quick.isSameUnderlyingNetwork(base),
        )
        if (closer) checkNetworkChange()
    }

    val watchdogDoubts: Boolean get() = watchdog.failures > 0

    private fun widenBridges(settings: TorEngineSettings) {
        val more = TorWavePlan.build(orderedBridges(settings, sessionNetworkKey)).firstOrNull().orEmpty()
        val pool = (lastBridges + more).distinctBy { it.fingerprint.ifBlank { it.raw } }
        val ok = daemon.narrowBridges(pool)
        AppLogRepository.info(LogSource.TOR, "Gave Tor ${pool.size} bridges again applied=$ok")
    }

    private data class Traffic(val bytes: Long, val millis: Long)

    private fun sampleTraffic(): Traffic? {
        val read = daemon.trafficRead() ?: return null
        val now = System.currentTimeMillis()
        val before = lastTrafficRead
        val beforeAt = lastTrafficAt
        lastTrafficRead = read
        lastTrafficAt = now
        if (beforeAt == 0L || read < before || now <= beforeAt) return null
        return Traffic(read - before, now - beforeAt)
    }

    private fun maybeApplyFastRelays(settings: TorEngineSettings) {
        if (fastRelaysApplied) return
        fastRelaysApplied = true
        if (!settings.fastRelays) return
        var list = engineStore.fastRelayList.split(',').filter { it.length == 40 }
        if (list.size < TorFastRelays.MIN_USABLE || System.currentTimeMillis() - engineStore.fastRelayAt !in 0..TorFastRelays.REFRESH_MS) {
            val body = daemon.controlBigInfo("ns/all")
            val picked = body?.let { TorFastRelays.pickMiddles(TorFastRelays.parse(it)) }.orEmpty()
            if (picked.size >= TorFastRelays.MIN_USABLE) {
                list = picked
                engineStore.fastRelayList = picked.joinToString(",")
            }
        }
        val conf = TorFastRelays.middleNodesConf(list)
        val ok = daemon.setConf(conf)
        val label = if (list.size >= TorFastRelays.MIN_USABLE) "${list.size} fast middles" else "default (list empty)"
        AppLogRepository.info(LogSource.TOR, "Fast relays: $label applied=$ok")
        TorLiveFlow.fact(TorFlowStageId.CIRCUITS, "middle relays", if (ok) label else "default")
        if (ok && list.size >= TorFastRelays.MIN_USABLE) daemon.signal("NEWNYM")
    }

    private fun maybeSwapSlowCircuit(settings: TorEngineSettings, traffic: Traffic?) {
        if (!settings.slowCircuitSwap || traffic == null) return
        val kbps = TorSlowCircuit.kbps(traffic.bytes, traffic.millis)
        TorLiveFlow.fact(TorFlowStageId.WATCHDOG, "Tor read rate", "$kbps KB/s")
        val stored = sessionBridge?.let { scoreStore.scores(sessionNetworkKey)[TorBridgeRanking.key(it)]?.throughputKbps } ?: 0
        if (slowCircuit.tick(traffic.bytes, traffic.millis, System.currentTimeMillis(), stored)) {
            AppLogRepository.info(LogSource.TOR, "Slow circuits under load ($kbps KB/s); NEWNYM")
            daemon.signal("NEWNYM")
            TorLiveFlow.fact(TorFlowStageId.WATCHDOG, "slow-circuit swap", java.text.SimpleDateFormat("HH:mm:ss", java.util.Locale.US).format(java.util.Date()))
        }
    }

    private fun startExtras(settings: TorEngineSettings, session: Long) {
        if (extras?.isAlive == true || session == 0L) return
        extras = Thread({
            // New bridges help the next connection, so they come first.
            if (settings.bridgeRefresh) runCatching { TorBridgeRefresh.run(engineStore, settings) { connectedAt == session } }
            if (connectedAt == session) maybeMeasureThroughput(settings)
        }, "tor-extras").apply { isDaemon = true; start() }
    }

    private fun maybeMeasureThroughput(settings: TorEngineSettings) {
        if (!settings.throughputScoring || throughputMeasured) return
        val bridge = sessionBridge ?: return
        throughputMeasured = true
        TorLiveFlow.start(TorFlowStageId.THROUGHPUT, "256 KB through Tor")
        val kbps = runCatching { TorThroughputProbe.measureKbps(settings.socksPort) }.getOrDefault(0)
        if (kbps > 0) TorLiveFlow.done(TorFlowStageId.THROUGHPUT, "$kbps KB/s", listOf("bridge" to bridge.label))
        else TorLiveFlow.fail(TorFlowStageId.THROUGHPUT, "test download failed")
        if (kbps > 0) {
            scoreStore.recordThroughput(sessionNetworkKey, bridge, kbps)
            AppLogRepository.info(LogSource.TOR, "Bridge ${bridge.label} throughput ${kbps} KB/s")
        }
    }

    private suspend fun checkNetworkChange() {
        val current = runCatching { fingerprintResolver.captureAdaptive() }.getOrNull() ?: return
        val base = sessionFingerprint
        if (base == null) {
            if (current.networkHandle >= 0L) sessionFingerprint = current
            return
        }
        val vpn = current.transport.contains("vpn", ignoreCase = true)
        val looks = TorWatchdogPace.changeLooks(
            before = netChangeLooks,
            beforeHandle = netChangeHandle,
            handle = current.networkHandle,
            same = vpn || current.isSameUnderlyingNetwork(base),
        )
        netChangeLooks = looks
        netChangeHandle = current.networkHandle
        if (!TorWatchdogPace.changeConfirmed(looks)) return
        netChangeLooks = 0
        fastRelaysApplied = false
        lastTrafficRead = 0L
        lastTrafficAt = 0L
        slowCircuit.reset()
        AppLogRepository.info(
            LogSource.TOR,
            "Network changed (${base.transport} → ${current.transport}); SIGNAL ACTIVE + NEWNYM instead of restart",
        )
        daemon.signal("ACTIVE")
        daemon.signal("NEWNYM")
        sessionFingerprint = current
        sessionNetworkKey = current.learningKey()
        TorLiveFlow.fact(TorFlowStageId.WATCHDOG, "network change", current.transport)
    }

    private fun socksCheck(port: Int, timeoutMs: Int): Boolean = runCatching {
        Socket(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))).use { socket ->
            socket.soTimeout = timeoutMs
            socket.connect(InetSocketAddress.createUnresolved(WATCHDOG_HOST, 80), timeoutMs)
            socket.getOutputStream().apply {
                write("HEAD /generate_204 HTTP/1.0\r\nHost: $WATCHDOG_HOST\r\n\r\n".toByteArray(Charsets.US_ASCII))
                flush()
            }
            socket.getInputStream().read() >= 0
        }
    }.getOrDefault(false)

    private fun transportLabel(settings: TorEngineSettings): String =
        TorTransport.fromId(settings.transportMode)?.title ?: "Tor"

    private fun exitLabel(settings: TorEngineSettings): String =
        settings.exitCountryCode.ifBlank { if (settings.fastExit) "fast:" + TorExitCountry.FAST_EXIT_CODES.joinToString(",") else "auto" }

    private fun liveExitSettings(settings: TorEngineSettings): TorEngineSettings {
        val validated = withSessionPort(settings).validated()
        return if (validated.exitCountryCode.isNotEmpty()) {
            validated.copy(exitStrict = true)
        } else {
            validated
        }
    }

    private suspend fun restartDaemon(settings: TorEngineSettings) {
        val bridges = lastBridges.ifEmpty {
            orderedBridges(settings, currentNetworkKey())
        }
        check(bridges.isNotEmpty()) { "No bridges to restart Tor" }
        daemon.start(settings, bridges, TorDaemon.BRIDGE_BOOTSTRAP_TIMEOUT_MS, lastChance = true)
        noteExitFallback()
        lastBridges = bridges
    }

    fun signalStop() {
        connectedAt = 0L
        DomesticSocksSplit.stop()
        daemon.abortCheck()
    }

    fun stop() {
        DomesticSocksSplit.stop()
        riseupExit?.stop()
        riseupExit = null
        tunDescriptor?.let { descriptor ->
            runCatching { tunRelay.stop() }
            tunDescriptor = null
            runCatching { descriptor.close() }
        }
        daemon.stop()
        connectedAt = 0L
        sessionSocksPort = 0
        watchdog.reset()
        exitFallback = ""
        TorStatusStore.setExitFallback("")
        if (TorLiveFlow.snapshot.value.stage(TorFlowStageId.WATCHDOG).state == TorFlowState.RUNNING) {
            TorLiveFlow.done(TorFlowStageId.WATCHDOG, "stopped (disconnected)")
        }
    }

    private suspend fun bootstrap(
        torSettings: TorEngineSettings,
        bridges: List<WebTunnelBridge>,
        networkKey: String,
    ): WebTunnelBridge? {
        if (ClockFault.behind()) throw ClockFault.error("the date of this device is before the day this version was made")
        daemon.slowLine = TorBootstrapWatch.slowHandshake(engineStore.lastHandshakeMs(networkKey))
        daemon.clockDoubt = ""
        TorStatusStore.update(TorPhase.BRIDGING, 0, "Checking WebTunnel bridges")
        val kinds = TorTransport.entries.filter(torSettings::uses)
        TorLanes.begin(bridges, kinds)
        AppLogRepository.info(
            LogSource.TOR,
            "Bridge candidates " + kinds.joinToString(" ") { kind -> "${kind.id}=${bridges.count { it.kind == kind }}" },
        )
        val webtunnel = bridges.filter { it.kind == TorTransport.WEBTUNNEL }
        val scan = if (webtunnel.isEmpty()) {
            TorLiveFlow.skip(TorFlowStageId.SCAN, "no WebTunnel bridges in this connect")
            emptyMap<WebTunnelBridge, Int>()
        } else if (!preScan.runs(networkKey)) {
            AppLogRepository.info(LogSource.TOR, "Bridge pre-scan left out: it cannot finish in time on this line")
            TorLiveFlow.skip(TorFlowStageId.SCAN, "slow line: no probe would answer in time")
            emptyMap<WebTunnelBridge, Int>()
        } else {
            TorLiveFlow.start(TorFlowStageId.SCAN, "TLS reachability probe")
            TorLanes.note(TorTransport.WEBTUNNEL, TorLaneBoard.SCANNING)
            val found = WebTunnelHandshake.scan(webtunnel)
            preScan.scanned(networkKey, found.live.size, found.outOfTime)
            found.live.also { live ->
                if (live.isNotEmpty()) scoreStore.recordScan(networkKey, live)
                val best = live.minByOrNull { it.value }
                val probed = minOf(webtunnel.size, WebTunnelHandshake.MAX_PROBE)
                TorLiveFlow.done(
                    TorFlowStageId.SCAN,
                    "${live.size}/$probed live",
                    listOf(
                        "probed" to probed.toString(),
                        "live" to live.size.toString(),
                        "best latency" to (best?.let { "${it.value} ms · ${it.key.label}" } ?: "-"),
                    ),
                )
            }
        }
        val live = TorBridgeRanking.order(
            scan.entries.sortedBy { it.value }.map { it.key },
            scoreStore.scores(networkKey),
            System.currentTimeMillis(),
        )
        val coolingScores = scoreStore.scores(networkKey)
        val coolingNow = System.currentTimeMillis()
        val ranked = (live + webtunnel.filterNot { it in scan.keys }).distinct()
            .partition { coolingScores[TorBridgeRanking.key(it)]?.coolingDown(coolingNow) != true }
            .let { (healthy, cooling) -> healthy + cooling }
        val waves = TorWavePlan.build(ranked + bridges.filter { it.kind != TorTransport.WEBTUNNEL })
        publishFragment(torSettings)
        var lastError: Throwable? = null
        var processUp = false
        val tried = mutableSetOf<WebTunnelBridge>()
        var kept = emptyList<WebTunnelBridge>()
        val keptOnce = mutableSetOf<WebTunnelBridge>()
        var late = emptyList<WebTunnelBridge>()
        var deadWaves = 0
        for ((index, planned) in waves.withIndex()) {
            val wave = TorWavePlan.withKept(kept, late + planned)
            delay(TorWavePlan.pauseBeforeMs(deadWaves))
            val carriedKept = kept
            val carriedLate = late
            val patienceMs = TorWavePlan.patienceMs(waves, index)
            val counts = kinds.mapNotNull { kind ->
                wave.count { it.kind == kind }.takeIf { it > 0 }?.let { "${kind.title} $it" }
            }.joinToString(" · ")
            TorLanes.wave(wave)
            TorLiveFlow.start(
                TorFlowStageId.BATCH,
                "${index + 1}/${waves.size}",
                listOf(
                    "wave" to "${index + 1}/${waves.size}",
                    "racing" to counts,
                    "bridges" to wave.joinToString { it.label },
                    "start" to if (processUp && torSettings.singleProcess) "control-port swap" else "new tor process",
                ),
            )
            TorStatusStore.update(
                TorPhase.BRIDGING,
                0,
                "WebTunnel batch ${index + 1}/${waves.size} · ${wave.size} bridge(s)",
            )
            AppLogRepository.info(
                LogSource.TOR,
                "Starting Tor wave=${index + 1}/${waves.size} $counts fragment=${torSettings.fragmentMode} " +
                    "patience=${patienceMs}ms reuse=${processUp && torSettings.singleProcess}",
            )
            val narrowing = CoroutineScope(Dispatchers.IO).launch { narrowToFastest(wave, carriedKept, carriedLate) }
            try {
                val swapped = processUp && torSettings.singleProcess && daemon.isRunning() &&
                    daemon.swapBridges(
                        wave,
                        TorDaemon.BRIDGE_BOOTSTRAP_TIMEOUT_MS,
                        patienceMs,
                        lastChance = index == waves.lastIndex,
                        late = carriedLate,
                    )
                if (!swapped) {
                    daemon.start(
                        sessionExit(torSettings),
                        wave,
                        TorDaemon.BRIDGE_BOOTSTRAP_TIMEOUT_MS,
                        keepOnFailure = torSettings.singleProcess,
                        patienceMs = patienceMs,
                        lastChance = index == waves.lastIndex,
                        late = carriedLate,
                    )
                }
                lastBridges = wave
                noteExitFallback()
                TorLiveFlow.done(TorFlowStageId.BATCH, facts = listOf("cache" to if (daemon.lastStartWasCold) "cold" else "warm"))
                scoreStore.recordDead(networkKey, TorLanes.wrongIdentity(wave))
                narrowing.cancel()
                val winner = resolveUsedBridge(wave)
                TorLanes.selected(winner)
                return winner
            } catch (error: Throwable) {
                narrowing.cancel()
                if (error is CancellationException && error !is TimeoutCancellationException) {
                    throw error
                }
                lastError = error
                processUp = daemon.isRunning()
                noteExitFallback()
                kept = if (daemon.lastWaveCarried) carryingBridges(wave).filter(keptOnce::add) else emptyList()
                late = TorWavePlan.stillDialing(
                    index,
                    wave,
                    TorLanes.unreachable() + TorLanes.wrongIdentity(wave).map { "${it.transport}:${it.reportKey}" },
                    TorLanes.fastestAnswered(wave, wave.size),
                    torRan = daemon.lastWaveRan,
                    reachedHandshake = daemon.lastWaveHandshake,
                )
                deadWaves = TorWavePlan.deadWaves(deadWaves, daemon.lastWaveRan)
                if (TorBootstrapWatch.slowHandshake(TorLanes.quickestAnswerMs(wave))) daemon.slowLine = true
                if (error is TorPtCrashLoopException || TorBootstrapWatch.isClockFault(error)) {
                    runCatching { daemon.stop() }
                    TorLanes.failed()
                    throw error
                }
                if (TorWavePlan.givesUp(deadWaves)) {
                    runCatching { daemon.stop() }
                    TorLanes.failed()
                    AppLogRepository.warning(
                        LogSource.TOR,
                        "Tor did not run in $deadWaves waves in a row; the other waves are left out: ${error.message.orEmpty()}",
                    )
                    throw IllegalStateException(TorBootstrapWatch.notStarted(error.message.orEmpty()), error)
                }
                val unreachable = TorLanes.unreachable()
                scoreStore.recordFailure(
                    networkKey,
                    wave.filter { it !in tried && it.kind != TorTransport.SNOWFLAKE && "${it.transport}:${it.reportKey}" in unreachable },
                )
                scoreStore.recordDead(networkKey, TorLanes.wrongIdentity(wave).filter { it !in tried })
                tried += wave - late.toSet()
                AppLogRepository.warning(
                    LogSource.TOR,
                    "Tor wave ${index + 1} failed: ${error.message.orEmpty()}",
                )
                if (!torSettings.singleProcess) runCatching { daemon.stop() }
                TorLiveFlow.branch(
                    "wave ${index + 1}/${waves.size}",
                    error.message.orEmpty(),
                    if (index + 1 < waves.size) "wave ${index + 2}" else "no bridges left",
                )
            }
        }
        runCatching { daemon.stop() }
        TorLanes.failed()
        TorBootstrapWatch.clockVerdict(
            lastWaveFailed = true,
            doubt = daemon.clockDoubt,
            expiredBridges = TorLanes.expiredBridges(),
            anyAnswered = TorLanes.anyAnswered(),
        )?.let { throw ClockFault.error(it) }
        throw IllegalStateException(
            lastError?.message?.ifBlank { null }
                ?: "None of the Tor bridges bootstrapped",
            lastError,
        )
    }

    private fun carryingBridges(wave: List<WebTunnelBridge>): List<WebTunnelBridge> {
        val used = runCatching { daemon.usedBridgeFingerprints() }.getOrDefault(emptyList()).toSet()
        val answered = TorLanes.fastestAnswered(wave, wave.size).sortedBy { it.fingerprint in daemon.silentBridges }
        return answered.filter { it.fingerprint in used }.ifEmpty { answered }.take(TorWavePlan.KEEP_CARRYING)
    }

    private suspend fun narrowToFastest(
        wave: List<WebTunnelBridge>,
        kept: List<WebTunnelBridge> = emptyList(),
        late: List<WebTunnelBridge> = emptyList(),
    ) {
        val fresh = wave - TorWavePlan.carrying(kept, late).toSet()
        val raced = fresh + late
        val scope = kotlin.coroutines.coroutineContext
        while (scope.isActive) {
            delay(NARROW_POLL_MS)
            if (TorLanes.fastestAnswered(fresh, 1).isEmpty()) continue
            delay(NARROW_SETTLE_MS)
            var answered = TorLanes.fastestAnswered(raced, raced.size)
            var polls = NARROW_USABLE_POLLS
            while (polls-- > 0 && scope.isActive && answered.count(TorLanes::isUsable) < minOf(NARROW_KEEP, answered.size)) {
                delay(NARROW_POLL_MS)
                answered = TorLanes.fastestAnswered(raced, raced.size)
            }
            val quickest = answered.sortedByDescending(TorLanes::isUsable).take(NARROW_KEEP)
            val best = TorWavePlan.fastestGuards(quickest, kept).filter { it.fingerprint !in daemon.silentBridges }
            if (best.isEmpty() || best.size >= wave.size || !scope.isActive) return
            if (daemon.narrowBridges(best)) {
                AppLogRepository.info(
                    LogSource.TOR,
                    "Guards narrowed to the fastest ${best.size}: " + best.joinToString { it.label },
                )
                TorLiveFlow.fact(TorFlowStageId.BATCH, "fastest kept", best.joinToString { it.label })
            }
            return
        }
    }

    private fun resolveUsedBridge(batch: List<WebTunnelBridge>): WebTunnelBridge? {
        if (batch.size == 1) return batch.first()
        val used = runCatching { daemon.usedBridgeFingerprints() }.getOrDefault(emptyList())
        val match = used.firstNotNullOfOrNull { fp -> batch.firstOrNull { it.fingerprint == fp } }
        if (match == null) {
            AppLogRepository.info(LogSource.TOR, "Could not tell which bridge Tor used; last-good not updated")
        } else {
            AppLogRepository.info(LogSource.TOR, "Tor is using bridge ${match.label}")
        }
        return match
    }

    private suspend fun currentNetworkKey(): String =
        runCatching { fingerprintResolver.captureAdaptive().learningKey() }.getOrDefault("unknown")

    private fun publishFragment(settings: TorEngineSettings) {
        val shape = "up to 8 pieces of ~${settings.fragmentLength} B · ${settings.fragmentDelayMs} ms apart"
        when (settings.fragmentMode) {
            TorEngineSettings.FRAGMENT_OFF -> TorLiveFlow.skip(TorFlowStageId.FRAGMENT, "off")
            TorEngineSettings.FRAGMENT_ON -> TorLiveFlow.done(
                TorFlowStageId.FRAGMENT,
                "always split",
                listOf("mode" to "on", "pieces" to shape),
            )
            else -> TorLiveFlow.done(
                TorFlowStageId.FRAGMENT,
                "whole hello first, split one 0.4 s later",
                listOf("mode" to "auto", "pieces" to shape),
            )
        }
    }

    private fun orderedBridges(settings: TorEngineSettings, networkKey: String, publish: Boolean = false): List<WebTunnelBridge> {
        val bundled = WebTunnelBridgeCatalog.loadBundled(appContext)
        val refreshed = WebTunnelBridgeParser.parseAll(engineStore.refreshedBridges)
        val pasted = WebTunnelBridgeParser.parseAll(settings.bridgeLines)
        val merged = WebTunnelBridgeCatalog.merge(
            userLines = settings.bridgeLines,
            lastGoodRaw = engineStore.lastGoodBridge(networkKey),
            bundled = bundled,
            refreshed = refreshed,
        ).filter { settings.uses(it.kind) }.let { TorBridgeDedupe.apply(it, pasted + refreshed) }
        AppLogRepository.info(
            LogSource.TOR,
            "Bridge pool mode=${settings.transportMode} user=${pasted.size} refreshed=${refreshed.size} " +
                "bundled=${bundled.size} usable=${merged.size}",
        )
        val scores = scoreStore.scores(networkKey)
        val now = System.currentTimeMillis()
        if (publish) {
            val lastGood = WebTunnelBridgeParser.parseLine(engineStore.lastGoodBridge(networkKey))
            TorLiveFlow.done(
                TorFlowStageId.POOL,
                "${merged.size} bridges",
                TorTransport.entries.filter(settings::uses).map { kind ->
                    kind.title to merged.count { it.kind == kind }.toString()
                } + listOf(
                    "last-good" to if (lastGood != null && settings.uses(lastGood.kind)) "1" else "0",
                    "scored" to merged.count { scores.containsKey(TorBridgeRanking.key(it)) }.toString(),
                    "pasted" to pasted.count { settings.uses(it.kind) }.toString(),
                    "bundled" to bundled.count { settings.uses(it.kind) }.toString(),
                    "refreshed" to refreshed.count { settings.uses(it.kind) }.toString(),
                    "cooled-down" to merged.count { scores[TorBridgeRanking.key(it)]?.coolingDown(now) == true }.toString(),
                ),
            )
        }
        return TorBridgeRanking.order(merged, scores, now)
    }

    private companion object {
        const val NARROW_POLL_MS = 150L
        const val NARROW_SETTLE_MS = 700L
        const val NARROW_KEEP = 3
        const val NARROW_USABLE_POLLS = 10
        const val WATCHDOG_WIDEN_AFTER = 2
        const val WATCHDOG_NEWNYM_AFTER = 3
        const val WATCHDOG_GRACE_MS = 60_000L
        const val WATCHDOG_HOST = "clients3.google.com"
    }
}
