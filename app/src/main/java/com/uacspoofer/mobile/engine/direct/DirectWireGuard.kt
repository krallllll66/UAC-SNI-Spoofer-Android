// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import android.net.VpnService
import com.uacspoofer.mobile.engine.pow.OobKeyFetch
import com.uacspoofer.mobile.engine.pow.PowCoreConfig
import com.uacspoofer.mobile.engine.pow.PowEngineSettings
import com.uacspoofer.mobile.settings.SniCatalog
import org.json.JSONArray
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runInterruptible
import android.os.SystemClock
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.vpn.NetworkFingerprint
import com.uacspoofer.mobile.vpn.NetworkFingerprintResolver
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

internal fun directWorker(work: () -> Unit) = Thread(null, work, "direct-wireguard", DIRECT_STACK_BYTES)

private const val DIRECT_STACK_BYTES = 4L * 1024 * 1024

internal class DirectWireGuard(private val service: VpnService) {
    private companion object {
        const val PREVIOUS_SESSION_LIMIT_MS = 10_000L
        val nativeWorkerLock = Any()
        @Volatile var nativeWorker: Thread? = null
    }

    @Volatile private var worker: Thread? = null
    private val networkResolver by lazy { NetworkFingerprintResolver(service) }
    private var pendingVerification: Triple<NetworkFingerprint, String, JSONObject>? = null
    private data class Backups(
        val network: NetworkFingerprint,
        val config: JSONObject,
        val routes: ArrayDeque<DirectCarrierCandidate>,
    )
    private var backups: Backups? = null

    private var carrierAnswered = false

    private var weakLine = false

    suspend fun start(settings: DirectEngineSettings, excludedCarrierIp: String?): Int {
        pendingVerification = null
        if (excludedCarrierIp == null) backups = null
        val directory = File(service.filesDir, "direct-wireguard")
        val androidIdentity = File(directory, "android-carrier.toml")
        val needsEnrollment = !androidIdentity.isFile
        val extra = if (needsEnrollment) 25_000L else 0L
        val parallel = settings.masqueH2Sni == PowEngineSettings.MASQUE_SNI_AUTO
        carrierAnswered = false
        suspend fun search(patient: Boolean = false): Int {
            val saved = if (parallel && settings.learnRoutes)
                DirectH2Profiles.find(service, captureNetwork(), excludedCarrierIp, allTransports = true) else null
            if (!parallel) tryRememberedProfile(settings, excludedCarrierIp)?.let { return it }
            val primaryIdentity = File(directory, "carrier.toml")
            val androidFirst = when {
                !primaryIdentity.isFile -> true
                !androidIdentity.isFile -> false
                else -> saved?.settings?.optBoolean("direct_android_identity") ?: true
            }
            suspend fun attempt(android: Boolean, parallel: Boolean): Int {
                if (android) prepareAndroidIdentity()
                return startProfile(settings, excludedCarrierIp, androidBootstrap = android, parallel = parallel,
                    saved = saved.takeIf { android == androidFirst }, patient = patient)
            }
            return startDirectH2WithFallback(
                allowRetry = true,
                startPrimary = { attempt(androidFirst, parallel) },
                startWithoutFragments = { attempt(!androidFirst, parallel) },
            )
        }
        return searchWithSecondRound(
            limitMs = settings.scanMode.startupTimeoutMs + extra,
            secondLimitMs = maxOf(settings.scanMode.startupTimeoutMs, PATIENT_ROUND_MS),
            answered = { parallel && carrierAnswered },
            search = {
                if (excludedCarrierIp != null) tryAlternate(settings) ?: search() else search()
            },
            again = {
                AppLogRepository.info(LogSource.XRAY, "Direct route search: addresses answered but no route held; searching once more")
                search(patient = true)
            },
        )
    }

    private suspend fun tryAlternate(settings: DirectEngineSettings): Int? {
        val available = backups ?: return null
        val current = captureNetwork()
        if (current == null || !available.network.isSameUnderlyingNetwork(current)) {
            backups = null
            return null
        }
        while (available.routes.isNotEmpty()) {
            val candidate = available.routes.removeFirst()
            DirectStatusStore.update(DirectPhase.BUILDING, 10, "Trying a verified route")
            try {
                return startProfile(settings, excludedCarrierIp = null, alternate = candidate to available.config)
            } catch (error: CancellationException) {
                throw error
            } catch (error: IllegalStateException) {
                AppLogRepository.warning(LogSource.XRAY, "Direct backup failed via ${candidate.transport.label} ${candidate.address}")
            }
        }
        return null
    }

    fun hasBackup(): Boolean = backups?.routes?.isNotEmpty() == true

    @Volatile var plainRoute = false
        private set

    fun routeMoved(route: DirectMovedRoute) {
        plainRoute = route.plain
    }

    private suspend fun prepareAndroidIdentity() {
        val directory = File(service.filesDir, "direct-wireguard")
        check(directory.isDirectory || directory.mkdirs()) { "Could not create Direct identity directory" }
        val carrier = File(directory, "android-carrier.toml")
        if (carrier.isFile) return
        val temp = File.createTempFile("enroll-", ".tmp", directory)
        try {
            val issued = withTimeoutOrNull(25_000L) {
                coroutineScope {
                    var ended = false
                    val stop = launch(start = CoroutineStart.UNDISPATCHED) {
                        try { awaitCancellation() } finally { if (!ended) OobKeyFetch.abort() }
                    }
                    runInterruptible(Dispatchers.IO) { OobKeyFetch.tryFetch(temp, service) }.also { ended = true; stop.cancel() }
                }
            } == true
            if (issued) {
                check(temp.renameTo(carrier)) { "Could not save Direct identity" }
                AppLogRepository.info(LogSource.XRAY, "Direct Android carrier identity enrolled")
            } else AppLogRepository.info(
                LogSource.XRAY,
                if (File(directory, "carrier.toml").isFile) "Direct Android enrollment unavailable; continuing with the main identity"
                else "Direct Android enrollment unavailable; the core will enroll the main identity",
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            AppLogRepository.warning(LogSource.XRAY, "Direct Android enrollment unavailable: " + e.javaClass.simpleName)
        } finally {
            temp.delete()
        }
    }

    private suspend fun tryRememberedProfile(settings: DirectEngineSettings, excludedCarrierIp: String?): Int? {
        if (!settings.learnRoutes) return null
        val remembered = DirectH2Profiles.find(
            service, captureNetwork(), excludedCarrierIp,
            allTransports = settings.masqueH2Sni == PowEngineSettings.MASQUE_SNI_AUTO,
        )
        if (remembered == null) {
            AppLogRepository.debug(LogSource.XRAY, "Direct fallback decision: no verified route for this network")
            return null
        }
        currentCoroutineContext().ensureActive()
        DirectStatusStore.update(DirectPhase.BUILDING, 10, "Trying a verified route")
        return try {
            startProfile(settings, excludedCarrierIp, remembered = remembered)
        } catch (error: CancellationException) {
            throw error
        } catch (error: IllegalStateException) {
            val reason = when (error.message) {
                "Network changed before trying verified H2 route" -> "network_changed"
                "Verified H2 identity is missing or was changed since the last successful connection" -> "identity_changed_or_missing"
                "other: Verified HTTP/2 identity is missing or invalid" -> "identity_unreadable"
                else -> "native_startup_failed"
            }
            AppLogRepository.warning(
                LogSource.XRAY,
                "Direct fallback decision: remembered ${remembered.transport.label} route failed reason=$reason; returning to route search",
            )
            null
        }
    }

    fun rememberVerifiedCompatibilityRoute() {
        val verified = pendingVerification
        pendingVerification = null
        if (verified != null) {
            val (original, peer, options) = verified
            val current = captureNetwork()
            if (current != null && original.isSameUnderlyingNetwork(current) && original.powStorageKey() == current.powStorageKey()) {
                runCatching { DirectH2Profiles.save(service, current, "direct", peer, options) }
                    .onSuccess {
                        AppLogRepository.debug(LogSource.XRAY, "Direct learned route: peer=$peer payload_verified=true")
                    }
                    .onFailure {
                        AppLogRepository.debug(LogSource.XRAY, "Direct verified route could not be recorded")
                    }
            }
        }

    }

    private fun captureNetwork(): NetworkFingerprint? =
        runCatching { networkResolver.capture() }.getOrNull()?.takeIf { it.networkHandle >= 0L }

    private suspend fun startProfile(
        settings: DirectEngineSettings,
        excludedCarrierIp: String?,
        remembered: DirectH2Profiles.Profile? = null,
        androidBootstrap: Boolean = false,
        alternate: Pair<DirectCarrierCandidate, JSONObject>? = null,
        parallel: Boolean = false,
        saved: DirectH2Profiles.Profile? = null,
        patient: Boolean = false,
    ): Int {
        val profile = when {
            alternate != null -> "alternate_carrier"
            remembered != null -> "verified_${remembered.source}_${remembered.transport.id}"
            androidBootstrap -> "android_direct_h2"
            excludedCarrierIp != null -> "alternate_carrier"
            else -> "primary"
        }
        val scanMode = if (!parallel && (androidBootstrap || remembered != null)) DirectScanMode.TURBO else settings.scanMode
        val fragmentation = (remembered ?: saved)?.settings?.optBoolean("h2_fragmentation")
            ?: (!androidBootstrap && (settings.adaptiveClientHello || settings.fragmentEnabled))
        val startupBudgetMs = when {
            (alternate != null || remembered != null) && weakLine -> PATIENT_KNOWN_ROUTE_MS
            alternate != null -> 25_000L
            parallel -> directSearchBudgetMs(settings.scanMode, patient)
            androidBootstrap -> settings.scanMode.startupTimeoutMs / 2
            remembered != null -> 20_000L
            else -> scanMode.startupTimeoutMs / 2
        }
        val startedAt = SystemClock.elapsedRealtime()
        val network = captureNetwork()
        if (remembered != null) {
            check(remembered.networkKey == network?.powStorageKey()) { "Network changed before trying verified H2 route" }
        }
        val learned = remembered ?: saved ?: if (settings.learnRoutes && scanMode != DirectScanMode.DEEP)
            DirectH2Profiles.find(service, network, excludedCarrierIp) else null
        val powHint = if (parallel && settings.learnRoutes && learned == null)
            DirectH2Profiles.find(service, network, excludedCarrierIp, pow = true) else null
        val preferredPeer = learned?.peer ?: powHint?.peer
        val warmPeer = preferredPeer ?: if (androidBootstrap) "162.159.199.2:443" else null
        AppLogRepository.info(
            LogSource.XRAY,
            "Direct native startup: profile=$profile scan=${scanMode.id} h2_fragmentation=$fragmentation " +
                "budget_ms=$startupBudgetMs excluded_ip=${excludedCarrierIp ?: "none"} " +
                "transport=${network?.transport ?: "unknown"} carrier=${network?.carrierClass ?: "unknown"} " +
                "peer=${remembered?.peer ?: warmPeer ?: "auto"} h2_fingerprint=${remembered?.settings?.optString("h2_fingerprint")?.ifBlank { "default" } ?: "default"} " +
                "h2_identity=direct",
        )
        if (network != null) {
            AppLogRepository.debug(
                LogSource.XRAY,
                "Direct network: mtu=${network.mtu} ipv4=${network.hasIpv4} ipv6=${network.hasIpv6} " +
                    "validated=${network.validated} captive_portal=${network.captivePortal} dns_count=${network.dnsCount}",
            )
        }
        val loopback = InetAddress.getByName("127.0.0.1")
        val port = ServerSocket(0, 1, loopback).use { it.localPort }
        val directory = File(service.filesDir, "direct-wireguard")
        check(directory.isDirectory || directory.mkdirs()) { "Could not create the WireGuard identity directory" }
        val carrier = File(directory, "android-carrier.toml").takeIf {
            (androidBootstrap || remembered?.settings?.optBoolean("direct_android_identity") == true) && it.isFile
        } ?: File(directory, "carrier.toml")
        val config = if (alternate != null) {
            val (route, original) = alternate
            JSONObject(original.toString())
                .put("listen", "127.0.0.1:$port")
                .put("forced_peer", route.address)
                .apply { remove("direct_retry_skip_ip") }
                .put("direct_h2_sni", route.sni ?: PowEngineSettings.MASQUE_SNI_AUTO)
                .put("masque_transport", route.transport.native)
        } else JSONObject()
            .put("config_path", carrier.absolutePath)
            .put("wireguard_config_path", File(directory, "wireguard.toml").absolutePath)
            .put("protocol", "masque")
            .put("masque_transport", (saved?.transport ?: DirectTransport.H2_V4).native)
            .put("endpoint_discovery", if (parallel) "fresh" else "cache")
            .put("ip_scan", if (network?.hasIpv6 == true) "both" else "v4")
            .put("direct_h2_sni", settings.masqueH2Sni)
            .apply {
                if (settings.masqueH2Sni == PowEngineSettings.MASQUE_SNI_AUTO) {
                    put("pow_h2_candidates", JSONArray(SniCatalog.all))
                    val preferredSni = learned?.settings?.optString("direct_verified_sni")
                        ?: powHint?.settings?.optString("pow_h2_sni")
                    preferredSni?.takeIf { it in SniCatalog.all }
                        ?.let { put("pow_h2_sni", it) }
                }
            }
            .put("scan_mode", scanMode.id)
            .put("direct_retry_skip_ip", excludedCarrierIp)
            .put("direct_preferred_peer", warmPeer)
            .put("direct_preferred_verified", learned != null)
            .apply {
                if (androidBootstrap) {
                    put("tls_curve_preset", "chrome")
                    put("perf_profile", "high")
                    put("h2_large_windows", true)
                    put("h2_socket_tuning", true)
                }
            }
            .put("listen", "127.0.0.1:$port")
            .put("h2_fragmentation", fragmentation)
            .apply {
                if (settings.adaptiveShaping) {
                    put("adaptive_shaping", true)
                    PowCoreConfig.shapingMemory(service, "direct")?.let { put("shaping_memory_path", it.absolutePath) }
                }
            }
            .put("api_camo", "auto")
            .put("log_level", "info")
            .apply { remembered?.applyTo(this) }
        if (!settings.learnRoutes) File(directory, "wireguard-c6.txt").delete()
        val previousEnded = awaitSessionEnd(PREVIOUS_SESSION_LIMIT_MS, { nativeWorker?.isAlive == true }) { DirectNative.stop() }
        if (!previousEnded) AppLogRepository.warning(LogSource.XRAY, "The previous Direct session did not end in time")
        val (task, previousLog) = synchronized(nativeWorkerLock) {
            check(nativeWorker?.isAlive != true) { "Previous Direct WireGuard session is still stopping" }
            DirectNative.attach(service)
            val baseline = DirectNative.lastLog()
            DirectNative.takeScan()
            DirectStatusStore.beginIpScan()
            val newWorker = directWorker { DirectNative.startProxy(config.toString()) }
            worker = newWorker
            nativeWorker = newWorker
            try {
                newWorker.start()
            } catch (error: Throwable) {
                worker = null
                nativeWorker = null
                DirectNative.detach()
                throw error
            }
            newWorker to baseline
        }
        var lastLog = previousLog
        fun collectProgress() {
            val lanes = DirectNative.takeScan()
            if (lanes.isNotEmpty()) {
                DirectScanStore.apply(lanes)
                if (DirectScanStore.state.value.lanes.values.any { it.answered > 0 }) carrierAnswered = true
                DirectStatusStore.markScanning()
            }
            val log = DirectNative.lastLog()
            if (log == lastLog) return
            lastLog = log
            if (directSignsOfLife(linesSince(previousLog, log))) {
                carrierAnswered = true
                weakLine = true
            }
            DirectIpScan.fromNativeLog(log)?.let { scan ->
                val route = alternate?.first
                DirectStatusStore.updateIpScan(if (route == null) scan else scan.copy(
                    checks = scan.checks.map { check ->
                        if (check.address == route.address) check.copy(transport = route.transport) else check
                    },
                ))
            }
        }
        var budgetExpired = false
        try {
            val ready = withTimeoutOrNull(startupBudgetMs) {
                while (task.isAlive) {
                    collectProgress()
                    if (DirectNative.isReady() && runCatching {
                            Socket().use { it.connect(InetSocketAddress(loopback, port), 250) }
                        }.isSuccess
                    ) return@withTimeoutOrNull true
                    delay(200)
                }
                false
            }
            budgetExpired = ready == null
            collectProgress()
            check(ready == true) {
                if (budgetExpired) "Direct carrier startup budget expired"
                else DirectNative.lastError().ifBlank { "WireGuard over Direct did not become ready" }
            }
            val address = DirectIpScan.selectedCarrierAddress(lastLog)
            val peer = DirectIpScan.selectedCarrierIp(lastLog)
            val transport = DirectIpScan.selectedTransport(lastLog) ?: alternate?.first?.transport
            if (alternate == null) {
                val routes = DirectIpScan.availableCarriers(lastLog)
                backups = if (network == null || routes.isEmpty()) null else Backups(network, config, ArrayDeque(routes))
            }
            plainRoute = directPlainRoute(lastLog)
            if (parallel) weakLine = directWeakLine(linesSince(previousLog, lastLog))
            if (address != null && network != null && transport?.savedAsCarrier != false) {
                val verified = JSONObject(config.toString()).put("direct_android_identity", config.getString("config_path").endsWith("android-carrier.toml"))
                verified.put("masque_transport", (transport ?: DirectTransport.H2_V4).native)
                DirectIpScan.selectedSni(lastLog)?.let { verified.put("direct_verified_sni", it) }
                pendingVerification = Triple(network, address, verified)
            }
            AppLogRepository.success(
                LogSource.XRAY,
                "Direct native ready: profile=$profile peer=${peer ?: "unknown"} transport=${transport?.label ?: "H2"} wireguard=${if (plainRoute) "plain" else "ok"} socks=ready " +
                    "elapsed_ms=${SystemClock.elapsedRealtime() - startedAt}",
            )
            directRouteReport(linesSince(previousLog, lastLog)).forEach { AppLogRepository.debug(LogSource.XRAY, it) }
            return port
        } catch (error: Throwable) {
            val elapsed = SystemClock.elapsedRealtime() - startedAt
            stopWorker(task)
            val totalBudget = error is TimeoutCancellationException
            if (error !is CancellationException || totalBudget) {
                AppLogRepository.warning(
                    LogSource.XRAY,
                    "Direct native startup failed: profile=$profile elapsed_ms=$elapsed budget_expired=${budgetExpired || totalBudget}" +
                        if (totalBudget) " total_budget_expired=true" else "",
                )
                val snapshot = linesSince(previousLog, runCatching { DirectNative.lastLog() }.getOrDefault(""))
                directStartupReport(snapshot).forEach { AppLogRepository.debug(LogSource.XRAY, it) }
            }
            throw error
        }
    }

    fun isRunning() = worker?.isAlive == true && DirectNative.isRunning()

    fun selectedCarrierIp(): String? = DirectIpScan.selectedCarrierIp(DirectNative.lastLog())

    fun stop() {
        worker?.let(::stopWorker)
    }

    private fun stopWorker(task: Thread) {
        synchronized(nativeWorkerLock) {
            if (worker !== task || nativeWorker !== task) return
            val deadline = SystemClock.elapsedRealtime() + 2_000L
            while (task.isAlive) {
                DirectNative.stop()
                val remaining = deadline - SystemClock.elapsedRealtime()
                if (remaining <= 0) break
                task.join(minOf(remaining, 100L))
            }
            if (!task.isAlive) {
                DirectNative.detach()
                worker = null
                nativeWorker = null
            } else {
                AppLogRepository.warning(LogSource.XRAY, "Direct native worker still stopping")
            }
        }
    }
}

private val ROUTE_REPORT_LINES = listOf(
    "Direct WireGuard gateway ", "Direct range summary:", "Direct lane ", "Direct XHope ", "Direct probe ",
    "Direct WireGuard HTTPS verified ", "Direct route search:", "Adaptive shaping", "Direct plain route ",
    "Direct WireGuard C6 ",
)

private const val PATIENT_SEARCH_MS = 75_000L
private const val PATIENT_KNOWN_ROUTE_MS = 75_000L

private const val PATIENT_ROUND_MS = 120_000L

internal fun directSearchBudgetMs(mode: DirectScanMode, patient: Boolean): Long =
    (mode.startupTimeoutMs * 3 / 5).coerceAtLeast(if (patient) PATIENT_SEARCH_MS else 0L)

internal fun directSignsOfLife(log: String): Boolean =
    log.lineSequence().any { it.startsWith("Direct route search: signs of life ") }

internal fun directWeakLine(log: String): Boolean =
    log.lineSequence().any { it.startsWith("Direct route search: weak line ") }

private const val PLAIN_ROUTE_LINE = "Direct plain route in use"

internal fun directPlainRoute(log: String): Boolean = log.lineSequence()
    .lastOrNull { it.startsWith(PLAIN_ROUTE_LINE) || it.startsWith("Direct WireGuard handshake and data validated") }
    ?.startsWith(PLAIN_ROUTE_LINE) == true

internal fun linesSince(baseline: String, snapshot: String): String {
    if (baseline.isEmpty()) return snapshot
    if (snapshot.startsWith(baseline)) return snapshot.substring(baseline.length).trimStart('\n')
    val tail = baseline.lines().takeLast(5)
    val lines = snapshot.lines()
    for (start in lines.size - tail.size downTo 0) {
        if (lines.subList(start, start + tail.size) == tail) return lines.drop(start + tail.size).joinToString("\n")
    }
    return snapshot
}

internal fun directRouteReport(snapshot: String): List<String> =
    snapshot.lineSequence().filter { line -> ROUTE_REPORT_LINES.any(line::startsWith) }.toList().takeLast(40)

internal fun directStartupReport(snapshot: String): List<String> {
    val stage = snapshot.lineSequence().lastOrNull { it.startsWith("Direct startup stage=") }
    val gateway = snapshot.lineSequence().lastOrNull { it.startsWith("Direct WireGuard gateway ") }
    val rangeSummary = snapshot.lineSequence().lastOrNull { it.startsWith("Direct range summary:") }
    val identity = snapshot.lineSequence().lastOrNull { it.startsWith("Direct H2 identity source=") }
    val byAddress = snapshot.lineSequence()
        .filter { it.startsWith("Direct candidate ") }
        .toList().asReversed()
        .distinctBy { it.removePrefix("Direct candidate ").substringBefore(' ') }
        .asReversed()
    val known = byAddress.filter { it.removePrefix("Direct candidate ").substringAfter(' ').startsWith("known ") }
    val priority = (known.take(4) + known.takeLast(4)).distinct()
    val recent = byAddress.asReversed().filterNot { it in priority }.take(12 - priority.size).asReversed()
    val ranked = snapshot.lineSequence().filter { it.startsWith("Direct probe ") }.toList().takeLast(40)
    val lanes = snapshot.lineSequence().filter { it.startsWith("Direct lane ") && " checked " in it }.toList()
    return listOfNotNull(identity, stage, gateway, rangeSummary) + lanes + ranked + priority + recent
}

internal suspend fun searchWithSecondRound(
    limitMs: Long,
    secondLimitMs: Long,
    answered: () -> Boolean,
    search: suspend () -> Int,
    again: suspend () -> Int,
): Int {
    val failure = try {
        withTimeoutOrNull(limitMs) { search() }?.let { return it }
        IllegalStateException("Direct carrier startup budget expired")
    } catch (error: IllegalStateException) {
        if (error is CancellationException) throw error
        error
    }
    currentCoroutineContext().ensureActive()
    if (!answered()) throw failure
    return withTimeoutOrNull(secondLimitMs) { again() } ?: throw failure
}

internal suspend fun awaitSessionEnd(limitMs: Long, isAlive: () -> Boolean, stop: () -> Unit): Boolean {
    if (!isAlive()) return true
    return withTimeoutOrNull(limitMs) {
        while (isAlive()) {
            stop()
            delay(20)
        }
        true
    } ?: false
}

private val NATIVE_ERRORS = listOf(
    "api:", "masque:", "tls:", "quic:", "h3:", "ech:", "capsule:", "prober:", "io:", "identity refused:", "other:",
)

internal suspend fun startDirectH2WithFallback(
    allowRetry: Boolean,
    startPrimary: suspend () -> Int,
    startWithoutFragments: suspend () -> Int,
    startRemembered: suspend () -> Int? = { null },
): Int = try {
    startPrimary()
} catch (error: IllegalStateException) {
    val reason = error.message.orEmpty()
    val routeCode = reason.substringBefore(':').removePrefix("direct_route/")
    val retryableRoute = reason.startsWith("direct_route/") &&
        routeCode !in setOf("cancelled", "permission_denied", "native_error")
    val carrierFailed = retryableRoute || NATIVE_ERRORS.any(reason::startsWith) ||
        reason == "Direct carrier startup budget expired" || reason == "WireGuard over Direct did not become ready"
    if (error is CancellationException || !carrierFailed) throw error
    currentCoroutineContext().ensureActive()
    startRemembered() ?: if (allowRetry) startWithoutFragments() else throw error
}
