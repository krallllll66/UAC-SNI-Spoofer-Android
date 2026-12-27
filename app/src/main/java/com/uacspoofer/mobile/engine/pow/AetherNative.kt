package com.uacspoofer.mobile.engine.pow

import android.net.VpnService
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicLong

object AetherNative {
    private val libraryLoad = lazy {
        runCatching {
            System.loadLibrary("aether")
            System.loadLibrary("aether_jni")
        }.exceptionOrNull()?.message
    }

    private val loaded: Boolean get() = libraryLoad.isInitialized() && libraryLoad.value == null
    val available: Boolean get() = libraryLoad.value == null

    val unavailableReason: String
        get() = libraryLoad.value ?: "SCD-COR PoW native libraries are not packaged for this ABI"

    data class TunnelAddresses(
        val ipv4: String,
        val ipv6: String,
        val gatewayProxy: String = "",
        val organization: String = "",
    )

    fun prepare(config: String): TunnelAddresses {
        checkAvailable()
        runCatching {
            javaKeyTarget(JSONObject(config))?.let { target ->
                val ok = OobKeyFetch.tryFetch(target.file, forMasque = target.forMasque)
                android.util.Log.i("UAC-POW", "Key: java-oob tryFetch returned $ok")
            }
        }.onFailure { err ->
            android.util.Log.e("UAC-POW", "Key: java-oob lane crashed: ${err.javaClass.simpleName}: ${err.message}", err)
        }
        sanitizeSavedIdentity(config)
        check(nativePrepare(config) == 0) { nativeLastError().ifBlank { "prepare failed" } }
        val result = JSONObject(nativeLastResult())
        when (JSONObject(config).optString("masque_transport")) {
            PowCoreConfig.NATIVE_H3_EXPERIMENTAL ->
                check(result.optBoolean("h3_experimental")) { "This native core does not support experimental HTTP/3" }
            PowCoreConfig.NATIVE_H3_STUN ->
                check(result.optBoolean("h3_stun")) {
                    "This native core does not support ${PowCoreConfig.H3_STUN_LABEL}"
                }
            PowCoreConfig.NATIVE_H3_OVER_H2 ->
                check(result.optBoolean("h3_over_h2")) { "This native core does not support HTTP/3 over HTTP/2" }
            PowCoreConfig.NATIVE_XHOPE ->
                check(result.optBoolean("xhope")) { "This native core does not support XHope" }
        }
        return TunnelAddresses(
            result.getString("ipv4"),
            result.optString("ipv6"),
            result.optString("gateway_proxy"),
            result.optString("organization"),
        )
    }

    internal data class JavaKeyTarget(val file: java.io.File, val forMasque: Boolean)

    internal fun javaKeyTarget(config: JSONObject): JavaKeyTarget? {
        if (config.optString("api_camo") != PowCoreConfig.KEY_OOB) return null
        val wireGuard = if (config.optString("protocol") == "masque") "" else config.optString("wireguard_config_path")
        val path = wireGuard.ifBlank { config.optString("config_path") }.ifBlank { return null }
        return JavaKeyTarget(java.io.File(path), forMasque = wireGuard.isBlank()).takeIf { !it.file.exists() }
    }

    @Volatile
    private var prepareThread: Thread? = null
    private val prepareGeneration = AtomicLong(0L)

    suspend fun prepareCancellable(config: String): TunnelAddresses {
        awaitPrepareIdle(PREPARE_IDLE_WAIT_MS)
        val generation = prepareGeneration.incrementAndGet()
        val outcome = CompletableDeferred<Result<TunnelAddresses>>()
        val worker = Thread({
            outcome.complete(runCatching { prepare(config) })
        }, "uac-pow-prepare-$generation")
        worker.isDaemon = true
        prepareThread = worker
        worker.start()
        try {
            return outcome.await().getOrThrow()
        } catch (cancelled: CancellationException) {
            abortPrepare()
            throw cancelled
        }
    }

    fun abortPrepare() {
        if (!loaded) return
        val worker = prepareThread ?: return
        if (!worker.isAlive) return
        val generation = prepareGeneration.get()
        nativeCancelPrepare()
        val reaper = Thread({
            val deadline = SystemClock.elapsedRealtime() + PREPARE_ABORT_WINDOW_MS
            while (
                worker.isAlive &&
                prepareGeneration.get() == generation &&
                SystemClock.elapsedRealtime() < deadline
            ) {
                nativeCancelPrepare()
                runCatching { Thread.sleep(100L) }
            }
        }, "uac-pow-prepare-abort")
        reaper.isDaemon = true
        reaper.start()
    }

    fun isPreparing(): Boolean = prepareThread?.isAlive == true

    private fun awaitPrepareIdle(timeoutMs: Long) {
        val worker = prepareThread ?: return
        if (!worker.isAlive) return
        runCatching { worker.join(timeoutMs) }
    }

    private const val PREPARE_IDLE_WAIT_MS = 3_000L
    private const val PREPARE_ABORT_WINDOW_MS = 10_000L

    fun startProxy(config: String): Int {
        checkAvailable()
        sanitizeSavedIdentity(config)
        idle = false
        return nativeStartProxy(config)
    }

    @Volatile private var idle = false
    @Volatile private var idleSupported = true

    @Synchronized
    fun setIdle(value: Boolean) {
        if (!loaded || !idleSupported || (value && idle)) return
        try {
            nativeSetIdle(value)
            idle = value
        } catch (_: UnsatisfiedLinkError) {
            idleSupported = false
        }
    }

    private fun sanitizeSavedIdentity(config: String) {
        runCatching {
            val path = JSONObject(config).optString("config_path")
            if (path.isNotBlank() && PemUtil.sanitizeIdentityFile(java.io.File(path))) {
                android.util.Log.i("UAC-POW", "Key: sanitized blank lines out of identity PEM")
            }
        }
    }

    internal fun lastResult(): String = nativeLastResult()

    fun stop(): Int {
        if (!loaded) return 0
        return nativeStop()
    }

    fun isRunning(): Boolean = loaded && nativeIsRunning()

    fun isReady(): Boolean = loaded && nativeIsReady()

    internal fun nextAutoRoute(): Boolean = loaded && nativeNextAutoRoute()

    internal fun confirmAutoRoute() {
        if (loaded) nativeConfirmAutoRoute()
    }

    fun lastError(): String = if (available) nativeLastError() else unavailableReason

    fun lastLog(): String = if (available) nativeLastLog() else ""

    fun attach(service: VpnService) {
        checkAvailable()
        OobKeyFetch.bindVpn(service)
        nativeAttach(service)
    }

    fun detach() {
        if (!loaded) return
        nativeDetach()
    }

    private fun checkAvailable() {
        check(available) { unavailableReason }
    }

    @JvmStatic private external fun nativePrepare(config: String): Int
    @JvmStatic private external fun nativeLastResult(): String
    @JvmStatic private external fun nativeStartProxy(config: String): Int
    @JvmStatic private external fun nativeStop(): Int
    @JvmStatic private external fun nativeNextAutoRoute(): Boolean
    @JvmStatic private external fun nativeConfirmAutoRoute()
    @JvmStatic private external fun nativeSetIdle(idle: Boolean)
    @JvmStatic private external fun nativeCancelPrepare(): Int
    @JvmStatic private external fun nativeIsRunning(): Boolean
    @JvmStatic private external fun nativeIsReady(): Boolean
    @JvmStatic private external fun nativeLastError(): String
    @JvmStatic private external fun nativeLastLog(): String
    @JvmStatic private external fun nativeAttach(service: VpnService)
    @JvmStatic private external fun nativeDetach()
}
