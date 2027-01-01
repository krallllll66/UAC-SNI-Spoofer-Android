package com.uacspoofer.mobile.engine.method

import android.content.Context
import com.uacspoofer.mobile.engine.method.awg.WgConfig
import com.uacspoofer.mobile.vpn.NativeXrayRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.URL

/**
 * WARP+: a WireGuard server (from the free lists, later Proton) reached THROUGH a free WARP
 * account, all inside one Xray core: [server] --dialerProxy--> [WARP] --> internet. When the
 * server answers on its own it is used directly; when the line blocks it, WARP carries it.
 */
object WarpPlus {
    private const val PREFS = "method_warp_plus"

    private val IPS = listOf("162.159.192.1", "162.159.193.1", "162.159.195.1", "188.114.96.1", "188.114.97.1")
    private val PORTS = listOf(2408, 500, 4500, 1701, 854)

    fun savedEndpoint(context: Context): Pair<String, Int>? {
        val sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val h = sp.getString("ep_host", null) ?: return null
        return h to sp.getInt("ep_port", 2408)
    }

    private fun saveEndpoint(context: Context, host: String, port: Int) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString("ep_host", host).putInt("ep_port", port).apply()
    }

    fun forgetEndpoint(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove("ep_host").remove("ep_port").apply()
    }

    private fun warpWg(acc: WarpAccount, ep: Pair<String, Int>): WgConfig = acc.toConfig(ep.first, ep.second)

    /**
     * The Xray config. [via] = true: the server is dialled through WARP. [tunMtu] set: a TUN inbound
     * (VPN); null: a local SOCKS inbound on [socksPort] (tests).
     */
    fun config(acc: WarpAccount, ep: Pair<String, Int>, server: WgConfig?, via: Boolean, tunMtu: Int?, socksPort: Int): String {
        val outbounds = JSONArray()
        val warp = warpWg(acc, ep)
        val warpNoise = warp.noiseOutbound("noise", obfuscate = true)
        if (server == null || via) {
            outbounds.put(warp.xrayOutbound(if (server == null) "proxy" else "warp", warpNoise?.let { "noise" }))
            warpNoise?.let { outbounds.put(it) }
        }
        if (server != null) {
            val serverNoise = if (via) null else server.noiseOutbound("noise2", obfuscate = true)
            outbounds.put(server.xrayOutbound("proxy", if (via) "warp" else serverNoise?.let { "noise2" }))
            serverNoise?.let { outbounds.put(it) }
        }
        outbounds.put(JSONObject("""{"tag":"dns-out","protocol":"dns","settings":{"rewriteNetwork":"tcp","rules":[{"action":"hijack"}]}}"""))
        outbounds.put(JSONObject("""{"tag":"block","protocol":"blackhole","settings":{}}"""))
        val inbounds = JSONArray()
        val tagList = ArrayList<String>()
        if (tunMtu != null) {
            inbounds.put(JSONObject("""{"tag":"tun-in","protocol":"tun","settings":{"name":"xray0","MTU":$tunMtu,"userLevel":8},"sniffing":{"enabled":true,"destOverride":["http","tls"],"metadataOnly":false}}"""))
            tagList += "\"tun-in\""
        }
        if (socksPort > 0) {
            inbounds.put(JSONObject("""{"tag":"socks-in","listen":"127.0.0.1","port":$socksPort,"protocol":"socks","settings":{"auth":"noauth","udp":false,"ip":"127.0.0.1"}}"""))
            tagList += "\"socks-in\""
        }
        val tags = "[" + tagList.joinToString(",") + "]"
        val rules = JSONArray()
        if (tunMtu != null) rules.put(JSONObject("""{"type":"field","inboundTag":["tun-in"],"network":"tcp,udp","port":"53","outboundTag":"dns-out"}"""))
        rules.put(JSONObject("""{"type":"field","inboundTag":["dns-query"],"outboundTag":"proxy"}"""))
        rules.put(JSONObject("""{"type":"field","inboundTag":$tags,"network":"tcp,udp","outboundTag":"proxy"}"""))
        return JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("stats", JSONObject())
            .put("policy", JSONObject("""{"levels":{"0":{"handshake":8,"connIdle":300},"8":{"handshake":8,"connIdle":300}},"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}}"""))
            .put("dns", JSONObject("""{"tag":"dns-query","servers":["1.1.1.1","8.8.8.8"],"queryStrategy":"UseIPv4"}"""))
            .put("inbounds", inbounds)
            .put("outbounds", outbounds)
            .put("routing", JSONObject().put("domainStrategy", "AsIs").put("rules", rules))
            .toString()
    }

    /** Local SOCKS port of the running WARP+ core (0 = none); the app's own traffic is outside the tunnel, so tests use it. */
    @Volatile var activeSocks: Int = 0

    @Volatile private var socksCore: CoreController? = null

    /** A long-lived core: WARP out, SOCKS in. OpenVPN servers are dialled through it. Returns the port. */
    fun startSocks(context: Context, acc: WarpAccount, ep: Pair<String, Int>): Int? {
        stopSocks()
        NativeXrayRuntime.initialize(context)
        val port = freePort()
        val core = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long = 0L
            override fun shutdown(): Long = 0L
            override fun onEmitStatus(code: Long, message: String?): Long = 0L
        })
        return try {
            core.startLoop(config(acc, ep, null, false, null, port), 0)
            if (!core.isRunning) null else { socksCore = core; Thread.sleep(400); port }
        } catch (e: Throwable) { runCatching { core.stopLoop() }; null }
    }

    fun stopSocks() {
        socksCore?.let { runCatching { it.stopLoop() } }
        socksCore = null
    }

    internal fun freePortPublic(): Int = freePort()

    private fun freePort(): Int = ServerSocket(0, 1, java.net.InetAddress.getByName("127.0.0.1")).use { it.localPort }

    /** Runs a throwaway core with a SOCKS inbound and times one real HTTPS request through it. Returns ms or null. */
    private suspend fun probe(context: Context, cfg: (Int) -> String, waitMs: Int): Pair<Int, String?>? = withContext(Dispatchers.IO) {
        NativeXrayRuntime.initialize(context)
        val port = freePort()
        val core = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun startup(): Long = 0L
            override fun shutdown(): Long = 0L
            override fun onEmitStatus(code: Long, message: String?): Long = 0L
        })
        try {
            core.startLoop(cfg(port), 0)
            if (!core.isRunning) return@withContext null
            delay(400)
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
            val t0 = System.nanoTime()
            val ok = runCatching {
                val c = URL("https://www.gstatic.com/generate_204").openConnection(proxy) as HttpURLConnection
                try { c.connectTimeout = waitMs; c.readTimeout = waitMs; c.useCaches = false; c.responseCode in 200..399 } finally { c.disconnect() }
            }.getOrDefault(false)
            if (!ok) return@withContext null
            val ms = ((System.nanoTime() - t0) / 1_000_000L).toInt()
            val cc = runCatching {
                val c = URL("https://ipwho.is/").openConnection(proxy) as HttpURLConnection
                try {
                    c.connectTimeout = 5_000; c.readTimeout = 5_000
                    JSONObject(c.inputStream.use { String(it.readBytes()) }).optString("country_code").uppercase().takeIf { it.length == 2 }
                } finally { c.disconnect() }
            }.getOrNull()
            ms to cc
        } finally {
            runCatching { core.stopLoop() }
        }
    }

    /** A WARP endpoint that answers on this line: the saved one, else the first of several that does. */
    suspend fun ensureEndpoint(context: Context, acc: WarpAccount, log: (String) -> Unit): Pair<String, Int>? {
        savedEndpoint(context)?.let { ep ->
            if (probe(context, { config(acc, ep, null, false, null, it) }, 5_000) != null) return ep
            forgetEndpoint(context)
        }
        val candidates = PORTS.flatMap { p -> IPS.shuffled().map { it to p } }.take(12)
        for ((i, ep) in candidates.withIndex()) {
            log("WARP: امتحان ${ep.first}:${ep.second} (${i + 1}/${candidates.size})")
            if (probe(context, { config(acc, ep, null, false, null, it) }, 4_000) != null) {
                saveEndpoint(context, ep.first, ep.second)
                log("WARP جواب داد: ${ep.first}:${ep.second}")
                return ep
            }
        }
        return null
    }

    /**
     * Tests one server the way it will be used: alone first; if that fails, through WARP.
     * Returns the real delay, the real exit country and whether WARP was needed; delay -2 if neither works.
     */
    /** Real delay: one HTTPS round trip through the running WARP core's SOCKS port. Null if no data comes back. */
    fun realDelay(timeoutMs: Int): Long? {
        val sp = activeSocks
        if (sp <= 0) return null
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", sp))
        repeat(2) {
            val t0 = System.nanoTime()
            val ok = runCatching {
                val c = URL("https://www.gstatic.com/generate_204").openConnection(proxy) as HttpURLConnection
                try { c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs; c.useCaches = false; c.responseCode in 200..399 } finally { c.disconnect() }
            }.getOrDefault(false)
            if (ok) return (System.nanoTime() - t0) / 1_000_000L
        }
        return null
    }
}
