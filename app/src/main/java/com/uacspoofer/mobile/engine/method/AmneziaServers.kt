package com.uacspoofer.mobile.engine.method

import android.content.Context
import android.os.Bundle
import com.uacspoofer.mobile.engine.method.awg.AwgHostClient
import com.uacspoofer.mobile.engine.method.awg.AwgHostService
import com.uacspoofer.mobile.engine.method.awg.WgConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import java.util.zip.ZipInputStream

/** One free server in the Amnezia list. ping: -1 not tested yet, -2 dead, otherwise milliseconds. */
data class AmzServer(
    val id: String,
    val name: String,
    val cc: String,
    val conf: String,
    val awg: Boolean,
    val ping: Int = -1,
    val mine: Boolean = false,
    val fails: Int = 0,
) {
    /** The config text; junk packets in front of a plain WireGuard handshake when [obfuscate] is on. */
    fun confFor(obfuscate: Boolean): String =
        if (obfuscate && !awg && !conf.contains("Jc =")) {
            conf.replaceFirst("\n[Peer]", "\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\n[Peer]")
        } else conf
}

data class TestResult(val ping: Int, val cc: String?)

/** Page switches. */
object AmneziaSettings {
    private const val PREFS = "method_amnezia"
    private fun p(c: Context) = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    fun obfuscate(c: Context) = p(c).getBoolean("obfuscate", true)
    fun autoRemove(c: Context) = p(c).getBoolean("auto_remove", true)
    fun tryNext(c: Context) = p(c).getBoolean("try_next", true)
    fun set(c: Context, key: String, v: Boolean) { p(c).edit().putBoolean(key, v).apply() }
}

/**
 * The Amnezia server list: fetched from public GitHub lists each time the page opens, saved on
 * the phone, tested one by one through the AmneziaWG tunnel (in the `:awg` process).
 */
object AmneziaServerStore {
    private const val PREFS = "method_amnezia"
    private const val KEY_LIST = "servers_v1"
    private const val KEY_SEL = "selected"
    private const val MAX_SERVERS = 160

    private data class Src(val url: String, val zip: Boolean)

    private val SOURCES = listOf(
        Src("https://raw.githubusercontent.com/Delta-Kronecker/Cloudflare-Warp/main/AmneziaWG.zip", true),
        Src("https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/wireguard.txt", false),
        Src("https://raw.githubusercontent.com/10ium/VpnClashFaCollector/main/sub/all/wireguard.txt", false),
        Src("https://raw.githubusercontent.com/Argh73/VpnConfigCollector/main/Splitted-By-Protocol/WireGuard.txt", false),
        Src("https://raw.githubusercontent.com/Argh94/Proxy-List/main/WireGuard.txt", false),
    )

    fun load(context: Context): List<AmzServer> {
        val raw = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_LIST, null) ?: return emptyList()
        return runCatching {
            val a = JSONArray(raw)
            (0 until a.length()).map { i ->
                val o = a.getJSONObject(i)
                AmzServer(o.getString("id"), o.getString("name"), o.getString("cc"), o.getString("conf"),
                    o.optBoolean("awg"), o.optInt("ping", -1), o.optBoolean("mine"), o.optInt("fails", 0))
            }
        }.getOrDefault(emptyList())
    }

    fun save(context: Context, list: List<AmzServer>) {
        val a = JSONArray()
        list.forEach {
            a.put(JSONObject().put("id", it.id).put("name", it.name).put("cc", it.cc).put("conf", it.conf)
                .put("awg", it.awg).put("ping", it.ping).put("mine", it.mine).put("fails", it.fails))
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_LIST, a.toString()).apply()
    }

    fun selected(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_SEL, null)

    fun select(context: Context, id: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_SEL, id).apply()
    }

    /**
     * Downloads the lists. Servers that passed a test stay (up to 30); everything else is replaced by a
     * fresh random sample of what the lists publish now, so each refresh shows different servers.
     */
    suspend fun refresh(context: Context, log: (String) -> Unit): List<AmzServer> = withContext(Dispatchers.IO) {
        val old = load(context)
        val keep = old.filter { it.ping >= 0 }.sortedBy { it.ping }.take(30)
        val byId = LinkedHashMap<String, AmzServer>()
        keep.forEach { byId[it.id] = it }
        val fresh = ArrayList<AmzServer>()
        for (src in SOURCES) {
            val body = runCatching { fetch(src.url) }.getOrNull() ?: continue
            val found = if (src.zip) parseZip(body) else parseText(String(body, Charsets.UTF_8))
            log("${found.size} سرور از ${src.url.substringAfter("githubusercontent.com/").substringBefore("/main")}")
            fresh += found
        }
        val dead = old.filter { it.ping == -2 }.map { it.id }.toSet()
        val candidates = fresh.filter { it.id !in dead && it.id !in byId }
        val awg = candidates.filter { it.awg }.shuffled().take(60)
        val wg = candidates.filter { !it.awg }.shuffled().take(100)
        for (s in awg + wg) byId.putIfAbsent(s.id, s)
        var out = byId.values.toList()
        out = resolveCountries(out)
        save(context, out)
        out
    }

    private fun endpointIp(conf: String): String? {
        val line = conf.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("Endpoint", ignoreCase = true) } ?: return null
        val hostPort = line.substringAfter('=').trim()
        val host = hostPort.substringBeforeLast(':').trim('[', ']')
        return host.takeIf { h -> h.split('.').let { p -> p.size == 4 && p.all { x -> x.toIntOrNull() in 0..255 } } }
    }

    /** Fills in "??" countries from the server address (batch lookup, best effort). */
    private fun resolveCountries(list: List<AmzServer>): List<AmzServer> {
        val unknown = list.filter { it.cc == "??" }.mapNotNull { s -> endpointIp(s.conf)?.let { s.id to it } }
        if (unknown.isEmpty()) return list
        val found = HashMap<String, String>()
        runCatching {
            unknown.map { it.second }.distinct().chunked(100).forEach { chunk ->
                val c = URL("https://api.country.is/").openConnection() as HttpsURLConnection
                try {
                    c.requestMethod = "POST"; c.doOutput = true
                    c.connectTimeout = 8_000; c.readTimeout = 12_000
                    c.setRequestProperty("Content-Type", "application/json")
                    c.outputStream.use { it.write(JSONArray(chunk).toString().toByteArray()) }
                    val arr = JSONArray(c.inputStream.use { String(it.readBytes()) })
                    for (i in 0 until arr.length()) {
                        val o = arr.getJSONObject(i)
                        val cc = o.optString("country")
                        if (cc.length == 2) found[o.optString("ip")] = cc.uppercase()
                    }
                } finally { c.disconnect() }
            }
        }
        val byServer = unknown.associate { it.first to found[it.second] }
        return list.map { s -> byServer[s.id]?.let { s.copy(cc = it) } ?: s }
    }

    /** Real delay: one HTTPS round trip through the tunnel (this app's traffic is inside the VPN). Null if no data comes back. */
    fun realDelay(timeoutMs: Int): Long? {
        repeat(2) {
            val t0 = System.nanoTime()
            val ok = runCatching {
                val c = URL("https://www.gstatic.com/generate_204").openConnection() as HttpsURLConnection
                try {
                    c.connectTimeout = timeoutMs; c.readTimeout = timeoutMs; c.useCaches = false
                    c.responseCode in 200..399
                } finally { c.disconnect() }
            }.getOrDefault(false)
            if (ok) return (System.nanoTime() - t0) / 1_000_000L
        }
        return null
    }

    /** Real delay through the tunnel, plus the real exit country. ping is -2 for no handshake or no data (fake or dead). */
    suspend fun test(context: Context, s: AmzServer): TestResult = withContext(Dispatchers.IO) {
        val data = Bundle().apply { putString(AwgHostService.KEY_CONFIG, s.confFor(AmneziaSettings.obfuscate(context))) }
        var ping = -2
        var cc: String? = null
        try {
            val reply = AwgHostClient.tunnel.call(context, AwgHostService.MSG_START, data, 15_000)
            if (reply != null && reply.getBoolean(AwgHostService.KEY_OK)) {
                var shaken = false
                repeat(15) {
                    if (!shaken) {
                        delay(400)
                        val st = AwgHostClient.stats(context)
                        if (st != null && st.up && st.handshakeAt > 0L) shaken = true
                    }
                }
                if (shaken) {
                    ping = realDelay(4_000)?.toInt() ?: -2
                    if (ping >= 0) cc = exitCountry()
                }
            }
        } finally {
            withContext(kotlinx.coroutines.NonCancellable) {
                runCatching { AwgHostClient.tunnel.call(context, AwgHostService.MSG_STOP, null, 4_000) }
            }
        }
        TestResult(ping, cc)
    }

    /** Country code of the address the internet sees (this app's traffic is inside the tunnel while testing). */
    fun exitCountry(): String? = runCatching {
        val c = URL("https://ipwho.is/").openConnection() as HttpsURLConnection
        try {
            c.connectTimeout = 5_000; c.readTimeout = 5_000
            JSONObject(c.inputStream.use { String(it.readBytes()) }).optString("country_code").uppercase().takeIf { it.length == 2 }
        } finally { c.disconnect() }
    }.getOrNull()

    private fun parseText(text: String): List<AmzServer> {
        val res = ArrayList<AmzServer>()
        if (text.contains("[Interface]")) WgConfig.parseConf(text)?.let { res += make(it, "WG") }
        text.lineSequence().map { it.trim() }.filter { it.startsWith("wireguard://") || it.startsWith("wg://") }
            .forEach { l -> WgConfig.parseUri(l)?.let { (c, n) -> res += make(c, n) } }
        return res
    }

    private fun parseZip(bytes: ByteArray): List<AmzServer> {
        val res = ArrayList<AmzServer>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { z ->
            var e = z.nextEntry
            var n = 0
            while (e != null && n < 300) {
                if (!e.isDirectory && e.name.endsWith(".conf")) {
                    val nm = e.name.substringAfterLast('/').removeSuffix(".conf")
                    WgConfig.parseConf(String(z.readBytes(), Charsets.UTF_8))?.let { res += make(it, nm) }
                    n++
                }
                e = z.nextEntry
            }
        }
        return res
    }

    private fun make(c: WgConfig, rawName: String): AmzServer {
        val name = rawName.ifBlank { c.endpointHost }
        val id = "${c.endpointHost}:${c.endpointPort}:${c.publicKey.take(12)}"
        return AmzServer(id, name, ccOf(name), c.toConf(obfuscate = false), c.hasAwg)
    }

    fun ccOf(name: String): String {
        val cps = name.codePoints().toArray()
        for (i in 0 until cps.size - 1) {
            if (cps[i] in 0x1F1E6..0x1F1FF && cps[i + 1] in 0x1F1E6..0x1F1FF) {
                return "${'A' + (cps[i] - 0x1F1E6)}${'A' + (cps[i + 1] - 0x1F1E6)}"
            }
        }
        val m = Regex("^([A-Za-z]{2})[-_ #]").find(name)
        return m?.groupValues?.get(1)?.uppercase() ?: "??"
    }

    fun flag(cc: String): String =
        if (cc.length == 2 && cc.all { it in 'A'..'Z' }) {
            String(Character.toChars(0x1F1E6 + (cc[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (cc[1] - 'A')))
        } else "🌐"

    private fun fetch(url: String): ByteArray {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 8_000; c.readTimeout = 12_000
        return try { c.inputStream.use { it.readBytes() } } finally { c.disconnect() }
    }
}
