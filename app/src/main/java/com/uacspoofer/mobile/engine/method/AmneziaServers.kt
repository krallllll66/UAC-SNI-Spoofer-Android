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
)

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
                    o.optBoolean("awg"), o.optInt("ping", -1), o.optBoolean("mine"))
            }
        }.getOrDefault(emptyList())
    }

    fun save(context: Context, list: List<AmzServer>) {
        val a = JSONArray()
        list.forEach {
            a.put(JSONObject().put("id", it.id).put("name", it.name).put("cc", it.cc).put("conf", it.conf)
                .put("awg", it.awg).put("ping", it.ping).put("mine", it.mine))
        }
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_LIST, a.toString()).apply()
    }

    fun selected(context: Context): String? =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_SEL, null)

    fun select(context: Context, id: String?) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_SEL, id).apply()
    }

    /** Downloads the lists and merges them into the saved ones (test results are kept). Returns the new list. */
    suspend fun refresh(context: Context, log: (String) -> Unit): List<AmzServer> = withContext(Dispatchers.IO) {
        val old = load(context)
        val byId = LinkedHashMap<String, AmzServer>()
        old.forEach { byId[it.id] = it }
        val fresh = ArrayList<AmzServer>()
        for (src in SOURCES) {
            val body = runCatching { fetch(src.url) }.getOrNull() ?: continue
            val found = if (src.zip) parseZip(body) else parseText(String(body, Charsets.UTF_8))
            log("${found.size} سرور از ${src.url.substringAfter("githubusercontent.com/").substringBefore("/main")}")
            fresh += found
        }
        // AWG first, then the rest, so the cap keeps the most useful ones.
        for (s in fresh.sortedByDescending { it.awg }) {
            if (byId.size >= MAX_SERVERS && !byId.containsKey(s.id)) continue
            if (!byId.containsKey(s.id)) byId[s.id] = s
        }
        val out = byId.values.toList()
        save(context, out)
        out
    }

    /** Handshake time in ms through the AWG tunnel, or -2 if the server did not answer. */
    suspend fun test(context: Context, s: AmzServer): Int = withContext(Dispatchers.IO) {
        val t0 = System.currentTimeMillis()
        val data = Bundle().apply { putString(AwgHostService.KEY_CONFIG, s.conf) }
        val reply = AwgHostClient.tunnel.call(context, AwgHostService.MSG_START, data, 15_000)
        var ping = -2
        if (reply != null && reply.getBoolean(AwgHostService.KEY_OK)) {
            repeat(20) {
                if (ping < 0) {
                    delay(400)
                    val st = AwgHostClient.stats(context)
                    if (st != null && st.up && st.handshakeAt > 0L) ping = (System.currentTimeMillis() - t0).toInt()
                }
            }
        }
        runCatching { AwgHostClient.tunnel.call(context, AwgHostService.MSG_STOP, null, 4_000) }
        ping
    }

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
        return AmzServer(id, name, ccOf(name), c.toConf(obfuscate = !c.hasAwg), c.hasAwg)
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
