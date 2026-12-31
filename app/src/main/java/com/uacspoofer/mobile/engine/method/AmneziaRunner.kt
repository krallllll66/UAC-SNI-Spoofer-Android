package com.uacspoofer.mobile.engine.method

import android.content.Context
import android.os.Bundle
import com.uacspoofer.mobile.engine.method.awg.AwgHostClient
import com.uacspoofer.mobile.engine.method.awg.AwgHostService
import com.uacspoofer.mobile.engine.method.awg.WgConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.zip.ZipInputStream

/**
 * Amnezia: your own AmneziaWG/WireGuard config if you pasted one, otherwise the free public lists
 * (the same sources as the SCD66 app). Candidates are tried one by one until a handshake happens.
 * The tunnel itself runs in the `:awg` process, away from Xray's Go runtime.
 */
class AmneziaRunner : MethodRunner {

    override suspend fun connect(context: Context, log: (String) -> Unit) = withContext(Dispatchers.IO) {
        var list = AmneziaServerStore.load(context)
        if (list.isEmpty()) list = AmneziaServerStore.refresh(context, log)
        if (list.isEmpty()) error("هیچ سرور امنزیا/وایرگارد پیدا نشد")
        val sel = AmneziaServerStore.selected(context)
        val byCountry = sel?.takeIf { it.startsWith("cc:") }?.removePrefix("cc:")
        val order = (list.filter { it.id == sel || (byCountry != null && it.cc == byCountry && it.ping >= 0) }
            .sortedBy { if (it.ping >= 0) it.ping else Int.MAX_VALUE } +
            list.filter { it.id != sel && (byCountry == null || it.cc != byCountry) && it.ping >= 0 }.sortedBy { it.ping } +
            list.filter { it.id != sel && it.ping == -1 }).distinctBy { it.id }.take(if (AmneziaSettings.tryNext(context)) MAX_TRIES else 1)
        if (order.isEmpty()) error("همه‌ی سرورها مرده‌اند؛ لیست را تازه کنید")
        var tried = 0
        for (srv in order) {
            tried++
            log("تلاش $tried: ${srv.name}")
            if (startOne(context, srv.confFor(AmneziaSettings.obfuscate(context)), log)) {
                log("متصل شد: ${srv.name}")
                return@withContext
            }
            AwgHostClient.tunnel.call(context, AwgHostService.MSG_STOP, null, 4_000)
        }
        error("هیچ‌کدام از سرورها وصل نشد")
    }

    private suspend fun startOne(context: Context, conf: String, log: (String) -> Unit): Boolean {
        val data = Bundle().apply { putString(AwgHostService.KEY_CONFIG, conf) }
        val reply = AwgHostClient.tunnel.call(context, AwgHostService.MSG_START, data, 20_000)
        if (reply == null || !reply.getBoolean(AwgHostService.KEY_OK)) {
            log("شروع نشد: ${reply?.getString(AwgHostService.KEY_ERROR) ?: "میزبان پاسخ نداد"}")
            return false
        }
        repeat(HANDSHAKE_WAIT_S) {
            delay(1_000)
            val st = AwgHostClient.stats(context)
            if (st != null && st.up && st.handshakeAt > 0L) return true
        }
        log("هندشیک نشد")
        return false
    }

    override suspend fun stop(context: Context) {
        withContext(Dispatchers.IO) {
            runCatching { AwgHostClient.tunnel.call(context, AwgHostService.MSG_STOP, null, 4_000) }
            runCatching { AwgHostClient.tunnel.release(context) }
        }
    }

    override fun isUp(context: Context): Boolean = AwgHostClient.stats(context)?.up == true

    private companion object {
        const val MAX_TRIES = 14
        const val HANDSHAKE_WAIT_S = 6
    }
}

/** Where Amnezia gets configs: the user's own (stored), then public lists. */
internal object AmneziaConfigs {
    private const val PREFS = "method_amnezia"
    private const val KEY_USER = "user_config"

    private data class Source(val url: String, val zip: Boolean)

    private val SOURCES = listOf(
        Source("https://raw.githubusercontent.com/Delta-Kronecker/Cloudflare-Warp/main/AmneziaWG.zip", true),
        Source("https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/wireguard.txt", false),
        Source("https://raw.githubusercontent.com/10ium/VpnClashFaCollector/main/sub/all/wireguard.txt", false),
        Source("https://raw.githubusercontent.com/Argh73/VpnConfigCollector/main/Splitted-By-Protocol/WireGuard.txt", false),
    )

    fun userConfig(context: Context): String =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_USER, "").orEmpty()

    fun saveUserConfig(context: Context, text: String) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(KEY_USER, text.trim()).apply()
    }

    fun load(context: Context, log: (String) -> Unit): List<WgConfig> {
        val out = ArrayList<WgConfig>()
        val own = userConfig(context)
        if (own.isNotBlank()) {
            parseText(own).forEach { out += it }
            if (out.isNotEmpty()) { log("کانفیگ شخصی شما"); return out }
        }
        val seen = HashSet<String>()
        for (src in SOURCES) {
            val body = runCatching { fetch(src.url) }.getOrNull() ?: continue
            val found = if (src.zip) parseZip(body) else parseText(String(body, Charsets.UTF_8))
            log("${found.size} کانفیگ از ${src.url.substringAfter("githubusercontent.com/").substringBefore("/main")}")
            for (c in found) if (seen.add("${c.endpointHost}:${c.endpointPort}:${c.publicKey}")) out += c
            if (out.size >= 60) break
        }
        // AWG ones first: they get through more filters; then a stable shuffle so retries differ.
        return out.sortedByDescending { it.hasAwg }.take(80)
    }

    private fun parseText(text: String): List<WgConfig> {
        val res = ArrayList<WgConfig>()
        if (text.contains("[Interface]")) WgConfig.parseConf(text)?.let { res += it }
        text.lineSequence().map { it.trim() }.filter { it.startsWith("wireguard://") || it.startsWith("wg://") }
            .forEach { l -> WgConfig.parseUri(l)?.first?.let { res += it } }
        return res
    }

    private fun parseZip(bytes: ByteArray): List<WgConfig> {
        val res = ArrayList<WgConfig>()
        ZipInputStream(ByteArrayInputStream(bytes)).use { z ->
            var e = z.nextEntry
            var n = 0
            while (e != null && n < 400) {
                if (!e.isDirectory && e.name.endsWith(".conf")) {
                    WgConfig.parseConf(String(z.readBytes(), Charsets.UTF_8))?.let { res += it }
                    n++
                }
                e = z.nextEntry
            }
        }
        return res
    }

    private fun fetch(url: String): ByteArray {
        val c = URL(url).openConnection() as HttpURLConnection
        c.connectTimeout = 8_000; c.readTimeout = 12_000
        return try { c.inputStream.use { it.readBytes() } } finally { c.disconnect() }
    }
}
