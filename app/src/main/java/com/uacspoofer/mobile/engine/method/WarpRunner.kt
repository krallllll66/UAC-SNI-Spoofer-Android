package com.uacspoofer.mobile.engine.method

import android.content.Context
import android.os.Bundle
import android.util.Base64
import com.uacspoofer.mobile.engine.method.awg.AwgHostClient
import com.uacspoofer.mobile.engine.method.awg.AwgHostService
import com.uacspoofer.mobile.engine.method.awg.WgConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.bouncycastle.math.ec.rfc7748.X25519
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.HttpsURLConnection

/**
 * WARP: a free Cloudflare WARP account made inside the app (no sign-in, no Google), run as an
 * AmneziaWG tunnel with junk packets so the handshake does not look like WireGuard. Endpoints
 * (address and port) are tried one by one until one answers.
 */
class WarpRunner : MethodRunner {

    override suspend fun connect(context: Context, log: (String) -> Unit) = withContext(Dispatchers.IO) {
        val acc = WarpAccount.load(context) ?: run {
            log("ساخت حساب رایگان WARP…")
            WarpAccount.create(context).also { log("حساب ساخته شد") }
        }
        val obf = AmneziaSettings.obfuscate(context)
        var n = 0
        for ((host, port) in WarpAccount.endpoints()) {
            n++
            log("تلاش $n: $host:$port")
            val conf = acc.toConfig(host, port).toConf(obfuscate = obf)
            if (start(context, conf, log)) { log("متصل شد: $host:$port"); return@withContext }
            AwgHostClient.tunnel.call(context, AwgHostService.MSG_STOP, null, 4_000)
        }
        error("هیچ endpoint ای از WARP جواب نداد")
    }

    private suspend fun start(context: Context, conf: String, log: (String) -> Unit): Boolean {
        val data = Bundle().apply { putString(AwgHostService.KEY_CONFIG, conf) }
        val reply = AwgHostClient.tunnel.call(context, AwgHostService.MSG_START, data, 20_000)
        if (reply == null || !reply.getBoolean(AwgHostService.KEY_OK)) {
            log("شروع نشد: ${reply?.getString(AwgHostService.KEY_ERROR) ?: "میزبان پاسخ نداد"}")
            return false
        }
        repeat(6) {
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
}

/** The WARP account kept on the phone. */
class WarpAccount(
    val privateKey: String,
    val peerKey: String,
    val v4: String,
    val v6: String?,
    val id: String,
) {
    fun toConfig(host: String, port: Int) = WgConfig(
        privateKey = privateKey,
        addresses = listOfNotNull("$v4/32", v6?.let { "$it/128" }),
        dns = listOf("1.1.1.1", "1.0.0.1"),
        mtu = 1280,
        publicKey = peerKey,
        endpointHost = host,
        endpointPort = port,
    )

    companion object {
        private const val PREFS = "method_warp"
        private val IPS = listOf("162.159.192.1", "162.159.193.1", "162.159.195.1", "188.114.96.1", "188.114.97.1", "engage.cloudflareclient.com")
        private val PORTS = listOf(2408, 500, 4500, 1701, 854)

        /** Address/port pairs, spread so that one blocked port or address does not stall everything. */
        fun endpoints(): List<Pair<String, Int>> {
            val out = ArrayList<Pair<String, Int>>()
            for (p in PORTS) for (ip in IPS.shuffled()) out += ip to p
            return out.take(18)
        }

        fun load(context: Context): WarpAccount? {
            val sp = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val priv = sp.getString("priv", null) ?: return null
            return WarpAccount(priv, sp.getString("peer", "") ?: return null, sp.getString("v4", "") ?: return null,
                sp.getString("v6", null), sp.getString("id", "").orEmpty())
        }

        fun forget(context: Context) { context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply() }

        fun create(context: Context): WarpAccount {
            val priv = ByteArray(X25519.SCALAR_SIZE).also { X25519.generatePrivateKey(SecureRandom(), it) }
            val pub = ByteArray(X25519.POINT_SIZE).also { X25519.scalarMultBase(priv, 0, it, 0) }
            val b64 = { b: ByteArray -> Base64.encodeToString(b, Base64.NO_WRAP) }
            val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(Date())
            val body = JSONObject().put("key", b64(pub)).put("install_id", "").put("fcm_token", "")
                .put("tos", iso).put("type", "Android").put("model", "PC").put("locale", "en_US")
            val c = URL("https://api.cloudflareclient.com/v0a2158/reg").openConnection() as HttpsURLConnection
            val text = try {
                c.requestMethod = "POST"; c.doOutput = true
                c.connectTimeout = 10_000; c.readTimeout = 15_000
                c.setRequestProperty("Content-Type", "application/json")
                c.setRequestProperty("User-Agent", "okhttp/3.12.1")
                c.setRequestProperty("CF-Client-Version", "a-6.3-2158")
                c.outputStream.use { it.write(body.toString().toByteArray()) }
                check(c.responseCode in 200..299) { "ثبت حساب WARP ناموفق: HTTP ${c.responseCode}" }
                c.inputStream.use { String(it.readBytes()) }
            } finally { c.disconnect() }
            val j = JSONObject(text)
            val cfg = j.getJSONObject("config")
            val addr = cfg.getJSONObject("interface").getJSONObject("addresses")
            val acc = WarpAccount(
                b64(priv),
                cfg.getJSONArray("peers").getJSONObject(0).getString("public_key"),
                addr.getString("v4"),
                addr.optString("v6").takeIf { it.isNotBlank() },
                j.optString("id"),
            )
            context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putString("priv", acc.privateKey).putString("peer", acc.peerKey).putString("v4", acc.v4)
                .putString("v6", acc.v6).putString("id", acc.id).apply()
            return acc
        }
    }
}
