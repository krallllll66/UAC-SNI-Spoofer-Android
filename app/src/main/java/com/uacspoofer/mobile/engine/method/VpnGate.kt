package com.uacspoofer.mobile.engine.method

import android.util.Base64
import java.net.HttpURLConnection
import java.net.URL

/** Free public OpenVPN servers from the VPN Gate academic project (https://www.vpngate.net). */
object VpnGate {
    private val URLS = listOf(
        "https://www.vpngate.net/api/iphone/",
        "http://www.vpngate.net/api/iphone/",
    )

    fun fetch(): List<AmzServer> {
        var text: String? = null
        for (u in URLS) {
            text = runCatching {
                val c = URL(u).openConnection() as HttpURLConnection
                try {
                    c.connectTimeout = 15_000; c.readTimeout = 30_000
                    c.inputStream.use { String(it.readBytes()) }
                } finally { c.disconnect() }
            }.getOrNull()
            if (text != null && text.contains("OpenVPN_ConfigData_Base64")) break
            text = null
        }
        val raw = text ?: return emptyList()
        val out = ArrayList<Pair<Long, AmzServer>>()
        for (line in raw.lineSequence()) {
            if (line.isBlank() || line.startsWith("*") || line.startsWith("#")) continue
            val f = line.split(",")
            if (f.size < 15) continue
            val b64 = f[14].trim()
            if (b64.isEmpty()) continue
            val conf = runCatching { String(Base64.decode(b64, Base64.DEFAULT)) }.getOrNull() ?: continue
            val remote = conf.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("remote ") }?.split(Regex("\\s+")) ?: continue
            if (remote.size < 3) continue
            val proto = conf.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("proto ") }?.substringAfter(' ')?.trim() ?: "udp"
            val score = f[2].toLongOrNull() ?: 0L
            val cc = f[6].trim().uppercase().takeIf { it.length == 2 } ?: "??"
            val id = "ovpn-${remote[1]}-${remote[2]}-${proto.take(3)}"
            out += score to AmzServer(id, "VPN Gate ${f[0]} ${proto.uppercase().take(3)}", cc, conf, awg = false, kind = 1)
        }
        return out.sortedByDescending { it.first }.take(300).map { it.second }
    }

    fun protoOf(conf: String): String =
        conf.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("proto ") }?.substringAfter(' ')?.trim()?.lowercase() ?: "udp"

    fun hostPort(conf: String): Pair<String, Int>? {
        val r = conf.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("remote ") }?.split(Regex("\\s+")) ?: return null
        return r.getOrNull(1)?.let { h -> r.getOrNull(2)?.toIntOrNull()?.let { h to it } }
    }
}
