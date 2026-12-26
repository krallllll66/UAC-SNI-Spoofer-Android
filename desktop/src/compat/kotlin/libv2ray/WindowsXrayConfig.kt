package libv2ray

import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal class WindowsXrayConfig private constructor(
    val json: String,
    val tunPort: Int?,
    val metricsPort: Int?,
) {
    companion object {
        fun from(configJson: String): WindowsXrayConfig {
            val root = parse(configJson)
            var tunPort: Int? = null
            root.optJSONArray("inbounds")?.let { inbounds ->
                for (i in 0 until inbounds.length()) {
                    val inbound = inbounds.getJSONObject(i)
                    if (inbound.optString("protocol") != "tun") continue
                    check(tunPort == null) { "config error: more than one TUN inbound" }
                    val port = LoopbackPorts.free()
                    tunPort = port
                    inbounds.put(i, socksInPlaceOf(inbound, port))
                }
            }
            val metricsPort = if (root.has("stats")) LoopbackPorts.free(except = tunPort) else null
            metricsPort?.let { root.put("metrics", JSONObject().put("listen", "127.0.0.1:$it")) }
            root.put("log", startupLog(root.optJSONObject("log")))
            return WindowsXrayConfig(root.toString(), tunPort, metricsPort)
        }

        fun forDelay(configJson: String, socksPort: Int): String {
            val source = parse(configJson)
            return JSONObject()
                .put("log", startupLog(source.optJSONObject("log")))
                .put("inbounds", JSONArray().put(socksInPlaceOf(JSONObject(), socksPort)))
                .put("outbounds", source.optJSONArray("outbounds") ?: JSONArray())
                .toString()
        }

        private fun parse(configJson: String): JSONObject = try {
            JSONObject(configJson)
        } catch (error: JSONException) {
            throw IllegalStateException("config error: ${error.message}", error)
        }

        private fun socksInPlaceOf(tun: JSONObject, port: Int): JSONObject {
            val settings = JSONObject().put("auth", "noauth").put("udp", true).put("ip", "127.0.0.1")
            tun.optJSONObject("settings")?.opt("userLevel")?.let { settings.put("userLevel", it) }
            return JSONObject().put("listen", "127.0.0.1").put("port", port)
                .put("protocol", "socks").put("settings", settings)
                .apply { for (key in listOf("tag", "sniffing")) tun.opt(key)?.let { put(key, it) } }
        }

        private fun startupLog(log: JSONObject?): JSONObject {
            val result = log ?: JSONObject()
            if (result.optString("loglevel") !in listOf("debug", "info", "warning")) result.put("loglevel", "warning")
            if (result.optString("loglevel") != "debug") result.put("access", "none")
            return result
        }
    }
}

internal object LoopbackPorts {
    private val loopback: InetAddress = InetAddress.getByName("127.0.0.1")

    fun free(except: Int? = null): Int {
        repeat(200) {
            val port = (20_000..60_000).random()
            if (port != except && isFree(port)) return port
        }
        error("No free local port")
    }

    private fun isFree(port: Int): Boolean = runCatching {
        ServerSocket().use { tcp ->
            tcp.reuseAddress = false
            tcp.bind(InetSocketAddress(loopback, port))
            DatagramSocket(InetSocketAddress(loopback, port)).close()
        }
    }.isSuccess
}