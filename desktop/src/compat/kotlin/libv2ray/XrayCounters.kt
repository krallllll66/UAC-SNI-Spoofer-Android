package libv2ray

import android.util.Log
import java.io.IOException
import java.net.Proxy
import java.net.URL
import org.json.JSONException
import org.json.JSONObject
import org.json.JSONTokener

internal class XrayCounters(
    private val now: () -> Long = { System.nanoTime() / 1_000_000 },
    private val read: () -> String,
) {
    private var totals = emptyMap<String, Long>()
    private val reported = HashMap<String, Long>()
    private val answered = HashSet<String>()
    private var readAt: Long? = null

    @Synchronized
    fun take(tag: String, direction: String): Long {
        val key = "$tag $direction"
        val age = readAt?.let { now() - it }
        if (age == null || age > MAX_AGE_MS || key in answered) refresh()
        answered += key
        val total = totals[key] ?: 0L
        return total - (reported.put(key, total) ?: 0L)
    }

    private fun refresh() {
        try {
            totals = parse(read())
        } catch (error: IOException) {
            Log.w(TAG, "Traffic counters not read", error)
        } catch (error: JSONException) {
            Log.w(TAG, "Traffic counters not understood", error)
        }
        answered.clear()
        readAt = now()
    }

    companion object {
        private const val TAG = "XrayCounters"
        private const val MAX_AGE_MS = 100L
        private const val TIMEOUT_MS = 1_000

        fun ofPort(port: Int) = XrayCounters {
            val connection = URL("http://127.0.0.1:$port/debug/vars").openConnection(Proxy.NO_PROXY)
            connection.connectTimeout = TIMEOUT_MS
            connection.readTimeout = TIMEOUT_MS
            connection.getInputStream().use { it.readBytes().decodeToString() }
        }

        internal fun parse(page: String): Map<String, Long> {
            val start = page.lastIndexOf("\"stats\":")
            if (start < 0) throw JSONException("No stats in the metrics page")
            val outbounds = JSONObject(JSONTokener(page.substring(start + "\"stats\":".length)))
                .optJSONObject("outbound") ?: return emptyMap()
            return buildMap {
                for (tag in outbounds.keys()) {
                    val counters = outbounds.getJSONObject(tag)
                    for (direction in counters.keys()) put("$tag $direction", counters.getLong(direction))
                }
            }
        }
    }
}