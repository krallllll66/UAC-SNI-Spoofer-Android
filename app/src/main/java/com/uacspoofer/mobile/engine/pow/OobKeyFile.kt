package com.uacspoofer.mobile.engine.pow

import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

internal object OobKeyFile {
    fun account(registered: String): Pair<String, String>? {
        val answer = runCatching { JSONObject(registered) }.getOrNull() ?: return null
        val id = text(answer, "id")
        val token = text(answer, "token")
        return if (id.isBlank() || token.isBlank()) null else id to token
    }

    fun fault(registered: String): String? {
        val answer = runCatching { JSONObject(registered) }.getOrNull()
            ?: return "the answer of the server cannot be read"
        val config = answer.optJSONObject("config")
        return when {
            account(registered) == null -> "the answer has no device id or token"
            peerKey(config).isBlank() -> "the answer has no public key of the server"
            address(config, "v4").isBlank() -> "the answer has no IPv4 address for the tunnel"
            else -> null
        }
    }

    fun write(
        file: File,
        registered: String,
        enrolled: String?,
        wgPrivate: String,
        certPem: String,
        keyPem: String,
        nowMs: Long = System.currentTimeMillis(),
    ): String? {
        fault(registered)?.let { return it }
        val answer = JSONObject(registered)
        val (id, token) = account(registered) ?: return "the answer has no device id or token"
        val config = answer.optJSONObject("config")
        val enrolledEndpoint = enrolled?.let { body ->
            runCatching { endpoint(JSONObject(body).optJSONObject("config")) }.getOrNull()
        }.orEmpty()
        val issued = if (certPem.isEmpty()) 0L else nowMs / 1000
        val toml = buildString {
            fun put(key: String, value: String) {
                append(key).append(" = \"").append(escape(value)).append("\"\n")
            }
            put("device_id", id)
            put("access_token", token)
            put("cert_pem", PemUtil.normalizePem(certPem))
            put("key_pem", PemUtil.normalizePem(keyPem))
            append("cert_issued_at = ").append(issued).append('\n')
            put("ipv4", address(config, "v4"))
            put("ipv6", address(config, "v6"))
            put("wg_private_key", wgPrivate)
            put("wg_peer_public_key", peerKey(config))
            put("client_id", text(config, "client_id").ifBlank { "AAAA" })
            put("organization", text(answer.optJSONObject("account"), "organization"))
            put("gateway_proxy", text(config?.optJSONObject("services"), "http_proxy"))
            put("assigned_endpoint", enrolledEndpoint.ifBlank { endpoint(config) })
        }
        file.parentFile?.mkdirs()
        file.writeText(toml, StandardCharsets.UTF_8)
        return null
    }

    class Misses(private val sleep: (Long) -> Unit = { Thread.sleep(it) }) {
        var count = 0
            private set

        fun endsFetch(pauseMs: Long): Boolean {
            count += 1
            if (count >= LIMIT) return true
            sleep(pauseMs)
            return false
        }

        companion object {
            const val LIMIT = 3
        }
    }

    private fun text(json: JSONObject?, key: String): String =
        if (json == null || json.isNull(key)) "" else json.optString(key).trim()

    private fun peer(config: JSONObject?): JSONObject? = config?.optJSONArray("peers")?.optJSONObject(0)

    private fun peerKey(config: JSONObject?): String = text(peer(config), "public_key")

    private fun address(config: JSONObject?, family: String): String =
        text(config?.optJSONObject("interface")?.optJSONObject("addresses"), family)

    private fun endpoint(config: JSONObject?): String {
        val raw = text(peer(config)?.optJSONObject("endpoint"), "v4")
        val colon = raw.lastIndexOf(':')
        return if (colon > 0) raw.substring(0, colon) else raw
    }

    private fun escape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "")
}
