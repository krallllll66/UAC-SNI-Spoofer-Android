// URnetwork engine for SCD-COR. The core program (core/urnetwork) and the event format are ported
// from MLM VPN (GPL-3.0, github.com/mlmvpn/mlmvpn_android); the SDK is URnetwork's (MPL-2.0).
package com.uacspoofer.mobile.engine.urnetwork

import android.content.Context
import android.util.Base64
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Runs liburnetwork.so (arm64) as a child process, never inside the app's process: its Go runtime
 * cannot share a process with Xray's gomobile library, and a crash ends the core, not the app.
 * The VPN excludes this app's own traffic, so the core's sockets are never looped into the tunnel.
 */
object UrnetworkCore {
    private const val CORE_FILE = "liburnetwork.so"
    const val SOCKS_PORT = 10990

    @Volatile private var process: Process? = null
    @Volatile private var reader: Thread? = null

    fun supported(): Boolean = android.os.Build.SUPPORTED_ABIS.any { it == "arm64-v8a" }

    private fun core(context: Context) = File(context.applicationInfo.nativeLibraryDir, CORE_FILE)

    fun available(context: Context): Boolean = supported() && core(context).isFile

    private fun base(context: Context) = File(context.applicationContext.filesDir, "urnetwork")
    private fun accountFile(context: Context) = File(base(context), "account/jwt")
    private fun stateDir(context: Context) = File(base(context), "tile")

    fun hasAccount(context: Context): Boolean = accountFile(context).length() > 0

    fun accountName(context: Context): String? = runCatching {
        val token = accountFile(context).readText().trim()
        val part = token.split('.').getOrNull(1) ?: return null
        val json = JSONObject(String(Base64.decode(part, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP), Charsets.UTF_8))
        json.optString("network_name").ifBlank { null }
    }.getOrNull()

    /** The recovery phrase URnetwork gave when the account was made, when this phone holds one. */
    fun seed(context: Context): String? =
        runCatching { File(base(context), "account/seed").readText().trim() }.getOrNull()?.ifBlank { null }

    private fun baseArgs(context: Context): List<String> = listOf(
        core(context).absolutePath,
        "-state", stateDir(context).absolutePath,
        "-account", accountFile(context).absolutePath,
        "-desc", "SCD-COR",
    )

    /** Makes the instant account (no email, no password). Blocking; null on success, else the reason. */
    fun createAccount(context: Context): String? {
        accountFile(context).parentFile?.mkdirs()
        val args = baseArgs(context) + "-create"
        val builder = ProcessBuilder(args).redirectErrorStream(true)
        val proc = runCatching { builder.start() }.getOrElse { return it.message ?: "core did not start" }
        var seed: String? = null
        var error: String? = null
        val text = proc.inputStream.bufferedReader().use { it.readText() }
        if (!proc.waitFor(100, TimeUnit.SECONDS)) {
            proc.destroyForcibly()
            return "URnetwork did not answer in time"
        }
        text.lineSequence().forEach { line ->
            val at = line.indexOf("[ur] ")
            if (at < 0) return@forEach
            val body = line.substring(at + 5)
            when {
                body.startsWith("seed ") -> seed = body.removePrefix("seed ").trim()
                body.startsWith("error ") -> error = body.removePrefix("error ").trim()
            }
        }
        if (!hasAccount(context)) return error ?: "The account was not made"
        seed?.takeIf { it.isNotBlank() }?.let { runCatching { File(base(context), "account/seed").writeText(it) } }
        UrnetworkStatusStore.account(accountName(context))
        AppLogRepository.info(LogSource.URNETWORK, "URnetwork: account made")
        return null
    }

    /** Starts the device: a local SOCKS5 server whose traffic goes through URnetwork's providers. */
    fun start(context: Context) {
        stop()
        UrnetworkStatusStore.begin()
        stateDir(context).mkdirs()
        val args = baseArgs(context) + listOf("-socks", "127.0.0.1:$SOCKS_PORT", "-control")
        val proc = ProcessBuilder(args).redirectErrorStream(true).start()
        process = proc
        reader = Thread({
            runCatching {
                proc.inputStream.bufferedReader().forEachLine { line -> handle(line) }
            }
            UrnetworkStatusStore.update { it.copy(listening = false) }
        }, "urnetwork-core-reader").also { it.isDaemon = true; it.start() }
    }

    fun isRunning(): Boolean = process?.isAlive == true

    fun stop() {
        val proc = process ?: return
        process = null
        runCatching { proc.outputStream.close() } // -control: the core exits when stdin closes
        runCatching {
            if (!proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly()
        }
        UrnetworkStatusStore.end()
    }

    private fun handle(line: String) {
        val at = line.indexOf("[ur] ")
        if (at < 0) return
        val body = line.substring(at + 5).trim()
        when {
            body.startsWith("listening") -> UrnetworkStatusStore.update { it.copy(listening = true) }
            body.startsWith("error ") -> {
                val message = body.removePrefix("error ").take(160)
                UrnetworkStatusStore.fail(message)
                UrnetworkStatusStore.line(message)
                AppLogRepository.warning(LogSource.URNETWORK, "URnetwork: $message")
            }
            body.startsWith("ev ") -> runCatching { event(JSONObject(body.removePrefix("ev "))) }
        }
    }

    private fun event(json: JSONObject) {
        when (json.optString("t")) {
            "stage" -> {
                val stage = json.optString("s")
                UrnetworkStatusStore.update { it.copy(stage = stage) }
                UrnetworkStatusStore.line("stage: $stage")
            }
            "window" -> UrnetworkStatusStore.update {
                it.copy(added = json.optInt("added", it.added), target = json.optInt("target", it.target))
            }
            "providers" -> {
                val list = json.optJSONArray("countries")
                val countries = buildList {
                    if (list != null) for (i in 0 until list.length()) {
                        val c = list.optJSONObject(i) ?: continue
                        add(UrnetworkCountry(c.optString("cc"), c.optString("name"), c.optInt("n")))
                    }
                }
                UrnetworkStatusStore.update { it.copy(countries = countries) }
            }
            "refused", "logout" -> {
                val why = json.optString("message").ifBlank { json.optString("cause").ifBlank { json.optString("why") } }
                UrnetworkStatusStore.fail(why.take(160))
                AppLogRepository.warning(LogSource.URNETWORK, "URnetwork: ${json.optString("t")} $why")
            }
        }
    }
}
