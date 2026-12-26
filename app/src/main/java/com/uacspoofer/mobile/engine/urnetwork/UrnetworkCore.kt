// URnetwork engine for SCD-COR. The core program (core/urnetwork) and the event format are ported
// from MLM VPN (GPL-3.0, github.com/mlmvpn/mlmvpn_android); the SDK is URnetwork's (MPL-2.0).
package com.uacspoofer.mobile.engine.urnetwork

import android.content.Context
import android.util.Base64
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

/**
 * Runs liburnetwork.so (arm64) as a child process, never inside the app's process: its Go runtime
 * cannot share a process with Xray's gomobile library, and a crash ends the core, not the app.
 * The VPN excludes this app's own traffic, so the core's sockets are never looped into the tunnel.
 */
object UrnetworkCore {
    private const val CORE_FILE = "liburnetwork.so"
    const val SOCKS_PORT = 10990
    private const val EXIT_LOGGED_OUT = 4

    @Volatile private var process: Process? = null
    @Volatile private var stdin: java.io.OutputStream? = null
    private val accountLock = Any()

    fun supported(): Boolean = android.os.Build.SUPPORTED_ABIS.any { it == "arm64-v8a" }

    private fun core(context: Context) = File(context.applicationInfo.nativeLibraryDir, CORE_FILE)

    fun available(context: Context): Boolean = supported() && core(context).isFile

    private fun base(context: Context) = File(context.applicationContext.filesDir, "urnetwork")
    private fun accountFile(context: Context) = File(base(context), "account/jwt")
    private fun stateDir(context: Context) = File(base(context), "tile")
    private fun apiDir(context: Context) = File(base(context), "api")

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

    fun forgetAccount(context: Context) {
        runCatching { base(context).deleteRecursively() }
        UrnetworkSettings.clearUsage(context)
        UrnetworkStatusStore.account(null)
    }

    private fun commonArgs(context: Context, dir: File): List<String> = buildList {
        add(core(context).absolutePath)
        add("-state"); add(dir.absolutePath)
        add("-account"); add(accountFile(context).absolutePath)
        val dns = UrnetworkSettings.dns(context)
        if (dns.isNotBlank()) { add("-dns"); add(dns.replace(" ", "")) }
    }

    private fun env(pb: ProcessBuilder, context: Context, dir: File) {
        val tmp = File(context.cacheDir, "urnetwork-tmp").apply { mkdirs() }
        pb.environment().apply {
            put("TMPDIR", tmp.absolutePath)
            put("HOME", dir.absolutePath)
        }
    }

    private class Once(val code: Int, val lines: List<String>, val error: String?)

    /** One short job of the core: create, restore, a read-only call. Blocking, one at a time. */
    private fun runOnce(context: Context, args: List<String>, stdinText: String?, timeoutS: Long): Once =
        synchronized(accountLock) {
            if (!available(context)) return Once(-1, emptyList(), "URnetwork's core is not in this build (arm64 only)")
            accountFile(context).parentFile?.mkdirs()
            val dir = apiDir(context).apply { mkdirs() }
            val lines = ArrayList<String>()
            var error: String? = null
            try {
                val pb = ProcessBuilder(commonArgs(context, dir) + args).directory(dir).redirectErrorStream(true)
                env(pb, context, dir)
                val p = pb.start()
                p.outputStream.use { o -> if (stdinText != null) { o.write((stdinText + "\n").toByteArray()); o.flush() } }
                val reader = Thread {
                    runCatching {
                        BufferedReader(InputStreamReader(p.inputStream, Charsets.UTF_8)).useLines { all ->
                            all.forEach { raw ->
                                val line = raw.trim()
                                val at = line.indexOf("[ur] ")
                                if (at < 0) return@forEach
                                val ev = line.substring(at + 5)
                                synchronized(lines) { lines += ev }
                                if (ev.startsWith("error ")) error = ev.removePrefix("error ")
                            }
                        }
                    }
                }.apply { isDaemon = true; start() }
                if (!p.waitFor(timeoutS, TimeUnit.SECONDS)) {
                    p.destroyForcibly()
                    return Once(-1, lines, "URnetwork did not answer in time")
                }
                reader.join(2_000)
                Once(p.exitValue(), synchronized(lines) { lines.toList() }, error)
            } catch (e: Exception) {
                Once(-1, lines, e.message ?: e.javaClass.simpleName)
            }
        }

    /** Makes the instant account (no email, no password). Null on success, else the reason. */
    fun createAccount(context: Context): String? {
        val out = runOnce(context, listOf("-create", "-desc", "SCD-COR"), null, 100)
        if (!hasAccount(context)) return out.error ?: "The account was not made"
        out.lines.firstOrNull { it.startsWith("seed ") }?.removePrefix("seed ")?.trim()?.takeIf { it.isNotBlank() }?.let { seed ->
            runCatching { File(base(context), "account/seed").writeText(seed) }
        }
        UrnetworkStatusStore.account(accountName(context))
        AppLogRepository.info(LogSource.URNETWORK, "URnetwork: account made")
        return null
    }

    /** Signs in with a recovery phrase. The current account is left alone unless this succeeds. */
    fun restoreAccount(context: Context, phrase: String): String? {
        val words = phrase.trim().split(Regex("\\s+")).joinToString(" ")
        if (words.isBlank()) return "The recovery phrase is empty"
        val before = runCatching { accountFile(context).readText().trim() }.getOrNull()
        val out = runOnce(context, listOf("-restore", "-desc", "SCD-COR"), words, 100)
        val token = runCatching { accountFile(context).readText().trim() }.getOrDefault("")
        if (out.code != 0 || token.isEmpty() || token == before) {
            return out.error?.let { readable(it) } ?: "The recovery phrase was not accepted"
        }
        runCatching { File(base(context), "account/seed").writeText(words) }
        UrnetworkSettings.clearUsage(context)
        UrnetworkStatusStore.account(accountName(context))
        AppLogRepository.info(LogSource.URNETWORK, "URnetwork: signed in with a recovery phrase")
        return null
    }

    sealed class Api {
        data class Ok(val json: JSONObject) : Api()
        object SignedOut : Api()
        data class Failed(val reason: String) : Api()
    }

    /** One read-only call with the account's token: "balance" or "locations". Blocking. */
    fun api(context: Context, what: String): Api {
        if (!hasAccount(context)) return Api.Failed("There is no URnetwork account on this phone yet")
        var retried = false
        while (true) {
            val out = File(context.cacheDir, "urnetwork-$what-${System.nanoTime()}.json")
            try {
                val r = runOnce(context, listOf("-api", what, "-out", out.absolutePath), null, 75)
                if (r.code == EXIT_LOGGED_OUT) {
                    val words = seed(context)
                    if (!retried && words != null && restoreAccount(context, words) == null) { retried = true; continue }
                    return Api.SignedOut
                }
                if (r.code != 0 || !out.isFile) return Api.Failed(r.error?.let { readable(it) } ?: "No answer")
                return Api.Ok(JSONObject(out.readText()))
            } catch (e: Exception) {
                return Api.Failed(e.message ?: e.javaClass.simpleName)
            } finally {
                out.delete()
            }
        }
    }

    fun readable(error: String): String {
        val e = error.lowercase()
        return when {
            e.contains("no account") -> "There is no URnetwork account on this phone."
            e.startsWith("auth") || e.contains("401") || e.contains("403") ->
                "URnetwork no longer accepts this account's sign-in; sign in again with the recovery phrase."
            e.contains("client_limit") -> "The account has reached its limit of devices."
            e.contains("upgrade_required") -> "This account's free plan allows no more devices."
            e.contains("no answer") || e.contains("timeout") || e.contains("deadline") ->
                "URnetwork's server did not answer from your internet."
            else -> error
        }
    }

    // ── routing rules ──────────────────────────────────────────────────────────────────────────

    /** An entry of the lists as the core reads it: a name (and everything under it), an address or a range. */
    private fun entries(list: String): List<String> =
        list.split(',', ';', '\n', ' ', '\t').map { it.trim().lowercase().trimEnd('.') }.filter { it.isNotEmpty() }.mapNotNull { e ->
            when {
                e.contains('/') || e.all { it.isDigit() || it == '.' } || e.contains(':') -> e
                e.startsWith("**.") -> e.takeIf { it.length > 3 }
                e.startsWith("*.") -> e.removePrefix("*.").takeIf { it.isNotEmpty() }?.let { "**.$it" }
                e.startsWith(".") -> e.removePrefix(".").takeIf { it.isNotEmpty() }?.let { "**.$it" }
                e.any { it == '*' } -> null
                else -> "**.$e"
            }
        }.distinct()

    fun rulesFile(context: Context): File? = runCatching {
        val sb = StringBuilder()
        if (UrnetworkSettings.irDirect(context)) sb.append("local **.ir\n")
        entries(UrnetworkSettings.directList(context)).forEach { sb.append("local ").append(it).append('\n') }
        entries(UrnetworkSettings.blockList(context)).forEach { sb.append("block ").append(it).append('\n') }
        if (sb.isEmpty()) null else File(base(context).apply { mkdirs() }, "rules.txt").apply { writeText(sb.toString()) }
    }.getOrNull()

    // ── the running core ───────────────────────────────────────────────────────────────────────

    /** Starts the device: a local SOCKS5 server whose traffic goes through URnetwork's providers. */
    fun start(context: Context) {
        stop()
        UrnetworkStatusStore.begin()
        val dir = stateDir(context).apply { mkdirs() }
        val args = commonArgs(context, dir) + buildList {
            add("-socks"); add("127.0.0.1:$SOCKS_PORT")
            add("-memory"); add("64")
            add("-desc"); add("SCD-COR · ${android.os.Build.MODEL}".take(60))
            add("-control")
            val location = UrnetworkSettings.location(context)
            if (location.isNotBlank()) { add("-location"); add(location) }
            if (UrnetworkSettings.blocker(context)) add("-blocker")
            rulesFile(context)?.let { add("-rules"); add(it.absolutePath) }
        }
        val pb = ProcessBuilder(args).directory(dir).redirectErrorStream(true)
        env(pb, context, dir)
        val proc = pb.start()
        process = proc
        stdin = proc.outputStream
        UrnetworkStatusStore.update { it.copy(blocker = UrnetworkSettings.blocker(context)) }
        Thread({
            runCatching { proc.inputStream.bufferedReader().forEachLine { line -> handle(line) } }
            UrnetworkStatusStore.update { it.copy(listening = false) }
        }, "urnetwork-core-reader").also { it.isDaemon = true; it.start() }
    }

    fun isRunning(): Boolean = process?.isAlive == true

    fun command(line: String) {
        val o = stdin ?: return
        runCatching { synchronized(this) { o.write((line + "\n").toByteArray()); o.flush() } }
    }

    /** Settings moved while connected: the running core follows at once. */
    fun blockerChanged(on: Boolean) {
        command("blocker ${if (on) 1 else 0}")
        UrnetworkStatusStore.update { it.copy(blocker = on) }
    }

    fun locationChanged(context: Context) = command("location ${UrnetworkSettings.location(context).ifBlank { "best" }}")

    fun rulesChanged(context: Context) = command("rules ${rulesFile(context)?.absolutePath ?: "off"}")

    fun stop() {
        val proc = process ?: return
        process = null
        runCatching { stdin?.close() } // -control: the core exits when stdin closes
        stdin = null
        runCatching { if (!proc.waitFor(2, TimeUnit.SECONDS)) proc.destroyForcibly() }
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
        when (val kind = json.optString("t")) {
            "stage" -> {
                val stage = json.optString("s")
                UrnetworkStatusStore.update { it.copy(stage = stage) }
                UrnetworkStatusStore.line(
                    when (stage) {
                        "register" -> "Registering this phone in the account"
                        "registered" -> "The phone is registered in the account"
                        "device" -> "URnetwork's device is ready"
                        "connect" -> "Finding providers"
                        "account-switch" -> "The account changed"
                        else -> stage
                    },
                )
            }
            "window" -> {
                val before = UrnetworkStatusStore.status.value
                UrnetworkStatusStore.update {
                    it.copy(
                        added = json.optInt("added", it.added), target = json.optInt("target", it.target),
                        evaluating = json.optInt("eval"), evalFailed = json.optInt("evalFailed"),
                        notAdded = json.optInt("notAdded"), removed = json.optInt("removed"),
                        stall = json.optString("stall"),
                    )
                }
                val now = UrnetworkStatusStore.status.value
                if (before.added == 0 && now.added > 0) UrnetworkStatusStore.line("The first provider connected")
            }
            "providers" -> {
                val list = json.optJSONArray("countries")
                val countries = buildList {
                    if (list != null) for (i in 0 until list.length()) {
                        val c = list.optJSONObject(i) ?: continue
                        add(UrnetworkCountry(c.optString("cc"), c.optString("name"), c.optInt("n")))
                    }
                }
                UrnetworkStatusStore.update { it.copy(providers = json.optInt("n"), countries = countries) }
            }
            "contract" -> {
                val insufficient = json.optBoolean("insufficient")
                if (insufficient && !UrnetworkStatusStore.status.value.insufficient) {
                    UrnetworkStatusStore.line("The account's data is used up")
                    AppLogRepository.warning(LogSource.URNETWORK, "URnetwork: the account's data is used up")
                }
                UrnetworkStatusStore.update { it.copy(insufficient = insufficient) }
            }
            "blocker" -> UrnetworkStatusStore.update { it.copy(blocker = json.optBoolean("on")) }
            "blocks" -> UrnetworkStatusStore.update { it.copy(blocked = json.optLong("blocked")) }
            "refused", "logout" -> {
                val why = json.optString("why").ifBlank { json.optString("cause").ifBlank { json.optString("message") } }
                UrnetworkStatusStore.fail(readable(why).take(160))
                AppLogRepository.warning(LogSource.URNETWORK, "URnetwork: $kind $why")
            }
            "rules" -> UrnetworkStatusStore.line("Routing rules updated")
        }
    }
}
