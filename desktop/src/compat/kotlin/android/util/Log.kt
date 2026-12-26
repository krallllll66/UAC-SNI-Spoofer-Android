package android.util

import com.uacspoofer.mobile.logging.HomeFolder
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object Log {
    const val DEBUG = 3
    const val INFO = 4
    const val WARN = 5
    const val ERROR = 6

    private const val MAX_BYTES = 1_000_000L
    private val lock = Any()
    private var folder: File? = null
    private var output: FileOutputStream? = null
    private var written = 0L
    private val clock = SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS", Locale.US)

    fun writeTo(directory: File?) = synchronized(lock) {
        output?.close()
        output = null
        folder = directory
        if (directory != null) open(directory, append = true)
    }

    @JvmStatic
    fun d(tag: String?, message: String?): Int = println(DEBUG, tag, message.orEmpty())

    @JvmStatic
    fun i(tag: String?, message: String?): Int = println(INFO, tag, message.orEmpty())

    @JvmStatic
    fun i(tag: String?, message: String?, error: Throwable?): Int = println(INFO, tag, withStack(message, error))

    @JvmStatic
    fun w(tag: String?, message: String?): Int = println(WARN, tag, message.orEmpty())

    @JvmStatic
    fun w(tag: String?, message: String?, error: Throwable?): Int = println(WARN, tag, withStack(message, error))

    @JvmStatic
    fun e(tag: String?, message: String?): Int = println(ERROR, tag, message.orEmpty())

    @JvmStatic
    fun e(tag: String?, message: String?, error: Throwable?): Int = println(ERROR, tag, withStack(message, error))

    @JvmStatic
    fun println(priority: Int, tag: String?, message: String): Int {
        val level = when (priority) {
            DEBUG -> 'D'
            INFO -> 'I'
            WARN -> 'W'
            else -> 'E'
        }
        if (visit in message) return 0
        val clean = HomeFolder.hidden(withoutSecrets(message))
        synchronized(lock) {
            val line = "${clock.format(Date())} $level/$tag: $clean"
            kotlin.io.println(line)
            runCatching { append(line) }
        }
        return clean.length
    }

    private fun append(line: String) {
        val directory = folder ?: return
        if (written > MAX_BYTES) {
            output?.close()
            output = null
            val full = File(directory, "app.log").toPath()
            val old = File(directory, "app.1.log").toPath()
            val moved = runCatching { Files.move(full, old, StandardCopyOption.REPLACE_EXISTING) }.isSuccess
            if (!moved) runCatching { Files.copy(full, old, StandardCopyOption.REPLACE_EXISTING) }
            open(directory, append = moved)
        }
        val bytes = (line + "\n").toByteArray(Charsets.UTF_8)
        output?.write(bytes)
        written += bytes.size
    }

    private fun open(directory: File, append: Boolean) {
        val file = File(directory, "app.log")
        output = runCatching {
            directory.mkdirs()
            FileOutputStream(file, append)
        }.getOrNull()
        written = if (output == null) 0 else file.length()
    }

    private fun withStack(message: String?, error: Throwable?): String =
        if (error == null) message.orEmpty() else "${message.orEmpty()}\n${error.stackTraceToString().trimEnd()}"

    private val visit = Regex(""" accepted (tcp|udp):""")
    private val link = Regex("""\b(vless|vmess|trojan|ss|ssr|socks|hysteria2?|hy2|tuic|wireguard|warp)://\S+""", RegexOption.IGNORE_CASE)
    private val uuid = Regex("""\b[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\b""")
    private val pem = Regex("""-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*-----|$)""", RegexOption.DOT_MATCHES_ALL)
    private val named = Regex(
        """("?(?:password|passwd|private_?key|secret|access_?token|license(?:_key)?|authorization)"?\s*[:=]\s*"?(?:Bearer\s+)?)[^\s",}]+""",
        RegexOption.IGNORE_CASE,
    )

    internal fun withoutSecrets(text: String): String = text
        .replace(pem, "[private key]")
        .replace(link) { "${it.groupValues[1]}://[hidden]" }
        .replace(uuid, "[id]")
        .replace(named) { "${it.groupValues[1]}[hidden]" }
}
