package com.uacspoofer.mobile.platform

import com.uacspoofer.desktop.net.underlay.Underlay
import com.uacspoofer.mobile.engine.tor.TorLaunchArgs
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

internal object TorPlatform {
    const val IN_PROCESS_TOR = false
    const val SPACES_IN_PATHS = true

    private const val COOKIE_NAME = "control_auth_cookie"
    private const val COOKIE_BYTES = 32
    private const val DEFAULTS_NAME = "torrc-defaults"
    private const val NOTICE_LOG = "Log notice file "
    private const val EXIT_WAIT_SECONDS = 5L
    private val LOOPBACK = byteArrayOf(127, 0, 0, 1)

    private const val NO_IPV4 = "192.0.2.1"
    private const val NO_IPV6 = "2001:db8::1"

    fun pluginTokens(plugin: File): List<String> = listOf(plugin.name)

    fun torrc(rendered: String, torDir: File): String {
        val replaced = mutableSetOf<String>()
        var dataName = ""
        val text = buildString {
            rendered.removeSuffix("\n").lines().forEach { line ->
                val key = line.substringBefore(' ')
                val value = line.substringAfter(' ', "")
                replaced += key
                when {
                    key == "DataDirectory" -> {
                        dataName = relative(value, torDir)
                        appendLine("DataDirectory $dataName")
                    }
                    key == "GeoIPFile" || key == "GeoIPv6File" -> appendLine("$key ${relative(value, torDir)}")
                    line.startsWith(NOTICE_LOG) ->
                        appendLine(NOTICE_LOG + relative(line.removePrefix(NOTICE_LOG), torDir))
                    key == "ControlPort" -> {
                        appendLine("ControlPort auto")
                        appendLine("ControlPortWriteToFile $dataName/${TorLaunchArgs.CONTROL_SOCKET_NAME}")
                    }
                    key == "CookieAuthentication" -> {
                        appendLine("CookieAuthentication 1")
                        appendLine("CookieAuthFile $dataName/$COOKIE_NAME")
                    }
                    key == "HashedControlPassword" -> Unit
                    else -> appendLine(line)
                }
            }
            if (Underlay.isBound) {
                val adapter = Underlay.current()
                appendLine("OutboundBindAddress ${adapter?.ipv4?.hostAddress ?: NO_IPV4}")
                appendLine("OutboundBindAddress [${adapter?.ipv6?.hostAddress?.substringBefore('%') ?: NO_IPV6}]")
            }
            appendLine("__OwningControllerProcess ${ProcessHandle.current().pid()}")
        }
        check(dataName.isNotEmpty() && replaced.containsAll(listOf("ControlPort", "CookieAuthentication"))) {
            "The torrc has no DataDirectory, ControlPort or CookieAuthentication line to adapt"
        }
        return text
    }

    fun process(builder: ProcessBuilder, torDir: File): ProcessBuilder {
        val given = builder.command()
        val argv = mutableListOf(given.first())
        var index = 1
        while (index < given.size) {
            when (val option = given[index++]) {
                "-f" -> {
                    builder.redirectInput(File(given[index++]))
                    argv += listOf(option, "-")
                }
                "--DataDirectory", "--CacheDirectory", "--defaults-torrc" ->
                    argv += listOf(option, relative(given[index++], torDir))
                "--ControlSocket", "--CookieAuthentication" -> index++
                else -> argv += option
            }
        }
        if ("--defaults-torrc" !in argv) argv += listOf("--defaults-torrc", DEFAULTS_NAME)
        builder.environment().putAll(Underlay.environment())
        return builder.command(argv).directory(torDir)
    }

    fun controlPort(@Suppress("UNUSED_PARAMETER") configured: Int): Int = 0

    fun controlSecret(@Suppress("UNUSED_PARAMETER") password: String, dataDir: File): String =
        File(dataDir, COOKIE_NAME).absolutePath

    fun authenticateCommand(secret: String): String {
        val cookie = try {
            if (secret.isEmpty()) ByteArray(0) else File(secret).readBytes()
        } catch (_: IOException) {
            ByteArray(0)
        }
        if (cookie.size != COOKIE_BYTES) return "AUTHENTICATE\r\n"
        return "AUTHENTICATE ${cookie.joinToString("") { "%02X".format(it) }}\r\n"
    }

    private val replacedPorts = ConcurrentHashMap<Int, Int>()

    fun chooseDaemonSocksPort(preferred: Int) {
        if (LocalPorts.isFree(daemonSocksPort(preferred))) return
        if (LocalPorts.isFree(preferred)) {
            replacedPorts.remove(preferred)
            return
        }
        val port = ServerSocket(0, 1, InetAddress.getByAddress(LOOPBACK)).use { it.localPort }
        replacedPorts[preferred] = port
        AppLogRepository.warning(LogSource.TOR, "Port $preferred is taken; Tor uses $port instead")
    }

    fun daemonSocksPort(preferred: Int): Int = replacedPorts[preferred] ?: preferred

    fun awaitExit(process: Process) {
        if (!process.waitFor(EXIT_WAIT_SECONDS, TimeUnit.SECONDS)) {
            AppLogRepository.warning(LogSource.TOR, "Tor did not end within $EXIT_WAIT_SECONDS s after SIGNAL SHUTDOWN")
        }
    }

    private fun relative(path: String, torDir: File): String {
        val file = File(path)
        check(file.startsWith(torDir)) { "Tor file is outside its folder: $path" }
        return file.relativeTo(torDir).invariantSeparatorsPath
    }
}
