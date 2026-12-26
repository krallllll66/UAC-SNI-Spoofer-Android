package com.uacspoofer.mobile.platform

import java.io.File

internal object TorPlatform {
    const val IN_PROCESS_TOR = true

    const val SPACES_IN_PATHS = false

    fun pluginTokens(plugin: File): List<String> = listOf(plugin.absolutePath)

    fun torrc(rendered: String, torDir: File): String = rendered

    fun process(builder: ProcessBuilder, torDir: File): ProcessBuilder = builder

    fun controlPort(configured: Int): Int = configured

    fun controlSecret(password: String, dataDir: File): String = password

    fun authenticateCommand(secret: String): String =
        if (secret.isEmpty()) "AUTHENTICATE\r\n" else "AUTHENTICATE \"$secret\"\r\n"

    fun chooseDaemonSocksPort(preferred: Int) = Unit

    fun daemonSocksPort(preferred: Int): Int = preferred

    fun awaitExit(process: Process) = Unit
}
