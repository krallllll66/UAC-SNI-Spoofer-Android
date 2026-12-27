package com.uacspoofer.mobile.engine

import android.os.Build
import java.io.InputStream
import java.util.concurrent.TimeUnit

internal fun Process.runs(): Boolean = try {
    exitValue()
    false
} catch (_: IllegalThreadStateException) {
    true
}

internal fun Process.endsWithin(limitMs: Long): Boolean {
    val limit = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limitMs)
    while (runs()) {
        if (System.nanoTime() >= limit) return false
        Thread.sleep(POLL_MS)
    }
    return true
}

internal fun Process.kill() {
    if (Build.VERSION.SDK_INT >= 26) destroyForcibly() else destroy()
}

internal class ProcessOutput(stream: InputStream) {
    private val text = StringBuffer()
    private val reader = Thread({
        runCatching { stream.bufferedReader().use { input -> input.forEachLine { text.append(it).append('\n') } } }
    }, "process-output").apply { isDaemon = true; start() }

    fun take(limitMs: Long): String {
        reader.join(limitMs)
        return text.toString()
    }
}

private const val POLL_MS = 30L
