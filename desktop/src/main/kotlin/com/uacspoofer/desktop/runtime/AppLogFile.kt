package com.uacspoofer.desktop.runtime

import android.util.Log
import com.uacspoofer.mobile.logging.AppLogEntry
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogLevel
import com.uacspoofer.mobile.logging.LogSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

internal class AppLogFile(private val print: (priority: Int, tag: String, line: String) -> Unit = { priority, tag, line -> Log.println(priority, tag, line) }) {
    private var last = 0L

    fun follow() {
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch { AppLogRepository.entries.collect(::write) }
    }

    fun write(entries: List<AppLogEntry>) {
        for (entry in entries) {
            if (entry.id <= last) continue
            last = entry.id
            if (!isInFile(entry)) print(priority(entry.level), "UAC-${entry.source.label}", entry.message)
        }
    }

    private fun isInFile(entry: AppLogEntry): Boolean = when (entry.source) {
        LogSource.POW, LogSource.TOR, LogSource.ADAPTIVE, LogSource.XRAY -> true
        LogSource.TUN -> entry.message.startsWith("[TUN]") || entry.level == LogLevel.DEBUG
        else -> entry.level == LogLevel.DEBUG
    }

    private fun priority(level: LogLevel) = when (level) {
        LogLevel.DEBUG -> Log.DEBUG
        LogLevel.INFO, LogLevel.SUCCESS -> Log.INFO
        LogLevel.WARNING -> Log.WARN
        LogLevel.ERROR -> Log.ERROR
    }
}
