package com.uacspoofer.desktop.net

import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import java.io.File

object SystemProxy : ProxySwitch {
    private const val PROGRAM = "uac-guard.exe"

    @Volatile
    private var guard: GuardClient? = null

    @Volatile
    var onLost: (() -> Unit)? = null

    @Volatile
    var onBack: (() -> Unit)? = null

    fun start(programDir: File) {
        if (System.getProperty("uac.systemProxy") == "off") {
            AppLogRepository.info(LogSource.TUN, "[Front] The Windows proxy setting stays untouched (test option)")
            return
        }
        val program = File(programDir, PROGRAM).absolutePath
        val own = ProcessHandle.current().pid().toString()
        val saved = SavedProxy()
        guard = GuardClient(
            command = listOf(program, "attach", own, programDir.absolutePath),
            repair = saved::restore,
            leadsTo = saved::leadsTo,
            onLost = { onLost?.invoke() },
            onBack = { onBack?.invoke() },
            log = { line -> AppLogRepository.warning(LogSource.TUN, "[Front] $line") },
        ).also { it.start() }
    }

    override fun on(port: Int): Boolean = guard?.on(port) ?: true

    override fun off(): Boolean = guard?.off() ?: true

    fun close() {
        guard?.close()
    }
}
