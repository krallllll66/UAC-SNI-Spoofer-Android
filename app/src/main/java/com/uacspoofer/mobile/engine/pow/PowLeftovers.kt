package com.uacspoofer.mobile.engine.pow

import android.content.Context
import android.content.Intent
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.platform.LocalPorts
import kotlinx.coroutines.delay

internal object PowLeftovers {
    private val SERVICES = listOf(PowPsiphonIpc.SERVICE_CLASS, PowPsiphonIpc.SIDECAR_SERVICE_CLASS)
    private const val RELEASE_MS = 3_000L
    private const val POLL_MS = 100L

    private const val SETTLE_MS = 300L

    suspend fun stop(context: Context, port: Int) = stop(
        port,
        stopService = { name -> context.stopService(Intent().setClassName(context.packageName, name)) },
        free = LocalPorts::isFree,
        pause = { delay(it) },
    )

    suspend fun stop(
        port: Int,
        stopService: (String) -> Boolean,
        free: (Int) -> Boolean,
        pause: suspend (Long) -> Unit,
    ) {
        val found = SERVICES.count { name -> runCatching { stopService(name) }.getOrDefault(false) }
        if (found == 0) return
        runCatching { AppLogRepository.warning(LogSource.POW, "Stopped $found Psiphon service(s) left by an earlier run") }
        var waited = 0L
        while (waited < RELEASE_MS && !free(port)) {
            pause(POLL_MS)
            waited += POLL_MS
        }
        pause(SETTLE_MS)
    }
}
