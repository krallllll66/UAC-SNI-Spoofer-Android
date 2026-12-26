package com.uacspoofer.mobile.engine.pow

internal const val POW_PAUSE_UNAVAILABLE =
    "Pause does not work in proxy mode with this exit. To pause, use VPN mode or choose WARP as the exit."

internal class PowPauseUnavailable : IllegalStateException(POW_PAUSE_UNAVAILABLE)

internal class PowPauseRoute(
    private val startRelay: () -> Boolean,
    private val stopRelay: () -> Unit,
    private val lead: (throughRelay: Boolean) -> Boolean,
) {
    private var throughRelay = false

    @Synchronized
    fun set(paused: Boolean) {
        if (paused == throughRelay) return
        if (paused) check(startRelay()) { "The relay for the pause did not start" }
        if (!lead(paused)) {
            lead(throughRelay)
            if (paused) stopRelay()
            error("The packets could not be led ${if (paused) "past the tunnel" else "back into the tunnel"}")
        }
        throughRelay = paused
        if (!paused) stopRelay()
    }
}