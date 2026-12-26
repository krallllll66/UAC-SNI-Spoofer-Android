package com.uacspoofer.desktop.net.tunnel

import java.util.concurrent.atomic.AtomicBoolean

internal class TunnelPermission(
    private val control: TunnelControl,
    private val otherVpn: () -> Boolean,
    private val explain: () -> Unit,
    private val onChange: () -> Unit,
    private val log: (String) -> Unit,
    private val wanted: () -> Boolean = { true },
) {
    private val running = AtomicBoolean()

    @Volatile
    var refused: TunnelProblem? = null
        private set

    @Volatile
    private var forNow: TunnelProblem? = null
    private var failures = 0

    val problem: TunnelProblem? get() = refused ?: forNow
    val asking: Boolean get() = running.get()

    fun connecting() = ask(wanted)

    private fun ask(stillWanted: () -> Boolean) {
        if (refused != null) return
        if (otherVpn()) {
            log("another VPN is connected: no question, the Windows proxy is used")
            forNow = TunnelProblem.OTHER_VPN
            return onChange()
        }
        forNow = null
        if (control.ready || !running.compareAndSet(false, true)) return onChange()
        onChange()
        Thread({
            try {
                explain()
                if (!stillWanted()) {
                    log("disconnected meanwhile, Windows is not asked")
                    return@Thread
                }
                log("asking Windows for permission")
                val began = System.nanoTime()
                val answer = control.launch()
                log("helper: ${answer ?: "ready"} after ${(System.nanoTime() - began) / 1_000_000} ms")
                refused = answer
            } catch (error: Exception) {
                log("helper could not be started: $error")
                refused = TunnelProblem.FAILED
            } finally {
                running.set(false)
                onChange()
            }
        }, "uac-tunnel-ask").apply { isDaemon = true }.start()
    }

    fun retry() {
        if (asking) return
        refused = null
        failures = 0
        ask { true }
    }

    fun giveUp(problem: TunnelProblem) {
        refused = problem
        onChange()
    }

    fun otherVpnGone() {
        if (!blamesOtherVpn || otherVpn()) return
        log("the other VPN is gone, the next connection tries the tunnel")
        forNow = null
        onChange()
    }

    val blamesOtherVpn: Boolean get() = forNow == TunnelProblem.OTHER_VPN

    fun tunnelWorked() {
        failures = 0
        forNow = null
    }

    fun tunnelFailed(problem: TunnelProblem, counts: Boolean = true) {
        forNow = problem
        if (problem != TunnelProblem.OTHER_VPN && (!control.ready || (counts && ++failures >= 2))) refused = problem
        onChange()
    }
}
