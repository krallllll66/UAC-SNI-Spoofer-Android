package com.uacspoofer.desktop.shell

import com.uacspoofer.mobile.core.ConnectionState

internal class TrayMessages(
    private val hidden: () -> Boolean,
    private val balloon: (title: String, text: String) -> Unit,
    private val inWindow: (text: String) -> Unit,
    private val later: (delayMs: Long, task: () -> Unit) -> Unit,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private var lastBalloon: Long? = null
    private var waiting: String? = null
    private var waitingTitle = ""
    private var timerSet = false
    private var before: ConnectionState? = null
    private var lastLoss: Long? = null

    @Synchronized
    fun toast(title: String, text: String): Boolean {
        if (!hidden()) return false
        if (text.isBlank()) return true
        val wait = waitMs()
        if (wait <= 0) {
            show(title, text)
        } else {
            waiting = text
            waitingTitle = title
            if (!timerSet) {
                timerSet = true
                later(wait, ::due)
            }
        }
        return true
    }

    @Synchronized
    private fun due() {
        timerSet = false
        val text = waiting ?: return
        if (!hidden()) {
            waiting = null
            inWindow(text)
            return
        }
        // A lost connection may have been reported in between.
        val wait = waitMs()
        if (wait > 0) {
            timerSet = true
            later(wait, ::due)
        } else {
            waiting = null
            show(waitingTitle, text)
        }
    }

    @Synchronized
    fun state(state: ConnectionState, lost: Pair<String, String>, failed: Pair<String, String>) {
        val was = before
        before = state
        if (state != ConnectionState.ERROR) return
        val (title, text) = when (was) {
            ConnectionState.CONNECTED -> lost
            ConnectionState.CONNECTING -> failed
            else -> return
        }
        if (!hidden()) return
        val time = now()
        lastLoss?.let { if (time - it in 0 until LOSS_GAP_MS) return }
        lastLoss = time
        show(title, text)
    }

    private fun waitMs(): Long {
        val last = lastBalloon ?: return 0
        val passed = now() - last
        // A clock that was set back must not hold a message for hours.
        return if (passed < 0) 0 else TOAST_GAP_MS - passed
    }

    private fun show(title: String, text: String) {
        lastBalloon = now()
        balloon(title, text)
    }

    companion object {
        const val TOAST_GAP_MS = 20_000L
        const val LOSS_GAP_MS = 60_000L
    }
}
