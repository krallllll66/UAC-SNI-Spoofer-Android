package com.uacspoofer.desktop.net.tunnel

import com.uacspoofer.mobile.core.ConnectionState
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

internal class LateTunnel(
    private val active: () -> Boolean,
    private val bound: () -> Boolean,
    private val possible: () -> Boolean,
    private val hold: () -> AutoCloseable?,
    private val restart: () -> Unit,
    private val log: (String) -> Unit,
    private val answerMs: Long = 10_000,
    private val nextMs: Long = 2_000,
) {
    private var asked = false
    private var held: AutoCloseable? = null

    private var began = false

    private var ending = false

    @Synchronized
    fun ask() {
        asked = true
        look()
    }

    @Synchronized
    fun forget() {
        asked = false
    }

    @Synchronized
    fun look() {
        if (!asked) return
        val possible = possible()
        if (!active() || bound()) {
            asked = false
            return
        }
        if (!possible) return
        asked = false
        began = false
        val mine = hold()
        letGo()
        held = mine
        log("the engine was started without the tunnel: the connection is started again")
        restart()
        giveUpAfter(answerMs)
    }

    @Synchronized
    fun connectionChanged(next: ConnectionState) {
        ending = next == ConnectionState.DISCONNECTING
        when (next) {
            ConnectionState.CONNECTING -> began = true
            ConnectionState.CONNECTED -> if (began) letGo()
            ConnectionState.ERROR -> {
                asked = false
                letGo()
            }
            ConnectionState.DISCONNECTING, ConnectionState.DISCONNECTED -> {
                asked = false
                if (began) letGo() else if (!ending) giveUpAfter(nextMs)
            }
        }
    }

    private fun giveUpAfter(ms: Long) {
        val mine = held ?: return
        CompletableFuture.delayedExecutor(ms, TimeUnit.MILLISECONDS).execute { giveUp(mine) }
    }

    @Synchronized
    private fun giveUp(mine: AutoCloseable) {
        if (began || held !== mine) return
        // Its end comes through [connectionChanged].
        if (!ending) letGo()
    }

    private fun letGo() {
        held?.close()
        held = null
    }
}
