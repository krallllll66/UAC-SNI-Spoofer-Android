package com.uacspoofer.mobile.engine.method

import android.content.Context
import com.uacspoofer.mobile.engine.EngineMode

/**
 * A connection method that brings up its own tunnel (own VpnService / own process) instead of
 * going through the shared SOCKS + TUN relay: Amnezia, Proton, Windscribe, OpenVPN, NPV, Lantern.
 * UacVpnService owns the session (state, notification, health) and asks the runner to start/stop.
 */
interface MethodRunner {
    /** Connects, or throws with a short reason. [log] lines show up in this method's own log. */
    suspend fun connect(context: Context, log: (String) -> Unit)
    suspend fun stop(context: Context)
    fun isUp(context: Context): Boolean
}

object MethodRegistry {
    private val runners = HashMap<EngineMode, MethodRunner>()

    fun runner(mode: EngineMode): MethodRunner? = synchronized(runners) {
        runners[mode] ?: when (mode) {
            EngineMode.AMNEZIA -> AmneziaRunner()
            EngineMode.WARP -> WarpRunner()
            else -> null
        }?.also { runners[mode] = it }
    }
}
