package com.uacspoofer.mobile.engine.pow

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class PowLivePath(
    val mode: String = "",
    val mtu: Int = 0,
    val outerProtocol: String = "",
    val outerTransport: String = "",
    val psiphonProtocol: String = "",
    val ghost: Boolean = false,
    val retuning: Boolean = false,
    val h2Fragment: Boolean? = null,
    val warpInstead: String = "",
)

object PowLiveExit {
    private val pathFlow = MutableStateFlow(PowLivePath())
    val path: StateFlow<PowLivePath> = pathFlow.asStateFlow()

    fun updatePath(block: (PowLivePath) -> PowLivePath) {
        pathFlow.value = block(pathFlow.value)
    }

    private val warpOnlyFlow = MutableStateFlow(false)
    val warpOnlyState: StateFlow<Boolean> = warpOnlyFlow.asStateFlow()

    @Volatile var socksPort: Int = PowCoreConfig.SOCKS_PORT
        private set

    val warpOnly: Boolean get() = warpOnlyFlow.value

    fun tunSocksPort(): Int = if (warpOnly) PowCoreConfig.CHAIN_SOCKS_PORT else socksPort

    fun publish(port: Int, warp: Boolean) {
        socksPort = if (port > 0) port else PowCoreConfig.SOCKS_PORT
        warpOnlyFlow.value = warp
    }

    fun reset() {
        publish(PowCoreConfig.SOCKS_PORT, false)
        pathFlow.value = PowLivePath()
    }
}