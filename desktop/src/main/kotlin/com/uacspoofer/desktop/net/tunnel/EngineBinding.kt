package com.uacspoofer.desktop.net.tunnel

internal class EngineBinding(
    private val idle: () -> Boolean,
    private val noTunnel: () -> Boolean,
    private val wanted: () -> Boolean,
    private val otherVpn: () -> Boolean,
    private val bound: () -> Boolean,
    private val bind: () -> Unit,
    private val release: () -> Unit,
    private val onFailed: (Exception) -> Unit,
) {
    @Synchronized
    fun settle() {
        if (idle() && noTunnel()) change()
    }

    @Synchronized
    fun engineStarts() = change()

    private fun change() {
        val want = wanted() && !otherVpn()
        if (want == bound() || (!want && !noTunnel())) return
        try {
            if (want) bind() else release()
        } catch (error: Exception) {
            onFailed(error)
        }
    }
}
