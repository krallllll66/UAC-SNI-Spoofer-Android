package com.uacspoofer.mobile.core

import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

object ConnectionStateStore {
    private val machine = ConnectionStateMachine(clock = ::elapsedMs)
    private val mutableRouteProgress = MutableStateFlow(ConnectRouteProgress.Idle)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var pendingError: Job? = null
    val state = machine.state

    val connectedSince = machine.connectedSince
    val routeProgress: StateFlow<ConnectRouteProgress> = mutableRouteProgress.asStateFlow()
    private val mutableReconnectWait = MutableStateFlow<ReconnectWait?>(null)

    val reconnectWait: StateFlow<ReconnectWait?> = mutableReconnectWait.asStateFlow()

    fun reconnectWaits(wait: ReconnectWait?) {
        mutableReconnectWait.value = wait
    }

    fun tryBeginConnect(): Boolean {
        cancelPendingError()
        val started = machine.tryBeginConnect()
        if (started) clearRouteProgress()
        return started
    }

    fun markConnecting() {
        cancelPendingError()
        clearRouteProgress()
        machine.markConnecting()
    }

    fun markConnected(): Boolean {
        cancelPendingError()
        val connected = machine.markConnected()
        if (connected) clearRouteProgress()
        return connected
    }

    fun tryBeginDisconnect(): Boolean {
        cancelPendingError()
        val started = machine.tryBeginDisconnect()
        if (started) clearRouteProgress()
        return started
    }

    fun markDisconnected() {
        cancelPendingError()
        clearRouteProgress()
        machine.markDisconnected()
    }

    fun markError() {
        clearRouteProgress()
        if (machine.state.value != ConnectionState.CONNECTING) {
            cancelPendingError()
            machine.markError()
            return
        }
        if (pendingError?.isActive == true) return
        pendingError = scope.launch {
            delay(ERROR_HOLD_MS)
            pendingError = null
            if (machine.state.value == ConnectionState.CONNECTING) {
                machine.markError()
            }
        }
    }

    fun settlePendingError(): Boolean {
        if (pendingError?.isActive != true) return false
        cancelPendingError()
        machine.markError()
        return machine.state.value == ConnectionState.ERROR
    }

    private fun cancelPendingError() {
        pendingError?.cancel()
        pendingError = null
    }

    fun updateConnectRouteProgress(current: Int, total: Int) {
        if (state.value != ConnectionState.CONNECTING) return
        mutableRouteProgress.value = ConnectRouteProgress(
            current = current.coerceAtLeast(0),
            total = total.coerceAtLeast(0),
        )
    }

    private fun clearRouteProgress() {
        mutableRouteProgress.value = ConnectRouteProgress.Idle
        mutableReconnectWait.value = null
    }

    private fun elapsedMs(): Long =
        runCatching { SystemClock.elapsedRealtime() }.getOrElse { System.nanoTime() / 1_000_000 }

    private const val ERROR_HOLD_MS = 1_600L
}
