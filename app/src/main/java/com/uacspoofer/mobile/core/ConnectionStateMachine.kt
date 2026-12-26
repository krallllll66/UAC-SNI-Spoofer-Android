package com.uacspoofer.mobile.core

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class ConnectionStateMachine(
    initial: ConnectionState = ConnectionState.DISCONNECTED,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private val mutableState = MutableStateFlow(initial)
    val state: StateFlow<ConnectionState> = mutableState.asStateFlow()

    private val mutableConnectedSince = MutableStateFlow<Long?>(null)

    val connectedSince: StateFlow<Long?> = mutableConnectedSince.asStateFlow()

    private fun enter(next: ConnectionState) {
        mutableConnectedSince.value = if (next == ConnectionState.CONNECTED) clock() else null
        mutableState.value = next
    }

    @Synchronized
    fun tryBeginConnect(): Boolean {
        if (mutableState.value !in setOf(ConnectionState.DISCONNECTED, ConnectionState.ERROR)) {
            return false
        }
        enter(ConnectionState.CONNECTING)
        return true
    }

    @Synchronized
    fun markConnecting() {
        if (mutableState.value != ConnectionState.DISCONNECTING) {
            enter(ConnectionState.CONNECTING)
        }
    }

    @Synchronized
    fun markConnected(): Boolean {
        if (mutableState.value == ConnectionState.CONNECTED) return true
        if (mutableState.value != ConnectionState.CONNECTING) return false
        enter(ConnectionState.CONNECTED)
        return true
    }

    @Synchronized
    fun tryBeginDisconnect(): Boolean {
        if (mutableState.value !in setOf(ConnectionState.CONNECTING, ConnectionState.CONNECTED)) {
            return false
        }
        enter(ConnectionState.DISCONNECTING)
        return true
    }

    @Synchronized
    fun markDisconnected() {
        enter(ConnectionState.DISCONNECTED)
    }

    @Synchronized
    fun markError() {
        if (mutableState.value != ConnectionState.DISCONNECTING) {
            enter(ConnectionState.ERROR)
        }
    }
}
