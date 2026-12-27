package com.uacspoofer.mobile.vpn

import java.security.cert.CertificateNotYetValidException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

object ConnectFailure {
    const val NO_NETWORK = "No internet on this device"
}

object XrayFailureStore {
    private val current = MutableStateFlow("")
    val reason: StateFlow<String> = current.asStateFlow()

    fun set(text: String) {
        current.value = text
    }

    fun clear() {
        current.value = ""
    }
}

object ClockFault {
    const val MARK = "Device clock is wrong"

    const val APP_DAY_MS = 1_797_897_600_000L

    fun error(detail: String): IllegalStateException = IllegalStateException("$MARK: $detail")

    fun behind(nowMs: Long = System.currentTimeMillis()): Boolean = nowMs < APP_DAY_MS

    fun inCauses(error: Throwable?): Boolean {
        var current = error
        var depth = 0
        while (current != null && depth < 12) {
            if (current is CertificateNotYetValidException) return true
            if (current.message?.let(::inText) == true) return true
            current = current.cause.takeIf { it !== current }
            depth++
        }
        return false
    }

    fun inText(text: String): Boolean = text.startsWith(MARK) ||
        NOT_YET.any { text.contains(it, ignoreCase = true) } ||
        (text.contains(GO_DATES, ignoreCase = true) && text.contains(" is before "))

    private const val GO_DATES = "certificate has expired or is not yet valid"
    private val NOT_YET = listOf(
        "certificate is not yet valid",
        "NotValidYet", // rustls
        "CertificateNotYetValid",
    )
}
